// Copyright Coraza Kubernetes Operator contributors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// This port is based on the original Coraza, created by Juan Pablo Tosso and
// the OWASP Coraza contributors.
//
// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//! Transaction variable storage and lookup.
//!
//! This module stores values supplied by a connector and evaluates request and response
//! phases. Body bytes are retained in a bounded buffer that spills to a temporary file,
//! and each transaction exposes counters for what it supplied, retained and inspected.

mod body_buffer;
mod ctl;
mod go_url;
mod request_body;
mod response_body;
mod variables;

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    mem::size_of,
    ops::{Deref, DerefMut, RangeInclusive},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::SystemTime,
};

use body_buffer::BodyBuffer;
pub use body_buffer::BodyIngestionStats;
use go_url::{EscapeMode, authority_host, split_scheme, unescape, valid_ip_literal};
use request_body::{decode_pair, split_urlencoded};
use variables::BodyProcessor;
pub use variables::VariableCollection;

pub use crate::{actions::RuleMetadata, audit_log::MatchedRule};
use crate::{
    audit_log::{
        AuditDecision, AuditFile, AuditLog, AuditLogCallback, AuditLogger, AuditMatch, AuditMatchValue, AuditMessage,
        AuditMessageData, AuditOutcome, AuditProducer, AuditRequest, AuditResponse, AuditTransaction, ErrorLog,
        Failure, mime_type_of,
    },
    body_processors::{
        BodyProcessor as CustomBodyProcessor, BodyProcessorFactory,
        budget::{self, MemoryBudget, RULE_RESERVE_AFTER_STOP_BYTES, RuleBudget},
    },
    collection::{MATCH_SLOT_BYTES, Map, MatchData, Single, allocation_bytes, map_capacity_bytes, match_key_bytes},
    config::{UploadKeepFiles, WafConfig},
    debug_log::{DebugEvent, DebugField, DebugLevel, DebugLogger, noop_logger},
    operators::{DynamicPmMatcher, Macro, Outputs},
    rules::{RuleGroup, VariableException},
    transformations::text_of,
    types::{AuditEngineStatus, AuditLogPart, AuditLogParts, RuleEngineStatus, RulePhase, RuleSeverity, RuleVariable},
    utils::{
        lowercase::lowercases_to,
        strings::{PhpName, percent_decode_lenient, trim_space_tab},
        time::LocalTime,
    },
    waf::ConfigError,
};

/// Custom processor selections and lazily created instances for one transaction.
#[derive(Default)]
struct CustomBodyProcessors {
    /// Selected request-body processor.
    request: Option<CustomBodyProcessorSelection>,
    /// Selected response-body processor.
    response: Option<CustomBodyProcessorSelection>,
}

/// A selected host factory and the instance created on first body processing.
struct CustomBodyProcessorSelection {
    /// Factory captured by the matching compiled `ctl` action.
    factory: BodyProcessorFactory,
    /// Instance created on the first body-processing call, if any.
    processor: Option<Arc<dyn CustomBodyProcessor>>,
}

/// URI derivatives, start-time values, body budgets and custom body processors, boxed so `Transaction` stays small.
struct ComputedVariables {
    /// The request URI as received, including any fragment.
    request_uri_raw: Single,
    /// The full request line supplied by the connector.
    request_line: Single,
    /// The decoded request path.
    request_filename: Single,
    /// The last path segment.
    request_basename: Single,
    /// The raw query string.
    query_string: Single,
    /// Whether URL decoding failed; always zero, as in Go.
    urlencoded_error: Single,
    /// Total request length; always zero, as in Go.
    full_request_length: Single,
    /// Multipart data after the closing boundary; always zero.
    multipart_data_after: Single,
    /// Time spent in the transaction; always zero.
    duration: Single,
    /// Whether the request URI could not be parsed.
    uri_parse_error: Single,
    /// Transaction start time as `hh:mm:ss`.
    time: Single,
    /// Transaction start day of month.
    time_day: Single,
    /// Transaction start time in seconds since the Unix epoch.
    time_epoch: Single,
    /// Transaction start hour of day.
    time_hour: Single,
    /// Transaction start minute of hour.
    time_min: Single,
    /// Transaction start month of year.
    time_mon: Single,
    /// Transaction start second of minute.
    time_sec: Single,
    /// Transaction start weekday, with Sunday as zero.
    time_wday: Single,
    /// Transaction start four-digit year.
    time_year: Single,
    /// Custom processors are boxed here so built-in transactions do not grow.
    custom_body_processors: Option<Box<CustomBodyProcessors>>,
    /// The memory a body processor may retain, set by a connector; here for the same reason.
    body_memory_budget: Option<usize>,
    /// Whether a request and a response body processor stopped on that budget.
    body_budget_stopped: [bool; 2],
    /// A response body processor omitted values at the configured argument limit.
    response_arguments_dropped: bool,
    /// What the rules of a body phase may still hold under that budget, see [`RuleBudget`].
    rule_budget: RuleBudget,
    /// Whether a multipart parser stopped before the end of a body where uploads are refused, which leaves parts it
    /// did not read: the refusal follows the rules of the body phase, which may name the failure first.
    unchecked_multipart_upload: bool,
}

/// When a body processor makes the copy of a body that is kept beside the engine's buffer, if it does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyCopy {
    /// The processor keeps no copy.
    None,
    /// The copy is made before the body is parsed, so it is held while the parser works.
    BeforeParsing,
    /// The copy is made once the body has been parsed, when what the parser built is already held.
    AfterParsing,
}

/// A disruptive action selected by a matching rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interruption {
    /// ID of the rule that interrupted the transaction.
    pub rule_id: i32,
    /// Disruptive action name.
    pub action: String,
    /// HTTP status associated with the action, or zero for `drop`.
    pub status: u16,
    /// Action data, such as a redirect URL.
    pub data: String,
}

/// What asks for an interruption.
#[derive(Clone, Copy)]
enum Cause<'a> {
    /// A disruptive action, by name.
    Action(&'a str),
    /// A `deny` of the engine itself, by its fixed name.
    Engine(&'static str),
}

/// What is kept about an [`Interruption`] for the audit entry.
#[derive(Debug, Clone, Copy, Default)]
struct Origin {
    /// The last phase started when it was raised.
    phase: Option<RulePhase>,
    /// The engine's name for a stop of its own.
    reason: Option<&'static str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Scope selected by an `allow` action.
enum AllowType {
    /// No allow action ran.
    Unset,
    /// Skip all later rules in this and subsequent phases.
    All,
    /// Skip later rules in the current phase.
    Phase,
    /// Skip later request phases.
    Request,
}

/// Closed set of rule-skip scopes that a custom action can select with [`Transaction::allow`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowScope {
    /// Skip rules in this and subsequent phases (except logging).
    All,
    /// Skip rules in the current phase only.
    Phase,
    /// Skip request phases, but continue with response phases.
    Request,
}

/// A transaction's input collections, rule state, and phase evaluation.
#[doc(hidden)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "fields mirror independent request and response controls"
)]
pub struct TransactionInner {
    /// The settings used to enforce transaction limits.
    config: Arc<WafConfig>,
    /// Compiled rules inherited from the WAF, possibly empty.
    rules: Arc<RuleGroup>,
    /// Rule-engine mode, which `ctl` actions may change per transaction.
    rule_engine: RuleEngineStatus,
    /// Whether this transaction inspects request bodies.
    request_body_access: bool,
    /// Maximum body size for this transaction, in bytes.
    request_body_limit: i64,
    /// Bounded retention of the request body supplied to this transaction.
    request_body_buffer: BodyBuffer,
    /// Whether to process a body without a recognized content type.
    force_request_body_variable: bool,
    /// Processor chosen by the first content type or a `ctl` action.
    request_body_processor: Option<BodyProcessor>,
    /// Whether this transaction inspects response bodies.
    response_body_access: bool,
    /// Maximum response body size for this transaction, in bytes.
    response_body_limit: i64,
    /// Bounded retention of the response body supplied to this transaction.
    response_body_buffer: BodyBuffer,
    /// Whether to inspect a response body without a configured MIME type.
    force_response_body_variable: bool,
    /// Processor selected by a `ctl` action for the response body.
    response_body_processor: Option<BodyProcessor>,
    /// Audit mode and parts, which `ctl` actions may change per transaction.
    audit_engine: AuditEngineStatus,
    /// Parts selected for this transaction's audit entry.
    audit_log_parts: AuditLogParts,
    /// Audit resources inherited from the WAF.
    audit_logger: Option<Arc<AuditLogger>>,
    /// Debug sink inherited from the WAF.
    debug_logger: Arc<dyn DebugLogger>,
    /// Transaction-local override set by `ctl:debugLogLevel`.
    debug_log_level: Option<u8>,
    /// Optional connector-owned audit callback inherited from the WAF.
    audit_log_callback: Option<AuditLogCallback>,
    /// Optional connector callback for logged rule matches and engine stops.
    error_log: Option<ErrorLog>,
    /// Rules matched by this transaction.
    matched_rules: Vec<MatchedRule>,
    /// Engine-originated stops, kept apart from `matched_rules`.
    engine_events: Vec<MatchedRule>,
    /// Engine stops after the first `MAX_ENGINE_EVENTS`, counted but not retained.
    engine_events_omitted: usize,
    /// Transaction start time, used in audit records.
    started: SystemTime,
    /// The last phase evaluated.
    last_phase: Option<RulePhase>,
    /// Whether the audit write was attempted; an attempt is never repeated.
    audit_attempted: bool,
    /// The terminal audit outcome, returned by every later `finish`.
    audit_error: Option<Failure>,
    /// Whether temporary upload cleanup already ran, successfully or not.
    uploads_closed: bool,
    /// Whether upload cleanup and the body buffer resets already ran.
    finalized: bool,
    /// Finalization failures in the order they occurred, returned by every later `finish`.
    finalization_errors: Vec<Failure>,
    /// A disruptive action applied while the engine is on.
    interruption: Option<Interruption>,
    /// Where `interruption` was raised. In the logging phase it came after the response was released, so it
    /// was never enforced and the audit log does not report it.
    interruption_origin: Origin,
    /// The first disruptive action that would apply in detection-only mode.
    would_be_interruption: Option<Interruption>,
    /// Where `would_be_interruption` was raised.
    would_be_origin: Origin,
    /// Number of following same-phase rules to skip.
    skip: i32,
    /// Rule IDs excluded for this transaction by `ctl`.
    removed_rule_ids: BTreeSet<i32>,
    /// Rule ID ranges excluded for this transaction by `ctl`.
    removed_rule_id_ranges: Vec<RangeInclusive<i32>>,
    /// Targets excluded for each rule ID by `ctl`.
    removed_rule_targets: BTreeMap<i32, Vec<(RuleVariable, VariableException)>>,
    /// Monotonic rule-removal controls already applied in this transaction.
    applied_rule_removals: BTreeSet<String>,
    /// Marker label to skip through, if any.
    skip_after: Option<String>,
    /// Rule allowance scope set by an `allow` action.
    allow: AllowType,
    /// The unique transaction identifier.
    unique_id: Single,
    /// The accumulated combined key and value size of GET, POST and path arguments.
    args_combined_size: usize,
    /// The combined size exposed to rule variables.
    args_combined_size_value: Single,
    /// Whether the argument limit dropped an input value.
    arguments_limit_reached: Single,
    /// All GET, POST, and path arguments.
    args: Map,
    /// Query string arguments.
    args_get: Map,
    /// Request body arguments supplied by the connector.
    args_post: Map,
    /// Parsed request XML attributes and text.
    request_xml: Map,
    /// Parsed JSON response body arguments.
    response_args: Map,
    /// Response XML collection, not populated by the supported response processors.
    response_xml: Map,
    /// Uploaded file names indexed by form field name.
    files: Map,
    /// Form field names associated with uploaded files.
    files_names: Map,
    /// Uploaded file sizes indexed by form field name.
    files_sizes: Map,
    /// Decoded byte count of each value of `files`, in body order, after the position of its field in that map. The
    /// size map also holds the sizes as sent of decoded parts.
    audit_file_sizes: Vec<(usize, u64)>,
    /// Temporary paths exposed through `FILES_TMPNAMES`, indexed by form field name.
    files_tmp_names: Map,
    /// Native paths for uploads, retained so cleanup also works with non-UTF-8 paths.
    uploaded_paths: Vec<PathBuf>,
    /// Combined size of multipart file parts, including files skipped by the upload-file limit.
    files_combined_size: Single,
    /// Multipart metadata indexed by each part name.
    multipart_name: Map,
    /// Original and extended filenames from `Content-Disposition`.
    multipart_filename: Map,
    /// Charset from the extended filename parameter.
    multipart_filename_charset: Map,
    /// Language from the extended filename parameter.
    multipart_filename_language: Map,
    /// Canonicalized headers from each multipart part.
    multipart_part_headers: Map,
    /// Multipart parser status and diagnostics.
    multipart_strict_error: Single,
    /// Whether any part repeated a header or disposition parameter.
    multipart_duplicate_part_header: Single,
    /// Whether any part quoted its extended filename parameter.
    multipart_invalid_quoting: Single,
    /// Path arguments supplied by the connector.
    args_path: Map,
    /// Request headers supplied by the connector.
    request_headers: Map,
    /// Request cookies supplied by a connector that parsed them.
    request_cookies: Map,
    /// The cookies in `request_cookies`, each counted once however many readings it has there.
    cookie_count: usize,
    /// The values in `request_cookies` that only unquoting gives. They take no room from the others.
    unquoted_count: usize,
    /// Response headers supplied by the connector.
    response_headers: Map,
    /// Transaction variables set by rule actions or the caller.
    tx: Map,
    /// Variables set by `setenv` for this transaction.
    env: Map,
    /// Latest matched input value.
    matched_var: Single,
    /// Name of the latest matched variable.
    matched_var_name: Single,
    /// Values matched by the current rule and its chain.
    matched_vars: Map,
    /// Whether matched variables or TX captures need clearing before the next rule.
    matched_vars_dirty: bool,
    /// The entry of `matched_vars` that has the latest value, whose name `matched_var_name` holds.
    matched_vars_entry: Option<usize>,
    /// Last dynamic `@pm` matcher, bounded to one pattern set per transaction.
    dynamic_pm_matcher: Mutex<Option<DynamicPmMatcher>>,
    /// Metadata of the rule currently being evaluated.
    rule: Map,
    /// The request URI supplied by the connector.
    request_uri: Single,
    /// URI derivatives and start-time values computed for this transaction.
    computed: Box<ComputedVariables>,
    /// The request method supplied by the connector.
    request_method: Single,
    /// The request protocol supplied by the connector.
    request_protocol: Single,
    /// The client address supplied by the connector.
    remote_addr: Single,
    /// The client port supplied by the connector.
    remote_port: Single,
    /// The server address supplied by the connector.
    server_addr: Single,
    /// The server port supplied by the connector.
    server_port: Single,
    /// The server name supplied by the connector.
    server_name: Single,
    /// The response status supplied by the connector.
    response_status: Single,
    /// The response content type supplied by the connector.
    response_content_type: Single,
    /// The response protocol supplied by the connector.
    response_protocol: Single,
    /// Request body bytes supplied to phase 2.
    request_body: Single,
    /// Length of the body passed to its processor.
    request_body_length: Single,
    /// Whether the request body reached its configured limit.
    inbound_data_error: Single,
    /// Whether the request body processor reported an error.
    reqbody_error: Single,
    /// Error message from the request body processor.
    reqbody_error_msg: Single,
    /// Name of the selected request body processor.
    reqbody_processor: Single,
    /// Whether the request body processor reported an error.
    reqbody_processor_error: Single,
    /// Processor-specific error message.
    reqbody_processor_error_msg: Single,
    /// Response body bytes supplied to phase 4 when no parser is selected.
    response_body: Single,
    /// Length of the response body passed to its processor.
    response_content_length: Single,
    /// Whether the response body reached its configured limit.
    outbound_data_error: Single,
    /// Whether the response body processor reported an error.
    res_body_error: Single,
    /// Error message from the response body processor.
    res_body_error_msg: Single,
    /// Name of the selected response body processor.
    res_body_processor: Single,
    /// Whether the response body processor reported an error.
    res_body_processor_error: Single,
    /// Processor-specific response error message.
    res_body_processor_error_msg: Single,
    /// Highest matched rule severity, or 255 when none matched.
    highest_severity: Single,
}

/// Public handle around request state, with an optional WAF-local free-list.
pub struct Transaction {
    /// The request state; absent only while Drop transfers it to the pool.
    inner: Option<Box<TransactionInner>>,
    /// The WAF's bounded transaction-state free-list.
    pool: Option<Arc<TransactionPool>>,
}

/// A bounded free-list shared by transactions from one WAF.
pub(crate) struct TransactionPool {
    /// Finished states and their estimated retained capacity.
    free: Mutex<TransactionPoolState>,
}

/// Pool entries and the total capacity estimate used to admit them.
struct TransactionPoolState {
    /// Finished states available for reuse.
    transactions: Vec<(Box<TransactionInner>, usize)>,
    /// Estimated dynamic capacity retained by those states.
    retained_bytes: usize,
}

/// Maximum number of finished states retained by one WAF.
// shortcut: raise the 16-state cap only after profiling worker concurrency.
const MAX_POOL_SIZE: usize = 16;
/// Maximum estimated dynamic capacity retained by one WAF's transaction pool.
const MAX_POOL_RETAINED_BYTES: usize = 2 * 1024 * 1024;
/// Maximum engine-stop events retained per transaction; later stops are only counted.
const MAX_ENGINE_EVENTS: usize = 16;

impl TransactionPool {
    /// Create an empty per-WAF pool.
    pub(crate) fn new() -> Self {
        Self {
            free: Mutex::new(TransactionPoolState {
                transactions: Vec::new(),
                retained_bytes: 0,
            }),
        }
    }

    /// Take a previously finished transaction state.
    fn take(&self) -> Option<Box<TransactionInner>> {
        let mut free = self.free.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let (inner, retained_bytes) = free.transactions.pop()?;
        free.retained_bytes = free.retained_bytes.saturating_sub(retained_bytes);
        drop(free);
        Some(inner)
    }

    /// Retain a bounded count and capacity of finished states.
    fn put(&self, inner: Box<TransactionInner>) {
        // shortcut: raise the 2 MiB WAF-local cap only after profiling worker memory.
        let retained_bytes = inner.pool_retained_capacity_bytes();
        let mut free = self.free.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if free.transactions.len() < MAX_POOL_SIZE
            && retained_bytes <= MAX_POOL_RETAINED_BYTES.saturating_sub(free.retained_bytes)
        {
            free.retained_bytes = free.retained_bytes.saturating_add(retained_bytes);
            free.transactions.push((inner, retained_bytes));
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.free
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .transactions
            .len()
    }

    #[cfg(test)]
    pub(crate) fn retained_bytes(&self) -> usize {
        self.free
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retained_bytes
    }
}

impl Deref for Transaction {
    type Target = TransactionInner;

    #[expect(clippy::expect_used, reason = "a live transaction always owns its state")]
    fn deref(&self) -> &Self::Target {
        self.inner
            .as_deref()
            .expect("transaction state is present while the handle is live")
    }
}

impl DerefMut for Transaction {
    #[expect(clippy::expect_used, reason = "a live transaction always owns its state")]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.inner
            .as_deref_mut()
            .expect("transaction state is present while the handle is live")
    }
}

impl TransactionInner {
    /// Reset request-scoped state while keeping small collection buffers for reuse.
    #[expect(
        clippy::too_many_lines,
        reason = "Every transaction-local field is reset together before a state re-enters the WAF pool."
    )]
    fn reset_for_pool(&mut self) {
        macro_rules! reset_maps {
            ($($field:ident $(.$nested:ident)*),+ $(,)?) => {
                $(self.$field $(.$nested)*.reset_for_reuse();)+
            };
        }
        macro_rules! reset_singles {
            ($($field:ident $(.$nested:ident)*),+ $(,)?) => {
                $(self.$field $(.$nested)*.reset_for_reuse();)+
            };
        }
        macro_rules! release_maps {
            ($($field:ident),+ $(,)?) => {
                $(self.$field.reset_and_release();)+
            };
        }

        self.rule_engine = self.config.rule_engine;
        self.request_body_access = self.config.request_body_access;
        self.request_body_limit = self.config.request_body_limit;
        self.request_body_buffer = BodyBuffer::default();
        self.force_request_body_variable = false;
        self.request_body_processor = None;
        self.response_body_access = self.config.response_body_access;
        self.response_body_limit = self.config.response_body_limit;
        self.response_body_buffer = BodyBuffer::default();
        self.force_response_body_variable = false;
        self.response_body_processor = None;
        self.audit_engine = self.config.audit_engine;
        self.audit_log_parts = self.config.audit_log_parts.clone();
        self.audit_logger = None;
        self.debug_logger = noop_logger();
        self.debug_log_level = None;
        self.audit_log_callback = None;
        self.error_log = None;
        self.matched_rules = Vec::new();
        self.engine_events = Vec::new();
        self.engine_events_omitted = 0;
        self.started = std::time::UNIX_EPOCH;
        self.last_phase = None;
        self.audit_attempted = false;
        self.audit_error = None;
        self.uploads_closed = false;
        self.finalized = false;
        self.finalization_errors.clear();
        if self.finalization_errors.capacity() > 64 {
            self.finalization_errors = Vec::new();
        }
        self.interruption = None;
        self.interruption_origin = Origin::default();
        self.would_be_interruption = None;
        self.would_be_origin = Origin::default();
        self.skip = 0;
        self.removed_rule_ids.clear();
        self.removed_rule_id_ranges.clear();
        if self.removed_rule_id_ranges.capacity() > 128 {
            self.removed_rule_id_ranges = Vec::new();
        }
        self.removed_rule_targets.clear();
        self.applied_rule_removals.clear();
        self.skip_after = None;
        self.allow = AllowType::Unset;
        self.unique_id.reset_for_reuse();
        self.args_combined_size = 0;
        self.args_combined_size_value.set("0");
        self.arguments_limit_reached.set("0");
        reset_maps!(
            args_get,
            args_path,
            request_headers,
            request_cookies,
            response_headers,
            env,
            rule,
        );
        // Body processor output and `matched_vars`: `body_memory_bytes` counts their capacity, so it is released.
        release_maps!(
            args,
            args_post,
            request_xml,
            response_args,
            response_xml,
            files,
            files_names,
            files_sizes,
            files_tmp_names,
            multipart_name,
            multipart_filename,
            multipart_filename_charset,
            multipart_filename_language,
            multipart_part_headers,
            matched_vars,
        );
        self.tx.reset_and_release();
        for key in TX_CAPTURE_KEYS {
            self.tx.set_index(key, 0, "");
        }
        self.cookie_count = 0;
        self.unquoted_count = 0;
        self.matched_vars_dirty = false;
        self.matched_vars_entry = None;
        let dynamic_pm_matcher = self
            .dynamic_pm_matcher
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        drop(dynamic_pm_matcher.take());
        self.audit_file_sizes.clear();
        if self.audit_file_sizes.capacity() > 256 {
            self.audit_file_sizes = Vec::new();
        }
        self.uploaded_paths.clear();
        if self.uploaded_paths.capacity() > 256 {
            self.uploaded_paths = Vec::new();
        }
        self.files_combined_size.set("0");
        self.multipart_strict_error.set("0");
        self.multipart_duplicate_part_header.set("0");
        self.multipart_invalid_quoting.set("0");
        reset_singles!(
            matched_var,
            matched_var_name,
            request_uri,
            request_method,
            request_protocol,
            remote_addr,
            remote_port,
            server_addr,
            server_port,
            server_name,
            response_status,
            response_content_type,
            response_protocol,
            request_body_length,
            inbound_data_error,
            reqbody_error,
            reqbody_error_msg,
            reqbody_processor,
            reqbody_processor_error,
            reqbody_processor_error_msg,
            response_content_length,
            outbound_data_error,
            res_body_error,
            res_body_error_msg,
            res_body_processor,
            res_body_processor_error,
            res_body_processor_error_msg,
            highest_severity,
        );
        self.request_body.reset_and_release();
        self.response_body.reset_and_release();
        self.request_body_length.set("0");
        self.inbound_data_error.set("0");
        self.reqbody_error.set("0");
        self.reqbody_processor_error.set("0");
        self.outbound_data_error.set("0");
        self.highest_severity.set("255");
        reset_singles!(
            computed.request_uri_raw,
            computed.request_line,
            computed.request_filename,
            computed.request_basename,
            computed.query_string,
            computed.urlencoded_error,
            computed.full_request_length,
            computed.multipart_data_after,
            computed.duration,
            computed.uri_parse_error,
            computed.time,
            computed.time_day,
            computed.time_epoch,
            computed.time_hour,
            computed.time_min,
            computed.time_mon,
            computed.time_sec,
            computed.time_wday,
            computed.time_year,
        );
        self.computed.urlencoded_error.set("0");
        self.computed.full_request_length.set("0");
        self.computed.multipart_data_after.set("0");
        self.computed.duration.set("0");
        self.computed.uri_parse_error.set("0");
        self.computed.custom_body_processors = None;
        self.computed.body_memory_budget = None;
        self.computed.body_budget_stopped = [false; 2];
        self.computed.response_arguments_dropped = false;
        self.computed.rule_budget.reset();
        self.computed.unchecked_multipart_upload = false;
    }

    /// Estimate all dynamic capacity retained by a pooled transaction state.
    #[expect(
        clippy::too_many_lines,
        reason = "The estimate must cover every transaction collection and retained Vec."
    )]
    fn pool_retained_capacity_bytes(&self) -> usize {
        let map_bytes = [
            self.args.allocated_bytes(),
            self.args_get.allocated_bytes(),
            self.args_post.allocated_bytes(),
            self.request_xml.allocated_bytes(),
            self.response_args.allocated_bytes(),
            self.response_xml.allocated_bytes(),
            self.files.allocated_bytes(),
            self.files_names.allocated_bytes(),
            self.files_sizes.allocated_bytes(),
            self.files_tmp_names.allocated_bytes(),
            self.multipart_name.allocated_bytes(),
            self.multipart_filename.allocated_bytes(),
            self.multipart_filename_charset.allocated_bytes(),
            self.multipart_filename_language.allocated_bytes(),
            self.multipart_part_headers.allocated_bytes(),
            self.args_path.allocated_bytes(),
            self.request_headers.allocated_bytes(),
            self.request_cookies.allocated_bytes(),
            self.response_headers.allocated_bytes(),
            self.tx.allocated_bytes(),
            self.env.allocated_bytes(),
            self.matched_vars.allocated_bytes(),
            self.rule.allocated_bytes(),
        ]
        .into_iter()
        .fold(0_usize, usize::saturating_add);
        let single_bytes = [
            self.unique_id.allocated_bytes(),
            self.args_combined_size_value.allocated_bytes(),
            self.arguments_limit_reached.allocated_bytes(),
            self.files_combined_size.allocated_bytes(),
            self.multipart_strict_error.allocated_bytes(),
            self.multipart_duplicate_part_header.allocated_bytes(),
            self.multipart_invalid_quoting.allocated_bytes(),
            self.matched_var.allocated_bytes(),
            self.matched_var_name.allocated_bytes(),
            self.request_uri.allocated_bytes(),
            self.request_method.allocated_bytes(),
            self.request_protocol.allocated_bytes(),
            self.remote_addr.allocated_bytes(),
            self.remote_port.allocated_bytes(),
            self.server_addr.allocated_bytes(),
            self.server_port.allocated_bytes(),
            self.server_name.allocated_bytes(),
            self.response_status.allocated_bytes(),
            self.response_content_type.allocated_bytes(),
            self.response_protocol.allocated_bytes(),
            self.request_body.allocated_bytes(),
            self.request_body_length.allocated_bytes(),
            self.inbound_data_error.allocated_bytes(),
            self.reqbody_error.allocated_bytes(),
            self.reqbody_error_msg.allocated_bytes(),
            self.reqbody_processor.allocated_bytes(),
            self.reqbody_processor_error.allocated_bytes(),
            self.reqbody_processor_error_msg.allocated_bytes(),
            self.response_body.allocated_bytes(),
            self.response_content_length.allocated_bytes(),
            self.outbound_data_error.allocated_bytes(),
            self.res_body_error.allocated_bytes(),
            self.res_body_error_msg.allocated_bytes(),
            self.res_body_processor.allocated_bytes(),
            self.res_body_processor_error.allocated_bytes(),
            self.res_body_processor_error_msg.allocated_bytes(),
            self.highest_severity.allocated_bytes(),
            self.computed.request_uri_raw.allocated_bytes(),
            self.computed.request_line.allocated_bytes(),
            self.computed.request_filename.allocated_bytes(),
            self.computed.request_basename.allocated_bytes(),
            self.computed.query_string.allocated_bytes(),
            self.computed.urlencoded_error.allocated_bytes(),
            self.computed.full_request_length.allocated_bytes(),
            self.computed.multipart_data_after.allocated_bytes(),
            self.computed.duration.allocated_bytes(),
            self.computed.uri_parse_error.allocated_bytes(),
            self.computed.time.allocated_bytes(),
            self.computed.time_day.allocated_bytes(),
            self.computed.time_epoch.allocated_bytes(),
            self.computed.time_hour.allocated_bytes(),
            self.computed.time_min.allocated_bytes(),
            self.computed.time_mon.allocated_bytes(),
            self.computed.time_sec.allocated_bytes(),
            self.computed.time_wday.allocated_bytes(),
            self.computed.time_year.allocated_bytes(),
        ]
        .into_iter()
        .fold(0_usize, usize::saturating_add);
        let vector_bytes = self
            .matched_rules
            .capacity()
            .saturating_mul(size_of::<MatchedRule>())
            .saturating_add(self.engine_events.capacity().saturating_mul(size_of::<MatchedRule>()))
            .saturating_add(self.finalization_errors.capacity().saturating_mul(size_of::<Failure>()))
            .saturating_add(
                self.removed_rule_id_ranges
                    .capacity()
                    .saturating_mul(size_of::<RangeInclusive<i32>>()),
            )
            .saturating_add(
                self.audit_file_sizes
                    .capacity()
                    .saturating_mul(size_of::<(usize, u64)>()),
            )
            .saturating_add(self.uploaded_paths.capacity().saturating_mul(size_of::<PathBuf>()))
            .saturating_add(
                self.audit_log_parts
                    .capacity()
                    .saturating_mul(size_of::<AuditLogPart>()),
            );
        let dynamic_pm_bytes = self
            .dynamic_pm_matcher
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map_or(0, DynamicPmMatcher::retained_memory_bytes);

        size_of::<Self>()
            .saturating_add(size_of::<ComputedVariables>())
            .saturating_add(128)
            .saturating_add(map_bytes)
            .saturating_add(single_bytes)
            .saturating_add(vector_bytes)
            .saturating_add(self.request_body_buffer.allocated_bytes())
            .saturating_add(self.response_body_buffer.allocated_bytes())
            .saturating_add(dynamic_pm_bytes)
    }

    /// Install the next request's WAF settings, identifier, and time variables.
    fn begin_request(&mut self, config: Arc<WafConfig>, rules: Arc<RuleGroup>, id: String) {
        self.rule_engine = config.rule_engine;
        self.request_body_access = config.request_body_access;
        self.request_body_limit = config.request_body_limit;
        self.response_body_access = config.response_body_access;
        self.response_body_limit = config.response_body_limit;
        self.audit_engine = config.audit_engine;
        self.audit_log_parts = config.audit_log_parts.clone();
        self.unique_id.set(id);
        self.started = SystemTime::now();

        let epoch = self
            .started
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let at = LocalTime::from_unix(i64::try_from(epoch).unwrap_or(i64::MAX));
        self.computed
            .time
            .set(format!("{:02}:{:02}:{:02}", at.hour, at.minute, at.second));
        self.computed.time_day.set(at.day.to_string());
        self.computed.time_epoch.set(epoch.to_string());
        self.computed.time_hour.set(format!("{:02}", at.hour));
        self.computed.time_min.set(format!("{:02}", at.minute));
        self.computed.time_mon.set(at.month.to_string());
        self.computed.time_sec.set(format!("{:02}", at.second));
        self.computed.time_wday.set(at.weekday.to_string());
        self.computed.time_year.set(at.year.to_string());
        self.config = config;
        self.rules = rules;
    }
}

/// The `TX` capture keys, `"0"` through `"10"`.
///
/// Go seeds all eleven on every transaction (`internal/corazawaf/waf.go:264-268`,
/// v3.8.1), so they stay present and a rule that reads a missing capture still sees an
/// empty value.
const TX_CAPTURE_KEYS: [&str; 11] = ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10"];
/// Maximum source bytes accepted for a transaction-local dynamic `@pm` matcher.
const MAX_DYNAMIC_PM_PATTERN_BYTES: usize = 64 * 1024;
/// Maximum estimated retained bytes for one transaction-local dynamic matcher.
const MAX_CACHED_DYNAMIC_PM_BYTES: usize = 256 * 1024;

#[expect(
    clippy::multiple_inherent_impl,
    reason = "transaction impl blocks are split across submodules"
)]
impl Transaction {
    /// Evaluate a macro-backed phrase matcher, reusing the last pattern set for this request.
    pub(crate) fn evaluate_dynamic_pm(&self, mut patterns: String, input: &[u8], out: &mut Outputs) -> bool {
        // The matcher takes lower-cased phrases.
        patterns.make_ascii_lowercase();
        let mut cache = self
            .dynamic_pm_matcher
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Hold this lock across compile/evaluate to serialize generations and avoid mismatched matchers; no callbacks
        // re-enter it.
        if patterns.len() > MAX_DYNAMIC_PM_PATTERN_BYTES {
            drop(cache.take());
            return DynamicPmMatcher::new(patterns).evaluate(input, out);
        }
        if let Some(matcher) = cache.as_ref().filter(|matcher| matcher.matches_patterns(&patterns)) {
            return matcher.evaluate(input, out);
        }

        drop(cache.take());
        let matcher = DynamicPmMatcher::new(patterns);
        let result = matcher.evaluate(input, out);
        if matcher.estimated_memory_bytes() <= MAX_CACHED_DYNAMIC_PM_BYTES {
            *cache = Some(matcher);
        }
        result
    }

    /// Create a transaction with the default WAF configuration.
    pub fn new(id: impl Into<String>) -> Self {
        Self::with_config(id, Arc::new(WafConfig::default()))
    }

    /// Create a transaction with the supplied WAF configuration.
    ///
    /// # Panics
    ///
    /// Panics if the configuration fails the checks [`Transaction::try_with_config`]
    /// documents. Use that method, or [`crate::Waf::new`], to validate a configuration
    /// instead.
    #[expect(
        clippy::expect_used,
        reason = "this constructor deliberately panics on an invalid configuration; try_with_config is the fallible form"
    )]
    pub fn with_config(id: impl Into<String>, config: Arc<WafConfig>) -> Self {
        Self::try_with_config(id, config).expect("invalid WAF configuration")
    }

    /// Create a transaction with the supplied WAF configuration, validating it first.
    ///
    /// This is the fallible form of [`Transaction::with_config`]. It applies the same
    /// configuration checks [`crate::Waf::new`] applies to a rule-less WAF: body and
    /// collection limits, the debug log level, and the upload-directory requirement. It
    /// does not validate audit-log sinks, which only a WAF that writes audit entries
    /// prepares, and it pairs no compiled rules with the configuration.
    ///
    /// # Errors
    ///
    /// Returns an error if the configuration has invalid limits, such as a zero or
    /// negative body limit, a body limit above `1 GiB`, or an in-memory limit above the
    /// body limit.
    pub fn try_with_config(id: impl Into<String>, config: Arc<WafConfig>) -> Result<Self, ConfigError> {
        crate::waf::validate_config(&config)?;
        Ok(Self::with_rules(config, Arc::new(RuleGroup::new()), id))
    }

    /// Create a transaction with shared WAF configuration and compiled rules.
    #[expect(
        clippy::too_many_lines,
        reason = "initializes the transaction's typed variable collections"
    )]
    pub(crate) fn with_rules(config: Arc<WafConfig>, rules: Arc<RuleGroup>, id: impl Into<String>) -> Self {
        let case_sensitive_args_keys = config.case_sensitive_args_keys;
        let map = |variable: RuleVariable| {
            if case_sensitive_args_keys && variable.has_case_sensitive_keys() {
                Map::new_case_sensitive(variable)
            } else {
                Map::new(variable)
            }
        };
        let flag = |variable: RuleVariable| {
            let mut value = Single::new(variable);
            value.set("0");
            value
        };
        let text = |variable: RuleVariable, value: String| {
            let mut single = Single::new(variable);
            single.set(value);
            single
        };
        let mut unique_id = Single::new(RuleVariable::UniqueID);
        unique_id.set(id.into());

        let started = SystemTime::now();
        let epoch = started
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let at = LocalTime::from_unix(i64::try_from(epoch).unwrap_or(i64::MAX));

        let mut transaction = Box::new(TransactionInner {
            rule_engine: config.rule_engine,
            request_body_access: config.request_body_access,
            request_body_limit: config.request_body_limit,
            request_body_buffer: BodyBuffer::default(),
            force_request_body_variable: false,
            request_body_processor: None,
            response_body_access: config.response_body_access,
            response_body_limit: config.response_body_limit,
            response_body_buffer: BodyBuffer::default(),
            force_response_body_variable: false,
            response_body_processor: None,
            audit_engine: config.audit_engine,
            audit_log_parts: config.audit_log_parts.clone(),
            audit_logger: None,
            debug_logger: noop_logger(),
            debug_log_level: None,
            audit_log_callback: None,
            error_log: None,
            matched_rules: Vec::new(),
            engine_events: Vec::new(),
            engine_events_omitted: 0,
            started,
            config,
            rules,
            last_phase: None,
            audit_attempted: false,
            audit_error: None,
            uploads_closed: false,
            finalized: false,
            finalization_errors: Vec::new(),
            interruption: None,
            interruption_origin: Origin::default(),
            would_be_interruption: None,
            would_be_origin: Origin::default(),
            skip: 0,
            removed_rule_ids: BTreeSet::new(),
            removed_rule_id_ranges: Vec::new(),
            removed_rule_targets: BTreeMap::new(),
            applied_rule_removals: BTreeSet::new(),
            skip_after: None,
            allow: AllowType::Unset,
            unique_id,
            args_combined_size: 0,
            args_combined_size_value: flag(RuleVariable::ArgsCombinedSize),
            arguments_limit_reached: flag(RuleVariable::ArgumentsLimitReached),
            args: map(RuleVariable::Args),
            args_get: map(RuleVariable::ArgsGet),
            args_post: map(RuleVariable::ArgsPost),
            request_xml: map(RuleVariable::RequestXML),
            response_args: map(RuleVariable::ResponseArgs),
            response_xml: map(RuleVariable::ResponseXML),
            files: map(RuleVariable::Files),
            files_names: map(RuleVariable::FilesNames),
            files_sizes: map(RuleVariable::FilesSizes),
            audit_file_sizes: Vec::new(),
            files_tmp_names: map(RuleVariable::FilesTmpNames),
            uploaded_paths: Vec::new(),
            files_combined_size: flag(RuleVariable::FilesCombinedSize),
            multipart_name: map(RuleVariable::MultipartName),
            multipart_filename: map(RuleVariable::MultipartFilename),
            multipart_filename_charset: map(RuleVariable::MultipartFilenameCharset),
            multipart_filename_language: map(RuleVariable::MultipartFilenameLanguage),
            multipart_part_headers: map(RuleVariable::MultipartPartHeaders),
            multipart_strict_error: flag(RuleVariable::MultipartStrictError),
            multipart_duplicate_part_header: flag(RuleVariable::MultipartDuplicatePartHeader),
            multipart_invalid_quoting: flag(RuleVariable::MultipartInvalidQuoting),
            args_path: map(RuleVariable::ArgsPath),
            request_headers: map(RuleVariable::RequestHeaders),
            request_cookies: map(RuleVariable::RequestCookies),
            cookie_count: 0,
            unquoted_count: 0,
            response_headers: map(RuleVariable::ResponseHeaders),
            tx: map(RuleVariable::TX),
            env: map(RuleVariable::Env),
            matched_var: Single::new(RuleVariable::MatchedVar),
            matched_var_name: Single::new(RuleVariable::MatchedVarName),
            matched_vars: map(RuleVariable::MatchedVars),
            matched_vars_dirty: true,
            matched_vars_entry: None,
            dynamic_pm_matcher: Mutex::new(None),
            rule: map(RuleVariable::Rule),
            request_uri: Single::new(RuleVariable::RequestURI),
            computed: Box::new(ComputedVariables {
                request_uri_raw: Single::new(RuleVariable::RequestURIRaw),
                request_line: Single::new(RuleVariable::RequestLine),
                request_filename: Single::new(RuleVariable::RequestFilename),
                request_basename: Single::new(RuleVariable::RequestBasename),
                query_string: Single::new(RuleVariable::QueryString),
                urlencoded_error: flag(RuleVariable::UrlencodedError),
                full_request_length: flag(RuleVariable::FullRequestLength),
                multipart_data_after: flag(RuleVariable::MultipartDataAfter),
                duration: flag(RuleVariable::Duration),
                uri_parse_error: flag(RuleVariable::URIParseError),
                time: text(
                    RuleVariable::Time,
                    format!("{:02}:{:02}:{:02}", at.hour, at.minute, at.second),
                ),
                time_day: text(RuleVariable::TimeDay, at.day.to_string()),
                time_epoch: text(RuleVariable::TimeEpoch, epoch.to_string()),
                time_hour: text(RuleVariable::TimeHour, format!("{:02}", at.hour)),
                time_min: text(RuleVariable::TimeMin, format!("{:02}", at.minute)),
                time_mon: text(RuleVariable::TimeMon, at.month.to_string()),
                time_sec: text(RuleVariable::TimeSec, format!("{:02}", at.second)),
                time_wday: text(RuleVariable::TimeWday, at.weekday.to_string()),
                time_year: text(RuleVariable::TimeYear, at.year.to_string()),
                custom_body_processors: None,
                body_memory_budget: None,
                body_budget_stopped: [false; 2],
                response_arguments_dropped: false,
                rule_budget: RuleBudget::default(),
                unchecked_multipart_upload: false,
            }),
            request_method: Single::new(RuleVariable::RequestMethod),
            request_protocol: Single::new(RuleVariable::RequestProtocol),
            remote_addr: Single::new(RuleVariable::RemoteAddr),
            remote_port: Single::new(RuleVariable::RemotePort),
            server_addr: Single::new(RuleVariable::ServerAddr),
            server_port: Single::new(RuleVariable::ServerPort),
            server_name: Single::new(RuleVariable::ServerName),
            response_status: Single::new(RuleVariable::ResponseStatus),
            response_content_type: Single::new(RuleVariable::ResponseContentType),
            response_protocol: Single::new(RuleVariable::ResponseProtocol),
            request_body: Single::new(RuleVariable::RequestBody),
            request_body_length: flag(RuleVariable::RequestBodyLength),
            inbound_data_error: flag(RuleVariable::InboundDataError),
            reqbody_error: flag(RuleVariable::ReqbodyError),
            reqbody_error_msg: Single::new(RuleVariable::ReqbodyErrorMsg),
            reqbody_processor: Single::new(RuleVariable::ReqbodyProcessor),
            reqbody_processor_error: flag(RuleVariable::ReqbodyProcessorError),
            reqbody_processor_error_msg: Single::new(RuleVariable::ReqbodyProcessorErrorMsg),
            response_body: Single::new(RuleVariable::ResponseBody),
            response_content_length: Single::new(RuleVariable::ResponseContentLength),
            outbound_data_error: flag(RuleVariable::OutboundDataError),
            // Go leaves the response body parser error variables unset until an
            // error occurs (internal/corazawaf/waf.go:274-283).
            res_body_error: Single::new(RuleVariable::ResBodyError),
            res_body_error_msg: Single::new(RuleVariable::ResBodyErrorMsg),
            res_body_processor: Single::new(RuleVariable::ResBodyProcessor),
            res_body_processor_error: Single::new(RuleVariable::ResBodyProcessorError),
            res_body_processor_error_msg: Single::new(RuleVariable::ResBodyProcessorErrorMsg),
            highest_severity: {
                let mut value = Single::new(RuleVariable::HighestSeverity);
                value.set("255");
                value
            },
        });
        for key in TX_CAPTURE_KEYS {
            transaction.tx.set_index(key, 0, "");
        }
        Self {
            inner: Some(transaction),
            pool: None,
        }
    }

    /// Create a transaction, reusing a finished state from this WAF when available.
    pub(crate) fn with_pool(
        config: Arc<WafConfig>,
        rules: Arc<RuleGroup>,
        id: impl Into<String>,
        pool: Arc<TransactionPool>,
    ) -> Self {
        let id = id.into();
        if let Some(mut inner) = pool.take() {
            inner.begin_request(config, rules, id);
            return Self {
                inner: Some(inner),
                pool: Some(pool),
            };
        }

        let mut transaction = Self::with_rules(config, rules, id);
        transaction.pool = Some(pool);
        transaction
    }

    /// The transaction ID as text.
    pub fn id(&self) -> Cow<'_, str> {
        self.unique_id.get()
    }

    /// Attach the WAF's shared audit writer.
    pub(crate) fn set_audit_logger(&mut self, logger: Arc<AuditLogger>) {
        self.audit_logger = Some(logger);
    }

    /// Attach the WAF's shared debug sink.
    pub(crate) fn set_debug_logger(&mut self, logger: Arc<dyn DebugLogger>) {
        self.debug_logger = logger;
    }

    /// Apply a debug event only after checking both transaction and sink filters.
    pub(crate) fn debug_log<'a, const N: usize>(
        &'a self,
        level: DebugLevel,
        message: &'static str,
        fields: impl FnOnce() -> [DebugField<'a>; N],
    ) {
        self.debug_log_with(level, |logger| {
            let fields = fields();
            logger.log(
                level,
                &DebugEvent {
                    message,
                    fields: &fields,
                },
            );
        });
    }

    /// Apply an event with a dynamic number of fields, allocating only when enabled.
    pub(crate) fn debug_log_fields<'a>(
        &'a self,
        level: DebugLevel,
        message: &'static str,
        fields: impl FnOnce() -> Vec<DebugField<'a>>,
    ) {
        self.debug_log_with(level, |logger| {
            let fields = fields();
            logger.log(
                level,
                &DebugEvent {
                    message,
                    fields: &fields,
                },
            );
        });
    }

    /// Decide once whether an event is enabled, then format and emit it in `log`.
    pub(crate) fn debug_log_with(&self, level: DebugLevel, log: impl FnOnce(&dyn DebugLogger)) {
        if self.debug_level_enabled(level) {
            log(self.debug_logger.as_ref());
        }
    }

    /// Whether the transaction and its sink both accept `level`.
    pub(crate) fn debug_level_enabled(&self, level: DebugLevel) -> bool {
        self.debug_log_level.unwrap_or(self.config.debug_log_level) >= level.as_u8() && self.debug_logger.enabled(level)
    }

    /// Log a body processor failure without exposing its error text below Trace.
    pub(crate) fn log_body_processor_error(&self, request: bool, processor: &str, error: &str) {
        let message = if request {
            "Request body processor failed"
        } else {
            "Response body processor failed"
        };
        self.debug_log(DebugLevel::Error, message, || [DebugField::Text(processor)]);
        self.debug_log(DebugLevel::Trace, "Body processor failure detail", || {
            [DebugField::Text(error)]
        });
    }

    /// Attach the WAF's connector-owned audit callback.
    pub(crate) fn set_audit_log_callback(&mut self, callback: AuditLogCallback) {
        self.audit_log_callback = Some(callback);
    }

    /// Attach the connector's error-log callback for rule matches and engine stops.
    pub(crate) fn set_error_log(&mut self, log: ErrorLog) {
        self.error_log = Some(log);
    }

    /// Rules that matched during this transaction, in evaluation order.
    pub fn matched_rules(&self) -> &[MatchedRule] {
        &self.matched_rules
    }

    /// Engine-originated stops (body limits, buffer failures, upload ban, memory budget, refused host operator).
    ///
    /// Each has rule ID 0 and is recorded in `On` and `DetectionOnly`, not `Off`. At most 16 are kept; later
    /// ones are only counted in [`Transaction::engine_events_omitted`].
    pub fn engine_events(&self) -> &[MatchedRule] {
        &self.engine_events
    }

    /// Engine stops beyond the 16 kept in [`Transaction::engine_events`].
    pub fn engine_events_omitted(&self) -> usize {
        self.engine_events_omitted
    }

    /// Whether this transaction's WAF uses multiphase rule evaluation.
    pub(crate) fn multiphase_evaluation(&self) -> bool {
        self.config.multiphase_evaluation
    }

    /// Record a matched rule, notifying the connector and retaining it for audit output.
    pub(crate) fn record_match(
        &mut self,
        rule: RuleMetadata,
        phase: RulePhase,
        matches: Vec<MatchData>,
        disruptive_action: Option<&'static str>,
    ) {
        let matched = MatchedRule {
            rule,
            phase,
            matches,
            disruptive_action,
            // An action counts as enforced only if it can take effect: `interrupt` keeps the first interruption
            // and ignores the logging phase, so a disruptive rule after one, or in phase 5 at all, is logged as a
            // match, not as a denial.
            disruptive: disruptive_action.is_some_and(|name| name != "pass")
                && self.rule_engine == RuleEngineStatus::On
                && self.interruption.is_none()
                && self.last_phase != Some(RulePhase::Logging),
            client_ip: self.remote_addr.get().into_owned(),
            server_ip: self.server_addr.get().into_owned(),
            uri: self.request_uri.get().into_owned(),
            transaction_id: self.unique_id.get().into_owned(),
        };
        if self.computed.rule_budget.is_armed() && !self.charge_matched_rule(&matched) {
            // The evaluation was stopped, and the rule that was running records nothing.
            return;
        }
        if let Some(error_log) = self.error_log.as_ref().filter(|_| matched.rule.log) {
            error_log.write(&matched);
        }
        self.matched_rules.push(matched);
        self.computed.rule_budget.keep_pending();
    }

    /// A synthetic rule-ID-0 match for an engine event; `message` falls back to `state` when empty.
    fn engine_event(&self, state: &str, status: i32, message: &str, disruptive: bool) -> MatchedRule {
        let tag = format!("coraza-rs/engine/{state}");
        let mut rule = RuleMetadata::new();
        rule.severity = Some(RuleSeverity::Critical);
        rule.tags.push(tag.clone());
        // Native part K writes only the raw text, so it carries the tag and the message.
        rule.raw = if message.is_empty() {
            tag
        } else {
            format!("{tag}: {message}")
        };
        rule.log = true;
        rule.audit_log = true;
        rule.status = status;
        rule.phase = self.last_phase.unwrap_or(RulePhase::RequestBody);
        let mut matched = MatchData::new_empty();
        message.clone_into(&mut matched.message);
        if message.is_empty() {
            state.clone_into(&mut matched.message);
        }
        MatchedRule {
            phase: rule.phase,
            rule,
            matches: vec![matched],
            disruptive_action: Some("deny"),
            disruptive,
            client_ip: String::new(),
            server_ip: String::new(),
            uri: String::new(),
            transaction_id: self.unique_id.get().into_owned(),
        }
    }

    /// The only way the engine may interrupt on its own: it records an ID-0 engine event (at most 16 kept, the
    /// rest counted, none with the engine `Off`), then interrupts with `interruption_rule_id`, which a retained
    /// event names in its data, and sends the event to the error-log callback.
    #[cold]
    pub(crate) fn engine_stop(
        &mut self,
        interruption_rule_id: i32,
        state: &'static str,
        status: i32,
        message: &'static str,
    ) {
        // As `record_match` computes it for a rule.
        let disruptive = self.rule_engine == RuleEngineStatus::On
            && self.interruption.is_none()
            && self.last_phase != Some(RulePhase::Logging);
        let recorded = self.rule_engine != RuleEngineStatus::Off;
        let retained = recorded && self.engine_events.len() < MAX_ENGINE_EVENTS;
        if retained {
            let mut event = self.engine_event(state, status, message, disruptive);
            if interruption_rule_id != 0
                && let Some(first) = event.matches.first_mut()
            {
                first.data = format!("rule {interruption_rule_id}");
            }
            self.engine_events.push(event);
        } else if recorded {
            self.engine_events_omitted = self.engine_events_omitted.saturating_add(1);
        }
        self.interrupt_for(interruption_rule_id, Cause::Engine(state), status, message);
        if retained && let (Some(error_log), Some(event)) = (self.error_log.as_ref(), self.engine_events.last()) {
            error_log.write(event);
        }
    }

    /// Reserves what recording `matched` takes beyond its matches, which the rule charged as it found them: its
    /// slot in the list of matched rules, and what `matched_rules_memory_bytes` counts of the copies it holds.
    #[inline(never)]
    fn charge_matched_rule(&self, matched: &MatchedRule) -> bool {
        let growth = budget::push_growth(
            self.matched_rules.len(),
            self.matched_rules.capacity(),
            size_of::<MatchedRule>(),
        );
        // The rule charged a slot for each match it found, which does not cover the room a short list was made with.
        let list = allocation_bytes(matched.matches.capacity().saturating_mul(size_of::<MatchData>()))
            .saturating_sub(matched.matches.len().saturating_mul(MATCH_SLOT_BYTES));
        let held = [
            matched.client_ip.capacity(),
            matched.server_ip.capacity(),
            matched.uri.capacity(),
            matched.transaction_id.capacity(),
        ]
        .into_iter()
        .fold(
            matched.rule.allocated_bytes().saturating_add(list),
            |total, capacity| total.saturating_add(allocation_bytes(capacity)),
        );
        // The list that grows is held beside the one it replaces for the moment of the copy.
        if !self.computed.rule_budget.charge(growth.grown.saturating_add(held)) {
            return false;
        }
        self.computed.rule_budget.refund(growth.freed);
        true
    }

    /// Update the transaction's most severe matched rule.
    pub(crate) fn raise_highest_severity(&mut self, severity: RuleSeverity) {
        let highest = self.highest_severity.get().parse::<u8>().unwrap_or(u8::MAX);
        if severity.as_int() < highest {
            self.highest_severity.set(severity.as_int().to_string());
        }
    }

    /// Return the rule-engine mode currently applied to this transaction.
    pub fn rule_engine(&self) -> RuleEngineStatus {
        self.rule_engine
    }

    /// Whether this transaction currently inspects response bodies.
    pub fn response_body_access(&self) -> bool {
        self.response_body_access
    }

    /// Whether this transaction currently inspects request bodies.
    pub fn request_body_access(&self) -> bool {
        self.request_body_access
    }

    /// Return the request body limit currently applied to this transaction.
    pub fn request_body_limit(&self) -> i64 {
        self.request_body_limit
    }

    /// Return the response body limit currently applied to this transaction.
    pub fn response_body_limit(&self) -> i64 {
        self.response_body_limit
    }

    /// Return counters for the request body bytes this transaction received.
    ///
    /// [`Transaction::finish`] releases the request body buffer, so a call after it
    /// reports `retained` as zero and `spilled` as false while `supplied`, `inspected`
    /// and `truncated` keep the values recorded during the request body phase.
    pub fn request_body_stats(&self) -> BodyIngestionStats {
        self.request_body_buffer.stats()
    }

    /// Return counters for the response body bytes this transaction received.
    ///
    /// [`Transaction::finish`] releases the response body buffer, so a call after it
    /// reports `retained` as zero and `spilled` as false while `supplied`, `inspected`
    /// and `truncated` keep the values recorded during the response body phase.
    pub fn response_body_stats(&self) -> BodyIngestionStats {
        self.response_body_buffer.stats()
    }

    /// Estimate dynamic memory retained for request and response body data.
    ///
    /// This includes body buffers, raw body variables, parsed body collections,
    /// cached dynamic `@pm` matchers, match data, and engine events. Collection backing capacities are
    /// counted, so this is a conservative estimate for connector retained-body budgets.
    pub fn body_memory_bytes(&self) -> usize {
        let dynamic_pm_bytes = self
            .dynamic_pm_matcher
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map_or(0, DynamicPmMatcher::retained_memory_bytes);
        [
            self.processor_memory_bytes(),
            self.tx.allocated_bytes(),
            self.env.allocated_bytes(),
            self.matched_vars.allocated_bytes(),
            self.matched_var.allocated_bytes(),
            self.matched_var_name.allocated_bytes(),
            self.args_path.allocated_bytes(),
            self.request_body.allocated_bytes(),
            self.response_body.allocated_bytes(),
            self.request_body_buffer.allocated_bytes(),
            self.response_body_buffer.allocated_bytes(),
            dynamic_pm_bytes,
            Self::matched_rules_memory_bytes(&self.matched_rules),
            Self::matched_rules_memory_bytes(&self.engine_events),
        ]
        .into_iter()
        .fold(0_usize, usize::saturating_add)
    }

    /// What the body processors fill, in the units of [`Transaction::body_memory_bytes`]: the parsed collections, the
    /// paths of the temporary uploads, and the messages of their errors, which a body can make as long as the name or
    /// value that is quoted in them and which are kept for as long as the transaction is. The copies of a body, the
    /// buffers, `TX` and what rules keep are not part of it.
    fn processor_memory_bytes(&self) -> usize {
        let maps = [
            &self.args,
            &self.args_post,
            &self.request_xml,
            &self.response_args,
            &self.response_xml,
            &self.files,
            &self.files_names,
            &self.files_sizes,
            &self.files_tmp_names,
            &self.multipart_name,
            &self.multipart_filename,
            &self.multipart_filename_charset,
            &self.multipart_filename_language,
            &self.multipart_part_headers,
        ];
        let errors = [
            &self.reqbody_error_msg,
            &self.reqbody_processor_error_msg,
            &self.res_body_error_msg,
            &self.res_body_processor_error_msg,
        ];
        maps.into_iter()
            .map(Map::allocated_bytes)
            .chain(errors.into_iter().map(Single::allocated_bytes))
            .chain([
                self.uploaded_paths_bytes(),
                allocation_bytes(
                    self.audit_file_sizes
                        .capacity()
                        .saturating_mul(size_of::<(usize, u64)>()),
                ),
            ])
            .fold(0_usize, usize::saturating_add)
    }

    /// The bytes of the paths of the temporary uploads kept for cleanup: the list that holds them and each path's own
    /// buffer.
    fn uploaded_paths_bytes(&self) -> usize {
        self.uploaded_paths.iter().fold(
            allocation_bytes(self.uploaded_paths.capacity().saturating_mul(size_of::<PathBuf>())),
            |total, path| total.saturating_add(allocation_bytes(path.capacity())),
        )
    }

    /// Limit what the body processors may retain for one body, in the units [`Transaction::body_memory_bytes`]
    /// counts, or remove the limit with `None`, which is the default.
    ///
    /// Without a budget the built-in processors refuse what Go Coraza refuses (the JSON flattener's raw limit of
    /// eight times the body, the argument limit, the multipart part and header limits), which a host with a fixed
    /// memory ceiling may not be able to afford: what a body makes them hold beyond the body is many times its size.
    /// The XML processor also refuses what Go accepts: references to undeclared entities, DOCTYPEs with more than
    /// their name and comments, other directives, illegal characters in comments and instructions, and a body that
    /// ends inside a token a body limit did not cut; and it stops at the argument limit where Go has none (see the
    /// crate README's behavior changes).
    ///
    /// With a budget set the XML, JSON, URL-encoded and multipart processors charge,
    /// before allocating it, everything a body makes them hold: the parsed values with the entries that keep them,
    /// and the scratch they parse in. When a body would take them past the budget they stop and keep what they accepted
    /// until then, and report it the way any body processor error is reported: `REQBODY_ERROR`,
    /// `REQBODY_PROCESSOR_ERROR` and its message (`RES_BODY_*` for a response) are set, and the transaction is
    /// not interrupted, so a rule such as 200002 decides what happens. The budget applies to each call of
    /// [`Transaction::process_request_body`] and [`Transaction::process_response_body`] made after it is set, and
    /// is a limit on that call's output alone: set it to what the host can still spare beyond what the
    /// transaction already holds, and read [`Transaction::body_memory_bytes`] afterwards for what it does
    /// hold. Custom body processors are not limited by it: they have the byte budget of the body limit, and no
    /// parse stop or 65,536-byte reserve applies to them. What one publishes is taken from the budget before the rules
    /// of the phase draw on it, so output near or above the budget leaves the rules nothing, and the first charge
    /// of a rule stops rule evaluation with the 503 described below.
    ///
    /// The rules of the body phase draw on what is left of the budget once the body is parsed. Rule evaluation
    /// retains what it matches: each match keeps the value it matched, its expanded `msg` and `logdata`, and an
    /// entry in `MATCHED_VARS`, and `setvar`, `setenv` and `capture` write into `TX` and `ENV`, and an operator
    /// that writes path arguments into `ARGS_PATH` and `ARGS`. With a budget set these are charged before they are
    /// allocated, the matches of a rule that is recorded, the entries of `TX` and `ENV`, the path arguments, and the
    /// buffers of `MATCHED_VAR` and `MATCHED_VAR_NAME` until the transaction ends, the rest until the rule or the next
    /// one is done. The list of the values a rule selects is
    /// charged before each growth of the list, so a collection of any number of values cannot make one larger than
    /// the budget has left, and the list holds references to the collection's own values and names, with none copied.
    /// A charge that does not fit ends rule evaluation for the transaction, including the phase 5
    /// logging rules: the transaction is interrupted with status 503 and the message `rule evaluation memory budget
    /// exhausted` (in `DetectionOnly` that is the recorded would-be interruption, unless an earlier rule recorded
    /// one), no rule of any later phase runs, nothing is charged or evaluated after it (the actions of the rule that
    /// was running that come after the charge, a `ctl` among them, do not run), the rule that was running
    /// records nothing and denies nothing, and [`Transaction::rule_evaluation_stopped_by_memory_budget`] reports it.
    /// That flag is the signal in every engine mode; the returned interruption follows the engine mode, so under
    /// `DetectionOnly`, or when a rule switched the engine `Off` before the refused charge, none is returned (no
    /// further rule runs either). The Envoy connector refuses from the flag in every mode.
    /// The request is refused already, and a rule that ran after the stop would allocate with the budget spent. The
    /// audit entry is written when the transaction finishes if the audit configuration selects it (`SecAuditEngine`,
    /// and for `RelevantOnly` the relevance of the status of the interruption or would-be interruption the transaction
    /// holds: the 503, unless an earlier rule recorded one, as a would-be 403 in `DetectionOnly` stays 403, or the
    /// response status when none was recorded, because the engine was switched `Off`), judged without the phase 5
    /// rules, which did not run. It carries the rules recorded before the stop, the `RuleEvaluationMemoryBudget` engine
    /// event and, as for any interruption, rule id 0 for this one. A parse that the budget stopped leaves the rules
    /// 65,536 bytes at least, so that the rule that denies on the body error can record its match and answer. What a
    /// rule needs for one value while it evaluates it is not charged: it is gone when the value is done, and bounded by
    /// the policy and the largest value, never by the number of values or rules. A rule on names first evaluates the
    /// short ones together, in a copy made only if the budget has room for it. A `capture` rule takes up to
    /// `G + min(G, 10)` copies of the value, one per group of its pattern (`G` counts the whole match) and the first
    /// ten again in the operator's outputs; a `multiMatch` rule one per transformation that changes the value. `setvar`
    /// expands its key and value and `setenv` expands its value before checking the write budget, even if the write is
    /// refused. Each field's temporary size depends on its expanded length: repeated references append the same value
    /// once per reference.
    /// `msg` and `logdata` are cut before they are copied (a value that is not UTF-8 is converted only as far as
    /// the cut, three source bytes past it at most; its temporary text can be up to three times that prefix, then is
    /// cut and freed). Nothing is charged without a budget, and the scores a rule sets below the budget are the same
    /// as without one.
    ///
    /// The `msg` and `logdata` a match and `RULE:msg` and `RULE:logdata` keep are cut to 4096 bytes, with or without
    /// a budget (see the crate's behaviour changes). A rule that compares with or copies `%{RULE.msg}` or
    /// `%{RULE.logdata}` sees the cut text, so its verdict can differ from Go's for a longer one; CRS has no such rule.
    ///
    /// It never loosens the processors' own limits: the stricter applies.
    pub fn set_body_memory_budget(&mut self, bytes: Option<usize>) {
        self.computed.body_memory_budget = bytes;
    }

    /// Whether the request body processor stopped before the end of the body because it would have gone past the
    /// budget set by [`Transaction::set_body_memory_budget`]. The body was inspected only as far as it got, which a
    /// host that reports whether it saw the whole body must not call complete.
    pub fn request_body_stopped_by_memory_budget(&self) -> bool {
        self.computed.body_budget_stopped[0]
    }

    /// [`Transaction::request_body_stopped_by_memory_budget`] for the response body.
    pub fn response_body_stopped_by_memory_budget(&self) -> bool {
        self.computed.body_budget_stopped[1]
    }

    /// Whether rule evaluation stopped because what the rules of a body phase would retain does not fit what is left
    /// of the budget set by [`Transaction::set_body_memory_budget`]. It is set in every engine mode, whereas the
    /// returned interruption follows the engine mode (see there: none under `DetectionOnly`, or after a rule
    /// switched the engine `Off` before the refused charge); a host that lets a transaction through must not let
    /// this one through, since no rule after the stop was evaluated, those of the logging phase included.
    pub fn rule_evaluation_stopped_by_memory_budget(&self) -> bool {
        self.computed.rule_budget.is_stopped()
    }

    /// What the processors hold before a body phase, to take from the budget what they added: nothing is read
    /// without a budget.
    fn processor_memory_before_body(&self) -> usize {
        if self.computed.body_memory_budget.is_some() {
            self.processor_memory_bytes()
        } else {
            0
        }
    }

    /// Puts what the budget has left once the body is parsed in force for the rules of the phase: the budget, less
    /// what the processors added to what `held_before` was. A parse that the budget stopped leaves the rules at
    /// least [`RULE_RESERVE_AFTER_STOP_BYTES`], so that the rule that denies on the body error can record its match
    /// and answer, as the baseline's rule 200002 does; a host that refuses the stop itself does not rely on it.
    fn arm_rule_budget(&mut self, held_before: usize, request: bool) {
        if let Some(budget) = self.computed.body_memory_budget {
            let parsed = self.processor_memory_bytes().saturating_sub(held_before);
            let left = budget.saturating_sub(parsed);
            let stopped = self
                .computed
                .body_budget_stopped
                .get(usize::from(!request))
                .copied()
                .unwrap_or_default();
            // The table of `MATCHED_VARS` is there already: the entries a rule adds are charged, and given back when
            // the next rule clears them, but the table they were in is not.
            let table = map_capacity_bytes(self.matched_vars.key_table_capacity());
            self.computed.rule_budget.arm(
                if stopped {
                    left.max(RULE_RESERVE_AFTER_STOP_BYTES)
                } else {
                    left
                },
                table,
            );
        }
    }

    /// Whether rule evaluation has to stop: a charge did not fit.
    pub(crate) fn rule_memory_stopped(&self) -> bool {
        self.computed.rule_budget.is_stopped()
    }

    /// Whether a budget is in force for the rules being evaluated: what a charge would cost need not be worked out
    /// without one.
    pub(crate) fn rule_budget_is_armed(&self) -> bool {
        self.computed.rule_budget.is_armed()
    }

    /// Reserves `bytes` for the matches of the rule being evaluated, which stay charged if it is recorded.
    pub(crate) fn charge_rule_matches(&self, bytes: usize) -> bool {
        self.computed.rule_budget.charge_pending(bytes)
    }

    /// Reserves `bytes` for a copy or a list that is gone when the rule being evaluated is done.
    pub(crate) fn charge_rule_scratch(&self, bytes: usize) -> bool {
        self.computed.rule_budget.charge_scratch(bytes)
    }

    /// Whether `bytes` are left for a copy that is gone before the next charge, see [`RuleBudget::fits`].
    pub(crate) fn rule_memory_fits(&self, bytes: usize) -> bool {
        self.computed.rule_budget.fits(bytes)
    }

    /// Gives back what was charged for a match the rule being evaluated dropped.
    pub(crate) fn release_rule_matches(&self, bytes: usize) {
        self.computed.rule_budget.release_pending(bytes);
    }

    /// Gives back what was charged for a copy the rule being evaluated dropped before it was done.
    pub(crate) fn release_rule_scratch(&self, bytes: usize) {
        self.computed.rule_budget.release_scratch(bytes);
    }

    /// A rule is done: what it held that is not kept is given back.
    pub(crate) fn end_rule_memory(&self) {
        self.computed.rule_budget.end_rule();
    }

    /// Ends the phase when a charge did not fit: the transaction is interrupted, and `true` is returned.
    fn interrupt_for_rule_memory(&mut self) -> bool {
        let stopped = self.computed.rule_budget.is_stopped();
        if stopped {
            self.engine_stop(
                0,
                "RuleEvaluationMemoryBudget",
                503,
                "rule evaluation memory budget exhausted",
            );
        }
        stopped
    }

    /// Records a stop for the memory budget when `budget_stopped` says so: an error's text can quote the body.
    pub(crate) fn note_budget_stop(&mut self, request: bool, budget_stopped: bool) {
        if budget_stopped && let Some(stopped) = self.computed.body_budget_stopped.get_mut(usize::from(!request)) {
            *stopped = true;
        }
    }

    /// Where the selected request body processor keeps a copy of the body beside the buffer the engine retains, so
    /// that a host can set that memory aside for the copy: the raw body variable of a raw or URL-encoded body, or
    /// the JSON text a parsed JSON body is kept as. Custom processors, which have their own budget, do not.
    pub fn request_body_copy(&self) -> BodyCopy {
        match self.request_body_processor {
            Some(BodyProcessor::Raw | BodyProcessor::UrlEncoded) => BodyCopy::BeforeParsing,
            Some(BodyProcessor::Json) => BodyCopy::AfterParsing,
            // Forcing the body variable selects URL-encoded parsing when no processor was chosen.
            None if self.force_request_body_variable && self.reqbody_processor.get_bytes().is_empty() => {
                BodyCopy::BeforeParsing
            },
            Some(BodyProcessor::Xml | BodyProcessor::Multipart) | None => BodyCopy::None,
        }
    }

    /// [`Transaction::request_body_copy`] for the response body: JSON is kept as text after it is parsed, and any
    /// other body is stored whole in `RESPONSE_BODY`.
    pub fn response_body_copy(&self) -> BodyCopy {
        if self
            .computed
            .custom_body_processors
            .as_ref()
            .is_some_and(|processors| processors.response.is_some())
        {
            return BodyCopy::None;
        }
        match self.response_body_processor {
            Some(BodyProcessor::Json) => BodyCopy::AfterParsing,
            _ => BodyCopy::BeforeParsing,
        }
    }

    /// The limit set by [`Transaction::set_body_memory_budget`], if any.
    pub fn body_memory_budget(&self) -> Option<usize> {
        self.computed.body_memory_budget
    }

    /// The budget as the body processors charge it.
    pub(crate) fn memory_budget(&self) -> MemoryBudget {
        MemoryBudget::new(self.computed.body_memory_budget)
    }

    /// Estimate backing storage copied into matched-rule results.
    fn matched_rules_memory_bytes(rules: &Vec<MatchedRule>) -> usize {
        rules.iter().fold(
            allocation_bytes(rules.capacity().saturating_mul(size_of::<MatchedRule>())),
            |total, rule| {
                let mut previous: Option<&Arc<str>> = None;
                let strings = [
                    rule.rule.allocated_bytes(),
                    allocation_bytes(rule.client_ip.capacity()),
                    allocation_bytes(rule.server_ip.capacity()),
                    allocation_bytes(rule.uri.capacity()),
                    allocation_bytes(rule.transaction_id.capacity()),
                    rule.matches.iter().fold(0_usize, |size, matched| {
                        let shared = previous.filter(|previous| Arc::ptr_eq(previous, &matched.key));
                        previous = Some(&matched.key);
                        size.saturating_add(match_key_bytes(shared, &matched.key))
                            .saturating_add(allocation_bytes(matched.value.capacity()))
                            .saturating_add(allocation_bytes(matched.message.capacity()))
                            .saturating_add(allocation_bytes(matched.data.capacity()))
                    }),
                ]
                .into_iter()
                .fold(0_usize, usize::saturating_add);
                total.saturating_add(strings).saturating_add(allocation_bytes(
                    rule.matches.capacity().saturating_mul(size_of::<MatchData>()),
                ))
            },
        )
    }

    /// Return the request body spill file path, if the body spilled, for cleanup tests.
    #[cfg(test)]
    fn request_body_spill_path(&self) -> Option<&std::path::Path> {
        self.request_body_buffer.spill_path()
    }

    /// Evaluate request-header rules once using the values already stored on this
    /// transaction. Returns the disruptive interruption, if any.
    pub fn process_request_headers(&mut self) -> Option<Interruption> {
        if self.begin_phase(RulePhase::RequestHeaders) {
            self.run_phase(RulePhase::RequestHeaders);
        }
        self.interruption.clone()
    }

    /// Begin a phase once and only after its required predecessor.
    fn begin_phase(&mut self, phase: RulePhase) -> bool {
        if self.rule_engine == RuleEngineStatus::Off || self.interruption.is_some() {
            return false;
        }
        let in_order = match phase {
            RulePhase::RequestBody => self.last_phase == Some(RulePhase::RequestHeaders),
            RulePhase::ResponseBody => self.last_phase == Some(RulePhase::ResponseHeaders),
            _ => self.last_phase.is_none_or(|last| last < phase),
        };
        if in_order {
            self.last_phase = Some(phase);
        }
        in_order
    }

    /// Return the interruption applied by a matching disruptive action.
    pub fn interruption(&self) -> Option<&Interruption> {
        self.interruption.as_ref()
    }

    /// Return the first interruption that would have applied in detection-only mode.
    pub fn would_be_interruption(&self) -> Option<&Interruption> {
        self.would_be_interruption.as_ref()
    }

    /// Return the last phase evaluated by this transaction.
    pub fn last_phase(&self) -> Option<RulePhase> {
        self.last_phase
    }

    /// Evaluate response-header rules once after all response headers are stored.
    pub fn process_response_headers(&mut self, status_code: u16, protocol: &str) -> Option<Interruption> {
        if !self.begin_phase(RulePhase::ResponseHeaders) {
            return self.interruption.clone();
        }
        self.response_status.set(status_code.to_string());
        self.response_protocol.set(protocol);
        self.run_phase(RulePhase::ResponseHeaders);
        self.interruption.clone()
    }

    /// Run the terminal logging phase, temporary upload cleanup and body buffer release
    /// once, returning the stored terminal outcome.
    ///
    /// The transaction writes at most one audit entry, and only when one is due, so a
    /// `finish` with nothing to write activates no sink. The audit write is attempted
    /// **at most once by the transaction**: the first audit failure is stored and
    /// returned by this and every later call and is never retried here. The syslog
    /// writer inside the sink still reconnects and re-sends one frame after a write
    /// failure, so that sink may see an entry twice. Temporary upload files are removed
    /// in the same call, unless [`WafConfig::upload_keep_files`] keeps them; Go Coraza
    /// calls `Close` once, so every removal failure is stored and reported here rather
    /// than retried.
    ///
    /// Like Go's `Close` (`internal/corazawaf/transaction.go:1739-1745`, v3.8.1), the
    /// first call also resets the request body buffer and then the response body buffer,
    /// releasing either spill file. A reset zeroes `retained` and clears `spilled` in
    /// [`Transaction::request_body_stats`] and [`Transaction::response_body_stats`];
    /// `supplied`, `inspected` and `truncated` survive so the counters still describe the
    /// body the transaction saw.
    ///
    /// [`WafConfig::upload_keep_files`]: crate::config::WafConfig::upload_keep_files
    ///
    /// # Errors
    ///
    /// Returns the stored audit write failure, or a combined finalization failure. Every
    /// finalization failure is kept, in the order it happened: an I/O failure while
    /// processing the response body, each temporary upload removal failure, the request
    /// body buffer reset, then the response body buffer reset. The combined message names
    /// each failure and starts with `transaction close failed:`, as in Go. An audit failure
    /// takes precedence when both are stored; [`Transaction::finalization_error`] still
    /// reports the stored finalization failure in that case.
    pub fn finish(&mut self) -> std::io::Result<()> {
        if !self.audit_attempted {
            self.audit_attempted = true;
            if let Err(error) = self.write_audit_log() {
                self.audit_error = Some(Failure::new(&error));
            }
        }
        if !self.finalized {
            self.finalized = true;
            // Go's `Transaction.Close` removes temporary uploads and resets the request
            // and response body buffers in this order, joining every failure
            // (`internal/corazawaf/transaction.go:1712-1745`, v3.8.1).
            if let Err(error) = self.close_uploads_once() {
                self.finalization_errors.push(Failure::new(&error));
            }
            for (step, error) in [
                ("resetting request body buffer", self.request_body_buffer.reset()),
                ("resetting response body buffer", self.response_body_buffer.reset()),
            ] {
                if let Err(error) = error {
                    self.finalization_errors.push(Failure::new(&std::io::Error::new(
                        error.kind(),
                        format!("{step}: {error}"),
                    )));
                }
            }
            self.log_finalization();
        }
        if let Some(error) = self.audit_error.as_ref() {
            return Err(error.to_error());
        }
        self.finalization_failure().map_or(Ok(()), Err)
    }

    /// The combined finalization failure, or `None` when every step succeeded.
    fn finalization_failure(&self) -> Option<std::io::Error> {
        if self.finalization_errors.is_empty() {
            return None;
        }
        let messages = self
            .finalization_errors
            .iter()
            .map(|failure| failure.to_error().to_string())
            .collect::<Vec<_>>()
            .join("\n");
        Some(std::io::Error::other(format!("transaction close failed: {messages}")))
    }

    /// Log finalization and expose failure details only at Trace level.
    fn log_finalization(&self) {
        self.debug_log(DebugLevel::Debug, "Transaction finalized", || []);
        if !self.finalization_errors.is_empty() {
            self.debug_log(DebugLevel::Error, "Transaction finalization failed", || []);
            self.debug_log_with(DebugLevel::Trace, |logger| {
                let details = self
                    .finalization_errors
                    .iter()
                    .map(|failure| failure.to_error().to_string())
                    .collect::<Vec<_>>()
                    .join("; ");
                logger.log(
                    DebugLevel::Trace,
                    &DebugEvent {
                        message: "Finalization failure detail",
                        fields: &[DebugField::Text(&details)],
                    },
                );
            });
        }
    }

    /// Return the combined finalization failure stored by [`Transaction::finish`], if any.
    ///
    /// [`Transaction::finish`] reports a stored audit write failure in preference to this
    /// one when both happened, so this accessor is how the finalization failure stays
    /// observable. Every removal and reset failure is included, in the order it happened.
    pub fn finalization_error(&self) -> Option<std::io::Error> {
        self.finalization_failure()
    }

    /// Run logging rules and write this transaction's audit entry at most once.
    ///
    /// Alias for [`Transaction::finish`], kept for callers that only need the logging
    /// outcome. A failed audit write or finalization step is stored and not retried by
    /// the transaction; the syslog writer may still reconnect and re-send one frame.
    ///
    /// # Errors
    ///
    /// Returns the stored audit write failure, or the combined finalization failure.
    pub fn process_logging(&mut self) -> std::io::Result<()> {
        self.finish()
    }

    /// Evaluate logging rules once and write the audit entry when one is due.
    fn write_audit_log(&mut self) -> std::io::Result<()> {
        if self.last_phase != Some(RulePhase::Logging) {
            self.last_phase = Some(RulePhase::Logging);
            if self.rule_engine != RuleEngineStatus::Off {
                self.run_phase(RulePhase::Logging);
            }
        }

        let Some(logger) = self.audit_logger.clone() else {
            return Ok(());
        };
        let should_log = match self.audit_engine {
            AuditEngineStatus::Off => false,
            AuditEngineStatus::On => true,
            AuditEngineStatus::RelevantOnly => {
                let status = self
                    .interruption
                    .as_ref()
                    .or(self.would_be_interruption.as_ref())
                    .map_or_else(
                        || self.response_status.get().into_owned(),
                        |value| value.status.to_string(),
                    );
                let audited = self
                    .matched_rules
                    .iter()
                    .chain(&self.engine_events)
                    .any(|matched| matched.rule.audit_log);
                logger.is_relevant(audited, &status)
            },
        };
        if should_log {
            self.debug_log(DebugLevel::Debug, "Transaction marked for audit logging", || []);
            let entry = self.audit_log_checked();
            if let Some(callback) = &self.audit_log_callback {
                callback.write(&entry);
            }
            if let Err(error) = logger.write(&entry) {
                self.debug_log(DebugLevel::Error, "Failed to write audit log", || []);
                self.debug_log_with(DebugLevel::Trace, |logger| {
                    let details = error.to_string();
                    logger.log(
                        DebugLevel::Trace,
                        &DebugEvent {
                            message: "Audit log failure detail",
                            fields: &[DebugField::Text(&details)],
                        },
                    );
                });
                return Err(error);
            }
            self.debug_log(DebugLevel::Info, "Audit log entry written", || []);
        }
        Ok(())
    }

    /// Remove temporary upload files once, reporting every removal failure.
    ///
    /// Go Coraza calls `Close` once, so cleanup is not retried on a later `finish`.
    fn close_uploads_once(&mut self) -> std::io::Result<()> {
        if self.uploads_closed {
            return Ok(());
        }
        self.uploads_closed = true;
        self.close_uploads()
    }

    /// Remove temporary upload files unless the configured retention policy keeps them.
    ///
    /// Go Coraza keeps them with `On`, or with `RelevantOnly` when a matched rule has the
    /// `log` action enabled, excluding `nolog`
    /// (`internal/corazawaf/transaction.go:1712-1730`, v3.8.1). Like Go's joined `Close`
    /// errors, every removal failure is kept in upload order
    /// (`internal/corazawaf/transaction.go:1731-1745`).
    fn close_uploads(&mut self) -> std::io::Result<()> {
        let keep = match self.config.upload_keep_files {
            UploadKeepFiles::Off => false,
            UploadKeepFiles::On => true,
            UploadKeepFiles::RelevantOnly => self.matched_rules.iter().any(|matched| matched.rule.log),
        };
        if keep {
            return Ok(());
        }
        let mut messages = Vec::new();
        for path in std::mem::take(&mut self.uploaded_paths) {
            if let Err(error) = std::fs::remove_file(&path) {
                messages.push(format!("removing temporary file {}: {error}", path.display()));
            }
        }
        if messages.is_empty() {
            Ok(())
        } else {
            Err(std::io::Error::other(messages.join("\n")))
        }
    }

    /// Build this transaction's audit entry using the current audit parts.
    ///
    /// The body parts are read from the retained buffers, so call this before
    /// [`Transaction::finish`] resets them; `finish` itself reads them before resetting.
    pub fn audit_log(&self) -> AuditLog {
        let has = |part| self.audit_log_parts.contains(&part);
        // Go reads the retained body here, at log time, rather than when it was
        // ingested, so a phase 2/4/5 `ctl:auditLogParts=+C` still captures it
        // (`internal/corazawaf/transaction.go:1584-1592`, v3.8.1). This accessor is
        // best-effort; the write path uses `audit_log_checked` to report a spill failure.
        let request_body =
            has(AuditLogPart::RequestBody).then(|| self.request_body_buffer.retained().unwrap_or(Cow::Borrowed(&[])));
        let response_body = has(AuditLogPart::IntermediaryResponseBody)
            .then(|| self.response_body_buffer.retained().unwrap_or(Cow::Borrowed(&[])));
        self.audit_log_with(request_body.as_deref(), response_body.as_deref())
    }

    /// Build the audit entry for the write path, recording a spill read failure.
    ///
    /// `audit_log` is best-effort because it cannot mutate the transaction; `finish`
    /// uses this so a disappeared spill file is reported by `finish` instead of silently
    /// producing an entry with an empty body.
    fn audit_log_checked(&mut self) -> AuditLog {
        let has_request_body = self.audit_log_parts.contains(&AuditLogPart::RequestBody);
        let has_response_body = self.audit_log_parts.contains(&AuditLogPart::IntermediaryResponseBody);
        let request_body = if has_request_body {
            match self.request_body_buffer.retained() {
                Ok(body) => Some(body.into_owned()),
                Err(error) => {
                    self.finalization_errors.push(Failure::new(&error));
                    None
                },
            }
        } else {
            None
        };
        let response_body = if has_response_body {
            match self.response_body_buffer.retained() {
                Ok(body) => Some(body.into_owned()),
                Err(error) => {
                    self.finalization_errors.push(Failure::new(&error));
                    None
                },
            }
        } else {
            None
        };
        self.audit_log_with(request_body.as_deref(), response_body.as_deref())
    }

    /// Build the audit entry from bodies already read, or `None` when the part is off.
    #[expect(
        clippy::too_many_lines,
        reason = "builds the typed record from all selected transaction fields"
    )]
    fn audit_log_with(&self, request_body: Option<&[u8]>, response_body: Option<&[u8]>) -> AuditLog {
        let elapsed = self.started.duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
        let at = LocalTime::from_unix(i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX));
        let has = |part| self.audit_log_parts.contains(&part);
        let highest_severity = self.highest_severity.get().into_owned();
        let highest_severity = if highest_severity == "255" {
            String::new()
        } else {
            highest_severity
        };
        // A logging-phase interruption came after the response was released and was never enforced.
        let before_logging = |origin: Origin| origin.phase != Some(RulePhase::Logging);
        let enforced = self
            .interruption
            .as_ref()
            .filter(|_| before_logging(self.interruption_origin));
        let would_be = self
            .would_be_interruption
            .as_ref()
            .filter(|_| before_logging(self.would_be_origin));
        // A block wins over a "would block", whichever came first.
        let decided = match (enforced, would_be) {
            (Some(stop), _) => Some((
                AuditOutcome::Blocked,
                RuleEngineStatus::On,
                stop,
                self.interruption_origin,
            )),
            (None, Some(stop)) => Some((
                AuditOutcome::WouldBlock,
                RuleEngineStatus::DetectionOnly,
                stop,
                self.would_be_origin,
            )),
            (None, None) => None,
        };
        let mut transaction = AuditTransaction {
            timestamp: format!(
                "{:04}/{:02}/{:02} {:02}:{:02}:{:02}",
                at.year, at.month, at.day, at.hour, at.minute, at.second
            ),
            unix_timestamp: i64::try_from(elapsed.as_nanos()).unwrap_or(i64::MAX),
            id: self.unique_id.get().into_owned(),
            client_ip: self.remote_addr.get().into_owned(),
            client_port: self.remote_port.get().parse().unwrap_or(0),
            host_ip: self.server_addr.get().into_owned(),
            host_port: self.server_port.get().parse().unwrap_or(0),
            server_id: self.server_name.get().into_owned(),
            request: AuditRequest {
                method: self.request_method.get().into_owned(),
                protocol: self.request_protocol.get().into_owned(),
                // The target as sent, as Go 3.9.0 records it. `set_request_uri` alone leaves it empty.
                uri: {
                    let raw = self.computed.request_uri_raw.get();
                    if raw.is_empty() { self.request_uri.get() } else { raw }.into_owned()
                },
                http_version: self.request_protocol.get().into_owned(),
                length: i32::try_from(request_body.map_or(0, <[u8]>::len)).unwrap_or(i32::MAX),
                args: self
                    .args
                    .iter()
                    .map(|(key, value)| (key.to_owned(), text_of(value).into_owned()))
                    .collect(),
                ..AuditRequest::default()
            },
            highest_severity,
            is_interrupted: enforced.is_some(),
            interruption_rule_id: enforced.map(|interruption| interruption.rule_id),
            ..AuditTransaction::default()
        };

        if has(AuditLogPart::RequestHeaders) {
            transaction.request.headers = Some(self.request_headers.entries());
        }
        if let Some(body) = request_body {
            transaction.request.body = text_of(body).into_owned();
        }
        if has(AuditLogPart::UploadedFiles) {
            // `FILES` is read field by field: the stable sort puts the sizes, which are in body order, in step with it.
            let mut sizes = self.audit_file_sizes.clone();
            sizes.sort_by_key(|&(field, _)| field);
            transaction.request.files = Some(
                self.files
                    .iter()
                    .enumerate()
                    .map(|(index, (_, filename))| {
                        let name = text_of(filename).into_owned();
                        AuditFile {
                            size: sizes
                                .get(index)
                                .and_then(|&(_, size)| i64::try_from(size).ok())
                                .unwrap_or(0),
                            mime: mime_type_of(&name).to_owned(),
                            name,
                        }
                    })
                    .collect(),
            );
        }
        if has(AuditLogPart::IntermediaryResponseBody) || has(AuditLogPart::ResponseHeaders) {
            let mut response = AuditResponse {
                protocol: self.response_protocol.get().into_owned(),
                ..AuditResponse::default()
            };
            // Part E is the only response-body part: Go leaves part G empty
            // (`internal/auditlog/formats.go:160-171`, v3.8.1).
            if let Some(body) = response_body {
                response.body = text_of(body).into_owned();
            }
            if has(AuditLogPart::ResponseHeaders) {
                response.status = self.response_status.get().parse().unwrap_or(0);
                response.headers = Some(self.response_headers.entries());
            }
            transaction.response = Some(response);
        }
        let trailer = has(AuditLogPart::Trailer);
        if trailer {
            let elapsed_ns = SystemTime::now()
                .duration_since(self.started)
                .map_or(0, |duration| duration.as_nanos());
            transaction.producer = Some(AuditProducer {
                rule_engine: self.rule_engine.as_str().to_owned(),
                stopwatch: format!(
                    "{} {elapsed_ns}; combined=0, p1=0, p2=0, p3=0, p4=0, p5=0",
                    transaction.unix_timestamp
                ),
                rulesets: self.config.component_names.clone(),
                ..AuditProducer::default()
            });
        }

        let omitted = (self.engine_events_omitted > 0).then(|| MatchedRule {
            disruptive_action: None,
            ..self.engine_event(
                "EventsOmitted",
                0,
                &format!("{} additional engine stop events omitted", self.engine_events_omitted),
                false,
            )
        });
        let audited = self
            .matched_rules
            .iter()
            .chain(&self.engine_events)
            .chain(&omitted)
            .filter(|matched| matched.rule.audit_log);
        let messages = if has(AuditLogPart::RulesMatched) {
            audited
                .flat_map(|matched| {
                    // The line is built once per rule, not once per match: it scans all of the rule's matches.
                    let error_message = if trailer { matched.error_log() } else { String::new() };
                    matched.matches.iter().map(move |data| {
                        let rule = &matched.rule;
                        AuditMessage {
                            actionset: self.config.component_names.join(" "),
                            message: data.message.clone(),
                            error_message: error_message.clone(),
                            rule_id: rule.id,
                            rule_message: String::new(),
                            data: AuditMessageData {
                                file: rule.file.clone(),
                                line: rule.line,
                                id: rule.id,
                                rev: rule.rev.clone(),
                                msg: data.message.clone(),
                                data: data.data.clone(),
                                severity: rule.severity.map_or(-1, |severity| severity.as_int().cast_signed()),
                                ver: rule.ver.clone(),
                                maturity: rule.maturity,
                                accuracy: rule.accuracy,
                                tags: rule.tags.clone(),
                                raw: rule.raw.clone(),
                            },
                        }
                    })
                })
                .collect()
        } else if trailer {
            audited
                .map(|matched| AuditMessage {
                    error_message: matched.error_log(),
                    rule_id: matched.rule.id,
                    rule_message: matched.short_message(),
                    ..AuditMessage::default()
                })
                .collect()
        } else {
            Vec::new()
        };

        let matches = self
            .matched_rules
            .iter()
            .filter(|matched| matched.rule.audit_log)
            .map(|matched| AuditMatch {
                id: matched.rule.id,
                severity: matched.rule.severity,
                tags: matched.rule.tags.clone(),
                phase: matched.phase,
                file: matched.rule.file.clone(),
                line: matched.rule.line,
                values: matched
                    .matches
                    .iter()
                    .map(|value| AuditMatchValue {
                        message: value.message.clone(),
                        log_data: value.data.clone(),
                    })
                    .collect(),
            })
            .collect();

        AuditLog {
            parts: self.audit_log_parts.clone(),
            transaction,
            messages,
            engine_mode: decided.map_or(self.rule_engine, |(_, mode, ..)| mode),
            outcome: decided.map_or_else(AuditOutcome::default, |(outcome, ..)| outcome),
            decision: decided.map(|(_, _, stop, origin)| AuditDecision {
                rule_id: stop.rule_id,
                action: stop.action.clone(),
                status: stop.status,
                phase: origin.phase,
                reason: origin.reason,
            }),
            matches,
        }
    }

    /// Evaluate rules assigned to `phase` in directive order.
    fn run_phase(&mut self, phase: RulePhase) {
        self.debug_log(DebugLevel::Debug, "Processing phase started", || {
            [DebugField::Phase(phase.as_int())]
        });
        let rules = Arc::clone(&self.rules);

        for rule in rules.iter() {
            if self.rule_engine == RuleEngineStatus::Off
                || (phase != RulePhase::Logging && self.interruption.is_some())
                || self.is_allowed(phase)
                || self.rule_memory_stopped()
            {
                break;
            }
            if !rule.should_evaluate_in_phase(phase, self.config.multiphase_evaluation) {
                continue;
            }
            if (!self.removed_rule_ids.is_empty() || !self.removed_rule_id_ranges.is_empty())
                && self.is_rule_removed(rule.metadata().id)
            {
                continue;
            }
            if let Some(marker) = &self.skip_after {
                let reached_marker = rule.metadata().sec_mark.as_deref() == Some(marker);
                if reached_marker {
                    self.skip_after = None;
                }
                continue;
            }
            if self.skip > 0 {
                self.skip -= 1;
                continue;
            }

            // A capture key the budget had no room to make again ends the phase before the rule runs.
            if self.reset_matched_vars() {
                break;
            }
            rule.evaluate(self, phase);
            if self.interrupt_for_rule_memory() {
                break;
            }
        }
        self.skip = 0;
        // A custom action can run a phase inside a rule, whose next match is then not in a row with its last.
        self.matched_vars_entry = None;
        // `skipAfter` is phase-scoped (Go's own action documentation says so). Clearing
        // it here keeps a missing target marker from disabling every later phase,
        // including logging, which Go's implementation accidentally does.
        self.skip_after = None;
        if self.allow == AllowType::Phase {
            self.allow = AllowType::Unset;
        }
        self.debug_log(DebugLevel::Debug, "Processing phase finished", || {
            [DebugField::Phase(phase.as_int())]
        });
    }

    /// Whether an earlier allow action skips rules in `phase`.
    fn is_allowed(&self, phase: RulePhase) -> bool {
        match self.allow {
            AllowType::Unset => false,
            AllowType::All | AllowType::Phase => phase != RulePhase::Logging,
            AllowType::Request => matches!(phase, RulePhase::RequestHeaders | RulePhase::RequestBody),
        }
    }

    /// Apply an interruption according to the transaction's engine mode.
    ///
    /// Custom actions can use this to signal their disruptive effect.
    pub fn interrupt(&mut self, rule_id: i32, action: &str, status: i32, data: &str) {
        self.interrupt_for(rule_id, Cause::Action(action), status, data);
    }

    /// [`Transaction::interrupt`], for an action or for a stop of the engine itself.
    fn interrupt_for(&mut self, rule_id: i32, cause: Cause<'_>, status: i32, data: &str) {
        let (action, reason) = match cause {
            Cause::Action(action) => (action, None),
            Cause::Engine(state) => ("deny", Some(state)),
        };
        self.debug_log(DebugLevel::Warn, "Transaction interruption requested", || {
            [DebugField::RuleId(rule_id), DebugField::Text(action)]
        });
        self.debug_log(DebugLevel::Trace, "Transaction interruption detail", || {
            [DebugField::Text(data)]
        });
        // Built only where stored, so a later (ignored) interruption allocates nothing.
        let interruption = || Interruption {
            rule_id,
            action: action.to_owned(),
            status: u16::try_from(status).unwrap_or(0),
            data: data.to_owned(),
        };
        let origin = Origin {
            phase: self.last_phase,
            reason,
        };
        match self.rule_engine {
            // The first interruption is the one enforced, and a later one must not make the audit entry
            // name a rule that was not enforced (Go Coraza overwrites it here). A first interruption in the
            // logging phase is still stored, as Go does, but it came after the response was released, so the
            // audit log does not report it as enforced.
            RuleEngineStatus::On => {
                if self.interruption.is_none() {
                    self.interruption_origin = origin;
                    self.interruption = Some(interruption());
                }
            },
            RuleEngineStatus::DetectionOnly => {
                if self.would_be_interruption.is_none() {
                    self.would_be_origin = origin;
                    self.would_be_interruption = Some(interruption());
                }
            },
            RuleEngineStatus::Off => {},
        }
    }

    /// Set the rule-skip scope for an `allow` action.
    pub fn allow(&mut self, scope: AllowScope) {
        if self.rule_engine != RuleEngineStatus::On {
            return;
        }
        self.allow = match scope {
            AllowScope::All => AllowType::All,
            AllowScope::Phase => AllowType::Phase,
            AllowScope::Request => AllowType::Request,
        };
    }

    /// Skip the next `count` rules in the current phase.
    pub fn set_skip(&mut self, count: i32) {
        self.skip = count;
    }

    /// Skip rules through the named marker.
    pub fn set_skip_after(&mut self, marker: &str) {
        self.skip_after = Some(marker.to_owned());
    }

    /// Apply the supported TX collection form of `setvar`.
    pub(crate) fn apply_setvar(&mut self, expression: &str) {
        let (remove, expression) = expression
            .strip_prefix('!')
            .map_or((false, expression), |rest| (true, rest));
        let Some((collection, assignment)) = expression.split_once('.') else {
            return;
        };
        if !collection.eq_ignore_ascii_case("TX") {
            return;
        }
        self.matched_vars_dirty = true;
        let (key, value) = assignment.split_once('=').unwrap_or((assignment, "1"));
        let Ok(key) = Macro::new(key) else {
            return;
        };
        let key = key.expand_cow(self).to_ascii_lowercase();
        if key.is_empty() {
            return;
        }
        if remove {
            // What the entry held is given back once it is gone, as a rewrite gives back what it replaces.
            let freed = if self.computed.rule_budget.is_armed() {
                self.tx.removal_frees(key.as_bytes())
            } else {
                0
            };
            self.tx.remove(&key);
            self.computed.rule_budget.refund(freed);
            self.computed.rule_budget.note_removed(&key);
            return;
        }
        let Ok(value) = Macro::new(value) else {
            return;
        };
        let value = value.expand_cow(self);
        let arithmetic = value
            .strip_prefix('+')
            .map(|number| (true, number))
            .or_else(|| value.strip_prefix('-').map(|number| (false, number)));
        if let Some((add, number)) = arithmetic {
            // Go's evaluateTxCollection (internal/actions/setvar.go:158-190): an empty
            // operand is 0; an unparsable operand is a raw-value write unless it starts
            // with `tx.`, which writes nothing; an unparsable current value writes
            // nothing; an unset or empty current value is 0.
            let operand = match number.parse::<i64>() {
                Ok(number) => number,
                Err(_) if number.is_empty() => 0,
                Err(_) if number.starts_with("tx.") => return,
                Err(_) => {
                    self.set_tx_variable_in_rule(&key, value.as_bytes());
                    return;
                },
            };
            let current = match self.get_variable(RuleVariable::TX, Some(&key)) {
                Some(current) if !current.is_empty() => match current.parse::<i64>() {
                    Ok(current) => current,
                    Err(_) => return,
                },
                _ => 0,
            };
            let result = if add {
                current.saturating_add(operand)
            } else {
                current.saturating_sub(operand)
            };
            self.set_tx_variable_in_rule(&key, result.to_string());
            return;
        }
        self.set_tx_variable_in_rule(&key, value.as_bytes());
    }

    /// Set a transaction-scoped `ENV` value without changing the process environment.
    pub(crate) fn apply_setenv(&mut self, expression: &str) {
        let Some((key, value)) = expression.split_once('=') else {
            return;
        };
        let Ok(value) = Macro::new(value) else {
            return;
        };
        let value = value.expand_cow(self);
        self.set_env_variable_in_rule(key.trim(), value.as_bytes());
    }

    /// Set the request URI supplied by the connector.
    pub fn set_request_uri(&mut self, value: impl AsRef<[u8]>) {
        self.set_single(RuleVariable::RequestURI, value);
    }

    /// Set the request method supplied by the connector.
    pub fn set_request_method(&mut self, value: impl AsRef<[u8]>) {
        self.set_single(RuleVariable::RequestMethod, value);
    }

    /// Set the request protocol supplied by the connector.
    pub fn set_request_protocol(&mut self, value: impl AsRef<[u8]>) {
        self.set_single(RuleVariable::RequestProtocol, value);
    }

    /// Set the client address supplied by the connector.
    pub fn set_remote_addr(&mut self, value: impl AsRef<[u8]>) {
        self.set_single(RuleVariable::RemoteAddr, value);
    }

    /// Set the client port supplied by the connector.
    pub fn set_remote_port(&mut self, value: u16) {
        self.set_single(RuleVariable::RemotePort, value.to_string());
    }

    /// Set the server address supplied by the connector.
    pub fn set_server_addr(&mut self, value: impl AsRef<[u8]>) {
        self.set_single(RuleVariable::ServerAddr, value);
    }

    /// Set the server port supplied by the connector.
    pub fn set_server_port(&mut self, value: u16) {
        self.set_single(RuleVariable::ServerPort, value.to_string());
    }

    /// Set the server name from a host value supplied by the connector, such as the `Host` header.
    ///
    /// As in Go Coraza 3.9.0, `SERVER_NAME` holds it in ASCII lower case, without port or one trailing dot. An IPv6
    /// literal keeps its brackets: `[::1]:8080` gives `[::1]`.
    pub fn set_server_name(&mut self, value: impl AsRef<[u8]>) {
        self.server_name.set(host_name(value.as_ref()));
        self.server_name.make_ascii_lowercase();
    }

    /// Set the response status supplied by the connector.
    pub fn set_response_status(&mut self, status: u16) {
        self.set_single(RuleVariable::ResponseStatus, status.to_string());
    }

    /// Set the request line fields and populate the URI and query variables.
    ///
    /// This mirrors Go Coraza 3.9.0's `ProcessURI`. `REQUEST_URI` is the target's path and query, without scheme and
    /// authority, percent-decoded once with `+` kept; `REQUEST_FILENAME` is that path. `REQUEST_URI_RAW`,
    /// `REQUEST_LINE` and `QUERY_STRING` keep the bytes as sent. `URI_PARSE_ERROR` is set for a raw `#`, which is
    /// dropped from the path only, for a `scheme:rest` target and for a target Go's `net/url` rejects; the other
    /// variables are filled either way. A CONNECT `host:port` stays as sent and has no path; a CONNECT target with a
    /// path or query is read as `http://` plus the target, as Go's `net/http` reads it. A target that is not valid
    /// UTF-8 keeps its exact bytes.
    pub fn process_uri(&mut self, uri: impl AsRef<[u8]>, method: &str, protocol: &str) {
        let uri = uri.as_ref();
        let mut request_line =
            Vec::with_capacity(method.len().saturating_add(uri.len()).saturating_add(protocol.len()));
        request_line.extend_from_slice(method.as_bytes());
        request_line.push(b' ');
        request_line.extend_from_slice(uri);
        request_line.push(b' ');
        request_line.extend_from_slice(protocol.as_bytes());
        self.set_single(RuleVariable::RequestLine, request_line);
        self.set_single(RuleVariable::RequestURIRaw, uri);
        self.set_request_method(method);
        self.set_request_protocol(protocol);

        let target = RequestTarget::split(uri, method == "CONNECT");
        if target.parse_error {
            self.set_single(RuleVariable::URIParseError, "1");
        }
        let mut request_uri = percent_decode_lenient(target.path).0;
        // A CONNECT `host:port` has no path.
        let path_len = if target.authority_form { 0 } else { request_uri.len() };
        if let Some(query) = target.query {
            request_uri.push(b'?');
            request_uri.extend_from_slice(&percent_decode_lenient(query).0);
        }
        self.set_single(RuleVariable::RequestURI, &request_uri);
        self.set_request_path(request_uri.get(..path_len).unwrap_or_default());
        let query = target.query.unwrap_or_default();
        self.set_single(RuleVariable::QueryString, query);
        self.add_query_arguments(query);
    }

    /// Store `REQUEST_FILENAME` and `REQUEST_BASENAME` for a decoded path.
    fn set_request_path(&mut self, path: &[u8]) {
        let basename = path
            .iter()
            .rposition(|&byte| matches!(byte, b'/' | b'\\'))
            .filter(|offset| path.len() > offset.saturating_add(1))
            .and_then(|offset| path.get(offset.saturating_add(1)..))
            .unwrap_or(path);
        self.set_single(RuleVariable::RequestBasename, basename);
        self.set_single(RuleVariable::RequestFilename, path);
    }

    /// Add the decoded pairs of a raw query string to the GET collections.
    fn add_query_arguments(&mut self, query: &[u8]) {
        let mut count = self.args_get.value_count();
        for (key, value) in split_urlencoded(query) {
            // Check the raw pair before decoding it, so pairs past the limit are never decoded.
            if !self.within_argument_limit(count) {
                break;
            }
            let (key, value) = decode_pair(key, value);
            self.insert_get_argument(&key, &value);
            count = count.saturating_add(1);
        }
    }

    /// Add a query argument to `ARGS_GET` and `ARGS`, keeping the decoded name bytes.
    pub fn add_get_argument(&mut self, key: impl AsRef<[u8]>, value: impl AsRef<[u8]>) {
        let key = key.as_ref();
        let value = value.as_ref();
        if self.within_argument_limit(self.args_get.value_count()) {
            self.insert_get_argument(key, value);
        }
    }

    /// Insert an admitted query argument into `ARGS_GET` and `ARGS`.
    ///
    /// The caller has already checked the argument limit.
    fn insert_get_argument(&mut self, key: &[u8], value: &[u8]) {
        let php_name = PhpName::of(key).map(PhpName::to_vec);
        self.args_get.add_named(key, php_name.as_deref(), value);
        self.args.add_named(key, php_name.as_deref(), value);
        self.update_args_combined_size(key, value);
    }

    /// Add a request body argument to `ARGS_POST` and `ARGS`, keeping the decoded name bytes.
    pub fn add_post_argument(&mut self, key: impl AsRef<[u8]>, value: impl AsRef<[u8]>) {
        let key = key.as_ref();
        let value = value.as_ref();
        if self.within_argument_limit(self.args_post.value_count()) {
            let php_name = PhpName::of(key).map(PhpName::to_vec);
            self.insert_post_argument(key, php_name.as_deref(), value);
        }
    }

    /// Insert an admitted request body argument into `ARGS_POST` and `ARGS`, `php_name` being its [`PhpName`].
    ///
    /// The caller has already checked the argument limit.
    fn insert_post_argument(&mut self, key: &[u8], php_name: Option<&[u8]>, value: &[u8]) {
        self.args_post.add_named(key, php_name, value);
        self.args.add_named(key, php_name, value);
        self.update_args_combined_size(key, value);
    }

    /// Add a connector-supplied path argument to `ARGS_PATH` and `ARGS`, keeping the name bytes.
    pub fn add_path_argument(&mut self, key: impl AsRef<[u8]>, value: impl AsRef<[u8]>) {
        let key = key.as_ref();
        let value = value.as_ref();
        if self.within_argument_limit(self.args_path.value_count()) {
            self.args_path.add_bytes(key, value);
            self.args.add_bytes(key, value);
            self.update_args_combined_size(key, value);
        }
    }

    /// Store a request header value, without the spaces and tabs at its ends, which the next hop drops too.
    ///
    /// `Cookie` headers are also parsed into `REQUEST_COOKIES`, as Go Coraza does, up to the
    /// argument limit. Connectors that already split cookies may keep using
    /// [`Transaction::add_request_cookie`]; both paths accumulate values and share the limit.
    /// The header name is lower-cased like Go's `strings.ToLower` before it is compared, so
    /// `Coo\u{212A}ie` is a `Cookie` header, as it is in Go.
    pub fn add_request_header(&mut self, key: &str, value: impl AsRef<[u8]>) {
        if key.is_empty() {
            return;
        }
        let value = trim_space_tab(value.as_ref());
        let first_content_type =
            lowercases_to(key, "content-type") && self.request_headers.first("content-type").is_none();
        self.request_headers.add(key, value);
        if lowercases_to(key, "cookie") {
            self.parse_request_cookies(value);
        }
        if first_content_type && let Some(processor) = BodyProcessor::for_content_type(value) {
            self.set_request_body_processor(processor.name());
        }
    }

    /// Split one `Cookie` header into `REQUEST_COOKIES` the way Go's parser does.
    ///
    /// Cookies count against `SecArgumentsLimit` across every `Cookie` header and
    /// [`Transaction::add_request_cookie`]: the first cookie past it stops the parse of this
    /// header and sets `ARGUMENTS_LIMIT_REACHED`, so a flood of `a;a;a;...` cannot multiply the
    /// work of every rule over `REQUEST_COOKIES`. This is a deviation: Go stores every cookie.
    ///
    /// Go's other readings of a cookie, see [`other_cookie_readings`], are stored while they and the cookies are fewer
    /// than the limit, unquoted values (see also [`quoted_cookies`]) while all values are, so they push nothing out:
    /// fewer than three times the limit in all. A reading with no room sets the flag too: padding would hide it.
    fn parse_request_cookies(&mut self, value: &[u8]) {
        for part in value.split(|&byte| byte == b';') {
            let part = trim_cookie(part);
            if part.is_empty() {
                continue;
            }
            let (name, sent_value) = match part.iter().position(|&byte| byte == b'=') {
                Some(index) => (
                    part.get(..index).unwrap_or_default(),
                    part.get(index.saturating_add(1)..),
                ),
                None => (part, None),
            };
            let name = trim_cookie(name);
            let value = trim_cookie(sent_value.unwrap_or_default());
            // Go keeps a pair with an empty name but a non-empty value, such as "=payload".
            if name.is_empty() && value.is_empty() {
                continue;
            }
            if !self.store_cookie(&text_of(name), value) {
                break;
            }
            for (name, value) in other_cookie_readings(name, value, sent_value) {
                let others = self.request_cookies.value_count().saturating_sub(self.unquoted_count);
                if self.within_argument_limit(others) {
                    self.request_cookies.add(&text_of(name), value);
                }
            }
            // Django's `parse_cookie` unquotes each stripped piece; without `=`, the piece is the value.
            let (name, value) = sent_value.map_or((&b""[..], name), |_| (name, value));
            if let [b'"', quoted @ .., b'"'] = trim_unicode_blanks(value) {
                self.store_unquoted(trim_unicode_blanks(name), quoted);
            }
        }
        // Read on the whole header: a `;` in quotes cuts a value apart, and a blank can start a cookie.
        for (name, quoted) in quoted_cookies(value) {
            if !self.store_unquoted(name, quoted) {
                break;
            }
        }
    }

    /// Store an unquoted value while all values are fewer than the limit. Returns whether it was.
    fn store_unquoted(&mut self, name: &[u8], quoted: &[u8]) -> bool {
        let fits = self.within_argument_limit(self.request_cookies.value_count());
        if fits {
            self.unquoted_count = self.unquoted_count.saturating_add(1);
            self.request_cookies.add(&text_of(name), unquote(quoted));
        }
        fits
    }

    /// Store a cookie unless `SecArgumentsLimit` cookies are. Returns whether it was.
    fn store_cookie(&mut self, name: &str, value: &[u8]) -> bool {
        let fits = self.within_argument_limit(self.cookie_count);
        if fits {
            self.cookie_count = self.cookie_count.saturating_add(1);
            self.request_cookies.add(name, value);
        }
        fits
    }

    /// Store a request cookie supplied by a connector that already parsed cookies.
    ///
    /// The cookie is dropped, and `ARGUMENTS_LIMIT_REACHED` set, once `REQUEST_COOKIES` holds
    /// `SecArgumentsLimit` cookies, as for a `Cookie` header.
    pub fn add_request_cookie(&mut self, key: &str, value: impl AsRef<[u8]>) {
        self.store_cookie(key, value.as_ref());
    }

    /// Store a response header value, without the spaces and tabs at its ends.
    pub fn add_response_header(&mut self, key: &str, value: impl AsRef<[u8]>) {
        if key.is_empty() {
            return;
        }
        let value = trim_space_tab(value.as_ref());
        let content_type = lowercases_to(key, "content-type");
        self.response_headers.add(key, value);
        if content_type {
            // Go sets this on every `Content-Type` header, so the last one wins. It
            // keeps the bytes before the first `;`, a blank before the `;` included, with
            // no UTF-8 requirement (`AddResponseHeader`, v3.9.0).
            let end = value.iter().position(|&byte| byte == b';').unwrap_or(value.len());
            self.response_content_type.set(value.get(..end).unwrap_or(value));
        }
    }

    /// Clear captures and matched values from the rule evaluated previously.
    ///
    /// This is a deliberate deviation from Go: `resetCaptures` exists there
    /// (`internal/corazawaf/transaction.go:477`, v3.8.1) but only its tests call it, so a
    /// Go rule can read the previous rule's captures. Clearing `TX:0`..`TX:9` before every
    /// rule keeps one rule's match from leaking into the next. The keys are seeded by the
    /// constructor, so this rewrite allocates nothing, unless a rule removed one (`setvar:!tx.0`), which gave back what
    /// it held: the key made again is charged, and one the budget has no room for is not made, which reads as empty.
    /// Returns whether that ended the rules, and the transaction is interrupted.
    fn reset_matched_vars(&mut self) -> bool {
        if !self.matched_vars_dirty {
            return false;
        }
        self.matched_vars.reset();
        // Its entries are gone and the table that held them is not.
        self.computed
            .rule_budget
            .matched_vars_cleared(self.matched_vars.allocated_bytes());
        let removed = self.computed.rule_budget.take_removed_captures();
        if removed != 0 && !self.make_removed_capture_keys(removed) {
            // The rules are over, and what is left of the keys is not read.
            self.matched_vars_dirty = false;
            return self.interrupt_for_rule_memory();
        }
        for key in TX_CAPTURE_KEYS.iter().take(10) {
            self.tx.set_index(key, 0, "");
        }
        self.matched_vars_dirty = false;
        false
    }

    /// Whether an argument was dropped because the configured limit was reached.
    pub fn arguments_limit_reached(&self) -> bool {
        self.arguments_limit_reached.get_bytes() == b"1"
    }

    /// Whether response processing discarded arguments at the configured limit.
    /// Request arguments have a separate allowance.
    ///
    /// ```
    /// use coraza::seclang::Parser;
    /// let mut parser = Parser::new();
    /// parser.from_string("SecArgumentsLimit 1\nSecResponseBodyAccess On\nSecResponseBodyMimeType application/json\nSecAction \"id:1,phase:3,pass,ctl:responseBodyProcessor=JSON\"").unwrap();
    /// let mut tx = parser.compile().unwrap().new_transaction();
    /// tx.add_response_header("Content-Type", "application/json");
    /// tx.process_response_headers(200, "HTTP/1.1");
    /// assert!(!tx.response_arguments_dropped());
    /// tx.process_response_body(br#"{"a":1,"b":2}"#);
    /// assert!(tx.response_arguments_dropped());
    /// ```
    pub fn response_arguments_dropped(&self) -> bool {
        self.computed.response_arguments_dropped
    }

    /// Check the per-collection argument limit and set its flag when reached.
    fn within_argument_limit(&mut self, current_count: usize) -> bool {
        let within = current_count < self.config.argument_limit;
        if !within {
            self.arguments_limit_reached.set("1");
        }
        within
    }

    /// Add one argument's byte lengths to the combined size.
    fn update_args_combined_size(&mut self, key: &[u8], value: &[u8]) {
        self.args_combined_size = self
            .args_combined_size
            .saturating_add(key.len())
            .saturating_add(value.len());
        let combined_size = self.args_combined_size.to_string();
        self.args_combined_size_value.set(combined_size);
    }
}

/// The host that a host value such as a `Host` header names, cut out as Go Coraza 3.9.0's `normalizeServerName` does.
fn host_name(value: &[u8]) -> &[u8] {
    let host = without_port(value).unwrap_or(value);
    host.strip_suffix(b".").unwrap_or(host)
}

/// How `SERVER_NAME` holds the host that a rule names with `text`, given that a `Host` header has an IPv6 address in
/// brackets.
pub(crate) fn server_name_of(text: &str) -> String {
    if valid_ip_literal(text.as_bytes()) {
        return format!("[{text}]").to_ascii_lowercase();
    }
    String::from_utf8_lossy(host_name(text.as_bytes())).to_ascii_lowercase()
}

/// `value` without its port, or `None` when Go's `net.SplitHostPort` refuses it (`::1`, `a:b:c`, `[a.example]`): Go
/// servers route such a value as that literal text, so it must not turn into another host's name.
fn without_port(value: &[u8]) -> Option<&[u8]> {
    let colon = value.iter().rposition(|&byte| byte == b':')?;
    let (host, port) = value.split_at_checked(colon)?;
    let name = match host.strip_prefix(b"[") {
        Some(rest) => rest.strip_suffix(b"]")?,
        None if host.contains(&b':') => return None,
        None => host,
    };
    if name.iter().chain(port).any(|byte| matches!(byte, b'[' | b']')) {
        return None;
    }
    // Only an IPv6 address is written in brackets: Go routes `[192.0.2.1]:80` to `192.0.2.1`.
    let ipv6 = host.len() > name.len() && valid_ip_literal(name);
    Some(if ipv6 { host } else { name })
}

/// An ASCII control byte or space, which Go trims around a cookie name or value.
const fn is_cookie_blank(byte: u8) -> bool {
    byte <= 0x20 || byte == 0x7F
}

/// Trim the ASCII control bytes and spaces Go trims around a cookie name or value.
fn trim_cookie(bytes: &[u8]) -> &[u8] {
    let bytes = trim_cookie_end(bytes);
    let start = bytes
        .iter()
        .position(|&byte| !is_cookie_blank(byte))
        .unwrap_or(bytes.len());
    bytes.get(start..).unwrap_or_default()
}

/// Trim the blanks at the end only, reading nothing before them.
fn trim_cookie_end(bytes: &[u8]) -> &[u8] {
    let last = bytes.iter().rposition(|&byte| !is_cookie_blank(byte));
    bytes
        .get(..last.map_or(0, |index| index.saturating_add(1)))
        .unwrap_or_default()
}

/// The names and values that some backends read in a cookie other than its trimmed `name` and `value`, as Go Coraza
/// 3.9.0 stores them. `sent_value` is the value before it was trimmed, or `None` for a cookie without `=`.
fn other_cookie_readings<'a>(
    name: &'a [u8],
    value: &'a [u8],
    sent_value: Option<&'a [u8]>,
) -> impl Iterator<Item = (&'a [u8], &'a [u8])> {
    let no_name = &b""[..];
    let nameless = sent_value.is_none().then_some((no_name, name));
    // Go's `net/http` keeps the spaces before a value, and refuses a value with a control byte.
    let spaced = sent_value
        .filter(|sent| sent.starts_with(b" ") && !sent.iter().any(u8::is_ascii_control))
        .map(|sent| (name, sent));
    let (bare_name, bare_value) = (trim_unicode_blanks(name), trim_unicode_blanks(value));
    let bare = (bare_name.len(), bare_value.len());
    let trimmed = (bare != (name.len(), value.len()) && bare != (0, 0)).then_some((bare_name, bare_value));
    let trimmed_nameless = trimmed.and(nameless).map(|_| (no_name, bare_name));
    [nameless, spaced, trimmed, trimmed_nameless].into_iter().flatten()
}

/// The names and quoted values of a `Cookie` header that other parsers find and the split at `;` does not: Python's
/// `http.cookies` and Werkzeug keep a `;` inside the quotes, and Python also starts a cookie after a blank, with a name
/// that may hold `=`. A value opens at each `"` after a `=` and ends at the next `"` that no `\` escapes. This is
/// linear: an escaped quote follows a `\`, never a `=` or a blank, so no value opens inside another.
fn quoted_cookies(header: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    // The closing quote of the last pair that every parser reads as one piece. No value opens there, which keeps
    // `a="x=="; b="y"` from reading `; b=`.
    let mut closed = None;
    memchr::memchr_iter(b'"', header).filter_map(move |open| {
        if closed == Some(open) {
            return None;
        }
        let (before, from_quote) = header.split_at_checked(open)?;
        let before = trim_cookie_end(trim_cookie_end(before).strip_suffix(b"=")?);
        // A `"` ends a name too, so no byte is read for two names.
        let delimiter = before
            .iter()
            .rposition(|&byte| is_cookie_blank(byte) || byte == b';' || byte == b'"');
        let (lead, name) = before.split_at_checked(delimiter.map_or(0, |index| index.saturating_add(1)))?;
        let quoted = from_quote.get(1..)?;
        let mut escaped = false;
        let close = quoted.iter().position(|&byte| {
            let closes = byte == b'"' && !escaped;
            escaped = byte == b'\\' && !escaped;
            closes
        })?;
        let (inner, closing) = quoted.split_at_checked(close)?;
        // Django's reading, in `parse_request_cookies`, is the same for a whole piece with no other `=` or `;`. The
        // rest of the piece is read only after the test of `lead`, which holds once in a piece.
        let same = !name.contains(&b'=')
            && !inner.contains(&b';')
            && trim_cookie_end(lead).last().is_none_or(|&byte| byte == b';')
            && trim_unicode_blanks(trim_cookie(
                closing.get(1..memchr::memchr(b';', closing).unwrap_or(closing.len()))?,
            ))
            .is_empty();
        if same {
            // But Python may have closed an earlier value at `open`, if a blank follows, and read on from there.
            let earlier = inner.first().is_some_and(|&byte| is_cookie_blank(byte));
            closed = (!earlier).then_some(open.saturating_add(close).saturating_add(1));
            return None;
        }
        Some((trim_unicode_blanks(name), inner))
    })
}

/// The bytes that the text between double quotes stands for to Python, Django and Werkzeug: `\` and three octal digits
/// up to 377 are that byte, and `\` before another byte than a line feed is that byte.
fn unquote(quoted: &[u8]) -> Cow<'_, [u8]> {
    if !quoted.contains(&b'\\') {
        return Cow::Borrowed(quoted);
    }
    let mut bytes = Vec::with_capacity(quoted.len());
    let mut rest = quoted;
    while let [first, after @ ..] = rest {
        let (byte, next) = match (first, after) {
            (b'\\', [a @ b'0'..=b'3', b @ b'0'..=b'7', c @ b'0'..=b'7', next @ ..]) => {
                ((a - b'0') * 64 + (b - b'0') * 8 + (c - b'0'), next)
            },
            (b'\\', [escaped, next @ ..]) if *escaped != b'\n' => (*escaped, next),
            _ => (*first, after),
        };
        bytes.push(byte);
        rest = next;
    }
    Cow::Owned(bytes)
}

/// Trim the blanks that Python's `str.strip` removes from `bytes`, which [`trim_cookie`] trimmed: Unicode white space
/// and ASCII control bytes, and the bytes 0x85 and 0xA0 that are not part of a UTF-8 character. One pass over `bytes`.
fn trim_unicode_blanks(bytes: &[u8]) -> &[u8] {
    if [bytes.first(), bytes.last()].into_iter().flatten().all(u8::is_ascii) {
        return bytes;
    }
    let characters = bytes.utf8_chunks().flat_map(|chunk| {
        let valid = chunk
            .valid()
            .chars()
            .map(|c| (c.len_utf8(), c.is_whitespace() || c.is_ascii_control()));
        let invalid = chunk.invalid().iter().map(|byte| (1, matches!(byte, 0x85 | 0xA0)));
        valid.chain(invalid)
    });
    let (mut start, mut end, mut position) = (None, 0, 0_usize);
    for (len, blank) in characters {
        let next = position.saturating_add(len);
        if !blank {
            start.get_or_insert(position);
            end = next;
        }
        position = next;
    }
    start.and_then(|start| bytes.get(start..end)).unwrap_or_default()
}

/// A request target split as Go Coraza 3.9.0's `ProcessURI` splits it. Nothing is decoded yet.
pub(crate) struct RequestTarget<'a> {
    /// The path, without scheme and authority; a CONNECT `host:port` as sent.
    pub(crate) path: &'a [u8],
    /// The bytes after the first `?`.
    pub(crate) query: Option<&'a [u8]>,
    /// Whether the target is a CONNECT `host:port`.
    authority_form: bool,
    /// Whether `URI_PARSE_ERROR` is set.
    parse_error: bool,
}

impl<'a> RequestTarget<'a> {
    /// Split `uri`, cutting scheme and authority off the bytes as sent: an encoded `//` never starts a host.
    pub(crate) fn split(uri: &'a [u8], connect: bool) -> Self {
        let (head, query) = match uri.iter().position(|&byte| byte == b'?') {
            Some(index) => (uri.get(..index).unwrap_or_default(), uri.get(index.saturating_add(1)..)),
            None => (uri, None),
        };
        // A raw `#` is not valid in a target and servers read it differently: end the path there, keep the query.
        let head = head.split(|&byte| byte == b'#').next().unwrap_or_default();
        // Go's `net/http` reads a CONNECT target that does not start with `/` as `http://` plus the target.
        let connect = connect && !head.starts_with(b"/");
        let authority_form = connect && query.is_none() && !head.contains(&b'/');
        let (path, accepted) = if authority_form {
            // Go accepts `""`, `:443` and `@`, which name no host; Go Coraza flags them.
            let named = |host: Vec<u8>| !host.is_empty() && host.iter().rposition(|&byte| byte == b':') != Some(0);
            (head, authority_host(b"http", head).is_some_and(named))
        } else if connect {
            (path_after_authority(head), authority_host(b"http", head).is_some())
        } else {
            let asterisk = head == b"*" && query.is_none();
            let (path, accepted) = origin_form(head);
            (path, asterisk || accepted)
        };
        let mut bytes = head.iter().chain(query.unwrap_or_default());
        let control = bytes.any(|&byte| byte < 0x20 || byte == 0x7F);
        Self {
            path,
            query,
            authority_form,
            parse_error: control || !accepted || unescape(path, EscapeMode::Path).is_none() || uri.contains(&b'#'),
        }
    }
}

/// The path of a target's bytes before the query, and whether Go reads them as a URL with that path: an absolute
/// path, or `scheme:` followed by nothing, an absolute path or a valid authority. Anything else after a scheme is an
/// opaque part, which is the path here.
pub(crate) fn origin_form(head: &[u8]) -> (&[u8], bool) {
    let Some((scheme, rest)) = split_scheme(head) else {
        return (head, false);
    };
    if scheme.is_empty() {
        return (head, head.starts_with(b"/"));
    }
    match rest.strip_prefix(b"//") {
        Some(part) => (path_after_authority(part), authority_host(&scheme, part).is_some()),
        None if rest.is_empty() => (b"/", true),
        None => (rest, rest.starts_with(b"/")),
    }
}

/// The path in `authority/path`, what follows `scheme://`: `/` when there is none.
fn path_after_authority(part: &[u8]) -> &[u8] {
    let slash = part.iter().position(|&byte| byte == b'/');
    slash.and_then(|index| part.get(index..)).unwrap_or(b"/")
}

impl Drop for Transaction {
    fn drop(&mut self) {
        if std::thread::panicking() {
            // Go's deferred `Close` still removes temporary uploads during a panic;
            // only the audit write is skipped.
            drop(self.close_uploads_once());
            return;
        }
        // Best effort: the terminal outcome is observable through `finish`.
        drop(self.finish());
        if self.pool.is_none() || self.audit_error.is_some() || !self.finalization_errors.is_empty() {
            return;
        }
        let Some(mut inner) = self.inner.take() else {
            return;
        };
        inner.reset_for_pool();
        if let Some(pool) = &self.pool {
            pool.put(inner);
        }
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "transaction tests use fixed valid inputs")]
mod tests {
    use std::{
        collections::BTreeMap,
        str::FromStr as _,
        sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use super::{
        BodyIngestionStats, DynamicPmMatcher, MAX_CACHED_DYNAMIC_PM_BYTES, MAX_DYNAMIC_PM_PATTERN_BYTES,
        MAX_POOL_RETAINED_BYTES, MatchedRule, RuleGroup, Transaction, TransactionPool, VariableCollection,
        body_buffer::{BufferFailure, inject_failure},
    };
    use crate::{
        Waf,
        actions::RuleMetadata,
        collection::{MATCH_SLOT_BYTES, MatchData, allocation_bytes, map_capacity_bytes},
        config::{UploadKeepFiles, WafConfig},
        operators::Outputs,
        rules::VariableSpec,
        types::{AuditEngineStatus, AuditLogPart, BodyLimitAction, RuleEngineStatus, RulePhase, RuleVariable},
    };

    /// The states of the engine events of `tx`, in order.
    pub(super) fn engine_states(tx: &Transaction) -> Vec<&str> {
        let tags = tx.engine_events().iter().flat_map(MatchedRule::tags);
        tags.filter_map(|tag| tag.strip_prefix("coraza-rs/engine/")).collect()
    }

    /// The byte keys and values of a map collection, sorted so the test does not depend on
    /// hash-map iteration order.
    fn byte_entries(tx: &Transaction, variable: RuleVariable) -> Vec<(Vec<u8>, Vec<u8>)> {
        let map = match tx.collection(variable) {
            Some(VariableCollection::Map(map)) => Some(map),
            _ => None,
        }
        .unwrap();
        let mut entries: Vec<_> = map
            .iter_bytes()
            .map(|(key, value)| (key.to_vec(), value.to_vec()))
            .collect();
        entries.sort();
        entries
    }

    /// Build a WAF from SecLang rules.
    fn build_waf(rules: &str) -> Waf {
        let mut parser = crate::seclang::Parser::new();
        parser.from_string(rules).unwrap();
        parser.into_waf().unwrap()
    }

    /// Public variables compared between a fresh and a pooled transaction.
    const POOL_RESET_VARIABLES: &str = "\
        RESPONSE_CONTENT_TYPE ARGS_COMBINED_SIZE FILES_COMBINED_SIZE FULL_REQUEST_LENGTH INBOUND_DATA_ERROR
        MATCHED_VAR MATCHED_VAR_NAME MULTIPART_DATA_AFTER OUTBOUND_DATA_ERROR QUERY_STRING REMOTE_ADDR
        REMOTE_HOST REMOTE_PORT REQBODY_ERROR REQBODY_ERROR_MSG REQBODY_PROCESSOR_ERROR
        REQBODY_PROCESSOR_ERROR_MSG REQBODY_PROCESSOR REQUEST_BASENAME REQUEST_BODY REQUEST_BODY_LENGTH
        REQUEST_FILENAME REQUEST_LINE REQUEST_METHOD REQUEST_PROTOCOL REQUEST_URI REQUEST_URI_RAW
        RESPONSE_BODY RESPONSE_CONTENT_LENGTH RESPONSE_PROTOCOL RESPONSE_STATUS SERVER_ADDR SERVER_NAME
        SERVER_PORT HIGHEST_SEVERITY STATUS_LINE DURATION ARGS ARGS_GET ARGS_POST ARGS_PATH FILES_SIZES
        FILES_NAMES MULTIPART_FILENAME MULTIPART_NAME MATCHED_VARS FILES REQUEST_COOKIES REQUEST_HEADERS
        RESPONSE_HEADERS RES_BODY_PROCESSOR FILES_TMPNAMES TX RULE ENV URLENCODED_ERROR RESPONSE_ARGS
        RESPONSE_XML REQUEST_XML MULTIPART_PART_HEADERS MULTIPART_INVALID_QUOTING MULTIPART_STRICT_ERROR
        RES_BODY_ERROR RES_BODY_ERROR_MSG RES_BODY_PROCESSOR_ERROR RES_BODY_PROCESSOR_ERROR_MSG
        ARGUMENTS_LIMIT_REACHED MULTIPART_DUPLICATE_PART_HEADER MULTIPART_FILENAME_CHARSET
        MULTIPART_FILENAME_LANGUAGE URI_PARSE_ERROR\
    ";

    const POOL_RESET_RULES: &str = "SecRuleEngine On\n\
        SecRequestBodyAccess On\n\
        SecResponseBodyAccess On\n\
        SecResponseBodyMimeType application/json\n\
        SecArgumentsLimit 3\n\
        SecRule REQUEST_HEADERS:X-Dirty \"@rx (d)(i)(r)(t)(y)\" \"id:1,phase:1,pass,capture,setvar:tx.score=+5,setenv:dirty=1,ctl:ruleRemoveById=99,ctl:requestBodyProcessor=JSON,ctl:responseBodyProcessor=JSON,ctl:auditLogParts=+E,severity:2\"\n\
        SecRule ARGS \"@contains x\" \"id:2,phase:2,pass,log\"\n\
        SecRule RESPONSE_ARGS \"@contains y\" \"id:3,phase:4,pass,log\"\n\
        SecRule REQUEST_URI \"@unconditionalMatch\" \"id:4,phase:5,pass,setvar:tx.late=1\"\n";

    fn public_transaction_snapshot(tx: &Transaction) -> BTreeMap<&'static str, String> {
        let mut out = BTreeMap::new();
        for name in POOL_RESET_VARIABLES.split_whitespace() {
            let variable = RuleVariable::from_str(name).unwrap();
            let value = match tx.collection(variable) {
                Some(VariableCollection::Single(single)) => format!("{:?}", single.get_bytes()),
                Some(VariableCollection::Map(map) | VariableCollection::Names(_, map)) => {
                    let mut entries: Vec<_> = map.iter().map(|(key, value)| format!("{key}={value:?}")).collect();
                    entries.sort();
                    format!("{entries:?}")
                },
                None => "<none>".to_owned(),
            };
            out.insert(name, value);
        }
        out.insert("@id", tx.id().into_owned());
        out.insert("@rule_engine", format!("{:?}", tx.rule_engine()));
        out.insert("@request_body_access", format!("{}", tx.request_body_access()));
        out.insert("@response_body_access", format!("{}", tx.response_body_access()));
        out.insert("@request_body_limit", format!("{}", tx.request_body_limit()));
        out.insert("@response_body_limit", format!("{}", tx.response_body_limit()));
        out.insert("@interruption", format!("{:?}", tx.interruption()));
        out.insert("@would_be", format!("{:?}", tx.would_be_interruption()));
        out.insert("@last_phase", format!("{:?}", tx.last_phase()));
        out.insert("@matched_rules", format!("{}", tx.matched_rules().len()));
        out.insert("@engine_events", format!("{}", tx.engine_events().len()));
        out.insert("@engine_events_omitted", format!("{}", tx.engine_events_omitted()));
        out.insert("@limit_reached", format!("{}", tx.arguments_limit_reached()));
        out.insert("@cookie_count", format!("{}", tx.cookie_count));
        out.insert("@unquoted_count", format!("{}", tx.unquoted_count));
        out.insert("@budget", format!("{:?}", tx.body_memory_budget()));
        out.insert("@req_copy", format!("{:?}", tx.request_body_copy()));
        out.insert("@resp_copy", format!("{:?}", tx.response_body_copy()));
        out.insert("@req_stats", format!("{:?}", tx.request_body_stats()));
        out.insert("@resp_stats", format!("{:?}", tx.response_body_stats()));
        let entry = tx.audit_log();
        out.insert("@audit_parts", format!("{:?}", entry.parts));
        out.insert(
            "@audit_decision",
            format!("{:?}", (entry.engine_mode, entry.outcome, entry.decision)),
        );
        out.insert("@audit_matches", format!("{:?}", entry.matches));
        out
    }

    #[test]
    fn pooled_state_matches_a_fresh_state() {
        let mut parser = crate::seclang::Parser::new();
        parser.config_mut().audit_engine = AuditEngineStatus::Off;
        parser.config_mut().response_body_limit = 1;
        parser.config_mut().response_body_limit_action = BodyLimitAction::Reject;
        parser.from_string(POOL_RESET_RULES).unwrap();
        let waf = parser.into_waf().unwrap();

        let fresh_tx = waf.new_transaction_with_id("fresh");
        let fresh = public_transaction_snapshot(&fresh_tx);
        let pool = Arc::clone(fresh_tx.pool.as_ref().unwrap());
        let config = Arc::clone(&fresh_tx.config);
        let rules = Arc::clone(&fresh_tx.rules);
        drop(fresh_tx);
        assert_eq!(pool.len(), 1, "the fresh state entered the pool");

        let mut dirty = waf.new_transaction_with_id("dirty");
        assert_eq!(pool.len(), 0, "the dirty transaction reused the pooled state");
        dirty.set_body_memory_budget(Some(1 << 20));
        dirty.process_uri(
            "http://u:p@[::1]:8080//a%2fb/c?x=1&x=2&a=b&c=d#frag",
            "POST",
            "HTTP/1.1",
        );
        dirty.set_remote_addr("10.0.0.1");
        dirty.set_remote_port(1234);
        dirty.set_server_addr("10.0.0.2");
        dirty.set_server_port(80);
        dirty.set_server_name("example");
        dirty.add_path_argument("p", "x");
        dirty.add_request_header("X-Dirty", "dirty");
        dirty.add_request_header("Cookie", r#"a=b; c="d""#);
        dirty.add_request_header("Content-Type", "application/json");
        dirty.process_request_headers();
        dirty.process_request_body(br#"{"k":"x","z":{"q":"x"}}"#);
        dirty.add_response_header("Content-Type", "application/json");
        dirty.process_response_headers(201, "HTTP/2");
        assert_eq!(
            dirty
                .process_response_body(br#"{"y":"y"}"#)
                .map(|interruption| (interruption.rule_id, interruption.status)),
            Some((0, 500))
        );
        for _ in 0..16 {
            dirty.engine_stop(0, "ResponseBodyLimit", 500, "");
        }
        assert_eq!(
            (dirty.engine_events().len(), dirty.engine_events_omitted()),
            (16, 1),
            "the dirty state has full events and an omitted count"
        );
        dirty.finish().unwrap();
        assert!(dirty.matched_rules().len() >= 3, "the dirty request matched rules 1-4");
        assert_eq!(
            dirty.get_variable(RuleVariable::TX, Some("score")).as_deref(),
            Some("5")
        );
        drop(dirty);
        assert_eq!(pool.len(), 1, "the dirty state entered the pool");

        let reused = Transaction::with_pool(config, rules, "fresh", Arc::clone(&pool));
        assert_eq!(pool.len(), 0, "the pooled state was taken");
        let pooled = public_transaction_snapshot(&reused);
        let diffs: Vec<_> = fresh
            .iter()
            .filter(|(key, value)| pooled.get(*key) != Some(*value))
            .map(|(key, value)| format!("{key}: fresh={value} pooled={:?}", pooled.get(*key)))
            .collect();
        assert!(
            diffs.is_empty(),
            "pooled state differs from fresh:\n{}",
            diffs.join("\n")
        );
    }

    /// Error-log calls collected by a test callback.
    type Calls = Arc<Mutex<Vec<MatchedRule>>>;

    /// A transaction under `engine` that rejects request bodies over 4 bytes, with the error-log calls and the
    /// number of audit entries (`RelevantOnly`) it produces.
    fn engine_stop_fixture(engine: &str, rules: &str) -> (Transaction, Calls, Arc<AtomicUsize>) {
        let (calls, audits) = (Arc::new(Mutex::new(Vec::new())), Arc::new(AtomicUsize::new(0)));
        let (logged, audited) = (Arc::clone(&calls), Arc::clone(&audits));
        let mut parser = crate::seclang::Parser::new();
        *parser.config_mut() = WafConfig {
            audit_engine: AuditEngineStatus::RelevantOnly,
            audit_log_parts: crate::types::parse_audit_log_parts("ABHKZ").unwrap(),
            ..WafConfig::default()
        };
        parser.on_error_log(move |matched| logged.lock().unwrap().push(matched.clone()));
        parser.on_audit_log(move |_| {
            audited.fetch_add(1, Ordering::Relaxed);
        });
        parser
            .from_string(&format!(
                "SecRuleEngine {engine}\nSecRequestBodyAccess On\nSecRequestBodyLimit 4\n\
                 SecRequestBodyInMemoryLimit 4\nSecRequestBodyLimitAction Reject\n{rules}"
            ))
            .unwrap();
        let tx = parser.into_waf().unwrap().new_transaction_with_id("engine-stop");
        (tx, calls, audits)
    }

    #[test]
    fn a_body_limit_stop_is_an_engine_event_when_enforced() {
        let (mut tx, calls, _) = engine_stop_fixture("On", "");
        assert!(tx.process_request_headers().is_none());
        let before = tx.body_memory_bytes();
        let stop = tx
            .process_request_body(b"12345")
            .map(|stop| (stop.rule_id, stop.status));
        assert_eq!(stop, Some((0, 413)));

        assert_eq!(tx.engine_events().len(), 1, "one engine event");
        let event = tx.engine_events().first().unwrap();
        assert!(
            tx.body_memory_bytes() >= before + event.transaction_id.capacity() + event.uri.capacity(),
            "the memory estimate counts the engine event"
        );
        assert_eq!((event.rule_id(), event.rule.status, event.disruptive), (0, 413, true));
        assert_eq!(event.tags(), ["coraza-rs/engine/RequestBodyLimit"]);
        assert_eq!(event.message(), "RequestBodyLimit");
        assert!(tx.matched_rules().is_empty(), "an engine event is not a rule match");
        assert_eq!(calls.lock().unwrap().len(), 1, "one error-log call");
        let audit = tx.audit_log();
        assert_eq!(audit.messages.len(), 1, "one audit message");
        let message = audit.messages.first().unwrap();
        assert_eq!((message.message.as_str(), message.data.id), ("RequestBodyLimit", 0));
        assert!(
            message.error_message.contains("RequestBodyLimit"),
            "{}",
            message.error_message
        );
    }

    #[test]
    fn a_detection_only_engine_stop_is_logged_and_audited_without_a_rule_match() {
        let (mut tx, calls, audits) = engine_stop_fixture("DetectionOnly", "");
        assert!(tx.process_request_headers().is_none());
        assert!(tx.process_request_body(b"12345").is_none());
        assert_eq!(
            tx.would_be_interruption().map(|stop| (stop.rule_id, stop.status)),
            Some((0, 413))
        );
        assert_eq!(tx.engine_events().len(), 1);
        assert!(tx.engine_events().iter().all(|event| !event.disruptive));
        assert!(tx.matched_rules().is_empty());
        assert_eq!(calls.lock().unwrap().len(), 1);
        tx.process_logging().unwrap();
        assert_eq!(
            audits.load(Ordering::Relaxed),
            1,
            "RelevantOnly audits the engine event"
        );
    }

    #[test]
    fn an_engine_stop_with_the_engine_off_records_nothing() {
        let (mut tx, calls, audits) = engine_stop_fixture("Off", "");
        tx.engine_stop(0, "RequestBodyLimit", 413, "");
        assert!(tx.interruption().is_none() && tx.would_be_interruption().is_none());
        assert!(tx.engine_events().is_empty());
        assert!(calls.lock().unwrap().is_empty());
        tx.process_logging().unwrap();
        assert_eq!(audits.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn engine_events_are_capped_and_the_rest_counted_in_the_audit() {
        let (mut tx, calls, _) = engine_stop_fixture("DetectionOnly", "");
        for _ in 0..20 {
            tx.engine_stop(
                0,
                "RuleEvaluationMemoryBudget",
                503,
                "rule evaluation memory budget exhausted",
            );
        }
        assert_eq!((tx.engine_events().len(), tx.engine_events_omitted()), (16, 4));
        assert_eq!(calls.lock().unwrap().len(), 16, "omitted stops reach no callback");
        let audit = tx.audit_log();
        assert_eq!(audit.messages.len(), 17);
        assert!(audit.matches.is_empty(), "an engine stop is not a rule match");
        let omitted: Vec<_> = audit
            .messages
            .iter()
            .filter(|message| message.message.contains("omitted"))
            .collect();
        assert_eq!(omitted.len(), 1);
        assert_eq!(
            omitted.first().map(|message| message.message.as_str()),
            Some("4 additional engine stop events omitted")
        );
        assert!(
            audit
                .format(crate::types::AuditLogFormat::Native)
                .contains("coraza-rs/engine/EventsOmitted: 4 additional engine stop events omitted"),
            "native part K keeps the count"
        );
        assert!(tx.matched_rules().is_empty());
    }

    #[test]
    fn an_engine_stop_after_a_rule_denial_does_not_replace_it() {
        let (mut tx, calls, _) = engine_stop_fixture(
            "On",
            "SecRule REQUEST_URI \"@unconditionalMatch\" \"id:7,phase:1,deny,status:403\"",
        );
        assert_eq!(
            tx.process_request_headers().map(|stop| (stop.rule_id, stop.status)),
            Some((7, 403))
        );
        tx.engine_stop(0, "RequestBodyLimit", 413, "");
        assert_eq!(
            tx.interruption().map(|stop| (stop.rule_id, stop.status)),
            Some((7, 403))
        );
        assert_eq!(tx.engine_events().len(), 1, "one engine event");
        let event = tx.engine_events().first().unwrap();
        assert!(!event.disruptive, "the stop did not take effect");
        assert_eq!(calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn dynamic_pm_cache_bounds_compiled_automaton_memory() {
        let small = Transaction::new("small-dynamic-pm");
        assert!(small.evaluate_dynamic_pm("Needle".to_owned(), b"needle", &mut Outputs::default()));
        assert!(
            small.dynamic_pm_matcher.lock().unwrap().is_some(),
            "a small compiled matcher should be reused"
        );

        let oversized_source = "x".repeat(MAX_DYNAMIC_PM_PATTERN_BYTES + 1);
        assert!(
            !small.evaluate_dynamic_pm(oversized_source, b"x", &mut Outputs::default()),
            "an input shorter than the phrase does not need an uncached automaton"
        );
        assert!(
            small.dynamic_pm_matcher.lock().unwrap().is_none(),
            "an oversized source must evict any previously retained matcher"
        );

        let patterns = (0..5_800)
            .map(|index| format!("p{index:04x}q{:04x}", index ^ 0x5A5A))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(patterns.len() <= MAX_DYNAMIC_PM_PATTERN_BYTES);
        let matcher = DynamicPmMatcher::new(patterns.clone());
        assert!(
            matcher.estimated_memory_bytes() > MAX_CACHED_DYNAMIC_PM_BYTES,
            "the test pattern set must exceed the compiled cache budget"
        );

        let large = Transaction::new("large-dynamic-pm");
        let first = patterns.split(' ').next().unwrap().to_owned();
        assert!(large.evaluate_dynamic_pm(patterns, first.as_bytes(), &mut Outputs::default()));
        assert!(
            large.dynamic_pm_matcher.lock().unwrap().is_none(),
            "an oversized compiled matcher must not remain in the transaction cache"
        );
    }

    #[test]
    fn transaction_pool_enforces_total_retained_capacity_budget() {
        let parts = MAX_POOL_RETAINED_BYTES / 3 + 64 * 1024;
        let config = Arc::new(WafConfig {
            audit_log_parts: vec![AuditLogPart::Header; parts],
            ..WafConfig::default()
        });
        let rules = Arc::new(RuleGroup::new());
        let pool = Arc::new(TransactionPool::new());
        let first = Transaction::with_pool(Arc::clone(&config), Arc::clone(&rules), "pool-first", Arc::clone(&pool));
        let second = Transaction::with_pool(
            Arc::clone(&config),
            Arc::clone(&rules),
            "pool-second",
            Arc::clone(&pool),
        );
        let third = Transaction::with_pool(config, rules, "pool-third", Arc::clone(&pool));

        drop(first);
        drop(second);
        drop(third);

        assert_eq!(pool.len(), 2, "the third state would exceed the WAF-wide cap");
        assert!(pool.retained_bytes() <= MAX_POOL_RETAINED_BYTES);
        assert!(pool.take().is_some());
        assert!(pool.retained_bytes() > 0);
        assert!(pool.take().is_some());
        assert_eq!(pool.retained_bytes(), 0);
    }

    #[test]
    fn try_with_config_rejects_invalid_body_limits() {
        for config in [
            WafConfig {
                request_body_limit: 0,
                ..WafConfig::default()
            },
            WafConfig {
                request_body_limit: -1,
                ..WafConfig::default()
            },
            WafConfig {
                response_body_limit: 0,
                ..WafConfig::default()
            },
            WafConfig {
                request_body_limit: 1_073_741_825,
                ..WafConfig::default()
            },
        ] {
            let error = Transaction::try_with_config("invalid-limit", Arc::new(config))
                .err()
                .unwrap();
            assert!(!error.to_string().is_empty());
        }
    }

    #[test]
    fn try_with_config_accepts_a_valid_limit_and_processes_the_body() {
        let config = WafConfig {
            request_body_access: true,
            request_body_limit: 1024,
            ..WafConfig::default()
        };
        let mut tx = Transaction::try_with_config("valid-limit", Arc::new(config)).unwrap();
        tx.add_request_header("Content-Type", "application/x-www-form-urlencoded");
        tx.process_request_headers();
        assert_eq!(tx.process_request_body(b"name=value"), None);

        assert_eq!(
            tx.get_variable(RuleVariable::ArgsPost, Some("name")).as_deref(),
            Some("value")
        );
    }

    #[test]
    #[should_panic(expected = "invalid WAF configuration")]
    fn with_config_panics_on_a_zero_body_limit() {
        let config = WafConfig {
            request_body_limit: 0,
            ..WafConfig::default()
        };
        let _unused = Transaction::with_config("zero-limit", Arc::new(config));
    }

    #[test]
    fn process_uri_keeps_decoded_argument_name_bytes() {
        let waf = Waf::new(WafConfig::default()).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri("/?%ff=a&%fe=b", "GET", "HTTP/1.1");

        let expected = vec![(vec![0xFE], b"b".to_vec()), (vec![0xFF], b"a".to_vec())];
        assert_eq!(byte_entries(&tx, RuleVariable::ArgsGet), expected);
        assert_eq!(byte_entries(&tx, RuleVariable::Args), expected);
    }

    #[test]
    fn urlencoded_body_keeps_decoded_argument_name_bytes() {
        let config = WafConfig {
            request_body_access: true,
            ..WafConfig::default()
        };
        let waf = Waf::new(config).unwrap();
        let mut tx = waf.new_transaction();
        tx.add_request_header("Content-Type", "application/x-www-form-urlencoded");
        tx.process_request_headers();
        assert_eq!(tx.process_request_body(b"%ff=a&%fe=b"), None);

        let expected = vec![(vec![0xFE], b"b".to_vec()), (vec![0xFF], b"a".to_vec())];
        assert_eq!(byte_entries(&tx, RuleVariable::ArgsPost), expected);
        assert_eq!(byte_entries(&tx, RuleVariable::Args), expected);
    }

    #[test]
    fn a_matched_variable_name_stays_charged_while_the_transaction_holds_its_buffer() {
        // A form of one 200,000-byte name whose value matches: `MATCHED_VAR_NAME` grows to the name, and keeps it.
        const BUDGET: usize = 100_000_000;
        let charged_after = |clearing_rule: bool| {
            let rules = format!(
                "SecRequestBodyAccess On\nSecRequestBodyLimit 134217728\nSecRequestBodyInMemoryLimit 134217728\n\
                 SecRule ARGS_POST \"@rx ^v$\" \"id:1,phase:2,pass,nolog\"\n{}",
                if clearing_rule {
                    "SecAction \"id:2,phase:2,pass,nolog\""
                } else {
                    ""
                }
            );
            let waf = build_waf(&rules);
            let mut tx = waf.new_transaction_with_id("name");
            tx.set_body_memory_budget(Some(BUDGET));
            tx.add_request_header("Content-Type", "application/x-www-form-urlencoded");
            tx.process_request_headers();
            tx.process_request_body(format!("{}=v", "k".repeat(200_000)).as_bytes());
            assert!(!tx.rule_evaluation_stopped_by_memory_budget());
            (
                BUDGET - tx.computed.rule_budget.remaining(),
                tx.matched_var_name.allocated_bytes(),
                tx.matched_vars.allocated_bytes(),
            )
        };
        let (before, name, entries) = charged_after(false);
        let (after, kept_name, kept_entries) = charged_after(true);
        // The next rule clears the entries of `MATCHED_VARS` and gives them back, and nothing else: the buffer that
        // holds the name is still there, and still charged, as the buffer of `MATCHED_VAR` is.
        assert!(
            name > 200_000 && kept_name == name,
            "{name} and {kept_name} bytes of name"
        );
        let freed = entries - kept_entries;
        assert!(
            freed > 200_000,
            "the clearing frees the entry, which holds a copy of the name: {freed}"
        );
        // The second rule charges the record of its own match, which is not what is asked here.
        assert!(
            before - after <= freed,
            "the clearing gave back {} bytes and freed {freed}: the buffer of the name is held, and not charged",
            before.saturating_sub(after)
        );
    }

    #[test]
    fn json_body_keeps_decoded_argument_name_bytes() {
        let waf = build_waf(
            "SecRequestBodyAccess On\n\
             SecAction \"id:160,phase:1,ctl:requestBodyProcessor=JSON,pass\"",
        );
        let mut tx = waf.new_transaction_with_id("json-byte-keys");
        tx.process_request_headers();
        assert_eq!(tx.process_request_body(b"{\"k\xff\":1,\"k\xfe\":2}"), None);

        let expected = vec![
            (b"json.k\xfe".to_vec(), b"2".to_vec()),
            (b"json.k\xff".to_vec(), b"1".to_vec()),
        ];
        assert_eq!(byte_entries(&tx, RuleVariable::ArgsPost), expected);
        assert_eq!(byte_entries(&tx, RuleVariable::Args), expected);
    }

    #[test]
    fn json_response_body_keeps_decoded_argument_name_bytes() {
        let waf = build_waf(
            "SecResponseBodyAccess On\n\
             SecResponseBodyMimeType application/json\n\
             SecAction \"id:161,phase:3,ctl:responseBodyProcessor=JSON,pass\"",
        );
        let mut tx = waf.new_transaction_with_id("json-response-byte-keys");
        tx.process_request_headers();
        tx.process_request_body(b"");
        tx.add_response_header("Content-Type", "application/json");
        tx.process_response_headers(200, "HTTP/1.1");
        assert_eq!(tx.process_response_body(b"{\"k\xff\":1,\"k\xfe\":2}"), None);

        let expected = vec![
            (b"json.k\xfe".to_vec(), b"2".to_vec()),
            (b"json.k\xff".to_vec(), b"1".to_vec()),
        ];
        assert_eq!(byte_entries(&tx, RuleVariable::ResponseArgs), expected);
    }

    #[test]
    fn args_key_lookup_folds_case_and_reports_the_original_name() {
        let waf = build_waf("SecRule ARGS:name \"@contains attack\" \"id:170,phase:1,deny,status:403\"");

        for supplied in ["Name", "NAME", "nAmE"] {
            let mut tx = waf.new_transaction_with_id("args-case");
            tx.add_get_argument(supplied, b"an attack");

            assert_eq!(tx.process_request_headers().map(|item| item.rule_id), Some(170));
            assert_eq!(
                tx.get_variable(RuleVariable::MatchedVarName, None).as_deref(),
                Some(format!("ARGS:{supplied}").as_str())
            );
            let matched = tx.matched_rules().first().unwrap();
            assert_eq!(matched.matches.len(), 1);
            assert_eq!(matched.matches.first().map(|item| &*item.key), Some(supplied));
            assert_eq!(
                matched.matches.first().map(|item| item.value.as_slice()),
                Some(&b"an attack"[..])
            );

            let entries = byte_entries(&tx, RuleVariable::Args);
            assert_eq!(entries, [(supplied.as_bytes().to_vec(), b"an attack".to_vec())]);
        }
    }

    #[test]
    fn a_php_name_is_not_one_more_argument() {
        let waf = build_waf(
            "SecArgumentsLimit 2\n\
                 SecRule ARGS:/_/ \"@unconditionalMatch\" \"id:1,phase:1,pass,\
                 setvar:'tx.seen=%{tx.seen} %{MATCHED_VAR_NAME}=%{MATCHED_VAR}',\
                 setvar:'tx.macro=<%{ARGS.a_a}>'\"",
        );
        let mut tx = waf.new_transaction_with_id("php-name");
        tx.process_uri("/?a.a=1&b.b=2&c.c=3", "GET", "HTTP/1.1");
        tx.process_request_headers();
        assert_eq!(tx.args.iter().map(|(key, _)| key).collect::<Vec<_>>(), ["a.a", "b.b"]);
        let logged = tx.audit_log().transaction.request.args;
        assert_eq!(logged.iter().map(|(key, _)| key).collect::<Vec<_>>(), ["a.a", "b.b"]);
        assert_eq!(tx.args_combined_size, 8);
        // Each value is read again after the actions of the one before it.
        assert_eq!(tx.tx.get("seen"), [" ARGS:a_a=1 ARGS:b_b=2"]);
        // A macro reads the names that were sent, as in Go.
        assert_eq!(tx.tx.get("macro"), ["<>"]);
    }

    #[test]
    fn args_names_keep_the_original_spellings() {
        let mut tx = Transaction::new("args-names-case");
        tx.add_get_argument("Name", b"1");
        tx.add_get_argument("NAME", b"2");
        tx.add_get_argument("other", b"3");

        let matches = tx.find_matches(&VariableSpec::new(RuleVariable::ArgsNames));
        let mut names: Vec<_> = matches.iter().map(|item| item.value.clone()).collect();
        names.sort();
        assert_eq!(names, [b"NAME".to_vec(), b"Name".to_vec(), b"other".to_vec()]);
        assert!(matches.iter().all(|item| item.variable == RuleVariable::ArgsNames));
    }

    #[test]
    fn args_post_key_lookup_folds_case() {
        let waf = build_waf(
            "SecRequestBodyAccess On\n\
             SecRule ARGS_POST:password \"@contains secret\" \"id:171,phase:2,deny,status:403\"",
        );
        let mut tx = waf.new_transaction_with_id("args-post-case");
        tx.add_request_header("Content-Type", b"application/x-www-form-urlencoded");
        tx.process_request_headers();

        assert_eq!(
            tx.process_request_body(b"Password=mysecret").map(|item| item.rule_id),
            Some(171)
        );
        assert_eq!(
            tx.matched_rules()
                .first()
                .and_then(|matched| matched.matches.first())
                .map(|item| &*item.key),
            Some("Password")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::ArgsPost, Some("password")).as_deref(),
            Some("mysecret")
        );
    }

    #[test]
    fn args_path_key_lookup_folds_case() {
        let waf = build_waf("SecRule ARGS_PATH:route \"@contains admin\" \"id:172,phase:1,deny,status:403\"");
        let mut tx = waf.new_transaction_with_id("args-path-case");
        tx.add_path_argument("Route", b"admin area");

        assert_eq!(tx.process_request_headers().map(|item| item.rule_id), Some(172));
        assert_eq!(
            tx.matched_rules()
                .first()
                .and_then(|matched| matched.matches.first())
                .map(|item| &*item.key),
            Some("Route")
        );
    }

    #[test]
    fn multipart_names_and_file_sizes_fold_case() {
        let upload_dir = tempfile::tempdir().unwrap();
        let rules = format!("SecRequestBodyAccess On\nSecUploadDir {}", upload_dir.path().display());
        let waf = build_waf(&rules);
        let mut tx = waf.new_transaction_with_id("multipart-case");
        tx.add_request_header("Content-Type", b"multipart/form-data; boundary=boundary");
        tx.process_request_headers();

        let body = b"--boundary\r\n\
Content-Disposition: form-data; name=\"Message\"; filename=\"Legacy.TXT\"\r\n\
Content-Type: application/octet-stream\r\n\
\r\n\
payload\r\n\
--boundary--";
        assert_eq!(tx.process_request_body(body), None);

        assert_eq!(
            tx.get_variable(RuleVariable::MultipartName, Some("message")).as_deref(),
            Some("Message")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::FilesSizes, Some("message")).as_deref(),
            Some("7")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::FilesSizes, Some("MESSAGE")).as_deref(),
            Some("7")
        );
    }

    #[test]
    fn audit_files_report_sizes_for_non_utf8_filenames() {
        let upload_dir = tempfile::tempdir().unwrap();
        let config = WafConfig {
            request_body_access: true,
            upload_dir: upload_dir.path().to_string_lossy().into_owned(),
            audit_log_parts: crate::types::parse_audit_log_parts("AJZ").unwrap(),
            ..WafConfig::default()
        };
        let mut tx = Transaction::with_config("audit-file-sizes", Arc::new(config));
        tx.add_request_header("Content-Type", b"multipart/form-data; boundary=boundary");
        tx.process_request_headers();

        let body = b"--boundary\r\n\
Content-Disposition: form-data; name=\"raw\"; filename=\"\xff.bin\"\r\n\
\r\n\
123456\r\n\
--boundary\r\n\
Content-Disposition: form-data; name=\"text\"; filename=\"ok.txt\"\r\n\
\r\n\
12\r\n\
--boundary--";
        assert_eq!(tx.process_request_body(body), None);

        let log = tx.audit_log();
        let files = log.transaction.request.files.unwrap();
        let raw = files.iter().find(|file| file.name == "\u{fffd}.bin").unwrap();
        // Only the size lookup uses the raw bytes; the name stays the lossy text view.
        assert_eq!(raw.size, 6);
        assert_eq!(
            files.iter().find(|file| file.name == "ok.txt").map(|file| file.size),
            Some(2)
        );
    }

    #[test]
    fn audit_log_records_the_request_target_as_sent() {
        let mut tx = Transaction::new("audit-target");
        tx.process_uri("http://h/a%20b c?x=%41", "GET", "HTTP/1.1");
        assert_eq!(tx.audit_log().transaction.request.uri, "http://h/a%20b c?x=%41");

        // A connector that only sets `REQUEST_URI` still gets it recorded.
        let mut tx = Transaction::new("audit-target-set");
        tx.set_request_uri("/set");
        assert_eq!(tx.audit_log().transaction.request.uri, "/set");
    }

    #[test]
    fn request_xml_key_lookup_folds_case() {
        let mut tx = Transaction::new("xml-case");
        tx.request_xml.add("Secret", b"value");

        let matches = tx.find_matches(&VariableSpec::new_string(RuleVariable::RequestXML, "secret".to_owned()));

        assert_eq!(matches.len(), 1);
        assert_eq!(matches.first().map(|item| &*item.key), Some("Secret"));
        assert_eq!(matches.first().map(|item| item.value.as_slice()), Some(&b"value"[..]));
    }

    #[test]
    fn response_args_key_lookup_folds_case() {
        let waf = build_waf(
            "SecResponseBodyAccess On\n\
             SecResponseBodyMimeType application/json\n\
             SecAction \"id:173,phase:3,ctl:responseBodyProcessor=JSON,pass\"\n\
             SecRule RESPONSE_ARGS:json.admin \"@streq true\" \"id:174,phase:4,deny,status:403\"",
        );
        let mut tx = waf.new_transaction_with_id("response-args-case");
        tx.process_request_headers();
        tx.process_request_body(b"");
        tx.add_response_header("Content-Type", "application/json");
        tx.process_response_headers(200, "HTTP/1.1");

        assert_eq!(
            tx.process_response_body(br#"{"Admin":true}"#).map(|item| item.rule_id),
            Some(174)
        );
        assert_eq!(
            tx.matched_rules()
                .iter()
                .find(|matched| matched.rule_id() == 174)
                .and_then(|matched| matched.matches.first())
                .map(|item| &*item.key),
            Some("json.Admin")
        );
    }

    #[test]
    fn case_sensitive_args_keys_option_limits_sensitivity_to_arguments() {
        let rule = "SecRule ARGS:password \"@contains secret\" \"id:175,phase:1,deny,status:403\"";

        let default_waf = build_waf(rule);

        let mut parser = crate::seclang::Parser::new();
        parser.config_mut().case_sensitive_args_keys = true;
        parser.from_string(rule).unwrap();
        let strict_waf = parser.into_waf().unwrap();

        let mut tx = default_waf.new_transaction_with_id("args-default-case");
        tx.add_get_argument("Password", b"a secret");
        assert_eq!(tx.process_request_headers().map(|item| item.rule_id), Some(175));

        let mut tx = strict_waf.new_transaction_with_id("args-strict-case");
        tx.add_get_argument("Password", b"a secret");
        tx.add_request_header("X-Trace", b"value");

        assert_eq!(tx.process_request_headers(), None);
        assert_eq!(
            tx.get_variable(RuleVariable::ArgsGet, Some("Password")).as_deref(),
            Some("a secret")
        );
        assert_eq!(tx.get_variable(RuleVariable::ArgsGet, Some("password")), None);
        let exact = VariableSpec::new_string(RuleVariable::Args, "Password".to_owned());
        let folded = VariableSpec::new_string(RuleVariable::Args, "password".to_owned());
        assert_eq!(tx.find_matches(&exact).len(), 1);
        assert!(tx.find_matches(&folded).is_empty());
        // Collections other than the arguments stay case-insensitive, as in Go.
        assert_eq!(
            tx.get_variable(RuleVariable::RequestHeaders, Some("x-trace"))
                .as_deref(),
            Some("value")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::RequestHeaders, Some("X-TRACE"))
                .as_deref(),
            Some("value")
        );
    }

    #[test]
    fn args_regex_key_selector_ignores_case_in_default_mode() {
        for pattern in ["userId", "userid"] {
            let waf = build_waf(&format!(
                "SecRule ARGS:/^{pattern}$/ \"@contains attack\" \"id:176,phase:1,deny,status:403\""
            ));
            for supplied in ["USERID", "UserId", "userId", "userid"] {
                let mut tx = waf.new_transaction_with_id("args-regex-default");
                tx.add_get_argument(supplied, b"an attack");
                assert_eq!(
                    tx.process_request_headers().map(|item| item.rule_id),
                    Some(176),
                    "{pattern} against {supplied}"
                );
                assert_eq!(
                    tx.matched_rules()
                        .first()
                        .and_then(|matched| matched.matches.first())
                        .map(|item| &*item.key),
                    Some(supplied)
                );
            }
        }
    }

    #[test]
    fn args_regex_key_selector_is_exact_in_strict_mode() {
        let mut parser = crate::seclang::Parser::new();
        parser.config_mut().case_sensitive_args_keys = true;
        parser
            .from_string("SecRule ARGS:/^userId$/ \"@contains attack\" \"id:177,phase:1,deny,status:403\"")
            .unwrap();
        let waf = parser.into_waf().unwrap();

        for supplied in ["USERID", "UserId"] {
            let mut tx = waf.new_transaction_with_id("args-regex-strict-miss");
            tx.add_get_argument(supplied, b"an attack");
            assert_eq!(tx.process_request_headers(), None, "{supplied}");
        }

        let mut tx = waf.new_transaction_with_id("args-regex-strict-hit");
        tx.add_get_argument("userId", b"an attack");
        assert_eq!(tx.process_request_headers().map(|item| item.rule_id), Some(177));
    }

    #[test]
    fn case_folding_keeps_invalid_utf8_keys_distinct() {
        let mut tx = Transaction::new("invalid-utf8-case");
        tx.add_get_argument(b"Id\xff", b"one");
        tx.add_get_argument(b"ID\xff", b"two");
        tx.add_get_argument(b"Id\xfe", b"three");

        let entries = byte_entries(&tx, RuleVariable::ArgsGet);
        assert_eq!(
            entries,
            [
                (b"ID\xff".to_vec(), b"two".to_vec()),
                (b"Id\xfe".to_vec(), b"three".to_vec()),
                (b"Id\xff".to_vec(), b"one".to_vec()),
            ]
        );

        let map = match tx.collection(RuleVariable::ArgsGet) {
            Some(VariableCollection::Map(map)) => Some(map),
            _ => None,
        }
        .unwrap();
        // The two ASCII case variants fold into one lookup bucket but stay separate entries.
        assert_eq!(map.len(), 2);
        assert_eq!(map.values(b"id\xff").count(), 2);
        assert_eq!(map.values(b"ID\xff").count(), 2);
        assert_eq!(map.values(b"id\xfe").count(), 1);
        // Distinct invalid byte sequences are not merged by lowercasing.
        assert_eq!(map.values(b"id\xfd").count(), 0);
    }

    #[test]
    fn stores_and_matches_byte_arguments() {
        let mut tx = Transaction::new("tx-1");
        tx.add_get_argument("id", b"\xff");
        tx.add_path_argument("route", "admin");
        let spec = VariableSpec::new_string(RuleVariable::Args, "id".to_owned());
        tx.set_request_uri(b"/\xff");
        let uri_spec = VariableSpec::new(RuleVariable::RequestURI);

        assert_eq!(tx.id(), "tx-1");
        assert_eq!(
            tx.find_matches(&spec).first().map(|matched| matched.value.as_slice()),
            Some(&b"\xff"[..])
        );
        assert_eq!(
            tx.get_variable(RuleVariable::Args, Some("id")).as_deref(),
            Some("\u{fffd}")
        );
        assert_eq!(
            tx.find_matches(&uri_spec)
                .first()
                .map(|matched| matched.value.as_slice()),
            Some(&b"/\xff"[..])
        );
        assert_eq!(
            tx.get_variable(RuleVariable::RequestURI, None).as_deref(),
            Some("/\u{fffd}")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::ArgsCombinedSize, None).as_deref(),
            Some("13")
        );
    }

    #[test]
    fn enforces_argument_limit_and_tracks_dropped_arguments() {
        let config = WafConfig {
            argument_limit: 1,
            ..WafConfig::default()
        };
        let mut tx = Transaction::with_config("tx-2", Arc::new(config));
        tx.add_get_argument("id", "1");
        tx.add_get_argument("dropped", "2");
        tx.add_post_argument("name", "a");

        assert!(tx.arguments_limit_reached());
        assert_eq!(tx.get_variable(RuleVariable::ArgsGet, Some("dropped")), None);
        assert_eq!(
            tx.get_variable(RuleVariable::ArgsPost, Some("name")).as_deref(),
            Some("a")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::ArgsCombinedSize, None).as_deref(),
            Some("8")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::ArgumentsLimitReached, None).as_deref(),
            Some("1")
        );
    }

    #[test]
    fn process_uri_stops_decoding_query_arguments_at_the_limit() {
        let config = WafConfig {
            argument_limit: 2,
            ..WafConfig::default()
        };
        let mut tx = Transaction::with_config("tx-query-limit", Arc::new(config));
        tx.process_uri("/p?a=1&b=2&c=3&d=4", "GET", "HTTP/1.1");

        assert!(tx.arguments_limit_reached());
        assert_eq!(tx.args_get.value_count(), 2);
        assert_eq!(tx.get_variable(RuleVariable::ArgsGet, Some("a")).as_deref(), Some("1"));
        assert_eq!(tx.get_variable(RuleVariable::ArgsGet, Some("b")).as_deref(), Some("2"));
        assert_eq!(tx.get_variable(RuleVariable::ArgsGet, Some("c")), None);
        assert_eq!(tx.get_variable(RuleVariable::ArgsGet, Some("d")), None);
        assert_eq!(
            tx.get_variable(RuleVariable::ArgsCombinedSize, None).as_deref(),
            Some("4")
        );
    }

    #[test]
    fn urlencoded_body_stops_decoding_post_arguments_at_the_limit() {
        let config = WafConfig {
            argument_limit: 2,
            request_body_access: true,
            ..WafConfig::default()
        };
        let mut tx = Transaction::with_config("tx-body-limit", Arc::new(config));
        tx.add_request_header("Content-Type", "application/x-www-form-urlencoded");
        tx.process_request_headers();
        assert_eq!(tx.process_request_body(b"a=1&b=2&c=3&d=4"), None);

        assert!(tx.arguments_limit_reached());
        assert_eq!(tx.args_post.value_count(), 2);
        assert_eq!(tx.get_variable(RuleVariable::ArgsPost, Some("a")).as_deref(), Some("1"));
        assert_eq!(tx.get_variable(RuleVariable::ArgsPost, Some("b")).as_deref(), Some("2"));
        assert_eq!(tx.get_variable(RuleVariable::ArgsPost, Some("c")), None);
        assert_eq!(tx.get_variable(RuleVariable::ArgsPost, Some("d")), None);
        assert_eq!(
            tx.get_variable(RuleVariable::ArgsCombinedSize, None).as_deref(),
            Some("4")
        );
    }

    #[test]
    fn query_limit_counts_arguments_already_present() {
        let config = WafConfig {
            argument_limit: 2,
            ..WafConfig::default()
        };
        let mut tx = Transaction::with_config("tx-query-prefilled", Arc::new(config));
        tx.add_get_argument("pre", "0");
        tx.process_uri("/p?a=1&b=2", "GET", "HTTP/1.1");

        assert!(tx.arguments_limit_reached());
        assert_eq!(tx.args_get.value_count(), 2);
        assert_eq!(tx.get_variable(RuleVariable::ArgsGet, Some("a")).as_deref(), Some("1"));
        assert_eq!(tx.get_variable(RuleVariable::ArgsGet, Some("b")), None);
    }

    #[test]
    fn query_limit_is_not_flagged_when_the_query_fits_exactly() {
        let config = WafConfig {
            argument_limit: 2,
            ..WafConfig::default()
        };
        let mut fits = Transaction::with_config("tx-query-fits", Arc::new(config));
        fits.process_uri("/p?a=1&b=2", "GET", "HTTP/1.1");

        assert!(!fits.arguments_limit_reached());
        assert_eq!(fits.args_get.value_count(), 2);
    }

    #[test]
    fn query_limit_ignores_empty_pairs() {
        let config = WafConfig {
            argument_limit: 2,
            ..WafConfig::default()
        };
        let mut tx = Transaction::with_config("tx-query-empty", Arc::new(config));
        tx.process_uri("/p?&&a=1&&b=2&&", "GET", "HTTP/1.1");

        assert!(!tx.arguments_limit_reached());
        assert_eq!(tx.get_variable(RuleVariable::ArgsGet, Some("a")).as_deref(), Some("1"));
        assert_eq!(tx.get_variable(RuleVariable::ArgsGet, Some("b")).as_deref(), Some("2"));
    }

    #[test]
    fn urlencoded_body_limit_counts_arguments_already_present() {
        let config = WafConfig {
            argument_limit: 2,
            request_body_access: true,
            ..WafConfig::default()
        };
        let mut tx = Transaction::with_config("tx-body-prefilled", Arc::new(config));
        tx.add_post_argument("pre", "0");
        tx.add_request_header("Content-Type", "application/x-www-form-urlencoded");
        tx.process_request_headers();
        assert_eq!(tx.process_request_body(b"a=1&b=2"), None);

        assert!(tx.arguments_limit_reached());
        assert_eq!(tx.args_post.value_count(), 2);
        assert_eq!(tx.get_variable(RuleVariable::ArgsPost, Some("a")).as_deref(), Some("1"));
        assert_eq!(tx.get_variable(RuleVariable::ArgsPost, Some("b")), None);
    }

    #[test]
    fn urlencoded_body_limit_is_not_flagged_when_the_body_fits_exactly() {
        let config = WafConfig {
            argument_limit: 2,
            request_body_access: true,
            ..WafConfig::default()
        };
        // A body can be processed once per transaction, so each case gets its own one.
        let body_tx = |id: &str, body: &[u8]| {
            let mut tx = Transaction::with_config(id, Arc::new(config.clone()));
            tx.add_request_header("Content-Type", "application/x-www-form-urlencoded");
            tx.process_request_headers();
            assert_eq!(tx.process_request_body(body), None);
            tx
        };

        let fits = body_tx("tx-body-fits", b"a=1&b=2");
        assert!(!fits.arguments_limit_reached());
        assert_eq!(fits.args_post.value_count(), 2);

        let empty = body_tx("tx-body-empty", b"&&a=1&&b=2&&");
        assert!(!empty.arguments_limit_reached());
        assert_eq!(empty.args_post.value_count(), 2);
    }

    #[test]
    fn argument_adds_stay_linear_when_the_argument_limit_is_raised() {
        // `value_count` runs once per added argument. Summing every key made the loop quadratic (200k arguments
        // took 14 s), so this counts the keys scanned instead of timing: the adds must scan none at all, however
        // many arguments are held, which is O(1) work per add and linear work for the loop.
        use crate::collection::keys_scanned;

        let added = |arguments: usize| {
            let config = WafConfig {
                argument_limit: 2 * arguments,
                ..WafConfig::default()
            };
            let mut tx = Transaction::with_config("tx-linear-args", Arc::new(config));
            let before = keys_scanned();
            for index in 0..arguments {
                tx.add_get_argument(format!("a{index}"), "1");
            }
            let scanned = keys_scanned() - before;
            assert!(!tx.arguments_limit_reached(), "every argument fits the raised limit");
            assert_eq!(tx.args_get.value_count(), arguments);
            (tx, scanned)
        };
        let (_, small) = added(2_000);
        let (mut tx, large) = added(4_000);
        assert_eq!(small, 0, "adding 2000 arguments scanned {small} keys");
        assert_eq!(large, 0, "adding 4000 arguments scanned {large} keys");

        // The counter sees a scan: the oracle visits every key once.
        let before = keys_scanned();
        assert_eq!(tx.args_get.value_count(), tx.args_get.summed_value_count());
        assert_eq!(keys_scanned() - before, 4_000, "the oracle scans each key");

        // The raised limit admits one more.
        tx.add_get_argument("one-more", "1");
        assert_eq!(tx.args_get.value_count(), 4_001);
    }

    #[test]
    fn argument_counts_start_from_zero_on_a_reused_transaction() {
        let waf = Waf::new(WafConfig::default()).unwrap();
        for round in 0..3 {
            let mut tx = waf.new_transaction();
            assert_eq!(tx.args_get.value_count(), 0, "round {round} starts empty");
            assert_eq!(tx.args_post.value_count(), 0, "round {round} starts empty");
            tx.add_get_argument("a", "1");
            tx.add_get_argument("a", "2");
            tx.add_post_argument("b", "1");
            assert_eq!(tx.args_get.value_count(), 2);
            assert_eq!(tx.args_post.value_count(), 1);
            assert_eq!(tx.args.value_count(), tx.args.summed_value_count());
            tx.finish().unwrap();
        }
    }

    #[test]
    fn operator_outputs_clear_stale_tx_capture_variables() {
        let mut tx = Transaction::new("tx-captures");
        for index in 0..10 {
            tx.set_tx_variable(&index.to_string(), b"stale");
        }
        let mut outputs = Outputs::new(true);
        outputs.capture(0, b"current");

        tx.store_operator_outputs(&mut outputs);

        assert_eq!(tx.get_variable(RuleVariable::TX, Some("0")).as_deref(), Some("current"));
        for index in 1..10 {
            assert_eq!(
                tx.get_variable(RuleVariable::TX, Some(&index.to_string())).as_deref(),
                Some("")
            );
        }
    }

    #[test]
    fn capture_reset_rewrites_the_seeded_tx_keys_in_place() {
        let mut tx = Transaction::new("tx-capture-reset");
        for key in ["0", "1", "9", "10"] {
            tx.set_tx_variable(key, "stale");
        }

        tx.reset_matched_vars();

        let entries = byte_entries(&tx, RuleVariable::TX);
        assert_eq!(entries.len(), 11, "the reset must not add or drop TX keys");
        for (key, value) in entries {
            if key == b"10" {
                assert_eq!(value, b"stale".to_vec(), "TX:10 is seeded but not a reset target");
            } else {
                assert!(value.is_empty(), "TX:{} was not cleared", String::from_utf8_lossy(&key));
            }
        }
        assert!(!tx.matched_vars_dirty, "reset marks the per-rule state clean");

        tx.set_tx_variable("0", "next-rule");
        tx.reset_matched_vars();
        assert_eq!(tx.get_variable(RuleVariable::TX, Some("0")).as_deref(), Some(""));
    }

    #[test]
    fn headers_are_case_insensitive_and_name_variables_select_keys() {
        let mut tx = Transaction::new("tx-3");
        tx.add_request_header("X-Trace", b"\xff");
        let spec = VariableSpec::new_string(RuleVariable::RequestHeaders, "x-trace".to_owned());
        let names_spec = VariableSpec::new_string(RuleVariable::RequestHeadersNames, "x-trace".to_owned());

        assert_eq!(
            tx.find_matches(&spec).first().map(|matched| matched.value.as_slice()),
            Some(&b"\xff"[..])
        );
        assert_eq!(
            tx.get_variable(RuleVariable::RequestHeadersNames, Some("x-trace"))
                .as_deref(),
            Some("X-Trace")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::RequestHeadersNames, Some("missing")),
            None
        );
        assert_eq!(
            tx.find_matches(&names_spec)
                .first()
                .map(|matched| matched.value.as_slice()),
            Some(&b"X-Trace"[..])
        );
        assert!(matches!(
            tx.collection(RuleVariable::RequestHeaders),
            Some(VariableCollection::Map(_))
        ));
        assert!(matches!(
            tx.collection(RuleVariable::RequestBody),
            Some(VariableCollection::Single(_))
        ));
        assert_eq!(
            tx.get_variable(RuleVariable::RequestBodyLength, None).as_deref(),
            Some("0")
        );
    }

    #[test]
    fn empty_header_names_are_dropped_from_request_and_response_rules() {
        let waf = build_waf(
            "SecRuleEngine On\n\
             SecRule REQUEST_HEADERS \"@streq ATTACK\" \"id:80,phase:1,pass\"\n\
             SecRule RESPONSE_HEADERS \"@streq ATTACK\" \"id:81,phase:3,pass\"",
        );
        let mut tx = waf.new_transaction_with_id("empty-header-name");
        tx.add_request_header("", b"ATTACK");

        assert!(tx.get_variable(RuleVariable::RequestHeaders, Some("")).is_none());
        assert!(tx.process_request_headers().is_none());

        tx.add_response_header("", b"ATTACK");
        assert!(tx.get_variable(RuleVariable::ResponseHeaders, Some("")).is_none());
        assert!(tx.process_response_headers(200, "HTTP/1.1").is_none());
        assert!(tx.matched_rules().is_empty());
    }

    #[test]
    fn urlencoded_body_populates_arguments_and_runs_phase_two_rules() {
        let waf = build_waf(
            "SecRequestBodyAccess On\n\
             SecRule ARGS_POST \"@contains attack\" \"id:30,phase:2,deny,status:403\"",
        );
        let mut tx = waf.new_transaction_with_id("urlencoded-body");
        tx.add_request_header("Content-Type", b"application/x-www-form-urlencoded; charset=UTF-8");
        tx.process_request_headers();

        let body = b"name=attack&bin=%FF&bad=%G0&empty";
        let interruption = tx.process_request_body(body).unwrap();

        assert_eq!(interruption.rule_id, 30);
        assert_eq!(interruption.status, 403);
        assert_eq!(tx.last_phase(), Some(RulePhase::RequestBody));
        assert_eq!(
            tx.get_variable(RuleVariable::ReqbodyProcessor, None).as_deref(),
            Some("URLENCODED")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::RequestBody, None).as_deref(),
            Some("name=attack&bin=%FF&bad=%G0&empty")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::RequestBodyLength, None),
            Some(body.len().to_string())
        );
        assert_eq!(
            tx.get_variable(RuleVariable::ArgsPost, Some("name")).as_deref(),
            Some("attack")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::ArgsPost, Some("empty")).as_deref(),
            Some("")
        );

        let binary = VariableSpec::new_string(RuleVariable::ArgsPost, "bin".to_owned());
        assert_eq!(
            tx.find_matches(&binary).first().map(|matched| matched.value.as_slice()),
            Some(&b"\xff"[..])
        );
        let invalid_escape = VariableSpec::new_string(RuleVariable::ArgsPost, "bad".to_owned());
        assert_eq!(
            tx.find_matches(&invalid_escape)
                .first()
                .map(|matched| matched.value.as_slice()),
            Some(&b"%G0"[..])
        );
    }

    #[test]
    fn multipart_body_populates_fields_metadata_and_temporary_uploads() {
        let upload_dir = tempfile::tempdir().unwrap();
        let rules = format!(
            "SecRequestBodyAccess On\nSecUploadDir {}\nSecRule ARGS_POST \"@contains hello\" \"id:77,phase:2,deny,status:403\"",
            upload_dir.path().display()
        );
        let waf = build_waf(&rules);
        let mut tx = waf.new_transaction_with_id("multipart-body");
        tx.add_request_header("Content-Type", b"multipart/form-data; boundary=boundary");
        tx.process_request_headers();

        let body = b"--boundary\r\n\
Content-Disposition: form-data; name=\"message\"\r\n\
\r\n\
hello\r\n\
--boundary\r\n\
Content-Disposition: form-data; name=\"upload\"; filename=\"legacy.txt\"; filename*=UTF-8'en'payload.txt\r\n\
Content-Type: application/octet-stream\r\n\
\r\n\
payload\r\n\
--boundary--";
        assert_eq!(tx.process_request_body(body).unwrap().rule_id, 77);

        assert_eq!(
            tx.get_variable(RuleVariable::ReqbodyProcessor, None).as_deref(),
            Some("MULTIPART")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::ArgsPost, Some("message")).as_deref(),
            Some("hello")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::Files, Some("upload")).as_deref(),
            Some("payload.txt")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::FilesNames, Some("upload")).as_deref(),
            Some("upload")
        );
        assert_eq!(tx.files_sizes.get("upload"), ["7", "7"], "one for each filename");
        assert_eq!(
            tx.get_variable(RuleVariable::MultipartFilenameCharset, Some("upload"))
                .as_deref(),
            Some("UTF-8")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::MultipartFilenameLanguage, Some("upload"))
                .as_deref(),
            Some("en")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::MultipartName, Some("message")).as_deref(),
            Some("message")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::MultipartPartHeaders, Some("upload"))
                .as_deref(),
            Some(
                "Content-Disposition: form-data; name=\"upload\"; filename=\"legacy.txt\"; filename*=UTF-8'en'payload.txt"
            )
        );
        // The field `message` (`hello`, 5 bytes) counts as Go counts it, with the file's 7.
        assert_eq!(
            tx.get_variable(RuleVariable::FilesCombinedSize, None).as_deref(),
            Some("12")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::MultipartStrictError, None).as_deref(),
            Some("0")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::MultipartDuplicatePartHeader, None)
                .as_deref(),
            Some("0")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::MultipartInvalidQuoting, None).as_deref(),
            Some("0")
        );

        let path = tx.get_variable(RuleVariable::FilesTmpNames, Some("upload")).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"payload");
        assert!(std::path::Path::new(&path).exists());
        drop(tx);
        assert!(!std::path::Path::new(&path).exists());
    }

    #[test]
    fn multipart_upload_limit_skips_extra_files_and_continues_fields() {
        let upload_dir = tempfile::tempdir().unwrap();
        let config = WafConfig {
            request_body_access: true,
            upload_dir: upload_dir.path().to_string_lossy().into_owned(),
            upload_file_limit: 1,
            ..WafConfig::default()
        };
        let mut tx = Transaction::with_config("multipart-upload-limit", Arc::new(config));
        tx.add_request_header("Content-Type", b"multipart/form-data; boundary=boundary");
        tx.process_request_headers();

        let body = b"--boundary\r\n\
Content-Disposition: form-data; name=\"first\"; filename=\"first.txt\"\r\n\
\r\n\
first\r\n\
--boundary\r\n\
Content-Disposition: form-data; name=\"second\"; filename=\"second.txt\"\r\n\
\r\n\
second\r\n\
--boundary\r\n\
Content-Disposition: form-data; name=\"after\"\r\n\
\r\n\
field value\r\n\
--boundary--";
        assert_eq!(tx.process_request_body(body), None);

        let files = tx.find_matches(&VariableSpec::new_string(RuleVariable::Files, String::new()));
        assert_eq!(
            files.iter().map(|matched| matched.value.as_slice()).collect::<Vec<_>>(),
            [&b"first.txt"[..], &b"second.txt"[..]],
            "past the limit every upload is still recorded in FILES"
        );
        assert_eq!(
            tx.find_matches(&VariableSpec::new_string(RuleVariable::FilesTmpNames, String::new()))
                .len(),
            1,
            "only the first upload is written to disk"
        );
        assert_eq!(
            tx.get_variable(RuleVariable::ArgsPost, Some("after")).as_deref(),
            Some("field value")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::MultipartStrictError, None).as_deref(),
            Some("1")
        );
    }

    #[test]
    fn malformed_multipart_sets_processor_and_strict_errors() {
        let config = WafConfig {
            request_body_access: true,
            ..WafConfig::default()
        };
        let mut tx = Transaction::with_config("malformed-multipart", Arc::new(config));
        tx.add_request_header("Content-Type", b"multipart/form-data; boundary=boundary");
        tx.process_request_headers();

        // Go's `NextPart` reads every preamble line, then wraps EOF; that is the
        // exact error string the processor returns for a body with no delimiter.
        let body = b"just preamble";
        assert_eq!(tx.process_request_body(body), None);
        assert_eq!(tx.get_variable(RuleVariable::ReqbodyError, None).as_deref(), Some("1"));
        assert_eq!(
            tx.get_variable(RuleVariable::ReqbodyProcessorError, None).as_deref(),
            Some("1")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::ReqbodyProcessorErrorMsg, None).as_deref(),
            Some("multipart: NextPart: EOF")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::ReqbodyErrorMsg, None).as_deref(),
            Some("MULTIPART: multipart: NextPart: EOF")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::MultipartStrictError, None).as_deref(),
            Some("1")
        );
    }

    #[test]
    fn multipart_processor_errors_match_go() {
        // Each content type fails at a different point of Go's multipart processor:
        // mime.ParseMediaType, the multipart/media-type check, or multipart.NewReader.
        // Only the media-type check leaves MULTIPART_STRICT_ERROR unset
        // (`internal/bodyprocessors/multipart.go:22-34`, v3.8.1).
        for (content_type, expected, strict) in [
            (b"application/json".as_slice(), "not a multipart body", "0"),
            (
                b"multipart/form-data; boundary=b; boundary=c".as_slice(),
                "mime: duplicate parameter name",
                "1",
            ),
            (
                b"multipart/form-data; boundary=b; boundary".as_slice(),
                "mime: invalid media parameter",
                "1",
            ),
            (b"multipart/form-data".as_slice(), "multipart: boundary is empty", "1"),
        ] {
            let config = WafConfig {
                request_body_access: true,
                ..WafConfig::default()
            };
            let mut tx = Transaction::with_config("multipart-error", Arc::new(config));
            tx.add_request_header("Content-Type", content_type);
            tx.set_request_body_processor("MULTIPART");
            tx.process_request_headers();

            assert_eq!(tx.process_request_body(b"x"), None);
            assert_eq!(tx.get_variable(RuleVariable::ReqbodyError, None).as_deref(), Some("1"));
            assert_eq!(
                tx.get_variable(RuleVariable::ReqbodyProcessorErrorMsg, None).as_deref(),
                Some(expected),
                "{content_type:?}"
            );
            assert_eq!(
                tx.get_variable(RuleVariable::ReqbodyErrorMsg, None).as_deref(),
                Some(format!("MULTIPART: {expected}").as_str()),
                "{content_type:?}"
            );
            assert_eq!(
                tx.get_variable(RuleVariable::MultipartStrictError, None).as_deref(),
                Some(strict),
                "{content_type:?}"
            );
        }
    }

    #[test]
    fn multipart_upload_keep_files_preserves_files_after_transaction_drop() {
        let upload_dir = tempfile::tempdir().unwrap();
        let config = WafConfig {
            request_body_access: true,
            upload_dir: upload_dir.path().to_string_lossy().into_owned(),
            upload_keep_files: UploadKeepFiles::On,
            ..WafConfig::default()
        };
        let mut tx = Transaction::with_config("kept-multipart-upload", Arc::new(config));
        tx.add_request_header("Content-Type", b"multipart/form-data; boundary=boundary");
        tx.process_request_headers();
        let body = b"--boundary\r\n\
Content-Disposition: form-data; name=\"upload\"; filename=\"file.txt\"\r\n\
\r\n\
payload\r\n\
--boundary--";
        assert_eq!(tx.process_request_body(body), None);

        let path = tx.get_variable(RuleVariable::FilesTmpNames, Some("upload")).unwrap();
        drop(tx);
        assert!(std::path::Path::new(&path).exists());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn raw_body_is_selected_by_ctl_and_matches_original_bytes() {
        let waf = build_waf(
            "SecRequestBodyAccess On\n\
             SecAction \"id:31,phase:1,ctl:requestBodyProcessor=RAW,pass\"\n\
             SecRule REQUEST_BODY \"@contains attack\" \"id:32,phase:2,deny,status:403\"",
        );
        let mut tx = waf.new_transaction_with_id("raw-body");
        tx.add_request_header("Content-Type", b"text/plain");
        tx.process_request_headers();

        let body = b"xx\xffattack";
        assert_eq!(tx.process_request_body(body).unwrap().rule_id, 32);

        assert_eq!(
            tx.get_variable(RuleVariable::ReqbodyProcessor, None).as_deref(),
            Some("RAW")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::RequestBodyLength, None).as_deref(),
            Some("9")
        );
        assert_eq!(
            tx.find_matches(&VariableSpec::new(RuleVariable::RequestBody))
                .first()
                .map(|matched| matched.value.as_slice()),
            Some(&body[..])
        );
    }

    #[test]
    fn a_request_body_limit_lowered_by_ctl_rejects_a_body_that_reaches_it() {
        let waf = build_waf(
            "SecRequestBodyAccess On\n\
             SecAction \"id:33,phase:1,ctl:requestBodyLimit=4,ctl:requestBodyProcessor=RAW,pass\"",
        );
        let mut tx = waf.new_transaction_with_id("body-limit-reject");
        tx.process_request_headers();
        assert_eq!(tx.request_body_limit(), 4);

        let interruption = tx.process_request_body(b"body").unwrap();

        assert_eq!(interruption.rule_id, 0);
        assert_eq!(interruption.action, "deny");
        assert_eq!(interruption.status, 413);
        assert_eq!(
            tx.get_variable(RuleVariable::InboundDataError, None).as_deref(),
            Some("1")
        );
        assert_eq!(tx.get_variable(RuleVariable::RequestBody, None).as_deref(), Some(""));
    }

    /// Build a transaction without config validation so zero limits stay testable.
    fn transaction_with_unvalidated_config(id: &str, config: WafConfig) -> Transaction {
        Transaction::with_rules(Arc::new(config), Arc::new(RuleGroup::new()), id)
    }

    /// Build a transaction that inspects a RAW request body with the supplied limits.
    fn request_body_transaction(id: &str, limit: i64, action: BodyLimitAction) -> Transaction {
        let config = WafConfig {
            request_body_access: true,
            request_body_limit: limit,
            request_body_limit_action: action,
            ..WafConfig::default()
        };
        let mut tx = transaction_with_unvalidated_config(id, config);
        tx.process_request_headers();
        tx.set_request_body_processor("RAW");
        tx
    }

    /// Build a transaction from `config` and run it through the request phases and the headers of a
    /// `text/plain` response.
    fn response_transaction(id: &str, config: WafConfig) -> Transaction {
        let mut tx = transaction_with_unvalidated_config(id, config);
        tx.process_request_headers();
        tx.process_request_body(b"");
        tx.add_response_header("Content-Type", "text/plain");
        tx.process_response_headers(200, "HTTP/1.1");
        tx
    }

    /// Build a transaction that buffers a `text/plain` response body with the supplied limits.
    fn response_body_transaction(id: &str, limit: i64, action: BodyLimitAction) -> Transaction {
        let config = WafConfig {
            response_body_access: true,
            response_body_limit: limit,
            response_body_limit_action: action,
            response_body_mime_types: vec!["text/plain".to_owned()],
            ..WafConfig::default()
        };
        response_transaction(id, config)
    }

    #[test]
    fn request_body_limit_reject_boundaries() {
        let mut tx = request_body_transaction("request-limit-below", 4, BodyLimitAction::Reject);
        assert_eq!(tx.process_request_body(b"abc"), None);
        assert_eq!(
            tx.get_variable(RuleVariable::InboundDataError, None).as_deref(),
            Some("0")
        );
        assert_eq!(tx.get_variable(RuleVariable::RequestBody, None).as_deref(), Some("abc"));
        assert_eq!(
            tx.request_body_stats(),
            BodyIngestionStats {
                supplied: 3,
                retained: 3,
                inspected: 3,
                truncated: false,
                spilled: false,
            }
        );

        let mut tx = request_body_transaction("request-limit-equal", 4, BodyLimitAction::Reject);
        assert_eq!(tx.process_request_body(b"abcd").map(|item| item.status), Some(413));
        assert_eq!(
            tx.get_variable(RuleVariable::InboundDataError, None).as_deref(),
            Some("1")
        );
        assert_eq!(tx.get_variable(RuleVariable::RequestBody, None).as_deref(), Some(""));
        assert_eq!(
            tx.request_body_stats(),
            BodyIngestionStats {
                supplied: 4,
                retained: 0,
                inspected: 0,
                truncated: true,
                spilled: false,
            }
        );

        let mut tx = request_body_transaction("request-limit-above", 4, BodyLimitAction::Reject);
        assert_eq!(tx.process_request_body(b"abcde").map(|item| item.status), Some(413));
        assert_eq!(tx.request_body_stats().supplied, 5);
        assert_eq!(tx.request_body_stats().retained, 0);
        assert!(tx.request_body_stats().truncated);

        let mut tx = request_body_transaction("request-limit-zero", 0, BodyLimitAction::Reject);
        assert_eq!(tx.process_request_body(b"a").map(|item| item.status), Some(413));
        assert_eq!(
            tx.get_variable(RuleVariable::InboundDataError, None).as_deref(),
            Some("1")
        );
        assert_eq!(tx.request_body_stats().retained, 0);
        assert!(tx.request_body_stats().truncated);

        // An empty body never crosses the limit, even at zero.
        let mut tx = request_body_transaction("request-limit-zero-empty", 0, BodyLimitAction::Reject);
        assert_eq!(tx.process_request_body(b""), None);
        assert_eq!(
            tx.get_variable(RuleVariable::InboundDataError, None).as_deref(),
            Some("0")
        );
        assert_eq!(tx.request_body_stats(), BodyIngestionStats::default());
    }

    #[test]
    fn request_body_limit_process_partial_boundaries() {
        let mut tx = request_body_transaction("request-partial-below", 4, BodyLimitAction::ProcessPartial);
        assert_eq!(tx.process_request_body(b"abc"), None);
        assert_eq!(
            tx.get_variable(RuleVariable::InboundDataError, None).as_deref(),
            Some("0")
        );
        assert_eq!(tx.get_variable(RuleVariable::RequestBody, None).as_deref(), Some("abc"));
        assert_eq!(tx.request_body_stats().inspected, 3);
        assert!(!tx.request_body_stats().truncated);

        let mut tx = request_body_transaction("request-partial-equal", 4, BodyLimitAction::ProcessPartial);
        assert_eq!(tx.process_request_body(b"abcd"), None);
        assert_eq!(
            tx.get_variable(RuleVariable::InboundDataError, None).as_deref(),
            Some("1")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::RequestBody, None).as_deref(),
            Some("abcd")
        );
        assert_eq!(tx.request_body_stats().retained, 4);
        assert_eq!(tx.request_body_stats().inspected, 4);
        assert!(!tx.request_body_stats().truncated);

        let mut tx = request_body_transaction("request-partial-above", 4, BodyLimitAction::ProcessPartial);
        assert_eq!(tx.process_request_body(b"abcde"), None);
        assert_eq!(
            tx.get_variable(RuleVariable::InboundDataError, None).as_deref(),
            Some("1")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::RequestBody, None).as_deref(),
            Some("abcd")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::RequestBodyLength, None).as_deref(),
            Some("4")
        );
        assert_eq!(tx.request_body_stats().supplied, 5);
        assert_eq!(tx.request_body_stats().retained, 4);
        assert_eq!(tx.request_body_stats().inspected, 4);
        assert!(tx.request_body_stats().truncated);

        let mut tx = request_body_transaction("request-partial-zero", 0, BodyLimitAction::ProcessPartial);
        assert_eq!(tx.process_request_body(b"a"), None);
        assert_eq!(
            tx.get_variable(RuleVariable::InboundDataError, None).as_deref(),
            Some("1")
        );
        assert_eq!(tx.get_variable(RuleVariable::RequestBody, None).as_deref(), Some(""));
        assert_eq!(tx.request_body_stats().supplied, 1);
        assert_eq!(tx.request_body_stats().retained, 0);
        assert_eq!(tx.request_body_stats().inspected, 0);
        assert!(tx.request_body_stats().truncated);

        let mut tx = request_body_transaction("request-partial-zero-empty", 0, BodyLimitAction::ProcessPartial);
        assert_eq!(tx.process_request_body(b""), None);
        assert_eq!(
            tx.get_variable(RuleVariable::InboundDataError, None).as_deref(),
            Some("0")
        );
        assert_eq!(tx.request_body_stats(), BodyIngestionStats::default());
    }

    #[test]
    fn detection_only_process_partial_request_limit_inspects_the_truncated_prefix() {
        // Go sets INBOUND_DATA_ERROR and truncates under ProcessPartial without
        // interrupting (`internal/corazawaf/transaction.go:992-1003`); DetectionOnly
        // only changes whether an interruption would be enforced.
        let config = WafConfig {
            rule_engine: RuleEngineStatus::DetectionOnly,
            request_body_access: true,
            request_body_limit: 4,
            request_body_limit_action: BodyLimitAction::ProcessPartial,
            ..WafConfig::default()
        };
        let mut tx = Transaction::with_config("detection-only-partial", Arc::new(config));
        tx.process_request_headers();
        tx.set_request_body_processor("RAW");

        assert_eq!(tx.process_request_body(b"attack"), None);
        assert_eq!(tx.would_be_interruption(), None);
        assert_eq!(
            tx.get_variable(RuleVariable::InboundDataError, None).as_deref(),
            Some("1")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::RequestBody, None).as_deref(),
            Some("atta")
        );
        assert_eq!(tx.request_body_stats().inspected, 4);
        assert!(tx.request_body_stats().truncated);
    }

    #[test]
    fn request_body_ingestion_is_single_shot_unlike_go_chunked_writes() {
        // Go appends every WriteRequestBody chunk to one buffer
        // (`internal/corazawaf/transaction.go:992`). This runtime takes the whole body
        // in one call and ignores a later one because phase 2 already ran, so the limit
        // boundary is always crossed inside a single call.
        let mut tx = request_body_transaction("single-shot", 8, BodyLimitAction::Reject);
        assert_eq!(tx.process_request_body(b"abcd"), None);
        assert_eq!(tx.process_request_body(b"efgh"), None);

        assert_eq!(
            tx.get_variable(RuleVariable::RequestBody, None).as_deref(),
            Some("abcd")
        );
        assert_eq!(tx.request_body_stats().supplied, 4);
        assert!(!tx.request_body_stats().truncated);
    }

    #[test]
    fn request_body_without_a_processor_is_retained_but_not_inspected() {
        // The one-byte memory limit forces a spill, so a replay would read the file.
        let config = WafConfig {
            request_body_access: true,
            request_body_limit: 8,
            request_body_in_memory_limit: 1,
            ..WafConfig::default()
        };
        let mut tx = Transaction::with_config("request-no-processor", Arc::new(config));
        tx.process_request_headers();

        assert_eq!(tx.process_request_body(b"abc"), None);
        assert_eq!(tx.get_variable(RuleVariable::RequestBody, None).as_deref(), Some(""));
        assert_eq!(
            tx.request_body_stats(),
            BodyIngestionStats {
                supplied: 3,
                retained: 3,
                inspected: 0,
                truncated: false,
                spilled: true,
            }
        );
        assert_eq!(tx.request_body_buffer.replay_count(), 0);
    }

    #[test]
    fn request_body_is_not_buffered_or_audited_when_access_is_off() {
        // A one-byte in-memory limit makes any retained byte spill, so a missing spill
        // path proves admission never happened.
        let config = WafConfig {
            request_body_access: false,
            request_body_limit: 16,
            request_body_in_memory_limit: 1,
            audit_engine: AuditEngineStatus::On,
            audit_log_parts: vec![AuditLogPart::Header, AuditLogPart::RequestBody, AuditLogPart::EndMarker],
            ..WafConfig::default()
        };
        let mut tx = Transaction::with_config("request-audit-access-off", Arc::new(config));
        tx.process_request_headers();

        assert_eq!(tx.process_request_body(b"audited"), None);
        assert_eq!(tx.get_variable(RuleVariable::RequestBody, None).as_deref(), Some(""));
        assert_eq!(tx.request_body_stats(), BodyIngestionStats::default());
        assert_eq!(tx.audit_log().transaction.request.body, "");
        assert!(tx.request_body_spill_path().is_none());
    }

    #[test]
    fn request_body_limit_is_not_applied_when_access_is_off() {
        for action in [BodyLimitAction::Reject, BodyLimitAction::ProcessPartial] {
            let config = WafConfig {
                request_body_access: false,
                request_body_limit: 4,
                request_body_limit_action: action,
                ..WafConfig::default()
            };
            let mut tx = Transaction::with_config("request-limit-access-off", Arc::new(config));
            tx.process_request_headers();

            assert_eq!(tx.process_request_body(b"attack"), None);
            assert_eq!(
                tx.get_variable(RuleVariable::InboundDataError, None).as_deref(),
                Some("0")
            );
            assert_eq!(tx.request_body_stats(), BodyIngestionStats::default());
            assert!(!tx.request_body_stats().truncated);
        }
    }

    #[test]
    fn request_body_is_not_buffered_when_the_rule_engine_is_off() {
        let config = WafConfig {
            rule_engine: RuleEngineStatus::Off,
            request_body_access: true,
            request_body_limit: 16,
            request_body_in_memory_limit: 1,
            audit_engine: AuditEngineStatus::On,
            audit_log_parts: vec![AuditLogPart::Header, AuditLogPart::RequestBody, AuditLogPart::EndMarker],
            ..WafConfig::default()
        };
        let mut tx = Transaction::with_config("request-engine-off", Arc::new(config));
        // `begin_phase` returns false while the rule engine is off, so no phase starts.
        tx.process_request_headers();
        assert_eq!(tx.last_phase(), None);

        assert_eq!(tx.process_request_body(b"audited"), None);
        assert_eq!(tx.request_body_stats(), BodyIngestionStats::default());
        assert_eq!(tx.audit_log().transaction.request.body, "");
        assert!(tx.request_body_spill_path().is_none());
    }

    #[test]
    fn response_body_with_access_off_is_not_buffered_audited_or_limited() {
        let config = WafConfig {
            response_body_access: false,
            response_body_limit: 4,
            response_body_limit_action: BodyLimitAction::Reject,
            response_body_mime_types: vec!["text/plain".to_owned()],
            audit_engine: AuditEngineStatus::On,
            audit_log_parts: vec![
                AuditLogPart::Header,
                AuditLogPart::IntermediaryResponseBody,
                AuditLogPart::EndMarker,
            ],
            ..WafConfig::default()
        };
        let mut tx = response_transaction("response-access-off", config);

        assert_eq!(tx.process_response_body(b"attack"), None);
        assert_eq!(
            tx.get_variable(RuleVariable::OutboundDataError, None).as_deref(),
            Some("0")
        );
        assert_eq!(tx.response_body_stats(), BodyIngestionStats::default());
        assert_eq!(tx.audit_log().transaction.response.unwrap().body, "");
    }

    #[test]
    fn audit_part_g_is_empty_and_only_e_carries_the_response_body() {
        let config = WafConfig {
            response_body_access: true,
            response_body_limit: 16,
            response_body_mime_types: vec!["text/plain".to_owned()],
            audit_engine: AuditEngineStatus::On,
            audit_log_parts: crate::types::parse_audit_log_parts("ABCDEFGHZ").unwrap(),
            ..WafConfig::default()
        };
        let mut tx = response_transaction("audit-part-g", config);
        tx.process_response_body(b"secret");

        let log = tx.audit_log();
        assert_eq!(log.transaction.response.as_ref().unwrap().body, "secret");
        let native = log.format(crate::types::AuditLogFormat::Native);
        assert!(native.contains("-E--\nsecret\n"), "part E holds the body: {native}");
        assert!(native.contains("-G--\n\n"), "part G stays empty: {native}");
    }

    #[test]
    fn request_body_spills_to_a_temporary_file_and_replays_to_processor_and_audit() {
        let config = WafConfig {
            request_body_access: true,
            request_body_limit: 16,
            request_body_in_memory_limit: 2,
            audit_engine: AuditEngineStatus::On,
            audit_log_parts: vec![AuditLogPart::Header, AuditLogPart::RequestBody, AuditLogPart::EndMarker],
            ..WafConfig::default()
        };
        let mut tx = Transaction::with_config("request-spill", Arc::new(config));
        tx.process_request_headers();
        tx.set_request_body_processor("RAW");

        assert_eq!(tx.process_request_body(b"0123456789"), None);
        assert_eq!(
            tx.get_variable(RuleVariable::RequestBody, None).as_deref(),
            Some("0123456789")
        );
        assert_eq!(
            tx.request_body_stats(),
            BodyIngestionStats {
                supplied: 10,
                retained: 10,
                inspected: 10,
                truncated: false,
                spilled: true,
            }
        );
        assert_eq!(tx.audit_log().transaction.request.body, "0123456789");

        let path = tx.request_body_spill_path().unwrap().to_owned();
        assert!(path.exists(), "spill file {path:?} should exist");
        drop(tx);
        assert!(
            !path.exists(),
            "spill file {path:?} should be removed with the transaction"
        );
    }

    #[test]
    fn default_in_memory_limit_keeps_a_body_above_128_kib_in_memory() {
        // The unset default follows the raised body limit, so a body above 128 KiB stays
        // in memory instead of spilling at a fixed 128 KiB threshold.
        let config = WafConfig {
            request_body_access: true,
            request_body_limit: 1024 * 1024,
            ..WafConfig::default()
        };
        let mut tx = Transaction::with_config("request-default-memory", Arc::new(config));
        tx.process_request_headers();
        tx.set_request_body_processor("RAW");

        let body = vec![b'a'; 128 * 1024 + 1];
        assert_eq!(tx.process_request_body(&body), None);
        assert!(!tx.request_body_stats().spilled);
        assert_eq!(tx.request_body_stats().retained, u64::try_from(body.len()).unwrap());
        assert_eq!(tx.request_body_stats().inspected, u64::try_from(body.len()).unwrap());
        assert!(!tx.request_body_stats().truncated);
    }

    #[test]
    fn explicit_in_memory_limit_spills_above_the_configured_value() {
        let config = WafConfig {
            request_body_access: true,
            request_body_limit: 1024 * 1024,
            request_body_in_memory_limit: 131_072,
            ..WafConfig::default()
        };
        let mut tx = Transaction::with_config("request-explicit-memory", Arc::new(config));
        tx.process_request_headers();
        tx.set_request_body_processor("RAW");

        let body = vec![b'a'; 131_073];
        assert_eq!(tx.process_request_body(&body), None);
        assert!(tx.request_body_stats().spilled);
        assert_eq!(tx.request_body_stats().retained, u64::try_from(body.len()).unwrap());
        assert_eq!(tx.request_body_stats().inspected, u64::try_from(body.len()).unwrap());
    }

    #[test]
    fn spilled_request_body_replays_through_the_json_processor() {
        let config = WafConfig {
            request_body_access: true,
            request_body_limit: 64,
            request_body_in_memory_limit: 2,
            ..WafConfig::default()
        };
        let mut tx = Transaction::with_config("request-spill-json", Arc::new(config));
        tx.process_request_headers();
        tx.set_request_body_processor("JSON");

        let body = br#"{"user":"attack"}"#;
        assert_eq!(tx.process_request_body(body), None);
        assert!(tx.request_body_stats().spilled);
        assert_eq!(tx.request_body_stats().inspected, u64::try_from(body.len()).unwrap());
        assert_eq!(
            tx.get_variable(RuleVariable::ArgsPost, Some("json.user")).as_deref(),
            Some("attack")
        );
    }

    #[test]
    fn detection_only_records_body_limit_rejection_and_processes_partial_body() {
        let waf = build_waf(
            "SecRuleEngine DetectionOnly\n\
             SecRequestBodyAccess On\n\
             SecRequestBodyLimit 4\n\
             SecAction \"id:39,phase:1,ctl:requestBodyProcessor=RAW,pass\"\n\
             SecRule REQUEST_BODY \"@contains atta\" \"id:40,phase:2,setvar:TX.body=+1,pass\"",
        );
        let mut tx = waf.new_transaction_with_id("detect-only-body-limit");
        tx.process_request_headers();

        // Deliberate difference: Go's Reject path sets the interruption directly
        // (`internal/corazawaf/transaction.go:948-955`, called from 995-997), so even
        // DetectionOnly drops the body there, while this runtime records the would-be
        // interruption and still inspects the truncated prefix.
        assert_eq!(tx.process_request_body(b"attack"), None);
        assert!(tx.interruption().is_none());
        let would_be = tx.would_be_interruption().unwrap();
        assert_eq!(would_be.rule_id, 0);
        assert_eq!(would_be.action, "deny");
        assert_eq!(would_be.status, 413);
        assert_eq!(
            tx.get_variable(RuleVariable::RequestBody, None).as_deref(),
            Some("atta")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::RequestBodyLength, None).as_deref(),
            Some("4")
        );
        assert_eq!(tx.get_variable(RuleVariable::TX, Some("body")).as_deref(), Some("1"));
    }

    #[test]
    fn request_body_phase_runs_without_body_access_and_only_once_after_headers() {
        let waf = build_waf(
            "SecRequestBodyAccess Off\n\
             SecAction \"id:35,phase:2,setvar:TX.body=+1,pass\"",
        );
        let mut tx = waf.new_transaction_with_id("body-phase-order");
        tx.add_get_argument("q", "attack");

        assert_eq!(tx.process_request_body(b"ignored=value"), None);
        assert_eq!(tx.last_phase(), None);
        tx.process_request_headers();
        assert_eq!(tx.process_request_body(b""), None);
        assert_eq!(tx.last_phase(), Some(RulePhase::RequestBody));
        assert_eq!(tx.process_request_body(b"again=value"), None);

        assert_eq!(tx.get_variable(RuleVariable::TX, Some("body")).as_deref(), Some("1"));
        assert_eq!(tx.get_variable(RuleVariable::ArgsPost, Some("ignored")), None);
        assert_eq!(
            tx.get_variable(RuleVariable::RequestBodyLength, None).as_deref(),
            Some("0")
        );
    }

    #[test]
    fn ctl_can_enable_body_access_and_force_urlencoded_processing() {
        let waf = build_waf(
            "SecRequestBodyAccess Off\n\
             SecAction \"id:36,phase:1,ctl:requestBodyAccess=On,ctl:forceRequestBodyVariable=On,pass\"\n\
             SecRule ARGS_POST \"@contains attack\" \"id:37,phase:2,deny\"",
        );
        let mut tx = waf.new_transaction_with_id("body-access-ctl");
        tx.process_request_headers();

        assert_eq!(tx.process_request_body(b"q=attack").unwrap().rule_id, 37);
        assert_eq!(
            tx.get_variable(RuleVariable::ReqbodyProcessor, None).as_deref(),
            Some("URLENCODED")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::ArgsPost, Some("q")).as_deref(),
            Some("attack")
        );
    }

    #[test]
    fn force_body_variable_does_not_override_an_explicit_json_processor() {
        let waf = build_waf(
            "SecRequestBodyAccess On\n\
             SecAction \"id:38,phase:1,ctl:forceRequestBodyVariable=On,ctl:requestBodyProcessor=JSON,pass\"",
        );
        let mut tx = waf.new_transaction_with_id("explicit-json-processor");
        tx.process_request_headers();

        assert_eq!(tx.process_request_body(br#"{"q":"attack"}"#), None);
        assert_eq!(
            tx.get_variable(RuleVariable::ReqbodyProcessor, None).as_deref(),
            Some("JSON")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::ArgsPost, Some("json.q")).as_deref(),
            Some("attack")
        );
        assert_eq!(tx.get_variable(RuleVariable::RequestBody, None).as_deref(), Some(""));
    }

    #[test]
    fn json_body_populates_flattened_post_arguments_and_runs_phase_two_rules() {
        let waf = build_waf(
            "SecRequestBodyAccess On\n\
             SecAction \"id:41,phase:1,ctl:requestBodyProcessor=JSON,pass\"\n\
             SecRule ARGS_POST \"@contains admin\" \"id:42,phase:2,deny,status:403\"",
        );
        let mut tx = waf.new_transaction_with_id("json-body");
        tx.process_request_headers();

        let body = br#"{"user":{"name":"admin","enabled":true},"ids":[10,20],"nothing":null}"#;
        let interruption = tx.process_request_body(body).unwrap();

        assert_eq!(interruption.rule_id, 42);
        assert_eq!(interruption.status, 403);
        assert_eq!(
            tx.get_variable(RuleVariable::ReqbodyProcessor, None).as_deref(),
            Some("JSON")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::ArgsPost, Some("json.user.name"))
                .as_deref(),
            Some("admin")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::ArgsPost, Some("json.user.enabled"))
                .as_deref(),
            Some("true")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::ArgsPost, Some("json.ids")).as_deref(),
            Some("2")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::ArgsPost, Some("json.ids.0")).as_deref(),
            Some("10")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::ArgsPost, Some("json.nothing")).as_deref(),
            Some("")
        );
        assert_eq!(tx.get_variable(RuleVariable::RequestBody, None).as_deref(), Some(""));
        assert_eq!(
            tx.get_variable(RuleVariable::RequestBodyLength, None).as_deref(),
            Some("0")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::TX, Some("json_request_body")).as_deref(),
            std::str::from_utf8(body).ok()
        );
    }

    #[test]
    fn json_body_errors_are_exposed_and_phase_two_still_runs() {
        let waf = build_waf(
            "SecRequestBodyAccess On\n\
             SecRequestBodyJsonDepthLimit 1\n\
             SecAction \"id:43,phase:1,ctl:requestBodyProcessor=JSON,pass\"\n\
             SecRule REQBODY_ERROR \"@eq 1\" \"id:44,phase:2,setvar:TX.error_seen=+1,pass\"",
        );

        for (id, body, expected_error) in [
            ("invalid-json", b"{invalid}".as_slice(), "JSON:"),
            (
                "deep-json",
                br#"{"a":{"b":1}}"#.as_slice(),
                "JSON: max recursion reached while reading json object",
            ),
        ] {
            let mut tx = waf.new_transaction_with_id(id);
            tx.process_request_headers();

            assert_eq!(tx.process_request_body(body), None);
            assert_eq!(tx.get_variable(RuleVariable::ReqbodyError, None).as_deref(), Some("1"));
            assert!(
                tx.get_variable(RuleVariable::ReqbodyErrorMsg, None)
                    .is_some_and(|message| message.starts_with(expected_error))
            );
            assert_eq!(
                tx.get_variable(RuleVariable::ReqbodyProcessorError, None).as_deref(),
                Some("1")
            );
            let processor_message = tx
                .get_variable(RuleVariable::ReqbodyProcessorErrorMsg, None)
                .unwrap_or_default();
            assert_eq!(
                tx.get_variable(RuleVariable::ReqbodyErrorMsg, None).as_deref(),
                Some(format!("JSON: {processor_message}").as_str())
            );
            assert_eq!(
                tx.get_variable(RuleVariable::TX, Some("error_seen")).as_deref(),
                Some("1")
            );
            assert_eq!(tx.get_variable(RuleVariable::ArgsPost, Some("json.a")), None);
        }
    }

    #[test]
    fn xml_body_populates_request_xml_and_runs_phase_two_rules() {
        let waf = build_waf(
            "SecRequestBodyAccess On\n\
             SecAction \"id:45,phase:1,ctl:requestBodyProcessor=XML,pass\"\n\
             SecRule XML:/* \"@contains superuser\" \"id:46,phase:2,deny,status:403\"",
        );
        let mut tx = waf.new_transaction_with_id("xml-body");
        tx.process_request_headers();

        let body = br#"<user name="admin"><role>superuser &amp; guest</role></user>"#;
        let interruption = tx.process_request_body(body).unwrap();

        assert_eq!(interruption.rule_id, 46);
        assert_eq!(interruption.status, 403);
        assert_eq!(
            tx.get_variable(RuleVariable::ReqbodyProcessor, None).as_deref(),
            Some("XML")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::RequestXML, Some("//@*")).as_deref(),
            Some("admin")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::XML, Some("/*")).as_deref(),
            Some("superuser & guest")
        );
        assert_eq!(tx.get_variable(RuleVariable::RequestBody, None).as_deref(), Some(""));
    }

    #[test]
    fn xml_truncated_body_keeps_values_parsed_before_eof() {
        let waf = build_waf(
            "SecRequestBodyAccess On\n\
             SecAction \"id:49,phase:1,ctl:requestBodyProcessor=XML,pass\"\n\
             SecRule XML:/* \"@contains partial\" \"id:50,phase:2,deny\"",
        );
        let mut tx = waf.new_transaction_with_id("truncated-xml");
        tx.process_request_headers();

        assert_eq!(tx.process_request_body(b"<root><item>partial").unwrap().rule_id, 50);
        assert_eq!(tx.get_variable(RuleVariable::ReqbodyError, None).as_deref(), Some("1"));
        assert_eq!(
            tx.get_variable(RuleVariable::XML, Some("/*")).as_deref(),
            Some("partial")
        );
    }

    #[test]
    fn xml_memory_budget_exhaustion_publishes_the_prefix_sets_the_error_and_does_not_interrupt() {
        let waf = build_waf(
            "SecRequestBodyAccess On\n\
             SecAction \"id:49,phase:1,ctl:requestBodyProcessor=XML,pass\"\n\
             SecRule XML:/* \"@streq first\" \"id:50,phase:2,setvar:TX.prefix_seen=1,pass\"\n\
             SecRule REQBODY_ERROR \"@eq 1\" \"id:200002,phase:2,t:none,log,deny,status:400\"",
        );
        let mut tx = waf.new_transaction_with_id("xml-budget");
        tx.set_body_memory_budget(Some(4096));
        tx.process_request_headers();

        // A short document of one text value, then a flood of valueless attributes in one tag.
        let mut body = b"<r><i>first</i><a".to_vec();
        body.extend(std::iter::repeat_n(*b" b", 10_000).flatten());
        body.extend_from_slice(b"></a></r>");
        let interruption = tx.process_request_body(&body);

        assert_eq!(tx.get_variable(RuleVariable::ReqbodyError, None).as_deref(), Some("1"));
        assert_eq!(
            tx.get_variable(RuleVariable::ReqbodyProcessorError, None).as_deref(),
            Some("1")
        );
        let message = tx.get_variable(RuleVariable::ReqbodyErrorMsg, None).unwrap();
        assert_eq!(message, "XML: parsed XML exceeds the 4096 byte body memory budget");
        assert_eq!(
            tx.get_variable(RuleVariable::XML, Some("/*")).as_deref(),
            Some("first"),
            "the values accepted before the budget ran out are published"
        );
        assert_eq!(
            tx.get_variable(RuleVariable::TX, Some("prefix_seen")).as_deref(),
            Some("1")
        );
        // The engine does not interrupt on its own; the recommended rule 200002 turns the error into a 400.
        assert_eq!(
            interruption.map(|interruption| (interruption.rule_id, interruption.status)),
            Some((200_002, 400))
        );
    }

    #[test]
    fn xml_body_errors_are_exposed_and_phase_two_still_runs() {
        let waf = build_waf(
            "SecRequestBodyAccess On\n\
             SecAction \"id:47,phase:1,ctl:requestBodyProcessor=XML,pass\"\n\
             SecRule REQBODY_ERROR \"@eq 1\" \"id:48,phase:2,setvar:TX.xml_error=+1,pass\"",
        );
        let mut tx = waf.new_transaction_with_id("invalid-xml");
        tx.process_request_headers();

        assert_eq!(tx.process_request_body(b"<root><1bad>secret</1bad></root>"), None);
        assert_eq!(tx.get_variable(RuleVariable::ReqbodyError, None).as_deref(), Some("1"));
        assert!(
            tx.get_variable(RuleVariable::ReqbodyErrorMsg, None)
                .is_some_and(|message| message.starts_with("XML: XML syntax error on line 1:"))
        );
        assert_eq!(
            tx.get_variable(RuleVariable::ReqbodyProcessorError, None).as_deref(),
            Some("1")
        );
        assert!(
            tx.get_variable(RuleVariable::ReqbodyProcessorErrorMsg, None)
                .is_some_and(|message| message.starts_with("XML syntax error on line 1:"))
        );
        assert_eq!(
            tx.get_variable(RuleVariable::TX, Some("xml_error")).as_deref(),
            Some("1")
        );
        assert_eq!(tx.get_variable(RuleVariable::RequestXML, Some("/*")), None);
    }

    #[test]
    fn xml_content_type_does_not_select_the_processor_automatically() {
        let waf = build_waf("SecRequestBodyAccess On");
        let mut tx = waf.new_transaction_with_id("xml-content-type");
        tx.add_request_header("Content-Type", b"application/xml");
        tx.process_request_headers();

        assert_eq!(tx.process_request_body(b"<root>text</root>"), None);
        assert_eq!(
            tx.get_variable(RuleVariable::ReqbodyProcessor, None).as_deref(),
            Some("")
        );
        assert_eq!(tx.get_variable(RuleVariable::RequestXML, Some("/*")), None);
    }

    #[test]
    fn only_the_first_content_type_selects_a_body_processor() {
        let waf = build_waf("SecRequestBodyAccess On");
        let mut tx = waf.new_transaction_with_id("first-content-type");
        tx.add_request_header("Content-Type", b"application/json");
        tx.add_request_header("content-type", b"application/x-www-form-urlencoded");
        tx.process_request_headers();

        assert_eq!(tx.process_request_body(b"key=value"), None);
        assert_eq!(
            tx.get_variable(RuleVariable::ReqbodyProcessor, None).as_deref(),
            Some("")
        );
        assert_eq!(tx.get_variable(RuleVariable::ArgsPost, Some("key")), None);
        assert_eq!(tx.get_variable(RuleVariable::RequestBody, None).as_deref(), Some(""));
    }

    #[test]
    fn content_type_selection_matches_go_media_type_prefixes() {
        // Go trims the header value and prefix-matches both media types, ignoring
        // case (`internal/corazawaf/transaction.go:411-416`), so a parameter list, a
        // malformed suffix, or invalid bytes never suppress the selection. PHP's
        // `sapi_read_post_data` prefix-matches the same way.
        let cases: &[(&[u8], &str)] = &[
            (b"application/x-www-form-urlencoded", "URLENCODED"),
            (b"APPLICATION/X-WWW-FORM-URLENCODED", "URLENCODED"),
            (b"application/x-www-form-urlencoded; charset=UTF-8", "URLENCODED"),
            (b"application/x-www-form-urlencoded;charset", "URLENCODED"),
            (b"  \tapplication/x-www-form-urlencoded\r\n", "URLENCODED"),
            ("\u{a0}application/x-www-form-urlencoded".as_bytes(), "URLENCODED"),
            ("\u{3000}application/x-www-form-urlencoded".as_bytes(), "URLENCODED"),
            (b"application/x-www-form-urlencodedevil", "URLENCODED"),
            (b"application/x-www-form-urlencoded=", "URLENCODED"),
            (b"application/x-www-form-urlencoded\xff", "URLENCODED"),
            (b"\xc2\xa0application/x-www-form-urlencoded\xff", "URLENCODED"),
            (b"multipart/form-data", "MULTIPART"),
            (b"MULTIPART/FORM-DATA; boundary=b", "MULTIPART"),
            (b"multipart/form-datax", "MULTIPART"),
            (b"multipart/mixed; boundary=b", "MULTIPART"),
            // Go recognizes no other multipart subtype, so these stay unselected
            // until ctl:requestBodyProcessor selects MULTIPART.
            (b"multipart/related; boundary=b", ""),
            (b"application/xwww-form-urlencoded", ""),
            (b"application/json", ""),
            (b"text/plain", ""),
            ("\u{1F600}application/x-www-form-urlencoded".as_bytes(), ""),
            (b"\xffapplication/x-www-form-urlencoded", ""),
            (b"", ""),
        ];
        for (content_type, expected) in cases {
            let config = WafConfig {
                request_body_access: true,
                ..WafConfig::default()
            };
            let mut tx = Transaction::with_config("content-type-prefix", Arc::new(config));
            tx.add_request_header("Content-Type", *content_type);
            tx.process_request_headers();
            assert_eq!(
                tx.get_variable(RuleVariable::ReqbodyProcessor, None).as_deref(),
                Some(*expected),
                "content type {:?}",
                String::from_utf8_lossy(content_type)
            );
        }
    }

    #[test]
    fn malformed_urlencoded_content_type_still_parses_arguments() {
        // Go selects on the prefix (`internal/corazawaf/transaction.go:412`), so a
        // Content-Type that a strict MIME parser rejects still selects URLENCODED.
        let config = WafConfig {
            request_body_access: true,
            ..WafConfig::default()
        };
        let mut tx = Transaction::with_config("urlencoded-suffix", Arc::new(config));
        tx.add_request_header("Content-Type", b"application/x-www-form-urlencoded\xff");
        tx.process_request_headers();

        assert_eq!(tx.process_request_body(b"key=value"), None);
        assert_eq!(
            tx.get_variable(RuleVariable::ReqbodyProcessor, None).as_deref(),
            Some("URLENCODED")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::ArgsPost, Some("key")).as_deref(),
            Some("value")
        );
    }

    #[test]
    fn a_multipart_mixed_body_is_read_as_a_form_and_other_subtypes_on_request() {
        // Go's `AddRequestHeader` recognizes `multipart/form-data` and `multipart/mixed`, while its multipart
        // processor accepts any `multipart/` media type (v3.9.0).
        let body = b"--b\r\nContent-Disposition: form-data; name=\"k\"\r\n\r\nv\r\n\
--b\r\nContent-Type: text/plain\r\n\r\nno disposition\r\n\
--b\r\nContent-Disposition: attachment; name=\"a\"\r\n\r\nattachment\r\n\
--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nfile\r\n--b--";
        let ctl = "SecAction \"id:36,phase:1,ctl:requestBodyProcessor=MULTIPART,pass\"";
        for (content_type, directive, read) in [
            ("multipart/mixed; boundary=b", "", 4),
            ("multipart/related; boundary=b", "", 0),
            ("multipart/related; boundary=b", ctl, 3),
        ] {
            let waf = build_waf(&format!("SecRequestBodyAccess On\n{directive}"));
            let mut tx = waf.new_transaction_with_id("multipart-subtype");
            tx.add_request_header("Content-Type", content_type);
            tx.process_request_headers();
            assert_eq!(tx.process_request_body(body), None);

            let values: Vec<_> = tx.args_post.iter().collect();
            // Only a `form-data` part has a name; the value of any other is still inspected. A file is a field too
            // in `multipart/mixed` alone.
            let expected: [(&str, &[u8]); 4] = [
                ("k", b"v"),
                ("", b"no disposition"),
                ("", b"attachment"),
                ("f", b"file"),
            ];
            assert!(
                values.iter().eq(expected.iter().take(read)),
                "{content_type} {directive}: {values:?}"
            );
        }
    }

    #[test]
    fn evaluates_request_header_rules_from_a_compiled_waf() {
        let waf = build_waf("SecRule ARGS \"@contains attack\" \"id:10,phase:1,deny,status:403\"");
        let mut tx = waf.new_transaction_with_id("blocked");
        tx.add_get_argument("q", b"an attack");

        let interruption = tx.process_request_headers().unwrap();

        assert_eq!(interruption.rule_id, 10);
        assert_eq!(interruption.action, "deny");
        assert_eq!(interruption.status, 403);
        assert_eq!(tx.last_phase(), Some(RulePhase::RequestHeaders));
        assert_eq!(tx.process_request_headers(), Some(interruption));
    }

    #[test]
    fn detection_only_records_a_would_be_interruption() {
        let waf = build_waf("SecRuleEngine DetectionOnly\nSecRule ARGS \"@contains attack\" \"id:11,phase:1,deny\"");
        let mut tx = waf.new_transaction_with_id("detect-only");
        tx.add_get_argument("q", b"attack");

        assert_eq!(tx.process_request_headers(), None);
        assert!(tx.interruption().is_none());
        let would_be = tx.would_be_interruption().unwrap();
        assert_eq!(would_be.rule_id, 11);
        assert_eq!(would_be.status, 403);
    }

    #[test]
    fn response_phases_parse_json_and_evaluate_response_rules() {
        let waf = build_waf(
            "SecResponseBodyAccess On\n\
             SecResponseBodyMimeType application/json\n\
             SecAction \"id:70,phase:3,ctl:responseBodyProcessor=JSON,pass\"\n\
             SecRule RESPONSE_STATUS \"@streq 200\" \"id:71,phase:3,pass,setvar:TX.response_status=seen\"\n\
             SecRule RESPONSE_ARGS:json.admin \"@streq true\" \"id:72,phase:4,deny,status:403\"",
        );
        let mut tx = waf.new_transaction_with_id("response-json");
        tx.process_request_headers();
        tx.process_request_body(b"");
        tx.add_response_header("Content-Type", "application/json; charset=utf-8");

        assert_eq!(tx.process_response_headers(200, "HTTP/1.1"), None);
        assert_eq!(tx.last_phase(), Some(RulePhase::ResponseHeaders));
        assert_eq!(
            tx.get_variable(RuleVariable::TX, Some("response_status")).as_deref(),
            Some("seen")
        );
        assert!(tx.is_response_body_processable());
        assert!(tx.response_body_access());

        let interruption = tx.process_response_body(br#"{"admin":true}"#).unwrap();
        assert_eq!(interruption.rule_id, 72);
        assert_eq!(interruption.status, 403);
        assert_eq!(tx.last_phase(), Some(RulePhase::ResponseBody));
        assert_eq!(
            tx.get_variable(RuleVariable::ResponseArgs, Some("json.admin"))
                .as_deref(),
            Some("true")
        );
        // Go's JSON processor stores the raw body in TX and leaves RESPONSE_BODY unset.
        assert_eq!(
            tx.get_variable(RuleVariable::TX, Some("json_response_body")).as_deref(),
            Some(r#"{"admin":true}"#)
        );
        assert_eq!(tx.get_variable(RuleVariable::ResponseBody, None).as_deref(), Some(""));
        assert_eq!(
            tx.get_variable(RuleVariable::ResponseContentLength, None).as_deref(),
            Some("14")
        );
    }

    #[test]
    fn response_raw_processor_populates_response_body() {
        let waf = build_waf(
            "SecResponseBodyAccess On\n\
             SecResponseBodyMimeType text/plain\n\
             SecAction \"id:73,phase:3,ctl:responseBodyProcessor=RAW,pass\"\n\
             SecRule RESPONSE_BODY \"@contains attack\" \"id:74,phase:4,deny\"",
        );
        let mut tx = waf.new_transaction_with_id("response-raw");
        tx.process_request_headers();
        tx.process_request_body(b"");
        tx.add_response_header("Content-Type", "text/plain");
        tx.process_response_headers(200, "HTTP/1.1");

        assert_eq!(tx.process_response_body(b"attack").unwrap().rule_id, 74);
        assert_eq!(
            tx.get_variable(RuleVariable::ResponseBody, None).as_deref(),
            Some("attack")
        );
    }

    #[test]
    fn response_body_mime_uses_the_last_content_type_header() {
        let config = WafConfig {
            response_body_access: true,
            response_body_mime_types: vec!["text/plain".to_owned()],
            ..WafConfig::default()
        };
        let mut tx = Transaction::with_config("response-content-type", Arc::new(config));
        tx.process_request_headers();
        tx.process_request_body(b"");
        tx.add_response_header("Content-Type", "application/json");
        tx.add_response_header("content-type", "text/plain; charset=utf-8");
        assert_eq!(
            tx.get_variable(RuleVariable::ResponseContentType, None).as_deref(),
            Some("text/plain")
        );
        tx.process_response_headers(200, "HTTP/1.1");

        assert!(tx.is_response_body_processable());
        tx.process_response_body(b"body");
        assert_eq!(
            tx.get_variable(RuleVariable::ResponseContentLength, None).as_deref(),
            Some("4")
        );
    }

    #[test]
    fn server_name_is_the_host_go_makes_of_a_host_value() {
        let cases: &[(&[u8], &[u8])] = &[
            // The rows of Go Coraza 3.9.0's `TestTxSetServerName`.
            (b"", b""),
            (b"coraza.io", b"coraza.io"),
            (b"ADMIN.example.com", b"admin.example.com"),
            (b"admin.example.com:80", b"admin.example.com"),
            (b"admin.example.com.", b"admin.example.com"),
            (b"Admin.Example.Com.:8080", b"admin.example.com"),
            (b"admin.example.com:", b"admin.example.com"),
            (b":80", b""),
            (b"[::1]", b"[::1]"),
            (b"[::1]:8080", b"[::1]"),
            (b"[FE80::1]:443", b"[fe80::1]"),
            (b"[admin.example.com]", b"[admin.example.com]"),
            (b"[admin.example.com]:80", b"admin.example.com"),
            (b"[fe80::1%eth0]:80", b"[fe80::1%eth0]"),
            (b"[192.0.2.1]:80", b"192.0.2.1"),
            (b"[::ffff:192.0.2.1]:80", b"[::ffff:192.0.2.1]"),
            (b"::1", b"::1"),
            (b"www.coraza.io:1:2", b"www.coraza.io:1:2"),
            (b"192.0.2.1:8080", b"192.0.2.1"),
            ("\u{212a}ey.example".as_bytes(), "\u{212a}ey.example".as_bytes()),
            (b"xn--BCHER-KVA.example", b"xn--bcher-kva.example"),
            // What follows the last colon is not read, but for a bracket.
            (b"A.example:x\xff", b"a.example"),
            (b"A\xff.example:80", b"a\xff.example"),
            (b"a.example:8]", b"a.example:8]"),
            (b"a[.example:80", b"a[.example:80"),
            (b"[::1]:8[", b"[::1]:8["),
            (b"[::1]x:80", b"[::1]x:80"),
            (b"[::1:80", b"[::1:80"),
            (b"[a]b]:80", b"[a]b]:80"),
            (b"[]:80", b""),
            // Not an IPv6 address: an empty zone.
            (b"[fe80::1%]:80", b"fe80::1%"),
        ];
        for (value, expected) in cases {
            let mut tx = Transaction::new("server-name");
            for value in [value, expected] {
                tx.set_server_name(value);
                assert_eq!(tx.server_name.get_bytes(), *expected, "{}", value.escape_ascii());
            }
        }

        let mut tx = Transaction::new("server-name-two-dots");
        tx.set_server_name("a.example..");
        assert_eq!(tx.server_name.get_bytes(), b"a.example.", "one dot is removed");
    }

    #[test]
    fn header_values_lose_the_spaces_and_tabs_at_their_ends() {
        let cases: &[(&[u8], &[u8])] = &[
            (b" evil ", b"evil"),
            (b"\t evil\t ", b"evil"),
            (b"a \tb", b"a \tb"),
            (b" \t ", b""),
            (b"", b""),
            ("\u{a0}evil\u{a0}".as_bytes(), "\u{a0}evil\u{a0}".as_bytes()),
            (b"\x0b\xffevil\r", b"\x0b\xffevil\r"),
        ];
        for (value, expected) in cases {
            let mut tx = Transaction::new("header-blanks");
            tx.add_request_header("X-Value", value);
            tx.add_response_header("X-Value", value);
            for headers in [&tx.request_headers, &tx.response_headers] {
                assert_eq!(headers.values("x-value").collect::<Vec<_>>(), [*expected], "{value:?}");
            }
        }
    }

    #[test]
    fn response_content_type_keeps_the_bytes_before_the_first_semicolon() {
        // Go 3.9.0's AddResponseHeader trims the value, does `name, _, _ := strings.Cut(value, ";")` and sets
        // `name` unchanged, so the case, a blank before the `;` and non-UTF-8 bytes survive.
        let mut tx = Transaction::new("response-content-type-bytes");
        tx.add_response_header("Content-Type", b" Text/Plain ; charset=utf-8");
        assert_eq!(tx.response_content_type.get_bytes(), b"Text/Plain ");

        let mut tx = Transaction::new("response-content-type-semicolon");
        tx.add_response_header("Content-Type", b"text/plain;charset=utf-8;boundary=x");
        assert_eq!(tx.response_content_type.get_bytes(), b"text/plain");

        let mut tx = Transaction::new("response-content-type-no-semicolon");
        tx.add_response_header("Content-Type", b"text/plain");
        assert_eq!(tx.response_content_type.get_bytes(), b"text/plain");

        let mut tx = Transaction::new("response-content-type-non-utf8");
        tx.add_response_header("Content-Type", b"text/\xff; charset=utf-8");
        assert_eq!(tx.response_content_type.get_bytes(), b"text/\xff");
    }

    #[test]
    fn response_body_limit_reject_records_detection_only_and_processes_partial_body() {
        let config = WafConfig {
            rule_engine: RuleEngineStatus::DetectionOnly,
            response_body_access: true,
            response_body_limit: 3,
            response_body_limit_action: BodyLimitAction::Reject,
            response_body_mime_types: vec!["text/plain".to_owned()],
            ..WafConfig::default()
        };
        let mut tx = response_transaction("response-limit-detection-only", config);

        // Deliberate difference: Go's Reject path sets the interruption directly
        // (`internal/corazawaf/transaction.go:948-955`, called from 1266-1268), so even
        // DetectionOnly drops the response body there, while this runtime records the
        // would-be interruption and still inspects the truncated prefix.
        assert_eq!(tx.process_response_body(b"attack"), None);
        assert_eq!(
            tx.get_variable(RuleVariable::OutboundDataError, None).as_deref(),
            Some("1")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::ResponseBody, None).as_deref(),
            Some("att")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::ResponseContentLength, None).as_deref(),
            Some("6")
        );
        assert_eq!(tx.would_be_interruption().map(|item| item.status), Some(500));
        assert_eq!(engine_states(&tx), ["ResponseBodyLimit"]);

        let mut tx = response_body_transaction("response-limit-reject", 3, BodyLimitAction::Reject);

        assert_eq!(tx.process_response_body(b"attack").map(|item| item.status), Some(500));
        assert_eq!(engine_states(&tx), ["ResponseBodyLimit"]);
        assert_eq!(tx.get_variable(RuleVariable::ResponseBody, None).as_deref(), Some(""));
        assert_eq!(
            tx.get_variable(RuleVariable::ResponseContentLength, None).as_deref(),
            Some("6")
        );
    }

    #[test]
    fn response_body_limit_boundaries_match_go_write_semantics() {
        // Go WriteResponseBody uses `>=`, so a body exactly at the limit is rejected by
        // the Reject action and partially inspected by ProcessPartial.
        let mut tx = response_body_transaction("response-limit-equal-reject", 3, BodyLimitAction::Reject);

        assert_eq!(tx.process_response_body(b"abc").map(|item| item.status), Some(500));
        assert_eq!(
            tx.get_variable(RuleVariable::OutboundDataError, None).as_deref(),
            Some("1")
        );
        assert_eq!(tx.get_variable(RuleVariable::ResponseBody, None).as_deref(), Some(""));
        assert_eq!(tx.response_body_stats().supplied, 3);
        assert_eq!(tx.response_body_stats().retained, 0);
        assert_eq!(tx.response_body_stats().inspected, 0);
        assert!(tx.response_body_stats().truncated);

        let mut tx = response_body_transaction("response-limit-equal-partial", 3, BodyLimitAction::ProcessPartial);

        assert_eq!(tx.process_response_body(b"abc"), None);
        assert_eq!(
            tx.get_variable(RuleVariable::OutboundDataError, None).as_deref(),
            Some("1")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::ResponseBody, None).as_deref(),
            Some("abc")
        );
        assert_eq!(tx.response_body_stats().retained, 3);
        assert_eq!(tx.response_body_stats().inspected, 3);
        assert!(!tx.response_body_stats().truncated);
        assert!(!tx.response_body_stats().spilled);

        // One byte below the limit never reaches the `>=` comparison (`internal/corazawaf/transaction.go:1263`), so
        // under either action it is neither rejected nor flagged.
        for action in [BodyLimitAction::Reject, BodyLimitAction::ProcessPartial] {
            let mut tx = response_body_transaction("response-limit-below", 3, action);

            assert_eq!(tx.process_response_body(b"ab"), None, "{action:?}");
            assert_eq!(
                tx.get_variable(RuleVariable::OutboundDataError, None).as_deref(),
                Some("0"),
                "{action:?}"
            );
            assert_eq!(
                tx.get_variable(RuleVariable::ResponseBody, None).as_deref(),
                Some("ab"),
                "{action:?}"
            );
            assert!(!tx.response_body_stats().truncated, "{action:?}");
            assert_eq!(tx.response_body_stats().inspected, 2, "{action:?}");
        }

        // One byte above the limit truncates and flags the body.
        let mut tx = response_body_transaction("response-limit-above", 3, BodyLimitAction::ProcessPartial);

        assert_eq!(tx.process_response_body(b"abcd"), None);
        assert_eq!(
            tx.get_variable(RuleVariable::ResponseBody, None).as_deref(),
            Some("abc")
        );
        assert!(tx.response_body_stats().truncated);
        assert_eq!(tx.response_body_stats().supplied, 4);
        assert_eq!(tx.response_body_stats().retained, 3);
    }

    #[test]
    fn zero_response_limit_rejects_only_non_empty_bodies() {
        for action in [BodyLimitAction::Reject, BodyLimitAction::ProcessPartial] {
            let mut tx = response_body_transaction("response-limit-zero", 0, action);

            assert_eq!(tx.process_response_body(b""), None);
            assert_eq!(
                tx.get_variable(RuleVariable::OutboundDataError, None).as_deref(),
                Some("0")
            );
            assert_eq!(tx.response_body_stats().supplied, 0);
            assert_eq!(
                tx.get_variable(RuleVariable::ResponseContentLength, None).as_deref(),
                Some("0")
            );

            let mut tx = response_body_transaction("response-limit-zero-body", 0, action);

            let interruption = tx.process_response_body(b"a");
            assert_eq!(
                interruption.map(|item| item.status),
                (action == BodyLimitAction::Reject).then_some(500)
            );
            assert_eq!(
                tx.get_variable(RuleVariable::OutboundDataError, None).as_deref(),
                Some("1")
            );
            assert_eq!(tx.response_body_stats().retained, 0);
            assert_eq!(tx.response_body_stats().supplied, 1);
            assert!(tx.response_body_stats().truncated);
        }
    }

    #[test]
    fn response_body_limit_is_not_applied_when_the_rule_engine_is_off() {
        // Go returns before the limit check when the rule engine is off
        // (`internal/corazawaf/transaction.go:1239-1241`).
        let config = WafConfig {
            rule_engine: RuleEngineStatus::Off,
            response_body_access: true,
            response_body_limit: 3,
            response_body_limit_action: BodyLimitAction::Reject,
            response_body_mime_types: vec!["text/plain".to_owned()],
            audit_engine: AuditEngineStatus::On,
            audit_log_parts: vec![AuditLogPart::ResponseBody],
            ..WafConfig::default()
        };
        let mut tx = response_transaction("response-engine-off", config);
        assert_eq!(tx.last_phase(), None);

        assert_eq!(tx.process_response_body(b"attack"), None);
        assert_eq!(tx.response_body_stats(), BodyIngestionStats::default());
        assert_eq!(
            tx.get_variable(RuleVariable::OutboundDataError, None).as_deref(),
            Some("0")
        );
        assert_eq!(tx.get_variable(RuleVariable::ResponseBody, None).as_deref(), Some(""));
        assert_eq!(tx.would_be_interruption(), None);
        assert!(
            tx.audit_log()
                .transaction
                .response
                .is_none_or(|response| response.body.is_empty())
        );
    }

    #[test]
    fn ctl_rule_target_removal_only_changes_the_selected_transaction() {
        let waf = build_waf(
            "SecAction \"id:80,phase:1,ctl:ruleRemoveTargetById=81;ARGS:/^user$/,pass\"\n\
             SecRule ARGS \"@contains bad\" \"id:81,phase:1,deny\"",
        );

        let mut excluded = waf.new_transaction_with_id("target-excluded");
        excluded.add_get_argument("user", "bad");
        excluded.process_request_headers();
        assert_eq!(excluded.interruption(), None);

        let mut other_key = waf.new_transaction_with_id("target-other-key");
        other_key.add_get_argument("user", "good");
        other_key.add_get_argument("query", "bad");
        let interruption = other_key.process_request_headers().unwrap();
        assert_eq!(interruption.rule_id, 81);
    }

    #[test]
    fn ctl_rule_target_removal_by_tag_and_message_skips_matching_keys() {
        let waf = build_waf(
            "SecAction \"id:86,phase:1,ctl:ruleRemoveTargetByTag=removed-tag;ARGS:tagged,ctl:ruleRemoveTargetByMsg=removed message;ARGS:message,pass\"\n\
             SecRule ARGS:tagged \"@contains bad\" \"id:87,phase:1,tag:removed-tag,deny\"\n\
             SecRule ARGS:message \"@contains bad\" \"id:88,phase:1,msg:removed message,deny\"",
        );
        let mut tx = waf.new_transaction_with_id("target-tag-message");
        tx.add_get_argument("tagged", "bad");
        tx.add_get_argument("message", "bad");

        assert_eq!(tx.process_request_headers(), None);
    }

    #[test]
    fn response_body_controls_enable_forcing_and_limit_processing() {
        let waf = build_waf(
            "SecResponseBodyAccess Off\n\
             SecAction \"id:84,phase:3,ctl:responseBodyAccess=On,ctl:forceResponseBodyVariable=On,ctl:responseBodyLimit=3,pass\"\n\
             SecRule RESPONSE_BODY \"@contains sec\" \"id:85,phase:4,deny\"",
        );
        let mut tx = waf.new_transaction_with_id("response-controls");
        tx.process_request_headers();
        tx.process_request_body(b"");
        tx.add_response_header("Content-Type", "image/png");
        tx.process_response_headers(200, "HTTP/1.1");

        assert!(tx.response_body_access());
        assert!(tx.is_response_body_processable());
        assert_eq!(tx.process_response_body(b"secret").unwrap().rule_id, 85);
        assert_eq!(
            tx.get_variable(RuleVariable::ResponseBody, None).as_deref(),
            Some("sec")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::OutboundDataError, None).as_deref(),
            Some("1")
        );
    }

    #[test]
    fn response_body_requires_response_headers_and_runs_only_once() {
        let config = WafConfig {
            response_body_access: true,
            response_body_mime_types: vec!["text/plain".to_owned()],
            ..WafConfig::default()
        };
        let mut tx = Transaction::with_config("response-order", Arc::new(config));
        tx.process_request_headers();
        tx.process_request_body(b"");
        tx.add_response_header("Content-Type", "text/plain");

        assert_eq!(tx.process_response_body(b"too early"), None);
        assert_eq!(tx.last_phase(), Some(RulePhase::RequestBody));
        tx.process_response_headers(200, "HTTP/1.1");
        assert_eq!(tx.process_response_body(b"first"), None);
        assert_eq!(tx.process_response_body(b"second"), None);
        assert_eq!(
            tx.get_variable(RuleVariable::ResponseBody, None).as_deref(),
            Some("first")
        );
    }

    #[test]
    fn malformed_response_json_sets_processor_error_variables() {
        let waf = build_waf(
            "SecResponseBodyAccess On\n\
             SecResponseBodyMimeType application/json\n\
             SecAction \"id:89,phase:3,ctl:responseBodyProcessor=JSON,pass\"",
        );
        let mut tx = waf.new_transaction_with_id("response-json-error");
        tx.process_request_headers();
        tx.process_request_body(b"");
        tx.add_response_header("Content-Type", "application/json");
        tx.process_response_headers(200, "HTTP/1.1");

        assert_eq!(tx.process_response_body(b"not json"), None);
        assert_eq!(tx.get_variable(RuleVariable::ResBodyError, None).as_deref(), Some("1"));
        assert_eq!(
            tx.get_variable(RuleVariable::ResBodyErrorMsg, None).as_deref(),
            Some("JSON: invalid JSON")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::ResBodyProcessorError, None).as_deref(),
            Some("1")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::ResBodyProcessorErrorMsg, None).as_deref(),
            Some("invalid JSON")
        );
    }

    #[test]
    fn ctl_rule_removal_by_id_tag_and_message_skips_matching_rules() {
        let waf = build_waf(
            "SecAction \"id:90,phase:1,ctl:ruleRemoveById=91,ctl:ruleRemoveByTag=disabled,ctl:ruleRemoveByMsg=disabled message,pass\"\n\
             SecAction \"id:91,phase:1,deny\"\n\
             SecAction \"id:92,phase:1,tag:disabled,deny\"\n\
             SecAction \"id:93,phase:1,msg:disabled message,deny\"",
        );
        let mut tx = waf.new_transaction_with_id("rule-removals");

        assert_eq!(tx.process_request_headers(), None);
    }

    #[test]
    fn setenv_writes_macro_expanded_values_to_env_collection() {
        let waf = build_waf("SecAction \"id:100,phase:1,setvar:TX.user=alice,setenv:request.user=%{TX.user},pass\"");
        let mut tx = waf.new_transaction_with_id("setenv");

        assert_eq!(tx.process_request_headers(), None);
        assert_eq!(
            tx.get_variable(RuleVariable::Env, Some("request.user")).as_deref(),
            Some("alice")
        );
    }

    #[test]
    fn chained_rules_only_apply_disruptive_actions_when_every_link_matches() {
        let waf = build_waf(
            "SecRule ARGS \"@contains first\" \"id:12,phase:1,deny,chain\"\n\
             SecRule ARGS \"@contains second\" \"\"",
        );
        let mut tx = waf.new_transaction_with_id("chain");
        tx.add_get_argument("q", b"first only");

        assert_eq!(tx.process_request_headers(), None);

        let waf = build_waf(
            "SecRule ARGS \"@contains first\" \"id:13,phase:1,deny,chain\"\n\
             SecRule ARGS \"@contains second\" \"\"",
        );
        let mut tx = waf.new_transaction_with_id("chain-match");
        tx.add_get_argument("q", b"first and second");

        assert_eq!(tx.process_request_headers().unwrap().rule_id, 13);
    }

    #[test]
    fn inherited_pass_default_keeps_chain_members_runnable() {
        let waf = build_waf(
            "SecDefaultAction \"phase:1,pass\"\n\
             SecRule ARGS \"@streq parent\" \"id:14,phase:1,chain\"\n\
             SecRule ARGS \"@streq child\" \"phase:1,setvar:TX.inherited_pass=1\"",
        );
        let mut tx = waf.new_transaction_with_id("inherited-pass-chain");
        tx.add_get_argument("parent", b"parent");
        tx.add_get_argument("child", b"child");

        assert_eq!(tx.process_request_headers(), None);
        assert_eq!(
            tx.get_variable(RuleVariable::TX, Some("inherited_pass")).as_deref(),
            Some("1")
        );
    }

    #[test]
    fn setvar_updates_tx_during_rule_evaluation() {
        let waf = build_waf("SecAction \"id:14,phase:1,setvar:TX.score=+5,pass\"");
        let mut tx = waf.new_transaction_with_id("setvar");
        tx.set_tx_variable("score", b"2");

        tx.process_request_headers();

        assert_eq!(tx.get_variable(RuleVariable::TX, Some("score")).as_deref(), Some("7"));
    }

    #[test]
    fn setvar_without_a_value_sets_the_flag_to_one() {
        let waf = build_waf(
            "SecAction \"id:16,phase:1,setvar:TX.flag,pass\"\n\
             SecRule TX:flag \"@streq 1\" \"id:17,phase:1,deny\"",
        );
        let mut tx = waf.new_transaction_with_id("setvar-flag");

        assert_eq!(
            tx.process_request_headers().map(|interruption| interruption.rule_id),
            Some(17)
        );
        assert_eq!(tx.get_variable(RuleVariable::TX, Some("flag")).as_deref(), Some("1"));
    }

    #[test]
    fn setvar_skips_keys_that_expand_to_empty() {
        let waf = build_waf("SecAction \"id:15,phase:1,setvar:TX.%{TX.missing}=value,pass\"");
        let mut tx = waf.new_transaction_with_id("setvar-empty-key");

        tx.process_request_headers();

        assert!(tx.get_variable(RuleVariable::TX, Some("tx.missing")).is_none());
    }

    #[test]
    fn setvar_arithmetic_matches_go_evaluate_tx_collection() {
        // Go's evaluateTxCollection (internal/actions/setvar.go:158-190): an empty
        // operand is 0, an unparsable `tx.`-prefixed operand writes nothing, any other
        // unparsable operand writes the raw value, and an unparsable current value
        // writes nothing.
        let waf = build_waf(
            "SecAction \"id:20,phase:1,pass,setvar:TX.a=+%{TX.missing}\"\n\
             SecAction \"id:21,phase:1,pass,setvar:TX.b=5,setvar:TX.b=+%{TX.missing}\"\n\
             SecAction \"id:22,phase:1,pass,setvar:TX.c=+tx.foo\"\n\
             SecAction \"id:23,phase:1,pass,setvar:TX.d=+literal\"\n\
             SecAction \"id:24,phase:1,pass,setvar:TX.e=notanumber,setvar:TX.e=+1\"",
        );
        let mut tx = waf.new_transaction_with_id("setvar-arithmetic");

        tx.process_request_headers();

        // An empty operand is 0.
        assert_eq!(tx.get_variable(RuleVariable::TX, Some("a")).as_deref(), Some("0"));
        // An existing value plus an empty operand keeps the value.
        assert_eq!(tx.get_variable(RuleVariable::TX, Some("b")).as_deref(), Some("5"));
        // An unparsable `tx.`-prefixed operand writes nothing.
        assert!(tx.get_variable(RuleVariable::TX, Some("c")).is_none());
        // Any other unparsable operand writes the raw value.
        assert_eq!(
            tx.get_variable(RuleVariable::TX, Some("d")).as_deref(),
            Some("+literal")
        );
        // An unparsable current value writes nothing.
        assert_eq!(
            tx.get_variable(RuleVariable::TX, Some("e")).as_deref(),
            Some("notanumber")
        );
    }

    #[test]
    fn match_variables_are_available_to_action_macros() {
        let waf = build_waf(
            "SecRule ARGS \"@contains attack\" \"id:19,phase:1,setvar:TX.value=%{MATCHED_VAR},setvar:TX.name=%{MATCHED_VAR_NAME},deny\"",
        );
        let mut tx = waf.new_transaction_with_id("matched-vars");
        tx.add_get_argument("q", b"an attack");

        tx.process_request_headers();

        assert_eq!(
            tx.get_variable(RuleVariable::TX, Some("value")).as_deref(),
            Some("an attack")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::TX, Some("name")).as_deref(),
            Some("ARGS:q")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::MatchedVar, None).as_deref(),
            Some("an attack")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::MatchedVars, Some("ARGS:q")).as_deref(),
            Some("an attack")
        );
    }

    #[test]
    fn rule_variables_describe_the_rule_being_evaluated() {
        let waf = build_waf(
            "SecAction \"id:21,phase:1,rev:3,severity:WARNING,msg:'blocked',logdata:'data',setvar:TX.rule=%{RULE.id}/%{RULE.msg}/%{RULE.rev}/%{RULE.severity}/%{RULE.logdata},pass\"\n\\
                 SecAction \"id:22,phase:1,setvar:TX.previous=%{RULE.msg}/%{RULE.logdata},pass\"",
        );
        let mut tx = waf.new_transaction_with_id("rule-vars");

        tx.process_request_headers();

        assert_eq!(
            tx.get_variable(RuleVariable::TX, Some("rule")).as_deref(),
            Some("21/blocked/3/warning/data")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::TX, Some("previous")).as_deref(),
            Some("blocked/data")
        );
    }

    #[test]
    fn captures_are_stored_even_when_negation_makes_the_rule_miss() {
        let waf = build_waf("SecRule ARGS \"!@rx (attack)\" \"id:20,phase:1,capture,pass\"");
        let mut tx = waf.new_transaction_with_id("negated-capture");
        tx.add_get_argument("q", b"attack");

        assert_eq!(tx.process_request_headers(), None);
        assert_eq!(tx.get_variable(RuleVariable::TX, Some("1")).as_deref(), Some("attack"));
    }

    #[test]
    fn captures_survive_chain_links_without_captures() {
        let waf = build_waf(
            "SecRule ARGS \"@rx (attack)\" \"id:24,phase:1,capture,chain,pass\"\n\\
                 SecRule ARGS \"@streq attack\" \"setvar:TX.saved=%{TX.1}\"",
        );
        let mut tx = waf.new_transaction_with_id("chain-captures");
        tx.add_get_argument("q", b"attack");

        tx.process_request_headers();

        assert_eq!(tx.get_variable(RuleVariable::TX, Some("1")).as_deref(), Some("attack"));
        assert_eq!(
            tx.get_variable(RuleVariable::TX, Some("saved")).as_deref(),
            Some("attack")
        );
    }

    #[test]
    fn transformations_run_before_operator_matching() {
        let waf = build_waf("SecRule ARGS \"@streq admin\" \"id:15,phase:1,t:lowercase,deny\"");
        let mut tx = waf.new_transaction_with_id("transformed");
        tx.add_get_argument("user", b"ADMIN");

        assert_eq!(tx.process_request_headers().unwrap().rule_id, 15);
    }

    #[test]
    fn block_uses_phase_defaults_and_is_inert_without_them() {
        let waf = build_waf("SecRule ARGS \"@contains attack\" \"id:16,phase:1,block\"");
        let mut tx = waf.new_transaction_with_id("block-without-default");
        tx.add_get_argument("q", b"attack");

        assert_eq!(tx.process_request_headers(), None);

        let waf = build_waf(
            "SecDefaultAction \"phase:1,deny\"\n\
             SecRule ARGS \"@contains attack\" \"id:17,phase:1,block\"",
        );
        let mut tx = waf.new_transaction_with_id("block-with-default");
        tx.add_get_argument("q", b"attack");

        assert_eq!(tx.process_request_headers().unwrap().rule_id, 17);
    }

    #[test]
    fn skip_after_skips_through_and_including_its_marker() {
        let waf = build_waf(
            "SecAction \"id:16,phase:1,skipAfter:END,pass\"\n\
             SecAction \"id:17,phase:1,deny\"\n\
             SecMarker END\n\
             SecAction \"id:18,phase:1,deny\"",
        );
        let mut tx = waf.new_transaction_with_id("skip-after");

        assert_eq!(tx.process_request_headers().unwrap().rule_id, 18);
    }

    #[test]
    fn a_missing_skip_after_marker_does_not_leak_into_the_next_phase() {
        let waf = build_waf(
            "SecAction \"id:20,phase:1,skipAfter:NO_MARKER,pass\"\n\
             SecAction \"id:21,phase:1,deny\"\n\
             SecAction \"id:22,phase:2,deny\"",
        );
        let mut tx = waf.new_transaction_with_id("skip-after-missing");

        assert!(tx.process_request_headers().is_none());
        assert_eq!(tx.process_request_body(b"").unwrap().rule_id, 22);
    }

    #[test]
    fn audit_records_include_request_protocol_and_only_explicit_highest_severity() {
        let waf = build_waf("SecRule REQUEST_URI \"@streq /matched\" \"id:80,phase:1,pass,severity:CRITICAL\"");

        let mut unmatched = waf.new_transaction_with_id("audit-severity-unset");
        unmatched.process_uri("/other", "GET", "HTTP/2.0");
        assert!(unmatched.process_request_headers().is_none());
        let unset = unmatched.audit_log();
        assert_eq!(unset.transaction.request.http_version, "HTTP/2.0");
        assert!(unset.transaction.highest_severity.is_empty());
        let unset_json: serde_json::Value =
            serde_json::from_str(&unset.format(crate::types::AuditLogFormat::Json)).unwrap();
        assert_eq!(
            unset_json
                .pointer("/transaction/request/http_version")
                .and_then(serde_json::Value::as_str),
            Some("HTTP/2.0")
        );
        assert_eq!(
            unset_json
                .pointer("/transaction/highest_severity")
                .and_then(serde_json::Value::as_str),
            Some("")
        );
        let unset_ocsf: serde_json::Value =
            serde_json::from_str(&unset.format(crate::types::AuditLogFormat::Ocsf)).unwrap();
        assert!(unset_ocsf.get("severity").is_none());

        let mut matched = waf.new_transaction_with_id("audit-severity-set");
        matched.process_uri("/matched", "GET", "HTTP/1.1");
        assert!(matched.process_request_headers().is_none());
        let set = matched.audit_log();
        assert_eq!(set.transaction.request.http_version, "HTTP/1.1");
        assert_eq!(set.transaction.highest_severity, "2");
        let set_json: serde_json::Value =
            serde_json::from_str(&set.format(crate::types::AuditLogFormat::Json)).unwrap();
        assert_eq!(
            set_json
                .pointer("/transaction/highest_severity")
                .and_then(serde_json::Value::as_str),
            Some("2")
        );
        let set_ocsf: serde_json::Value =
            serde_json::from_str(&set.format(crate::types::AuditLogFormat::Ocsf)).unwrap();
        assert_eq!(
            set_ocsf.get("severity").and_then(serde_json::Value::as_str),
            Some("critical")
        );
    }

    #[test]
    fn a_bounded_audit_keeps_the_interrupting_rule_when_a_phase_five_rule_matches_after_it() {
        use crate::types::AuditLogFormat;

        let entries = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&entries);
        let mut parser = crate::seclang::Parser::new();
        *parser.config_mut() = WafConfig {
            audit_engine: AuditEngineStatus::On,
            audit_log_parts: crate::types::parse_audit_log_parts("ABKZ").unwrap(),
            ..WafConfig::default()
        };
        parser.on_audit_log(move |entry| captured.lock().unwrap().push(entry.clone()));
        parser
            .from_string(
                "SecRule ARGS \"@rx .\" \"id:10,phase:1,pass,log,auditlog,msg:'early %{MATCHED_VAR_NAME}'\"\n\
                 SecRule REQUEST_METHOD \"@streq GET\" \"id:20,phase:1,deny,status:403,log,auditlog,msg:'DENY-RULE'\"\n\
                 SecRule ARGS \"@rx .\" \"id:30,phase:5,pass,log,auditlog,msg:'late %{MATCHED_VAR_NAME}'\"",
            )
            .unwrap();
        let waf = parser.into_waf().unwrap();
        let mut tx = waf.new_transaction_with_id("deny-then-log");
        let query: Vec<String> = (0..60).map(|index| format!("a{index}=x")).collect();
        tx.process_uri(format!("/?{}", query.join("&")), "GET", "HTTP/1.1");
        let interruption = tx.process_request_headers().unwrap();
        assert_eq!(interruption.rule_id, 20);
        tx.process_logging().unwrap();

        let entry = entries.lock().unwrap().first().cloned().unwrap();
        assert_eq!(entry.transaction.interruption_rule_id, Some(20));
        let last = entry.messages.last().unwrap();
        assert_eq!(last.data.id, 30, "a phase 5 rule matched after the interruption");

        for format in [AuditLogFormat::Json, AuditLogFormat::JsonLegacy, AuditLogFormat::Ocsf] {
            let (formatted, truncated) = entry.format_bounded(format, 1024);
            assert!(truncated && formatted.len() <= 1024, "{format:?}");
            let kept = crate::audit_log::tests::kept_messages(format, &formatted);
            assert!(
                kept.iter().any(|(_, text)| text == "DENY-RULE"),
                "{format:?}: the interrupting rule's message is kept: {kept:?}"
            );
            if format != AuditLogFormat::JsonLegacy {
                assert!(kept.iter().any(|(id, _)| *id == Some(20)), "{format:?}: {kept:?}");
            }
            assert!(kept.len() < entry.messages.len(), "{format:?}: messages were dropped");
        }
    }

    /// A rule matching every `GET`, with `ABHZ` audit parts (no part K) in mind.
    fn h_only_rule(id: i32, phase: i32, action: &str, msg: &str) -> String {
        format!("SecRule REQUEST_METHOD \"@streq GET\" \"id:{id},phase:{phase},{action},log,auditlog,msg:'{msg}'\"\n")
    }

    /// The audit entry of a `GET` from 192.0.2.1 that rule 4242 denies, with part H and without part K.
    fn h_only_audit(rules: &str) -> crate::audit_log::AuditLog {
        h_only_audit_padded(rules, "")
    }

    /// [`h_only_audit`] for a request with an `X-Pad` header of `padding`.
    fn h_only_audit_padded(rules: &str, padding: &str) -> crate::audit_log::AuditLog {
        let entries = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&entries);
        let mut parser = crate::seclang::Parser::new();
        *parser.config_mut() = WafConfig {
            audit_engine: AuditEngineStatus::On,
            audit_log_parts: crate::types::parse_audit_log_parts("ABHZ").unwrap(),
            ..WafConfig::default()
        };
        parser.on_audit_log(move |entry| captured.lock().unwrap().push(entry.clone()));
        parser.from_string(rules).unwrap();
        let waf = parser.into_waf().unwrap();
        let mut tx = waf.new_transaction_with_id("h-only-reduced");
        tx.set_remote_addr("192.0.2.1");
        tx.process_uri("/", "GET", "HTTP/1.1");
        if !padding.is_empty() {
            tx.add_request_header("X-Pad", padding);
        }
        assert_eq!(tx.process_request_headers().unwrap().rule_id, 4242);
        tx.process_logging().unwrap();
        let mut recorded = entries.lock().unwrap();
        recorded.pop().unwrap()
    }

    /// The string at a JSON pointer, empty when the pointer or the type does not match.
    fn json_text(value: &serde_json::Value, pointer: &str) -> String {
        value
            .pointer(pointer)
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned()
    }

    /// Whether a bounded document names rule 4242 and (a part of) its message `Blocked-by-policy`.
    fn names_the_deny(format: crate::types::AuditLogFormat, document: &serde_json::Value) -> bool {
        use crate::types::AuditLogFormat;

        let list = |pointer: &str| document.pointer(pointer).and_then(serde_json::Value::as_array).unwrap();
        let compact = |text: &str| text.contains("[id \"4242\"]") && text.contains("Blocked-by");
        match format {
            AuditLogFormat::Json => list("/messages").iter().any(|message| {
                message.pointer("/data/id").and_then(serde_json::Value::as_i64) == Some(4242)
                    && compact(&json_text(message, "/error_message"))
            }),
            AuditLogFormat::JsonLegacy => list("/audit_data/messages")
                .iter()
                .any(|message| compact(message.as_str().unwrap())),
            _ => list("/enrichments").iter().any(|enrichment| {
                let data: serde_json::Value = serde_json::from_str(&json_text(enrichment, "/data")).unwrap();
                data.pointer("/id").and_then(serde_json::Value::as_i64) == Some(4242)
                    && json_text(enrichment, "/name").contains("Blocked-by")
            }),
        }
    }

    #[test]
    fn a_reduced_audit_without_part_k_still_names_the_interrupting_rule_in_every_format() {
        use crate::types::AuditLogFormat;

        let rules: String = (100..160)
            .map(|id| h_only_rule(id, 1, "pass", &format!("m-{id}")))
            .chain([h_only_rule(4242, 1, "deny,status:403", "Blocked-by-policy")])
            .chain((200..240).map(|id| h_only_rule(id, 5, "pass", &format!("m-{id}"))))
            .collect();
        // A reduction down to the 32 bytes each message may keep: the error log prefix alone is longer, since
        // it starts with `[client "192.0.2.1"] Coraza: Access denied (phase 1). `.
        let reduced = h_only_audit(&rules);
        assert_eq!(reduced.transaction.interruption_rule_id, Some(4242));
        let pinned = reduced.messages.iter().find(|message| message.rule_id == 4242).unwrap();
        assert!(
            pinned
                .error_message
                .starts_with("[client \"192.0.2.1\"] Coraza: Access denied")
        );
        assert!(
            pinned.data.id == 0 && pinned.message.is_empty(),
            "no part K: no rule data"
        );
        for format in [AuditLogFormat::Json, AuditLogFormat::JsonLegacy, AuditLogFormat::Ocsf] {
            // JSONLegacy writes an empty string for each of these messages, so it takes a tighter bound to reduce.
            let limit = if format == AuditLogFormat::JsonLegacy {
                640
            } else {
                4096
            };
            let (formatted, truncated) = reduced.format_bounded(format, limit);
            assert!(truncated && formatted.len() <= limit, "{format:?}: {formatted}");
            let document: serde_json::Value = serde_json::from_str(&formatted).unwrap();
            // Only a part of the message fits beside the id in the 32 bytes the entry keeps.
            assert!(
                names_the_deny(format, &document),
                "{format:?}: the deny rule's id and message are kept: {formatted}"
            );
        }
    }

    #[test]
    fn shrinking_only_the_request_of_an_audit_without_part_k_still_names_the_interrupting_rule() {
        use crate::types::AuditLogFormat;

        // One short deny message and a request far over the limit: cutting the request alone makes the record
        // fit, so no message is shortened. The padding is a header: a URI would also be part of the error log
        // text, which the JSON format writes, and so would shorten the message.
        let padding = "u".repeat(20 * 1024);
        let entry = h_only_audit_padded(&h_only_rule(4242, 1, "deny,status:403", "Blocked-by-policy"), &padding);
        let full_error = entry
            .messages
            .iter()
            .find(|m| m.rule_id == 4242)
            .unwrap()
            .error_message
            .clone();
        assert!(
            full_error.starts_with("[client \"192.0.2.1\"] Coraza: Access denied"),
            "{full_error}"
        );
        for format in [AuditLogFormat::Json, AuditLogFormat::JsonLegacy, AuditLogFormat::Ocsf] {
            let (formatted, truncated) = entry.format_bounded(format, 4096);
            assert!(truncated && formatted.len() <= 4096, "{format:?}: {}", formatted.len());
            assert!(
                !formatted.contains(&"u".repeat(8 * 1024)),
                "{format:?}: the request was cut"
            );
            let document: serde_json::Value = serde_json::from_str(&formatted).unwrap();
            match format {
                AuditLogFormat::Json => {
                    // The message is whole: nothing but the request was reduced.
                    let messages = document
                        .pointer("/messages")
                        .and_then(serde_json::Value::as_array)
                        .unwrap();
                    assert!(
                        messages
                            .iter()
                            .any(|message| json_text(message, "/error_message") == full_error),
                        "{format:?}: {formatted}"
                    );
                },
                AuditLogFormat::JsonLegacy => {
                    let messages = document
                        .pointer("/audit_data/messages")
                        .and_then(serde_json::Value::as_array)
                        .unwrap();
                    assert!(
                        messages
                            .iter()
                            .any(|message| { message.as_str() == Some("[id \"4242\"] [msg \"Blocked-by-policy\"]") }),
                        "{format:?}: the id and the whole message: {formatted}"
                    );
                },
                _ => {
                    let enrichments = document
                        .pointer("/enrichments")
                        .and_then(serde_json::Value::as_array)
                        .unwrap();
                    assert!(
                        enrichments.iter().any(|enrichment| {
                            let data: serde_json::Value =
                                serde_json::from_str(&json_text(enrichment, "/data")).unwrap();
                            data.pointer("/id").and_then(serde_json::Value::as_i64) == Some(4242)
                                && json_text(enrichment, "/name") == "Blocked-by-policy"
                        }),
                        "{format:?}: the id and the whole message: {formatted}"
                    );
                },
            }
        }
    }

    #[test]
    fn a_fitting_audit_without_part_k_keeps_its_full_error_log_text() {
        use crate::types::AuditLogFormat;

        let rules = format!(
            "{}{}",
            h_only_rule(100, 1, "pass", "m-100"),
            h_only_rule(4242, 1, "deny,status:403", "Blocked-by-policy")
        );
        let fitting = h_only_audit(&rules);
        for format in [AuditLogFormat::Json, AuditLogFormat::JsonLegacy, AuditLogFormat::Ocsf] {
            let (formatted, truncated) = fitting.format_bounded(format, 64 * 1024);
            assert!(!truncated, "{format:?}");
            let mut bounded: serde_json::Value = serde_json::from_str(&formatted).unwrap();
            let mut full: serde_json::Value = serde_json::from_str(&fitting.format(format)).unwrap();
            // OCSF stamps the time it is written at.
            for document in [&mut bounded, &mut full] {
                if let Some(metadata) = document
                    .pointer_mut("/metadata")
                    .and_then(serde_json::Value::as_object_mut)
                {
                    metadata.remove("logged_time");
                }
            }
            assert_eq!(bounded, full, "{format:?}");
        }
        let (formatted, _) = fitting.format_bounded(AuditLogFormat::Json, 64 * 1024);
        let document: serde_json::Value = serde_json::from_str(&formatted).unwrap();
        let kept = document
            .pointer("/messages")
            .and_then(serde_json::Value::as_array)
            .unwrap();
        let denied = kept
            .iter()
            .filter_map(|message| message.pointer("/error_message").and_then(serde_json::Value::as_str))
            .find(|text| text.contains("Access denied"))
            .unwrap();
        assert!(
            denied.starts_with("[client \"192.0.2.1\"] Coraza: Access denied (phase 1). Blocked-by-policy [file"),
            "{denied}"
        );
    }

    #[test]
    fn audit_logging_records_matches_and_request_response_data_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.json");
        let callback_lines = Arc::new(Mutex::new(Vec::new()));
        let callback_output = Arc::clone(&callback_lines);
        let mut parser = crate::seclang::Parser::new();
        *parser.config_mut() = WafConfig {
            audit_engine: AuditEngineStatus::On,
            audit_log: path.to_string_lossy().into_owned(),
            audit_log_format: crate::types::AuditLogFormat::Json,
            audit_log_parts: crate::types::parse_audit_log_parts("ABCEFHKZ").unwrap(),
            request_body_access: true,
            response_body_access: true,
            response_body_mime_types: vec!["text/plain".to_owned()],
            ..WafConfig::default()
        };
        parser.on_error_log(move |matched| {
            callback_output.lock().unwrap().push(matched.error_log());
        });
        parser
            .from_string(
                "SecRule ARGS \"@contains attack\" \"id:71,phase:1,log,msg:'found %{MATCHED_VAR}',logdata:'value %{MATCHED_VAR}',severity:WARNING\"",
            )
            .unwrap();
        let waf = parser.into_waf().unwrap();
        let mut tx = waf.new_transaction_with_id("audit-1");
        tx.process_uri("/?q=attack#fragment", "GET", "HTTP/1.1");
        tx.set_remote_addr("192.0.2.1");
        tx.set_remote_port(1234);
        assert_eq!(tx.process_request_headers(), None);
        tx.add_request_header("Content-Type", "text/plain");
        tx.process_request_body(b"request-body");
        tx.add_response_header("Content-Type", "text/plain");
        tx.process_response_headers(200, "HTTP/1.1");
        tx.process_response_body(b"response-body");
        tx.process_logging().unwrap();

        let contents = std::fs::read_to_string(&path).unwrap();
        let entry: serde_json::Value = serde_json::from_str(contents.trim()).unwrap();
        assert_eq!(
            entry.pointer("/transaction/id").and_then(serde_json::Value::as_str),
            Some("audit-1")
        );
        assert_eq!(
            entry
                .pointer("/transaction/request/uri")
                .and_then(serde_json::Value::as_str),
            Some("/?q=attack#fragment")
        );
        assert_eq!(
            entry
                .pointer("/transaction/request/body")
                .and_then(serde_json::Value::as_str),
            Some("request-body")
        );
        assert_eq!(
            entry
                .pointer("/transaction/response/body")
                .and_then(serde_json::Value::as_str),
            Some("response-body")
        );
        assert_eq!(
            entry.pointer("/messages/0/data/id").and_then(serde_json::Value::as_i64),
            Some(71)
        );
        assert_eq!(
            entry.pointer("/messages/0/message").and_then(serde_json::Value::as_str),
            Some("found attack#fragment")
        );
        assert_eq!(callback_lines.lock().unwrap().len(), 1);

        drop(tx);
        assert_eq!(std::fs::read_to_string(path).unwrap().lines().count(), 1);
    }

    #[test]
    fn relevant_only_audits_matches_when_the_transaction_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let mut parser = crate::seclang::Parser::new();
        *parser.config_mut() = WafConfig {
            audit_engine: AuditEngineStatus::RelevantOnly,
            audit_log: path.to_string_lossy().into_owned(),
            audit_log_parts: crate::types::parse_audit_log_parts("ABFHKZ").unwrap(),
            ..WafConfig::default()
        };
        parser
            .from_string("SecRule ARGS:q \"@streq evil\" \"id:81,phase:1,deny,status:403,log,auditlog,msg:'Evil'\"")
            .unwrap();
        let waf = parser.into_waf().unwrap();

        let mut benign = waf.new_transaction_with_id("tx-benign");
        benign.process_uri("/?q=fine", "GET", "HTTP/1.1");
        drop(benign.process_request_headers());
        drop(benign);

        let mut matched = waf.new_transaction_with_id("tx-evil");
        matched.process_uri("/?q=evil", "GET", "HTTP/1.1");
        assert_eq!(matched.process_request_headers().map(|item| item.rule_id), Some(81));
        drop(matched);

        let log = std::fs::read_to_string(path).unwrap();
        assert!(!log.contains("tx-benign"), "{log}");
        assert!(log.contains("tx-evil"), "{log}");
        assert!(log.contains("[id \"81\"]"), "{log}");
    }

    #[test]
    fn logging_phase_runs_after_a_disruptive_request_match() {
        let waf = build_waf(
            "SecRule ARGS \"@contains attack\" \"id:72,phase:1,deny\"\n\
             SecRule ARGS \"@contains attack\" \"id:73,phase:5,setvar:TX.logged=yes,pass\"",
        );
        let mut tx = waf.new_transaction_with_id("logging-after-deny");
        tx.add_get_argument("q", "attack");

        assert_eq!(tx.process_request_headers().unwrap().rule_id, 72);
        tx.process_logging().unwrap();

        assert_eq!(
            tx.get_variable(RuleVariable::TX, Some("logged")).as_deref(),
            Some("yes")
        );
    }

    #[test]
    fn a_phase_five_deny_after_an_interruption_is_logged_without_replacing_it_or_being_enforced() {
        let entries = Arc::new(Mutex::new(Vec::new()));
        let captured_entries = Arc::clone(&entries);
        let logs = Arc::new(Mutex::new(Vec::new()));
        let captured_logs = Arc::clone(&logs);
        let mut parser = crate::seclang::Parser::new();
        *parser.config_mut() = WafConfig {
            audit_engine: AuditEngineStatus::On,
            audit_log_parts: crate::types::parse_audit_log_parts("ABHKZ").unwrap(),
            ..WafConfig::default()
        };
        parser.on_audit_log(move |entry| captured_entries.lock().unwrap().push(entry.clone()));
        parser.on_error_log(move |matched| {
            captured_logs
                .lock()
                .unwrap()
                .push((matched.rule_id(), matched.disruptive, matched.error_log()));
        });
        parser
            .from_string(
                "SecRule ARGS \"@contains attack\" \"id:801,phase:1,deny,status:403,log,auditlog\"\n\
                 SecRule ARGS \"@contains attack\" \"id:802,phase:5,deny,status:500,log,auditlog\"",
            )
            .unwrap();
        let waf = parser.into_waf().unwrap();
        let mut tx = waf.new_transaction_with_id("late-deny-after-interruption");
        tx.add_get_argument("q", "attack");

        assert_eq!(tx.process_request_headers().unwrap().rule_id, 801);
        tx.process_logging().unwrap();

        let kept = tx.interruption().unwrap();
        assert_eq!((kept.rule_id, kept.status), (801, 403));
        let entry = entries.lock().unwrap().first().cloned().unwrap();
        assert_eq!(entry.transaction.interruption_rule_id, Some(801));
        assert!(
            entry.messages.iter().any(|message| message.data.id == 802),
            "the phase 5 rule still matched and is logged"
        );

        let logs = logs.lock().unwrap();
        let find = |id: i32| logs.iter().find(|(rule, ..)| *rule == id).unwrap();
        let (_, enforced, text) = find(801);
        assert!(*enforced && text.contains("Access denied (phase 1)"), "{text}");
        let (_, enforced, text) = find(802);
        assert!(!enforced, "the ignored deny is recorded as not enforced");
        assert!(
            text.contains("Coraza: Warning.") && !text.contains("Access denied"),
            "its error log does not claim the access was denied: {text}"
        );
        assert!(
            tx.matched_rules()
                .iter()
                .any(|matched| matched.rule_id() == 802 && !matched.disruptive)
        );
    }

    /// A decision's rule, action, status, phase and reason.
    type Stop = Option<(i32, &'static str, u16, Option<RulePhase>, Option<&'static str>)>;

    /// `engine_mode`, `outcome` and `decision`.
    type Decided = (RuleEngineStatus, crate::AuditOutcome, Stop);

    /// The connector calls of a case, before the logging phase.
    type Host = fn(&mut Transaction);

    fn request_headers(tx: &mut Transaction) {
        tx.process_request_headers();
    }

    const DENY: &str = r#"SecRule ARGS "@contains attack" "id:1,phase:1,deny""#;
    const DENIED: Stop = Some((1, "deny", 403, Some(RulePhase::RequestHeaders), None));

    fn decision_config(rule_engine: RuleEngineStatus) -> WafConfig {
        WafConfig {
            rule_engine,
            audit_engine: AuditEngineStatus::On,
            request_body_access: true,
            request_body_limit: 4,
            request_body_limit_action: BodyLimitAction::Reject,
            ..WafConfig::default()
        }
    }

    fn check_decision(name: &str, config: WafConfig, rules: &str, host: Host, expected: Decided) {
        let mut parser = crate::seclang::Parser::new();
        *parser.config_mut() = config;
        parser.from_string(rules).unwrap();
        let waf = parser.into_waf().unwrap();
        let mut tx = waf.new_transaction_with_id("decision");
        tx.add_get_argument("q", "attack");
        host(&mut tx);
        tx.process_logging().unwrap();
        let entry = tx.audit_log();
        let decision = entry.decision.as_ref().map(|decision| {
            (
                decision.rule_id,
                decision.action.as_str(),
                decision.status,
                decision.phase,
                decision.reason,
            )
        });
        assert_eq!((entry.engine_mode, entry.outcome, decision), expected, "{name}");
    }

    #[test]
    fn the_audit_entry_says_what_the_rules_decided() {
        use RuleEngineStatus::{DetectionOnly, Off, On};
        use RulePhase::RequestHeaders;

        use crate::AuditOutcome::{Blocked, Passed, WouldBlock};

        assert_eq!(
            [Passed, WouldBlock, Blocked].map(|outcome| outcome.to_string()),
            ["passed", "would_block", "blocked"]
        );

        // A would-block does not stop the phase, so later rules can turn the engine on and block.
        let then_on = &format!(
            "{DENY}\nSecAction \"id:3,phase:1,pass,ctl:ruleEngine=On\"\n\
             SecRule ARGS \"@contains attack\" \"id:2,phase:1,deny,status:500\""
        );
        // A block stops the phase, so the later would-block comes from the host.
        let then_detect: Host = |tx| {
            tx.process_request_headers();
            tx.apply_ctl("ruleEngine=DetectionOnly");
            tx.interrupt(2, "drop", 500, "");
        };
        let late = r#"SecRule ARGS "@contains attack" "id:5,phase:5,deny,status:500""#;
        let both = &format!("{DENY}\n{late}");
        let quiet = r#"SecRule ARGS "@contains attack" "id:1,phase:1,deny,nolog,noauditlog""#;
        let redirect = r#"SecRule ARGS "@contains attack" "id:1,phase:1,redirect:/x""#;
        let drop_rule = r#"SecRule ARGS "@contains attack" "id:1,phase:1,drop""#;
        let headers = request_headers;
        let stop = |action, status| Some((1, action, status, Some(RequestHeaders), None));
        let second = Some((2, "deny", 500, Some(RequestHeaders), None));

        let late_on =
            &format!("{DENY}\nSecRule ARGS \"@contains attack\" \"id:5,phase:5,deny,status:500,ctl:ruleEngine=On\"");

        let cases: [(&str, RuleEngineStatus, &str, Host, Decided); 15] = [
            ("no match", On, "", headers, (On, Passed, None)),
            ("deny", On, DENY, headers, (On, Blocked, DENIED)),
            (
                "deny, detection",
                DetectionOnly,
                DENY,
                headers,
                (DetectionOnly, WouldBlock, DENIED),
            ),
            ("engine off", Off, DENY, headers, (Off, Passed, None)),
            ("redirect", On, redirect, headers, (On, Blocked, stop("redirect", 302))),
            ("drop", On, drop_rule, headers, (On, Blocked, stop("drop", 403))),
            ("noauditlog", On, quiet, headers, (On, Blocked, DENIED)),
            (
                "block after would-block",
                DetectionOnly,
                then_on,
                headers,
                (On, Blocked, second),
            ),
            ("would-block after block", On, DENY, then_detect, (On, Blocked, DENIED)),
            ("phase 5", On, late, headers, (On, Passed, None)),
            (
                "phase 5, detection",
                DetectionOnly,
                late,
                headers,
                (DetectionOnly, Passed, None),
            ),
            ("phase 5 after block", On, both, headers, (On, Blocked, DENIED)),
            (
                "phase 5 after would-block",
                DetectionOnly,
                both,
                headers,
                (DetectionOnly, WouldBlock, DENIED),
            ),
            (
                "phase 5 turns the engine on after would-block",
                DetectionOnly,
                late_on,
                headers,
                (DetectionOnly, WouldBlock, DENIED),
            ),
            ("rules never ran", On, DENY, |_| {}, (On, Passed, None)),
        ];
        for (name, engine, rules, host, expected) in cases {
            check_decision(name, decision_config(engine), rules, host, expected);
        }
    }

    /// An audit match's rule, severity, tags, phase and `(message, log_data)` values.
    type Record<'a> = (
        i32,
        Option<crate::types::RuleSeverity>,
        Vec<&'a str>,
        RulePhase,
        Vec<(&'a str, &'a str)>,
    );

    fn records(entry: &crate::AuditLog) -> Vec<Record<'_>> {
        entry
            .matches
            .iter()
            .map(|matched| {
                (
                    matched.id,
                    matched.severity,
                    matched.tags.iter().map(String::as_str).collect(),
                    matched.phase,
                    matched
                        .values
                        .iter()
                        .map(|value| (value.message.as_str(), value.log_data.as_str()))
                        .collect(),
                )
            })
            .collect()
    }

    #[test]
    fn the_audit_entry_has_one_record_per_rule_match() {
        use RulePhase::{RequestBody, RequestHeaders};

        use crate::types::RuleSeverity;

        let rules = r#"SecRule ARGS_GET "@contains attack" "id:1,phase:1,pass,log,msg:'m',logdata:'%{MATCHED_VAR}',severity:2,tag:'t'"
SecRule ARGS_GET:a "@contains attack" "id:2,phase:2,pass,chain,msg:'chain'"
    SecRule ARGS_GET:b "@contains attack" ""
SecRule ARGS_GET "@contains attack" "id:3,phase:1,pass,nolog"
SecRule ARGS_GET "@contains attack" "id:4,phase:1,pass,log,noauditlog"
SecRule ARGS_GET|ARGS_POST "@contains attack" "id:6,phase:2,pass,log"
SecRule ARGS_GET:a "@contains attack" "id:7,phase:1,pass,nolog,auditlog"
"#;
        let critical = Some(RuleSeverity::Critical);
        for (multiphase, quiet) in [(false, "nolog"), (true, "log,noauditlog")] {
            let mut parser = crate::seclang::Parser::new();
            parser.config_mut().multiphase_evaluation = multiphase;
            // Neither `H` nor `K`, so there are no `messages`.
            parser.config_mut().audit_log_parts = vec![AuditLogPart::Header];
            let rules = format!("{rules}SecRule ARGS_POST:p \"@contains attack\" \"id:5,phase:2,deny,{quiet}\"");
            parser.from_string(&rules).unwrap();
            let waf = parser.into_waf().unwrap();
            let mut tx = waf.new_transaction_with_id("records");
            tx.add_get_argument("a", "attack1");
            tx.add_get_argument("b", "attack2");
            tx.add_post_argument("p", "attack3");
            tx.process_request_headers();
            tx.process_request_body(b"");
            let entry = tx.audit_log();

            assert!(entry.messages.is_empty());
            assert_eq!(entry.decision.as_ref().map(|decision| decision.rule_id), Some(5));
            let values = vec![("m", "attack1"), ("m", "attack2")];
            let one = (1, critical, vec!["t"], RequestHeaders, values);
            let chain = |phase| (2, None, vec![], phase, vec![("chain", ""), ("", "")]);
            let quiet_log = (7, None, vec![], RequestHeaders, vec![("", "")]);
            let both = |phase, count| (6, None, vec![], phase, vec![("", ""); count]);
            // With multiphase, rule 6 matches in phase 1 and again, on the new value, in phase 2.
            let expected = if multiphase {
                vec![
                    one,
                    chain(RequestHeaders),
                    both(RequestHeaders, 2),
                    quiet_log,
                    both(RequestBody, 1),
                ]
            } else {
                vec![one, quiet_log, chain(RequestBody), both(RequestBody, 3)]
            };
            assert_eq!(records(&entry), expected, "multiphase {multiphase}");
            let first = entry.matches.first().unwrap();
            assert_eq!((first.file.as_str(), first.line), ("_inline_", 1));
        }
    }

    #[test]
    fn the_audit_entry_says_when_and_why_the_engine_stopped() {
        use RuleEngineStatus::{DetectionOnly, On};
        use RulePhase::{RequestBody, RequestHeaders};

        use crate::AuditOutcome::{Blocked, WouldBlock};

        let body: Host = |tx| {
            tx.process_request_headers();
            tx.process_request_body(b"too long");
        };
        let inside_a_rule: Host = |tx| {
            tx.process_request_headers();
            tx.engine_stop(7, "OperatorNotInspected", 500, "");
        };
        let before_phases: Host = |tx| tx.interrupt(0, "deny", 403, "");
        let over = Some((0, "deny", 413, Some(RequestBody), Some("RequestBodyLimit")));
        let refused = Some((7, "deny", 500, Some(RequestHeaders), Some("OperatorNotInspected")));
        let early = Some((0, "deny", 403, None, None));

        let cases: [(&str, RuleEngineStatus, Host, Decided); 4] = [
            ("body limit", On, body, (On, Blocked, over)),
            (
                "body limit, detection",
                DetectionOnly,
                body,
                (DetectionOnly, WouldBlock, over),
            ),
            (
                "engine stop that names a rule",
                On,
                inside_a_rule,
                (On, Blocked, refused),
            ),
            (
                "host interrupt before any phase",
                On,
                before_phases,
                (On, Blocked, early),
            ),
        ];
        for (name, engine, host, expected) in cases {
            check_decision(name, decision_config(engine), "", host, expected);
        }

        // The rule is written for phase 2 and runs in phase 1.
        let multiphase = WafConfig {
            multiphase_evaluation: true,
            ..decision_config(On)
        };
        let rule = r#"SecRule ARGS_GET "@contains attack" "id:1,phase:2,deny""#;
        check_decision("multiphase", multiphase, rule, request_headers, (On, Blocked, DENIED));
    }

    #[test]
    fn a_phase_five_deny_after_a_released_response_is_not_reported_as_enforced() {
        let logs = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&logs);
        let audits = Arc::new(Mutex::new(Vec::new()));
        let captured_audits = Arc::clone(&audits);
        for engine in [RuleEngineStatus::On, RuleEngineStatus::DetectionOnly] {
            let mut parser = crate::seclang::Parser::new();
            *parser.config_mut() = WafConfig {
                rule_engine: engine,
                audit_engine: AuditEngineStatus::On,
                audit_log_parts: crate::types::parse_audit_log_parts("ABHKZ").unwrap(),
                ..WafConfig::default()
            };
            let captured = Arc::clone(&captured);
            parser.on_error_log(move |matched| {
                captured
                    .lock()
                    .unwrap()
                    .push((matched.rule_id(), matched.disruptive, matched.error_log()));
            });
            let captured_audits = Arc::clone(&captured_audits);
            parser.on_audit_log(move |entry| {
                captured_audits
                    .lock()
                    .unwrap()
                    .push((entry.transaction.is_interrupted, entry.transaction.interruption_rule_id));
            });
            parser
                .from_string("SecRule ARGS \"@contains attack\" \"id:803,phase:5,deny,status:500,log,auditlog\"")
                .unwrap();
            let waf = parser.into_waf().unwrap();
            let mut tx = waf.new_transaction_with_id("phase-five-deny-only");
            tx.add_get_argument("q", "attack");
            assert!(tx.process_request_headers().is_none(), "nothing blocks the request");
            tx.process_response_headers(200, "HTTP/1.1");
            tx.process_logging().unwrap();

            // As in Go, the phase five deny is still stored as the interruption (would-be under DetectionOnly).
            let stored = if engine == RuleEngineStatus::On {
                tx.interruption()
            } else {
                tx.would_be_interruption()
            };
            assert_eq!(stored.map(|interruption| interruption.rule_id), Some(803), "{engine:?}");
            assert!(
                tx.matched_rules()
                    .iter()
                    .any(|matched| matched.rule_id() == 803 && !matched.disruptive),
                "{engine:?}: the match is still recorded"
            );
        }

        for (rule, enforced, text) in logs.lock().unwrap().iter() {
            assert_eq!(*rule, 803);
            assert!(!enforced, "the phase five deny is not enforced");
            assert!(
                text.contains("Coraza: Warning.") && !text.contains("Access denied"),
                "its error log does not claim the access was denied: {text}"
            );
        }
        assert_eq!(
            *audits.lock().unwrap(),
            [(false, None), (false, None)],
            "the audit record names no enforced interruption"
        );
    }

    #[test]
    fn connector_audit_callback_observes_phase_five_once_without_a_native_sink() {
        let entries = Arc::new(Mutex::new(Vec::new()));
        let callback_entries = Arc::clone(&entries);
        let phase_five_matches = Arc::new(AtomicUsize::new(0));
        let callback_matches = Arc::clone(&phase_five_matches);
        let mut parser = crate::seclang::Parser::new();
        *parser.config_mut() = WafConfig {
            audit_engine: AuditEngineStatus::On,
            audit_log_format: crate::types::AuditLogFormat::Json,
            audit_log_parts: crate::types::parse_audit_log_parts("ABFHKZ").unwrap(),
            ..WafConfig::default()
        };
        parser.on_error_log(move |matched| {
            if matched.rule_id() == 702 {
                callback_matches.fetch_add(1, Ordering::Relaxed);
            }
        });
        parser.on_audit_log(move |entry| {
            callback_entries.lock().unwrap().push(entry.clone());
        });
        parser
            .from_string(
                "SecRule ARGS:q \"@streq deny\" \"id:701,phase:1,deny,status:403\"\n\
                 SecRule ARGS:q \"@streq deny\" \"id:702,phase:5,log,msg:'phase five'\"",
            )
            .unwrap();
        let waf = parser.into_waf().unwrap();
        let mut tx = waf.new_transaction_with_id("connector-audit-once");
        tx.process_uri("/?q=deny", "GET", "HTTP/1.1");
        assert_eq!(tx.process_request_headers().map(|value| value.rule_id), Some(701));

        tx.finish().unwrap();
        tx.finish().unwrap();

        assert_eq!(
            phase_five_matches.load(Ordering::Relaxed),
            1,
            "phase 5 ran before logging"
        );
        let entries = entries.lock().unwrap();
        assert_eq!(entries.len(), 1, "selected audit entry is emitted exactly once");
        let entry_is_valid = entries.first().is_some_and(|entry| {
            entry.transaction.id == "connector-audit-once"
                && !entry.format(crate::types::AuditLogFormat::Json).is_empty()
        });
        drop(entries);
        assert!(entry_is_valid, "selected audit entry is complete");
    }

    #[test]
    fn connector_audit_callback_keeps_relevant_only_selection() {
        let audited = Arc::new(AtomicUsize::new(0));
        let callback_audited = Arc::clone(&audited);
        let mut parser = crate::seclang::Parser::new();
        *parser.config_mut() = WafConfig {
            audit_engine: AuditEngineStatus::RelevantOnly,
            ..WafConfig::default()
        };
        parser.on_audit_log(move |_| {
            callback_audited.fetch_add(1, Ordering::Relaxed);
        });
        parser
            .from_string("SecRule ARGS:q \"@streq audit\" \"id:703,phase:1,pass,auditlog\"")
            .unwrap();
        let waf = parser.into_waf().unwrap();

        let mut benign = waf.new_transaction_with_id("audit-callback-benign");
        benign.process_uri("/?q=allow", "GET", "HTTP/1.1");
        benign.process_request_headers();
        benign.finish().unwrap();
        assert_eq!(audited.load(Ordering::Relaxed), 0, "unmatched traffic is not relevant");

        let mut match_tx = waf.new_transaction_with_id("audit-callback-match");
        match_tx.process_uri("/?q=audit", "GET", "HTTP/1.1");
        match_tx.process_request_headers();
        match_tx.finish().unwrap();
        assert_eq!(audited.load(Ordering::Relaxed), 1, "auditlog match is relevant");
    }

    #[test]
    fn response_body_mime_types_ignore_case_and_outer_whitespace() {
        // Configured type, header value, whether the body is inspected.
        let cases: [(&str, &[u8], bool); 14] = [
            ("text/html", b"text/html", true),
            ("text/html", b" text/html\t", true),
            ("text/html", b"Text/HTML", true),
            ("text/html", b"TEXT/HTML; charset=utf-8", true),
            ("text/html", b"text/html ;charset=utf-8", true),
            ("text/html", b"text/html\t; charset=utf-8", true),
            ("text/html", b"\x0btext/html\x0c", true),
            ("Text/HTML", b"text/html", true),
            ("text/html ", b"text/html ;charset=utf-8", true),
            ("text/html", b"text/htmlx", false),
            ("text/html", b"text /html", false),
            ("text/html", b"text/html\xff", false),
            ("text/html", b"text/plain", false),
            ("text/html", b"", false),
        ];
        for (mime, header, inspected) in cases {
            let config = WafConfig {
                response_body_mime_types: vec![mime.to_owned()],
                ..WafConfig::default()
            };
            let mut tx = Transaction::with_config("mime-match", Arc::new(config));
            tx.add_response_header("Content-Type", header);
            let label = header.escape_ascii();
            assert_eq!(tx.is_response_body_processable(), inspected, "{mime} for {label}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn finish_reports_a_failed_audit_write_and_does_not_retry_it() {
        // /dev/full accepts the open and fails every write.
        if !std::path::Path::new("/dev/full").exists() {
            return;
        }
        let mut parser = crate::seclang::Parser::new();
        *parser.config_mut() = WafConfig {
            audit_engine: AuditEngineStatus::On,
            audit_log: "/dev/full".to_owned(),
            ..WafConfig::default()
        };
        let waf = parser.into_waf().unwrap();
        let mut tx = waf.new_transaction_with_id("finish-at-most-once");

        let first = tx.finish().unwrap_err();
        assert_eq!(
            first.kind(),
            std::io::ErrorKind::StorageFull,
            "the write, not activation, must fail: {first}"
        );
        let second = tx.finish().unwrap_err();
        assert_eq!(
            second.kind(),
            std::io::ErrorKind::StorageFull,
            "the stored write failure must stay observable: {second}"
        );
    }

    #[test]
    fn panic_in_a_transaction_still_removes_temporary_uploads() {
        let upload_dir = tempfile::tempdir().unwrap();
        let config = WafConfig {
            request_body_access: true,
            upload_dir: upload_dir.path().to_string_lossy().into_owned(),
            ..WafConfig::default()
        };
        let mut tx = Transaction::with_config("panic-with-upload", Arc::new(config));
        tx.add_request_header("Content-Type", b"multipart/form-data; boundary=boundary");
        tx.process_request_headers();
        let body = b"--boundary\r\n\
Content-Disposition: form-data; name=\"upload\"; filename=\"file.txt\"\r\n\
\r\n\
payload\r\n\
--boundary--";
        assert_eq!(tx.process_request_body(body), None);
        let path = tx.get_variable(RuleVariable::FilesTmpNames, Some("upload")).unwrap();
        assert!(std::path::Path::new(&path).exists());

        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _tx = tx;
            std::panic::resume_unwind(Box::new("transaction dropped while panicking"));
        }));

        assert!(unwound.is_err());
        assert!(
            !std::path::Path::new(&path).exists(),
            "a panic must not leak the temporary upload"
        );
    }

    #[test]
    fn body_memory_bytes_counts_the_paths_of_the_temporary_uploads_kept_for_cleanup() {
        let mut tx = Transaction::new("upload-paths");
        let before = tx.body_memory_bytes();
        for index in 0..10 {
            tx.uploaded_paths
                .push(std::path::PathBuf::from(format!("{}{index}", "d".repeat(499))));
        }
        let expected = tx.uploaded_paths_bytes();
        assert!(expected >= 10 * 500, "the paths are long enough to tell");
        assert_eq!(tx.body_memory_bytes() - before, expected);
        tx.uploaded_paths.clear();
        assert!(tx.body_memory_bytes() - before < 10 * 500, "only the list is left");
    }

    #[test]
    fn the_rules_of_a_body_phase_draw_on_what_the_parse_left_of_the_budget_and_only_while_it_runs() {
        let waf = build_waf("SecRequestBodyAccess On\nSecRequestBodyLimit 1048576");
        let mut tx = waf.new_transaction_with_id("rule-budget-armed");
        tx.add_request_header("Content-Type", "application/x-www-form-urlencoded");
        tx.process_request_headers();
        tx.set_body_memory_budget(Some(1_000_000));
        // Nothing is charged before a body phase, and a budget that no phase has armed is not in force.
        assert!(!tx.computed.rule_budget.is_armed());

        let held = tx.processor_memory_bytes();
        let body = format!("a=1&b=2&c={}", "x".repeat(5_000));
        tx.process_request_body(body.as_bytes());
        // The phase has ended, so the budget is out of force, with what it left once the parse took its share.
        assert!(!tx.computed.rule_budget.is_armed());
        assert!(!tx.rule_evaluation_stopped_by_memory_budget());
        let parsed = tx.processor_memory_bytes() - held;
        assert!(parsed > 5_000, "the parse holds the value, {parsed}");
        assert_eq!(tx.computed.rule_budget.remaining(), 1_000_000 - parsed);

        // Without a budget nothing is armed at all.
        let mut tx = waf.new_transaction_with_id("rule-budget-unset");
        tx.add_request_header("Content-Type", "application/x-www-form-urlencoded");
        tx.process_request_headers();
        tx.process_request_body(body.as_bytes());
        assert_eq!(tx.computed.rule_budget.remaining(), 0);
        assert!(!tx.rule_evaluation_stopped_by_memory_budget());
    }

    #[test]
    fn what_a_rule_writes_to_tx_is_charged_net_of_what_it_replaces_and_a_refused_write_is_not_made() {
        let mut tx = Transaction::new("rule-budget-tx");
        tx.computed.rule_budget.arm(100_000, 0);
        // A counter rewritten ten thousand times holds one value at a time.
        for round in 0..10_000 {
            tx.set_tx_variable_in_rule("hits", round.to_string());
        }
        assert_eq!(tx.get_variable(RuleVariable::TX, Some("hits")).as_deref(), Some("9999"));
        assert!(
            100_000 - tx.computed.rule_budget.remaining() < 500,
            "the key is charged once: {} bytes",
            100_000 - tx.computed.rule_budget.remaining()
        );
        // A big value replaces a small one: both are alive for the moment of the write, and only the new stays.
        let before = tx.computed.rule_budget.remaining();
        tx.set_tx_variable_in_rule("hits", vec![b'x'; 40_000]);
        assert!(before - tx.computed.rule_budget.remaining() >= 40_000 - 64);
        tx.set_tx_variable_in_rule("hits", "1");
        assert!(
            before - tx.computed.rule_budget.remaining() < 100,
            "what the small value held is given back"
        );
        // A value that does not fit is not written, and stops the evaluation.
        tx.set_tx_variable_in_rule("big", vec![b'y'; 200_000]);
        assert_eq!(tx.get_variable(RuleVariable::TX, Some("big")), None);
        assert!(tx.rule_evaluation_stopped_by_memory_budget());
    }

    #[test]
    fn the_values_matched_variables_copies_are_given_back_when_the_next_rule_clears_them() {
        let mut tx = Transaction::new("rule-budget-matched-vars");
        tx.computed.rule_budget.arm(1_000_000, 0);
        for key in ["one", "two", "three"] {
            tx.record_matched_variable(&MatchData::new(RuleVariable::Args, key, vec![b'v'; 10_000]));
        }
        assert!(
            1_000_000 - tx.computed.rule_budget.remaining() >= 40_000,
            "three copies in `MATCHED_VARS`, one in `MATCHED_VAR`: {}",
            1_000_000 - tx.computed.rule_budget.remaining()
        );
        tx.reset_matched_vars();
        let kept = 1_000_000 - tx.computed.rule_budget.remaining();
        // What stays is the table that held the entries and `MATCHED_VAR`'s buffer, which is rewritten in place.
        assert!(kept < 10_000 + 2_000, "{kept} bytes stay charged");
        for round in 0..100 {
            tx.record_matched_variable(&MatchData::new(RuleVariable::Args, "one", vec![b'v'; 10_000]));
            tx.reset_matched_vars();
            assert!(
                1_000_000 - tx.computed.rule_budget.remaining() <= kept + 64,
                "round {round}"
            );
        }
        assert!(!tx.rule_evaluation_stopped_by_memory_budget());
    }

    #[test]
    fn a_capture_key_that_a_rule_removes_is_charged_again_when_the_next_rule_makes_it() {
        let mut tx = Transaction::new("rule-budget-capture-keys");
        tx.computed.rule_budget.arm(1_000_000, 0);
        tx.reset_matched_vars();
        let armed = tx.computed.rule_budget.remaining();
        // A removal gives back the key and its list, and the reset that follows makes both again: what the budget has
        // left is what it had, however many rules do it, and whether or not the keys held a value.
        for rule in 0..1_000 {
            for key in 0..10 {
                tx.apply_setvar(&format!("!tx.{key}"));
            }
            tx.reset_matched_vars();
            assert_eq!(tx.computed.rule_budget.remaining(), armed, "rule {rule}");
        }
        tx.apply_setvar("tx.0=a value that takes a buffer of its own");
        let with_value = tx.computed.rule_budget.remaining();
        assert!(with_value < armed);
        tx.apply_setvar("!tx.0");
        tx.reset_matched_vars();
        assert_eq!(
            tx.computed.rule_budget.remaining(),
            armed,
            "the value is given back, the key is held"
        );
        // A key that the same rule writes again is made by that write, which charges it once: the reset does not.
        tx.apply_setvar("!tx.0");
        tx.apply_setvar("tx.0=x");
        tx.reset_matched_vars();
        assert!(
            armed - tx.computed.rule_budget.remaining() < 64,
            "the key and its list are charged once, the value is all that is held more: {} bytes",
            armed - tx.computed.rule_budget.remaining()
        );
        assert!(!tx.rule_evaluation_stopped_by_memory_budget());
    }

    #[test]
    fn a_capture_charges_a_removed_key_each_time_it_makes_it_again() {
        let mut tx = Transaction::new("rule-budget-capture-keys-in-rule");
        tx.apply_setvar("!tx.1");
        tx.computed.rule_budget.arm(1_000_000, 0);
        let armed = tx.computed.rule_budget.remaining();

        for round in 0..100 {
            let mut outputs = Outputs::new(true);
            outputs.capture(1, b"x");
            tx.store_operator_outputs(&mut outputs);
            assert!(
                tx.computed.rule_budget.remaining() <= armed,
                "round {round}: a recreated capture key cannot add credit"
            );
            assert_eq!(tx.get_variable(RuleVariable::TX, Some("1")).as_deref(), Some("x"));
            tx.apply_setvar("!tx.1");
        }
        assert!(!tx.rule_evaluation_stopped_by_memory_budget());
    }

    #[test]
    fn a_rule_that_removes_and_captures_the_same_keys_for_every_value_it_matches_adds_no_credit() {
        // Each matched value runs the actions again: the capture makes the keys, `setvar:!tx.N` removes them and gives
        // back what they held, and the next value's capture makes them again. Unless that capture charges them, the
        // credit grows with the number of values, which the request chooses.
        let removals: String = (1..=9).map(|key| format!(",setvar:!tx.{key}")).collect();
        let waf = build_waf(&format!(
            "SecRule ARGS \"@rx ^(a)\" \"id:1,phase:2,pass,nolog,capture{removals}\""
        ));
        for values in [1, 10, 1_000] {
            let mut tx = waf.new_transaction_with_id("rule-budget-capture-keys-per-value");
            for index in 0..values {
                tx.add_post_argument(format!("k{index}"), "a");
            }
            tx.computed.rule_budget.arm(1_000_000, 0);
            let armed = tx.computed.rule_budget.remaining();
            tx.run_phase(RulePhase::RequestBody);
            assert!(!tx.rule_evaluation_stopped_by_memory_budget(), "{values} values");
            assert!(
                tx.computed.rule_budget.remaining() <= armed,
                "{values} values: {} bytes left of {armed}, which is credit the rule never paid for",
                tx.computed.rule_budget.remaining()
            );
        }
    }

    #[test]
    fn a_multiphase_duplicate_gives_back_no_key_that_it_shares_with_a_match_that_is_kept() {
        let mut parser = crate::seclang::Parser::new();
        parser.config_mut().multiphase_evaluation = true;
        parser
            .from_string(
                "SecRuleEngine On\nSecRule REQUEST_HEADERS:x \"@rx .\" \"id:1,phase:2,pass,nolog,chain\"\n\
                 SecRule ARGS_POST|ARGS_GET \"@rx .\" \"t:none\"",
            )
            .unwrap();
        let mut tx = parser
            .into_waf()
            .unwrap()
            .new_transaction_with_id("rule-budget-shared-key");
        let key = "k".repeat(10_000);
        tx.add_request_header("x", "1");
        // The longer name first, so that `MATCHED_VAR_NAME` has its room before the budget is in force.
        tx.add_get_argument(format!("{key}longer"), "1");
        for index in 0..5 {
            tx.add_get_argument(key.as_str(), index.to_string());
        }
        tx.process_request_headers();
        let before = Transaction::matched_rules_memory_bytes(&tx.matched_rules);
        // Phase 2 matches this one first, and then finds the others again, which are dropped.
        tx.add_post_argument(key.as_str(), "new");
        tx.computed.rule_budget.arm(1_000_000, 0);
        let armed = tx.computed.rule_budget.remaining();
        tx.run_phase(RulePhase::RequestBody);
        tx.reset_matched_vars();
        assert_eq!(
            tx.matched_rules()
                .iter()
                .map(|rule| rule.matches.len())
                .collect::<Vec<_>>(),
            [7, 2]
        );
        let recorded = Transaction::matched_rules_memory_bytes(&tx.matched_rules) - before;
        let charged = armed - tx.computed.rule_budget.remaining();
        assert!(charged >= recorded, "{charged} bytes charged for {recorded} recorded");
    }

    #[test]
    fn a_capture_key_recreation_refusal_stops_the_phase_and_uses_engine_mode() {
        struct RefuseCaptureRecreation(Arc<AtomicUsize>);
        impl crate::operators::Operator for RefuseCaptureRecreation {
            fn evaluate(&self, tx: &Transaction, input: &[u8], out: &mut Outputs) -> bool {
                if self.0.fetch_add(1, Ordering::Relaxed) == 1 {
                    assert_eq!(tx.get_variable(RuleVariable::TX, Some("1")), None);
                    // Let the second match fit, with one byte too little to recreate `TX:1`.
                    let match_charge = MATCH_SLOT_BYTES + 2 * allocation_bytes(1);
                    let capture_key_charge = crate::body_processors::budget::set_growth(&tx.tx, b"1", 0).grown;
                    let remaining = tx.computed.rule_budget.remaining();
                    let left_for_capture_key = match_charge + capture_key_charge - 1;
                    assert!(
                        remaining >= left_for_capture_key,
                        "left {remaining}, need {left_for_capture_key}"
                    );
                    assert!(tx.computed.rule_budget.charge(remaining - left_for_capture_key));
                }
                out.capture(1, input);
                true
            }
        }

        for engine in [RuleEngineStatus::On, RuleEngineStatus::DetectionOnly] {
            let calls = Arc::new(AtomicUsize::new(0));
            let mut parser = crate::seclang::Parser::new();
            *parser.config_mut() = WafConfig {
                rule_engine: engine,
                ..WafConfig::default()
            };
            parser.register_operator("refusecapture", {
                let calls = Arc::clone(&calls);
                Arc::new(move |_: &str| {
                    let operator: Box<dyn crate::operators::Operator> =
                        Box::new(RefuseCaptureRecreation(Arc::clone(&calls)));
                    Ok(operator)
                })
            });
            parser
                .from_string(
                    "SecRule ARGS \"@refusecapture\" \"id:2,phase:2,pass,nolog,capture,setvar:!tx.1,setvar:tx.after=+1\"\n\
                     SecAction \"id:3,phase:2,pass,nolog,setvar:tx.later=1\"",
                )
                .unwrap();
            let waf = parser.into_waf().unwrap();
            let mut tx = waf.new_transaction_with_id("rule-budget-capture-key-refused");
            tx.add_get_argument("a", "x");
            tx.add_get_argument("b", "x");
            tx.computed.rule_budget.arm(1_000_000, 0);
            tx.run_phase(RulePhase::RequestBody);

            assert_eq!(calls.load(Ordering::Relaxed), 2, "{engine:?}");
            assert!(tx.rule_evaluation_stopped_by_memory_budget(), "{engine:?}");
            assert_eq!(tx.get_variable(RuleVariable::TX, Some("1")), None, "{engine:?}");
            assert_eq!(
                tx.get_variable(RuleVariable::TX, Some("after")).as_deref(),
                Some("1"),
                "{engine:?}"
            );
            assert_eq!(tx.get_variable(RuleVariable::TX, Some("later")), None, "{engine:?}");
            assert!(
                !tx.matched_rules().iter().any(|rule| rule.rule_id() == 2),
                "{engine:?}: the refused rule is not recorded"
            );
            let (enforced, would_be) = (tx.interruption(), tx.would_be_interruption());
            let (hit, miss) = if engine == RuleEngineStatus::On {
                (enforced, would_be)
            } else {
                (would_be, enforced)
            };
            assert_eq!(hit.map(|value| value.status), Some(503), "{engine:?}");
            assert!(miss.is_none(), "{engine:?}");
            assert_eq!(engine_states(&tx), ["RuleEvaluationMemoryBudget"], "{engine:?}");
        }
    }

    #[test]
    fn a_capture_key_the_budget_has_no_room_to_make_again_ends_the_phase_before_the_next_rule() {
        let waf = build_waf("SecAction \"id:2,phase:2,pass,nolog,setvar:tx.second=1\"");
        for room in [true, false] {
            let mut tx = waf.new_transaction_with_id("rule-budget-capture-key-refused");
            tx.computed.rule_budget.arm(1_000_000, 0);
            // A rule removed a key, which gave back what it held, and whatever it did after took that and the rest.
            tx.apply_setvar("!tx.0");
            if !room {
                let left = tx.computed.rule_budget.remaining();
                assert!(tx.computed.rule_budget.charge(left));
            }
            tx.run_phase(RulePhase::RequestBody);
            let second = tx.get_variable(RuleVariable::TX, Some("second"));
            if room {
                assert_eq!(second.as_deref(), Some("1"));
                assert_eq!(tx.get_variable(RuleVariable::TX, Some("0")).as_deref(), Some(""));
                assert!(tx.interruption().is_none());
            } else {
                // The key is not made, which reads as empty, the rule does not run, and the transaction is refused.
                assert!(tx.rule_evaluation_stopped_by_memory_budget());
                assert_eq!(tx.get_variable(RuleVariable::TX, Some("0")), None);
                assert_eq!(second, None);
                assert_eq!(tx.interruption().map(|interruption| interruption.status), Some(503));
            }
        }
    }

    #[test]
    fn a_matched_vars_table_that_existed_before_the_budget_was_armed_is_not_charged_or_refunded() {
        // What the entries of one rule hold, as `MATCHED_VARS` is cleared after it, in a transaction that had
        // `earlier` matches in `MATCHED_VARS` before its rules got a budget.
        let held_after_each_clear = |earlier: usize| {
            let mut tx = Transaction::new("rule-budget-matched-vars-table");
            for index in 0..earlier {
                tx.record_matched_variable(&MatchData::new(
                    RuleVariable::RequestHeaders,
                    format!("h{index}"),
                    b"x".to_vec(),
                ));
            }
            tx.set_body_memory_budget(Some(1_000_000));
            tx.arm_rule_budget(tx.processor_memory_bytes(), true);
            tx.reset_matched_vars();
            (0..6)
                .map(|_| {
                    tx.record_matched_variable(&MatchData::new(RuleVariable::Args, "a", vec![b'v'; 100]));
                    tx.reset_matched_vars();
                    1_000_000 - tx.computed.rule_budget.remaining()
                })
                .collect::<Vec<_>>()
        };
        let fresh = held_after_each_clear(0);
        let first = fresh.first().copied().unwrap();
        assert!(
            fresh.iter().all(|bytes| *bytes == first),
            "one rule at a time holds the same each time: {fresh:?}"
        );
        for earlier in [7, 200] {
            let held = held_after_each_clear(earlier);
            // The table was there before, so what this arming holds is no more than a transaction with no table
            // that grew one: the entries of the rules are given back whole, not up to the size of the old table.
            assert!(
                held.iter().all(|bytes| *bytes <= first),
                "{earlier} earlier matches: {held:?} against {fresh:?}"
            );
        }

        // A table that grows in this arming stays charged, so that nothing it grew by is given back.
        let mut tx = Transaction::new("rule-budget-matched-vars-growth");
        for index in 0..3 {
            tx.record_matched_variable(&MatchData::new(
                RuleVariable::RequestHeaders,
                format!("h{index}"),
                b"x".to_vec(),
            ));
        }
        let old_table = map_capacity_bytes(tx.matched_vars.key_table_capacity());
        tx.set_body_memory_budget(Some(1_000_000));
        tx.arm_rule_budget(tx.processor_memory_bytes(), true);
        tx.reset_matched_vars();
        for index in 0..40 {
            tx.record_matched_variable(&MatchData::new(
                RuleVariable::Args,
                format!("a{index}"),
                vec![b'v'; 100],
            ));
        }
        tx.reset_matched_vars();
        let new_table = map_capacity_bytes(tx.matched_vars.key_table_capacity());
        assert!(new_table > old_table, "the table grew");
        assert!(
            1_000_000 - tx.computed.rule_budget.remaining() >= new_table - old_table,
            "the growth of the table stays charged: {} bytes held, {} grown",
            1_000_000 - tx.computed.rule_budget.remaining(),
            new_table - old_table
        );
    }

    #[test]
    fn every_distinct_value_of_a_path_argument_is_kept() {
        let mut tx = Transaction::new("args-path");
        tx.add_get_argument("id", "query");
        tx.add_path_argument("id", "first");
        let mut out = Outputs::default();
        // The second is equal to the first under the collection's case rule, the last is a repeat of the third.
        for (key, value) in [("Id", "42"), ("Id", "first"), ("ID", "42")] {
            out.add_path_argument(key, value);
        }
        tx.store_operator_outputs(&mut out);
        assert_eq!(tx.args_path.get("id"), ["first", "42"]);
        assert_eq!(tx.args.get("id"), ["query", "first", "42"]);
    }

    #[test]
    fn combined_size_counts_each_stored_path_argument() {
        let config = WafConfig {
            argument_limit: 2,
            ..WafConfig::default()
        };
        let mut tx = Transaction::with_config("args-path-size", Arc::new(config));
        let size = |tx: &Transaction| tx.get_variable(RuleVariable::ArgsCombinedSize, None);
        tx.add_path_argument("id", "42");
        assert_eq!(size(&tx).as_deref(), Some("4"));
        // A duplicate, a new value, and one past the limit.
        let mut out = Outputs::default();
        for value in ["42", "abc", "dropped"] {
            out.add_path_argument("id", value);
        }
        tx.store_operator_outputs(&mut out);
        assert_eq!(size(&tx).as_deref(), Some("9"));
        assert!(tx.arguments_limit_reached());
    }

    #[test]
    fn a_new_path_value_is_charged_for_what_it_allocates_and_not_written_when_it_does_not_fit() {
        let name = "x".repeat(10_000);
        let (lower, upper) = (format!("route{name}"), format!("Route{name}"));
        let mut tx = Transaction::new("rule-budget-path");
        tx.add_path_argument(&lower, "aaaa");
        tx.computed.rule_budget.arm(1_000_000, 0);
        let held = |tx: &Transaction| tx.args_path.allocated_bytes() + tx.args.allocated_bytes();
        let charged = |tx: &Transaction| 1_000_000 - tx.computed.rule_budget.remaining();

        // A new value under a new spelling of the name allocates both.
        let before = held(&tx);
        let mut outputs = Outputs::default();
        outputs.add_path_argument(&upper, "cccc");
        tx.store_operator_outputs(&mut outputs);
        let grown = held(&tx) - before;
        assert!(grown >= 10_000, "the value allocates the new spelling: {grown}");
        assert!(
            charged(&tx) >= grown,
            "{} bytes charged for a value that allocated {grown}",
            charged(&tx)
        );
        assert!(!tx.rule_evaluation_stopped_by_memory_budget());

        // A value that is held is not written again, and is charged nothing.
        let charged_before = charged(&tx);
        let mut outputs = Outputs::default();
        outputs.add_path_argument(&lower, "cccc");
        tx.store_operator_outputs(&mut outputs);
        assert_eq!(charged(&tx), charged_before);

        // A value the budget has no room for is not written.
        let mut tx = Transaction::new("rule-budget-path-refused");
        tx.add_path_argument(&lower, "aaaa");
        tx.computed.rule_budget.arm(1_000, 0);
        let mut outputs = Outputs::default();
        outputs.add_path_argument(&upper, "cccc");
        tx.store_operator_outputs(&mut outputs);
        assert!(tx.rule_evaluation_stopped_by_memory_budget());
        assert_eq!(tx.args_path.get(&lower), ["aaaa"]);
        assert_eq!(tx.args.get(&lower), ["aaaa"]);
        assert_eq!(tx.args_combined_size, lower.len() + 4);
    }

    #[test]
    fn a_path_argument_written_after_the_stop_does_not_set_the_argument_limit_flag() {
        for stopped in [true, false] {
            let config = WafConfig {
                argument_limit: 1,
                ..WafConfig::default()
            };
            let mut tx = Transaction::with_config("rule-budget-path-limit", Arc::new(config));
            tx.add_path_argument("a", "1");
            tx.computed.rule_budget.arm(1_000, 0);
            if stopped {
                assert!(!tx.computed.rule_budget.charge(10_000));
            }
            // A new argument at the limit, which nothing charges and which would set the flag.
            let charged_before = tx.computed.rule_budget.remaining();
            let mut outputs = Outputs::default();
            outputs.add_path_argument("b", "1".repeat(10_000));
            tx.store_operator_outputs(&mut outputs);
            assert_eq!(tx.computed.rule_budget.remaining(), charged_before);
            assert_eq!(tx.rule_evaluation_stopped_by_memory_budget(), stopped);
            assert_eq!(tx.arguments_limit_reached(), !stopped);
            assert_eq!(tx.get_variable(RuleVariable::ArgsPath, Some("b")), None);
        }
    }

    #[test]
    fn the_name_of_a_matched_variable_is_charged_for_its_buffer_and_a_name_that_does_not_fit_is_not_written() {
        let mut tx = Transaction::new("rule-budget-name");
        tx.computed.rule_budget.arm(1_000_000, 0);
        tx.record_matched_variable(&MatchData::new(
            RuleVariable::ArgsNames,
            "k".repeat(50_000),
            b"v".to_vec(),
        ));
        // The name is held twice: in `MATCHED_VAR_NAME`'s buffer and as the key of the entry in `MATCHED_VARS`.
        assert!(
            1_000_000 - tx.computed.rule_budget.remaining() >= 2 * 50_000,
            "{} bytes charged",
            1_000_000 - tx.computed.rule_budget.remaining()
        );
        tx.computed.rule_budget.arm(10_000, 0);
        tx.record_matched_variable(&MatchData::new(
            RuleVariable::ArgsNames,
            "j".repeat(200_000),
            b"v".to_vec(),
        ));
        assert!(tx.rule_evaluation_stopped_by_memory_budget());
        assert!(
            tx.matched_var_name.get_bytes().len() < 100_000,
            "a name the budget refused is not written"
        );
    }

    #[test]
    fn a_matched_rule_that_does_not_fit_is_not_recorded_and_one_that_does_is_kept_charged() {
        let waf = Waf::default();
        let rule = |id| {
            let mut metadata = RuleMetadata::new();
            metadata.id = id;
            metadata.raw = "SecRule ARGS \"@rx x\" \"id:1\"".repeat(10);
            metadata
        };
        let mut tx = waf.new_transaction_with_id("rule-budget-record");
        tx.computed.rule_budget.arm(100_000, 0);
        tx.record_match(
            rule(1),
            RulePhase::RequestHeaders,
            vec![MatchData::new(RuleVariable::Args, "k", b"v".to_vec())],
            None,
        );
        let charged = 100_000 - tx.computed.rule_budget.remaining();
        assert!(
            charged >= size_of::<MatchedRule>(),
            "the record's slot is charged: {charged}"
        );
        assert_eq!(tx.matched_rules().len(), 1);
        tx.computed.rule_budget.arm(10, 0);
        tx.record_match(rule(2), RulePhase::RequestHeaders, Vec::new(), None);
        assert_eq!(tx.matched_rules().len(), 1, "a record that does not fit is not made");
        assert!(tx.rule_evaluation_stopped_by_memory_budget());
    }

    #[test]
    fn finish_reports_every_upload_removal_failure_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let missing = [dir.path().join("first"), dir.path().join("second")];
        // The directory is gone, so both removals fail as Go joins them.
        drop(dir);
        let mut tx = Transaction::new("cleanup-failures");
        tx.uploaded_paths.extend(missing.iter().cloned());

        let error = tx.finish().unwrap_err().to_string();
        assert!(error.starts_with("transaction close failed: "), "{error}");
        let first = error.find(&missing[0].display().to_string()).unwrap();
        let second = error.find(&missing[1].display().to_string()).unwrap();
        assert!(first < second, "removal failures keep their order: {error}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn finish_reports_a_stored_audit_failure_before_the_finalization_failure() {
        // /dev/full accepts the open and fails every write.
        if !std::path::Path::new("/dev/full").exists() {
            return;
        }
        let mut parser = crate::seclang::Parser::new();
        *parser.config_mut() = WafConfig {
            audit_engine: AuditEngineStatus::On,
            audit_log: "/dev/full".to_owned(),
            ..WafConfig::default()
        };
        let waf = parser.into_waf().unwrap();
        let mut tx = waf.new_transaction_with_id("finish-audit-and-close");
        let dir = tempfile::tempdir().unwrap();
        tx.uploaded_paths.push(dir.path().join("missing"));
        drop(dir);

        let error = tx.finish().unwrap_err();
        assert_eq!(
            error.kind(),
            std::io::ErrorKind::StorageFull,
            "the audit failure takes precedence: {error}"
        );
        let finalization = tx.finalization_error().unwrap().to_string();
        assert!(finalization.starts_with("transaction close failed: "), "{finalization}");
        assert!(finalization.contains("removing temporary file"), "{finalization}");
        // A later finish still reports the stored audit failure, and the stored
        // finalization failure is still there.
        assert_eq!(tx.finish().unwrap_err().kind(), std::io::ErrorKind::StorageFull);
        assert!(tx.finalization_error().is_some());
    }

    #[test]
    fn finish_reports_a_response_body_buffer_accept_failure() {
        let config = WafConfig {
            response_body_access: true,
            response_body_mime_types: vec!["text/plain".to_owned()],
            ..WafConfig::default()
        };
        let mut tx = response_transaction("response-buffer-accept", config);

        inject_failure(BufferFailure::Accept);
        assert_eq!(tx.process_response_body(b"payload").unwrap().status, 500);
        // A cleanup failure happens after the ingest failure, so it must not be dropped.
        tx.uploaded_paths
            .push(std::env::temp_dir().join(format!("coraza-missing-upload-{}", std::process::id())));
        let error = tx.finish().unwrap_err().to_string();
        assert!(error.starts_with("transaction close failed: "), "{error}");
        assert!(error.contains("injected body buffer failure"), "{error}");
        assert!(error.contains("removing temporary file"), "{error}");
    }

    #[test]
    fn finish_reports_every_finalization_failure_in_close_order() {
        let mut tx = Transaction::new("finalization-order");
        tx.uploaded_paths
            .push(std::env::temp_dir().join(format!("coraza-missing-upload-{}", std::process::id())));
        // Consumed by the first reset, as Go's `Close` resets the request buffer first.
        inject_failure(BufferFailure::Reset);

        let error = tx.finish().unwrap_err().to_string();
        assert!(error.starts_with("transaction close failed: "), "{error}");
        let upload = error.find("removing temporary file").unwrap();
        let request = error
            .find("resetting request body buffer: injected body buffer failure")
            .unwrap();
        assert!(upload < request, "Go reports uploads before buffer resets: {error}");

        let repeated = tx.finish().unwrap_err().to_string();
        assert_eq!(repeated, error, "a stored finalization failure is reported unchanged");
    }

    #[test]
    fn finish_releases_both_body_buffers_and_keeps_the_ingestion_counters() {
        let config = WafConfig {
            request_body_access: true,
            request_body_limit: 16,
            request_body_in_memory_limit: 2,
            response_body_access: true,
            response_body_mime_types: vec!["text/plain".to_owned()],
            ..WafConfig::default()
        };
        let mut tx = Transaction::with_config("finish-buffers", Arc::new(config));
        tx.process_request_headers();
        tx.set_request_body_processor("RAW");
        assert_eq!(tx.process_request_body(b"0123456789"), None);
        tx.add_response_header("Content-Type", "text/plain");
        tx.process_response_headers(200, "HTTP/1.1");
        assert_eq!(tx.process_response_body(b"response-bytes"), None);

        let spill = tx.request_body_spill_path().unwrap().to_owned();
        assert!(spill.exists(), "spill file {spill:?} should exist");
        assert_eq!(
            tx.request_body_stats(),
            BodyIngestionStats {
                supplied: 10,
                retained: 10,
                inspected: 10,
                truncated: false,
                spilled: true,
            }
        );
        assert_eq!(tx.response_body_stats().retained, 14);

        tx.finish().unwrap();

        assert!(!spill.exists(), "finish must release the request spill file {spill:?}");
        assert_eq!(
            tx.request_body_stats(),
            BodyIngestionStats {
                supplied: 10,
                retained: 0,
                inspected: 10,
                truncated: false,
                spilled: false,
            }
        );
        assert_eq!(
            tx.response_body_stats(),
            BodyIngestionStats {
                supplied: 14,
                retained: 0,
                inspected: 14,
                truncated: false,
                spilled: false,
            }
        );
    }

    #[test]
    fn relevant_only_uploads_are_kept_only_after_a_logged_match() {
        for (actions, kept) in [(",log", true), (",nolog", false)] {
            let upload_dir = tempfile::tempdir().unwrap();
            let mut parser = crate::seclang::Parser::new();
            *parser.config_mut() = WafConfig {
                request_body_access: true,
                upload_dir: upload_dir.path().to_string_lossy().into_owned(),
                upload_keep_files: UploadKeepFiles::RelevantOnly,
                ..WafConfig::default()
            };
            parser
                .from_string(&format!(
                    "SecRule ARGS:field \"@streq payload\" \"id:210,phase:2,pass{actions}\""
                ))
                .unwrap();
            let waf = parser.into_waf().unwrap();
            let mut tx = waf.new_transaction_with_id(format!("relevant-upload-{kept}"));
            tx.add_request_header("Content-Type", b"multipart/form-data; boundary=boundary");
            tx.process_request_headers();
            let body = b"--boundary\r\n\
Content-Disposition: form-data; name=\"field\"\r\n\
\r\n\
payload\r\n\
--boundary\r\n\
Content-Disposition: form-data; name=\"upload\"; filename=\"file.txt\"\r\n\
\r\n\
content\r\n\
--boundary--";
            assert_eq!(tx.process_request_body(body), None, "{actions}");
            let path = tx.get_variable(RuleVariable::FilesTmpNames, Some("upload")).unwrap();

            tx.finish().unwrap();
            assert_eq!(std::path::Path::new(&path).exists(), kept, "{actions}");
            drop(tx);
            assert_eq!(std::path::Path::new(&path).exists(), kept, "{actions}");
            if kept {
                std::fs::remove_file(path).unwrap();
            }
        }
    }

    #[test]
    fn process_uri_populates_decoded_query_arguments_with_a_fragment_in_the_query() {
        let mut tx = Transaction::new("process-uri");
        tx.process_uri("/search?q=hello+world&encoded=%ff#section", "GET", "HTTP/1.1");

        assert_eq!(
            tx.get_variable(RuleVariable::RequestURI, None).as_deref(),
            Some("/search?q=hello+world&encoded=\u{fffd}#section")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::ArgsGet, Some("q")).as_deref(),
            Some("hello world")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::ArgsGet, Some("encoded")).as_deref(),
            Some("\u{fffd}#section")
        );
        assert_eq!(tx.get_variable(RuleVariable::RemotePort, None), Some(String::new()));
    }

    /// The URI derivatives Go Coraza 3.9.0's `ProcessURI` produces for each kind of request target.
    #[test]
    #[expect(clippy::too_many_lines, reason = "one reviewed row per Go request-target shape")]
    fn process_uri_populates_go_uri_derivatives() {
        struct Case {
            target: &'static str,
            request_uri: &'static str,
            request_uri_raw: &'static str,
            filename: &'static str,
            basename: &'static str,
            query: &'static str,
            parse_error: &'static str,
        }

        let cases = [
            Case {
                target: "/search?q=hello+world&encoded=%ff#section",
                request_uri: "/search?q=hello+world&encoded=\u{fffd}#section",
                request_uri_raw: "/search?q=hello+world&encoded=%ff#section",
                filename: "/search",
                basename: "search",
                query: "q=hello+world&encoded=%ff#section",
                parse_error: "1",
            },
            Case {
                target: "/foo%20bar",
                request_uri: "/foo bar",
                request_uri_raw: "/foo%20bar",
                filename: "/foo bar",
                basename: "foo bar",
                query: "",
                parse_error: "0",
            },
            Case {
                target: "/foo/bar/",
                request_uri: "/foo/bar/",
                request_uri_raw: "/foo/bar/",
                filename: "/foo/bar/",
                basename: "/foo/bar/",
                query: "",
                parse_error: "0",
            },
            Case {
                target: "//foo/bar",
                request_uri: "//foo/bar",
                request_uri_raw: "//foo/bar",
                filename: "//foo/bar",
                basename: "bar",
                query: "",
                parse_error: "0",
            },
            Case {
                target: "///foo/bar",
                request_uri: "///foo/bar",
                request_uri_raw: "///foo/bar",
                filename: "///foo/bar",
                basename: "bar",
                query: "",
                parse_error: "0",
            },
            Case {
                target: "/a%2Fb",
                request_uri: "/a/b",
                request_uri_raw: "/a%2Fb",
                filename: "/a/b",
                basename: "b",
                query: "",
                parse_error: "0",
            },
            Case {
                target: "/a\\b",
                request_uri: "/a\\b",
                request_uri_raw: "/a\\b",
                filename: "/a\\b",
                basename: "b",
                query: "",
                parse_error: "0",
            },
            Case {
                target: "/foo bar",
                request_uri: "/foo bar",
                request_uri_raw: "/foo bar",
                filename: "/foo bar",
                basename: "foo bar",
                query: "",
                parse_error: "0",
            },
            Case {
                target: "/h%C3%A9llo",
                request_uri: "/héllo",
                request_uri_raw: "/h%C3%A9llo",
                filename: "/héllo",
                basename: "héllo",
                query: "",
                parse_error: "0",
            },
            Case {
                target: "/héllo",
                request_uri: "/héllo",
                request_uri_raw: "/héllo",
                filename: "/héllo",
                basename: "héllo",
                query: "",
                parse_error: "0",
            },
            Case {
                target: "*",
                request_uri: "*",
                request_uri_raw: "*",
                filename: "*",
                basename: "*",
                query: "",
                parse_error: "0",
            },
            Case {
                target: "",
                request_uri: "",
                request_uri_raw: "",
                filename: "",
                basename: "",
                query: "",
                parse_error: "1",
            },
            Case {
                target: "foo",
                request_uri: "foo",
                request_uri_raw: "foo",
                filename: "foo",
                basename: "foo",
                query: "",
                parse_error: "1",
            },
            Case {
                target: "foo/bar",
                request_uri: "foo/bar",
                request_uri_raw: "foo/bar",
                filename: "foo/bar",
                basename: "bar",
                query: "",
                parse_error: "1",
            },
            Case {
                target: "?a=b",
                request_uri: "?a=b",
                request_uri_raw: "?a=b",
                filename: "",
                basename: "",
                query: "a=b",
                parse_error: "1",
            },
            Case {
                target: "/foo%zz?a=b",
                request_uri: "/foo%zz?a=b",
                request_uri_raw: "/foo%zz?a=b",
                filename: "/foo%zz",
                basename: "foo%zz",
                query: "a=b",
                parse_error: "1",
            },
            Case {
                target: "/foo?bar=baz#qux",
                request_uri: "/foo?bar=baz#qux",
                request_uri_raw: "/foo?bar=baz#qux",
                filename: "/foo",
                basename: "foo",
                query: "bar=baz#qux",
                parse_error: "1",
            },
            Case {
                target: "http://example.com/path/to/file.html?query=string&other=value",
                request_uri: "/path/to/file.html?query=string&other=value",
                request_uri_raw: "http://example.com/path/to/file.html?query=string&other=value",
                filename: "/path/to/file.html",
                basename: "file.html",
                query: "query=string&other=value",
                parse_error: "0",
            },
            Case {
                target: "HTTP://Example.COM/A?b=1",
                request_uri: "/A?b=1",
                request_uri_raw: "HTTP://Example.COM/A?b=1",
                filename: "/A",
                basename: "A",
                query: "b=1",
                parse_error: "0",
            },
            Case {
                target: "http://example.com",
                request_uri: "/",
                request_uri_raw: "http://example.com",
                filename: "/",
                basename: "/",
                query: "",
                parse_error: "0",
            },
            Case {
                target: "http://example.com/",
                request_uri: "/",
                request_uri_raw: "http://example.com/",
                filename: "/",
                basename: "/",
                query: "",
                parse_error: "0",
            },
            Case {
                target: "http://user:pass@example.com/a",
                request_uri: "/a",
                request_uri_raw: "http://user:pass@example.com/a",
                filename: "/a",
                basename: "a",
                query: "",
                parse_error: "0",
            },
            Case {
                target: "http://user:pa%73s@example.com/a",
                request_uri: "/a",
                request_uri_raw: "http://user:pa%73s@example.com/a",
                filename: "/a",
                basename: "a",
                query: "",
                parse_error: "0",
            },
            Case {
                target: "http://user:p%40ss@example.com/a",
                request_uri: "/a",
                request_uri_raw: "http://user:p%40ss@example.com/a",
                filename: "/a",
                basename: "a",
                query: "",
                parse_error: "0",
            },
            Case {
                target: "http://example.com:bad/path?q=1",
                request_uri: "/path?q=1",
                request_uri_raw: "http://example.com:bad/path?q=1",
                filename: "/path",
                basename: "path",
                query: "q=1",
                parse_error: "1",
            },
            Case {
                target: "http://example.com:8080/path",
                request_uri: "/path",
                request_uri_raw: "http://example.com:8080/path",
                filename: "/path",
                basename: "path",
                query: "",
                parse_error: "0",
            },
            Case {
                target: "http://[::1]:8080/a?b=1",
                request_uri: "/a?b=1",
                request_uri_raw: "http://[::1]:8080/a?b=1",
                filename: "/a",
                basename: "a",
                query: "b=1",
                parse_error: "0",
            },
            Case {
                target: "http://[1.2.3.4]/a",
                request_uri: "/a",
                request_uri_raw: "http://[1.2.3.4]/a",
                filename: "/a",
                basename: "a",
                query: "",
                parse_error: "1",
            },
            Case {
                target: "http://[fe80::1%25eth0]/a",
                request_uri: "/a",
                request_uri_raw: "http://[fe80::1%25eth0]/a",
                filename: "/a",
                basename: "a",
                query: "",
                parse_error: "0",
            },
            Case {
                target: "http://[::1/a",
                request_uri: "/a",
                request_uri_raw: "http://[::1/a",
                filename: "/a",
                basename: "a",
                query: "",
                parse_error: "1",
            },
            // Go's parseHost rejects an empty or malformed bracketed literal, a port
            // after it that is not `:digits`, and an empty zone.
            Case {
                target: "http://[]/a",
                request_uri: "/a",
                request_uri_raw: "http://[]/a",
                filename: "/a",
                basename: "a",
                query: "",
                parse_error: "1",
            },
            Case {
                target: "http://[::1]x/a",
                request_uri: "/a",
                request_uri_raw: "http://[::1]x/a",
                filename: "/a",
                basename: "a",
                query: "",
                parse_error: "1",
            },
            Case {
                target: "http://[fe80::1%25]/a",
                request_uri: "/a",
                request_uri_raw: "http://[fe80::1%25]/a",
                filename: "/a",
                basename: "a",
                query: "",
                parse_error: "1",
            },
            Case {
                target: "http://[fe80::1%eth0]/a",
                request_uri: "/a",
                request_uri_raw: "http://[fe80::1%eth0]/a",
                filename: "/a",
                basename: "a",
                query: "",
                parse_error: "1",
            },
            // Go's parseAuthority rejects a userinfo containing a space or `[`.
            Case {
                target: "http://us er@example.com/a",
                request_uri: "/a",
                request_uri_raw: "http://us er@example.com/a",
                filename: "/a",
                basename: "a",
                query: "",
                parse_error: "1",
            },
            Case {
                target: "http://u[ser@example.com/a",
                request_uri: "/a",
                request_uri_raw: "http://u[ser@example.com/a",
                filename: "/a",
                basename: "a",
                query: "",
                parse_error: "1",
            },
            Case {
                target: "http:/foo",
                request_uri: "/foo",
                request_uri_raw: "http:/foo",
                filename: "/foo",
                basename: "foo",
                query: "",
                parse_error: "0",
            },
            Case {
                target: "mailto:user@example.com",
                request_uri: "user@example.com",
                request_uri_raw: "mailto:user@example.com",
                filename: "user@example.com",
                basename: "user@example.com",
                query: "",
                parse_error: "1",
            },
            Case {
                target: "/foo?",
                request_uri: "/foo?",
                request_uri_raw: "/foo?",
                filename: "/foo",
                basename: "foo",
                query: "",
                parse_error: "0",
            },
            Case {
                target: "/a?b?c",
                request_uri: "/a?b?c",
                request_uri_raw: "/a?b?c",
                filename: "/a",
                basename: "a",
                query: "b?c",
                parse_error: "0",
            },
            Case {
                target: "http://exa mple.com/a",
                request_uri: "/a",
                request_uri_raw: "http://exa mple.com/a",
                filename: "/a",
                basename: "a",
                query: "",
                parse_error: "1",
            },
            Case {
                target: "http://a:b:c/d",
                request_uri: "/d",
                request_uri_raw: "http://a:b:c/d",
                filename: "/d",
                basename: "d",
                query: "",
                parse_error: "1",
            },
            Case {
                target: "/?",
                request_uri: "/?",
                request_uri_raw: "/?",
                filename: "/",
                basename: "/",
                query: "",
                parse_error: "0",
            },
            // Go 1.26, which Go Coraza 3.9.0 requires, rejects several colons in an http(s) host.
            Case {
                target: "https://127.0:.0.1:80/a/./b?a=?b#",
                request_uri: "/a/./b?a=?b#",
                request_uri_raw: "https://127.0:.0.1:80/a/./b?a=?b#",
                filename: "/a/./b",
                basename: "b",
                query: "a=?b#",
                parse_error: "1",
            },
            Case {
                target: "HTTP://K::1/é?=x#?a=b",
                request_uri: "/é?=x#?a=b",
                request_uri_raw: "HTTP://K::1/é?=x#?a=b",
                filename: "/é",
                basename: "é",
                query: "=x#?a=b",
                parse_error: "1",
            },
            Case {
                target: "http://a:b:/a\\b?a=b;c=d#f",
                request_uri: "/a\\b?a=b;c=d#f",
                request_uri_raw: "http://a:b:/a\\b?a=b;c=d#f",
                filename: "/a\\b",
                basename: "b",
                query: "a=b;c=d#f",
                parse_error: "1",
            },
            Case {
                target: "https://a:b:/#",
                request_uri: "/",
                request_uri_raw: "https://a:b:/#",
                filename: "/",
                basename: "/",
                query: "",
                parse_error: "1",
            },
            Case {
                target: "http://a:b:bad/x",
                request_uri: "/x",
                request_uri_raw: "http://a:b:bad/x",
                filename: "/x",
                basename: "x",
                query: "",
                parse_error: "1",
            },
        ];

        for case in cases {
            let mut tx = Transaction::new("uri-derivatives");
            tx.process_uri(case.target, "GET", "HTTP/1.1");
            let value = |variable| tx.get_variable(variable, None);
            assert_eq!(
                value(RuleVariable::RequestURI).as_deref(),
                Some(case.request_uri),
                "target {:?}",
                case.target
            );
            assert_eq!(
                value(RuleVariable::RequestURIRaw).as_deref(),
                Some(case.request_uri_raw),
                "target {:?}",
                case.target
            );
            assert_eq!(
                value(RuleVariable::RequestFilename).as_deref(),
                Some(case.filename),
                "target {:?}",
                case.target
            );
            assert_eq!(
                value(RuleVariable::RequestBasename).as_deref(),
                Some(case.basename),
                "target {:?}",
                case.target
            );
            assert_eq!(
                value(RuleVariable::QueryString).as_deref(),
                Some(case.query),
                "target {:?}",
                case.target
            );
            assert_eq!(
                value(RuleVariable::URIParseError).as_deref(),
                Some(case.parse_error),
                "target {:?}",
                case.target
            );
            assert_eq!(
                value(RuleVariable::RequestLine).as_deref(),
                Some(format!("GET {} HTTP/1.1", case.target).as_str()),
                "target {:?}",
                case.target
            );
        }
    }

    /// Request targets from Go Coraza 3.9.0's tests and the edges of its rules, with its values.
    #[test]
    fn process_uri_matches_go_on_connect_opaque_and_rejected_targets() {
        // Method, target, `REQUEST_URI`, `REQUEST_FILENAME`, `URI_PARSE_ERROR`.
        for (method, target, request_uri, filename, parse_error) in [
            // Go's `TestProcessURIOpaqueAndEmptyPath`.
            (
                "GET",
                "x:http://shop.example/.git/c%6fnfig?a=b",
                "http://shop.example/.git/config?a=b",
                "http://shop.example/.git/config",
                "1",
            ),
            ("GET", "x:.git/config", ".git/config", ".git/config", "1"),
            ("GET", "x:a%41%zz", "aA%zz", "aA%zz", "1"),
            ("connect", "x:.git/config", ".git/config", ".git/config", "1"),
            ("CONNECT", "127.0.0.1:443", "127.0.0.1:443", "", "0"),
            ("CONNECT", "a b:443", "a b:443", "", "1"),
            ("CONNECT", "", "", "", "1"),
            ("CONNECT", ":", ":", "", "1"),
            ("CONNECT", "@", "@", "", "1"),
            ("CONNECT", "shop.example:443?x=1", "/?x=1", "/", "0"),
            ("CONNECT", "shop.example:443/admin?x=1", "/admin?x=1", "/admin", "0"),
            ("GET", "http:", "/", "/", "0"),
            ("GET", "http://example.com?bar=baz", "/?bar=baz", "/", "0"),
            ("GET", "x:?bar=baz", "/?bar=baz", "/", "0"),
            // Go's `TestProcessURIRequestURIHasNoSchemeOrHost`.
            ("GET", "https://user:pw@example.com:8443/a?x=1", "/a?x=1", "/a", "0"),
            ("GET", "http:/admin?x=1", "/admin?x=1", "/admin", "0"),
            ("GET", "http://u%2Fx@example.com/p?y=%41", "/p?y=A", "/p", "0"),
            ("GET", "http://example.com/a\0b?x=1", "/a\0b?x=1", "/a\0b", "1"),
            // Decoded once with `+` kept, also where Go rejects the target; a raw `#` ends the path only.
            ("GET", "/f%41+b?q=a+b", "/fA+b?q=a+b", "/fA+b", "0"),
            ("GET", "/%2541", "/%41", "/%41", "0"),
            ("GET", "/%2F%2Fevil/x", "///evil/x", "///evil/x", "0"),
            ("GET", "/a%2e%2e/%zz?q=%3C", "/a../%zz?q=<", "/a../%zz", "1"),
            ("GET", "/a#b?c=1", "/a?c=1", "/a", "1"),
            ("GET", "/a?b#c", "/a?b#c", "/a", "1"),
            ("GET", "*?a=1", "*?a=1", "*", "1"),
            ("CONNECT", "/rpc?x=1", "/rpc?x=1", "/rpc", "0"),
            ("CONNECT", "h#/p", "h", "", "1"),
            // Only `http` and `https` hosts are held to one colon.
            ("GET", "ftp://a:b:/d", "/d", "/d", "0"),
        ] {
            let mut tx = Transaction::new("uri-targets");
            tx.process_uri(target, method, "HTTP/1.1");
            let value = |variable| tx.get_variable(variable, None).unwrap_or_default();
            let derived = (
                value(RuleVariable::RequestURI),
                value(RuleVariable::RequestFilename),
                value(RuleVariable::URIParseError),
            );
            assert_eq!(
                derived,
                (request_uri.to_owned(), filename.to_owned(), parse_error.to_owned()),
                "{method} {target:?}"
            );
        }
    }

    #[test]
    fn process_uri_recovers_query_arguments_and_byte_values() {
        let mut tx = Transaction::new("uri-recovery");
        tx.process_uri("/search?q=ATTACK%00&y=1", "GET", "HTTP/1.1");
        let spec = VariableSpec::new_string(RuleVariable::ArgsGet, "q".to_owned());
        assert_eq!(
            tx.find_matches(&spec).first().map(|matched| matched.value.as_slice()),
            Some(&b"ATTACK\0"[..])
        );
        assert_eq!(
            tx.get_variable(RuleVariable::QueryString, None).as_deref(),
            Some("q=ATTACK%00&y=1")
        );

        let mut raw = Transaction::new("uri-control-byte");
        raw.process_uri("/search?q=a\x00&y=1", "GET", "HTTP/1.1");
        assert_eq!(
            raw.get_variable(RuleVariable::URIParseError, None).as_deref(),
            Some("1")
        );
        assert_eq!(
            raw.get_variable(RuleVariable::QueryString, None).as_deref(),
            Some("q=a\x00&y=1")
        );
        let spec = VariableSpec::new_string(RuleVariable::ArgsGet, "q".to_owned());
        assert_eq!(
            raw.find_matches(&spec).first().map(|matched| matched.value.as_slice()),
            Some(&b"a\0"[..])
        );

        let mut port = Transaction::new("uri-bad-port");
        port.process_uri("http://example.com:bad/path?q=attack", "GET", "HTTP/1.1");
        assert_eq!(
            port.get_variable(RuleVariable::URIParseError, None).as_deref(),
            Some("1")
        );
        assert_eq!(
            port.get_variable(RuleVariable::ArgsGet, Some("q")).as_deref(),
            Some("attack")
        );
    }

    #[test]
    fn process_uri_keeps_non_utf8_target_bytes() {
        // Go Coraza 3.9.0 reports the same bytes, none of them checked as UTF-8.
        let mut tx = Transaction::new("uri-non-utf8");
        tx.process_uri(b"/a\xffb?%ff=x&%fe=y", "GET", "HTTP/1.1");

        assert_eq!(tx.computed.uri_parse_error.get_bytes(), b"0");
        assert_eq!(tx.request_uri.get_bytes(), b"/a\xffb?\xff=x&\xfe=y");
        assert_eq!(tx.computed.request_uri_raw.get_bytes(), b"/a\xffb?%ff=x&%fe=y");
        assert_eq!(tx.computed.query_string.get_bytes(), b"%ff=x&%fe=y");
        assert_eq!(tx.computed.request_filename.get_bytes(), b"/a\xffb");
        assert_eq!(tx.computed.request_basename.get_bytes(), b"a\xffb");
        assert_eq!(tx.args_get.len(), 2);
        assert_eq!(tx.args_get.first(b"\xff"), Some(&b"x"[..]));
        assert_eq!(tx.args_get.first(b"\xfe"), Some(&b"y"[..]));
    }

    #[test]
    fn process_uri_accepts_non_utf8_ipv6_zone_bytes_like_go() {
        // Go's parseHost unescapes the zone without a UTF-8 requirement, and
        // netip.ParseAddr only rejects an empty zone. The pinned oracle accepted this target.
        let mut tx = Transaction::new("uri-zone-bytes");
        tx.process_uri(b"http://[fe80::1%25a\x87b]/a", "GET", "HTTP/1.1");

        assert_eq!(tx.computed.uri_parse_error.get_bytes(), b"0");
        assert_eq!(tx.request_uri.get_bytes(), b"/a");
        assert_eq!(tx.computed.request_filename.get_bytes(), b"/a");
    }

    /// Compile one phase-1 rule and report whether `target` makes it interrupt.
    fn uri_rule_matches(rule: &str, target: &str) -> bool {
        let waf = build_waf(rule);
        let mut tx = waf.new_transaction_with_id("uri-rule");
        tx.process_uri(target, "GET", "HTTP/1.1");
        tx.process_request_headers().is_some()
    }

    #[test]
    fn uri_derivative_rules_match_go_producer_values() {
        assert!(uri_rule_matches(
            "SecRule REQUEST_FILENAME \"@contains /admin\" \"id:101,phase:1,deny\"",
            "/admin"
        ));
        assert!(!uri_rule_matches(
            "SecRule REQUEST_FILENAME \"@contains /admin\" \"id:101,phase:1,deny\"",
            "/public"
        ));
        assert!(uri_rule_matches(
            "SecRule REQUEST_BASENAME \"@streq passwd\" \"id:102,phase:1,deny\"",
            "/etc/passwd"
        ));
        assert!(uri_rule_matches(
            "SecRule QUERY_STRING \"@contains attack\" \"id:103,phase:1,deny\"",
            "/?q=attack"
        ));
        assert!(uri_rule_matches(
            "SecRule REQUEST_URI_RAW \"@contains fragment\" \"id:104,phase:1,deny\"",
            "/a#fragment"
        ));
        assert!(!uri_rule_matches(
            "SecRule REQUEST_URI \"@contains fragment\" \"id:105,phase:1,deny\"",
            "/a#fragment"
        ));
        assert!(uri_rule_matches(
            "SecRule REQUEST_LINE \"@beginsWith GET /a HTTP/1.1\" \"id:106,phase:1,deny\"",
            "/a"
        ));
        assert!(uri_rule_matches(
            "SecRule URI_PARSE_ERROR \"@eq 1\" \"id:107,phase:1,deny\"",
            "relative-only"
        ));
        assert!(!uri_rule_matches(
            "SecRule URI_PARSE_ERROR \"@eq 1\" \"id:107,phase:1,deny\"",
            "/valid"
        ));
        assert!(uri_rule_matches(
            "SecRule URI_PARSE_ERROR \"@eq 1\" \"id:110,phase:1,deny\"",
            "/foo%zz?a=b"
        ));
        assert!(uri_rule_matches(
            "SecRule ARGS_GET:q \"@contains attack\" \"id:108,phase:1,deny\"",
            "/search?q=attack\x00"
        ));
        assert!(uri_rule_matches(
            "SecRule REQUEST_FILENAME \"@contains admin\" \"id:109,phase:1,deny\"",
            "http://example.com:bad/admin"
        ));
        assert!(uri_rule_matches(
            "SecRule REQUEST_FILENAME \"@contains /a/./b\" \"id:111,phase:1,deny\"",
            "https://127.0:.0.1:80/a/./b"
        ));
    }

    #[test]
    fn cookie_headers_populate_request_cookies_like_go() {
        let mut tx = Transaction::new("cookies");
        tx.add_request_header("Cookie", "a=1; b=2; a=3");
        tx.add_request_header("cookie", " a=4 ;");
        let values = |tx: &Transaction, key: &str| {
            let spec = VariableSpec::new_string(RuleVariable::RequestCookies, key.to_owned());
            tx.find_matches(&spec)
                .into_iter()
                .map(|matched| String::from_utf8_lossy(&matched.value).into_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(values(&tx, "a"), ["1", "3", "4"]);
        assert_eq!(values(&tx, "b"), ["2"]);
        assert_eq!(
            tx.get_variable(RuleVariable::RequestCookiesNames, Some("a")).as_deref(),
            Some("a")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::RequestCookiesNames, Some("b")).as_deref(),
            Some("b")
        );
        assert_eq!(tx.get_variable(RuleVariable::RequestCookiesNames, Some("c")), None);

        // The explicit connector path still accumulates values.
        tx.add_request_cookie("a", "5");
        assert_eq!(values(&tx, "a"), ["1", "3", "4", "5"]);
    }

    #[test]
    fn cookie_parsing_keeps_go_edge_cases() {
        let mut tx = Transaction::new("cookie-edges");
        tx.add_request_header("Cookie", "=payload");
        tx.add_request_header("Cookie", "= ");
        tx.add_request_header("Cookie", "\x01=trimmed");
        tx.add_request_header("Cookie", "flag");
        tx.add_request_header("Cookie", "b=1;b=2;c=");
        assert!(matches!(
            tx.collection(RuleVariable::RequestCookies),
            Some(VariableCollection::Map(_))
        ));
        if let Some(VariableCollection::Map(cookies)) = tx.collection(RuleVariable::RequestCookies) {
            assert_eq!(cookies.get(""), ["payload", "trimmed", "flag"]);
            assert_eq!(cookies.get("flag"), [""]);
            assert_eq!(cookies.get("b"), ["1", "2"]);
            assert_eq!(cookies.get("c"), [""]);
        }
    }

    type Pairs<'a> = &'a [(&'a str, &'a [u8])];

    /// Cookies with quotes, and the names and values stored for them, in any order.
    const QUOTED_VALUES: &[(&[u8], Pairs<'_>)] = &[
        // Django also reads a piece without `=` as a value.
        (b"\"v\"", &[("\"v\"", b""), ("", b"\"v\""), ("", b"v")]),
        // Nothing is read from a quote that does not close.
        (b"a=\"; b=\\\"", &[("a", b"\""), ("b", b"\\\"")]),
        // Three octal digits up to 377 are a byte, `\` before anything else but a line feed is that byte.
        (
            b"a=\"\\\"\\\\\\400\\12\\\n\\377x\\\"",
            &[
                ("a", b"\"\\\"\\\\\\400\\12\\\n\\377x\\\""),
                ("a", b"\"\\40012\\\n\xffx\\"),
            ],
        ),
        // Python keeps a `;` inside the quotes, where the split cuts the value apart.
        (
            b"a=\"\\145v;\\\"il\\\\\"",
            &[
                ("a", b"\"\\145v"),
                ("\\\"il\\\\\"", b""),
                ("", b"\\\"il\\\\\""),
                ("a", b"ev;\"il\\"),
            ],
        ),
        // Nothing opens at the quote that closes a whole piece: not `x=`, `; b=` from the `=` before it.
        (
            b"a=\"x==\"; b=\"y\"",
            &[("a", b"\"x==\""), ("a", b"x=="), ("b", b"\"y\""), ("b", b"y")],
        ),
        // Unless a blank starts the value: Python closes `x` at that quote, and reads `c` after it.
        (
            b"x=\"q; a=\" c=\"; y\"",
            &[
                ("x", b"\"q"),
                ("a", b"\" c=\""),
                ("a", b" c="),
                ("y\"", b""),
                ("", b"y\""),
                ("x", b"q; a="),
                ("c", b"; y"),
            ],
        ),
        // Python's name may hold `=`. A `"` ends a name.
        (
            b"a=b=\"v\"; c=\"x\"d=\"y\"",
            &[
                ("a", b"b=\"v\""),
                ("a=b", b"v"),
                ("c", b"\"x\"d=\"y\""),
                ("c", b"x\"d=\"y"),
                ("c", b"x"),
                ("d", b"y"),
            ],
        ),
        // Python starts a cookie after a blank.
        (
            "a=1 \u{a0}b = \"\\145vil\"".as_bytes(),
            &[("a", "1 \u{a0}b = \"\\145vil\"".as_bytes()), ("b", b"evil")],
        ),
        // Unicode blanks around a piece are trimmed, and its value is still read once.
        (
            "\u{a0}a=\"v\"\u{a0}".as_bytes(),
            &[("\u{a0}a", "\"v\"\u{a0}".as_bytes()), ("a", b"\"v\""), ("a", b"v")],
        ),
    ];

    #[test]
    fn a_cookie_is_also_stored_as_other_backends_read_it() {
        let cases: &[(&[u8], Pairs<'_>)] = &[
            (
                b"a=v; b=v ;c=\"v\"",
                &[("a", b"v"), ("b", b"v"), ("c", b"\"v\""), ("c", b"v")],
            ),
            // Without `=`, a name or a value.
            (b"flag", &[("flag", b""), ("", b"flag")]),
            // Go's `net/http` keeps a leading space, and refuses a control byte.
            (b"a= v", &[("a", b"v"), ("a", b" v")]),
            (b"a =  v w", &[("a", b"v w"), ("a", b"  v w")]),
            (b"= v", &[("", b"v"), ("", b" v")]),
            (b"a=\tv; b= v\tw; c= \x7fv", &[("a", b"v"), ("b", b"v\tw"), ("c", b"v")]),
            // Python trims Unicode white space.
            (
                "a=\u{a0}v\u{3000}".as_bytes(),
                &[("a", "\u{a0}v\u{3000}".as_bytes()), ("a", b"v")],
            ),
            (
                "\u{85} \u{2003}a=v".as_bytes(),
                &[("\u{85} \u{2003}a", b"v"), ("a", b"v")],
            ),
            (
                "a\u{3000}\x01\u{85}= v".as_bytes(),
                &[
                    ("a\u{3000}\x01\u{85}", b"v"),
                    ("a\u{3000}\x01\u{85}", b" v"),
                    ("a", b"v"),
                ],
            ),
            (b"\xa0a=\x85v", &[("\u{fffd}a", b"\x85v"), ("a", b"v")]),
            (
                "\u{a0}flag".as_bytes(),
                &[
                    ("\u{a0}flag", b""),
                    ("", "\u{a0}flag".as_bytes()),
                    ("flag", b""),
                    ("", b"flag"),
                ],
            ),
            // Nothing is left of these.
            ("\u{a0}".as_bytes(), &[("\u{a0}", b""), ("", "\u{a0}".as_bytes())]),
            // The last byte is 0x85 or 0xA0 in U+00E0 and U+1F605, and a cut character is no white space.
            (
                "a=\u{e0}; b=\u{1f605}".as_bytes(),
                &[("a", "\u{e0}".as_bytes()), ("b", "\u{1f605}".as_bytes())],
            ),
            (b"a=\xe3\x80; b=\x80v\xe3", &[("a", b"\xe3\x80"), ("b", b"\x80v\xe3")]),
            (b"a=v\xe3\x85", &[("a", b"v\xe3\x85"), ("a", b"v\xe3")]),
            // Inner white space stays.
            ("a=v\u{a0}w".as_bytes(), &[("a", "v\u{a0}w".as_bytes())]),
        ];
        for (header, expected) in cases.iter().chain(QUOTED_VALUES) {
            let mut tx = Transaction::new("cookie-readings");
            tx.add_request_header("Cookie", header);
            let mut stored: Vec<_> = tx.request_cookies.iter().collect();
            let mut expected: Vec<_> = expected.iter().map(|&(name, value)| (name, value)).collect();
            stored.sort_unstable();
            expected.sort_unstable();
            assert_eq!(stored, expected, "{}", header.escape_ascii());
        }
    }

    #[test]
    fn other_readings_of_cookies_never_take_the_place_of_a_cookie() {
        // The headers under a limit of 4, the names stored for them, and whether something was dropped.
        type Names<'a> = &'a [&'a str];
        let cases: [(Names<'_>, Names<'_>, bool); 7] = [
            // A value read out of quotes takes no room from Go's readings, in its own header or a later one. It is
            // dropped, which sets the flag, once all values reach the limit.
            (&["a=\"1\"; b=1; c= 1"], &["a", "a", "b", "c", "c"], false),
            // The most values there can be, and only a value read out of quotes finds no room.
            (
                &["x=1 a=\"1\" a=\"1\" a=\"1\" a=\"1\"", "\u{a0}k= v;m=1;n=1"],
                &["x", "a", "a", "a", "\u{a0}k", "\u{a0}k", "k", "m", "n"],
                true,
            ),
            (&["a;b"], &["a", "", "b", ""], false),
            (&["a;b", "c=1;d=1"], &["a", "", "b", "", "c", "d"], false),
            (&["a;b", "c=1;d=1;e=1"], &["a", "", "b", "", "c", "d"], true),
            (&["a;b;c;d"], &["a", "", "b", "", "c", "d"], true),
            // Padding does not hide the other reading of the last cookie: it is reported as dropped.
            (&["a=1;b=1;c=1;\u{a0}d=1"], &["a", "b", "c", "\u{a0}d"], true),
        ];
        for (headers, expected, dropped) in cases {
            let config = WafConfig {
                argument_limit: 4,
                ..WafConfig::default()
            };
            let mut tx = Transaction::with_config("cookie-reading-limit", Arc::new(config));
            for header in headers {
                tx.add_request_header("Cookie", header);
            }
            let mut stored: Vec<_> = tx.request_cookies.iter().map(|(name, _)| name).collect();
            let mut expected = expected.to_vec();
            stored.sort_unstable();
            expected.sort_unstable();
            assert_eq!(stored, expected, "{headers:?}");
            assert_eq!(tx.arguments_limit_reached(), dropped, "{headers:?}");
        }
    }

    #[test]
    fn header_names_go_folds_to_cookie_are_parsed_as_cookies() {
        // Go compares `strings.ToLower(key)`, whose simple mapping turns U+212A into `k` and U+0130 into `i`.
        let mut tx = Transaction::new("cookie-name-fold");
        tx.add_request_header("COOKIE", "a=1");
        tx.add_request_header("Coo\u{212A}ie", "b=2");
        tx.add_request_header("Cook\u{130}e", "c=3");
        // U+0131 (dotless `ı`) has no lower-case mapping to `i`, so this is another header.
        tx.add_request_header("Cook\u{131}e", "d=4");
        assert_eq!(tx.request_cookies.value_count(), 3, "three names fold to `cookie`");
        assert!(tx.request_cookies.get("d").is_empty(), "`Cookıe` is not `cookie`");
    }

    #[test]
    fn cookies_count_against_the_argument_limit() {
        // Go stores every cookie; this engine stops at `SecArgumentsLimit`, as it does for arguments, so a header
        // of `a;a;a;...` cannot multiply the work of every rule over `REQUEST_COOKIES`.
        let flood = |count: usize| vec!["a=1"; count].join("; ");
        let mut fits = Transaction::new("cookies-fit");
        fits.add_request_header("Cookie", flood(1000));
        assert_eq!(fits.request_cookies.value_count(), 1000, "the default limit is 1000");
        assert!(!fits.arguments_limit_reached(), "the exact limit fits");

        let mut over = Transaction::new("cookies-over");
        over.add_request_header("Cookie", flood(1001));
        assert_eq!(
            over.request_cookies.value_count(),
            1000,
            "the cookie past the limit is dropped"
        );
        assert!(over.arguments_limit_reached(), "a dropped cookie sets the flag");
        assert_eq!(
            over.get_variable(RuleVariable::ArgumentsLimitReached, None).as_deref(),
            Some("1")
        );
    }

    #[test]
    fn the_cookie_limit_spans_headers_and_connector_cookies() {
        let config = WafConfig {
            argument_limit: 5,
            ..WafConfig::default()
        };
        let mut tx = Transaction::with_config("cookie-limit", Arc::new(config.clone()));
        // The other reading of `a` takes no room from the cookies after it, whichever way they come.
        tx.add_request_header("Cookie", "a= 1; b=2");
        // Empty parts are skipped before they are counted, as empty query pairs are.
        tx.add_request_header("cookie", "c=3; ; d=4;");
        tx.add_request_cookie("e", "5");
        assert_eq!(tx.request_cookies.value_count(), 6, "five cookies fit a limit of five");
        assert!(!tx.arguments_limit_reached(), "the exact limit fits");
        tx.add_request_header("Cookie", "f=6; g=7");
        tx.add_request_cookie("h", "8");
        assert_eq!(tx.request_cookies.value_count(), 6, "nothing is stored past the limit");
        assert!(tx.arguments_limit_reached(), "a dropped cookie sets the flag");
        assert!(
            tx.request_cookies.get("f").is_empty(),
            "a header past the limit is not read"
        );

        // The connector path alone reaches the limit too.
        let mut connector = Transaction::with_config("cookie-limit-connector", Arc::new(config));
        for index in 0..6 {
            connector.add_request_cookie(&format!("c{index}"), "1");
        }
        assert_eq!(
            connector.request_cookies.value_count(),
            5,
            "the sixth cookie is dropped"
        );
        assert!(connector.arguments_limit_reached(), "a dropped cookie sets the flag");
    }

    #[test]
    fn sec_arguments_limit_bounds_the_cookies_a_rule_sees() {
        let waf = build_waf(
            "SecArgumentsLimit 5\n\
             SecRule ARGUMENTS_LIMIT_REACHED \"@eq 1\" \"id:1,phase:1,deny,status:400\"",
        );
        let mut fits = waf.new_transaction_with_id("cookie-directive-fits");
        fits.add_request_header("Cookie", "a=;a=;a=;a=;a=");
        assert!(fits.process_request_headers().is_none(), "five cookies fit");
        let mut over = waf.new_transaction_with_id("cookie-directive-over");
        over.add_request_header("Cookie", "a=;a=;a=;a=;a=;a=");
        assert_eq!(
            over.process_request_headers().map(|interruption| interruption.status),
            Some(400)
        );
        assert_eq!(over.request_cookies.value_count(), 5, "the sixth cookie is dropped");
    }

    #[test]
    fn a_cookie_flood_is_evaluated_less_than_three_times_the_argument_limit_times() {
        struct Counting(Arc<AtomicUsize>);
        impl crate::operators::Operator for Counting {
            fn evaluate(&self, _tx: &Transaction, _input: &[u8], _out: &mut Outputs) -> bool {
                self.0.fetch_add(1, Ordering::Relaxed);
                false
            }
        }

        let calls = Arc::new(AtomicUsize::new(0));
        let mut parser = crate::seclang::Parser::new();
        parser.register_operator("counting", {
            let calls = Arc::clone(&calls);
            Arc::new(move |_: &str| {
                let operator: Box<dyn crate::operators::Operator> = Box::new(Counting(Arc::clone(&calls)));
                Ok(operator)
            })
        });
        parser
            .from_string("SecRule REQUEST_COOKIES \"@counting\" \"id:1,phase:1,pass\"")
            .unwrap();
        let waf = parser.into_waf().unwrap();
        let mut tx = waf.new_transaction_with_id("cookie-flood");
        // 30,000 cookies in 60 KB, which fits Envoy's default header limit.
        tx.add_request_header("Cookie", vec!["a"; 30_000].join(";"));
        assert!(tx.process_request_headers().is_none());
        assert!(tx.arguments_limit_reached(), "the flood sets the flag");
        assert_eq!(
            calls.load(Ordering::Relaxed),
            1500,
            "1000 cookies, and the value that 500 of them are without a name while there was room"
        );
    }

    #[test]
    fn cookie_headers_drive_rule_outcomes() {
        let waf = build_waf("SecRule REQUEST_COOKIES:session \"@streq attack\" \"id:120,phase:1,deny\"");
        let mut tx = waf.new_transaction_with_id("cookie-rule");
        tx.add_request_header("X-Other", "1");
        tx.process_uri("/", "GET", "HTTP/1.1");
        assert!(tx.process_request_headers().is_none());
        let mut tx = waf.new_transaction_with_id("cookie-rule-match");
        tx.add_request_header("Cookie", "session=attack");
        tx.process_uri("/", "GET", "HTTP/1.1");
        assert!(tx.process_request_headers().is_some());
    }

    #[test]
    fn time_variables_are_populated_and_match_rules() {
        let tx = Transaction::new("time");
        let epoch = tx.get_variable(RuleVariable::TimeEpoch, None).unwrap();
        assert!(epoch.parse::<u64>().is_ok());
        let value = |variable| tx.get_variable(variable, None).unwrap();
        assert!(
            regex::Regex::new("^[0-9]{2}:[0-9]{2}:[0-9]{2}$")
                .unwrap()
                .is_match(&value(RuleVariable::Time))
        );
        assert!(
            regex::Regex::new("^[0-9]{2}$")
                .unwrap()
                .is_match(&value(RuleVariable::TimeHour))
        );
        assert!(
            regex::Regex::new("^[0-9]{2}$")
                .unwrap()
                .is_match(&value(RuleVariable::TimeMin))
        );
        assert!(
            regex::Regex::new("^[0-9]{2}$")
                .unwrap()
                .is_match(&value(RuleVariable::TimeSec))
        );
        assert!((1..=31).contains(&value(RuleVariable::TimeDay).parse::<u8>().unwrap()));
        assert!((1..=12).contains(&value(RuleVariable::TimeMon).parse::<u8>().unwrap()));
        assert!((0..=6).contains(&value(RuleVariable::TimeWday).parse::<u8>().unwrap()));
        assert!(value(RuleVariable::TimeYear).parse::<u32>().unwrap() >= 2024);

        // The calendar fields are the process local time of the instant `TIME_EPOCH`
        // dates, in Go's layouts: zero-padded time, unpadded day, month, weekday and year.
        let at = crate::utils::time::LocalTime::from_unix(epoch.parse().unwrap());
        assert_eq!(
            value(RuleVariable::Time),
            format!("{:02}:{:02}:{:02}", at.hour, at.minute, at.second)
        );
        assert_eq!(value(RuleVariable::TimeDay), at.day.to_string());
        assert_eq!(value(RuleVariable::TimeHour), format!("{:02}", at.hour));
        assert_eq!(value(RuleVariable::TimeMin), format!("{:02}", at.minute));
        assert_eq!(value(RuleVariable::TimeMon), at.month.to_string());
        assert_eq!(value(RuleVariable::TimeSec), format!("{:02}", at.second));
        assert_eq!(value(RuleVariable::TimeWday), at.weekday.to_string());
        assert_eq!(value(RuleVariable::TimeYear), at.year.to_string());

        let waf = build_waf(
            "SecRule TIME \"@rx ^[0-9]{2}:[0-9]{2}:[0-9]{2}$\" \"id:130,phase:1,deny\"\n\
             SecRule TIME_EPOCH \"@rx ^[0-9]+$\" \"id:131,phase:5,pass\"\n\
             SecRule TIME_WDAY \"@rx ^[0-6]$\" \"id:132,phase:5,pass\"",
        );
        let mut tx = waf.new_transaction_with_id("time-rule");
        assert_eq!(tx.process_request_headers().unwrap().rule_id, 130);
    }

    #[test]
    fn json_request_tx_variable_follows_successful_processing() {
        let waf = build_waf(
            "SecRequestBodyAccess On\n\
             SecAction \"id:140,phase:1,ctl:requestBodyProcessor=JSON,pass\"",
        );

        let body = br#"{"user":"coraza"}"#;
        let mut tx = waf.new_transaction_with_id("json-tx");
        tx.process_request_headers();
        assert_eq!(tx.process_request_body(body), None);
        assert_eq!(
            tx.get_variable(RuleVariable::TX, Some("json_request_body")).as_deref(),
            Some(r#"{"user":"coraza"}"#)
        );
        assert_eq!(tx.get_variable(RuleVariable::ReqbodyError, None).as_deref(), Some("0"));

        // A parse error still publishes the valid prefix but no raw body variable.
        let mut tx = waf.new_transaction_with_id("json-tx-error");
        tx.process_request_headers();
        assert_eq!(tx.process_request_body(br#"{"a":1} trailing"#), None);
        assert_eq!(tx.get_variable(RuleVariable::TX, Some("json_request_body")), None);
        assert_eq!(tx.get_variable(RuleVariable::ReqbodyError, None).as_deref(), Some("1"));
        assert_eq!(
            tx.get_variable(RuleVariable::ReqbodyErrorMsg, None).as_deref(),
            Some("JSON: invalid JSON")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::ArgsPost, Some("json.a")).as_deref(),
            Some("1")
        );

        // Go's ProcessRequestBody skips empty request bodies entirely.
        let mut tx = waf.new_transaction_with_id("json-tx-empty");
        tx.process_request_headers();
        assert_eq!(tx.process_request_body(b""), None);
        assert_eq!(tx.get_variable(RuleVariable::TX, Some("json_request_body")), None);
        assert_eq!(tx.get_variable(RuleVariable::ReqbodyError, None).as_deref(), Some("0"));
    }

    #[test]
    fn json_response_tx_variable_replaces_the_response_body_contract() {
        let waf = build_waf(
            "SecResponseBodyAccess On\n\
             SecResponseBodyMimeType application/json\n\
             SecAction \"id:141,phase:3,ctl:responseBodyProcessor=JSON,pass\"",
        );

        let body = br#"{"user":"coraza"}"#;
        let mut tx = waf.new_transaction_with_id("json-res-tx");
        tx.process_request_headers();
        tx.process_request_body(b"");
        tx.add_response_header("Content-Type", "application/json");
        tx.process_response_headers(200, "HTTP/1.1");
        assert_eq!(tx.process_response_body(body), None);
        assert_eq!(
            tx.get_variable(RuleVariable::TX, Some("json_response_body")).as_deref(),
            Some(r#"{"user":"coraza"}"#)
        );
        assert_eq!(tx.get_variable(RuleVariable::ResponseBody, None).as_deref(), Some(""));
        assert_eq!(tx.get_variable(RuleVariable::ResBodyError, None).as_deref(), Some(""));
        assert_eq!(
            tx.get_variable(RuleVariable::ResponseArgs, Some("json.user"))
                .as_deref(),
            Some("coraza")
        );

        let mut tx = waf.new_transaction_with_id("json-res-error");
        tx.process_request_headers();
        tx.process_request_body(b"");
        tx.add_response_header("Content-Type", "application/json");
        tx.process_response_headers(200, "HTTP/1.1");
        assert_eq!(tx.process_response_body(br#"{"a":1} trailing"#), None);
        assert_eq!(tx.get_variable(RuleVariable::TX, Some("json_response_body")), None);
        assert_eq!(tx.get_variable(RuleVariable::ResBodyError, None).as_deref(), Some("1"));
        assert_eq!(
            tx.get_variable(RuleVariable::ResBodyErrorMsg, None).as_deref(),
            Some("JSON: invalid JSON")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::ResponseArgs, Some("json.a")).as_deref(),
            Some("1")
        );

        // Go runs the selected processor even for an empty response body.
        let mut tx = waf.new_transaction_with_id("json-res-empty");
        tx.process_request_headers();
        tx.process_request_body(b"");
        tx.add_response_header("Content-Type", "application/json");
        tx.process_response_headers(200, "HTTP/1.1");
        assert_eq!(tx.process_response_body(b""), None);
        assert_eq!(tx.get_variable(RuleVariable::ResBodyError, None).as_deref(), Some("1"));
        assert_eq!(
            tx.get_variable(RuleVariable::ResBodyErrorMsg, None).as_deref(),
            Some("JSON: invalid JSON")
        );
        assert_eq!(tx.get_variable(RuleVariable::TX, Some("json_response_body")), None);
    }

    #[test]
    fn json_response_argument_limit_sets_the_flag() {
        let config = WafConfig {
            response_body_access: true,
            response_body_mime_types: vec!["application/json".to_owned()],
            argument_limit: 5,
            ..WafConfig::default()
        };
        let mut tx = Transaction::with_config("json-res-limit", Arc::new(config));
        tx.process_request_headers();
        tx.process_request_body(b"");
        tx.add_response_header("Content-Type", "application/json");
        tx.process_response_headers(200, "HTTP/1.1");
        tx.set_response_body_processor("JSON");
        assert!(!tx.response_arguments_dropped());
        assert_eq!(tx.process_response_body(b"[1,1,1,1,1,1,1]"), None);
        assert!(tx.response_arguments_dropped());
        assert!(tx.arguments_limit_reached());
        assert_eq!(
            tx.get_variable(RuleVariable::TX, Some("json_response_body")).as_deref(),
            Some("[1,1,1,1,1,1,1]")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::ResponseArgs, Some("json.4")).as_deref(),
            Some("1")
        );
        assert_eq!(tx.get_variable(RuleVariable::ResponseArgs, Some("json.5")), None);
    }

    #[test]
    fn request_body_phase_runs_after_ingest_failure_in_detection_only() {
        for (failure, state) in [
            (BufferFailure::Accept, "RequestBodyBuffer"),
            (BufferFailure::Replay, "RequestBodyBufferRead"),
        ] {
            for (engine, detection_only) in [("On", false), ("DetectionOnly", true)] {
                let waf = build_waf(&format!(
                    "SecRuleEngine {engine}\n\
                     SecRequestBodyAccess On\n\
                     SecAction \"id:150,phase:1,ctl:requestBodyProcessor=JSON,pass\"\n\
                     SecAction \"id:151,phase:2,deny,status:403\""
                ));
                let mut tx = waf.new_transaction_with_id(format!("ingest-{engine}-{failure:?}"));
                tx.process_request_headers();
                inject_failure(failure);

                let interruption = tx.process_request_body(br#"{"a":1}"#);
                assert_eq!(
                    tx.get_variable(RuleVariable::InboundDataError, None).as_deref(),
                    Some("1")
                );
                assert_eq!(engine_states(&tx), [state]);
                let phase_ran = tx.matched_rules().iter().any(|matched| matched.rule.id == 151);
                if detection_only {
                    assert_eq!(interruption, None);
                    assert_eq!(tx.interruption(), None);
                    assert!(tx.would_be_interruption().is_some());
                    assert!(phase_ran);
                    assert_eq!(tx.last_phase(), Some(RulePhase::RequestBody));
                } else {
                    assert_eq!(interruption.map(|value| value.status), Some(500));
                    assert!(!phase_ran);
                }
            }
        }
    }

    /// Return `payload` padded with spaces up to exactly `len` bytes.
    fn detector_input(payload: &[u8], len: usize) -> Vec<u8> {
        let mut value = payload.to_vec();
        value.resize(len, b' ');
        value
    }

    #[test]
    fn a_detector_scans_input_of_exactly_max_input_len() {
        for (operator, payload, rule_id) in [
            ("detectSQLi", b"1' OR '1'='1".as_slice(), 610),
            ("detectXSS", b"<script>alert(1)</script>".as_slice(), 611),
        ] {
            let waf = build_waf(&format!("SecRule ARGS:q \"@{operator}\" \"id:{rule_id},phase:1,pass\""));
            let mut tx = waf.new_transaction_with_id(format!("detector-exact-input-{operator}"));
            tx.add_get_argument("q", detector_input(payload, libperfusion::MAX_INPUT_LEN));

            assert!(tx.process_request_headers().is_none());
            assert!(tx.matched_rules().iter().any(|matched| matched.rule.id == rule_id));
        }
    }

    #[test]
    fn a_detector_scans_input_longer_than_max_input_len() {
        for (operator, payload, rule_id) in [
            ("detectSQLi", b"1' OR '1'='1".as_slice(), 612),
            ("detectXSS", b"<script>alert(1)</script>".as_slice(), 613),
        ] {
            let waf = build_waf(&format!("SecRule ARGS:q \"@{operator}\" \"id:{rule_id},phase:1,pass\""));
            let mut tx = waf.new_transaction_with_id(format!("detector-long-input-{operator}"));
            tx.add_get_argument("q", detector_input(payload, libperfusion::MAX_INPUT_LEN + 1));

            assert!(tx.process_request_headers().is_none());
            assert!(tx.matched_rules().iter().any(|matched| matched.rule.id == rule_id));
        }
    }

    #[test]
    fn detector_inputs_leave_no_inspection_variable() {
        let waf = build_waf(
            "SecRule ARGS \"@detectSQLi\" \"id:614,phase:1,pass\"\n\
             SecRule ARGS \"@detectXSS\" \"id:615,phase:1,pass\"",
        );
        let mut tx = waf.new_transaction_with_id("detector-in-bounds");
        tx.add_get_argument("q", detector_input(b"1' OR '1'='1", libperfusion::MAX_INPUT_LEN));
        tx.add_get_argument("r", detector_input(b"<script>alert(1)</script>", 1024));

        tx.process_request_headers();
        assert_eq!(tx.get_variable(RuleVariable::TX, Some("inspection_incomplete")), None);
        assert_eq!(tx.matched_rules().len(), 2);
    }

    #[test]
    fn a_detector_matches_input_longer_than_max_input_len_before_and_after_ctl_turns_the_engine_on() {
        let waf = build_waf(
            "SecRuleEngine DetectionOnly\n\
             SecRule ARGS:q \"@detectSQLi\" \"id:630,phase:1,pass\"\n\
             SecRule ARGS:q \"@detectXSS\" \"id:631,phase:1,pass\"\n\
             SecAction \"id:632,phase:1,ctl:ruleEngine=On,pass\"\n\
             SecRule ARGS:q \"@detectSQLi\" \"id:633,phase:1,pass\"",
        );
        let mut tx = waf.new_transaction_with_id("detector-ctl-on");
        tx.add_get_argument("q", detector_input(b"1' OR '1'='1", libperfusion::MAX_INPUT_LEN + 1));

        assert!(tx.process_request_headers().is_none());
        assert!(tx.matched_rules().iter().any(|matched| matched.rule.id == 630));
        assert!(tx.matched_rules().iter().any(|matched| matched.rule.id == 633));
        assert!(tx.would_be_interruption().is_none());
    }

    #[test]
    fn a_detector_chain_matches_input_longer_than_max_input_len() {
        let waf = build_waf(
            "SecRule ARGS:q \"@contains needle\" \"id:619,phase:1,pass,chain\"\n\
             SecRule ARGS:q \"@detectSQLi\" \"\"",
        );
        let mut tx = waf.new_transaction_with_id("detector-chain");
        tx.add_get_argument(
            "q",
            detector_input(b"needle 1' OR '1'='1", libperfusion::MAX_INPUT_LEN + 1),
        );

        assert!(tx.process_request_headers().is_none());
        assert!(tx.matched_rules().iter().any(|matched| matched.rule.id == 619));
    }

    #[test]
    fn fresh_transaction_initializes_the_variables_go_defaults_to_zero() {
        // The defaults Go Coraza sets on a new transaction
        // (internal/corazawaf/waf.go:270-284 in v3.8.1).
        let variables = [
            ("FILES_COMBINED_SIZE", RuleVariable::FilesCombinedSize),
            ("URLENCODED_ERROR", RuleVariable::UrlencodedError),
            ("URI_PARSE_ERROR", RuleVariable::URIParseError),
            ("ARGUMENTS_LIMIT_REACHED", RuleVariable::ArgumentsLimitReached),
            ("FULL_REQUEST_LENGTH", RuleVariable::FullRequestLength),
            ("MULTIPART_DATA_AFTER", RuleVariable::MultipartDataAfter),
            (
                "MULTIPART_DUPLICATE_PART_HEADER",
                RuleVariable::MultipartDuplicatePartHeader,
            ),
            ("MULTIPART_INVALID_QUOTING", RuleVariable::MultipartInvalidQuoting),
            ("OUTBOUND_DATA_ERROR", RuleVariable::OutboundDataError),
            ("REQBODY_ERROR", RuleVariable::ReqbodyError),
            ("REQBODY_PROCESSOR_ERROR", RuleVariable::ReqbodyProcessorError),
            ("REQUEST_BODY_LENGTH", RuleVariable::RequestBodyLength),
            ("DURATION", RuleVariable::Duration),
        ];

        for (index, (name, variable)) in variables.into_iter().enumerate() {
            let tx = Transaction::new(format!("default-zero-{index}"));
            assert_eq!(tx.get_variable(variable, None).as_deref(), Some("0"), "{name}");

            let rule_id = 700 + i32::try_from(index).unwrap();
            let waf = build_waf(&format!("SecRule {name} \"@eq 0\" \"id:{rule_id},phase:1,pass\""));
            let mut tx = waf.new_transaction_with_id(format!("default-zero-rule-{index}"));
            assert!(tx.process_request_headers().is_none(), "{name}");
            assert!(
                tx.matched_rules().iter().any(|matched| matched.rule.id == rule_id),
                "{name} did not match @eq 0"
            );
        }
    }

    #[test]
    fn fresh_transaction_initializes_the_go_tx_captures() {
        let waf = build_waf("SecRule TX:1 \"@rx ^$\" \"id:701,phase:1,pass\"");
        let mut tx = waf.new_transaction_with_id("tx-default-captures");

        for index in 0..=10 {
            assert_eq!(
                tx.get_variable(RuleVariable::TX, Some(&index.to_string())).as_deref(),
                Some(""),
                "TX:{index}"
            );
        }
        assert!(tx.process_request_headers().is_none());
        assert!(
            tx.matched_rules().iter().any(|matched| matched.rule.id == 701),
            "TX:1 must be empty on a fresh transaction"
        );
    }

    #[test]
    fn response_body_phase_runs_after_ingest_failure_in_detection_only() {
        for (failure, state) in [
            (BufferFailure::Accept, "ResponseBodyBuffer"),
            (BufferFailure::Replay, "ResponseBodyBufferRead"),
        ] {
            for (engine, detection_only) in [("On", false), ("DetectionOnly", true)] {
                let waf = build_waf(&format!(
                    "SecRuleEngine {engine}\n\
                     SecResponseBodyAccess On\n\
                     SecResponseBodyMimeType text/plain\n\
                     SecAction \"id:152,phase:4,deny,status:403\""
                ));
                let mut tx = waf.new_transaction_with_id(format!("res-ingest-{engine}-{failure:?}"));
                tx.process_request_headers();
                tx.process_request_body(b"");
                tx.add_response_header("Content-Type", "text/plain");
                tx.process_response_headers(200, "HTTP/1.1");
                inject_failure(failure);

                let interruption = tx.process_response_body(b"response");
                assert_eq!(
                    tx.get_variable(RuleVariable::OutboundDataError, None).as_deref(),
                    Some("1")
                );
                assert_eq!(engine_states(&tx), [state]);
                let phase_ran = tx.matched_rules().iter().any(|matched| matched.rule.id == 152);
                if detection_only {
                    assert_eq!(interruption, None);
                    assert_eq!(tx.interruption(), None);
                    assert!(tx.would_be_interruption().is_some());
                    assert!(phase_ran);
                    assert_eq!(tx.last_phase(), Some(RulePhase::ResponseBody));
                } else {
                    assert_eq!(interruption.map(|value| value.status), Some(500));
                    assert!(!phase_ran);
                }
            }
        }
    }
}
