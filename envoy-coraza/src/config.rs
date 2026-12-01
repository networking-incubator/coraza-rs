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

//! Plugin configuration, compatible with the Go `coraza-proxy-wasm` connector.
//!
//! The accepted keys are the ones the upstream connector reads at
//! `corazawaf/coraza-proxy-wasm@b1770f5` (`wasmplugin/config.go`), plus the
//! fork's `enable_filter_state_logs` switch and this connector's own
//! `rule_data`, `unmatched_authority` and `missing_client_address` keys.
//!
//! # Accepted values
//!
//! * Blank, whitespace-only or missing input is rejected on every load. Envoy creates a fresh root context for each
//!   configuration update and never calls `on_configure` twice on one root, so a load cannot tell a first load from a
//!   reload; accepting blank input would let a cleared configuration be acknowledged as "inspect nothing". The
//!   rejection makes Envoy keep the previous configuration. A document whose top level is not an object, or an object
//!   with none of the recognised keys below (so `{}` or only misspelled keys), is rejected for the same reason, and so
//!   is one whose recognised keys all hold settings (see [`POLICY_KEYS`]): a misspelled policy key beside
//!   `missing_client_address` would otherwise load as a filter that inspects nothing. The one deliberate way to
//!   configure an uninspected filter is an explicit `{"directives_map": {}}`, which is accepted and logged as a
//!   warning.
//! * `directives_map` is an object of policy name to an array of directives, or to a single scalar, which becomes a
//!   one-element list. Array elements are coerced with [`scalar_text`]: strings, numbers, booleans and `null`
//!   contribute their text; an array or object anywhere in a policy's directive list is rejected, naming the policy and
//!   the element index. A policy whose value is an object is rejected. Directives are ordered.
//! * `default_directives` is the fallback policy name. It must be a string; a `null`, array or object is rejected. An
//!   absent value selects no policy: the first configured policy is not used implicitly. The name is resolved during
//!   compilation.
//! * `per_authority_directives` maps an authority to a policy name. Every referenced policy must exist. An empty
//!   authority or an empty policy name is rejected. A key must be in the normal form the request-time lookup uses
//!   (`crate::stream::normalize_authority`): lowercase, a registered name of letters, digits, `-`, `.` and `_` without
//!   a trailing dot, an IPv4 address in dotted-decimal form, or an IPv6 literal in its compressed form that is not
//!   IPv4-mapped, and a port without leading zeros. An authority key whose port is the default for a scheme (`:80` or
//!   `:443`) is rejected, because the request-time lookup strips that port: configure the bare host instead. Scalars
//!   are coerced and non-scalars are rejected. At most [`MAX_AUTHORITIES`] authorities are accepted.
//! * `unmatched_authority` is `"reject"` (the default when absent) or `"allow"`; any other value or type is rejected.
//!   It decides what happens to a request whose authority selects no policy when the configuration has policies:
//!   `"reject"` answers 421, `"allow"` passes it uninspected. A configuration with policies and neither
//!   `default_directives` nor `per_authority_directives` is rejected at compile time unless it is `"allow"`.
//! * `missing_client_address` is `"reject"` (the default when absent) or `"allow"`; any other value or type is
//!   rejected. For a selected request, `"reject"` answers 503 before the policy's rules when `source.address` is absent
//!   or is neither a socket address nor an IP address. This refusal applies regardless of `SecRuleEngine`, including
//!   `DetectionOnly` and `Off`. `"allow"` preserves the previous behavior, passing an empty `REMOTE_ADDR`; property
//!   hostcall failures still fail closed.
//! * Policy, authority and `rule_data` names are at most [`MAX_NAME_BYTES`] bytes; a configured name over the limit is
//!   rejected rather than embedded in a log line.
//! * The legacy flat `rules` key is unsupported. Its presence is rejected with guidance to use `directives_map` and
//!   `default_directives`; it is never silently ignored.
//! * `metric_labels` is accepted and ignored for upstream configuration compatibility; this build publishes no
//!   Prometheus metrics.
//! * `enable_filter_state_logs` is a boolean, `false` by default; any other type also reads as `false`. It gates only
//!   the legacy interruption filter-state properties; the additive v1 health properties are always published.
//! * `rule_data` is this connector's additive map of file name to file bytes for the file-based operators and
//!   `Include`. Names are bounded like the engine's in-memory rule data source: see [`RULE_DATA_LIMITS`]. A non-string
//!   value is ignored, but its name is still validated. Every build seeds the recommended baseline as
//!   `@recommended-conf` and the CRS hardening supplement as `@crs-hardening-conf`, and a build with the `embed-crs`
//!   feature also seeds the fetched CRS tree under `crs/`, through the same checks; a configured entry with a built-in
//!   file's normalized name wins. No wildcard `Include` matches the built-in `@recommended-conf` or
//!   `@crs-hardening-conf`: a policy loads them only by naming them.
//! * `config_gzip_b64` replaces the plain document with that document gzip-compressed and base64-encoded, for a control
//!   plane that will not carry the plain JSON. Inside that wrapper it is the only accepted top-level key: any other
//!   key, known or unknown, rejects the document. Its value must be one line of standard padded base64, and the
//!   decompressed document is parsed by every rule above, capped at [`MAX_CONFIGURATION_BYTES`]. A blank or non-object
//!   decompressed document is rejected, and so is one that itself holds `config_gzip_b64`, rather than nested. Exactly
//!   one gzip member is accepted: its deflate stream must end where its trailer begins, and nothing may follow the
//!   trailer.
//! * Unknown keys are ignored in a plain document, as long as at least one policy key is present: control planes may
//!   add their own keys, so only a document with no policy key is rejected. The recognised keys are
//!   [`RECOGNISED_KEYS`], and the policy keys among them [`POLICY_KEYS`].
//!
//! # Known divergences from upstream
//!
//! These configuration and runtime differences are frozen by tests, not parity
//! claims. Some reject configurations upstream would accept or differ in how a
//! value is rendered; none turns a document upstream rejects into an accepted
//! one.
//!
//! Runtime authority lookup lowercases the request authority, strips one trailing dot of a registered name and the
//! scheme's default port, writes an IPv6 literal in its compressed form, an IPv4-mapped one as the dotted-decimal
//! IPv4 address it holds, and a port without leading zeros, and uses
//! Envoy's `request.host` property when `:authority` is absent. A registered name is limited to letters, digits, `-`,
//! `.` and `_` with no empty label: percent-encoding and sub-delimiters, such as the `,` Envoy joins repeated `Host`
//! headers with, are refused with 400 rather than decoded, and so is a host of numbers only that is not a
//! dotted-decimal IPv4 address (`010.0.0.1`, `10.1`, `167772161`, `0xa000001`). Selection looks up the normalized
//! authority, then, when it carries a port, the bare host, then the default. Upstream uses the raw authority string as
//! an exact key and does not use that property fallback. Keys that are invalid or not in that normal form are rejected;
//! bracketed IPv6 literals retain their brackets, and a non-default port remains part of the lookup key. A key carrying
//! a default port can never be looked up, so it is rejected at parse time.
//!
//! A request whose authority selects no policy is refused with 421 when the configuration has policies, unless it sets
//! `"unmatched_authority": "allow"`; a configuration with policies and no selector is rejected unless it does.
//! corazawaf/coraza-proxy-wasm logs a warning and continues for such a request; the networking-incubator fork answers
//! 500. `{"directives_map": {}}` stays the one explicit pass-through.
//!
//! A request that selects a policy is refused with 503 before its rules run when `source.address` is absent or is not
//! a socket address or IP address, unless `"missing_client_address": "allow"` preserves the prior empty
//! `REMOTE_ADDR`. The refusal applies regardless of `SecRuleEngine`, including `DetectionOnly` and `Off`; a property
//! hostcall failure remains a separate fail-closed error.
//!
//! The connector publishes v1 terminal health for every stream pinned to a configured generation, including
//! engine-off and allowed unmatched-authority bypasses before their request callback returns. Its connector-decision
//! warnings use fixed outcome and phase strings, a numeric status, and power-of-two rate limiting per compiled
//! generation in its root context. The first missing-client-address rejection and first unmatched-authority decision
//! in each generation are also logged when their counts fall between those samples. Without a pinned generation,
//! terminal health cannot be published and connector-decision warnings cannot be emitted. The warnings contain no
//! request data.
//! Legacy interruption `status` is the validated local-reply status: the current adapter accepts 200 through 599,
//! including 204. A policy using `deny,status:200` still blocks the request from upstream but returns a 2xx local
//! reply that can look successful to clients.
//!
//! * Duplicate JSON keys collapse before this parser sees them, and `serde_json` keeps the last value, so every key
//!   read through `Get` or `ForEach` keeps its last duplicate, where upstream keeps the first. That covers
//!   `directives_map` (including a duplicate policy name inside it), `default_directives`, `per_authority_directives`,
//!   `enable_filter_state_logs`, `rule_data` and `config_gzip_b64`. `metric_labels` is ignored. A dropped duplicate
//!   `directives_map` entry can therefore drop an entire policy's rules.
//! * `serde_json` renders a number with its shortest round-trip form, where `gjson`'s `String()` re-renders floats
//!   through `strconv.FormatFloat`, so exponent notation can differ. `1e30` is frozen as `1e+30`.
//! * An array or object inside a `directives_map` directive array is rejected, naming the policy and element index,
//!   where upstream stringifies its raw JSON text into one directive. A policy that silently loses a rule line is a
//!   fail-open, so the document is rejected. `null` becomes the empty string in both.
//! * `SecIgnoreRuleCompilationErrors On` is accepted but ineffective: a policy that skips a rule directive, including
//!   one skipped by an include budget, is rejected with the policy name and the first skipped diagnostic. Upstream
//!   would compile the rest of the policy and serve it; a policy that silently loses a rule line is a fail-open, so
//!   this build keeps strict compilation.
//! * Unlike upstream, non-objects, objects with no recognised key and objects with no policy key are rejected so a
//!   reload cannot replace an enforcing generation with an empty one.
//! * A present `directives_map` or `per_authority_directives` that is not an object is rejected. Upstream's `ForEach`
//!   on `null` iterates once and on an array iterates its elements, so such a document does something rather than
//!   nothing; rejecting it is stricter, not "treating it as absent". A non-object `rule_data` is read as empty instead:
//!   it is the one object-valued key where a wrong type is not rejected, because the key only supplies file bytes to
//!   this connector's own rule-data sources.
//! * A `directives_map` policy value that is an object is rejected, where upstream's `ForEach` reads it as a single
//!   stringified directive. Drifting into one opaque rule line is a silent fail-open.
//! * The legacy flat `rules` key is rejected for every value. Configurations must use `directives_map` and
//!   `default_directives`.
//! * `default_directives` must be a string; `null`, arrays and objects are rejected where upstream treats them as
//!   absent or stringifies them.
//! * `per_authority_directives` values must be scalars; a non-scalar is rejected where upstream stringifies it. The
//!   document is rejected because an unusable authority entry would otherwise drop enforcement for that authority.
//! * `serde_json` rejects JSON nested deeper than 128 levels, invalid UTF-8 and numbers outside its range, where
//!   `gjson` accepts them or re-renders them. The failure is reported as `invalid json: `.
//! * Error text is this crate's: it names the offending policy, authority, label or file and the bound that failed,
//!   with names quoted and truncated to [`MAX_DISPLAY_NAME_BYTES`], while upstream may log a looser `gjson` diagnostic
//!   or silently continue.
//! * Bounds that upstream does not enforce, by constant: `MAX_POLICIES` policies; `MAX_JSON_VALUES` value separators
//!   per document, checked before `serde_json` builds a `Value` tree; `MAX_CONFIGURATION_BYTES` of plugin
//!   configuration, which also bounds the directive text it can carry, and the decompressed size when `config_gzip_b64`
//!   is used; `MAX_RULES_PER_POLICY` (30,000) and `MAX_RULES_PER_GENERATION` (60,000) rules, passed to the engine
//!   parser as a rule budget so an `Include` expansion or a newline-packed directive string stops at the limit;
//!   `MAX_RULE_DATA_FILES`, `MAX_RULE_DATA_FILE_BYTES`, `MAX_RULE_DATA_TOTAL_BYTES`, `MAX_RULE_DATA_READ_BYTES` and
//!   `MAX_NAME_BYTES` (4096, with the engine's 64-component rule) for rule-data names; `MAX_AUTHORITIES`; and
//!   `MAX_REQUEST_BODY_LIMIT`/`MAX_RESPONSE_BODY_LIMIT`. The engine's `MAX_INCLUDED_FILES` is per top-level parse, so
//!   here it applies per policy. CRS 4.30 sets no request-body limit; the engine default (128 `MiB`) is over the
//!   `MAX_REQUEST_BODY_LIMIT` WASM ceiling, so every policy starts at that ceiling instead (see the body access entry
//!   below) and a `SecRequestBodyLimit` above it is rejected. The rule caps are low because rule insertion scans for
//!   duplicate ids, so collecting one policy is quadratic: 30,000 flat rules measured about 0.8 s natively (1.2 s with
//!   a realistic shape) and 3.3 s of configure-plus-start in an Envoy 1.40 V8 worker, with 5.4 s at the generation cap.
//!   Re-measure before raising them. Stock CRS is about 6,000 rules, so the cap is ample.
//! * The body ceilings are host policy, not policy syntax: they are installed as
//!   `WafConfig::max_request_body_limit`/`max_response_body_limit` so a request-time `ctl:requestBodyLimit`,
//!   `ctl:responseBodyLimit`, `ctl:requestBodyAccess=On` or `ctl:responseBodyAccess=On` cannot raise the effective
//!   limit above what the host buffers, and cannot reintroduce body spill above a positive in-memory limit.
//! * Request body access is on by default: every policy is compiled with `SecRequestBodyAccess On` and
//!   `SecRequestBodyLimit` at `MAX_REQUEST_BODY_LIMIT` before its own directives, so a policy must say
//!   `SecRequestBodyAccess Off` to leave bodies uninspected, which logs a configure-time warning; a rule that runs
//!   `ctl:ruleEngine=Off`, `ctl:ruleEngine=DetectionOnly` or `ctl:requestBodyAccess=Off` is counted in the policy's
//!   `enforces` line, logged at warning level, and named at info level. Go Coraza and coraza-proxy-wasm leave body
//!   access off unless the policy turns it on, so a policy without the line streams request bodies there. Here it holds
//!   each one until it ends, and refuses with 413 a body of `SecRequestBodyLimit` bytes or more (under `Reject` in
//!   `SecRuleEngine On`) or over 16 `MiB`, a multipart body with a file part (in `SecRuleEngine On`: the engine's ban
//!   on uploads, as this host has no filesystem) and a URL-encoded body, or a JSON body that a rule parses as JSON (CRS
//!   does for `application/*+json` and AWS JSON types), over `SecArgumentsLimit` fields, and refuses with 415 every
//!   request whose `Content-Encoding` is not `identity`. `SecRequestBodyAccess Off`, or a phase-1
//!   `ctl:requestBodyAccess=Off` rule scoped to the paths concerned, lets them through unread, and `SecArgumentsLimit`
//!   reads larger forms (see the README's upgrade notes). The built-in `@recommended-conf` does not set
//!   `SecRuleEngine`, so the engine default `On` applies where upstream's file starts in `DetectionOnly`.
//! * A request body that a body processor stopped reading at the memory budget the root left it is refused with 503, in
//!   every engine mode, unless a rule denied it first. Upstream has no such budget.
//! * The audit-engine lock is host policy too: `WafConfig::audit_engine_locked` is installed so a request-time
//!   `ctl:auditEngine` cannot enable auditing when this build has no sink. Without it the engine would retain an audit
//!   copy of the request body with nowhere to write it.
//! * Every configured policy is compiled, referenced or not, so a broken policy cannot hide behind an authority table
//!   that happens never to select it.
//! * A compile reads at most `MAX_RULE_DATA_READ_BYTES` of rule data per generation, across every policy that shares
//!   the source.

use std::{
    collections::BTreeMap,
    fmt::{self, Display, Formatter},
    path::Path,
};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use miniz_oxide::{
    inflate::stream::{inflate, InflateState},
    DataFormat, MZFlush, MZStatus,
};
use serde_json::{Map, Value};

/// Top-level keys a plain document may use; a document with none of them is rejected.
///
/// `rules` is listed so its dedicated rejection is reported rather than the generic one, and `metric_labels` is
/// accepted for upstream compatibility.
pub(crate) const RECOGNISED_KEYS: [&str; 10] = [
    "directives_map",
    "default_directives",
    "per_authority_directives",
    "enable_filter_state_logs",
    "rule_data",
    "metric_labels",
    "rules",
    "config_gzip_b64",
    "unmatched_authority",
    "missing_client_address",
];

/// The [`RECOGNISED_KEYS`] that can carry a policy; the others only configure how a policy is applied. A plain
/// document needs one of them, or it would load as a generation with no policy that inspects nothing.
///
/// `rules` is listed so its dedicated rejection is reported, and `config_gzip_b64` because the document it wraps is
/// checked in its turn.
pub(crate) const POLICY_KEYS: [&str; 5] = [
    "directives_map",
    "default_directives",
    "per_authority_directives",
    "rules",
    "config_gzip_b64",
];

/// Longest policy, authority or `rule_data` name, in bytes.
const MAX_NAME_BYTES: usize = 4096;

/// Longest config-controlled name embedded in an error or warning, in bytes.
const MAX_DISPLAY_NAME_BYTES: usize = 128;

/// Largest plugin configuration, in bytes, one `on_configure` call accepts.
///
/// `serde` cannot produce more directive text than the document's own bytes, so
/// this single bound covers both the document and the directives it carries.
/// For `config_gzip_b64` it bounds the decompressed document.
pub(crate) const MAX_CONFIGURATION_BYTES: usize = 8 * 1024 * 1024;

/// Most JSON value separators and structural bytes one configuration may hold.
///
/// `serde_json` parses into a `Value` tree, which costs far more than the input
/// text: 16 `MiB` of one-byte numeric elements measured about 739 `MB` peak.
/// Rejecting before the parse bounds that amplification. The remaining profile
/// is the input plus its `Value` tree for at most this many values (a few
/// `MiB`), then the directive text copied out of it.
const MAX_JSON_VALUES: usize = 262_144;

/// Most `rule_data` files one configuration may carry.
const MAX_RULE_DATA_FILES: usize = 1024;

/// Largest single `rule_data` value, in bytes.
const MAX_RULE_DATA_FILE_BYTES: usize = 1024 * 1024;

/// Largest total of every `rule_data` value, in bytes.
const MAX_RULE_DATA_TOTAL_BYTES: usize = 8 * 1024 * 1024;

/// Most authorities one configuration may map.
const MAX_AUTHORITIES: usize = 4096;

/// Bounds applied while reading `rule_data`.
///
/// A value rather than bare constants so the checks can be exercised with small
/// limits instead of allocating the production ceilings in every test.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RuleDataLimits {
    /// Most files.
    files: usize,
    /// Largest single value, in bytes.
    file_bytes: usize,
    /// Largest total of every value, in bytes.
    total_bytes: usize,
}

/// The production [`RuleDataLimits`].
pub(crate) const RULE_DATA_LIMITS: RuleDataLimits = RuleDataLimits {
    files: MAX_RULE_DATA_FILES,
    file_bytes: MAX_RULE_DATA_FILE_BYTES,
    total_bytes: MAX_RULE_DATA_TOTAL_BYTES,
};

/// What happens to a request whose authority selects no policy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum UnmatchedAuthority {
    /// Refused with 421 when the generation has policies.
    #[default]
    Reject,
    /// Passed uninspected, as corazawaf/coraza-proxy-wasm does.
    Allow,
}

/// What happens when a selected request has no usable source IP address.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum MissingClientAddress {
    /// Refuse with 503 before the policy's rules run.
    #[default]
    Reject,
    /// Keep the legacy behavior and pass an empty `REMOTE_ADDR`.
    Allow,
}

/// A validated plugin configuration.
#[derive(Debug, Default)]
pub(crate) struct Config {
    /// Policy name to ordered `SecLang` directives.
    pub(crate) directives_map: BTreeMap<String, Vec<String>>,
    /// Policy used for an authority with no entry of its own.
    pub(crate) default_directives: Option<String>,
    /// Authority to policy name.
    pub(crate) per_authority_directives: BTreeMap<String, String>,
    /// Whether legacy interruption filter-state properties are enabled.
    pub(crate) enable_filter_state_logs: bool,
    /// File name to file bytes, for file-based rule operators.
    pub(crate) rule_data: BTreeMap<String, Vec<u8>>,
    /// What happens to a request whose authority selects no policy.
    pub(crate) unmatched_authority: UnmatchedAuthority,
    /// What happens when a selected request has no usable source IP address.
    pub(crate) missing_client_address: MissingClientAddress,
}

/// A configuration that cannot be used.
#[derive(Debug)]
pub(crate) enum ConfigError {
    /// The input is not valid JSON.
    InvalidJson(serde_json::Error),
    /// `directives_map` is present but not an object.
    DirectivesMapNotObject,
    /// A `directives_map` policy value is an object.
    PolicyValueNotArrayOrScalar {
        /// Policy whose value cannot be read.
        policy: String,
    },
    /// An element of a policy's directive array is an array or object.
    PolicyDirectiveNotScalar {
        /// Policy whose directive list holds the element.
        policy: String,
        /// Index of the offending element.
        index: usize,
    },
    /// The JSON document holds more values than [`MAX_JSON_VALUES`].
    TooManyValues,
    /// A policy, authority or `rule_data` name is over [`MAX_NAME_BYTES`].
    NameTooLong {
        /// Field the name came from.
        field: &'static str,
        /// Offending name.
        name: String,
    },
    /// The unsupported legacy flat `rules` key was supplied.
    LegacyRulesUnsupported,
    /// `default_directives` is present but not a string.
    DefaultDirectivesNotString {
        /// JSON type that was found.
        found: &'static str,
    },
    /// `per_authority_directives` is present but not an object.
    PerAuthorityNotObject,
    /// An authority value is an array or object.
    AuthorityValueNotScalar {
        /// Authority the entry is for.
        authority: String,
        /// JSON type that was found.
        found: &'static str,
    },
    /// The authority table is over its cap.
    TooManyAuthorities,
    /// An authority key is empty.
    EmptyAuthority,
    /// An authority key is invalid or not in the normal form request-time lookup uses.
    InvalidAuthority {
        /// Offending authority key.
        authority: String,
    },
    /// An authority key carries a scheme's default port, which request-time lookup strips.
    DefaultPortAuthority {
        /// Offending authority key.
        authority: String,
        /// The key without its default port.
        host: String,
    },
    /// An authority entry names an empty policy.
    EmptyPolicyName {
        /// Authority the entry is for.
        authority: String,
    },
    /// `unmatched_authority` is neither `"reject"` nor `"allow"`.
    InvalidUnmatchedAuthority,
    /// `missing_client_address` is neither `"reject"` nor `"allow"`.
    InvalidMissingClientAddress,
    /// A `rule_data` entry breaks a bound.
    RuleData {
        /// Offending file name.
        name: String,
        /// Which bound it breaks.
        reason: String,
    },
    /// The top-level document is valid JSON but not an object.
    NotAnObject {
        /// JSON type that was found.
        found: &'static str,
    },
    /// The top-level object holds none of the [`RECOGNISED_KEYS`].
    NoRecognisedKey,
    /// The top-level object holds none of the [`POLICY_KEYS`], only keys that configure how a policy is applied.
    NoPolicyKey,
    /// The plugin configuration is empty, whitespace-only or missing.
    BlankConfiguration,
    /// A decompressed `config_gzip_b64` document is blank.
    BlankCompressedDocument,
    /// `config_gzip_b64` is empty, whitespace or not a string.
    EmptyBase64,
    /// `config_gzip_b64` is not standard padded base64.
    InvalidBase64,
    /// `config_gzip_b64` does not hold a valid gzip member.
    InvalidGzip,
    /// The decompressed document is over [`MAX_CONFIGURATION_BYTES`].
    DecompressedTooLarge,
    /// `config_gzip_b64` was supplied alongside another top-level key.
    MixedEncodings,
    /// A decompressed document itself holds `config_gzip_b64`.
    NestedCompression,
}

/// Writes that the configuration holds none of `keys`, as `what` says, and which keys they are.
fn write_missing_keys(f: &mut Formatter<'_>, what: &str, keys: &[&str]) -> fmt::Result {
    write!(
        f,
        "plugin configuration has {what} ({}); check for a misspelled key",
        keys.join(", ")
    )
}

impl Display for ConfigError {
    /// Formats the error for an operator-facing configure failure.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidJson(error) => write!(f, "invalid json: {error}"),
            Self::DirectivesMapNotObject => f.write_str("directives_map must be an object"),
            Self::PolicyValueNotArrayOrScalar { policy } => {
                write!(
                    f,
                    "directives_map policy {} must be an array or scalar",
                    display_name(policy)
                )
            },
            Self::PolicyDirectiveNotScalar { policy, index } => {
                write!(
                    f,
                    "directives_map policy {} element {index} must be a scalar",
                    display_name(policy)
                )
            },
            Self::TooManyValues => write!(
                f,
                "json document exceeds the limit of {MAX_JSON_VALUES} value separators or structural bytes"
            ),
            Self::NameTooLong { field, name } => write!(
                f,
                "{field} name {} is {} bytes, over the {MAX_NAME_BYTES}-byte limit",
                display_name(name),
                name.len()
            ),
            Self::LegacyRulesUnsupported => {
                f.write_str("rules is no longer supported; use directives_map and default_directives")
            },
            Self::DefaultDirectivesNotString { found } => {
                write!(f, "default_directives must be a string, not {found}")
            },
            Self::PerAuthorityNotObject => f.write_str("per_authority_directives must be an object"),
            Self::AuthorityValueNotScalar { authority, found } => {
                write!(
                    f,
                    "per_authority_directives for authority {} must be a string, not {found}",
                    display_name(authority)
                )
            },
            Self::TooManyAuthorities => {
                write!(
                    f,
                    "per_authority_directives exceeds the limit of {MAX_AUTHORITIES} authorities"
                )
            },
            Self::EmptyAuthority => f.write_str("per_authority_directives has an empty authority"),
            Self::InvalidAuthority { authority } => write!(
                f,
                "per_authority_directives authority {} is invalid or not in normal form (lowercase, no trailing dot, a \
                 compressed IPv6 literal, a dotted-decimal IPv4 address, also for an IPv4-mapped IPv6 literal, a port \
                 without leading zeros)",
                display_name(authority)
            ),
            Self::DefaultPortAuthority { authority, host } => write!(
                f,
                "per_authority_directives authority {} carries a default port (80 or 443), which the request-time \
                 lookup strips; use the bare host {} instead",
                display_name(authority),
                display_name(host)
            ),
            Self::NotAnObject { found } => {
                write!(f, "plugin configuration must be a JSON object, not {found}")
            },
            Self::NoRecognisedKey => write_missing_keys(f, "none of the recognised keys", &RECOGNISED_KEYS),
            Self::NoPolicyKey => write_missing_keys(f, "no policy key", &POLICY_KEYS),
            Self::BlankConfiguration => write!(
                f,
                "plugin configuration is blank or missing; supply one of the recognised keys ({}), for example \
                 {{\"directives_map\": {{}}}} for an explicitly uninspected filter",
                RECOGNISED_KEYS.join(", ")
            ),
            Self::BlankCompressedDocument => f.write_str("the decompressed configuration is blank"),
            Self::EmptyPolicyName { authority } => {
                write!(
                    f,
                    "per_authority_directives for authority {} names an empty policy",
                    display_name(authority)
                )
            },
            Self::InvalidUnmatchedAuthority => f.write_str("unmatched_authority must be \"reject\" or \"allow\""),
            Self::InvalidMissingClientAddress => f.write_str("missing_client_address must be \"reject\" or \"allow\""),
            Self::RuleData { name, reason } => write!(f, "rule_data {}: {reason}", display_name(name)),
            Self::EmptyBase64 => f.write_str("config_gzip_b64 must be a non-empty base64 string"),
            Self::InvalidBase64 => f.write_str("config_gzip_b64 is not standard padded base64; use `base64 -w0`"),
            Self::InvalidGzip => f.write_str("config_gzip_b64 is not a valid gzip stream"),
            Self::DecompressedTooLarge => write!(
                f,
                "decompressed plugin configuration is over the {MAX_CONFIGURATION_BYTES}-byte limit"
            ),
            Self::MixedEncodings => f.write_str("config_gzip_b64 cannot be combined with any other configuration key"),
            Self::NestedCompression => {
                f.write_str("the decompressed configuration holds config_gzip_b64; nesting is not allowed")
            },
        }
    }
}

impl std::error::Error for ConfigError {}

impl Config {
    /// Parses a plugin configuration.
    ///
    /// A top-level `config_gzip_b64` value is base64-decoded and inflated, then
    /// parsed by the plain path so every bound applies to the document it
    /// carries.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::BlankConfiguration`] for blank input,
    /// [`ConfigError::InvalidJson`] for malformed JSON, a typed error
    /// for a key whose shape, authority or `rule_data` entry breaks a bound, or
    /// one of the `config_gzip_b64` errors. Policy references are resolved
    /// during compilation, not here.
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, ConfigError> {
        if is_blank(bytes) {
            return Err(ConfigError::BlankConfiguration);
        }
        let object = Self::parse_object(bytes)?;
        let Some(encoded) = object.get("config_gzip_b64") else {
            return Self::from_plain(&object);
        };
        if object.len() > 1 {
            return Err(ConfigError::MixedEncodings);
        }
        let encoded = encoded
            .as_str()
            .map(str::trim)
            .filter(|encoded| !encoded.is_empty())
            .ok_or(ConfigError::EmptyBase64)?;
        let compressed = STANDARD.decode(encoded).map_err(|_error| ConfigError::InvalidBase64)?;
        Self::parse_plain(&gunzip(&compressed)?)
    }

    /// Parses a document that must not be compressed.
    ///
    /// # Errors
    ///
    /// As [`Config::parse`], with [`ConfigError::NestedCompression`] for a
    /// document that itself holds `config_gzip_b64`.
    fn parse_plain(bytes: &[u8]) -> Result<Self, ConfigError> {
        if is_blank(bytes) {
            return Err(ConfigError::BlankCompressedDocument);
        }
        let object = Self::parse_object(bytes)?;
        if object.contains_key("config_gzip_b64") {
            return Err(ConfigError::NestedCompression);
        }
        Self::from_plain(&object)
    }

    /// Parses a non-blank document into its top-level object.
    ///
    /// A non-object document, an object with no recognised key and one with no policy key are rejected: each would
    /// otherwise become a generation that inspects nothing.
    fn parse_object(bytes: &[u8]) -> Result<Map<String, Value>, ConfigError> {
        check_json_value_count(bytes)?;
        match serde_json::from_slice(bytes).map_err(ConfigError::InvalidJson)? {
            Value::Object(object) if POLICY_KEYS.iter().any(|key| object.contains_key(*key)) => Ok(object),
            Value::Object(object) if RECOGNISED_KEYS.iter().any(|key| object.contains_key(*key)) => {
                Err(ConfigError::NoPolicyKey)
            },
            Value::Object(_) => Err(ConfigError::NoRecognisedKey),
            other => Err(ConfigError::NotAnObject { found: kind(&other) }),
        }
    }

    /// Builds a configuration from a plain, uncompressed top-level object.
    fn from_plain(object: &Map<String, Value>) -> Result<Self, ConfigError> {
        if object.contains_key("rules") {
            return Err(ConfigError::LegacyRulesUnsupported);
        }
        let config = Self {
            directives_map: parse_directives_map(object)?,
            default_directives: parse_default_directives(object)?,
            per_authority_directives: parse_per_authority_directives(object)?,
            enable_filter_state_logs: object
                .get("enable_filter_state_logs")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            rule_data: parse_rule_data(object)?,
            unmatched_authority: match object.get("unmatched_authority").map(Value::as_str) {
                None | Some(Some("reject")) => UnmatchedAuthority::Reject,
                Some(Some("allow")) => UnmatchedAuthority::Allow,
                Some(_) => return Err(ConfigError::InvalidUnmatchedAuthority),
            },
            missing_client_address: match object.get("missing_client_address").map(Value::as_str) {
                None | Some(Some("reject")) => MissingClientAddress::Reject,
                Some(Some("allow")) => MissingClientAddress::Allow,
                Some(_) => return Err(ConfigError::InvalidMissingClientAddress),
            },
        };
        Ok(config)
    }
}

/// Whether `bytes` is empty or only ASCII whitespace, which [`Config::parse`] rejects.
fn is_blank(bytes: &[u8]) -> bool {
    bytes.iter().all(u8::is_ascii_whitespace)
}

/// The fixed part of a gzip member header, before its optional fields.
const GZIP_HEADER_BYTES: usize = 10;

/// The gzip member trailer: CRC-32 and size modulo 2^32 of the uncompressed data.
const GZIP_TRAILER_BYTES: usize = 8;

/// The output slice one inflate call may fill before the cap is checked again.
const INFLATE_CHUNK_BYTES: usize = 32 * 1024;

/// Inflates one gzip member, capped at [`MAX_CONFIGURATION_BYTES`].
///
/// `miniz_oxide` inflates raw deflate and zlib streams but not the gzip
/// wrapper, so the member's header and trailer are handled here. The inflate
/// stream must end exactly where the trailer begins: another member or junk
/// before the trailer would otherwise pass as an unchecked suffix.
fn gunzip(bytes: &[u8]) -> Result<Vec<u8>, ConfigError> {
    let header = gzip_header_len(bytes)?;
    let trailer = bytes
        .len()
        .checked_sub(GZIP_TRAILER_BYTES)
        .ok_or(ConfigError::InvalidGzip)?;
    let deflate = bytes.get(header..trailer).ok_or(ConfigError::InvalidGzip)?;
    let (output, consumed) = inflate_bounded(deflate)?;
    if header + consumed != trailer {
        return Err(ConfigError::InvalidGzip);
    }
    check_gzip_trailer(bytes.get(trailer..).ok_or(ConfigError::InvalidGzip)?, &output)?;
    Ok(output)
}

/// Inflates one raw deflate stream, capped at [`MAX_CONFIGURATION_BYTES`].
///
/// Returns the inflated bytes and the number of input bytes the stream
/// consumed. Inflating in chunks keeps the cap effective while decompressing,
/// so a bomb is rejected instead of being materialized and checked afterwards.
fn inflate_bounded(deflate: &[u8]) -> Result<(Vec<u8>, usize), ConfigError> {
    let mut state = InflateState::new_boxed(DataFormat::Raw);
    let mut chunk = vec![0_u8; INFLATE_CHUNK_BYTES];
    let mut output = Vec::new();
    let mut input = deflate;
    let mut consumed = 0_usize;
    loop {
        let result = inflate(&mut state, input, &mut chunk, MZFlush::None);
        consumed += result.bytes_consumed;
        input = input.get(result.bytes_consumed..).ok_or(ConfigError::InvalidGzip)?;
        let written = chunk.get(..result.bytes_written).ok_or(ConfigError::InvalidGzip)?;
        if output.len().saturating_add(written.len()) > MAX_CONFIGURATION_BYTES {
            return Err(ConfigError::DecompressedTooLarge);
        }
        output.extend_from_slice(written);
        match result.status {
            Ok(MZStatus::StreamEnd) => return Ok((output, consumed)),
            Ok(MZStatus::Ok) => {
                // No input and no output means the stream is truncated.
                if result.bytes_consumed == 0 && result.bytes_written == 0 {
                    return Err(ConfigError::InvalidGzip);
                }
            },
            Ok(MZStatus::NeedDict) | Err(_) => return Err(ConfigError::InvalidGzip),
        }
    }
}

/// The offset of the deflate stream in a gzip member, after its header.
///
/// Optional header fields (extra, name, comment, header CRC) are skipped
/// without being interpreted; RFC 1952 only requires knowing their length.
fn gzip_header_len(bytes: &[u8]) -> Result<usize, ConfigError> {
    /// Deflate compression method.
    const CM_DEFLATE: u8 = 8;
    /// Extra field present.
    const FEXTRA: u8 = 0x04;
    /// File name present.
    const FNAME: u8 = 0x08;
    /// Comment present.
    const FCOMMENT: u8 = 0x10;
    /// Header CRC present.
    const FHCRC: u8 = 0x02;
    /// Reserved flag bits, which must be zero.
    const RESERVED: u8 = 0xE0;

    if !bytes.starts_with(&[0x1F, 0x8B]) || bytes.get(2) != Some(&CM_DEFLATE) {
        return Err(ConfigError::InvalidGzip);
    }
    let flags = *bytes.get(3).ok_or(ConfigError::InvalidGzip)?;
    if flags & RESERVED != 0 {
        return Err(ConfigError::InvalidGzip);
    }
    let mut offset = GZIP_HEADER_BYTES;
    if flags & FEXTRA != 0 {
        let xlen: [u8; 2] = bytes
            .get(offset..offset + 2)
            .ok_or(ConfigError::InvalidGzip)?
            .try_into()
            .map_err(|_error| ConfigError::InvalidGzip)?;
        offset += 2 + usize::from(u16::from_le_bytes(xlen));
    }
    for flag in [FNAME, FCOMMENT] {
        if flags & flag != 0 {
            let terminator = bytes
                .get(offset..)
                .ok_or(ConfigError::InvalidGzip)?
                .iter()
                .position(|&byte| byte == 0)
                .ok_or(ConfigError::InvalidGzip)?;
            offset += terminator + 1;
        }
    }
    if flags & FHCRC != 0 {
        offset += 2;
    }
    Ok(offset)
}

/// Checks the CRC-32 and size a gzip trailer records for the inflated data.
fn check_gzip_trailer(trailer: &[u8], output: &[u8]) -> Result<(), ConfigError> {
    let [c0, c1, c2, c3, s0, s1, s2, s3] = trailer else {
        return Err(ConfigError::InvalidGzip);
    };
    let crc = u32::from_le_bytes([*c0, *c1, *c2, *c3]);
    let size = u32::from_le_bytes([*s0, *s1, *s2, *s3]);
    if crc != crc32(output) || !u32::try_from(output.len()).is_ok_and(|len| len == size) {
        return Err(ConfigError::InvalidGzip);
    }
    Ok(())
}

/// CRC-32 (IEEE 802.3) of `bytes`, the checksum a gzip trailer carries.
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// A gzip member wrapping `bytes`, for tests that build `config_gzip_b64` input.
#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "Test fixtures stay far below the u32 size range.")]
pub(crate) fn gzip_fixture(bytes: &[u8]) -> Vec<u8> {
    let mut member = vec![0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 0xFF];
    member.extend_from_slice(&miniz_oxide::deflate::compress_to_vec(bytes, 6));
    member.extend_from_slice(&crc32(bytes).to_le_bytes());
    member.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_le_bytes());
    member
}

/// Renders a JSON scalar the way upstream's `gjson` `String()` reads it.
///
/// Arrays and objects have no text form here and return `None`, so a directive
/// list rejects them instead of stringifying raw JSON.
fn scalar_text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        Value::Null => Some(String::new()),
        Value::Array(_) | Value::Object(_) => None,
    }
}

/// The JSON type name used in rejection messages.
fn kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Renders a config-controlled name for a log line: quoted, escaping control
/// characters, and truncated to [`MAX_DISPLAY_NAME_BYTES`] on a UTF-8 boundary.
pub(crate) fn display_name(name: &str) -> String {
    let mut end = name.len().min(MAX_DISPLAY_NAME_BYTES);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    let Some(prefix) = name.get(..end) else {
        return "\"\"".to_owned();
    };
    if prefix.len() == name.len() {
        return format!("{prefix:?}");
    }
    format!("{:?}", format!("{prefix}…"))
}

/// Rejects a configured name over [`MAX_NAME_BYTES`].
fn check_name(field: &'static str, name: &str) -> Result<(), ConfigError> {
    if name.len() > MAX_NAME_BYTES {
        return Err(ConfigError::NameTooLong {
            field,
            name: name.to_owned(),
        });
    }
    Ok(())
}

/// Counts JSON separators and structure outside strings before `serde_json`
/// builds a `Value` tree; see [`MAX_JSON_VALUES`].
fn check_json_value_count(bytes: &[u8]) -> Result<(), ConfigError> {
    let mut values = 0_usize;
    let mut in_string = false;
    let mut escaped = false;
    for &byte in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b',' | b':' | b'[' | b']' | b'{' | b'}' => {
                values += 1;
                if values > MAX_JSON_VALUES {
                    return Err(ConfigError::TooManyValues);
                }
            },
            _ => {},
        }
    }
    Ok(())
}

/// Reads `directives_map`, accepting an array or one scalar per policy.
fn parse_directives_map(object: &Map<String, Value>) -> Result<BTreeMap<String, Vec<String>>, ConfigError> {
    let Some(value) = object.get("directives_map") else {
        return Ok(BTreeMap::new());
    };
    let Some(entries) = value.as_object() else {
        return Err(ConfigError::DirectivesMapNotObject);
    };
    let mut directives_map = BTreeMap::new();
    for (name, value) in entries {
        check_name("directives_map policy", name)?;
        let directives = match value {
            Value::Array(items) => items
                .iter()
                .enumerate()
                .map(|(index, item)| {
                    scalar_text(item).ok_or_else(|| ConfigError::PolicyDirectiveNotScalar {
                        policy: name.clone(),
                        index,
                    })
                })
                .collect::<Result<Vec<_>, _>>()?,
            Value::Object(_) => {
                return Err(ConfigError::PolicyValueNotArrayOrScalar { policy: name.clone() });
            },
            scalar => vec![scalar_text(scalar).unwrap_or_default()],
        };
        directives_map.insert(name.clone(), directives);
    }
    Ok(directives_map)
}

/// Reads `default_directives`; its policy reference is checked at compile time.
fn parse_default_directives(object: &Map<String, Value>) -> Result<Option<String>, ConfigError> {
    let Some(value) = object.get("default_directives") else {
        return Ok(None);
    };
    match value {
        Value::String(policy) => {
            check_name("default_directives policy", policy)?;
            Ok(Some(policy.clone()))
        },
        other => Err(ConfigError::DefaultDirectivesNotString { found: kind(other) }),
    }
}

/// Reads `per_authority_directives`; its policy references are checked at compile time.
fn parse_per_authority_directives(object: &Map<String, Value>) -> Result<BTreeMap<String, String>, ConfigError> {
    let Some(value) = object.get("per_authority_directives") else {
        return Ok(BTreeMap::new());
    };
    let Some(entries) = value.as_object() else {
        return Err(ConfigError::PerAuthorityNotObject);
    };
    let mut authorities = BTreeMap::new();
    for (authority, value) in entries {
        check_name("per_authority_directives authority", authority)?;
        let Some(policy) = scalar_text(value) else {
            return Err(ConfigError::AuthorityValueNotScalar {
                authority: authority.clone(),
                found: kind(value),
            });
        };
        if authority.is_empty() {
            return Err(ConfigError::EmptyAuthority);
        }
        if crate::stream::normalize_authority(authority.as_bytes(), b"").as_deref() != Some(authority) {
            return Err(ConfigError::InvalidAuthority {
                authority: authority.clone(),
            });
        }
        // Request-time lookup strips the scheme's default port, so a key holding one would never match.
        for scheme in [b"http".as_slice(), b"https".as_slice()] {
            if let Some(host) =
                crate::stream::normalize_authority(authority.as_bytes(), scheme).filter(|host| host != authority)
            {
                return Err(ConfigError::DefaultPortAuthority {
                    authority: authority.clone(),
                    host: host.into_owned(),
                });
            }
        }
        if policy.is_empty() {
            return Err(ConfigError::EmptyPolicyName {
                authority: authority.clone(),
            });
        }
        check_name("per_authority_directives policy", &policy)?;
        if authorities.len() >= MAX_AUTHORITIES {
            return Err(ConfigError::TooManyAuthorities);
        }
        authorities.insert(authority.clone(), policy);
    }
    Ok(authorities)
}

/// Reads `rule_data` within [`RULE_DATA_LIMITS`].
fn parse_rule_data(object: &Map<String, Value>) -> Result<BTreeMap<String, Vec<u8>>, ConfigError> {
    let mut files = BTreeMap::new();
    let Some(entries) = object.get("rule_data").and_then(Value::as_object) else {
        return Ok(files);
    };
    let mut total = 0_usize;
    let mut normalized_names = BTreeMap::new();
    for (name, value) in entries {
        let normalized = check_rule_data_name(name)?;
        if let Some(existing) = normalized_names.insert(normalized.clone(), name.clone()) {
            return Err(ConfigError::RuleData {
                name: name.clone(),
                reason: format!(
                    "name normalizes to {}, which key {} already uses",
                    display_name(&normalized),
                    display_name(&existing)
                ),
            });
        }
        let Some(bytes) = value.as_str() else {
            // The value carries no bytes, but a broken name must not hide behind it.
            continue;
        };
        add_rule_data(&mut files, &mut total, name, bytes.as_bytes(), RULE_DATA_LIMITS)?;
    }
    Ok(files)
}

/// Adds one `rule_data` file after validating its name and checking every bound.
///
/// Returns [`ConfigError::RuleData`] for a name the engine would reject, a
/// name already present under its normalized spelling, or a bound violation.
pub(crate) fn add_rule_data(
    files: &mut BTreeMap<String, Vec<u8>>,
    total: &mut usize,
    name: &str,
    bytes: &[u8],
    limits: RuleDataLimits,
) -> Result<(), ConfigError> {
    let reject = |reason: String| ConfigError::RuleData {
        name: name.to_owned(),
        reason,
    };
    let normalized = check_rule_data_name(name)?;
    if files.contains_key(&normalized) {
        return Err(reject("name is already present".to_owned()));
    }
    if files.len() >= limits.files {
        return Err(reject(format!("the file list already holds {} files", limits.files)));
    }
    if bytes.len() > limits.file_bytes {
        return Err(reject(format!(
            "value is {} bytes, over the {}-byte per-file limit",
            bytes.len(),
            limits.file_bytes
        )));
    }
    let new_total = total.saturating_add(bytes.len());
    if new_total > limits.total_bytes {
        return Err(reject(format!(
            "the rule data total would be {new_total} bytes, over the {}-byte limit",
            limits.total_bytes
        )));
    }
    *total = new_total;
    files.insert(normalized, bytes.to_vec());
    Ok(())
}

/// Rejects a `rule_data` name that is empty, absolute, traversing or normalizes to empty.
///
/// Returns the name the engine's `Memory` source will store.
fn check_rule_data_name(name: &str) -> Result<String, ConfigError> {
    let reject = |reason: String| ConfigError::RuleData {
        name: name.to_owned(),
        reason,
    };
    if name.is_empty() {
        return Err(reject("name is empty".to_owned()));
    }
    if name.len() > MAX_NAME_BYTES {
        return Err(reject(format!(
            "name is {} bytes, over the {MAX_NAME_BYTES}-byte limit",
            name.len()
        )));
    }
    if Path::new(name).is_absolute() {
        return Err(reject("name is absolute".to_owned()));
    }
    if name.split('/').any(|component| component == "..") {
        return Err(reject("name contains a '..' component".to_owned()));
    }
    let normalized = normalize_rule_data_name(name);
    if normalized.is_empty() {
        return Err(reject("name normalizes to an empty name".to_owned()));
    }
    Ok(normalized)
}

/// The `Memory` name a key stores, after dropping `.` and repeated separators.
///
/// This must stay identical to `coraza::rule_data::Memory`'s normalization, or a
/// name validated here would resolve to a different key at read time.
pub(crate) fn normalize_rule_data_name(name: &str) -> String {
    name.split('/')
        .filter(|component| !component.is_empty() && *component != ".")
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "Configuration tests use fixed fixtures.")]
/// Configuration parsing tests.
mod tests {
    use std::collections::BTreeMap;

    use base64::{engine::general_purpose::STANDARD, Engine as _};

    use super::{
        add_rule_data, check_json_value_count, check_rule_data_name, crc32, display_name, gzip_fixture, Config,
        ConfigError, MissingClientAddress, RuleDataLimits, UnmatchedAuthority, GZIP_HEADER_BYTES, GZIP_TRAILER_BYTES,
        MAX_AUTHORITIES, MAX_CONFIGURATION_BYTES, MAX_DISPLAY_NAME_BYTES, MAX_JSON_VALUES, MAX_NAME_BYTES,
        MAX_RULE_DATA_FILES, MAX_RULE_DATA_FILE_BYTES, RULE_DATA_LIMITS,
    };

    /// Parses a document that must be accepted.
    fn parse(json: &str) -> Config {
        Config::parse(json.as_bytes()).unwrap()
    }

    /// Renders a parsed configuration error.
    fn parse_error(json: &str) -> String {
        Config::parse(json.as_bytes()).unwrap_err().to_string()
    }

    /// The plugin configuration an operator builds with `gzip -c config.json | base64 -w0`.
    fn compressed(json: &str) -> String {
        format!(
            r#"{{"config_gzip_b64": "{}"}}"#,
            STANDARD.encode(gzip_fixture(json.as_bytes()))
        )
    }

    /// The error parsing `bytes` as a `config_gzip_b64` payload produces.
    fn compressed_error(bytes: &[u8]) -> ConfigError {
        let encoded = STANDARD.encode(bytes);
        Config::parse(format!(r#"{{"config_gzip_b64": "{encoded}"}}"#).as_bytes()).unwrap_err()
    }

    /// A gzip member split into its header, deflate stream and trailer.
    fn gzip_parts(member: &[u8]) -> (&[u8], &[u8], &[u8]) {
        let trailer = member.len() - GZIP_TRAILER_BYTES;
        (
            member.get(..GZIP_HEADER_BYTES).unwrap(),
            member.get(GZIP_HEADER_BYTES..trailer).unwrap(),
            member.get(trailer..).unwrap(),
        )
    }

    /// The directive list of `name`, for readable assertions.
    fn directives<'a>(config: &'a Config, name: &str) -> Vec<&'a str> {
        config
            .directives_map
            .get(name)
            .map(|list| list.iter().map(String::as_str).collect())
            .unwrap_or_default()
    }

    /// A JSON document with `count` one-byte-rule-data files.
    fn many_rule_data_files(count: usize) -> Vec<u8> {
        let rule_data = (0..count)
            .map(|index| (format!("file{index}.txt"), serde_json::Value::String("x".to_owned())))
            .collect::<serde_json::Map<_, _>>();
        serde_json::json!({"directives_map": {}, "rule_data": rule_data})
            .to_string()
            .into_bytes()
    }

    #[test]
    fn blank_input_is_rejected_and_an_explicit_empty_policy_map_is_the_only_pass_through() {
        for input in ["", " ", "\n\t ", "  \r\n"] {
            assert!(
                matches!(
                    Config::parse(input.as_bytes()).unwrap_err(),
                    ConfigError::BlankConfiguration
                ),
                "{input:?} is rejected"
            );
        }
        let config = parse(r#"{"directives_map": {}}"#);
        assert!(
            config.directives_map.is_empty(),
            "an explicit empty map selects no policy"
        );
        assert!(
            config.default_directives.is_none(),
            "an explicit empty map has no default"
        );
    }

    #[test]
    fn invalid_json_reports_the_upstream_prefix() {
        let message = parse_error("{");
        assert!(message.starts_with("invalid json: "), "message was {message:?}");
    }

    #[test]
    fn serde_rejections_are_reported_as_invalid_json() {
        let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
        assert!(
            parse_error(&deep).starts_with("invalid json: "),
            "nesting over the serde_json recursion limit is rejected"
        );

        let invalid_utf8 = [b'{', b'"', 0xFF, b'"', b':', b'1', b'}'];
        assert!(
            Config::parse(&invalid_utf8)
                .unwrap_err()
                .to_string()
                .starts_with("invalid json: "),
            "invalid UTF-8 is rejected"
        );

        let out_of_range = parse_error(r#"{"unknown": {"n": 1e400}}"#);
        assert!(
            out_of_range.starts_with("invalid json: "),
            "an out-of-range number is rejected: {out_of_range:?}"
        );
    }

    #[test]
    fn non_object_documents_are_rejected() {
        for (input, found) in [
            ("[]", "array"),
            ("\"text\"", "string"),
            ("5", "number"),
            ("true", "boolean"),
            ("null", "null"),
        ] {
            let error = parse_error(input);
            assert_eq!(
                error,
                format!("plugin configuration must be a JSON object, not {found}"),
                "{input}"
            );
        }
    }

    #[test]
    fn an_object_with_no_recognised_key_is_rejected() {
        for input in [
            "{}",
            r#"{"unknown": 1}"#,
            r#"{"directive_map": {"p": []}, "default_directive": "p"}"#,
            r#"{"Directives_Map": {"p": []}}"#,
        ] {
            let error = Config::parse(input.as_bytes()).unwrap_err();
            assert!(
                matches!(error, ConfigError::NoRecognisedKey),
                "{input} reported {error:?}"
            );
            assert!(
                error
                    .to_string()
                    .contains("none of the recognised keys (directives_map"),
                "message was {error}"
            );
        }
    }

    #[test]
    fn compressed_pass_through_documents_are_rejected() {
        for inner in ["", "  \n", "[]", "{}", "null"] {
            assert!(
                Config::parse(compressed(inner).as_bytes()).is_err(),
                "a compressed {inner:?} is rejected"
            );
        }
        assert!(
            matches!(
                Config::parse(compressed("").as_bytes()).unwrap_err(),
                ConfigError::BlankCompressedDocument
            ),
            "a blank decompressed document has its own error"
        );
    }

    #[test]
    fn parses_all_keys() {
        let config = parse(
            r#"{
                "directives_map": {"p1": ["SecRuleEngine On", "SecAction \"id:1\""], "p2": []},
                "default_directives": "p2",
                "per_authority_directives": {"a.example": "p1"},
                "enable_filter_state_logs": true,
                "rule_data": {"data.txt": "attack\n"}
            }"#,
        );
        assert_eq!(
            directives(&config, "p1"),
            ["SecRuleEngine On", "SecAction \"id:1\""],
            "directives keep their order"
        );
        assert_eq!(config.default_directives.as_deref(), Some("p2"), "default policy");
        assert_eq!(
            config.per_authority_directives.get("a.example").map(String::as_str),
            Some("p1"),
            "authority policy"
        );
        assert!(config.enable_filter_state_logs, "state logs enabled");
        assert_eq!(
            config.rule_data.get("data.txt").map(Vec::as_slice),
            Some(b"attack\n".as_slice()),
            "rule data bytes"
        );
    }

    #[test]
    fn enable_filter_state_logs_defaults_to_false_and_tolerates_other_types() {
        assert!(
            !parse(r#"{"directives_map": {}}"#).enable_filter_state_logs,
            "absent is false"
        );
        assert!(
            parse(r#"{"directives_map": {}, "enable_filter_state_logs": true}"#).enable_filter_state_logs,
            "true"
        );
        assert!(
            !parse(r#"{"directives_map": {}, "enable_filter_state_logs": "true"}"#).enable_filter_state_logs,
            "a string is not a boolean, so the switch stays off"
        );
        assert!(
            !parse(r#"{"directives_map": {}, "enable_filter_state_logs": 1}"#).enable_filter_state_logs,
            "a number is not a boolean"
        );
    }

    #[test]
    fn directives_coerce_scalars() {
        let config = parse(r#"{"directives_map": {"p": ["a", 1, 1.5, true, null, 1e30]}}"#);
        assert_eq!(
            directives(&config, "p"),
            ["a", "1", "1.5", "true", "", "1e+30"],
            "scalars stringify, null is empty and 1e30 is frozen as rendered"
        );
    }

    #[test]
    fn a_container_in_a_policy_directive_array_is_rejected() {
        for (value, expected_index) in [("[[\"x\"]]", 0), ("[\"ok\", {\"y\": 1}]", 1)] {
            let error = parse_error(&format!(r#"{{"directives_map": {{"p": {value}}}}}"#));
            assert_eq!(
                error,
                format!("directives_map policy \"p\" element {expected_index} must be a scalar"),
                "a container must not be silently dropped"
            );
        }
    }

    #[test]
    fn directives_map_must_be_an_object() {
        assert_eq!(
            parse_error(r#"{"directives_map": 7}"#),
            "directives_map must be an object"
        );
        assert_eq!(
            parse_error(r#"{"directives_map": null}"#),
            "directives_map must be an object"
        );
    }

    #[test]
    fn a_scalar_policy_value_becomes_one_directive() {
        let config = parse(r#"{"directives_map": {"p": "SecRuleEngine On", "q": null}}"#);
        assert_eq!(
            directives(&config, "p"),
            ["SecRuleEngine On"],
            "a scalar policy value is one directive"
        );
        assert_eq!(
            directives(&config, "q"),
            [""],
            "null is a scalar that renders as the empty directive"
        );
    }

    #[test]
    fn an_object_policy_value_is_rejected() {
        let error = parse_error(r#"{"directives_map": {"p": {"a": 1}}}"#);
        assert_eq!(error, "directives_map policy \"p\" must be an array or scalar");
    }

    #[test]
    fn legacy_rules_key_is_rejected_regardless_of_its_value() {
        for value in [
            r#"["SecRuleEngine On"]"#,
            r#""SecRuleEngine On""#,
            "null",
            r#"{"a": 1}"#,
        ] {
            let input = format!(r#"{{"rules": {value}}}"#);
            assert_eq!(
                parse_error(&input),
                "rules is no longer supported; use directives_map and default_directives",
                "{input}"
            );
        }
    }

    #[test]
    fn default_directives_must_be_a_string() {
        for value in ["null", "[]", "{}", "7"] {
            let error = parse_error(&format!(
                r#"{{"directives_map": {{"p": []}}, "default_directives": {value}}}"#
            ));
            assert!(
                error.starts_with("default_directives must be a string, not "),
                "message was {error:?}"
            );
        }
        assert_eq!(
            parse(r#"{"directives_map": {"p": []}, "default_directives": "p"}"#)
                .default_directives
                .as_deref(),
            Some("p"),
            "a string is kept for compile-time resolution"
        );
        assert!(
            parse(r#"{"directives_map": {"p": []}, "default_directives": "missing"}"#)
                .default_directives
                .is_some(),
            "an unresolved name is kept so compilation can reject it"
        );
    }

    #[test]
    fn unknown_keys_alongside_a_policy_key_are_ignored() {
        let config = parse(r#"{"unknown": {"nested": true}, "directives_map": {}, "enable_filter_state_logs": true}"#);
        assert!(config.directives_map.is_empty(), "no policy is configured");
        assert!(config.enable_filter_state_logs, "known keys are still read");
    }

    #[test]
    fn per_authority_directives_must_be_an_object_of_scalars() {
        assert_eq!(
            parse_error(r#"{"directives_map": {"p": []}, "per_authority_directives": "a.example"}"#),
            "per_authority_directives must be an object"
        );
        assert_eq!(
            parse_error(r#"{"directives_map": {"p": []}, "per_authority_directives": {"a": {"b": 1}}}"#),
            "per_authority_directives for authority \"a\" must be a string, not object"
        );
        assert_eq!(
            parse_error(r#"{"directives_map": {"p": []}, "per_authority_directives": {"": "p"}}"#),
            "per_authority_directives has an empty authority"
        );
        assert_eq!(
            parse_error(r#"{"directives_map": {"p": []}, "per_authority_directives": {"a.example": ""}}"#),
            "per_authority_directives for authority \"a.example\" names an empty policy"
        );

        let config =
            parse(r#"{"directives_map": {"p": []}, "per_authority_directives": {"a.example": "p", "b.example": 2}}"#);
        assert_eq!(
            config.per_authority_directives.get("b.example").map(String::as_str),
            Some("2"),
            "scalar values coerce"
        );
        assert!(
            parse(r#"{"directives_map": {"p": []}, "per_authority_directives": {"a": "missing"}}"#)
                .per_authority_directives
                .contains_key("a"),
            "an unresolved authority is kept so compilation can reject it"
        );
    }

    #[test]
    fn per_authority_keys_must_be_valid_normalized_authorities() {
        for authority in [
            "A.example",
            "a.example/path",
            "a.example:abc",
            "[invalid",
            // The request-time lookup strips a trailing dot and compresses an IPv6 literal, so a key that keeps
            // either could never be looked up.
            "a.example.",
            "a.example.:8080",
            "[0:0:0:0:0:0:0:1]",
            "[2001:DB8::1]",
            // An IPv4-mapped literal is looked up as its IPv4 address.
            "[::ffff:10.0.0.1]",
            "a.example:08080",
            // Not a registered name.
            "a%2eexample",
            "a.example,b.example",
            "a..example",
            // Numbers only: an IPv4 address in another spelling than dotted decimal.
            "010.0.0.1",
            "10.1",
            "167772161",
            "0xa000001",
        ] {
            let error = parse_error(&format!(
                r#"{{"directives_map": {{"p": []}}, "per_authority_directives": {{"{authority}": "p"}}}}"#
            ));
            assert!(
                error.contains("is invalid or not in normal form"),
                "authority {authority:?} was accepted: {error}"
            );
        }

        for authority in [
            "a.example:8080",
            "a.example:81",
            "[2001:db8::1]:8443",
            "[2001:db8::1]",
            "a.example",
            "10.0.0.1",
            "10.0.0.1:8080",
            "1.example",
        ] {
            let input =
                format!(r#"{{"directives_map": {{"p": []}}, "per_authority_directives": {{"{authority}": "p"}}}}"#);
            assert!(Config::parse(input.as_bytes()).is_ok(), "authority {authority:?}");
        }
    }

    #[test]
    fn per_authority_keys_with_a_default_port_are_rejected() {
        for (authority, host) in [
            ("a.example:80", "a.example"),
            ("a.example:443", "a.example"),
            ("[2001:db8::1]:443", "[2001:db8::1]"),
            ("[2001:db8::1]:80", "[2001:db8::1]"),
        ] {
            let input =
                format!(r#"{{"directives_map": {{"p": []}}, "per_authority_directives": {{"{authority}": "p"}}}}"#);
            let error = Config::parse(input.as_bytes()).unwrap_err();
            assert!(
                matches!(&error, ConfigError::DefaultPortAuthority { authority: a, host: h } if a == authority && h == host),
                "authority {authority:?} reported {error:?}"
            );
            let message = error.to_string();
            assert!(message.contains("use the bare host"), "message was {message:?}");
            assert!(message.contains(&format!("{host:?}")), "message was {message:?}");
        }
    }

    #[test]
    fn unmatched_authority_defaults_to_reject_and_reads_allow() {
        for (value, expected) in [
            ("", UnmatchedAuthority::Reject),
            (r#", "unmatched_authority": "reject""#, UnmatchedAuthority::Reject),
            (r#", "unmatched_authority": "allow""#, UnmatchedAuthority::Allow),
        ] {
            let config = parse(&format!(
                r#"{{"directives_map": {{"p": []}}, "default_directives": "p"{value}}}"#
            ));
            assert_eq!(config.unmatched_authority, expected, "{value:?}");
        }
        assert_eq!(
            parse(r#"{"directives_map": {}, "unmatched_authority": "allow"}"#).unmatched_authority,
            UnmatchedAuthority::Allow,
            "the key is read beside an explicit pass-through"
        );
    }

    #[test]
    fn unmatched_authority_must_be_reject_or_allow() {
        for value in [
            r#""Allow""#,
            r#""REJECT""#,
            r#""""#,
            r#""pass""#,
            "true",
            "1",
            "null",
            "[]",
            "{}",
        ] {
            let error = parse_error(&format!(
                r#"{{"directives_map": {{"p": []}}, "default_directives": "p", "unmatched_authority": {value}}}"#
            ));
            assert!(
                error.starts_with("unmatched_authority must be \"reject\" or \"allow\""),
                "{value} reported {error:?}"
            );
        }
    }

    #[test]
    fn missing_client_address_is_a_recognized_top_level_key() {
        for value in [r#""reject""#, r#""allow""#] {
            let config =
                Config::parse(format!(r#"{{"directives_map": {{}}, "missing_client_address": {value}}}"#).as_bytes());
            assert!(config.is_ok(), "{value} should be accepted: {config:?}");
        }
    }

    #[test]
    fn a_document_whose_recognised_keys_only_hold_settings_is_rejected() {
        // A misspelled policy key beside a settings key must not load as a filter that inspects nothing, which is
        // what the recognised-key check exists to stop. Every settings key, alone and together, and inside the
        // `config_gzip_b64` wrapper.
        let settings = [
            r#""missing_client_address": "reject""#,
            r#""missing_client_address": "allow""#,
            r#""unmatched_authority": "allow""#,
            r#""enable_filter_state_logs": true"#,
            r#""rule_data": {"data.txt": "attack\n"}"#,
            r#""metric_labels": {"a": "b"}"#,
        ];
        let misspelled = r#""directive_map": {"p": []}, "default_directive": "p", "unknown": 1"#;
        let mut documents: Vec<String> = settings.iter().map(|setting| format!("{{{setting}}}")).collect();
        documents.extend(settings.iter().map(|setting| format!("{{{setting}, {misspelled}}}")));
        documents.push(format!("{{{}}}", settings[..4].join(", ")));
        for document in documents {
            for input in [document.clone(), compressed(&document)] {
                let error = Config::parse(input.as_bytes()).unwrap_err();
                assert!(matches!(error, ConfigError::NoPolicyKey), "{input} reported {error:?}");
                assert!(
                    error
                        .to_string()
                        .starts_with("plugin configuration has no policy key (directives_map"),
                    "message was {error}"
                );
            }
        }
    }

    #[test]
    fn every_policy_key_satisfies_the_document_check_on_its_own() {
        // The explicit pass-through, a name that is only resolved when compiling, and a legacy key that has its own
        // rejection: none is the "no policy key" error.
        for (document, expected) in [
            (r#"{"directives_map": {}}"#, None),
            (r#"{"default_directives": "p"}"#, None),
            (r#"{"per_authority_directives": {}}"#, None),
            (r#"{"rules": []}"#, Some("rules is no longer supported")),
        ] {
            let result = Config::parse(document.as_bytes());
            match expected {
                None => assert!(result.is_ok(), "{document} reported {result:?}"),
                Some(message) => assert!(
                    result
                        .as_ref()
                        .is_err_and(|error| error.to_string().starts_with(message)),
                    "{document} reported {result:?}"
                ),
            }
        }
    }

    #[test]
    fn missing_client_address_defaults_to_reject_and_reads_allow() {
        assert_eq!(
            parse(r#"{"directives_map": {}}"#).missing_client_address,
            MissingClientAddress::Reject,
            "absent means reject"
        );
        assert_eq!(
            parse(r#"{"directives_map": {}, "missing_client_address": "reject"}"#).missing_client_address,
            MissingClientAddress::Reject
        );
        assert_eq!(
            parse(r#"{"directives_map": {}, "missing_client_address": "allow"}"#).missing_client_address,
            MissingClientAddress::Allow
        );
    }

    #[test]
    fn missing_client_address_must_be_reject_or_allow() {
        for value in [
            r#""Allow""#,
            r#""REJECT""#,
            r#""""#,
            r#""pass""#,
            "true",
            "1",
            "null",
            "[]",
            "{}",
        ] {
            let error = parse_error(&format!(
                r#"{{"directives_map": {{}}, "missing_client_address": {value}}}"#
            ));
            assert!(
                error.starts_with("missing_client_address must be \"reject\" or \"allow\""),
                "{value} reported {error:?}"
            );
        }
    }

    #[test]
    fn duplicate_keys_keep_the_last_value() {
        // Frozen divergence: serde_json collapses duplicates before this parser
        // runs, while upstream's directives_map keeps the first policy.
        let config = parse(r#"{"directives_map": {"p": ["first"], "p": ["last"]}}"#);
        assert_eq!(directives(&config, "p"), ["last"], "the last duplicate wins");
    }

    #[test]
    fn metric_labels_are_ignored_for_configuration_compatibility() {
        for labels in [r#"{"env": "test"}"#, "7", "null", r#"{"env": {"nested": true}}"#] {
            let input = format!(r#"{{"directives_map": {{"p": []}}, "metric_labels": {labels}}}"#);
            let config = parse(&input);
            assert!(config.directives_map.contains_key("p"), "{input}");
        }
    }

    #[test]
    fn authority_table_is_capped() {
        let mut authorities = serde_json::Map::new();
        for index in 0..MAX_AUTHORITIES {
            authorities.insert(format!("a{index}.example"), serde_json::Value::String("p".to_owned()));
        }
        let at_limit = serde_json::json!({
            "directives_map": {"p": []},
            "per_authority_directives": authorities
        });
        assert!(
            Config::parse(at_limit.to_string().as_bytes()).is_ok(),
            "exactly {MAX_AUTHORITIES} authorities are accepted"
        );

        authorities.insert("one.too.many".to_owned(), serde_json::Value::String("p".to_owned()));
        let error = Config::parse(
            serde_json::json!({
                "directives_map": {"p": []},
                "per_authority_directives": authorities
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains(&format!("limit of {MAX_AUTHORITIES} authorities")),
            "message was {error:?}"
        );
    }

    #[test]
    fn rule_data_is_read_as_file_bytes() {
        let config =
            parse(r#"{"directives_map": {}, "rule_data": {"data.txt": "attack\nscanner\n", "rules/a.conf": ""}}"#);
        assert_eq!(
            config.rule_data.get("data.txt").map(Vec::as_slice),
            Some(b"attack\nscanner\n".as_slice()),
            "the JSON string is the file"
        );
        assert_eq!(
            config.rule_data.get("rules/a.conf").map(Vec::as_slice),
            Some(b"".as_slice()),
            "an empty file is kept"
        );
    }

    #[test]
    fn rule_data_names_are_confined() {
        for (name, expected) in [
            ("", "name is empty"),
            ("/etc/passwd", "name is absolute"),
            ("../secret", "name contains a '..' component"),
            ("rules/../../secret", "name contains a '..' component"),
            (".", "name normalizes to an empty name"),
            ("./", "name normalizes to an empty name"),
        ] {
            let error = check_rule_data_name(name).unwrap_err().to_string();
            assert!(error.contains(expected), "name {name:?} reported {error:?}");
            assert!(
                error.contains(&format!("{name:?}")),
                "the error names the key: {error:?}"
            );
        }
    }

    #[test]
    fn rule_data_names_that_normalize_together_are_rejected() {
        let error = parse_error(r#"{"directives_map": {}, "rule_data": {"a//b.txt": "x", "./a/b.txt": "y"}}"#);
        assert!(
            error.contains("name normalizes to \"a/b.txt\""),
            "message was {error:?}"
        );
        assert!(error.contains("\"a//b.txt\""), "message was {error:?}");
        assert!(error.contains("\"./a/b.txt\""), "message was {error:?}");
    }

    #[test]
    fn an_accepted_rule_data_name_is_the_name_memory_stores() {
        use coraza::rule_data::{Memory, RuleData as _};

        let deep = vec!["a"; 64].join("/");
        for name in [
            "data.txt",
            "./data.txt",
            "rules//data.txt",
            "rules/nested/data.txt",
            "Règles/Üñí.txt",
            deep.as_str(),
        ] {
            let accepted = check_rule_data_name(name).unwrap();
            let memory = Memory::new([(name.to_owned(), b"x".to_vec())]);
            assert_eq!(
                memory.read(std::path::Path::new(&accepted)).unwrap(),
                b"x",
                "the connector's normalized name {accepted:?} must be the one Memory stores for {name:?}"
            );
            // `read` normalizes its query too, so the stored name is checked by a glob, which
            // reports the names as stored.
            assert_eq!(
                memory.glob(&accepted).unwrap(),
                [std::path::PathBuf::from(&accepted)],
                "Memory must store {name:?} as {accepted:?}, not as a re-normalized name"
            );
        }
    }

    #[test]
    fn rule_data_caps_accept_the_boundary_and_reject_one_more() {
        assert!(
            Config::parse(&many_rule_data_files(MAX_RULE_DATA_FILES)).is_ok(),
            "exactly {MAX_RULE_DATA_FILES} files are accepted"
        );
        let error = Config::parse(&many_rule_data_files(MAX_RULE_DATA_FILES + 1))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains(&format!("already holds {MAX_RULE_DATA_FILES} files")),
            "message was {error:?}"
        );

        let at_limit =
            serde_json::json!({"directives_map": {}, "rule_data": {"a.txt": "a".repeat(MAX_RULE_DATA_FILE_BYTES)}});
        assert!(
            Config::parse(at_limit.to_string().as_bytes()).is_ok(),
            "exactly {MAX_RULE_DATA_FILE_BYTES} bytes are accepted"
        );
        let over =
            serde_json::json!({"directives_map": {}, "rule_data": {"a.txt": "a".repeat(MAX_RULE_DATA_FILE_BYTES + 1)}});
        let error = Config::parse(over.to_string().as_bytes()).unwrap_err().to_string();
        assert!(
            error.contains(&format!("over the {MAX_RULE_DATA_FILE_BYTES}-byte per-file limit")),
            "message was {error:?}"
        );
    }

    #[test]
    fn total_rule_data_cap_accepts_the_boundary_and_rejects_one_more() {
        let file = "a".repeat(MAX_RULE_DATA_FILE_BYTES);
        let mut rule_data = serde_json::Map::new();
        for index in 0..RULE_DATA_LIMITS.total_bytes / MAX_RULE_DATA_FILE_BYTES {
            rule_data.insert(format!("f{index}.txt"), serde_json::Value::String(file.clone()));
        }
        let at_limit = serde_json::json!({"directives_map": {}, "rule_data": rule_data});
        assert!(
            Config::parse(at_limit.to_string().as_bytes()).is_ok(),
            "exactly {} total bytes are accepted",
            RULE_DATA_LIMITS.total_bytes
        );

        rule_data.insert("one-more.txt".to_owned(), serde_json::Value::String("a".to_owned()));
        let error = Config::parse(
            serde_json::json!({"directives_map": {}, "rule_data": rule_data})
                .to_string()
                .as_bytes(),
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains(&format!("over the {}-byte limit", RULE_DATA_LIMITS.total_bytes)),
            "message was {error:?}"
        );
    }

    #[test]
    fn rule_data_size_bounds_are_checked_with_small_limits() {
        let limits = RuleDataLimits {
            files: 2,
            file_bytes: 4,
            total_bytes: 6,
        };
        let mut files = BTreeMap::new();
        let mut total = 0;

        let error = add_rule_data(&mut files, &mut total, "a.txt", b"12345", limits)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("over the 4-byte per-file limit"),
            "message was {error:?}"
        );

        add_rule_data(&mut files, &mut total, "a.txt", b"123", limits).unwrap();
        let error = add_rule_data(&mut files, &mut total, "b.txt", b"1234", limits)
            .unwrap_err()
            .to_string();
        assert!(error.contains("over the 6-byte limit"), "message was {error:?}");

        add_rule_data(&mut files, &mut total, "b.txt", b"123", limits).unwrap();
        let error = add_rule_data(&mut files, &mut total, "c.txt", b"1", limits)
            .unwrap_err()
            .to_string();
        assert!(error.contains("already holds 2 files"), "message was {error:?}");
    }

    #[test]
    fn non_string_rule_data_values_are_ignored_but_named() {
        let config = parse(r#"{"directives_map": {}, "rule_data": {"data.txt": 7, "other.txt": "kept"}}"#);
        assert_eq!(config.rule_data.len(), 1, "only string values carry bytes");
        assert!(config.rule_data.contains_key("other.txt"), "the string value is kept");

        let error = Config::parse(br#"{"directives_map": {}, "rule_data": {"../x": 7}}"#).unwrap_err();
        assert!(
            matches!(error, ConfigError::RuleData { .. }),
            "a wrong-typed value does not bypass the name check"
        );
    }

    #[test]
    fn configured_names_are_capped_at_the_boundary() {
        let at_limit = "a".repeat(MAX_NAME_BYTES);
        assert!(
            Config::parse(format!(r#"{{"directives_map": {{"{at_limit}": []}}}}"#).as_bytes()).is_ok(),
            "exactly {MAX_NAME_BYTES} bytes are accepted"
        );
        let over = "a".repeat(MAX_NAME_BYTES + 1);
        let error = Config::parse(format!(r#"{{"directives_map": {{"{over}": []}}}}"#).as_bytes())
            .unwrap_err()
            .to_string();
        assert!(
            error.contains(&format!("over the {MAX_NAME_BYTES}-byte limit")),
            "message was {error:?}"
        );

        let error = Config::parse(format!(r#"{{"per_authority_directives": {{"{over}": "p"}}}}"#).as_bytes())
            .unwrap_err()
            .to_string();
        assert!(
            error.contains(&format!("over the {MAX_NAME_BYTES}-byte limit")),
            "message was {error:?}"
        );
        assert!(error.len() < 4096, "the message is bounded: {} bytes", error.len());

        let error = Config::parse(format!(r#"{{"default_directives": "{over}"}}"#).as_bytes())
            .unwrap_err()
            .to_string();
        assert!(
            error.contains(&format!("over the {MAX_NAME_BYTES}-byte limit")),
            "message was {error:?}"
        );

        let error = Config::parse(format!(r#"{{"directives_map": {{}}, "rule_data": {{"{over}": "x"}}}}"#).as_bytes())
            .unwrap_err()
            .to_string();
        assert!(
            error.contains(&format!("over the {MAX_NAME_BYTES}-byte limit")),
            "message was {error:?}"
        );
    }

    #[test]
    fn display_names_are_quoted_truncated_and_escaped() {
        assert_eq!(display_name("plain"), "\"plain\"");
        assert_eq!(display_name("a\nb"), "\"a\\nb\"", "a newline cannot break the log line");

        let long = "é".repeat(MAX_DISPLAY_NAME_BYTES);
        let shown = display_name(&long);
        assert!(shown.starts_with('"') && shown.ends_with('"'), "quoted: {shown:?}");
        assert!(shown.ends_with("…\""), "truncated with an ellipsis: {shown:?}");
        assert!(
            shown.len() <= MAX_DISPLAY_NAME_BYTES + '…'.len_utf8() + 2,
            "the name is capped: {} bytes",
            shown.len()
        );
        assert!(!shown.contains('\n'), "no raw separators");
    }

    #[test]
    fn json_value_count_ignores_string_contents_and_tracks_structure() {
        let benign = br#"{"directives_map": {"p": ["a,b[c]{d}\"e\"\\", "f"]}}"#;
        assert!(
            check_json_value_count(benign).is_ok(),
            "commas and brackets inside strings are not values"
        );

        let mut crowded = String::from("[");
        for _ in 0..MAX_JSON_VALUES {
            crowded.push_str("1,");
        }
        crowded.push('1');
        crowded.push(']');
        assert!(
            matches!(
                check_json_value_count(crowded.as_bytes()),
                Err(ConfigError::TooManyValues)
            ),
            "the separator budget is enforced"
        );

        let invalid_utf8 = [0xFF, b',', 0xFF];
        assert!(
            check_json_value_count(&invalid_utf8).is_ok(),
            "arbitrary bytes are treated as untrusted input, not decoded"
        );
    }

    #[test]
    fn the_numeric_array_amplification_is_rejected_before_parsing() {
        // 16 MiB of one-byte numbers: about 739 MB as a serde_json Value tree.
        let mut json = String::with_capacity(16 * 1024 * 1024);
        json.push('[');
        while json.len() < 16 * 1024 * 1024 {
            json.push_str("1,");
        }
        json.push_str("1]");

        let error = Config::parse(json.as_bytes()).unwrap_err().to_string();
        assert!(
            error.contains(&format!("limit of {MAX_JSON_VALUES} value separators")),
            "the pre-scan rejects before serde builds a Config: {error:?}"
        );
        assert!(!error.starts_with("invalid json: "), "serde was not the rejecter");
    }

    #[test]
    fn long_directive_text_with_few_values_is_accepted() {
        let text = "a".repeat(8 * 1024 * 1024);
        let json = serde_json::json!({"directives_map": {"p": [text.clone()]}}).to_string();
        let config = Config::parse(json.as_bytes()).unwrap();
        assert_eq!(directives(&config, "p"), [text], "the 8 MiB directive survived");
    }

    #[test]
    fn directive_strings_with_structure_and_escaped_quotes_round_trip() {
        let directive = "a,b[c]{d} \"quoted\" \\ end";
        let json = serde_json::json!({"directives_map": {"p": [directive]}}).to_string();
        let config = Config::parse(json.as_bytes()).unwrap();
        assert_eq!(directives(&config, "p"), [directive]);
    }

    #[test]
    fn a_compressed_document_parses_like_the_plain_document() {
        let plain_json = r#"{
            "directives_map": {"p1": ["SecRuleEngine On", "SecAction \"id:1\""], "p2": []},
            "default_directives": "p2",
            "per_authority_directives": {"a.example": "p1"},
            "enable_filter_state_logs": true,
            "rule_data": {"data.txt": "attack\n"}
        }"#;
        let plain = parse(plain_json);
        let compressed = Config::parse(compressed(plain_json).as_bytes()).unwrap();
        assert_eq!(compressed.directives_map, plain.directives_map, "policies");
        assert_eq!(
            compressed.default_directives, plain.default_directives,
            "default policy"
        );
        assert_eq!(
            compressed.per_authority_directives, plain.per_authority_directives,
            "authorities"
        );
        assert_eq!(
            compressed.enable_filter_state_logs, plain.enable_filter_state_logs,
            "state logs"
        );
        assert_eq!(compressed.rule_data, plain.rule_data, "rule data");
    }

    #[test]
    fn a_gzip_bomb_is_rejected_at_the_decompressed_cap() {
        let bomb = STANDARD.encode(gzip_fixture(&vec![b'a'; MAX_CONFIGURATION_BYTES + 1]));
        let error = Config::parse(format!(r#"{{"config_gzip_b64": "{bomb}"}}"#).as_bytes()).unwrap_err();
        assert!(
            matches!(error, ConfigError::DecompressedTooLarge),
            "message was {error:?}"
        );
        assert!(
            error
                .to_string()
                .contains(&format!("over the {MAX_CONFIGURATION_BYTES}-byte limit")),
            "the operator sees the cap: {error}"
        );
    }

    #[test]
    fn the_decompressed_document_is_validated_like_the_plain_document() {
        let crowded = format!("[{}1]", "1,".repeat(MAX_JSON_VALUES));
        let error = Config::parse(compressed(&crowded).as_bytes()).unwrap_err();
        assert!(
            matches!(error, ConfigError::TooManyValues),
            "the value pre-scan runs on decompressed bytes: {error:?}"
        );

        let error = Config::parse(compressed(r#"{"rules": []}"#).as_bytes()).unwrap_err();
        assert!(
            matches!(error, ConfigError::LegacyRulesUnsupported),
            "the plain key rules are rejected after decompression too: {error:?}"
        );
    }

    #[test]
    fn the_decompressed_cap_accepts_the_edge_and_rejects_one_more() {
        let empty = serde_json::json!({"directives_map": {"p": [""]}}).to_string();
        let padding = MAX_CONFIGURATION_BYTES - empty.len();
        let at_limit = serde_json::json!({"directives_map": {"p": ["a".repeat(padding)]}}).to_string();
        assert_eq!(
            at_limit.len(),
            MAX_CONFIGURATION_BYTES,
            "the fixture is exactly at the decompressed cap"
        );
        let config = Config::parse(compressed(&at_limit).as_bytes()).unwrap();
        assert_eq!(
            directives(&config, "p").first().map(|directive| directive.len()),
            Some(padding),
            "exactly {MAX_CONFIGURATION_BYTES} decompressed bytes are accepted"
        );

        let over = serde_json::json!({"directives_map": {"p": ["a".repeat(padding + 1)]}}).to_string();
        let error = Config::parse(compressed(&over).as_bytes()).unwrap_err();
        assert!(
            matches!(error, ConfigError::DecompressedTooLarge),
            "one byte over the cap is rejected: {error:?}"
        );
    }

    #[test]
    fn invalid_compressed_values_map_to_typed_errors() {
        for value in [r#""""#, r#""   ""#, r#""\n\t ""#, "7", "null"] {
            let input = format!(r#"{{"config_gzip_b64": {value}}}"#);
            let error = Config::parse(input.as_bytes()).unwrap_err();
            assert!(matches!(error, ConfigError::EmptyBase64), "{input} reported {error:?}");
        }

        let member = STANDARD.encode(gzip_fixture(br#"{"directives_map": {"p": []}}"#));
        for encoded in ["not base64!", "QQ"] {
            let input = format!(r#"{{"config_gzip_b64": "{encoded}"}}"#);
            let error = Config::parse(input.as_bytes()).unwrap_err();
            assert!(
                matches!(error, ConfigError::InvalidBase64),
                "value {encoded:?} reported {error:?}"
            );
        }

        // GNU base64's default column wrapping, as a JSON-escaped newline.
        let split = member.len() / 2;
        let wrapped = format!(r"{}\n{}", member.get(..split).unwrap(), member.get(split..).unwrap());
        let error = Config::parse(format!(r#"{{"config_gzip_b64": "{wrapped}"}}"#).as_bytes()).unwrap_err();
        assert!(
            matches!(error, ConfigError::InvalidBase64),
            "line-wrapped base64 reported {error:?}"
        );

        let not_gzip = STANDARD.encode(b"not a gzip member");
        let error = Config::parse(format!(r#"{{"config_gzip_b64": "{not_gzip}"}}"#).as_bytes()).unwrap_err();
        assert!(matches!(error, ConfigError::InvalidGzip), "message was {error:?}");

        let member = gzip_fixture(br#"{"directives_map": {"p": []}}"#);
        let trailer = member.len() - GZIP_TRAILER_BYTES;
        for (offset, field) in [(trailer, "CRC-32"), (trailer + 4, "size")] {
            let mut corrupted = member.clone();
            *corrupted.get_mut(offset).unwrap() ^= 0xFF;
            let error = compressed_error(&corrupted);
            assert!(
                matches!(error, ConfigError::InvalidGzip),
                "a corrupted {field} field was not rejected: {error:?}"
            );
        }
    }

    #[test]
    fn config_gzip_b64_is_the_only_allowed_key() {
        let encoded = STANDARD.encode(gzip_fixture(br#"{"directives_map": {"p": []}}"#));
        for extra in [
            r#""directives_map": {}"#,
            r#""metric_labels": {}"#,
            r#""unknown": 1"#,
            r#""rules": []"#,
        ] {
            let input = format!(r#"{{"config_gzip_b64": "{encoded}", {extra}}}"#);
            let error = Config::parse(input.as_bytes()).unwrap_err();
            assert!(
                matches!(error, ConfigError::MixedEncodings),
                "{input} reported {error:?}"
            );
        }
    }

    #[test]
    fn nested_compression_is_rejected() {
        let inner = compressed("{}");
        let error = Config::parse(compressed(&inner).as_bytes()).unwrap_err();
        assert!(matches!(error, ConfigError::NestedCompression), "message was {error:?}");
    }

    #[test]
    fn bytes_after_the_deflate_stream_are_rejected() {
        let member = gzip_fixture(br#"{"directives_map": {"p": []}}"#);
        let (header, deflate, trailer) = gzip_parts(&member);

        let mut duplicate_trailer = member.clone();
        duplicate_trailer.extend_from_slice(trailer);

        let mut junk_before_trailer = header.to_vec();
        junk_before_trailer.extend_from_slice(deflate);
        junk_before_trailer.extend_from_slice(b"junk");
        junk_before_trailer.extend_from_slice(trailer);

        let mut replaced_trailer = header.to_vec();
        replaced_trailer.extend_from_slice(deflate);
        replaced_trailer.extend_from_slice(b"BADBADBA");
        replaced_trailer.extend_from_slice(trailer);

        let mut concatenated_member = member.clone();
        concatenated_member.extend_from_slice(&member);

        for (case, bytes) in [
            ("a duplicate trailer", duplicate_trailer),
            ("junk before the trailer", junk_before_trailer),
            ("a replaced trailer", replaced_trailer),
            ("a concatenated second member", concatenated_member),
        ] {
            let error = compressed_error(&bytes);
            assert!(
                matches!(error, ConfigError::InvalidGzip),
                "{case} was not rejected: {error:?}"
            );
        }
    }

    #[test]
    fn truncated_and_malformed_gzip_members_are_rejected_without_panicking() {
        let member = gzip_fixture(br#"{"directives_map": {"p": []}}"#);
        for end in 0..member.len() {
            let error = compressed_error(member.get(..end).unwrap());
            if end == 0 {
                assert!(
                    matches!(error, ConfigError::EmptyBase64),
                    "an empty payload reported {error:?}"
                );
            } else {
                assert!(
                    matches!(error, ConfigError::InvalidGzip),
                    "truncation at {end} of {} reported {error:?}",
                    member.len()
                );
            }
        }

        for (case, bytes) in [
            (
                "FEXTRA XLEN overrun",
                vec![0x1F, 0x8B, 8, 0x04, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF],
            ),
            (
                "unterminated FNAME",
                vec![0x1F, 0x8B, 8, 0x08, 0, 0, 0, 0, 0, 0xFF, b'n', b'o', b'n', b'e'],
            ),
            ("FHCRC past the trailer", vec![0x1F, 0x8B, 8, 0x02, 0, 0, 0, 0, 0, 0xFF]),
        ] {
            let error = compressed_error(&bytes);
            assert!(
                matches!(error, ConfigError::InvalidGzip),
                "{case} was not rejected: {error:?}"
            );
        }

        // A reserved FLG bit on an otherwise valid member must be rejected by the guard itself.
        let mut reserved_flag = gzip_fixture(br#"{"directives_map": {"p": []}}"#);
        *reserved_flag.get_mut(3).unwrap() |= 0x20;
        let error = compressed_error(&reserved_flag);
        assert!(
            matches!(error, ConfigError::InvalidGzip),
            "a reserved FLG bit was not rejected: {error:?}"
        );
    }

    #[test]
    fn a_system_gzip_document_is_accepted() {
        // `printf '{"directives_map": {"p": []}}' | gzip -c | base64 -w0`, gzip 1.14.
        // Unlike the fixture, this header carries the file name `gzip -c` records.
        let encoded = "H4sICBuB4moAA2NvbmZpZy5qc29uAKtWSsksSk0uySxLLY7PTSxQslKoVgKR0bG1tQBDmca8HQAAAA==";
        let config = Config::parse(format!(r#"{{"config_gzip_b64": "{encoded}"}}"#).as_bytes()).unwrap();
        assert!(
            config.directives_map.contains_key("p"),
            "the operator's `gzip -c config.json | base64 -w0` output is accepted"
        );
    }

    #[test]
    fn gzip_extra_name_and_comment_header_fields_are_skipped() {
        let member = gzip_fixture(br#"{"directives_map": {"p": []}}"#);
        // FTEXT is absent; FEXTRA, FNAME, FCOMMENT and FHCRC are all set.
        let mut flagged = vec![0x1F, 0x8B, 8, 0x04 | 0x08 | 0x10 | 0x02, 0, 0, 0, 0, 0, 0xFF];
        flagged.extend_from_slice(&[2, 0, 0xAA, 0xBB]);
        flagged.extend_from_slice(b"config.json\0");
        flagged.extend_from_slice(b"comment\0");
        flagged.extend_from_slice(&[0, 0]);
        flagged.extend_from_slice(member.get(10..).unwrap());
        let encoded = STANDARD.encode(flagged);
        let config = Config::parse(format!(r#"{{"config_gzip_b64": "{encoded}"}}"#).as_bytes()).unwrap();
        assert!(
            config.directives_map.contains_key("p"),
            "optional header fields do not hide the document"
        );
    }

    #[test]
    fn crc32_matches_the_standard_check_value() {
        assert_eq!(
            crc32(b"123456789"),
            0xCBF4_3926,
            "the trailer CRC is the standard reflected CRC-32"
        );
    }
}
