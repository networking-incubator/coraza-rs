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

//! SecLang parser implementation.
//!
//! This module implements the core parser for ModSecurity SecLang directives, one at a
//! time:
//!
//! 1. Read the directive's lines, with continuation (`\`) support: a blank line that ends with a newline ends a
//!    continued directive, and the end of the input there is an error
//! 2. Skip comments (`#`) and other blank lines
//! 3. Handle multi-line backtick blocks
//! 4. Extract directive name and options
//! 5. Dispatch to directive handler

#![cfg_attr(
    not(test),
    expect(
        clippy::missing_docs_in_private_items,
        reason = "The private directive table and handlers are documented inline and implement Parser."
    )
)]
#![expect(
    clippy::unnecessary_wraps,
    reason = "Directive handlers share one fallible signature for parser dispatch."
)]

use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap},
    io,
    ops::RangeInclusive,
    path::Path,
    str::FromStr as _,
    sync::Arc,
};

use winnow::{
    ModalResult, Parser as _,
    combinator::{alt, delimited, eof, not, preceded, repeat_till, separated_pair, terminated},
    error::EmptyError,
    token::{one_of, rest, take_till, take_until, take_while},
};

use crate::{
    actions::{ActionCompileContext, CustomActionFactory, RuleMetadata},
    audit_log::{
        AuditLog, AuditLogCallback, AuditLogFormatter, AuditLogRegistry, AuditLogWriterFactory, ErrorLog, MatchedRule,
    },
    body_processors::BodyProcessorFactory,
    config::WafConfig,
    debug_log::DebugLogger,
    operators::{CustomOperatorFactory, CustomOperators, Datasets, OperatorContext},
    rule_data::{Memory, RuleData, read_to_string},
    rules::{Rule, RuleGroup, RuleObserver, loses_body_setvar},
    seclang::{
        CompileError, parse_actions,
        rule_compiler::{
            DefaultActions, apply_actions, compile_sec_action_in, compile_sec_marker, compile_sec_rule_in,
            double_quoted, strip_wrapping_quotes, warn_block_without_default,
        },
        variable_parser::VariableList,
    },
    transformations::CustomTransformation,
    types::{AuditEngineStatus, AuditLogFormat, BodyLimitAction, RuleEngineStatus, parse_audit_log_parts},
    waf::{ConfigError, Waf},
};

/// Action names that update rule metadata during compilation and cannot be custom actions.
const RESERVED_CUSTOM_ACTION_NAMES: [&str; 19] = [
    "accuracy",
    "auditlog",
    "capture",
    "chain",
    "id",
    "log",
    "logdata",
    "maturity",
    "msg",
    "multimatch",
    "noauditlog",
    "nolog",
    "phase",
    "rev",
    "severity",
    "status",
    "t",
    "tag",
    "ver",
];

/// Maximum include recursion depth to prevent `DoS` attacks.
const MAX_INCLUDE_RECURSION: usize = 100;
/// Maximum files one top-level configuration parse may read, counting the entry file.
const MAX_INCLUDED_FILES: usize = 1024;

/// Starts the error of every call on a parser after a failed parse; the failure follows.
const POISONED: &str = "a previous parse failed, create a new Parser";

/// Error returned when a `SecLang` directive cannot be parsed or compiled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    /// Human-readable description of the parse failure.
    pub message: String,
    /// Line where the directive ended, starting from 1.
    pub line: usize,
    /// File being parsed, or `_inline_` for [`Parser::from_string`].
    pub file: String,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}: {}", self.file, self.line, self.message)
    }
}

impl std::error::Error for ParseError {}

impl ParseError {
    fn new(message: String, line: usize, file: String) -> Self {
        Self { message, line, file }
    }
}

type ParseResult<T> = Result<T, ParseError>;

/// Directive handler: applies the directive, or returns why it can't; the parser adds
/// the location to the message.
type DirectiveFn = fn(&mut DirectiveOptions<'_>) -> Result<(), String>;

/// A known directive, by whether it takes an argument.
#[derive(Clone, Copy)]
enum Directive {
    /// Needs a non-empty argument
    WithArgument(DirectiveFn),
    /// Takes no argument
    WithoutArgument(DirectiveFn),
    /// Accepted with any argument and ignored, as Go Coraza does, so that configurations
    /// written for it load
    Ignored,
}

/// What a directive handler works on: its (non-empty) argument and the parser's output.
struct DirectiveOptions<'a> {
    /// Directive options/arguments (everything after directive name)
    opts: String,

    /// Directory of the file holding the directive (empty for a string), which relative
    /// paths in it are relative to
    config_dir: &'a Path,

    /// File holding the directive (`_inline_` for a string)
    file: &'a str,

    /// Line of `file` the directive ends on
    line: usize,

    /// The directive as written, continuation lines joined
    raw: &'a str,

    /// The argument as written, quotes included
    written: &'a str,

    /// Mutable reference to WAF configuration
    waf_config: &'a mut WafConfig,

    /// Rules compiled so far, in file order
    rules: &'a mut RuleGroup,

    /// Defaults that rules compiled from now on merge their actions with
    default_actions: &'a mut DefaultActions,

    /// Datasets defined so far
    datasets: &'a mut Datasets,

    /// Operator factories registered on the parser
    custom_operators: &'a CustomOperators,

    /// Audit log implementations registered on the parser
    audit_log_registry: &'a AuditLogRegistry,

    /// Custom transformations and actions registered on the parser.
    action_compile_context: ActionCompileContext<'a>,

    /// Rule observer registered on the parser.
    rule_observer: Option<&'a RuleObserver>,

    /// Files that file-based operators read
    rule_data: &'a dyn RuleData,

    /// Whether a `SecResponseBodyMimeType` was already read
    response_mime_types_set: &'a mut bool,

    /// Load-time warnings collected from the directives parsed so far; see
    /// [`Parser::warnings`]
    warnings: &'a mut Vec<String>,
}

/// `SecLang` parser state
#[derive(Debug, Clone, Default)]
struct ParserState {
    /// Current line number
    current_line: usize,

    /// Current file being parsed
    current_file: String,

    /// Current directory (for resolving relative includes)
    current_dir: String,
}

/// `SecLang` parser.
///
/// Parses ModSecurity `SecLang` directives into a WAF configuration and compiled rules.
///
/// # Rule files
///
/// The parser reads `Include` files and the data files of file-based operators
/// from its [`RuleData`](crate::rule_data::RuleData) source, never from the
/// process filesystem. [`Parser::new`] starts with an empty
/// [`Memory`](crate::rule_data::Memory): a connector reads its rule files
/// first and installs them with [`with_rule_data`](Parser::with_rule_data), so
/// an `Include` or file-based operator fails with `NotFound` until it does.
/// `SecUploadDir` and `SecUploadKeepFiles` are not directives of this engine:
/// a policy cannot confine or check an upload directory. The engine stores no
/// uploaded files at all: it reads multipart parts in memory and publishes the
/// file names and sizes to rules, so no request makes it write to, or read
/// from, the process filesystem.
///
/// # Example
///
/// ```
/// use coraza::seclang::Parser;
///
/// let mut parser = Parser::new();
/// parser.from_string(
///     r#"
///     SecRuleEngine On
///     SecRule ARGS "@contains attack" "id:1,phase:1,deny,status:403"
/// "#,
/// )?;
///
/// assert_eq!(parser.rule_count(), 1);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
// The four state flags are independent one-shot signals (skip a failed directive,
// replace the default response types, drop the rest of a broken chain, stop on an
// exhausted budget); folding them into an enum would not make any call site simpler.
#[expect(clippy::struct_excessive_bools, reason = "independent one-shot parser state flags")]
pub struct Parser {
    /// Current parser state
    state: ParserState,

    /// Include recursion counter (prevents `DoS`)
    include_count: usize,

    /// Files read by the current top-level parse, for the total include budget
    included_files: usize,

    /// WAF configuration (populated by directives)
    waf_config: WafConfig,

    /// Rules compiled from `SecRule`, `SecAction` and `SecMarker`, in file order
    rules: RuleGroup,

    /// Defaults set by `SecDefaultAction` so far
    default_actions: DefaultActions,

    /// Datasets defined by `SecDataset` so far
    datasets: Datasets,

    /// Operator factories registered by the embedder, consulted before built-ins
    custom_operators: CustomOperators,

    /// Audit writer/formatter implementations registered by the embedder.
    audit_log_registry: AuditLogRegistry,

    /// Custom transformations keyed by lower-case SecLang name.
    custom_transformations: BTreeMap<String, Arc<dyn CustomTransformation>>,

    /// Optional callback invoked after each rule is inserted during parsing.
    rule_observer: Option<Arc<RuleObserver>>,
    /// Custom actions keyed by lower-case SecLang name.
    custom_actions: BTreeMap<String, CustomActionFactory>,

    /// Body processor factories keyed by lower-case SecLang name.
    custom_body_processors: BTreeMap<String, BodyProcessorFactory>,

    /// Whether a failing directive is recorded in `skipped` instead of returned
    skip_failed: bool,

    /// Whether a `SecResponseBodyMimeType` was read: the first replaces the list, later ones add
    response_mime_types_set: bool,

    /// Whether later rule directives belong to a chain whose earlier member failed
    dropping_chain: bool,

    /// Directives skipped because they failed, in parse order
    skipped: Vec<ParseError>,

    /// The parse failure that poisoned this parser
    failed: Option<ParseError>,

    /// Load-time warnings, in parse order
    warnings: Vec<String>,

    /// Optional callback for logged rule matches and engine stops.
    error_log: Option<ErrorLog>,

    /// Optional host-provided debug sink.
    debug_logger: Option<Arc<dyn DebugLogger>>,

    /// Optional callback for audit entries selected by `SecAuditEngine`.
    audit_log: Option<AuditLogCallback>,

    /// Files that includes and file-based operators read.
    rule_data: Arc<dyn RuleData>,

    /// Most rules this parser may compile; `None` is unlimited.
    rule_limit: Option<usize>,

    /// Set when a budget (include file count, include nesting, rule count) is
    /// exhausted. Such an error ends the top-level parse even when failed
    /// directives are skipped: a partial include set must not look successful.
    budget_exhausted: bool,
}

impl Parser {
    /// Create a new parser.
    pub fn new() -> Self {
        Self {
            state: ParserState::default(),
            include_count: 0,
            included_files: 0,
            waf_config: WafConfig::default(),
            rules: RuleGroup::new(),
            default_actions: DefaultActions::default(),
            datasets: Datasets::new(),
            custom_operators: CustomOperators::new(),
            audit_log_registry: AuditLogRegistry::default(),
            custom_transformations: BTreeMap::new(),
            rule_observer: None,
            custom_actions: BTreeMap::new(),
            custom_body_processors: BTreeMap::new(),
            skip_failed: false,
            response_mime_types_set: false,
            budget_exhausted: false,
            dropping_chain: false,
            skipped: Vec::new(),
            failed: None,
            warnings: Vec::new(),
            error_log: None,
            debug_logger: None,
            audit_log: None,
            rule_data: Arc::new(Memory::default()),
            rule_limit: None,
        }
    }

    /// Stop parsing once more than `limit` rule compilations have been attempted.
    ///
    /// The count includes failed compilations and chain members. Exceeding the limit is an ordinary
    /// [`ParseError`] naming it; the default is unlimited.
    #[must_use]
    pub fn with_rule_limit(mut self, limit: usize) -> Self {
        self.rule_limit = Some(limit);
        self
    }

    /// Get reference to the parsed WAF configuration.
    pub fn config(&self) -> &WafConfig {
        &self.waf_config
    }

    /// Get mutable reference to the parsed WAF configuration.
    pub fn config_mut(&mut self) -> &mut WafConfig {
        &mut self.waf_config
    }

    /// Register an operator factory under `name`, matched case-insensitively.
    ///
    /// A registered name is looked up before the built-in operators when a `SecRule`
    /// operator is compiled, so an embedder can add or override an operator. It applies
    /// only to rules compiled after the call: rules already compiled keep the operator
    /// they resolved.
    pub fn register_operator(&mut self, name: &str, factory: CustomOperatorFactory) {
        self.custom_operators.insert(name.to_owned(), factory);
    }

    /// Use a host-provided debug sink instead of the configured file sink.
    ///
    /// `WafConfig::debug_log_level` still filters events, and the logger is shared by
    /// transactions created from the compiled WAF.
    #[must_use]
    pub fn with_debug_logger(mut self, logger: Arc<dyn DebugLogger>) -> Self {
        self.debug_logger = Some(logger);
        self
    }

    /// Register a custom transformation under `name`, matched case-insensitively.
    ///
    /// A custom transformation takes precedence over a built-in of the same name.
    /// It is resolved when a rule is compiled, so registering it does not change
    /// transformations already compiled into rules. Registering the same name again
    /// replaces the earlier implementation.
    pub fn register_transformation(&mut self, name: &str, transformation: Arc<dyn CustomTransformation>) {
        self.custom_transformations.insert(name.to_lowercase(), transformation);
    }

    /// Register a custom action factory under `name`, matched case-insensitively.
    ///
    /// A custom registration takes precedence over a built-in action with the same
    /// name. The factory is resolved when each action is compiled, so registration
    /// does not change actions already compiled into rules. Metadata-only names are
    /// reserved: `accuracy`, `auditlog`, `capture`, `chain`, `id`, `log`, `logdata`,
    /// `maturity`, `msg`, `multimatch`, `noauditlog`, `nolog`, `phase`, `rev`,
    /// `severity`, `status`, `t`, `tag`, and `ver`.
    ///
    /// # Errors
    ///
    /// Returns an error if `name` is reserved for rule metadata.
    pub fn register_action(&mut self, name: &str, factory: CustomActionFactory) -> Result<(), String> {
        let name = name.to_lowercase();
        if RESERVED_CUSTOM_ACTION_NAMES.contains(&name.as_str()) {
            return Err(format!("custom action name {name:?} is reserved for rule metadata"));
        }
        self.custom_actions.insert(name, factory);
        Ok(())
    }

    /// Register a [`crate::body_processors::BodyProcessor`] factory under `name`, matched case-insensitively.
    ///
    /// A custom registration takes precedence over a built-in processor with the same
    /// name, but only when selected by `ctl:requestBodyProcessor` or
    /// `ctl:responseBodyProcessor`; Content-Type selection remains built-in. The factory
    /// is captured when each selecting rule is compiled, so later registrations do not
    /// rewrite compiled rules or WAFs. The zero-argument factory runs synchronously only
    /// when the selected body is first processed; it receives no body bytes and must not
    /// panic or block indefinitely.
    pub fn register_body_processor(&mut self, name: &str, factory: BodyProcessorFactory) {
        self.custom_body_processors.insert(name.to_lowercase(), factory);
    }

    /// Register a custom audit writer factory under `name`, matched case-insensitively.
    ///
    /// The factory is resolved while compiling this parser and called only by
    /// [`Waf::activate`] or the first audit write, never while parsing.
    /// Register it before [`Parser::from_string`] parses a `SecAuditLogType` that selects
    /// it: selection is resolved while parsing. If parsing failed for an unknown name,
    /// register the writer on a new [`Parser`] and parse again. Parser registrations are not
    /// part of [`WafConfig`] equality, so equal configurations can use different custom
    /// implementations.
    pub fn register_audit_log_writer(&mut self, name: &str, factory: AuditLogWriterFactory) {
        self.audit_log_registry.register_writer(name, factory);
    }

    /// Register an audit formatter under `name`, matched case-insensitively.
    ///
    /// A custom name takes precedence over a built-in formatter of the same name. The
    /// selected formatter is frozen into the WAF at [`Parser::compile`]; registrations on
    /// another parser cannot change it. Register it before [`Parser::from_string`] parses
    /// a `SecAuditLogFormat` that selects it: selection is resolved while parsing. If
    /// parsing failed for an unknown name, register the formatter on a new [`Parser`] and
    /// parse again.
    pub fn register_audit_log_formatter(&mut self, name: &str, formatter: Arc<dyn AuditLogFormatter>) {
        self.audit_log_registry.register_formatter(name, formatter);
    }

    /// Read rule files and operator data from `data`.
    ///
    /// [`Parser::new`] starts with an empty [`Memory`](crate::rule_data::Memory):
    /// install the rule files a configuration needs here before parsing, or an
    /// `Include` or file-based operator fails with `NotFound`.
    #[must_use]
    pub fn with_rule_data(mut self, data: Arc<dyn RuleData>) -> Self {
        self.rule_data = data;
        self
    }

    /// Number of rules compiled so far.
    pub fn rule_count(&self) -> usize {
        self.rules.count()
    }

    /// Number of rule compilation attempts so far, including failures and chain members.
    pub fn total_rule_count(&self) -> usize {
        self.rules.total_count()
    }

    /// Consume the parser and build a WAF without activating its audit resources.
    ///
    /// Log files are not created and sockets are not connected: audit sinks open by
    /// [`Waf::activate`] or the first
    /// [`Transaction::finish`](crate::transaction::Transaction::finish), and the debug
    /// sink opens by activation or the first enabled event. This is the entry point for
    /// validating a candidate policy before deciding to use it.
    ///
    /// # Errors
    ///
    /// Returns an error when a parse failed, when the parsed configuration is invalid for WAF construction, or, with
    /// [`WafConfig::multiphase_evaluation`] and [`WafConfig::request_body_access`] on, when a phase 1 rule without a
    /// chain reads what the request body fills and has a `setvar`, also when it denies, drops, redirects or blocks,
    /// since `DetectionOnly` lets the request go on: multiphase evaluation would lose the `setvar`.
    pub fn compile(mut self) -> Result<Waf, ConfigError> {
        if let Some(first) = &self.failed {
            return Err(ConfigError(format!("{POISONED}: {first}")));
        }
        // Judged on the whole configuration, so that what the later directives change counts. Without body access the
        // engine reads no body, unless a `ctl` turns it on.
        if self.waf_config.multiphase_evaluation
            && self.waf_config.request_body_access
            && let Some(rule) = self.rules.iter().find(|rule| loses_body_setvar(rule))
        {
            let meta = rule.metadata();
            return Err(ConfigError(format!(
                "{}:{}: rule {}: multiphase evaluation reads the request body only after a phase 1 rule's own phase, \
                 where its setvar does nothing; write it as phase:2, or read ARGS_GET or ARGS_GET_NAMES for the query \
                 only",
                meta.file, meta.line, meta.id
            )));
        }
        self.rules.finalize(self.waf_config.multiphase_evaluation);
        Waf::with_rules(
            self.waf_config,
            self.rules,
            self.error_log,
            self.debug_logger,
            self.audit_log,
            &self.audit_log_registry,
        )
    }

    /// Consume the parser and build a WAF from its configuration and compiled rules.
    ///
    /// Alias for [`Parser::compile`]: the audit writer opens on the first write or
    /// [`Waf::activate`].
    ///
    /// # Errors
    ///
    /// As [`Parser::compile`].
    pub fn into_waf(self) -> Result<Waf, ConfigError> {
        self.compile()
    }

    /// Set a callback that receives each matching rule with the `log` action and each retained engine event.
    ///
    /// An engine stop (see `Transaction::engine_events`) has rule ID `0`. A transaction keeps at most 16; later
    /// stops only increment `Transaction::engine_events_omitted` and do not invoke the callback.
    pub fn on_error_log(&mut self, log: impl Fn(&MatchedRule) + Send + Sync + 'static) {
        self.error_log = Some(ErrorLog::new(log));
    }

    /// Observe each top-level rule after it has been inserted while parsing SecLang.
    ///
    /// The host callback runs synchronously during [`Parser::from_string`] or
    /// [`Parser::from_file`], receives the inserted rule's metadata, and is not
    /// retained by the compiled [`Waf`]. A chain starter is observed once; chain
    /// members are not observed. This reports insertion events, not the final
    /// surviving rule set: with [`Parser::skip_failed_directives`], a starter
    /// may already have been reported when a later failed link discards the
    /// whole chain. Rejected rules are not observed. Calling this method again
    /// replaces the previous callback.
    ///
    /// The callback must not panic or attempt to mutate the rule set. The engine
    /// does not catch a panic; it propagates to the parsing caller, and partial
    /// parser state may remain. Unwinding from [`Parser::from_string`] skips its
    /// file/line restoration. Do not reuse a parser after an observer panic.
    pub fn on_rule(&mut self, observer: impl Fn(&RuleMetadata) + Send + Sync + 'static) {
        self.rule_observer = Some(Arc::new(observer));
    }

    /// Set a connector-owned sink for audit entries selected by `SecAuditEngine`.
    ///
    /// The callback receives the same parts, relevance decision, and phase-5 effects as
    /// a registered custom audit writer.
    pub fn on_audit_log(&mut self, log: impl Fn(&AuditLog) + Send + Sync + 'static) {
        self.audit_log = Some(AuditLogCallback::new(log));
    }

    /// Makes later parsing skip rule directives that fail, instead of stopping at the first
    /// one.
    ///
    /// Only `SecRule` failures are skipped, as Go Coraza does: a failing `SecAction`,
    /// `SecMarker`, configuration directive, `Include`, unknown directive, exhausted
    /// budget or input that ends inside a directive still ends the parse, which poisons the parser (see
    /// [`Parser::from_string`]). Use this to load a rule set the engine only partly supports. Each
    /// skipped directive's error is kept, in order, and returned by [`Parser::skipped`]. A chain
    /// with a skipped link is dropped whole. A configuration cannot turn this on:
    /// `SecIgnoreRuleCompilationErrors` is not a directive of this engine.
    pub fn skip_failed_directives(&mut self) {
        self.skip_failed = true;
    }

    /// Errors of the directives skipped so far; empty unless
    /// [`Parser::skip_failed_directives`] was called.
    pub fn skipped(&self) -> &[ParseError] {
        &self.skipped
    }

    /// Load-time warnings from the directives parsed so far, in parse order.
    ///
    /// A warning says a directive loaded but has no effect: `initcol` and `expirevar`
    /// (persistent collections are unsupported), or `block` with no applicable
    /// `SecDefaultAction`; that a comma may be missing in or after an action value; that
    /// the argument of `@streq`, `@within`, `@contains`, `@strmatch`, `@beginsWith` or
    /// `@endsWith` ends in a blank, which is compared too; that the argument of one of
    /// these names a host in a form that `SERVER_NAME` does not have, such as with capitals or
    /// a port; or that `@ipMatch` compares `SERVER_NAME` with an IPv6 address, which it holds
    /// in brackets; or that a `ctl` about a request body is in phase 2 or later, or one about a
    /// response body in phase 4 or later, where it has no effect.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Parse directives from a string.
    ///
    /// # Errors
    ///
    /// Returns an error with the directive location if parsing or compilation fails. The include budget described
    /// on [`Parser::from_file`] applies to the files that `data` includes.
    ///
    /// A failed call poisons the parser: every later `from_string`, `from_file`, [`Parser::compile`] or
    /// [`Parser::into_waf`] returns an error.
    ///
    /// # Example
    ///
    /// ```
    /// use coraza::seclang::Parser;
    ///
    /// let mut parser = Parser::new();
    /// parser.from_string("SecRuleEngine On")?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[expect(clippy::wrong_self_convention, reason = "Preserves the upstream Parser API name.")]
    pub fn from_string(&mut self, data: &str) -> ParseResult<()> {
        self.refuse_after_failure()?;
        self.included_files = 0;
        let old_file = std::mem::replace(&mut self.state.current_file, "_inline_".to_owned());
        let old_line = std::mem::take(&mut self.state.current_line);
        let result = self.parse_string(data);
        self.state.current_file = old_file;
        self.state.current_line = old_line;
        self.failed = result.as_ref().err().cloned();
        result
    }

    /// Parse directives from a file, or from each file a glob pattern matches.
    ///
    /// The entry file and every include are read from the parser's
    /// [`RuleData`](crate::rule_data::RuleData) source: a fresh
    /// [`Parser::new`] holds an empty [`Memory`](crate::rule_data::Memory), so
    /// a connector installs its rule files with
    /// [`with_rule_data`](Parser::with_rule_data) first.
    ///
    /// # Errors
    ///
    /// Returns an error with the file and directive location if reading, parsing, or
    /// compilation fails. A failed call poisons the parser, as for [`Parser::from_string`].
    ///
    /// A top-level parse reads at most 1024
    /// files through the source, including the entry file; files read by
    /// `@pmFromFile`, `@ipMatchFromFile` and `@validateSchema` come on top of
    /// that.
    ///
    /// # Example
    ///
    /// ```
    /// use std::sync::Arc;
    ///
    /// use coraza::{rule_data::Memory, seclang::Parser};
    ///
    /// let data = Memory::new([
    ///     ("rules.conf".to_owned(), b"SecRuleEngine On\n".to_vec()),
    ///     (
    ///         "rules/extra.conf".to_owned(),
    ///         b"SecWebAppId from_extra\n".to_vec(),
    ///     ),
    /// ]);
    /// let mut parser = Parser::new().with_rule_data(Arc::new(data));
    /// parser.from_file("rules.conf")?;
    /// parser.from_file("rules/*.conf")?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[expect(clippy::wrong_self_convention, reason = "Preserves the upstream Parser API name.")]
    pub fn from_file<P: AsRef<Path>>(&mut self, path: P) -> ParseResult<()> {
        self.refuse_after_failure()?;
        let state = self.state.clone();
        // A top-level call starts a new budget; nested includes share it.
        if self.include_count == 0 {
            self.included_files = 0;
        }
        let result = self.parse_file(path.as_ref());
        self.state = state;
        self.failed = result.as_ref().err().cloned();
        result
    }

    /// A failed parse leaves a partial rule set and chain state that nothing may build on.
    fn refuse_after_failure(&self) -> ParseResult<()> {
        match &self.failed {
            Some(first) => Err(ParseError::new(
                format!("{POISONED}: {}", first.message),
                first.line,
                first.file.clone(),
            )),
            None => Ok(()),
        }
    }

    fn parse_file(&mut self, path: &Path) -> ParseResult<()> {
        let base_dir = self.state.current_dir.clone();
        let pattern_path = if path.is_absolute() {
            path.to_path_buf()
        } else {
            Path::new(&base_dir).join(path)
        };
        let pattern = pattern_path.to_string_lossy();
        let files = if pattern.contains('*') {
            let files = self.rule_data.glob(&pattern).map_err(|error| {
                let failure = if error.kind() == io::ErrorKind::InvalidInput {
                    "failed to glob pattern"
                } else {
                    "failed to expand glob pattern"
                };
                self.error(format!("{failure} '{pattern}': {error}"))
            })?;
            if files.is_empty() {
                return Err(self.error(format!("glob pattern '{pattern}' matched no files")));
            }
            files
        } else {
            vec![pattern_path]
        };

        for file in files {
            if self.included_files >= MAX_INCLUDED_FILES {
                return Err(self.budget_error(format!(
                    "cannot read more than {MAX_INCLUDED_FILES} files in one top-level parse"
                )));
            }
            self.included_files += 1;
            let resolved_path = file.to_string_lossy().into_owned();
            let resolved = file;
            self.state.current_file.clone_from(&resolved_path);
            self.state.current_dir = resolved
                .parent()
                .map_or_else(|| ".".to_owned(), |parent| parent.to_string_lossy().into_owned());

            let content = read_to_string(self.rule_data.as_ref(), &resolved)
                .map_err(|error| self.error(format!("failed to read file '{resolved_path}': {error}")))?;
            let line = std::mem::take(&mut self.state.current_line);
            let result = self.parse_string(&content);
            self.state.current_line = line;
            self.state.current_dir.clone_from(&base_dir);
            result?;
        }
        Ok(())
    }

    /// Parse the directives of `data` one at a time, as the module doc describes.
    fn parse_string(&mut self, data: &str) -> ParseResult<()> {
        let mut input = data;
        loop {
            let start = input;
            let directive = written_directive(&mut input);
            // Count the consumed source, including lines inside a backtick block. `input`
            // is always a suffix of `start`, so its length gives the consumed prefix:
            // comparing the whole strings here is quadratic over a large configuration.
            let read = start.get(..start.len().saturating_sub(input.len())).unwrap_or_default();
            self.state.current_line += read.lines().count();
            let directive = match directive {
                Ok(Some(directive)) => directive,
                Ok(None) => return Ok(()),
                // Returned even when failed directives are skipped: what is missing from
                // this one is unknown.
                Err(message) => return Err(self.error(message.to_owned())),
            };

            // The dispatcher recognizes a directive name by the first space only and
            // requires an argument for rule directives. A line that would not dispatch
            // (tab-separated name, bare `SecAction`) must fall through and fail as Go
            // does instead of being consumed as a dropped link.
            let (rule_name, rule_options) = directive
                .as_ref()
                .split_once(' ')
                .unwrap_or_else(|| (directive.as_ref(), ""));
            let dispatches_as_rule = !rule_options.is_empty()
                && (rule_name.eq_ignore_ascii_case("secrule") || rule_name.eq_ignore_ascii_case("secaction"));
            if self.dropping_chain
                && dispatches_as_rule
                && let Some(has_chain) = super::rule_compiler::directive_chain_status(
                    &directive,
                    ActionCompileContext::default().with_actions(&self.custom_actions),
                )
            {
                self.skipped
                    .push(self.error("skipped because parsing failed while a rule chain was open".to_owned()));
                self.dropping_chain = has_chain;
                continue;
            }

            let ends_dropped_chain = self.dropping_chain
                && directive
                    .split_once(' ')
                    .map_or_else(|| directive.as_ref(), |(name, _)| name)
                    .eq_ignore_ascii_case("secmarker");
            match self.evaluate_line(&directive) {
                Ok(()) if ends_dropped_chain => self.dropping_chain = false,
                // A budget failure is not a directive the embedder may skip: continuing
                // would compile every remaining rule before rejecting it, or accept a
                // truncated include set. Only `SecRule` is skippable, as Go's
                // `SecIgnoreRuleCompilationErrors` applies to `SecRule` alone: a failing
                // `SecAction`, `SecMarker`, configuration directive or unknown directive
                // must still stop the parse.
                Err(e) if self.skip_failed && !self.budget_exhausted && skippable_directive(&directive) => {
                    let chain_status = super::rule_compiler::directive_chain_status(
                        &directive,
                        ActionCompileContext::default().with_actions(&self.custom_actions),
                    );
                    let discarded_chain = self.rules.discard_open_chain();
                    if let Some(has_chain) = chain_status {
                        self.dropping_chain = has_chain;
                    } else if discarded_chain {
                        self.dropping_chain = true;
                    }
                    self.skipped.push(e);
                },
                result => result?,
            }
        }
    }

    /// Evaluate a single complete directive line
    ///
    /// Extracts directive name and options, then dispatches to handler.
    fn evaluate_line(&mut self, line: &str) -> ParseResult<()> {
        if line.is_empty() || line.starts_with('#') {
            return Err(self.error("empty directive".to_owned()));
        }

        let (directive_name, options) = line.split_once(' ').unwrap_or((line, ""));
        let directive_lower = directive_name.to_lowercase();
        let opts = strip_wrapping_quotes(options).to_owned();

        if directive_lower == "include" {
            if self.include_count >= MAX_INCLUDE_RECURSION {
                return Err(self.budget_error(format!("include nesting exceeds {MAX_INCLUDE_RECURSION} levels")));
            }
            self.include_count += 1;
            let result = self.from_file(&opts);
            self.include_count -= 1;
            return result;
        }

        let Some(directive) = directive_handler(&directive_lower) else {
            return Err(self.error(format!("unknown directive \"{directive_name}\"")));
        };

        let adds_rule = matches!(directive_lower.as_str(), "secrule" | "secaction" | "secmarker");
        // Gate entry for a limit lowered after an earlier parse: a reused parser must not
        // compile one more rule, or read its operator data, before the post-handler check
        // rejects it.
        if adds_rule
            && let Some(limit) = self.rule_limit
            && self.rules.total_count() > limit
        {
            return Err(self.rule_limit_error(limit));
        }
        let result = match directive {
            Directive::WithArgument(_) if opts.is_empty() => Err("requires an argument".to_owned()),
            Directive::WithoutArgument(_) if !opts.is_empty() => Err("takes no argument".to_owned()),
            Directive::Ignored => Ok(()),
            Directive::WithArgument(handler) | Directive::WithoutArgument(handler) => handler(&mut DirectiveOptions {
                opts,
                config_dir: Path::new(&self.state.current_dir),
                file: &self.state.current_file,
                line: self.state.current_line,
                raw: line,
                written: options,
                waf_config: &mut self.waf_config,
                rules: &mut self.rules,
                default_actions: &mut self.default_actions,
                datasets: &mut self.datasets,
                custom_operators: &self.custom_operators,
                audit_log_registry: &self.audit_log_registry,
                action_compile_context: ActionCompileContext::with_transformations(&self.custom_transformations)
                    .with_actions(&self.custom_actions)
                    .with_body_processors(&self.custom_body_processors),
                rule_observer: self.rule_observer.as_deref(),
                rule_data: self.rule_data.as_ref(),
                response_mime_types_set: &mut self.response_mime_types_set,
                warnings: &mut self.warnings,
            }),
        };
        let result = result
            .map_err(|message| self.error(format!("failed to compile directive \"{directive_name}\": {message}")));
        if adds_rule
            && let Some(limit) = self.rule_limit
            && self.rules.total_count() > limit
        {
            return Err(self.rule_limit_error(limit));
        }
        result
    }

    /// An error at the current position.
    fn error(&self, message: String) -> ParseError {
        ParseError::new(message, self.state.current_line, self.state.current_file.clone())
    }

    /// A budget error at the current position.
    ///
    /// Budgets bound work and must never be skipped: continuing would make a
    /// truncated include set or rule set look like a successful parse.
    fn budget_error(&mut self, message: String) -> ParseError {
        self.budget_exhausted = true;
        self.error(message)
    }

    /// The budget error for an exhausted rule limit.
    fn rule_limit_error(&mut self, limit: usize) -> ParseError {
        self.budget_error(format!("rule limit of {limit} rules exceeded in one parse"))
    }
}

impl Default for Parser {
    fn default() -> Self {
        Self::new()
    }
}

/// The next directive, as written: its lines up to one not ending with `\`, joined
/// without their trailing backslashes, comments left out. A blank line also ends it, if it
/// ends with a newline. `None` if only blank lines, comments and lone backslashes are left.
///
/// A line ending with a backtick opens a block, which the next line starting with one
/// closes: the lines of the block are kept with their newline, `\` included, and blank
/// lines in it are left out.
///
/// Fails if the input ends in a block, or after a continued line with only comments and
/// blank space without a newline in between; then `input` is left after the continued
/// line, to locate the error there. Go Coraza evaluates a directive left continued.
fn written_directive<'i>(input: &mut &'i str) -> Result<Option<Cow<'i, str>>, &'static str> {
    // Borrowed while it is a single line
    let mut written = Cow::Borrowed("");
    let mut after_continued = *input;
    loop {
        let Ok(mut line) = line(input) else {
            if written.is_empty() {
                return Ok(None);
            }
            *input = after_continued;
            return Err("directive continued with \\ past the end of the input");
        };
        // Blank space the input ends in, without a newline, may be a cut indentation.
        let ended = !input.is_empty() || after_continued.ends_with('\n');
        if line.is_empty() && ended && !written.is_empty() {
            return Ok(Some(Cow::Owned(written.trim_end().to_owned())));
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.ends_with('`') {
            let Ok((inside, closing)) = backtick_block(input) else {
                return Err("backticks left open");
            };
            for line in [line].into_iter().chain(inside) {
                written += line;
                written += "\n";
            }
            line = closing;
        }
        // Only the continuation backslash is removed, as Go's reader does: a line ending
        // in two keeps one.
        written += line.strip_suffix('\\').unwrap_or(line);
        if !line.ends_with('\\') {
            return Ok(Some(written));
        }
        after_continued = *input;
    }
}

/// Whether a failed directive may be skipped rather than ending the parse.
///
/// Go Coraza's `SecIgnoreRuleCompilationErrors` is read only by its `SecRule` handler
/// (`internal/seclang/directives.go:186-206`, v3.8.1). `SecAction` and `SecMarker`
/// return their errors unconditionally, as do configuration and `Include` failures.
fn skippable_directive(line: &str) -> bool {
    // Match `evaluate_line` exactly: the directive name ends at the first ASCII space,
    // not at a tab or other whitespace. A tab-separated `SecRule` is an unknown
    // directive to the dispatcher and must not be skipped.
    let (name, _) = line.split_once(' ').unwrap_or((line, ""));
    name.eq_ignore_ascii_case("secrule")
}

/// What follows the line opening a backtick block: the lines inside it, then the one
/// closing it, which starts with a backtick.
fn backtick_block<'i>(input: &mut &'i str) -> ModalResult<(Vec<&'i str>, &'i str), EmptyError> {
    let closing = content_line.verify(|line: &str| line.starts_with('`'));
    repeat_till(0.., content_line, closing).parse_next(input)
}

/// The next line, trimmed, that is neither blank nor a comment.
fn content_line<'i>(input: &mut &'i str) -> ModalResult<&'i str, EmptyError> {
    loop {
        let line = line(input)?;
        if !(line.is_empty() || line.starts_with('#')) {
            return Ok(line);
        }
    }
}

/// The next line, trimmed.
fn line<'i>(input: &mut &'i str) -> ModalResult<&'i str, EmptyError> {
    not(eof).parse_next(input)?;
    alt((terminated(take_until(0.., '\n'), '\n'), rest))
        .map(str::trim)
        .parse_next(input)
}

/// Handler of the directive with the given lowercase name; `None` if unknown.
///
/// `Include` is handled by the parser itself.
fn directive_handler(name: &str) -> Option<Directive> {
    use Directive::{Ignored, WithArgument, WithoutArgument};
    let directive = match name {
        "secrule" => WithArgument(directive_sec_rule),
        "secaction" => WithArgument(directive_sec_action),
        "secmarker" => WithArgument(directive_sec_marker),
        "secdefaultaction" => WithArgument(directive_sec_default_action),
        "secdataset" => WithArgument(directive_sec_dataset),
        "secruleremovebyid" => WithArgument(directive_sec_rule_remove_by_id),
        "secruleremovebymsg" => WithArgument(directive_sec_rule_remove_by_msg),
        "secruleremovebytag" => WithArgument(directive_sec_rule_remove_by_tag),
        "secruleupdateactionbyid" => WithArgument(directive_sec_rule_update_action_by_id),
        "secruleupdatetargetbyid" => WithArgument(directive_sec_rule_update_target_by_id),
        "secruleupdatetargetbytag" => WithArgument(directive_sec_rule_update_target_by_tag),
        "secruleengine" => WithArgument(directive_sec_rule_engine),
        "secrequestbodyaccess" => WithArgument(directive_sec_request_body_access),
        "secresponsebodyaccess" => WithArgument(directive_sec_response_body_access),
        "secrequestbodylimit" => WithArgument(directive_sec_request_body_limit),
        "secrequestbodylimitaction" => WithArgument(directive_sec_request_body_limit_action),
        "secdebugloglevel" => WithArgument(directive_sec_debug_log_level),
        "secwebappid" => WithArgument(directive_sec_web_app_id),
        "seccomponentsignature" => WithArgument(directive_sec_component_signature),
        "secserversignature" => WithArgument(directive_sec_server_signature),
        "secsensorid" => WithArgument(directive_sec_sensor_id),
        "secresponsebodylimit" => WithArgument(directive_sec_response_body_limit),
        "secresponsebodylimitaction" => WithArgument(directive_sec_response_body_limit_action),
        "secrequestbodynofileslimit" => WithArgument(directive_sec_request_body_no_files_limit),
        "secargumentslimit" => WithArgument(directive_sec_arguments_limit),
        "secuploadfilelimit" => WithArgument(directive_sec_upload_file_limit),
        "secauditengine" => WithArgument(directive_sec_audit_engine),
        "secauditlog" => WithArgument(directive_sec_audit_log),
        "secauditlogformat" => WithArgument(directive_sec_audit_log_format),
        "secauditlogparts" => WithArgument(directive_sec_audit_log_parts),
        "secauditlogtype" => WithArgument(directive_sec_audit_log_type),
        "secauditlogrelevantstatus" => WithArgument(directive_sec_audit_log_relevant_status),
        "secrxprefilter" => WithArgument(directive_sec_rx_pre_filter),
        "secrequestbodyjsondepthlimit" => WithArgument(directive_sec_request_body_json_depth_limit),
        "secresponsebodyjsondepthlimit" => WithArgument(directive_sec_response_body_json_depth_limit),
        "secresponsebodymimetype" => WithArgument(directive_sec_response_body_mime_type),
        "secdatadir" => WithArgument(directive_sec_data_dir),
        "seccollectiontimeout" => WithArgument(directive_sec_collection_timeout),
        "secdebuglog" => WithArgument(directive_sec_debug_log),
        "secremoterulesfailaction" => WithArgument(directive_sec_remote_rules_fail_action),
        "secresponsebodymimetypesclear" => WithoutArgument(directive_sec_response_body_mime_types_clear),
        "secremoterules" => WithArgument(directive_sec_remote_rules),
        "secargumentseparator"
        | "secconnengine"
        | "secconnreadstatelimit"
        | "secconnwritestatelimit"
        | "seccookieformat"
        | "secgsblookupdb"
        | "sechashengine"
        | "sechashkey"
        | "sechashmethodpm"
        | "sechashmethodrx"
        | "sechashparam"
        | "sechttpblkey"
        | "secpcrematchlimit"
        | "secpcrematchlimitrecursion"
        | "secruleperftime"
        | "secrulescript"
        | "sectmpdir"
        | "secunicodemap" => Ignored,
        _ => return None,
    };
    Some(directive)
}

/// `On` or `Off`, any case.
fn parse_boolean(value: &str) -> Result<bool, String> {
    match value.to_lowercase().as_str() {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err(format!("expected On or Off, got: {value}")),
    }
}

/// Adds a compiled rule, noting where it was written; fails on compile errors and
/// duplicate ids.
fn add_rule(options: &mut DirectiveOptions<'_>, rule: Result<Rule, CompileError>) -> Result<(), String> {
    let mut rule = rule.map_err(|e| e.message)?;
    let metadata = rule.metadata_mut();
    options.warnings.append(&mut metadata.warnings);
    options.file.clone_into(&mut metadata.file);
    metadata.line = options.line;
    options.raw.clone_into(&mut metadata.raw);
    let multiphase_evaluation = options.waf_config.multiphase_evaluation;
    options.rules.record_multiphase_evaluation(multiphase_evaluation)?;
    options.rules.add(rule, multiphase_evaluation, options.rule_observer)?;
    // Once the chain of the rule is whole.
    let whole = |head: &&Rule| !head.chain.last().unwrap_or(head).metadata().has_chain;
    let added = options.rules.iter().last().filter(whole);
    options.warnings.extend(added.into_iter().flat_map(late_body_ctls));
    Ok(())
}

/// The warnings of each body `ctl` of a chain that comes after its body.
fn late_body_ctls(head: &Rule) -> impl Iterator<Item = String> {
    #[cfg(test)]
    LATE_CTL_SCANS.with(|scans| scans.set(scans.get().saturating_add(1)));
    let (id, phase) = (head.metadata().id, head.metadata().phase);
    let links = std::iter::once(head).chain(&head.chain);
    links.flat_map(Rule::actions).filter_map(move |action| {
        let late = action.body_ctl_too_late().filter(|late| phase >= *late)?;
        Some(format!(
            "rule {id}: ctl:{} has no effect in phase {}: the body is already read; write it before phase {}",
            action.argument,
            phase.as_int(),
            late.as_int()
        ))
    })
}

/// `SecRule` VARIABLES "OPERATOR" "ACTIONS"
fn directive_sec_rule(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    options.rules.record_compilation();
    let context = OperatorContext {
        base_dir: options.config_dir,
        datasets: options.datasets,
        custom: (!options.custom_operators.is_empty()).then_some(options.custom_operators),
        rule_data: options.rule_data,
    };
    let rule = compile_sec_rule_in(
        &options.opts,
        &context,
        options.default_actions,
        options.action_compile_context,
        options.waf_config,
    );
    add_rule(options, rule)
}

/// `SecAction` "ACTIONS"
fn directive_sec_action(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    options.rules.record_compilation();
    // `opts` has lost its outer quotes, which tell where a quoted list ends
    let rule = compile_sec_action_in(options.written, options.default_actions, options.action_compile_context);
    add_rule(options, rule)
}

/// `SecDefaultAction` "ACTIONS"
///
/// Sets the actions that rules of the phase named in ACTIONS, from here on, merge their
/// own with; `block` takes the disruptive one.
fn directive_sec_default_action(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    options
        .default_actions
        .add(&options.opts, options.action_compile_context, options.warnings)
        .map_err(|e| e.message)
}

/// `SecMarker` LABEL
fn directive_sec_marker(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    options.rules.record_compilation();
    // Not `opts`, which can have lost a pair of single quotes
    let rule = compile_sec_marker(options.written);
    add_rule(options, rule)
}

/// Splits `ARGUMENTS LAST` at its last argument, which may be double-quoted and then
/// hold spaces. Quotes around either part are removed.
fn split_last_argument(opts: &str) -> Option<(&str, &str)> {
    let opts = opts.trim();
    let (rest, last) = match opts.strip_suffix('"') {
        Some(quoted) => quoted.rsplit_once('"')?,
        None => opts.rsplit_once(char::is_whitespace)?,
    };
    let rest = rest.trim().trim_matches('"');
    let last = last.trim_matches('"');
    (!rest.is_empty() && !last.is_empty()).then_some((rest, last))
}

/// Parses a rule id (`942100`) or an inclusive range of them (`942100-942199`).
fn parse_id_range(spec: &str) -> Result<RangeInclusive<i32>, String> {
    let parse = |id: &str| {
        id.parse::<i32>()
            .map_err(|_error| format!("invalid rule id or range: {spec}"))
    };
    let range = match spec.split_once('-') {
        Some((start, end)) => parse(start)?..=parse(end)?,
        None => parse(spec).map(|id| id..=id)?,
    };
    if range.is_empty() {
        return Err(format!("invalid rule id range: {spec}"));
    }
    Ok(range)
}

/// `SecRuleRemoveById` ID|RANGE...
///
/// Removes the rules defined so far with the given ids or in the inclusive ranges.
fn directive_sec_rule_remove_by_id(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    for spec in options.opts.split_whitespace() {
        let range = parse_id_range(spec)?;
        options.rules.delete_by_range(*range.start(), *range.end());
    }
    Ok(())
}

/// `SecRuleRemoveByMsg` MSG
///
/// Removes the rules defined so far whose `msg` is MSG, as written.
fn directive_sec_rule_remove_by_msg(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    options.rules.delete_by_msg(&options.opts);
    Ok(())
}

/// `SecRuleRemoveByTag` TAG
///
/// Removes the rules defined so far tagged TAG.
fn directive_sec_rule_remove_by_tag(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    options.rules.delete_by_tag(&options.opts);
    Ok(())
}

/// `SecRuleUpdateActionById` ID|RANGE... "ACTIONS"
///
/// Applies ACTIONS to the rules with the given ids or in the given inclusive ranges, as
/// if appended to each rule's own, without the defaults of `SecDefaultAction`: a
/// disruptive action replaces the rule's. A single id must name a rule defined earlier.
fn directive_sec_rule_update_action_by_id(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    let (ids, actions) =
        split_last_argument(&options.opts).ok_or("syntax error: SecRuleUpdateActionById ID \"ACTIONS\"")?;
    // Collect warnings from the staged copy only; a failed update must not publish
    // warnings for actions that never reach the live rule set.
    let mut added_warnings = Vec::new();
    let actions = parse_actions(actions, options.action_compile_context, &mut added_warnings).map_err(|e| e.message)?;

    if actions.iter().any(|action| action.key == "id") {
        let ranges = ids
            .split_whitespace()
            .map(parse_id_range)
            .collect::<Result<Vec<_>, _>>()?;
        let action_compile_context = options.action_compile_context;
        let default_actions = &*options.default_actions;
        options.rules.update_by_id_ranges(&ranges, |rule| {
            let first_warning = rule.metadata().warnings.len();
            let late: Vec<String> = late_body_ctls(rule).collect();
            apply_actions(rule, &actions, true, false, action_compile_context).map_err(|e| e.message)?;
            warn_block_without_default(rule, default_actions);
            added_warnings.extend(rule.metadata_mut().warnings.split_off(first_warning));
            added_warnings.extend(late_body_ctls(rule).filter(|warning| !late.contains(warning)));
            Ok(())
        })?;
    } else {
        let mut staged_rules = Vec::new();
        let mut staged_indices = HashMap::new();
        for spec in ids.split_whitespace() {
            let range = parse_id_range(spec)?;
            let indices = options.rules.indices_by_id_range(*range.start(), *range.end());
            if indices.is_empty() && range.start() == range.end() {
                return Err(format!("rule {} not found", range.start()));
            }
            for index in indices {
                let staged_index = if let Some(&staged_index) = staged_indices.get(&index) {
                    staged_index
                } else {
                    let Some(rule) = options.rules.rule_at(index).cloned() else {
                        continue;
                    };
                    let staged_index = staged_rules.len();
                    staged_rules.push((index, rule));
                    staged_indices.insert(index, staged_index);
                    staged_index
                };
                let Some((_, rule)) = staged_rules.get_mut(staged_index) else {
                    continue;
                };
                let first_warning = rule.metadata().warnings.len();
                let late: Vec<String> = late_body_ctls(rule).collect();
                apply_actions(rule, &actions, true, false, options.action_compile_context).map_err(|e| e.message)?;
                warn_block_without_default(rule, options.default_actions);
                added_warnings.extend(rule.metadata_mut().warnings.split_off(first_warning));
                added_warnings.extend(late_body_ctls(rule).filter(|warning| !late.contains(warning)));
            }
        }
        for (index, rule) in staged_rules {
            options.rules.replace_rule(index, rule);
        }
    }
    options.warnings.append(&mut added_warnings);
    Ok(())
}

/// `SecRuleUpdateTargetById` ID|RANGE... "VARIABLES"
///
/// Adds VARIABLES to the rules with the given ids or in the given inclusive ranges, as
/// if appended to each rule's own: `!ARGS:id` excludes a key. An id or range that names
/// no rule defined earlier is ignored, as in Go Coraza's update path, where
/// `SecRuleUpdateTargetById 13-15 16 18 "!ARGS:t2"` applies to whatever of 13 to 16
/// exists.
fn directive_sec_rule_update_target_by_id(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    let (ids, variables) =
        split_last_argument(&options.opts).ok_or("syntax error: SecRuleUpdateTargetById ID \"VARIABLES\"")?;
    let multiphase_evaluation = options.waf_config.multiphase_evaluation;
    options.rules.record_multiphase_evaluation(multiphase_evaluation)?;
    let variables = VariableList::parse(variables).map_err(|e| e.message)?;

    for spec in ids.split_whitespace() {
        let range = parse_id_range(spec)?;
        for index in options.rules.indices_by_id_range(*range.start(), *range.end()) {
            if let Some(rule_variables) = options.rules.variables_at_mut(index) {
                variables.apply_to(rule_variables, multiphase_evaluation);
            }
        }
    }
    Ok(())
}

/// TAG and TARGETS of `SecRuleUpdateTargetByTag`, as written: each in double quotes (a
/// backslash escapes the next character), in single quotes, or bare up to a blank.
fn tag_and_targets(arguments: &str) -> Option<(&str, &str)> {
    fn quoted<'i>(input: &mut &'i str) -> winnow::Result<&'i str, EmptyError> {
        alt((double_quoted, delimited('\'', take_till(0.., '\''), '\''))).parse_next(input)
    }
    fn bare<'i>(input: &mut &'i str) -> winnow::Result<&'i str, EmptyError> {
        // A quote left at the end is a typo: `t"` does not name the tag `t"`, nor `!ARGS:x"` the
        // key `x"`
        preceded(not(one_of(['"', '\''])), take_till(1.., char::is_whitespace))
            .verify(|word: &str| !word.ends_with('"'))
            .parse_next(input)
    }
    separated_pair(
        alt((quoted, bare)),
        take_while(1.., char::is_whitespace),
        alt((quoted, bare)),
    )
    .parse(arguments)
    .ok()
    // Go Coraza reads `" t"` as `t` and `"ARGS:q "` as `ARGS:q`: refuse the blank rather than keep it
    .filter(|(tag, targets): &(&str, &str)| {
        !tag.is_empty() && !targets.is_empty() && !tag.starts_with(char::is_whitespace) && targets.trim() == *targets
    })
}

/// `SecRuleUpdateTargetByTag` TAG "VARIABLES"
///
/// Adds VARIABLES to every rule tagged TAG, as [`directive_sec_rule_update_target_by_id`]
/// does.
fn directive_sec_rule_update_target_by_tag(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    // Not `opts`: it has lost the quotes of TAG and VARIABLES when both use the same ones
    let arguments = options.written.trim();
    let (tag, variables) = tag_and_targets(arguments).ok_or_else(|| {
        // Without quotes in the first two words, a third is likely the rest of a TAG with a blank
        let mut words = arguments.split_whitespace();
        let blank_in_tag = words.by_ref().take(2).all(|word| !word.contains(['"', '\''])) && words.next().is_some();
        let hint = if blank_in_tag {
            "; quote a TAG that has a blank"
        } else {
            ""
        };
        format!("syntax error: SecRuleUpdateTargetByTag TAG \"VARIABLES\"{hint}")
    })?;
    let multiphase_evaluation = options.waf_config.multiphase_evaluation;
    options.rules.record_multiphase_evaluation(multiphase_evaluation)?;
    let variables = VariableList::parse(variables).map_err(|e| e.message)?;

    options.rules.update_by_tag(tag, |rule_variables| {
        variables.apply_to(rule_variables, multiphase_evaluation);
    });
    Ok(())
}

/// `SecDataset` NAME `ITEMS`
///
/// Defines (or replaces) dataset NAME: one item per line of ITEMS, between backticks
/// and over several lines; blank lines and `#` comments are skipped.
fn directive_sec_dataset(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    let (name, items) = options
        .opts
        .split_once(char::is_whitespace)
        .ok_or("syntax error: SecDataset NAME `ITEMS`")?;
    let items = items
        .trim()
        .trim_matches('`')
        .lines()
        .map(str::trim)
        .filter(|item| !item.is_empty() && !item.starts_with('#'))
        .map(str::to_owned)
        .collect();
    options.datasets.insert(name.to_owned(), items);
    Ok(())
}

/// `SecRuleEngine` On|Off|DetectionOnly
///
/// Configures the rules engine.
fn directive_sec_rule_engine(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    let status = RuleEngineStatus::from_str(&options.opts).map_err(|e| e.to_string())?;

    options.waf_config.rule_engine = status;
    Ok(())
}

/// `SecRequestBodyAccess` On|Off
///
/// Configures whether request bodies will be buffered and processed.
fn directive_sec_request_body_access(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    let value = parse_boolean(&options.opts.to_lowercase())?;

    options.waf_config.request_body_access = value;
    Ok(())
}

/// `SecResponseBodyAccess` On|Off
///
/// Configures whether response bodies will be buffered and processed.
fn directive_sec_response_body_access(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    let value = parse_boolean(&options.opts.to_lowercase())?;

    options.waf_config.response_body_access = value;
    Ok(())
}

/// `SecRequestBodyLimit` `LIMIT_IN_BYTES`
///
/// Configures the maximum request body size.
fn directive_sec_request_body_limit(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    let limit = options
        .opts
        .parse::<i64>()
        .map_err(|e| format!("invalid limit value: {e}"))?;

    options.waf_config.request_body_limit = limit;
    Ok(())
}

/// `SecRequestBodyLimitAction` Reject|ProcessPartial
///
/// Controls what happens when request body limit is reached.
fn directive_sec_request_body_limit_action(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    let action = match options.opts.to_lowercase().as_str() {
        "reject" => BodyLimitAction::Reject,
        "processpartial" => BodyLimitAction::ProcessPartial,
        _ => {
            return Err(format!(
                "invalid SecRequestBodyLimitAction value: {} (expected Reject or ProcessPartial)",
                options.opts
            ));
        },
    };

    options.waf_config.request_body_limit_action = action;
    Ok(())
}

/// `SecDebugLogLevel` [0-9]
///
/// Configures the verboseness of the debug log.
fn directive_sec_debug_log_level(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    let level = options
        .opts
        .parse::<u8>()
        .map_err(|e| format!("invalid debug log level: {e}"))?;

    if level > 9 {
        return Err(format!("debug log level must be 0-9, got {level}"));
    }

    options.waf_config.debug_log_level = level;
    Ok(())
}

/// `SecWebAppId ID`
///
/// Configures the web application ID.
fn directive_sec_web_app_id(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    options.waf_config.web_app_id.clone_from(&options.opts);
    Ok(())
}

/// `SecComponentSignature` `COMPONENT_NAME/X.Y.Z (COMMENT)`
///
/// Appends component signature to the Coraza signature.
fn directive_sec_component_signature(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    options.waf_config.component_names.push(options.opts.clone());
    Ok(())
}

/// `SecServerSignature signature`
///
/// Sets the server signature that will be sent in the Server response header.
fn directive_sec_server_signature(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    options.waf_config.server_signature.clone_from(&options.opts);
    Ok(())
}

/// `SecSensorID id`
///
/// Sets the sensor ID that will identify this WAF instance in a cluster.
fn directive_sec_sensor_id(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    options.waf_config.sensor_id.clone_from(&options.opts);
    Ok(())
}

/// `SecResponseBodyLimit` `limit_in_bytes`
///
/// Sets the maximum response body size that will be buffered.
fn directive_sec_response_body_limit(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    let limit = options
        .opts
        .parse::<i64>()
        .map_err(|e| format!("invalid response body limit: {e}"))?;

    options.waf_config.response_body_limit = limit;
    Ok(())
}

/// `SecResponseBodyLimitAction` [Reject|ProcessPartial]
///
/// Controls what happens when response body limit is reached.
fn directive_sec_response_body_limit_action(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    let action = match options.opts.to_lowercase().as_str() {
        "reject" => BodyLimitAction::Reject,
        "processpartial" => BodyLimitAction::ProcessPartial,
        _ => {
            return Err(format!("invalid SecResponseBodyLimitAction value: {}", options.opts));
        },
    };

    options.waf_config.response_body_limit_action = action;
    Ok(())
}

/// `SecRequestBodyNoFilesLimit` `limit_in_bytes`
///
/// Sets the limit for request body excluding files.
fn directive_sec_request_body_no_files_limit(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    let limit = options
        .opts
        .parse::<i64>()
        .map_err(|e| format!("invalid no-files limit: {e}"))?;

    options.waf_config.request_body_no_files_limit = limit;
    Ok(())
}

/// `SecArgumentsLimit limit`
///
/// Sets the maximum number of ARGS that will be accepted.
fn directive_sec_arguments_limit(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    let limit = options
        .opts
        .parse::<usize>()
        .map_err(|e| format!("invalid arguments limit: {e}"))?;

    if limit == 0 {
        return Err("arguments limit must be greater than 0".to_owned());
    }

    options.waf_config.argument_limit = limit;
    Ok(())
}

/// `SecUploadFileLimit limit`
///
/// Sets the maximum number of files that will be processed in a multipart request.
fn directive_sec_upload_file_limit(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    let limit = options
        .opts
        .parse::<usize>()
        .map_err(|e| format!("invalid upload file limit: {e}"))?;

    options.waf_config.upload_file_limit = limit;
    Ok(())
}

/// `SecAuditEngine` [On|Off|RelevantOnly]
///
/// Configures the audit logging engine.
fn directive_sec_audit_engine(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    let status = AuditEngineStatus::from_str(&options.opts).map_err(|_error| {
        format!(
            "invalid SecAuditEngine value: {} (expected On, Off, or RelevantOnly)",
            options.opts
        )
    })?;

    options.waf_config.audit_engine = status;
    Ok(())
}

/// `SecAuditLog` target
///
/// Sets the audit log target. This build has no built-in writers; a registered
/// custom `SecAuditLogType` writer decides what the target means.
fn directive_sec_audit_log(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    options.waf_config.audit_log.clone_from(&options.opts);
    Ok(())
}

/// `SecAuditLogFormat` Native|JSON|JSONLegacy|OCSF
fn directive_sec_audit_log_format(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    if options.audit_log_registry.formatter(&options.opts).is_some() {
        options.waf_config.audit_log_custom_format = Some(options.opts.to_ascii_lowercase());
        options.waf_config.audit_log_format = AuditLogFormat::Native;
    } else {
        let format = AuditLogFormat::from_str(&options.opts).map_err(|e| e.to_string())?;
        options.waf_config.audit_log_custom_format = None;
        options.waf_config.audit_log_format = format;
    }
    Ok(())
}

/// `SecAuditLogParts` PARTS, e.g. `ABCFHZ`
fn directive_sec_audit_log_parts(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    options.waf_config.audit_log_parts = parse_audit_log_parts(&options.opts).map_err(|e| e.to_string())?;
    Ok(())
}

/// `SecAuditLogType` serial or the name of a registered custom writer
fn directive_sec_audit_log_type(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    if options.audit_log_registry.writer(&options.opts).is_some() {
        options.waf_config.audit_log_custom_type = Some(options.opts.to_ascii_lowercase());
    } else if options.opts.eq_ignore_ascii_case("serial") {
        // This build has no built-in writer, so the built-in name selects nothing.
        options.waf_config.audit_log_custom_type = None;
    } else {
        return Err(format!("invalid audit log type: {}", options.opts));
    }
    Ok(())
}

/// `SecAuditLogRelevantStatus` REGEX
fn directive_sec_audit_log_relevant_status(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    regex::Regex::new(&options.opts).map_err(|e| format!("invalid regular expression: {e}"))?;
    options.waf_config.audit_log_relevant_status.clone_from(&options.opts);
    Ok(())
}

/// `SecRxPreFilter` On|Off
///
/// In Go Coraza it lets `@rx` skip a regex that can't match, a speed-up only. The
/// regex engine here does that on its own, so the setting is checked and has no effect.
fn directive_sec_rx_pre_filter(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    parse_boolean(&options.opts).map(|_| ())
}

/// A positive integer argument.
fn parse_positive(opts: &str) -> Result<usize, String> {
    match opts.parse::<usize>() {
        Ok(value) if value > 0 => Ok(value),
        _ => Err(format!("expected a positive integer, got: {opts}")),
    }
}

/// `SecRequestBodyJsonDepthLimit` LIMIT
fn directive_sec_request_body_json_depth_limit(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    options.waf_config.request_body_json_depth_limit = parse_positive(&options.opts)?;
    Ok(())
}

/// `SecResponseBodyJsonDepthLimit` LIMIT
fn directive_sec_response_body_json_depth_limit(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    options.waf_config.response_body_json_depth_limit = parse_positive(&options.opts)?;
    Ok(())
}

/// `SecResponseBodyMimeType` TYPE...
///
/// Adds response content types whose body is inspected; the first directive replaces the
/// default ones. Each type may be quoted on its own.
fn directive_sec_response_body_mime_type(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    let types: Vec<String> = options
        .opts
        .split_whitespace()
        .map(|mime| mime.trim_matches(['"', '\'']))
        .filter(|mime| !mime.is_empty())
        .map(str::to_owned)
        .collect();
    if types.is_empty() {
        return Err("expected a content type".to_owned());
    }
    if !std::mem::replace(options.response_mime_types_set, true) {
        options.waf_config.response_body_mime_types.clear();
    }
    options.waf_config.response_body_mime_types.extend(types);
    Ok(())
}

/// `SecDebugLog` PATH
fn directive_sec_debug_log(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    options.waf_config.debug_log.clone_from(&options.opts);
    Ok(())
}


/// `SecRemoteRulesFailAction` Abort|Warn
///
/// Checked, and has no effect: `SecRemoteRules` isn't supported, as in Go Coraza.
fn directive_sec_remote_rules_fail_action(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    match options.opts.to_lowercase().as_str() {
        "abort" | "warn" => Ok(()),
        _ => Err(format!("expected Abort or Warn, got: {}", options.opts)),
    }
}

/// `SecRemoteRules` KEY URL
///
/// Not supported, as in Go Coraza: loading rules over the network is left to the
/// embedder.
fn directive_sec_remote_rules(_options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    Err("not supported".to_owned())
}

/// `SecResponseBodyMimeTypesClear`
///
/// Empties the response content types, the default ones included.
fn directive_sec_response_body_mime_types_clear(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    options.waf_config.response_body_mime_types.clear();
    Ok(())
}

/// `SecDataDir directory`
///
/// Sets the directory for storing data files.
fn directive_sec_data_dir(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    options.waf_config.data_dir.clone_from(&options.opts);
    Ok(())
}

/// `SecCollectionTimeout seconds`
///
/// Sets the timeout for IP/SESSION/USER collections.
fn directive_sec_collection_timeout(options: &mut DirectiveOptions<'_>) -> Result<(), String> {
    let timeout = options
        .opts
        .parse::<i64>()
        .map_err(|e| format!("invalid collection timeout: {e}"))?;

    options.waf_config.collection_timeout = timeout;
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// Rules scanned for a late body `ctl` on this thread, which a test bounds.
    static LATE_CTL_SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "parser tests use fixed directives and temporary fixtures"
)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::rule_data::Memory;

    #[test]
    fn test_parser_new() {
        let parser = Parser::new();
        assert_eq!(parser.state.current_line, 0);
    }

    #[test]
    fn test_split_last_argument() {
        assert_eq!(split_last_argument("1 2 ARGS"), Some(("1 2", "ARGS")));
        assert_eq!(split_last_argument(r#"1 "!ARGS:a b""#), Some(("1", "!ARGS:a b")));
        // As left by the parser once it removed the quotes around the whole argument
        assert_eq!(split_last_argument(r#"tag" "!ARGS:a"#), Some(("tag", "!ARGS:a")));
        assert_eq!(split_last_argument("ARGS"), None);
    }

    #[test]
    fn test_parse_id_range() {
        assert_eq!(parse_id_range("5"), Ok(5..=5));
        assert_eq!(parse_id_range("5-9"), Ok(5..=9));
        assert!(parse_id_range("9-5").is_err());
        assert!(parse_id_range("-5").is_err());
        assert!(parse_id_range("a").is_err());
    }

    #[test]
    fn rule_observer_sees_only_top_level_rules_in_source_order() {
        let ids = Arc::new(Mutex::new(Vec::new()));
        let observed_ids = Arc::clone(&ids);
        let mut parser = Parser::new();
        parser.on_rule(move |metadata| observed_ids.lock().unwrap().push(metadata.id()));

        parser
            .from_string(
                "SecRule ARGS \"@contains a\" \"id:1,phase:1,log,chain\"\n\
                 SecRule ARGS \"@contains b\" \"id:2,phase:1,log,chain\"\n\
                 SecRule ARGS \"@contains c\" \"id:3,phase:1,log\"\n\
                 SecAction \"id:4,pass\"",
            )
            .unwrap();

        assert_eq!(*ids.lock().unwrap(), [1, 4]);
    }

    #[test]
    fn rule_observer_sees_secmarker_after_chain_starter_like_go() {
        let observations = Arc::new(Mutex::new(Vec::new()));
        let observed = Arc::clone(&observations);
        let mut parser = Parser::new();
        parser.on_rule(move |metadata| {
            observed
                .lock()
                .unwrap()
                .push((metadata.id(), metadata.sec_mark.clone()));
        });

        parser
            .from_string(
                "SecRule ARGS \"@contains a\" \"id:1,phase:1,log,chain\"\n\
                 SecMarker END",
            )
            .unwrap();

        assert_eq!(*observations.lock().unwrap(), [(1, None), (0, Some("END".to_owned()))]);
    }

    #[test]
    fn rule_observer_sees_included_rules_in_source_order() {
        let data = Memory::new([
            (
                "included.conf".to_owned(),
                b"SecRule ARGS \"@contains a\" \"id:2,phase:1,log,chain\"\n\
                  SecRule ARGS \"@contains b\" \"id:3,phase:1,log\"\n"
                    .to_vec(),
            ),
            (
                "main.conf".to_owned(),
                b"SecAction \"id:1,pass\"\nInclude included.conf\nSecAction \"id:4,pass\"".to_vec(),
            ),
        ]);

        let ids = Arc::new(Mutex::new(Vec::new()));
        let observed_ids = Arc::clone(&ids);
        let mut parser = Parser::new().with_rule_data(Arc::new(data));
        parser.on_rule(move |metadata| observed_ids.lock().unwrap().push(metadata.id()));
        parser.from_file("main.conf").unwrap();

        assert_eq!(*ids.lock().unwrap(), [1, 2, 4]);
    }

    #[test]
    fn rule_observer_does_not_see_a_rejected_duplicate() {
        let ids = Arc::new(Mutex::new(Vec::new()));
        let observed_ids = Arc::clone(&ids);
        let mut parser = Parser::new();
        parser.on_rule(move |metadata| observed_ids.lock().unwrap().push(metadata.id()));

        let error = parser
            .from_string("SecAction \"id:1,pass\"\nSecAction \"id:1,pass\"")
            .unwrap_err();

        assert_eq!(error.line, 2);
        assert!(error.message.contains("duplicated rule id 1"), "{error:?}");
        assert_eq!(*ids.lock().unwrap(), [1]);
    }

    #[test]
    fn rule_observer_does_not_see_a_disruptive_chain_link_or_discarded_links() {
        let ids = Arc::new(Mutex::new(Vec::new()));
        let observed_ids = Arc::clone(&ids);
        let mut parser = Parser::new();
        parser.skip_failed_directives();
        parser.on_rule(move |metadata| observed_ids.lock().unwrap().push(metadata.id()));

        parser
            .from_string(
                "SecRule ARGS \"@contains a\" \"id:1,phase:1,deny,chain\"\n\
                 SecRule ARGS \"@contains b\" \"id:2,phase:1,deny,chain\"\n\
                 SecRule ARGS \"@contains c\" \"id:3,phase:1,pass\"\n\
                 SecAction \"id:4,pass\"",
            )
            .unwrap();

        assert_eq!(*ids.lock().unwrap(), [1, 4]);
        assert!(parser.skipped()[0].message.contains("disruptive actions"));
        assert_eq!(parser.skipped().len(), 2);
        assert!(parser.rules.find_by_id(1).is_none());
        assert!(parser.rules.find_by_id(2).is_none());
        assert!(parser.rules.find_by_id(3).is_none());
        assert!(parser.rules.find_by_id(4).is_some());
    }

    #[test]
    fn rule_observer_does_not_see_a_rule_with_another_compile_error() {
        let ids = Arc::new(Mutex::new(Vec::new()));
        let observed_ids = Arc::clone(&ids);
        let mut parser = Parser::new();
        parser.skip_failed_directives();
        parser.on_rule(move |metadata| observed_ids.lock().unwrap().push(metadata.id()));

        parser
            .from_string(
                "SecRule ARGS \"@nosuchop x\" \"id:1,phase:1,pass\"\n\
                 SecAction \"id:2,pass\"",
            )
            .unwrap();

        assert_eq!(parser.skipped().len(), 1);
        assert!(parser.skipped()[0].message.contains("unknown operator"));
        assert_eq!(*ids.lock().unwrap(), [2]);
    }

    #[test]
    fn registering_rule_observer_replaces_the_previous_callback() {
        let first_ids = Arc::new(Mutex::new(Vec::new()));
        let observed_first_ids = Arc::clone(&first_ids);
        let second_ids = Arc::new(Mutex::new(Vec::new()));
        let observed_second_ids = Arc::clone(&second_ids);
        let mut parser = Parser::new();
        parser.on_rule(move |metadata| observed_first_ids.lock().unwrap().push(metadata.id()));
        parser.on_rule(move |metadata| observed_second_ids.lock().unwrap().push(metadata.id()));

        parser.from_string("SecAction \"id:1,pass\"").unwrap();

        assert!(first_ids.lock().unwrap().is_empty());
        assert_eq!(*second_ids.lock().unwrap(), [1]);
    }

    #[test]
    fn rule_observer_absence_preserves_parsing_and_execution_baseline() {
        let mut parser = Parser::new();
        parser
            .from_string("SecRule ARGS:q \"@contains match\" \"id:1,phase:1,pass\"")
            .unwrap();
        assert_eq!(parser.rule_count(), 1);

        let waf = parser.compile().unwrap();
        let mut tx = waf.new_transaction_with_id("no-rule-observer");
        tx.add_get_argument("q", "match");
        tx.process_request_headers();
        assert!(tx.matched_rules().iter().any(|matched| matched.rule.id == 1));
    }

    #[test]
    fn rule_observer_is_not_invoked_after_compile() {
        let invocations = Arc::new(Mutex::new(0));
        let observed_invocations = Arc::clone(&invocations);
        let mut parser = Parser::new();
        parser.on_rule(move |_| *observed_invocations.lock().unwrap() += 1);
        parser.from_string("SecAction \"id:1,pass\"").unwrap();
        let invocations_after_parsing = *invocations.lock().unwrap();
        assert_eq!(invocations_after_parsing, 1);

        let waf = parser.compile().unwrap();
        let mut tx = waf.new_transaction_with_id("rule-observer-lifetime");
        tx.process_request_headers();
        tx.process_request_body(b"request body");
        tx.process_response_headers(200, "HTTP/1.1");
        tx.process_response_body(b"response body");
        tx.finish().unwrap();

        assert_eq!(*invocations.lock().unwrap(), invocations_after_parsing);
    }

    #[test]
    fn rule_observer_panics_propagate_to_the_parser_caller() {
        let mut parser = Parser::new();
        parser.on_rule(|_| std::panic::resume_unwind(Box::new("observer panic")));

        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            parser.from_string("SecAction \"id:1,pass\"")
        }));

        assert!(panic.is_err(), "the parser swallowed the observer panic");
    }

    #[test]
    fn compile_refuses_a_builtin_audit_sink_but_not_the_debug_sink() {
        let dir = tempfile::tempdir().unwrap();
        let audit_path = dir.path().join("audit.log");
        let debug_path = dir.path().join("debug.log");
        let mut parser = Parser::new();
        parser
            .from_string(&format!(
                "SecAuditEngine On\nSecAuditLog {}\nSecDebugLog {}\nSecDebugLogLevel 4",
                audit_path.display(),
                debug_path.display()
            ))
            .unwrap();

        let error = parser.compile().unwrap_err().to_string();
        assert!(
            error.contains("SecAuditLog names a sink, but this build provides no built-in audit writers"),
            "{error}"
        );
        assert!(!audit_path.exists(), "compiling activated the audit writer");
        assert!(!debug_path.exists(), "compiling opened the debug writer");
    }

    #[test]
    fn activate_opens_the_debug_sink_of_a_configuration_without_an_audit_sink() {
        let dir = tempfile::tempdir().unwrap();
        let debug_path = dir.path().join("debug.log");
        let mut parser = Parser::new();
        parser
            .from_string(&format!(
                "SecAuditEngine On\nSecDebugLog {}\nSecDebugLogLevel 4",
                debug_path.display()
            ))
            .unwrap();

        let waf = parser.compile().unwrap();
        assert!(!debug_path.exists(), "compiling opened the debug writer");
        waf.activate().unwrap();
        let debug_log = std::fs::read_to_string(&debug_path).unwrap();
        assert!(debug_log.contains("A new WAF instance was created"));
    }

    #[test]
    fn removed_audit_writer_directives_do_not_parse() {
        for directive in ["SecAuditLogType Syslog", "SecAuditLogStorageDir /var/audit"] {
            let mut parser = Parser::new();
            let error = parser.from_string(directive).unwrap_err().to_string();
            assert!(
                error.contains(directive.split_whitespace().next().unwrap()),
                "{directive}: {error}"
            );
        }
    }

    #[test]
    fn registered_custom_operator_compiles_and_evaluates() {
        use crate::{
            operators::{Operator, Outputs},
            transaction::Transaction,
        };

        struct Equals(String);
        impl Operator for Equals {
            fn evaluate(&self, _tx: &Transaction, input: &[u8], _out: &mut Outputs) -> bool {
                input == self.0.as_bytes()
            }
        }

        let mut parser = Parser::new();
        parser.register_operator(
            "equals",
            Arc::new(|argument: &str| {
                let operator: Box<dyn Operator> = Box::new(Equals(argument.to_owned()));
                Ok(operator)
            }),
        );
        parser
            .from_string(r#"SecRule ARGS:q "@equals a\"b" "id:1,phase:1,pass""#)
            .unwrap();
        let waf = parser.compile().unwrap();
        let mut tx = waf.new_transaction_with_id("custom-operator");
        tx.add_get_argument("q", "a\"b");
        tx.process_request_headers();

        assert!(tx.matched_rules().iter().any(|matched| matched.rule.id == 1));
    }

    #[test]
    fn escaped_quotes_in_operator_arguments_match_literal_quotes() {
        let mut parser = Parser::new();
        parser
            .from_string(
                r#"SecRule ARGS:q "@contains a\"b" "id:1,phase:1,pass"
SecRule ARGS:q "@streq \"q\"" "id:2,phase:1,pass"
SecRule ARGS:q "@rx \"q\"" "id:3,phase:1,pass""#,
            )
            .unwrap();
        let waf = parser.compile().unwrap();

        let mut contains = waf.new_transaction_with_id("operator-contains-escaped-quote");
        contains.add_get_argument("q", "a\"b");
        contains.process_request_headers();
        assert!(contains.matched_rules().iter().any(|matched| matched.rule.id == 1));

        let mut quoted = waf.new_transaction_with_id("operator-streq-rx-escaped-quotes");
        quoted.add_get_argument("q", "\"q\"");
        quoted.process_request_headers();
        assert!(quoted.matched_rules().iter().any(|matched| matched.rule.id == 2));
        assert!(quoted.matched_rules().iter().any(|matched| matched.rule.id == 3));
    }

    #[test]
    fn into_waf_accepts_each_multiphase_mode() {
        for multiphase_evaluation in [false, true] {
            let mut parser = Parser::new();
            parser.config_mut().multiphase_evaluation = multiphase_evaluation;
            parser
                .from_string("SecRule REQUEST_URI \"@contains /\" \"id:1,phase:2,pass\"")
                .unwrap();
            assert!(parser.into_waf().is_ok(), "{multiphase_evaluation}");
        }
    }

    #[test]
    fn multiphase_refuses_a_setvar_that_a_phase_1_rule_would_lose_on_body_data() {
        // Each configuration has rule 2, mostly with the `setvar` of a score.
        let rule = |target: &str, phase: u8, actions: &str| {
            format!("SecRule {target} \"@rx a\" \"id:2,phase:{phase},{actions}\"")
        };
        let score = |target: &str| rule(target, 1, "pass,setvar:tx.s=+5");
        let args = |actions: &str| rule("ARGS", 1, actions);
        let then = |rules: String, directive: &str| format!("{rules}\n{directive}");
        let default = |actions: &str, rules: String| format!("SecDefaultAction \"phase:1,log,{actions}\"\n{rules}");
        let update = |target: &str, directive: &str| then(score(target), directive);
        let tagged = |target: &str| rule(target, 1, "pass,tag:t,msg:m,setvar:tx.s=+5");
        let chain = |head: &str, link: &str| {
            format!(
                "{}\nSecRule REQUEST_URI \"@rx /\" \"{link}\"",
                args(&format!("pass,chain{head}"))
            )
        };
        #[rustfmt::skip]
        let cases = [
            // The request body fills or adds to each of these.
            ("ARGS", score("ARGS"), true),
            ("ARGS with a key", score("ARGS:q"), true),
            ("ARGS_NAMES", score("ARGS_NAMES"), true),
            ("ARGS_POST", score("ARGS_POST"), true),
            ("ARGS_POST_NAMES", score("ARGS_POST_NAMES"), true),
            ("REQUEST_BODY", score("REQUEST_BODY"), true),
            ("FILES", score("FILES"), true),
            ("MULTIPART_PART_HEADERS", score("MULTIPART_PART_HEADERS"), true),
            ("REQBODY_ERROR", score("REQBODY_ERROR"), true),
            ("XML", score("XML:/*"), true),
            ("a count", score("&ARGS"), true),
            ("with a header", score("ARGS|REQUEST_HEADERS"), true),
            ("a text", args("pass,setvar:tx.s=bad"), true),
            ("a removal", args("pass,setvar:!tx.s"), true),
            ("allow", args("allow,setvar:tx.s=+5"), true),
            ("block without a default", args("block,setvar:tx.s=+5"), true),
            ("block by a default of pass", default("pass", args("block,setvar:tx.s=+5")), true),
            // Ending the request does not save the score: under `DetectionOnly` the request goes on.
            ("deny", args("deny,setvar:tx.s=+5"), true),
            ("drop", args("drop,setvar:tx.s=+5"), true),
            ("redirect", args("redirect:/a,setvar:tx.s=+5"), true),
            ("block by a default of deny", default("deny", args("block,setvar:tx.s=+5")), true),
            ("deny by default", default("deny", args("setvar:tx.s=+5")), true),
            ("drop by default", default("drop", args("setvar:tx.s=+5")), true),
            ("redirect by default", default("redirect:/a", args("setvar:tx.s=+5")), true),
            ("deny added", then(score("ARGS"), "SecRuleUpdateActionById 2 \"deny\""), true),
            ("setvar by default", default("pass,setvar:tx.s=+5", args("t:none")), true),
            ("target added by id", update("ARGS_GET", "SecRuleUpdateTargetById 2 \"ARGS\""), true),
            ("target added by tag", then(tagged("ARGS_GET"), "SecRuleUpdateTargetByTag t \"ARGS_POST\""), true),
            ("setvar added", then(args("pass"), "SecRuleUpdateActionById 2 \"setvar:tx.s=+5\""), true),
            ("moved to phase 1", then(rule("ARGS", 2, "pass,setvar:tx.s=+5"), "SecRuleUpdateActionById 2 \"phase:1\""), true),
            ("deny replaced", then(args("deny,setvar:tx.s=+5"), "SecRuleUpdateActionById 2 \"pass\""), true),
            ("an excluded key", update("ARGS", "SecRuleUpdateTargetById 2 \"!ARGS:id\""), true),
            ("ARGS_POST excluded from ARGS, which it leaves whole", update("ARGS", "SecRuleUpdateTargetById 2 \"!ARGS_POST\""), true),
            ("after another rule", then("SecAction \"id:1,phase:2,pass\"".to_owned(), &score("ARGS")), true),
            // The body adds nothing to these, or the rule has no score to lose.
            ("body access off", update("ARGS", "SecRequestBodyAccess Off"), false),
            ("ARGS_GET", score("ARGS_GET"), false),
            ("ARGS_GET_NAMES", score("ARGS_GET_NAMES"), false),
            ("headers and URI", score("REQUEST_HEADERS|REQUEST_URI"), false),
            ("no inferred phase", score("ARGS_COMBINED_SIZE|ARGS_PATH"), false),
            ("response data", score("RESPONSE_BODY"), false),
            ("phase 2", rule("ARGS", 2, "pass,setvar:tx.s=+5"), false),
            ("no setvar", args("pass"), false),
            ("no target", "SecAction \"id:2,phase:1,pass,setvar:tx.s=+5\"".to_owned(), false),
            ("a chain", chain(",setvar:tx.s=+5", "t:none"), false),
            ("the last link of a chain", chain("", "setvar:tx.s=+5"), false),
            ("removed by id", then(score("ARGS"), "SecRuleRemoveById 2"), false),
            ("removed by tag", then(tagged("ARGS"), "SecRuleRemoveByTag t"), false),
            ("removed by msg", then(tagged("ARGS"), "SecRuleRemoveByMsg m"), false),
            ("all of ARGS excluded", update("ARGS", "SecRuleUpdateTargetById 2 \"!ARGS\""), false),
            ("all of ARGS excluded in the rule", score("ARGS|!ARGS"), false),
        ];
        for (name, rules, refused) in &cases {
            for multiphase in [false, true] {
                let mut parser = Parser::new();
                parser.config_mut().multiphase_evaluation = multiphase;
                parser.config_mut().request_body_access = true;
                parser.from_string(rules).unwrap();
                let error = parser.compile().map(|_| ()).map_err(|error| error.to_string());
                if multiphase && *refused {
                    let told = ["rule 2:", "phase:2", "ARGS_GET", "ARGS_GET_NAMES"];
                    let tells = |error: &String| told.iter().all(|text| error.contains(text));
                    assert!(error.as_ref().is_err_and(tells), "{name}: {error:?}");
                } else {
                    assert_eq!(error, Ok(()), "{name}, multiphase={multiphase}");
                }
            }
        }
    }

    #[test]
    fn compiled_multiphase_negation_leaves_args_names_inspected() {
        // `!ARGS:foo` excludes values only; the names family keeps `foo` in both modes.
        for multiphase in [false, true] {
            let mut parser = Parser::new();
            parser.config_mut().multiphase_evaluation = multiphase;
            parser
                .from_string("SecRule ARGS_NAMES|!ARGS:foo \"@streq foo\" \"id:1,phase:1,deny,status:403\"")
                .unwrap();
            let waf = parser.compile().unwrap();
            let mut tx = waf.new_transaction_with_id("compiled-args-negation");
            tx.add_get_argument("foo", "1");

            let interruption = tx.process_request_headers();
            assert!(
                tx.matched_rules().iter().any(|rule| rule.rule.id == 1),
                "multiphase={multiphase}"
            );
            assert!(interruption.is_some(), "multiphase={multiphase}");
        }
    }

    #[test]
    fn changing_multiphase_mode_after_rule_compilation_is_rejected() {
        let mut parser = Parser::new();
        parser
            .from_string("SecRule REQUEST_URI \"@contains /\" \"id:1,phase:2,pass\"")
            .unwrap();
        parser.config_mut().multiphase_evaluation = true;

        let error = parser.into_waf().unwrap_err();

        assert!(error.to_string().contains("multiphase_evaluation"));
    }

    #[test]
    fn changing_multiphase_mode_between_rule_directives_is_rejected() {
        let mut parser = Parser::new();
        parser
            .from_string("SecRule REQUEST_URI \"@contains /\" \"id:1,phase:2,pass\"")
            .unwrap();
        parser.config_mut().multiphase_evaluation = true;

        let error = parser
            .from_string("SecRule REQUEST_URI \"@contains /\" \"id:2,phase:2,pass\"")
            .unwrap_err();

        assert!(error.to_string().contains("multiphase_evaluation"));
        assert_eq!(parser.rule_count(), 1);
    }

    #[test]
    fn test_parse_unknown_directive() {
        let mut parser = Parser::new();
        let result = parser.from_string("UnknownDirective foo");
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.message.contains("unknown directive"));
        assert!(err.message.contains("UnknownDirective"));
    }

    #[test]
    fn a_line_ending_with_two_backslashes_keeps_one() {
        // Only the continuation backslash is removed, as Go's reader does.
        let mut parser = Parser::new();
        parser.from_string("SecWebAppId one\\\\\ntwo").unwrap();
        assert_eq!(parser.config().web_app_id, r"one\two");
    }

    #[test]
    fn test_parse_backticks_unclosed() {
        let mut parser = Parser::new();
        let input = "SecDataset test `";
        let result = parser.from_string(input);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.message.contains("backticks left open"));
    }

    #[test]
    fn test_written_directives() {
        let mut input = "# comment\n\n  SecRuleEngine \\\n  On  \r\n\
                         SecDataset d `\n  a\\\n# skipped\n\nb\n`\nSecMarker END";
        let mut next = || written_directive(&mut input);
        assert_eq!(next(), Ok(Some("SecRuleEngine On".into())));
        assert_eq!(next(), Ok(Some("SecDataset d `\na\\\nb\n`".into())));
        assert_eq!(next(), Ok(Some("SecMarker END".into())));
        assert_eq!(next(), Ok(None));
    }

    #[test]
    fn a_blank_line_or_the_end_after_a_continued_line() {
        const PAST_END: &str = r"directive continued with \ past the end of the input";
        for (text, directive, left) in [
            // A blank line ends the directive, wherever the comments are
            ("A b \\\n\nB", Ok(Some("A b")), "B"),
            ("A b \\\r\n\r\nB", Ok(Some("A b")), "B"),
            ("A b \\\n \t\n", Ok(Some("A b")), ""),
            ("A b \\\n# c\n\nB", Ok(Some("A b")), "B"),
            ("A b \\\n\n# c\nB", Ok(Some("A b")), "# c\nB"),
            ("A b \\\n\\\n\nB", Ok(Some("A b")), "B"),
            ("A `\nx\n\n` \\\n\nB", Ok(Some("A `\nx\n`")), "B"),
            // The input ends first
            ("A b \\", Err(PAST_END), ""),
            ("A b \\\n", Err(PAST_END), ""),
            ("A b \\\r\n", Err(PAST_END), ""),
            ("A b \\\n# c\n# d", Err(PAST_END), "# c\n# d"),
            // Blank space without a newline is not a blank line
            ("A b \\\n \t", Err(PAST_END), " \t"),
            ("A b \\\n\u{a0}", Err(PAST_END), "\u{a0}"),
            ("A b \\\r\n\r", Err(PAST_END), "\r"),
            ("A b \\\r\n  ", Err(PAST_END), "  "),
            ("A b \\\n# c\n  ", Err(PAST_END), "# c\n  "),
            ("A `\nx\n` \\\n", Err(PAST_END), ""),
            // A lone backslash continues nothing
            ("\\", Ok(None), ""),
            ("\\\n\n# c\n", Ok(None), ""),
            ("\\\n\nA b", Ok(Some("A b")), ""),
            ("A `\nx\n", Err("backticks left open"), ""),
        ] {
            let mut input = text;
            let expected = directive.map(|directive| directive.map(Cow::Borrowed));
            assert_eq!(written_directive(&mut input), expected, "{text:?}");
            assert_eq!(input, left, "{text:?}");
        }
    }

    #[test]
    fn a_continued_rule_is_loaded_or_refused_but_never_dropped() {
        let mut parser = Parser::new();
        parser
            .from_string("SecAction \"id:1,pass\" \\\n\nSecAction \"id:2,pass\" \\\n# c\n\n")
            .unwrap();
        assert_eq!(parser.rule_count(), 2);

        let open = "SecRule ARGS \"@rx a\" \"id:3,deny\" \\\n# c\n";
        let source = || {
            Arc::new(Memory::new([
                ("a.conf".to_owned(), b"SecAction \"id:5,pass\"".to_vec()),
                ("b.conf".to_owned(), open.into()),
                ("c.conf".to_owned(), b"Include b.conf".to_vec()),
            ]))
        };
        for (skipping, before) in [(false, ""), (true, ""), (true, "SecRule ARGS \"@nope\" \"id:4,chain\"")] {
            for (text, file) in [
                (open, "_inline_"),
                ("Include b.conf", "b.conf"),
                ("Include c.conf", "b.conf"),
                ("Include *.conf", "b.conf"),
            ] {
                let mut parser = Parser::new().with_rule_data(source());
                if skipping {
                    parser.skip_failed_directives();
                }
                parser.from_string(before).unwrap();
                let err = parser.from_string(text).unwrap_err();
                assert_eq!(
                    err.to_string(),
                    format!("{file}:1: directive continued with \\ past the end of the input"),
                    "{before}\n{text}"
                );
            }
        }
    }

    #[test]
    fn test_directives_are_located_on_their_last_line() {
        let mut parser = Parser::new();
        parser
            .from_string("# rules\nSecAction \\\n  \"id:1,pass\"\n\nSecMarker END")
            .unwrap();
        let metadata = parser.rules.find_by_id(1).unwrap().metadata();
        assert_eq!((metadata.line, metadata.raw.as_str()), (3, "SecAction \"id:1,pass\""));

        let err = Parser::new().from_string("SecRuleEngine \\\n#\nInvalid\n").unwrap_err();
        assert_eq!(err.line, 3);
        let err = Parser::new().from_string("SecRuleEngine \\\n\nInvalid\n").unwrap_err();
        assert_eq!(err.line, 2);
        let err = Parser::new()
            .from_string("SecMarker A\nSecDataset d `\na\n\n")
            .unwrap_err();
        assert_eq!((err.line, err.message.as_str()), (4, "backticks left open"));
    }

    #[test]
    fn line_accounting_stays_linear_in_the_directive_text() {
        // The consumed prefix is found by length, so line accounting is linear in the
        // directive text.
        let text = "SecRuleEngine On\n".repeat(200_000);
        let mut parser = Parser::new();
        parser.from_string(&text).unwrap();
        assert_eq!(parser.total_rule_count(), 0, "no directive compiles a rule");
    }

    #[test]
    fn test_parse_error_includes_line_number() {
        let mut parser = Parser::new();
        let input = "
# Line 1 (comment)
SecRuleEngine On
UnknownDirective
";
        let result = parser.from_string(input);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.line, 4);
    }

    #[test]
    fn config_directives_update_the_configuration() {
        /// Whether a configuration holds what the directive sets.
        type Updated = fn(&WafConfig) -> bool;

        let accepted: &[(&str, Updated)] = &[
            ("", |c| c.rule_engine == RuleEngineStatus::On),
            ("  # Indented comment\nSecRuleEngine Off", |c| {
                c.rule_engine == RuleEngineStatus::Off
            }),
            ("SecRuleEngine On", |c| c.rule_engine == RuleEngineStatus::On),
            // Directive names and values are case-insensitive, and an argument may be quoted.
            ("secruleengine On", |c| c.rule_engine == RuleEngineStatus::On),
            ("SECRULEENGINE On", |c| c.rule_engine == RuleEngineStatus::On),
            ("sEcRuLeEnGiNe On", |c| c.rule_engine == RuleEngineStatus::On),
            ("SecRuleEngine \"On\"", |c| c.rule_engine == RuleEngineStatus::On),
            ("SecRuleEngine Off", |c| c.rule_engine == RuleEngineStatus::Off),
            ("SecRuleEngine DetectionOnly", |c| {
                c.rule_engine == RuleEngineStatus::DetectionOnly
            }),
            ("SecRequestBodyAccess On", |c| c.request_body_access),
            ("SecRequestBodyAccess Off", |c| !c.request_body_access),
            ("SecRequestBodyAccess ON", |c| c.request_body_access),
            ("SecResponseBodyAccess On", |c| c.response_body_access),
            ("SecResponseBodyAccess Off", |c| !c.response_body_access),
            ("SecRequestBodyLimit 1024", |c| c.request_body_limit == 1024),
            ("SecRequestBodyLimit 134217728", |c| c.request_body_limit == 134_217_728),
            ("SecRequestBodyLimitAction Reject", |c| {
                c.request_body_limit_action == BodyLimitAction::Reject
            }),
            ("SecRequestBodyLimitAction ProcessPartial", |c| {
                c.request_body_limit_action == BodyLimitAction::ProcessPartial
            }),
            ("SecRequestBodyLimitAction REJECT", |c| {
                c.request_body_limit_action == BodyLimitAction::Reject
            }),
            ("SecWebAppId myapp", |c| c.web_app_id == "myapp"),
            ("SecWebAppId my application", |c| c.web_app_id == "my application"),
            ("SecComponentSignature \"OWASP_CRS/4.0.0\"", |c| {
                c.component_names == ["OWASP_CRS/4.0.0"]
            }),
            (
                "SecComponentSignature \"Component1\"\nSecComponentSignature \"Component2\"",
                |c| c.component_names == ["Component1", "Component2"],
            ),
            ("SecServerSignature \"Apache/2.4.0\"", |c| {
                c.server_signature == "Apache/2.4.0"
            }),
            ("SecSensorID sensor-01", |c| c.sensor_id == "sensor-01"),
            ("SecResponseBodyLimit 524288", |c| c.response_body_limit == 524_288),
            ("SecResponseBodyLimitAction ProcessPartial", |c| {
                c.response_body_limit_action == BodyLimitAction::ProcessPartial
            }),
            ("SecRequestBodyNoFilesLimit 65536", |c| {
                c.request_body_no_files_limit == 65536
            }),
            ("SecArgumentsLimit 500", |c| c.argument_limit == 500),
            ("SecUploadFileLimit 50", |c| c.upload_file_limit == 50),
            ("SecAuditEngine On", |c| c.audit_engine == AuditEngineStatus::On),
            ("SecAuditEngine Off", |c| c.audit_engine == AuditEngineStatus::Off),
            ("SecAuditEngine RelevantOnly", |c| {
                c.audit_engine == AuditEngineStatus::RelevantOnly
            }),
            ("SecAuditLog /var/log/coraza/audit.log", |c| {
                c.audit_log == "/var/log/coraza/audit.log"
            }),
            ("SecDataDir /var/cache/coraza", |c| c.data_dir == "/var/cache/coraza"),
            ("SecCollectionTimeout 7200", |c| c.collection_timeout == 7200),
        ];

        for (directive, updated) in accepted {
            let mut parser = Parser::new();
            let result = parser.from_string(directive);
            assert!(result.is_ok(), "{directive}: {result:?}");
            assert!(updated(parser.config()), "{directive}: {:?}", parser.config());
        }
    }

    #[test]
    fn debug_log_level_accepts_zero_to_nine() {
        let mut parser = Parser::new();
        for level in 0..=9 {
            let directive = format!("SecDebugLogLevel {level}");
            assert!(parser.from_string(&directive).is_ok(), "{directive}");
            assert_eq!(parser.config().debug_log_level, level, "{directive}");
        }
    }

    #[test]
    fn invalid_config_directives_are_rejected_with_a_reason() {
        for (directive, reason) in [
            ("SecRuleEngine", "requires an argument"),
            ("SecRuleEngine Invalid", "invalid rule engine status"),
            ("SecRequestBodyAccess", "requires an argument"),
            ("SecRequestBodyAccess Invalid", "expected On or Off"),
            ("SecRequestBodyLimit", "requires an argument"),
            ("SecRequestBodyLimit abc", "invalid limit value"),
            (
                "SecRequestBodyLimitAction Invalid",
                "invalid SecRequestBodyLimitAction value",
            ),
            ("SecDebugLogLevel 10", "debug log level must be 0-9"),
            ("SecDebugLogLevel abc", "invalid debug log level"),
            ("SecWebAppId", "requires an argument"),
            ("SecComponentSignature", "requires an argument"),
            ("SecUploadDir /var/uploads", "unknown directive"),
            ("SecUploadKeepFiles On", "unknown directive"),
            ("SecIgnoreRuleCompilationErrors On", "unknown directive"),
            ("SecIgnoreRuleCompilationErrors Off", "unknown directive"),
            ("SecResponseBodyMimeType \" \"", "expected a content type"),
            ("SecResponseBodyMimeType \"", "expected a content type"),
            ("SecResponseBodyMimeType ''", "expected a content type"),
            ("SecMarker \"\"", "requires an argument"),
        ] {
            let error = Parser::new().from_string(directive).err();
            assert!(
                error.as_ref().is_some_and(|error| error.message.contains(reason)),
                "{directive}: expected an error containing {reason:?}, got {error:?}"
            );
        }
    }

    #[test]
    fn response_types_default_then_replace_then_add() {
        let default = ["text/plain", "text/html"].as_slice();
        let data: Arc<dyn RuleData> = Arc::new(Memory::new([
            ("a.conf".to_owned(), b"SecResponseBodyMimeType a/a\n".to_vec()),
            (
                "ab.conf".to_owned(),
                b"Include a.conf\nSecResponseBodyMimeType b/b\n".to_vec(),
            ),
        ]));
        // Each row is parsed as one string and then as one string per directive.
        for (directives, expected) in [
            ("SecResponseBodyAccess On", default),
            ("SecResponseBodyMimeType a/a", &["a/a"]),
            (
                "SecResponseBodyMimeType a/a b/b\nSecResponseBodyMimeType c/c",
                &["a/a", "b/b", "c/c"],
            ),
            ("SecResponseBodyMimeTypesClear", &[]),
            ("SecResponseBodyMimeTypesClear\nSecResponseBodyMimeType a/a", &["a/a"]),
            (
                "SecResponseBodyMimeType a/a\nSecResponseBodyMimeTypesClear\nSecResponseBodyMimeType b/b",
                &["b/b"],
            ),
            (
                "SecResponseBodyMimeTypesClear\nSecResponseBodyMimeType a/a\nSecResponseBodyMimeType b/b",
                &["a/a", "b/b"],
            ),
            (
                "SecResponseBodyMimeType a/a\nSecResponseBodyMimeType b/b\nSecResponseBodyMimeTypesClear",
                &[],
            ),
            ("Include a.conf\nSecResponseBodyMimeType c/c", &["a/a", "c/c"]),
            ("SecResponseBodyMimeType c/c\nInclude ab.conf", &["c/c", "a/a", "b/b"]),
            ("SecResponseBodyMimeType \"a/a\" \"b/b\"", &["a/a", "b/b"]),
            ("SecResponseBodyMimeType \"a/a\" 'b/b'", &["a/a", "b/b"]),
            ("SecResponseBodyMimeType ' a/a b/b '", &["a/a", "b/b"]),
            ("SecResponseBodyMimeType a/a \"\"", &["a/a"]),
            ("SecResponseBodyMimeType \"a/a", &["a/a"]),
        ] {
            let mut whole = Parser::new().with_rule_data(Arc::clone(&data));
            whole.from_string(directives).unwrap();
            assert_eq!(whole.config().response_body_mime_types, expected, "{directives}");

            let mut split = Parser::new().with_rule_data(Arc::clone(&data));
            for directive in directives.lines() {
                split.from_string(directive).unwrap();
            }
            assert_eq!(split.config().response_body_mime_types, expected, "split: {directives}");
        }
    }

    #[test]
    fn response_types_set_by_the_host_are_kept_without_a_directive() {
        for host in [vec![], vec!["a/a".to_owned()]] {
            let mut parser = Parser::new();
            parser.config_mut().response_body_mime_types.clone_from(&host);
            parser.from_string("SecResponseBodyAccess On").unwrap();
            assert_eq!(parser.config().response_body_mime_types, host);

            parser.from_string("SecResponseBodyMimeType b/b").unwrap();
            assert_eq!(parser.config().response_body_mime_types, ["b/b"], "{host:?}");
        }
    }

    #[test]
    fn upload_directives_that_served_stored_uploads_do_not_exist() {
        // The engine stores no uploaded files and keeps no body on disk, so every
        // directive that only described that storage is an unknown directive.
        for directive in [
            "SecUploadDir /var/uploads",
            "SecUploadKeepFiles On",
            "SecUploadFileMode 0600",
            "SecRequestBodyInMemoryLimit 131072",
        ] {
            let mut parser = Parser::new();
            let error = parser.from_string(directive).unwrap_err();
            assert!(error.message.contains("unknown directive"), "{directive}: {error:?}");
        }
    }

    #[test]
    fn remote_rules_are_refused_as_in_go() {
        // Loading rules over the network is left to the embedder, as in Go Coraza.
        let mut parser = Parser::new();
        let error = parser
            .from_string("SecRemoteRules key https://example.invalid/rules.conf")
            .unwrap_err();
        assert!(error.message.contains("not supported"), "{error:?}");
    }

    #[test]
    fn a_rule_that_names_files_tmpnames_is_a_load_error() {
        // The engine stores no uploaded file, so the variable can hold nothing: a rule
        // that names it is refused at load in every form that can name a variable: as a
        // target, inside a macro, in a `ctl` target removal, and in a rule update.
        for rules in [
            "SecRule FILES_TMPNAMES \".\" \"id:1,phase:2,pass\"",
            "SecRule ARGS \".\" \"id:2,phase:1,pass,setvar:tx.seen=%{FILES_TMPNAMES.x}\"",
            "SecRule ARGS \".\" \"id:4,phase:1,pass\"\nSecRuleUpdateTargetById 4 FILES_TMPNAMES",
            "SecRule ARGS \".\" \"id:5,phase:1,pass\"\nSecRuleUpdateTargetByTag tag FILES_TMPNAMES",
        ] {
            let mut parser = Parser::new();
            let error = parser.from_string(rules).unwrap_err();
            assert!(
                error.message.contains("unknown variable") && error.message.contains("FILES_TMPNAMES"),
                "{rules}: {error:?}"
            );
        }
        // The `ctl` form is refused by the same name check, behind the generic ctl error.
        let mut parser = Parser::new();
        let error = parser
            .from_string("SecRule ARGS \".\" \"id:3,phase:1,pass,ctl:ruleRemoveTargetById=2;FILES_TMPNAMES\"")
            .unwrap_err();
        assert!(
            error.message.contains("invalid ctl command: ruleRemoveTargetById"),
            "{}",
            error.message
        );
    }

    #[test]
    fn a_rule_that_names_the_removed_validate_nid_or_md5_is_a_load_error() {
        for (rules, expected) in [
            (
                "SecRule ARGS \"@validateNid cl [0-9]+\" \"id:1,phase:2,pass\"",
                "unknown operator: validateNid",
            ),
            (
                "SecRule ARGS \"@VALIDATENID us [0-9]+\" \"id:1,phase:2,pass\"",
                "unknown operator: VALIDATENID",
            ),
            (
                "SecRule ARGS \"!@validateNid us [0-9]+\" \"id:1,phase:2,pass\"",
                "unknown operator: validateNid",
            ),
            (
                "SecRule ARGS \".\" \"id:1,phase:2,pass,chain\"\nSecRule ARGS \"@validateNid us [0-9]+\"",
                "unknown operator: validateNid",
            ),
            (
                "SecRule ARGS \".\" \"id:1,phase:2,pass,t:md5\"",
                "unknown transformation: md5",
            ),
            (
                "SecRule ARGS \".\" \"id:1,phase:2,pass,t:MD5\"",
                "unknown transformation: MD5",
            ),
            ("SecAction \"id:1,phase:2,pass,t:md5\"", "unknown transformation: md5"),
            (
                "SecRule ARGS \".\" \"id:1,phase:2,pass,chain\"\nSecRule ARGS \".\" \"t:md5\"",
                "unknown transformation: md5",
            ),
            (
                "SecRule ARGS \".\" \"id:1,phase:2,pass\"\nSecRuleUpdateActionById 1 \"t:md5\"",
                "unknown transformation: md5",
            ),
            // `SecDefaultAction` takes no transformation at all.
            (
                "SecDefaultAction \"phase:2,pass,t:md5\"",
                "SecDefaultAction must not contain transformations",
            ),
        ] {
            let mut parser = Parser::new();
            let error = parser.from_string(rules).unwrap_err();
            assert!(error.message.contains(expected), "{rules}: {error:?}");
        }
    }

    #[test]
    fn a_rule_that_names_setenv_or_env_is_a_load_error() {
        // `ENV` held only what `setenv` wrote, which `setvar:tx.*` does: a rule that names either is refused at load.
        const ACTION: &str = "unknown action: setenv";
        const TARGET: &str = "unknown variable: ENV";
        const MACRO: &str = "unknown variable \"ENV\"";
        for (rules, reason) in [
            ("SecRule ARGS \".\" \"id:1,phase:1,pass,setenv:x=1\"", ACTION),
            ("SecRule ARGS \".\" \"id:1,phase:1,pass,SETENV:x=1\"", ACTION),
            (
                "SecRule ARGS \".\" \"id:1,phase:1,pass,chain\"\nSecRule ARGS \".\" \"setenv:x=1\"",
                ACTION,
            ),
            ("SecAction \"id:1,phase:1,pass,setenv:x=1\"", ACTION),
            ("SecDefaultAction \"phase:1,pass,setenv:x=1\"", ACTION),
            (
                "SecRule ARGS \".\" \"id:1,phase:1,pass\"\nSecRuleUpdateActionById 1 \"setenv:x=1\"",
                ACTION,
            ),
            ("SecRule ENV \".\" \"id:1,phase:1,pass\"", TARGET),
            ("SecRule ENV:x \".\" \"id:1,phase:1,pass\"", TARGET),
            ("SecRule env:x \".\" \"id:1,phase:1,pass\"", "unknown variable: env"),
            ("SecRule &ENV:x \"@eq 0\" \"id:1,phase:1,pass\"", TARGET),
            ("SecRule ARGS|!ENV:x \".\" \"id:1,phase:1,pass\"", TARGET),
            ("SecRule ARGS \"@streq %{ENV.x}\" \"id:1,phase:1,pass\"", MACRO),
            ("SecRule ARGS \".\" \"id:1,phase:1,pass,msg:'%{ENV.x}'\"", MACRO),
            ("SecRule ARGS \".\" \"id:1,phase:1,pass,setvar:tx.a=%{ENV.x}\"", MACRO),
            (
                "SecRule ARGS \".\" \"id:1,phase:1,pass\"\nSecRuleUpdateTargetById 1 ENV:x",
                TARGET,
            ),
            (
                "SecRule ARGS \".\" \"id:1,phase:1,pass,tag:t\"\nSecRuleUpdateTargetByTag t ENV:x",
                TARGET,
            ),
            (
                "SecRule ARGS \".\" \"id:1,phase:1,pass,ctl:ruleRemoveTargetById=2;ENV:x\"",
                "invalid ctl command: ruleRemoveTargetById",
            ),
            (
                "SecRule ARGS \".\" \"id:1,phase:1,pass,ctl:ruleRemoveTargetByTag=t;ENV:x\"",
                "invalid ctl command: ruleRemoveTargetByTag",
            ),
            (
                "SecRule ARGS \".\" \"id:1,phase:1,pass,ctl:ruleRemoveTargetByMsg=m;ENV:x\"",
                "invalid ctl command: ruleRemoveTargetByMsg",
            ),
        ] {
            let error = Parser::new().from_string(rules).unwrap_err();
            assert!(error.message.contains(reason), "{rules}: {error:?}");
        }
    }

    #[test]
    fn an_update_target_that_would_do_nothing_is_a_load_error() {
        const UNKNOWN: &str = "unknown directive";
        const BY_TAG: &str = "syntax error: SecRuleUpdateTargetByTag TAG \"VARIABLES\"";
        const BY_TAG_HINT: &str =
            "syntax error: SecRuleUpdateTargetByTag TAG \"VARIABLES\"; quote a TAG that has a blank";
        // `ById` already refused a third argument, reading it as one of its ids.
        const BY_ID: &str = "invalid rule id or range";
        for (directive, reason) in [
            ("SecRuleUpdateTargetByMsg \"m\" \"ARGS_GET\"", UNKNOWN),
            ("SecRuleUpdateTargetByMsg m ARGS_GET", UNKNOWN),
            ("secRuleUpdateTargetByMSG \"m\" \"ARGS_GET\"", UNKNOWN),
            ("SecRuleUpdateTargetByTag \"t\" \"ARGS\" \"ARGS_GET\"", BY_TAG),
            ("SecRuleUpdateTargetByTag t \"ARGS\" \"ARGS_GET\"", BY_TAG),
            ("SecRuleUpdateTargetByTag t ARGS ARGS_GET", BY_TAG_HINT),
            ("SecRuleUpdateTargetByTag \"t\" ARGS ARGS_GET", BY_TAG),
            ("SecRuleUpdateTargetByTag t ARGS \"ARGS_GET\"", BY_TAG_HINT),
            ("SecRuleUpdateTargetByTag \"my tag\" \"ARGS\" \"ARGS_GET\"", BY_TAG),
            ("SecRuleUpdateTargetByTag \"t ARGS ARGS_GET\"", BY_TAG),
            ("SecRuleUpdateTargetByTag t\tARGS\tARGS_GET", BY_TAG_HINT),
            ("SecRuleUpdateTargetByTag t\u{a0}ARGS \"ARGS_GET\"", BY_TAG_HINT),
            // One argument is not a TAG with a blank, and a quote inside a word stops the hint
            ("SecRuleUpdateTargetByTag t", BY_TAG),
            ("SecRuleUpdateTargetByTag don't log \"ARGS_GET\"", BY_TAG),
            // Nothing follows TARGETS, and a blank comes before it
            ("SecRuleUpdateTargetByTag \"my tag\"\" \"ARGS_GET\"", BY_TAG),
            ("SecRuleUpdateTargetByTag \"\"my tag\"\" \"ARGS_GET\"", BY_TAG),
            ("SecRuleUpdateTargetByTag \"t\"\"ARGS\" \"ARGS_GET\"", BY_TAG),
            ("SecRuleUpdateTargetByTag t\"ARGS\"\"ARGS_GET\"", BY_TAG),
            ("SecRuleUpdateTargetByTag \"t\"ARGS_GET", BY_TAG),
            // An empty argument, a quoted TAG that starts with a blank, or quoted TARGETS with one at either end
            ("SecRuleUpdateTargetByTag \"\" \"ARGS_GET\"", BY_TAG),
            ("SecRuleUpdateTargetByTag t ''", BY_TAG),
            ("SecRuleUpdateTargetByTag \" my tag\" ARGS_GET", BY_TAG),
            ("SecRuleUpdateTargetByTag \" my tag\" \"ARGS_GET\"", BY_TAG),
            ("SecRuleUpdateTargetByTag ' my tag' ARGS_GET", BY_TAG),
            ("SecRuleUpdateTargetByTag ' my tag' \"ARGS_GET\"", BY_TAG),
            ("SecRuleUpdateTargetByTag \"\tmy tag\" ARGS_GET", BY_TAG),
            ("SecRuleUpdateTargetByTag \"\u{a0}my tag\" ARGS_GET", BY_TAG),
            ("SecRuleUpdateTargetByTag \"t\" \"ARGS_GET:q \"", BY_TAG),
            ("SecRuleUpdateTargetByTag t \"ARGS_GET:q \"", BY_TAG),
            ("SecRuleUpdateTargetByTag t 'ARGS_GET:q '", BY_TAG),
            ("SecRuleUpdateTargetByTag \"t\" \" ARGS_GET\"", BY_TAG),
            ("SecRuleUpdateTargetByTag \"t\" \"ARGS_GET:q\t\"", BY_TAG),
            ("SecRuleUpdateTargetByTag \"t\" \"ARGS_GET:q\u{a0}\"", BY_TAG),
            ("SecRuleUpdateTargetByTag \"t\" \"ARGS_GET \"", BY_TAG),
            // A bare argument that ends in a quote, escaped or not
            (r#"SecRuleUpdateTargetByTag t !ARGS:x""#, BY_TAG),
            (r#"SecRuleUpdateTargetByTag t !ARGS:x\""#, BY_TAG),
            (r#"SecRuleUpdateTargetByTag a\" ARGS_GET"#, BY_TAG),
            // These applied: TAG and TARGETS are two arguments, quotes close, a tag with a blank is quoted
            (r#"SecRuleUpdateTargetByTag t" ARGS_GET"#, BY_TAG),
            (r#"SecRuleUpdateTargetByTag t" "ARGS_GET""#, BY_TAG),
            (r#"SecRuleUpdateTargetByTag t\\" ARGS_GET"#, BY_TAG),
            ("SecRuleUpdateTargetByTag \"t ARGS_GET\"", BY_TAG),
            ("SecRuleUpdateTargetByTag \"t ARGS_GET", BY_TAG),
            ("SecRuleUpdateTargetByTag t \"ARGS_GET", BY_TAG),
            ("SecRuleUpdateTargetByTag \"t\" ARGS_GET\"", BY_TAG),
            ("SecRuleUpdateTargetByTag my tag \"ARGS_GET\"", BY_TAG_HINT),
            ("SecRuleUpdateTargetById 1 \"ARGS\" \"ARGS_GET\"", BY_ID),
            ("SecRuleUpdateTargetById 1 ARGS ARGS_GET", BY_ID),
        ] {
            let mut parser = Parser::new();
            // Only a `SecRule` is skipped, so these still stop the parse.
            parser.skip_failed_directives();
            let result = parser.from_string(directive);
            assert!(
                result.as_ref().is_err_and(|error| match reason {
                    UNKNOWN | BY_ID => error.message.contains(reason),
                    // `BY_TAG` is also part of the message with the hint, so compare the end
                    _ => error.message.ends_with(reason),
                }),
                "{directive}: {result:?}"
            );
        }
    }

    #[test]
    fn a_two_argument_update_target_adds_the_target() {
        // Only an action update gives a `SecRule` a tag with a bare quote
        const RULE: &str = r#"SecRule ARGS_POST "@streq hit" "id:1,phase:1,deny,tag:t,tag:'my tag',tag:'say \"hi\" now',tag:'say \"hi\"',tag:'a\"',tag:'x\"y'"
SecRuleUpdateActionById 1 tag:a"b"#;
        for directive in [
            "SecRuleUpdateTargetById 1 \"ARGS_GET\"",
            "SecRuleUpdateTargetById 1 ARGS_GET",
            "SecRuleUpdateTargetByTag t ARGS_GET",
            "SecRuleUpdateTargetByTag \"t\" \"ARGS_GET\"",
            "SecRuleUpdateTargetByTag 't' \"ARGS_GET\"",
            "SecRuleUpdateTargetByTag t 'ARGS_GET'",
            "SecRuleUpdateTargetByTag \"my tag\" \"ARGS_GET|ARGS_POST\"",
            "SecRuleUpdateTargetByTag 'my tag' 'ARGS_GET'",
            "SecRuleUpdateTargetByTag  \"my tag\" ARGS_GET",
            r#"SecRuleUpdateTargetByTag "say \"hi\" now" "ARGS_GET""#,
            r#"SecRuleUpdateTargetByTag "say \"hi\"" "ARGS_GET""#,
            r#"SecRuleUpdateTargetByTag "a\"" "ARGS_GET""#,
            r#"SecRuleUpdateTargetByTag x\"y "ARGS_GET""#,
            r#"SecRuleUpdateTargetByTag a"b ARGS_GET"#,
        ] {
            // Without the added `ARGS_GET`, the rule reads no argument in phase 1.
            let rules = format!("{RULE}\n{directive}");
            assert_eq!(interruption_after(&rules, "/?q=hit"), Some((1, 403)), "{directive}");
        }
        // A blank at the end of a quoted TAG is part of it: rule 1 keeps its targets
        let rules = "SecRule ARGS_POST \"@streq hit\" \"id:1,phase:1,deny,tag:t\"\n\
                     SecRule ARGS_POST \"@streq hit\" \"id:2,phase:1,deny,tag:'t '\"\n\
                     SecRuleUpdateTargetByTag \"t \" ARGS_GET";
        assert_eq!(interruption_after(rules, "/?q=hit"), Some((2, 403)));
    }

    #[test]
    fn skip_after_reaches_a_marker_in_any_quoting() {
        // The marker as written, and the `skipAfter` value that names it
        for (marker, label) in [
            ("' END '", "' END '"),
            ("'END'", "END"),
            ("\"'END'\"", "END"),
            ("''END''", "\"'END'\""),
            ("'\"END\"'", "'\"END\"'"),
            (" \"END\"", "END"),
            (" \"'END'\"", "\"'END'\""),
        ] {
            let rules = format!(
                "SecAction id:1,phase:1,pass,skipAfter:{label}\n\
                 SecRule ARGS \"@streq hit\" \"id:2,phase:1,deny\"\n\
                 SecMarker {marker}\n\
                 SecRule ARGS \"@streq hit\" \"id:3,phase:1,deny\""
            );
            assert_eq!(interruption_after(&rules, "/?q=hit"), Some((3, 403)), "{marker}");
        }
    }

    #[test]
    fn a_quote_pair_around_the_argument_is_removed() {
        const RULE: &str = "SecRule ARGS \"@streq hit\" \"id:1,phase:2,deny,tag:t,msg:'m'\"";
        for (directive, denied) in [
            ("SecRuleRemoveByTag 't'", None),
            ("SecRuleRemoveByMsg 'm'", None),
            ("Include 'x.conf'", None),
            // An unmatched quote stays, and `''` does too, as in Go: neither names the tag
            ("SecRuleRemoveByTag 't\"", Some((1, 403))),
            ("SecRuleRemoveByTag ''", Some((1, 403))),
        ] {
            let data = Memory::new([("x.conf".to_owned(), b"SecRuleRemoveByTag t\n".to_vec())]);
            let mut parser = Parser::new().with_rule_data(Arc::new(data));
            parser.from_string(&format!("{RULE}\n{directive}")).unwrap();
            assert_eq!(interruption_of(parser, "/?q=hit"), denied, "{directive}");
        }
        // A `SecAction` list in any of these quotings loads, `chain` included
        for quoting in ["'{}'", "\"'{}'\"", "'\"{}\"'", "\" '{}' \"", "''{}''"] {
            let list = quoting.replace("{}", "id:2,phase:1,deny,chain");
            for (value, denied) in [("hit", Some((2, 403))), ("miss", None)] {
                let rules = format!("SecAction {list}\nSecRule ARGS \"@streq {value}\"");
                assert_eq!(interruption_after(&rules, "/?q=hit"), denied, "{rules}");
            }
        }
    }

    #[test]
    fn from_file_applies_a_directive_and_the_file_it_includes() {
        let data = Memory::new([
            ("included.conf".to_owned(), b"SecWebAppId from_included\n".to_vec()),
            (
                "main.conf".to_owned(),
                b"SecRuleEngine DetectionOnly\nInclude included.conf\n".to_vec(),
            ),
        ]);

        let mut parser = Parser::new().with_rule_data(Arc::new(data));
        assert!(parser.from_file("main.conf").is_ok());

        assert_eq!(parser.config().rule_engine, RuleEngineStatus::DetectionOnly);
        assert_eq!(parser.config().web_app_id, "from_included");
    }

    #[test]
    fn test_sec_component_signature_multiple() {
        let mut parser = Parser::new();
        assert!(parser.from_string("SecComponentSignature \"Component1\"").is_ok());
        assert!(parser.from_string("SecComponentSignature \"Component2\"").is_ok());
        assert_eq!(parser.config().component_names.len(), 2);
        assert_eq!(parser.config().component_names[0], "Component1");
        assert_eq!(parser.config().component_names[1], "Component2");
    }

    #[test]
    fn test_include_glob_pattern_with_no_matches() {
        let glob_pattern = format!("coraza_glob_no_match_{}/*.conf", std::process::id());
        let mut parser = Parser::new();

        let error = parser.from_file(&glob_pattern).unwrap_err();

        assert!(error.message.contains(&glob_pattern));
    }

    #[test]
    fn test_include_recursion_limit() {
        let data = Memory::new([("self_include.conf".to_owned(), b"Include self_include.conf\n".to_vec())]);

        let mut parser = Parser::new().with_rule_data(Arc::new(data));
        let error = parser.from_file("self_include.conf").unwrap_err();

        assert_eq!(parser.include_count, 0);
        assert!(error.message.contains("include nesting exceeds"), "{error:?}");
    }

    #[test]
    fn test_include_relative_path() {
        let data = Memory::new([
            ("main.conf".to_owned(), b"Include subdir/*.conf\n".to_vec()),
            (
                "subdir/sub_rules.conf".to_owned(),
                b"SecWebAppId from_subdir\n".to_vec(),
            ),
        ]);

        let mut parser = Parser::new().with_rule_data(Arc::new(data));
        assert!(parser.from_file("main.conf").is_ok());

        assert_eq!(parser.config().web_app_id, "from_subdir");
    }

    #[test]
    fn test_include_nonexistent_file() {
        let mut parser = Parser::new();
        let error = parser.from_file("/nonexistent/path/to/file.conf").unwrap_err();

        assert!(error.message.contains("failed to read file"), "{error:?}");
    }

    #[test]
    fn include_reads_a_rule_from_memory_and_matches() {
        let data = Memory::new([(
            "rules/main.conf".to_owned(),
            b"SecRule ARGS:q \"@contains attack\" \"id:1,phase:1,deny\"\n".to_vec(),
        )]);
        let mut parser = Parser::new().with_rule_data(Arc::new(data));
        parser.from_file("rules/main.conf").unwrap();
        assert_eq!(parser.rule_count(), 1);

        let waf = parser.compile().unwrap();
        let mut tx = waf.new_transaction_with_id("memory-include");
        tx.add_get_argument("q", "attack here");
        tx.process_request_headers();
        assert!(tx.matched_rules().iter().any(|matched| matched.rule.id == 1));
    }

    #[test]
    fn include_glob_from_memory_keeps_sorted_order() {
        let data = Memory::new([
            ("rules/20-b.conf".to_owned(), b"SecComponentSignature \"B\"\n".to_vec()),
            ("rules/10-a.conf".to_owned(), b"SecComponentSignature \"A\"\n".to_vec()),
            ("rules/30-c.conf".to_owned(), b"SecComponentSignature \"C\"\n".to_vec()),
        ]);
        let mut parser = Parser::new().with_rule_data(Arc::new(data));
        parser.from_file("rules/*.conf").unwrap();

        assert_eq!(parser.config().component_names, ["A", "B", "C"]);
    }

    #[test]
    fn pm_from_file_resolves_from_memory() {
        let data = Memory::new([("phrases.txt".to_owned(), b"# comment\nattack\nscanner\n".to_vec())]);
        let mut parser = Parser::new().with_rule_data(Arc::new(data));
        parser
            .from_string("SecRule ARGS:q \"@pmFromFile phrases.txt\" \"id:1,phase:1,deny\"")
            .unwrap();

        let waf = parser.compile().unwrap();
        let mut tx = waf.new_transaction_with_id("memory-pm");
        tx.add_get_argument("q", "ATTACK");
        tx.process_request_headers();
        assert!(tx.matched_rules().iter().any(|matched| matched.rule.id == 1));
    }

    #[test]
    fn ip_match_from_file_resolves_from_memory() {
        let data = Memory::new([("networks.txt".to_owned(), b"# comment\n203.0.113.0/24\n".to_vec())]);
        let mut parser = Parser::new().with_rule_data(Arc::new(data));
        parser
            .from_string("SecRule REMOTE_ADDR \"@ipMatchFromFile networks.txt\" \"id:2,phase:1,deny\"")
            .unwrap();

        let waf = parser.compile().unwrap();
        let mut tx = waf.new_transaction_with_id("memory-ip");
        tx.set_remote_addr("203.0.113.7");
        tx.process_request_headers();
        assert!(tx.matched_rules().iter().any(|matched| matched.rule.id == 2));
    }

    #[test]
    fn nested_include_resolves_through_memory() {
        let data = Memory::new([
            ("rules/main.conf".to_owned(), b"Include sub/*.conf\n".to_vec()),
            ("rules/sub/child.conf".to_owned(), b"Include deep/grand.conf\n".to_vec()),
            (
                "rules/sub/deep/grand.conf".to_owned(),
                b"SecWebAppId from_nested_memory\n".to_vec(),
            ),
        ]);
        let mut parser = Parser::new().with_rule_data(Arc::new(data));

        parser.from_file("./rules/main.conf").unwrap();
        assert_eq!(parser.config().web_app_id, "from_nested_memory");
    }

    #[test]
    fn include_recursion_limit_applies_through_memory_with_and_without_skipping() {
        for skip_failed in [false, true] {
            let data = Memory::new([("self.conf".to_owned(), b"Include self.conf\n".to_vec())]);
            let mut parser = Parser::new().with_rule_data(Arc::new(data));
            if skip_failed {
                parser.skip_failed_directives();
            }

            let error = parser.from_file("self.conf").unwrap_err();
            assert!(
                error.message.contains("include nesting exceeds"),
                "skip_failed={skip_failed}: {error:?}"
            );
            assert_eq!(parser.include_count, 0, "skip_failed={skip_failed}");
        }
    }

    /// A parser over memory rule data in which each `rules/{level}.conf` includes the next level twice, down to the
    /// `leaf` file at `rules/{depth}.conf`.
    fn fan_out_parser(depth: usize, leaf: &str) -> Parser {
        let mut files: Vec<_> = (0..depth)
            .map(|level| {
                let next = level + 1;
                (
                    format!("rules/{level}.conf"),
                    format!("Include {next}.conf\nInclude {next}.conf\n").into_bytes(),
                )
            })
            .collect();
        files.push((format!("rules/{depth}.conf"), leaf.as_bytes().to_vec()));
        Parser::new().with_rule_data(Arc::new(Memory::new(files)))
    }

    #[test]
    fn include_budget_stops_a_fan_out_dag() {
        // Each level includes the next twice, so an unbounded parse reads
        // 2^11 - 1 files; the budget must stop it long before that.
        let mut parser = fan_out_parser(10, "SecWebAppId end\n");

        let error = parser.from_file("rules/0.conf").unwrap_err();
        assert!(error.message.contains("cannot read more than 1024 files"), "{error:?}");
        assert!(error.message.contains("one top-level parse"), "{error:?}");
    }

    #[test]
    fn include_budget_is_not_skipped_when_failed_directives_are_enabled() {
        let mut parser = fan_out_parser(10, "SecWebAppId end\n");
        parser.skip_failed_directives();

        let error = parser.from_file("rules/0.conf").unwrap_err();
        assert!(error.message.contains("cannot read more than 1024 files"), "{error:?}");
    }

    #[test]
    fn each_top_level_parse_starts_a_new_include_budget() {
        // 2^10 - 1 files: one parse fits the budget, two sharing it would not.
        let mut parser = fan_out_parser(9, "SecWebAppId end\n");

        parser.from_file("rules/0.conf").unwrap();
        parser.from_file("rules/0.conf").unwrap();
    }

    #[test]
    fn pm_and_ip_match_aliases_resolve_from_memory() {
        let data = Memory::new([
            ("phrases.txt".to_owned(), b"attack\n".to_vec()),
            ("networks.txt".to_owned(), b"203.0.113.0/24\n".to_vec()),
        ]);
        let mut parser = Parser::new().with_rule_data(Arc::new(data));
        parser
            .from_string(
                r#"
                SecRule ARGS:q "@pmf phrases.txt" "id:3,phase:1,pass"
                SecRule REMOTE_ADDR "@ipMatchF networks.txt" "id:4,phase:1,deny"
                "#,
            )
            .unwrap();

        let waf = parser.compile().unwrap();
        let mut tx = waf.new_transaction_with_id("memory-aliases");
        tx.add_get_argument("q", "ATTACK");
        tx.set_remote_addr("203.0.113.7");
        tx.process_request_headers();
        assert!(tx.matched_rules().iter().any(|matched| matched.rule.id == 3));
        assert!(tx.matched_rules().iter().any(|matched| matched.rule.id == 4));
    }

    #[test]
    fn a_memory_source_never_falls_back_to_disk() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("present.conf"), "SecWebAppId from_disk\n").unwrap();
        std::fs::write(dir.path().join("phrases.txt"), "attack\n").unwrap();
        // The files exist on disk, but the resolved path is absolute, which the
        // memory source rejects instead of reading the filesystem.
        for (directive, file) in [
            ("Include present.conf", "present.conf"),
            (
                r#"SecRule ARGS:q "@pmf phrases.txt" "id:1,phase:1,deny""#,
                "phrases.txt",
            ),
        ] {
            let mut parser = Parser::new().with_rule_data(Arc::new(Memory::default()));
            parser.state.current_dir = dir.path().to_string_lossy().into_owned();

            let error = parser.from_string(directive).unwrap_err();
            assert!(error.message.contains("rule data path is absolute"), "{error:?}");
            assert!(error.message.contains(file), "{error:?}");
        }
    }

    #[test]
    fn a_missing_include_reports_the_file_and_line() {
        let name = format!("coraza-missing-include-{}.conf", std::process::id());
        let mut parser = Parser::new();
        let error = parser.from_string(&format!("Include {name}")).unwrap_err();

        assert!(
            error.message.starts_with(&format!("failed to read file '{name}': ")),
            "{error:?}"
        );
        assert_eq!(error.file, name);
        assert_eq!(error.line, 1);
    }

    #[test]
    fn test_rule_directives_compile() {
        let mut parser = Parser::new();
        parser
            .from_string(
                r#"
                SecRule ARGS "@contains attack" "id:1,phase:1,deny"
                SecAction "id:2,phase:1,pass"
                SecMarker END
                "#,
            )
            .unwrap();

        assert_eq!(parser.rule_count(), 3);
        assert!(parser.rules.find_by_id(1).is_some());
        assert!(parser.rules.find_by_id(2).is_some());
    }

    #[test]
    fn test_rule_compile_error_reports_location() {
        let mut parser = Parser::new();
        let err = parser
            .from_string("SecRuleEngine On\nSecRule ARGS \"@nosuchop x\" \"id:1\"")
            .unwrap_err();

        assert_eq!(err.line, 2);
        assert!(err.message.contains("unknown operator"), "{err:?}");
    }

    #[test]
    fn test_rule_update_and_remove_directives() {
        let mut parser = Parser::new();
        parser
            .from_string(
                "SecAction \"id:1,phase:1,log,pass\"\nSecAction \"id:2,phase:1,pass\"\nSecRuleUpdateActionById 1 \"nolog\"\nSecRuleRemoveById 2",
            )
            .unwrap();

        assert_eq!(parser.rule_count(), 1);
        let rule = parser.rules.find_by_id(1).unwrap();
        assert!(!rule.metadata().log);
        assert_eq!(rule.actions().first().map(|action| action.name.as_str()), Some("pass"));
    }

    #[test]
    fn test_update_target_by_id_ignores_missing_rules() {
        // The Go profile `SecRuleUpdateTarget.yaml` updates `13-15 16 18`, where 18 is
        // never defined: the ranges and ids that name no rule are no-ops there.
        let mut parser = Parser::new();
        parser
            .from_string(
                "SecRule ARGS:t2 \"@rx bbb\" \"id:16,phase:1,log\"\n\
                 SecRuleUpdateTargetById 13-15 16 18 \"!ARGS:t2\"\n\
                 SecRuleUpdateTargetById 99 \"ARGS:t1\"",
            )
            .unwrap();

        assert_eq!(parser.rule_count(), 1);
        assert!(parser.rules.find_by_id(99).is_none());
    }

    #[test]
    fn target_update_id_range_changes_only_rules_inside_the_range() {
        let mut parser = Parser::new();
        parser
            .from_string(
                "SecRule ARGS:q \"@streq hit\" \"id:30,phase:1,pass\"\n\
                 SecRule ARGS:q \"@streq hit\" \"id:10,phase:1,pass\"\n\
                 SecRule ARGS:q \"@streq hit\" \"id:20,phase:1,pass\"\n\
                 SecRuleUpdateTargetById 10-20 \"!ARGS:q\"",
            )
            .unwrap();
        let waf = parser.into_waf().unwrap();
        let mut tx = waf.new_transaction_with_id("target-range");
        tx.add_get_argument("q", "hit");

        assert!(tx.process_request_headers().is_none());
        assert_eq!(
            tx.matched_rules().iter().map(|rule| rule.rule.id()).collect::<Vec<_>>(),
            [30]
        );
    }

    #[test]
    fn test_chained_rules_join_their_parent() {
        let mut parser = Parser::new();
        parser
            .from_string(
                r#"
                SecRule ARGS "@contains a" "id:1,phase:1,deny,chain"
                    SecRule ARGS "@contains b" ""
                "#,
            )
            .unwrap();

        assert_eq!(parser.rule_count(), 1);
        assert_eq!(parser.rules.find_by_id(1).unwrap().chain.len(), 1);
    }

    /// The error for a disruptive action on a chain link: only the chain starter may carry one.
    const CHAIN_LINK_DISRUPTIVE: &str = "failed to compile directive \"SecRule\": disruptive actions can only be specified in the chain starter rule (parent id: 1)";

    #[test]
    fn chain_disruptive_actions_match_go_acceptance_matrix() {
        let disruptive = [
            "deny",
            "drop",
            "block",
            "pass",
            "redirect:https://example.test",
            "allow",
        ];
        for action in disruptive {
            let mut starter = Parser::new();
            starter
                .from_string(&format!(
                    "SecRule ARGS \"@contains a\" \"id:1,phase:1,{action},chain\"\n\
                     SecRule ARGS \"@contains b\" \"id:2,phase:1,log\""
                ))
                .unwrap();
            assert_eq!(starter.rules.find_by_id(1).unwrap().chain.len(), 1, "{action}");

            for (position, links) in [
                (
                    "middle",
                    format!(
                        "SecRule ARGS \"@contains a\" \"id:1,phase:1,log,chain\"\n\
                         SecRule ARGS \"@contains b\" \"id:2,phase:1,{action},chain\"\n\
                         SecRule ARGS \"@contains c\" \"id:3,phase:1,log\""
                    ),
                ),
                (
                    "last",
                    format!(
                        "SecRule ARGS \"@contains a\" \"id:1,phase:1,log,chain\"\n\
                         SecRule ARGS \"@contains b\" \"id:2,phase:1,log,chain\"\n\
                         SecRule ARGS \"@contains c\" \"id:3,phase:1,{action}\""
                    ),
                ),
            ] {
                let mut parser = Parser::new();
                let error = parser.from_string(&links).unwrap_err();
                assert_eq!(error.message, CHAIN_LINK_DISRUPTIVE, "{action} on {position} link");
            }
        }

        for action in ["skip:1", "skipAfter:END"] {
            let mut parser = Parser::new();
            parser
                .from_string(&format!(
                    "SecRule ARGS \"@contains a\" \"id:1,phase:1,log,chain\"\n\
                     SecRule ARGS \"@contains b\" \"id:2,phase:1,{action},chain\"\n\
                     SecRule ARGS \"@contains c\" \"id:3,phase:1,log\""
                ))
                .unwrap();
            assert_eq!(parser.rules.find_by_id(1).unwrap().chain.len(), 2, "{action}");
        }
    }

    #[test]
    fn inherited_disruptive_actions_are_allowed_on_chain_members() {
        for action in [
            "pass",
            "deny",
            "drop",
            "block",
            "redirect:https://example.test",
            "allow",
        ] {
            let mut parser = Parser::new();
            parser
                .from_string(&format!(
                    "SecDefaultAction \"phase:1,{action}\"\n\
                     SecRule ARGS \"@contains a\" \"id:1,phase:1,chain\"\n\
                     SecRule ARGS \"@contains b\" \"id:2,phase:1\""
                ))
                .unwrap();
            assert_eq!(parser.rules.find_by_id(1).unwrap().chain.len(), 1, "{action}");
        }
    }

    #[test]
    fn explicit_block_is_rejected_even_when_default_action_resolves_it() {
        let mut parser = Parser::new();
        let error = parser
            .from_string(
                "SecDefaultAction \"phase:1,deny\"\n\
                 SecRule ARGS \"@contains a\" \"id:1,phase:1,log,chain\"\n\
                 SecRule ARGS \"@contains b\" \"id:2,phase:1,block\"",
            )
            .unwrap_err();

        assert_eq!(error.message, CHAIN_LINK_DISRUPTIVE);
    }

    #[test]
    fn a_disruptive_chain_member_error_discards_the_chain() {
        let mut parser = Parser::new();
        let error = parser
            .from_string(
                "SecRule ARGS \"@contains a\" \"id:1,phase:1,log,chain\"\n\
                 SecRule ARGS \"@contains b\" \"id:2,phase:1,deny\"",
            )
            .unwrap_err();

        assert_eq!(error.message, CHAIN_LINK_DISRUPTIVE);
        assert!(parser.rules.find_by_id(1).is_none());
    }

    #[test]
    fn skipping_a_disruptive_chain_link_drops_the_pending_chain() {
        let mut parser = Parser::new();
        parser.skip_failed_directives();
        parser
            .from_string(
                "SecRule ARGS \"@contains a\" \"id:1,phase:1,log,chain\"\n\
                 SecRule ARGS \"@contains b\" \"id:2,phase:1,log,chain\"\n\
                 SecRule ARGS \"@contains c\" \"id:3,phase:1,deny,chain\"\n\
                 SecRule ARGS \"@contains d\" \"id:4,phase:1,log\"\n\
                 SecRule ARGS:q \"@contains matched\" \"id:5,phase:1,pass\"",
            )
            .unwrap();

        assert!(parser.rules.find_by_id(1).is_none());
        assert!(parser.rules.find_by_id(2).is_none());
        assert!(parser.rules.find_by_id(3).is_none());
        assert!(parser.rules.find_by_id(4).is_none());
        assert!(parser.rules.find_by_id(5).is_some());
        assert_eq!(parser.rule_count(), 1);
        assert_eq!(parser.skipped().len(), 2);
        assert_eq!(
            parser.skipped().first().map(|error| error.message.as_str()),
            Some(CHAIN_LINK_DISRUPTIVE)
        );

        let waf = parser.compile().unwrap();
        let mut tx = waf.new_transaction_with_id("chain-drop-following-rule");
        tx.add_get_argument("q", "matched");
        tx.process_request_headers();
        assert!(tx.matched_rules().iter().any(|matched| matched.rule.id == 5));
    }

    #[test]
    fn test_skip_failed_directives() {
        let mut parser = Parser::new();
        parser.skip_failed_directives();
        parser
            .from_string(
                r#"
                SecRule ARGS "@nosuchop x" "id:1"
                SecRule ARGS "@contains attack" "id:2,phase:1,deny"
                "#,
            )
            .unwrap();

        let lines: Vec<usize> = parser.skipped().iter().map(|e| e.line).collect();
        assert_eq!(lines, vec![2]);
        assert_eq!(parser.rule_count(), 1);
    }

    #[test]
    fn skip_failed_directives_does_not_swallow_a_configuration_error() {
        for directive in [
            "SecNoSuchDirective On",
            "SecIgnoreRuleCompilationErrors On",
            "SecRuleEngine Maybe",
            "SecRequestBodyLimit abc",
            "SecDefaultAction \"phase:9\"",
            "SecRuleRemoveById not-a-range",
        ] {
            let mut parser = Parser::new();
            parser.skip_failed_directives();
            let error = parser.from_string(directive).unwrap_err();
            assert!(!error.message.is_empty(), "{directive}");
            assert!(
                parser.skipped().is_empty(),
                "{directive} must fail instead of being skipped: {:?}",
                parser.skipped()
            );
        }
    }

    #[test]
    fn tab_separated_secrule_is_not_skipped() {
        let mut parser = Parser::new();
        parser.skip_failed_directives();
        let error = parser
            .from_string("SecRule\tARGS \"@contains x\" \"id:1,phase:1,pass\"")
            .unwrap_err();
        assert!(error.message.contains("unknown directive"), "{error:?}");
        assert!(parser.skipped().is_empty(), "{:?}", parser.skipped());
    }

    #[test]
    fn block_without_a_phase_default_warns() {
        let mut parser = Parser::new();
        parser
            .from_string("SecRule ARGS \"@contains x\" \"id:1,phase:1,block\"")
            .unwrap();
        assert!(
            parser
                .warnings()
                .iter()
                .any(|warning| warning.contains("block has no SecDefaultAction")),
            "{:?}",
            parser.warnings()
        );
    }

    #[test]
    fn loading_scans_each_added_rule_for_a_late_body_ctl_once() {
        let mut parser = Parser::new();
        LATE_CTL_SCANS.with(|scans| scans.set(0));
        for id in 1..=100 {
            parser
                .from_string(&format!("SecAction \"id:{id},phase:2,pass\""))
                .unwrap();
        }
        assert_eq!(LATE_CTL_SCANS.with(std::cell::Cell::get), 100);
    }

    #[test]
    fn a_body_ctl_after_its_body_warns() {
        for (directives, before) in [
            ("SecAction \"id:1,pass,ctl:requestBodyProcessor=JSON\"", Some(2)),
            ("SecAction \"id:1,phase:1,pass,ctl:requestBodyProcessor=JSON\"", None),
            ("SecAction \"id:1,phase:2,pass,ctl:requestBodyLimit=8\"", Some(2)),
            (
                "SecAction \"id:1,phase:5,pass,ctl:forceRequestBodyVariable=On\"",
                Some(2),
            ),
            ("SecAction \"id:1,phase:3,pass,ctl:responseBodyAccess=On\"", None),
            ("SecAction \"id:1,phase:4,pass,ctl:responseBodyAccess=On\"", Some(4)),
            ("SecAction \"id:1,phase:2,pass,ctl:ruleEngine=On\"", None),
            (
                "SecRule ARGS \"x\" \"id:1,phase:1,pass,chain\"\nSecRule ARGS \"x\" \"ctl:requestBodyAccess=On\"",
                None,
            ),
            (
                "SecRule ARGS \"x\" \"id:1,pass,chain\"\nSecRule ARGS \"x\" \"ctl:requestBodyAccess=On\"",
                Some(2),
            ),
            (
                "SecDefaultAction \"phase:2,pass,ctl:requestBodyAccess=On\"\nSecAction \"id:1,phase:2\"",
                Some(2),
            ),
            (
                "SecAction \"id:1,phase:2,pass\"\nSecRuleUpdateActionById 1 \"ctl:requestBodyAccess=On\"",
                Some(2),
            ),
            (
                "SecAction \"id:1,pass\"\nSecRuleUpdateActionById 1 \"id:1,ctl:requestBodyAccess=On\"",
                Some(2),
            ),
            // An update says it once: when it makes a `ctl` late, and not again when it touches the rule.
            (
                "SecAction \"id:1,phase:1,pass,ctl:requestBodyAccess=On\"\nSecRuleUpdateActionById 1 \"phase:2\"",
                Some(2),
            ),
            (
                "SecAction \"id:1,pass,ctl:requestBodyAccess=On\"\nSecRuleUpdateActionById 1 \"t:none\"",
                Some(2),
            ),
        ] {
            let mut parser = Parser::new();
            parser.from_string(directives).unwrap();
            parser.from_string("SecRuleEngine On").unwrap();
            let warnings = parser.warnings();
            assert_eq!(
                warnings.len(),
                usize::from(before.is_some()),
                "{directives}: {warnings:?}"
            );
            assert!(
                warnings.iter().all(|warning| {
                    let end = before.map(|phase: u8| format!("write it before phase {phase}"));
                    warning.starts_with("rule 1: ctl:") && end.is_some_and(|end| warning.ends_with(&end))
                }),
                "{warnings:?}"
            );
        }
    }

    #[test]
    fn persistent_collection_actions_load_with_a_warning() {
        let mut parser = Parser::new();
        parser
            .from_string(
                "SecAction \"id:1,phase:1,pass,initcol:IP=%{REMOTE_ADDR}\"\n\
                 SecAction \"id:2,phase:1,pass,expirevar:IP=60\"",
            )
            .unwrap();

        assert_eq!(parser.rule_count(), 2);
        assert_eq!(parser.warnings().len(), 2);
        assert!(parser.warnings().iter().any(|warning| warning.contains("initcol")));
        assert!(parser.warnings().iter().any(|warning| warning.contains("expirevar")));
    }

    #[test]
    fn default_action_publishes_persistent_collection_warnings() {
        let mut parser = Parser::new();
        parser
            .from_string(
                "SecDefaultAction \"phase:1,pass,initcol:IP=%{REMOTE_ADDR}\"\n\
                 SecDefaultAction \"phase:2,pass,expirevar:IP=60\"",
            )
            .unwrap();

        assert!(parser.warnings().iter().any(|warning| warning.contains("initcol")));
        assert!(parser.warnings().iter().any(|warning| warning.contains("expirevar")));
    }

    #[test]
    fn rejected_default_action_does_not_publish_warnings() {
        for directive in [
            "SecDefaultAction \"phase:1,pass,initcol:IP=x,msg:hello\"",
            "SecDefaultAction \"phase:1,pass\"\nSecDefaultAction \"phase:1,pass,initcol:IP=x\"",
        ] {
            let mut parser = Parser::new();
            assert!(parser.from_string(directive).is_err(), "{directive}");
            assert!(parser.warnings().is_empty(), "{directive}: {:?}", parser.warnings());
        }
    }

    #[test]
    fn update_action_publishes_its_new_warnings() {
        let mut parser = Parser::new();
        parser
            .from_string(
                "SecRule ARGS \"@contains x\" \"id:1,phase:1,pass\"\n\
                 SecRuleUpdateActionById 1 \"initcol:IP=%{REMOTE_ADDR}\"",
            )
            .unwrap();
        assert!(
            parser.warnings().iter().any(|warning| warning.contains("initcol")),
            "{:?}",
            parser.warnings()
        );
    }

    #[test]
    fn update_action_warns_for_block_without_a_phase_default() {
        let mut parser = Parser::new();
        parser
            .from_string(
                "SecRule ARGS \"@contains x\" \"id:1,phase:1,pass\"\n\
                 SecRuleUpdateActionById 1 \"block\"",
            )
            .unwrap();
        assert!(
            parser
                .warnings()
                .iter()
                .any(|warning| warning.contains("block has no SecDefaultAction")),
            "{:?}",
            parser.warnings()
        );
    }

    #[test]
    fn failed_update_action_does_not_publish_warnings() {
        let mut parser = Parser::new();
        let error = parser
            .from_string(
                "SecRule ARGS \"@contains x\" \"id:1,phase:1,pass\"\n\
                 SecRuleUpdateActionById 1 \"initcol:IP=x,noSuchAction\"",
            )
            .unwrap_err();
        assert!(error.message.contains("unknown action"), "{error:?}");
        assert!(parser.warnings().is_empty(), "{:?}", parser.warnings());
    }

    #[test]
    fn every_action_list_is_split_alike() {
        for (value, warnings) in [
            ("setvar:'tx.d=C:\\\\',", 0),
            ("setvar:tx.d=C:\\\\,", 0),
            ("setvar:tx.d=O'Reilly,", 0),
            ("setvar:'tx.d=it's',", 1),
            ("setvar:'tx.d=a' ", 1),
            ("setvar:tx.d=a status:401,", 1),
        ] {
            for directives in [
                format!("SecRule ARGS \"@contains attack\" \"id:1,phase:1,{value}deny\""),
                format!("SecAction \"id:1,phase:1,{value}deny\""),
                format!("SecDefaultAction \"phase:1,{value}deny\"\nSecAction \"id:1,phase:1\""),
                format!("SecAction \"id:1,phase:1,pass\"\nSecRuleUpdateActionById 1 \"{value}deny\""),
                format!("SecAction \"id:1,phase:1,{value}chain,deny\"\nSecRule ARGS \"@contains attack\" \"nolog\""),
            ] {
                let mut parser = Parser::new();
                parser.from_string(&format!("SecRuleEngine On\n{directives}")).unwrap();
                assert_eq!(parser.rule_count(), 1, "{directives}");
                assert_eq!(parser.warnings().len(), warnings, "{directives}");
                assert_eq!(interruption_of(parser, "/?q=attack"), Some((1, 403)), "{directives}");
            }
        }
    }

    #[test]
    fn a_quoted_value_that_may_hide_an_action_is_a_load_error_in_every_action_list() {
        for directive in [
            "SecRule ARGS \"@contains x\" \"id:2,phase:1,deny,msg:'open\"",
            "SecAction \"id:2,phase:1,setvar:'tx.a=1' deny,msg:'open\"",
            "SecDefaultAction \"phase:1,deny,setvar:'tx.a=1\"",
            "SecRuleUpdateActionById 1 \"deny,msg:'open\"",
            "SecRule ARGS \"@contains x\" \"id:2,phase:1,msg:'a' log deny\"",
            "SecAction \"id:2,phase:1,msg:'a';deny\"",
            "SecDefaultAction \"phase:1,setvar:'tx.a=1' log deny\"",
            "SecRuleUpdateActionById 1 \"msg:'C:\\' deny tag:'x'\"",
        ] {
            let mut parser = Parser::new();
            parser.from_string("SecAction \"id:1,phase:1,pass\"").unwrap();
            let error = parser.from_string(directive).unwrap_err();
            assert!(error.message.contains("misplaced quote"), "{directive}: {error:?}");
            assert!(parser.warnings().is_empty(), "{directive}: {:?}", parser.warnings());
            assert_eq!(parser.rule_count(), 1, "{directive}");
            assert!(parser.compile().is_err(), "{directive}");
        }
    }

    #[test]
    fn failed_later_update_id_does_not_commit_earlier_staged_rules() {
        let mut parser = Parser::new();
        parser
            .from_string(
                "SecAction \"id:1,phase:1,log,pass\"\n\
                 SecAction \"id:2,phase:1,log,pass\"",
            )
            .unwrap();

        assert!(parser.from_string("SecRuleUpdateActionById 1 99 \"nolog\"").is_err());
        assert!(parser.rules.find_by_id(1).unwrap().metadata().log);
        assert!(parser.rules.find_by_id(2).unwrap().metadata().log);
    }

    #[test]
    fn update_action_id_changes_refresh_the_rule_index() {
        let mut parser = Parser::new();
        parser
            .from_string(
                "SecAction \"id:1,phase:1,log,pass\"\n\
                 SecRuleUpdateActionById 1 \"id:9,nolog\"",
            )
            .unwrap();

        assert!(parser.rules.find_by_id(1).is_none());
        assert!(parser.rules.find_by_id(9).is_some());

        parser.from_string("SecAction \"id:1,phase:1,pass\"").unwrap();
        assert!(parser.rules.find_by_id(1).is_some());
    }

    #[test]
    fn id_bearing_updates_apply_sequential_ranges_to_staged_ids() {
        let mut parser = Parser::new();
        parser
            .from_string(
                "SecAction \"id:1,phase:1,log,pass\"\n\
                 SecAction \"id:2,phase:1,log,pass\"",
            )
            .unwrap();

        parser.from_string("SecRuleUpdateActionById 1-2 \"id:9\"").unwrap();
        parser.from_string("SecRuleUpdateActionById 9 \"id:10,nolog\"").unwrap();

        assert!(parser.rules.indices_by_id_range(1, 2).is_empty());
        assert!(parser.rules.indices_by_id_range(9, 9).is_empty());
        assert_eq!(parser.rules.indices_by_id_range(10, 10), [0, 1]);
        for index in 0..2 {
            let rule = parser.rules.rule_at(index).unwrap();
            assert_eq!(rule.metadata().id(), 10);
            assert!(!rule.metadata().log);
        }
    }

    #[test]
    fn failed_id_bearing_update_keeps_all_live_rules_unchanged() {
        let mut parser = Parser::new();
        parser
            .from_string(
                "SecAction \"id:1,phase:1,log,pass\"\n\
                 SecAction \"id:2,phase:1,log,pass\"",
            )
            .unwrap();

        assert!(
            parser
                .from_string("SecRuleUpdateActionById 1 99 \"id:9,nolog\"")
                .is_err()
        );
        assert!(parser.rules.find_by_id(1).unwrap().metadata().log);
        assert!(parser.rules.find_by_id(2).unwrap().metadata().log);
        assert!(parser.rules.find_by_id(9).is_none());
    }

    #[test]
    fn test_failed_directive_stops_parsing_by_default() {
        let mut parser = Parser::new();
        let result = parser.from_string("SecDefaultAction \"phase:1\"\nSecAction \"id:2,pass\"");

        assert!(result.is_err());
        assert!(parser.skipped().is_empty());
        assert_eq!(parser.rule_count(), 0);
    }

    #[test]
    fn test_skip_failed_directives_drops_a_chain_with_a_failed_link() {
        let mut parser = Parser::new();
        parser.skip_failed_directives();
        parser
            .from_string(
                r#"
                SecRule ARGS "@contains a" "id:1,phase:1,deny,chain"
                    SecRule ARGS "@nosuchop b" "chain"
                SecRule ARGS "@contains c" ""
                SecAction "id:2,phase:1,pass"
                "#,
            )
            .unwrap();

        assert!(parser.rules.find_by_id(1).is_none());
        assert!(parser.rules.find_by_id(2).is_some());
        assert_eq!(parser.rule_count(), 1);
        assert_eq!(parser.skipped().len(), 2);
    }

    #[test]
    fn test_skip_failed_chain_parent_and_links() {
        let mut parser = Parser::new();
        parser.skip_failed_directives();
        parser
            .from_string(
                "SecRule ARGS \"@nosuchop a\" \"id:1,phase:1,deny,chain\"\n\
                 SecRuleEngine On\n\
                 SecRule ARGS \"@contains b\" \"chain\"\n\
                 SecAction \"id:2,phase:1,pass\"\n\
                 SecRule ARGS \"@contains c\" \"id:3,phase:1,deny\"",
            )
            .unwrap();

        assert_eq!(parser.config().rule_engine, RuleEngineStatus::On);
        assert!(parser.rules.find_by_id(1).is_none());
        assert!(parser.rules.find_by_id(2).is_none());
        assert!(parser.rules.find_by_id(3).is_some());
        assert_eq!(parser.rule_count(), 1);
        assert_eq!(
            parser.skipped().iter().map(|error| error.line).collect::<Vec<_>>(),
            [1, 3, 4]
        );
    }

    /// The `(rule id, status)` of the interruption of a GET request for `uri` once `parser` is compiled.
    fn interruption_of(parser: Parser, uri: &str) -> Option<(i32, u16)> {
        let waf = parser.compile().unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1");
        tx.process_request_headers();
        tx.process_request_body(b"");
        tx.interruption()
            .map(|interruption| (interruption.rule_id, interruption.status))
    }

    /// `interruption_of` for a new parser that read `directives`.
    fn interruption_after(directives: &str, uri: &str) -> Option<(i32, u16)> {
        let mut parser = Parser::new();
        parser.from_string(directives).unwrap();
        interruption_of(parser, uri)
    }

    /// `malformed`, then a rule denying `attack`.
    fn then_denying_attack(malformed: &str) -> String {
        format!(
            "SecRuleEngine On\n\
             {malformed}\n\
             SecRule ARGS \"@contains attack\" \"id:200,phase:1,deny,status:403\""
        )
    }

    /// A parser that read `directives`, skipping the rules that fail.
    fn read_skipping(directives: &str) -> Parser {
        let mut parser = Parser::new();
        parser.skip_failed_directives();
        parser.from_string(directives).unwrap();
        parser
    }

    #[test]
    fn a_failed_parse_refuses_every_later_call() {
        // The failed call leaves this chain open, so a later rule would join it.
        let starter = "SecRule REQUEST_URI \"@beginsWith /partner/\" \"id:130,phase:2,pass,nolog,chain\"";
        let link = "SecRule REQUEST_URI \"@beginsWith /partner/\" \"ctl:ruleEngine=Off\"";
        for directive in ["SecIgnoreRuleCompilationErrors Off", "SecNoSuchDirective x"] {
            let failing = format!("{starter}\n{directive}");
            let data: Arc<dyn RuleData> = Arc::new(Memory::new([
                ("failing.conf".to_owned(), failing.clone().into_bytes()),
                ("link.conf".to_owned(), link.as_bytes().to_vec()),
            ]));
            for (skipping, from_file) in [(false, false), (false, true), (true, false), (true, true)] {
                let case = format!("{directive}, skipping={skipping}, from_file={from_file}");
                let mut parser = Parser::new().with_rule_data(Arc::clone(&data));
                if skipping {
                    parser.skip_failed_directives();
                }
                let first = if from_file {
                    parser.from_file("failing.conf")
                } else {
                    parser.from_string(&failing)
                }
                .unwrap_err();
                assert!(first.message.contains("unknown directive"), "{case}: {first}");

                for later in [parser.from_string(link), parser.from_file("link.conf")] {
                    let later = later.unwrap_err();
                    let message = format!("a previous parse failed, create a new Parser: {}", first.message);
                    assert_eq!(later.message, message, "{case}");
                    assert_eq!((&later.file, later.line), (&first.file, first.line), "{case}");
                }
                assert_eq!(parser.total_rule_count(), 1, "{case}: the link was not read");
                assert!(
                    parser
                        .into_waf()
                        .is_err_and(|error| error.to_string().contains(&first.to_string())),
                    "{case}"
                );
            }
        }
    }

    #[test]
    fn skipping_drops_the_links_of_a_malformed_chain_starter() {
        let directives = "SecRuleEngine On\n\
                          SecRule REQUEST_URI @beginsWith /partner/ \"id:130,phase:1,pass,nolog,chain\"\n\
                              SecRule REQUEST_URI \"@beginsWith /partner/\" \"ctl:ruleEngine=Off\"\n\
                          SecRule ARGS \"@contains attack\" \"id:200,phase:2,deny,status:403\"";

        assert_eq!(
            interruption_of(read_skipping(directives), "/partner/orders?q=attack"),
            Some((200, 403))
        );
    }

    #[test]
    fn skipped_chain_detection_matches_go_quoting_and_spacing() {
        let loads = Some((200, 403));
        for (malformed, expected) in [
            // Go leaves the action list empty when a malformed rule's options contain no
            // space (`LastIndexByte(' ') < 0`), so no chain is declared and the next rule
            // loads standalone.
            ("SecRule id:1,phase:1,chain", loads),
            ("SecRule chain", loads),
            // Go strips wrapping quotes from a directive's options before chain detection
            // and reads the last token without trimming leading spaces. Shapes whose
            // options are wholly quoted have no last token, so the next rule loads and
            // fires.
            ("SecRule \"id:1,phase:1,chain\"", loads),
            ("SecRule \"id:1,phase:1,chain \"", loads),
            ("SecRule \"chain\"", loads),
            // Extra unquoted spaces still leave one, so the next rule is swallowed as a
            // link of the dropped chain, as in Go.
            ("SecRule  id:1,phase:1,chain", None),
            ("SecRule   id:1,phase:1,chain  ", None),
            // Go's MaybeRemoveQuotes strips one quote pair without trimming whitespace, so
            // `SecAction " 'chain' "` keeps its single-quoted content quoted and does not
            // declare a chain: the next rule loads and fires.
            (
                "SecRule ARGS \"@missing x\" \"id:130,phase:1,pass,chain\"\nSecAction \" 'chain' \"",
                loads,
            ),
            // A quote left open, a load error here only, does not hide the chain
            (
                "SecRule ARGS \"@contains x\" \"id:130,phase:1,pass,chain,msg:'open\"",
                None,
            ),
            (
                "SecRule ARGS \"@missing x\" \"id:130,phase:1,pass,chain\"\nSecAction \" 'chain'\"",
                loads,
            ),
            // A link is judged by its whole list, a rule quoted in a message included
            (
                "SecRule ARGS \"@missing x\" \"id:130,phase:1,pass,chain\"\n\
                 SecAction \"t:none,msg:'see \"SecRule ARGS \"@rx b\"\" and,chain,more'\"",
                loads,
            ),
            // Blanks before the list are not part of it, after a starter refused for its
            // operator or for its list
            (
                "SecRule ARGS \"@missing x\" \"id:130,phase:1,pass,chain\"\nSecAction  \"t:none,chain\"",
                None,
            ),
            (
                "SecRule ARGS \"@rx zz\" \"id:130,phase:1,pass,chain,msg:'a \"b\" c'\"\nSecAction  \"t:none,chain\"",
                None,
            ),
            // Only one pair of quotes around the options is removed, and a list loses one more
            (
                "SecRule ARGS \"@missing x\" \"id:130,phase:1,pass,chain\"\nSecAction \"\"\"t:none,chain\"\"\"",
                loads,
            ),
            // Single quotes around the options come off too, as in Go, so the last token declares a
            // chain
            ("SecRule 'ARGS id:1,phase:1,chain'", None),
            // A `SecAction` link declares a chain in the quotes that it loads with
            (
                "SecRule ARGS \"@missing x\" \"id:130,phase:1,pass,chain\"\nSecAction 't:none,chain'",
                None,
            ),
            (
                "SecRule ARGS \"@missing x\" \"id:130,phase:1,pass,chain\"\nSecAction \"'t:none,chain'\"",
                None,
            ),
            (
                "SecRule ARGS \"@missing x\" \"id:130,phase:1,pass,chain\"\nSecAction '\"t:none,chain\"'",
                None,
            ),
        ] {
            assert_eq!(
                interruption_of(read_skipping(&then_denying_attack(malformed)), "/?q=attack"),
                expected,
                "the rule after the malformed {malformed:?}"
            );
        }
    }

    #[test]
    fn a_rule_joined_to_an_action_list_is_an_error() {
        let next = "SecRule ARGS \"@contains attack\" \"id:2,phase:1,deny\"";
        for first in [
            "SecRule ARGS \"@streq zz\" \"id:1,phase:1,pass,msg:'x y'\"",
            "SecAction \"id:1,phase:1,pass,msg:'x y'\"",
            "SecAction  \"id:1,phase:1,pass,msg:'x y'\"",
        ] {
            let error = Parser::new().from_string(&format!("{first} \\\n{next}")).unwrap_err();
            assert!(error.message.contains("invalid actions"), "{first}: {error}");
            assert_eq!(
                interruption_after(&format!("SecRuleEngine On\n{first}\n{next}"), "/?q=attack").map(|(id, _)| id),
                Some(2),
                "{first}"
            );
        }
    }

    #[test]
    fn skipping_finds_the_chain_of_a_rule_with_text_after_its_actions() {
        for (list, chain) in [
            // `chain` counts on either side of an inner quote
            (r#""id:1,phase:1,pass,chain,msg:'a "b" c'""#, true),
            (r#""id:1,phase:1,pass,msg:'a "b" c',chain""#, true),
            (r#""id:1,phase:1,pass,msg:'a "b" c'""#, false),
            // The list of a rule quoted in a message says nothing about the chain
            (r#""id:1,phase:1,pass,chain,msg:'use "SecRule ARGS "x" "y"'""#, true),
            (r#""id:1,phase:1,pass,chain,msg:'a "SecAction "nolog"" c'""#, true),
            (r#""id:1,phase:1,pass,msg:'a "SecAction "id:2,chain,pass"" c'""#, false),
            (r#""id:1,phase:1,pass,msg:'a "SecRule ARGS "@rx b"" c',chain""#, true),
            // A joined rule can be the same text, so its list counts as part of the first
            (
                r#""id:1,phase:1,pass,chain,msg:'x'" SecRule ARGS "@rx b" "t:none""#,
                true,
            ),
            (r#""id:1,phase:1,pass,msg:'x'" SecRule ARGS "@rx b" "id:2,chain""#, true),
        ] {
            for refused in [
                format!("SecRule ARGS \"@rx zz\" {list}"),
                format!("SecRule \"ARGS \"@rx zz\" {list}\""),
            ] {
                // A link that loads on its own turns the engine off before the last rule
                let link = "SecRule REQUEST_URI \"@rx /\" \"phase:1,ctl:ruleEngine=Off\"";
                for (directives, denied) in [(format!("{refused}\n{link}"), chain), (refused, !chain)] {
                    let parser = read_skipping(&then_denying_attack(&directives));
                    assert!(!parser.skipped().is_empty(), "{directives} is not refused");
                    assert_eq!(interruption_of(parser, "/?q=attack").is_some(), denied, "{directives}");
                }
            }
        }
    }

    #[test]
    fn non_dispatching_directives_are_not_consumed_as_dropped_links() {
        // A bare `SecAction` and a tab-separated `SecRule` fail directive dispatch
        // ("requires an argument" / unknown directive) in Go and in the normal Rust
        // path; the dropped-chain shortcut must not swallow them instead.
        for (line, expected) in [
            ("SecAction", "requires an argument"),
            (
                "SecRule\tARGS \"@contains attack\" \"id:200,phase:1,deny,status:403\"",
                "unknown directive",
            ),
        ] {
            let mut parser = Parser::new();
            parser.skip_failed_directives();
            let error = parser
                .from_string(&format!(
                    "SecRuleEngine On\n\
                     SecRule ARGS \"@missing x\" \"id:130,phase:1,pass,chain\"\n\
                     {line}",
                ))
                .unwrap_err();
            assert!(
                error.to_string().contains(expected),
                "line {line:?}: unexpected error: {error}"
            );
        }
    }

    #[test]
    fn secmarker_ends_a_chain_dropped_for_a_skipped_rule() {
        let directives = "SecRuleEngine On\n\
                          SecRule REQUEST_URI \"@noSuchOperator /partner/\" \
                              \"id:130,phase:1,pass,nolog,chain\"\n\
                          SecMarker END\n\
                          SecRule ARGS \"@contains attack\" \"id:200,phase:2,deny,status:403\"";

        assert_eq!(
            interruption_of(read_skipping(directives), "/partner/orders?q=attack"),
            Some((200, 403))
        );
    }

    #[test]
    fn test_skip_failed_directive_discards_open_chain_before_following_rule() {
        let mut parser = Parser::new();
        parser.skip_failed_directives();
        parser
            .from_string(
                "SecRule ARGS \"@contains a\" \"id:1,phase:1,deny,chain\"\n\
                 SecRule ARGS \"@nosuchop x\" \"id:4,phase:1,pass\"\n\
                 SecRule ARGS \"@contains b\" \"id:2,phase:1,deny\"\n\
                 SecAction \"id:3,phase:1,pass\"",
            )
            .unwrap();

        // The failed SecRule discards the open chain; the next rule is a new
        // top-level rule, exactly as Go's `DiscardPendingChain` leaves it.
        assert!(parser.rules.find_by_id(1).is_none());
        assert!(parser.rules.find_by_id(2).is_some());
        assert!(parser.rules.find_by_id(3).is_some());
        assert_eq!(parser.rule_count(), 2);
        assert_eq!(parser.skipped().len(), 1);
    }

    /// `count` `SecAction` directives with the ids `1..=count`, one per line.
    fn sec_actions(count: usize) -> String {
        (1..=count)
            .map(|id| format!("SecAction \"id:{id},pass\""))
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn rule_limit_accepts_the_boundary_and_rejects_one_more() {
        let rules = sec_actions(3);

        let mut at_limit = Parser::new().with_rule_limit(3);
        at_limit.from_string(&rules).unwrap();
        assert_eq!(at_limit.rule_count(), 3, "exactly the limit is accepted");
        assert_eq!(at_limit.total_rule_count(), 3, "successful rules are counted once");

        let mut over = Parser::new().with_rule_limit(3);
        let error = over
            .from_string(&format!("{rules}\nSecAction \"id:4,pass\""))
            .unwrap_err();
        assert!(error.message.contains("rule limit of 3 rules"), "{error:?}");
        assert_eq!(over.rule_count(), 4, "parsing stops at limit + 1, not at the end");
    }

    #[test]
    fn rule_limit_bounds_a_newline_packed_directive_string() {
        for skip_failed in [false, true] {
            let mut parser = Parser::new().with_rule_limit(2);
            if skip_failed {
                parser.skip_failed_directives();
            }
            let error = parser.from_string(&sec_actions(100)).unwrap_err();
            assert!(
                error.message.contains("rule limit of 2 rules"),
                "skip_failed={skip_failed}: {error:?}"
            );
            assert_eq!(
                parser.rule_count(),
                3,
                "skip_failed={skip_failed}: the packed string stops at limit + 1"
            );
        }
    }

    #[test]
    fn rule_limit_bounds_an_include_expansion() {
        let data = Memory::new([("many.conf".to_owned(), sec_actions(100).into_bytes())]);
        let mut parser = Parser::new().with_rule_data(Arc::new(data)).with_rule_limit(2);
        let error = parser.from_string("Include many.conf").unwrap_err();
        assert!(error.message.contains("rule limit of 2 rules"), "{error:?}");
        assert_eq!(parser.rule_count(), 3, "the included file stops at limit + 1");
    }

    #[test]
    fn rule_limit_counts_rules_removed_by_directives() {
        let mut parser = Parser::new().with_rule_limit(2);
        let error = parser
            .from_string(
                "SecAction \"id:1,pass\"\n\
                 SecAction \"id:2,pass\"\n\
                 SecRuleRemoveById 1 2\n\
                 SecAction \"id:3,pass\"",
            )
            .unwrap_err();
        assert!(
            error.message.contains("rule limit of 2 rules"),
            "removing rules must not refund the budget: {error:?}"
        );
    }

    #[test]
    fn rule_limit_stops_duplicate_ids_when_failed_directives_are_skipped() {
        let mut parser = Parser::new().with_rule_limit(2);
        parser.skip_failed_directives();
        let error = parser
            .from_string(
                "SecRule ARGS \"@contains x\" \"id:1,pass\"\n\
                 SecRule ARGS \"@contains x\" \"id:1,pass\"\n\
                 SecRule ARGS \"@contains x\" \"id:1,pass\"",
            )
            .unwrap_err();
        assert!(
            error.message.contains("rule limit of 2 rules"),
            "rejected compiles must still count: {error:?}"
        );
    }

    #[test]
    fn rule_limit_counts_failed_compilation_attempts() {
        for directive in [
            "SecRule REQUEST_URI \"@unknown_operator value\" \"id:1,pass\"",
            "SecRule ARGS \"@contains x\" \"id:not-a-number,pass\"",
        ] {
            let mut parser = Parser::new().with_rule_limit(2);
            parser.skip_failed_directives();
            let error = parser
                .from_string(&format!("{directive}\n{directive}\n{directive}"))
                .unwrap_err();
            assert!(
                error.message.contains("rule limit of 2 rules"),
                "{directive}: {error:?}"
            );
            assert_eq!(parser.rule_count(), 0);
            assert_eq!(parser.total_rule_count(), 3);
            assert_eq!(parser.skipped().len(), 2);
        }
    }

    #[test]
    fn rule_limit_counts_failed_rules_in_includes() {
        let rules = b"SecRule REQUEST_URI \"@unknown_operator value\" \"id:1,pass\"\n";
        let data = Memory::new([("bad.conf".to_owned(), rules.repeat(3))]);
        let mut parser = Parser::new().with_rule_data(Arc::new(data)).with_rule_limit(2);
        parser.skip_failed_directives();
        let error = parser.from_string("Include bad.conf").unwrap_err();
        assert!(error.message.contains("rule limit of 2 rules"), "{error:?}");
        assert_eq!(parser.total_rule_count(), 3);
        assert_eq!(parser.skipped().len(), 2);
    }

    #[test]
    fn rule_limit_counts_failed_rules_without_skipping() {
        let mut parser = Parser::new().with_rule_limit(1);
        assert!(
            parser
                .from_string("SecRule REQUEST_URI \"@unknown_operator value\" \"id:1,pass\"")
                .is_err()
        );
        assert_eq!(parser.total_rule_count(), 1);
    }

    #[test]
    fn a_lowered_rule_limit_rejects_before_compiling_the_next_rule() {
        let mut parser = Parser::new();
        parser
            .from_string("SecAction \"id:1,pass\"\nSecAction \"id:2,pass\"")
            .unwrap();
        let mut parser = parser.with_rule_limit(1);

        // The file does not exist: reaching the operator would report a read error, so a
        // limit error proves the budget rejected the directive before reading rule data.
        let error = parser
            .from_string("SecRule REQUEST_URI \"@pmFromFile missing.list\" \"id:3,pass\"")
            .unwrap_err();
        assert!(error.message.contains("rule limit of 1 rules"), "{error:?}");
        assert_eq!(parser.total_rule_count(), 2, "the rejected directive was not counted");
    }

    #[test]
    fn rule_limit_counts_chain_members_and_markers_once() {
        let mut parser = Parser::new().with_rule_limit(4);
        parser
            .from_string(
                "SecRule REQUEST_URI \"@contains /\" \"id:1,pass,chain\"\n\
                 SecRule REQUEST_URI \"@contains /\" \"t:none\"\n\
                 SecMarker END\n\
                 SecAction \"id:2,pass\"",
            )
            .unwrap();
        assert_eq!(parser.total_rule_count(), 4);
        assert_eq!(parser.rule_count(), 3);
    }

    #[test]
    fn no_rule_limit_leaves_parsing_unlimited() {
        let mut parser = Parser::new();
        parser.from_string(&sec_actions(100)).unwrap();
        assert_eq!(parser.rule_count(), 100);
    }
}
