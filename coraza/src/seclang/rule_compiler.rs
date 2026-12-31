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

//! Rule compilation from SecLang directives.
//!
//! Compiles `SecRule`, `SecAction`, and `SecMarker` directives into rule structures.

use std::{borrow::Cow, collections::BTreeMap};

use winnow::{
    combinator::{alt, delimited, repeat},
    error::EmptyError,
    prelude::*,
    token::{any, take_till},
};

use crate::{
    actions::{ActionCompileContext, ActionType, RuleMetadata, compile_action},
    config::WafConfig,
    operators::{IpMatch, OperatorContext},
    rules::Rule,
    seclang::{
        CompileError,
        action_parser::{ParsedAction, declares_chain},
        operator_parser::parse_operator_in,
        parse_actions,
        variable_parser::parse_variables_in_mode,
    },
    transaction::server_name_of,
    types::{RulePhase, RuleVariable},
};

/// Fallible result returned while compiling a rule.
type CompileResult<T> = Result<T, CompileError>;

/// [`compile_sec_rule_in`] in the default [`OperatorContext`], whose rule data is an empty
/// [`Memory`](crate::rule_data::Memory) so a rule that reads a data file fails, and with the
/// built-in default actions, as in a configuration without `SecDefaultAction`.
#[cfg(test)]
pub(crate) fn compile_sec_rule(input: &str) -> CompileResult<Rule> {
    compile_sec_rule_in(
        input,
        &OperatorContext::default(),
        &DefaultActions::default(),
        ActionCompileContext::default(),
        &WafConfig::default(),
    )
}

/// Compiles the arguments of a `SecRule` directive (`VARIABLES OPERATOR ACTIONS`, without
/// `SecRule`) into a rule, creating the operator in `context` and merging the actions
/// with `defaults`.
pub(crate) fn compile_sec_rule_in(
    input: &str,
    context: &OperatorContext<'_>,
    defaults: &DefaultActions,
    action_context: ActionCompileContext<'_>,
    config: &WafConfig,
) -> CompileResult<Rule> {
    let RuleArguments {
        variables: vars,
        operator,
        actions,
    } = RuleArguments::parse(input)?;
    // Text after the closing quote could be a rule, joined to this one by a stray `\`
    if quoted_text.parse(actions).is_err() {
        return Err(CompileError::new(format!(
            "invalid actions for rule with operator: {:?}",
            input.trim()
        )));
    }

    let variable_specs = parse_variables_in_mode(vars, config.multiphase_evaluation)
        .map_err(|error| CompileError::new(format!("failed to parse variables '{vars}': {error}")))?;

    let mut rule = Rule::new();
    let rule_operator = parse_operator_in(operator.as_ref(), context, &mut rule.metadata_mut().warnings)
        .map_err(|error| CompileError::new(format!("failed to parse operator '{operator}': {error}")))?;

    let parsed_actions = parse_actions(actions, action_context, &mut rule.metadata_mut().warnings)
        .map_err(|error| CompileError::new(format!("failed to parse actions '{actions}': {error}")))?;

    let reads_server_name = variable_specs
        .iter()
        .any(|spec| spec.gives_values_of(RuleVariable::ServerName));
    for var_spec in variable_specs {
        rule = rule.add_variable(var_spec);
    }

    rule = rule.with_operator(rule_operator);
    operator.as_ref().clone_into(&mut rule.operator_text);

    let mut rule = add_actions(rule, &parsed_actions, defaults, action_context)?;
    // Any other transformation can give the value the form of the argument.
    if reads_server_name
        && rule
            .metadata()
            .transformations
            .iter_names()
            .all(|name| name.eq_ignore_ascii_case("lowercase"))
    {
        rule.metadata_mut().warnings.extend(server_name_warning(&operator));
    }
    Ok(rule)
}

/// A warning if `operator` compares `SERVER_NAME` with a host in a form that it does not hold.
///
/// `@rx` is left out: whether a pattern can match is not worth deciding.
fn server_name_warning(operator: &str) -> Option<String> {
    let (function, argument) = operator.trim_start().split_once(' ')?;
    let (function, argument) = (function.trim_end(), argument.trim_start());
    if argument.contains("%{") {
        return None;
    }

    let lost = |text: &str| (server_name_of(text) != text).then_some(argument);
    let name = function.strip_prefix('!').unwrap_or(function);
    let part = match name.to_ascii_lowercase().as_str() {
        "@streq" | "@endswith" => lost(argument),
        // The next label can follow a dot.
        "@beginswith" => lost(argument.trim_end_matches('.')),
        // A part of an IPv6 address can have one colon too, but only hex digits and `[` before it.
        "@contains" | "@strmatch" => {
            let port = argument.split_once(':').is_some_and(|(host, port)| {
                !port.contains(':') && host.contains(|c: char| !c.is_ascii_hexdigit() && c != '[')
            });
            (port || argument.contains(|c: char| c.is_ascii_uppercase())).then_some(argument)
        },
        // The host is searched in the argument, so a port after it does no harm.
        "@within" => argument
            .split(|c: char| !c.is_alphanumeric() && !".-_:[]%".contains(c))
            .find(|word| {
                let held = server_name_of(word);
                !word.starts_with(&held) && !argument.contains(&held)
            }),
        "@ipmatch" => argument
            .split(',')
            .map(str::trim)
            .find(|entry| IpMatch::new(entry).has_ipv6()),
        _ => None,
    }?;
    Some(format!(
        "SERVER_NAME holds the host of a Host header in lower case, without port or trailing dot, and an IPv6 address \
         in brackets, which @ipMatch does not read; this part of the {function} argument does not match the host it \
         names: {part:?}"
    ))
}

/// [`compile_sec_action_in`] with the built-in default actions, as in a configuration
/// without `SecDefaultAction`.
#[cfg(test)]
pub(crate) fn compile_sec_action(input: &str) -> CompileResult<Rule> {
    compile_sec_action_in(input, &DefaultActions::default(), ActionCompileContext::default())
}

/// Compiles the actions of a `SecAction` directive (without `SecAction`) into a rule
/// without operator, which always matches, merging them with `defaults`.
///
/// `input` is as written: a list in double quotes ends at its closing quote, like that
/// of a `SecRule`.
pub(crate) fn compile_sec_action_in(
    input: &str,
    defaults: &DefaultActions,
    action_context: ActionCompileContext<'_>,
) -> CompileResult<Rule> {
    let mut actions = input.trim();
    // As `evaluate_line` does; a list in double quotes ends at its closing quote instead
    if actions.starts_with('\'') {
        actions = strip_wrapping_quotes(actions);
    }
    if actions.starts_with('"') {
        actions = double_quoted
            .parse(actions)
            .map_err(|_error| CompileError::new(format!("invalid actions: {actions:?}")))?
            .trim();
    }
    let actions = remove_matching_quotes(actions);

    let mut rule = Rule::new();
    let parsed_actions = parse_actions(actions, action_context, &mut rule.metadata_mut().warnings)
        .map_err(|error| CompileError::new(format!("failed to parse actions '{actions}': {error}")))?;

    add_actions(rule, &parsed_actions, defaults, action_context)
}

/// Applies a rule's parsed actions to `rule`, merged with the defaults of its phase.
///
/// As in Go Coraza, the defaults' actions other than the disruptive one apply first,
/// then the rule's own, but for `block`. The defaults' disruptive action applies last,
/// if the rule has no other. Without defaults for its phase, a rule keeps its actions
/// as written, `block` included (which then does nothing).
fn add_actions(
    mut rule: Rule,
    parsed_actions: &[ParsedAction],
    defaults: &DefaultActions,
    action_context: ActionCompileContext<'_>,
) -> CompileResult<Rule> {
    let Some(defaults) = defaults.for_phase(phase_of(parsed_actions)?) else {
        apply_actions(&mut rule, parsed_actions, true, false, action_context)?;
        warn_block_without_default(&mut rule, defaults);
        return Ok(rule);
    };

    apply_actions(&mut rule, &defaults.others, false, false, action_context)?;
    apply_actions(&mut rule, parsed_actions, true, true, action_context)?;
    if !rule
        .actions()
        .iter()
        .any(|action| action.action_type() == ActionType::Disruptive)
    {
        apply_actions(
            &mut rule,
            std::slice::from_ref(&defaults.disruptive),
            false,
            false,
            action_context,
        )?;
    }
    Ok(rule)
}

/// Surface a `block` action that a phase has no `SecDefaultAction` to resolve.
///
/// Without a phase default `block` stays a disruptive action the runtime ignores, so
/// the rule is detect-only by accident. Both initial compilation and
/// `SecRuleUpdateActionById` use this warning.
pub(crate) fn warn_block_without_default(rule: &mut Rule, defaults: &DefaultActions) {
    if defaults.for_phase(rule.metadata().phase).is_some() {
        return;
    }
    if rule.actions().iter().any(|action| action.is_builtin("block")) {
        rule.metadata_mut().warnings.push(
            "block has no SecDefaultAction for this phase and does nothing; use deny, drop or a \
             phase default"
                .to_owned(),
        );
    }
}

/// Applies parsed actions to `rule` in order: metadata actions update its metadata,
/// the others are added to it (a later disruptive action replaces an earlier one).
pub(crate) fn apply_actions(
    rule: &mut Rule,
    parsed_actions: &[ParsedAction],
    explicit: bool,
    defer_block: bool,
    action_context: ActionCompileContext<'_>,
) -> CompileResult<()> {
    for parsed in parsed_actions {
        if let Some(action) = compile_action(&parsed.key, &parsed.value, rule.metadata_mut(), action_context)? {
            if explicit && action.action_type() == ActionType::Disruptive {
                rule.explicit_disruptive = true;
            }
            if defer_block && action.is_builtin("block") {
                continue;
            }
            rule.push_action(action);
        }
    }
    Ok(())
}

/// The phase that the `phase` action among `actions` gives a rule (2 without one).
fn phase_of(actions: &[ParsedAction]) -> CompileResult<RulePhase> {
    let mut metadata = RuleMetadata::new();
    for action in actions.iter().filter(|a| a.key == "phase") {
        compile_action(
            &action.key,
            &action.value,
            &mut metadata,
            ActionCompileContext::default(),
        )?;
    }
    Ok(metadata.phase)
}

/// The actions `SecDefaultAction` gives the rules of each phase, which rules compiled
/// after it inherit; see `add_actions`.
///
/// Phase 2 has built-in defaults, `phase:2,log,auditlog,pass`, until a
/// `SecDefaultAction` sets its own; the other phases have none.
#[derive(Debug, Clone, Default)]
pub(crate) struct DefaultActions {
    /// Default actions by rule phase.
    phases: BTreeMap<RulePhase, PhaseDefaults>,
}

/// The defaults of one phase.
#[derive(Debug, Clone)]
struct PhaseDefaults {
    /// Actions applied before the rule's own, in order
    others: Vec<ParsedAction>,
    /// Applies when the rule has no disruptive action, or `block`
    disruptive: ParsedAction,
}

impl DefaultActions {
    /// Adds the defaults of one `SecDefaultAction`.
    ///
    /// Warnings raised by its actions are appended to `warnings` only when the directive
    /// succeeds; a rejected directive publishes nothing.
    ///
    /// # Errors
    ///
    /// If `actions` is not valid, names no phase or no disruptive action, holds metadata
    /// actions (`id`, `msg`, `tag`, ...) or transformations, or its phase already has
    /// defaults.
    pub(crate) fn add(
        &mut self,
        actions: &str,
        action_context: ActionCompileContext<'_>,
        warnings: &mut Vec<String>,
    ) -> CompileResult<()> {
        const METADATA: [&str; 8] = ["accuracy", "id", "maturity", "msg", "rev", "severity", "tag", "ver"];

        let mut metadata = RuleMetadata::new();
        let mut has_phase = false;
        let mut others = Vec::new();
        let mut disruptive = None;
        for parsed in parse_actions(actions, action_context, &mut metadata.warnings)? {
            if METADATA.contains(&parsed.key.as_str()) {
                return Err(CompileError::new(format!(
                    "SecDefaultAction must not contain metadata actions: {}",
                    parsed.key
                )));
            }
            if parsed.key == "t" {
                return Err(CompileError::new(
                    "SecDefaultAction must not contain transformations (t)".to_owned(),
                ));
            }
            let action = compile_action(&parsed.key, &parsed.value, &mut metadata, action_context)?;
            if parsed.key == "phase" {
                has_phase = true;
            } else if action.is_some_and(|a| a.action_type() == ActionType::Disruptive) {
                disruptive = Some(parsed);
            } else {
                others.push(parsed);
            }
        }

        if !has_phase {
            return Err(CompileError::new("SecDefaultAction must contain a phase".to_owned()));
        }
        let disruptive = disruptive
            .ok_or_else(|| CompileError::new("SecDefaultAction must contain a disruptive action".to_owned()))?;
        if self.phases.contains_key(&metadata.phase) {
            return Err(CompileError::new(format!(
                "SecDefaultAction already defined for phase {}",
                metadata.phase
            )));
        }
        self.phases.insert(metadata.phase, PhaseDefaults { others, disruptive });
        warnings.append(&mut metadata.warnings);
        Ok(())
    }

    /// Returns configured defaults, or the built-in phase 2 defaults.
    fn for_phase(&self, phase: RulePhase) -> Option<Cow<'_, PhaseDefaults>> {
        match self.phases.get(&phase) {
            Some(defaults) => Some(Cow::Borrowed(defaults)),
            None if phase == RulePhase::RequestBody => {
                let action = |key: &str| ParsedAction {
                    key: key.to_owned(),
                    value: String::new(),
                };
                Some(Cow::Owned(PhaseDefaults {
                    others: vec![action("log"), action("auditlog")],
                    disruptive: action("pass"),
                }))
            },
            None => None,
        }
    }
}

/// A `SecMarker` rule: a skip target with label `input`, the argument as written, quotes removed.
pub(crate) fn compile_sec_marker(input: &str) -> CompileResult<Rule> {
    // A pair of double quotes comes off before the trim, then one matching pair after it
    let unquoted = input.strip_prefix('"').and_then(|rest| rest.strip_suffix('"'));
    let label = remove_matching_quotes(unquoted.unwrap_or(input).trim());
    if label.is_empty() {
        return Err(CompileError::new("SecMarker requires a label".to_owned()));
    }

    let mut rule = Rule::new();

    rule.metadata_mut().sec_mark = Some(label.to_owned());
    // Unknown matches all phases.
    rule.metadata_mut().phase = RulePhase::Unknown;

    Ok(rule)
}

/// Removes a matching pair of single or double quotes.
fn remove_matching_quotes(input: &str) -> &str {
    input
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .or_else(|| input.strip_prefix('\'').and_then(|rest| rest.strip_suffix('\'')))
        .unwrap_or(input)
}

/// The arguments of a `SecRule`, as written: `VARIABLES "OPERATOR" ["ACTIONS"]`.
#[derive(Debug, PartialEq, Eq)]
struct RuleArguments<'a> {
    /// Variables to inspect, before the operator and its argument.
    variables: &'a str,
    /// Between the quotes, with escaped double quotes unescaped.
    operator: Cow<'a, str>,
    /// Between the quotes, unescaped quotes inside included; empty without actions
    actions: &'a str,
}

impl<'a> RuleArguments<'a> {
    /// Splits `data`: VARIABLES runs to the first space, then OPERATOR is double-quoted, a
    /// backslash escaping the character after it, and ACTIONS takes all that follows, in
    /// double quotes.
    fn parse(data: &'a str) -> CompileResult<Self> {
        let data = data.trim();
        let invalid = |part: &str| CompileError::new(format!("invalid {part} for rule with operator: {data:?}"));

        let (variables, rest) = data.split_once(' ').ok_or_else(|| invalid("format"))?;
        let rest = rest.trim_start();
        if !rest.starts_with('"') {
            return Err(invalid("operator"));
        }
        let (rest, operator) = double_quoted
            .parse_peek(rest)
            .map_err(|_error| CompileError::new(format!("expected terminating quote: {rest:?}")))?;
        let actions = match rest.trim_start() {
            "" => "",
            rest => rest
                .strip_prefix('"')
                .and_then(|rest| rest.strip_suffix('"'))
                .ok_or_else(|| invalid("actions"))?,
        };
        let operator = if operator.contains("\\\"") {
            Cow::Owned(operator.replace("\\\"", "\""))
        } else {
            Cow::Borrowed(operator)
        };

        Ok(Self {
            variables,
            operator,
            actions,
        })
    }
}

/// Whether a `SecRule` or `SecAction` directive declares another chain link, also one that
/// is refused for an unescaped quote in its action list.
pub(super) fn directive_chain_status(line: &str, action_context: ActionCompileContext<'_>) -> Option<bool> {
    let line = line.trim_start();
    let (directive, options) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
    let actions = if directive.eq_ignore_ascii_case("SecRule") {
        // Options wholly enclosed in quotes are not a quoted action list
        let options = strip_wrapping_quotes(options);
        if let Ok(args) = RuleArguments::parse(options) {
            args.actions
        } else {
            // Go's fallback reads the last token without trimming leading spaces
            // (internal/seclang/rule_parser.go:659-662), so extra spaces before the
            // options still leave a last token to inspect.
            if let Some(actions) = trailing_quoted(options).filter(|actions| !actions.is_empty()) {
                actions
            } else {
                let options = options.trim_end_matches(' ');
                options.rsplit_once(' ').map_or("", |(_, token)| token)
            }
        }
    } else if directive.eq_ignore_ascii_case("SecAction") {
        // Go trims the blanks before the list, but not those inside its quotes: single
        // quotes behind such a blank stay, and it is not an action list.
        remove_matching_quotes(strip_wrapping_quotes(options.trim_start()))
    } else {
        return None;
    };

    Some(declares_chain(actions, action_context))
}

/// Removes the pair of quotes around a directive's options, if any, before
/// `Parser::evaluate_line` dispatches it, as Go's `evaluateLine` does. Only one pair: the
/// next quote can be the one that closes the action list. Go keeps options shorter than
/// three bytes: `''` stays here too, but `""` goes and is then an empty argument.
pub(super) fn strip_wrapping_quotes(options: &str) -> &str {
    if options == "''" {
        options
    } else {
        remove_matching_quotes(options)
    }
}

/// The contents of the last double-quoted string in `data`; escaped quotes are skipped.
fn trailing_quoted(data: &str) -> Option<&str> {
    let data = data.trim_end_matches(' ');
    let end = data.len().checked_sub(1)?;
    if data.as_bytes().get(end) != Some(&b'"') {
        return None;
    }

    for start in (0..end).rev() {
        if data.as_bytes().get(start) != Some(&b'"') {
            continue;
        }
        let mut preceding = start;
        let mut backslashes = 0_usize;
        while preceding > 0 && data.as_bytes().get(preceding.saturating_sub(1)) == Some(&b'\\') {
            preceding = preceding.saturating_sub(1);
            backslashes = backslashes.saturating_add(1);
        }
        if backslashes.is_multiple_of(2) {
            return data.get(start.saturating_add(1)..end);
        }
    }
    None
}

/// `"..."`, in which a backslash escapes the character after it; returns what's between
/// the quotes, escapes kept.
pub(super) fn double_quoted<'i>(input: &mut &'i str) -> winnow::Result<&'i str, EmptyError> {
    delimited('"', quoted_text, '"').parse_next(input)
}

/// Text up to the first quote (`"`) that no backslash escapes.
fn quoted_text<'i>(input: &mut &'i str) -> winnow::Result<&'i str, EmptyError> {
    repeat::<_, _, (), _, _>(0.., alt((('\\', any).void(), take_till(1.., ['\\', '"']).void())))
        .take()
        .parse_next(input)
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "rule compiler tests use fixed inputs")]
mod tests {
    use super::*;

    /// `(variables, operator, actions)` of `data`.
    fn split(data: &str) -> CompileResult<(&str, String, &str)> {
        RuleArguments::parse(data).map(|args| (args.variables, args.operator.into_owned(), args.actions))
    }

    #[test]
    fn test_double_quoted() {
        assert_eq!(double_quoted.parse_peek("\"value\" rest"), Ok((" rest", "value")));
        assert_eq!(
            double_quoted.parse_peek("\"val\\\"ue\" rest"),
            Ok((" rest", "val\\\"ue"))
        );
        // An even number of backslashes doesn't escape the quote
        assert_eq!(double_quoted.parse_peek("\"a\\\\\"b"), Ok(("b", "a\\\\")));
        assert!(double_quoted.parse_peek("\"unclosed").is_err());
        assert!(double_quoted.parse_peek("\"unclosed\\\"").is_err());
        assert!(double_quoted.parse_peek("value\"").is_err());
    }

    #[test]
    fn test_split_rule_arguments() {
        assert_eq!(
            split("ARGS \"@rx attack\" \"id:1,deny\""),
            Ok(("ARGS", "@rx attack".to_owned(), "id:1,deny"))
        );
        assert_eq!(split("ARGS \"@rx attack\""), Ok(("ARGS", "@rx attack".to_owned(), "")));
        assert_eq!(
            split("ARGS \"@rx \\\"quoted\\\"\" \"id:1\""),
            Ok(("ARGS", "@rx \"quoted\"".to_owned(), "id:1"))
        );
        assert_eq!(
            split("ARGS|REQUEST_HEADERS  \t\"@rx attack\"\t\"id:1\""),
            Ok(("ARGS|REQUEST_HEADERS", "@rx attack".to_owned(), "id:1"))
        );
    }

    #[test]
    fn test_split_rule_arguments_errors() {
        let message = |data| split(data).unwrap_err().message;
        assert_eq!(message("ARGS"), "invalid format for rule with operator: \"ARGS\"");
        assert_eq!(
            message("ARGS @rx"),
            "invalid operator for rule with operator: \"ARGS @rx\""
        );
        assert_eq!(message("ARGS  \"@rx"), "expected terminating quote: \"\\\"@rx\"");
        assert_eq!(
            message("ARGS \"@rx\" id:1"),
            "invalid actions for rule with operator: \"ARGS \\\"@rx\\\" id:1\""
        );
    }

    /// Whether loading `rule` warns about `SERVER_NAME`, and whether the rule then matches a request to `host`.
    fn warns_and_matches(rule: &str, host: &str) -> (bool, bool) {
        let (variables, operator) = rule.split_once(' ').unwrap();
        let (operator, transformation) = operator.split_once(" t:").unwrap_or((operator, "none"));
        let mut parser = crate::seclang::Parser::new();
        parser
            .from_string(&format!(
                "SecRuleEngine On\nSecRule {variables} \"{operator}\" \"id:1,phase:1,deny,t:{transformation}\""
            ))
            .unwrap();
        let warns = parser.warnings().iter().any(|warning| warning.contains("SERVER_NAME"));
        let mut tx = parser.compile().unwrap().new_transaction();
        tx.set_server_name(host);
        (warns, tx.process_request_headers().is_some())
    }

    #[test]
    fn an_argument_that_server_name_never_holds_warns() {
        // Each host is the one that the argument names, so a warning is right only if the rule misses it.
        for (rule, host) in [
            ("SERVER_NAME @streq ADMIN.example", "ADMIN.example"),
            ("SERVER_NAME @streq admin.example:80", "admin.example:80"),
            ("SERVER_NAME @streq admin.example.", "admin.example."),
            ("SERVER_NAME @streq ::1", "[::1]:80"),
            ("SERVER_NAME @beginsWith admin.example:80", "admin.example:80"),
            ("SERVER_NAME @endsWith .example.", "admin.example."),
            ("SERVER_NAME @contains Admin", "Admin.example"),
            ("SERVER_NAME @contains localhost:80", "localhost:80"),
            ("SERVER_NAME @strmatch Admin", "Admin.example"),
            ("SERVER_NAME @within b.example ADMIN.example", "ADMIN.example"),
            ("SERVER_NAME @within a.example:80;::1", "[::1]"),
            ("SERVER_NAME @ipMatch 192.0.2.1, fd00::/8", "[fd00::1]"),
            ("SERVER_NAME @streq\t ADMIN.example", "ADMIN.example"),
            ("ARGS|SERVER_NAME @streq ADMIN.example", "ADMIN.example"),
            ("SERVER_NAME @streq ADMIN.example t:lowercase", "ADMIN.example"),
        ] {
            assert_eq!(warns_and_matches(rule, host), (true, false), "{rule}");
        }
        let negated = warns_and_matches("SERVER_NAME !@streq ADMIN.example", "ADMIN.example");
        assert_eq!(negated, (true, true), "a negated rule matches the host it exempts");
    }

    #[test]
    fn an_argument_that_server_name_can_hold_does_not_warn() {
        for (rule, host) in [
            ("SERVER_NAME @streq admin.example", "ADMIN.example.:80"),
            ("SERVER_NAME @streq %{SERVER_NAME}", "admin.example"),
            ("SERVER_NAME @beginsWith admin.", "admin.example"),
            ("SERVER_NAME @contains .b.", "a.b.example"),
            ("SERVER_NAME @contains ::1", "[::1]"),
            ("SERVER_NAME @contains [fe80:", "[fe80::1]"),
            ("SERVER_NAME @contains a.example:1:2", "a.example:1:2"),
            ("SERVER_NAME @contains :192.0", "[::ffff:192.0.2.1]"),
            ("SERVER_NAME @within a.example:80 b.example", "a.example:80"),
            ("SERVER_NAME @within A.example;a.example", "A.example"),
            ("SERVER_NAME @ipMatch ::ffff:192.0.2.1", "192.0.2.1"),
            ("SERVER_NAME @pm ADMIN.example", "admin.example"),
            ("SERVER_NAME @streq ADMIN.EXAMPLE t:uppercase", "admin.example"),
            ("&SERVER_NAME @within A1", "admin.example"),
            ("REMOTE_ADDR @within A1", "admin.example"),
            ("REMOTE_ADDR|SERVER_NAME|!SERVER_NAME @within A1", "admin.example"),
        ] {
            assert_eq!(warns_and_matches(rule, host), (false, true), "{rule}");
        }
    }

    #[test]
    fn malformed_rule_chain_detection_falls_back_to_the_last_token() {
        assert_eq!(
            directive_chain_status(
                "SecRule REQUEST_URI @beginsWith /partner/ id:130,phase:1,pass,nolog,chain",
                ActionCompileContext::default()
            ),
            Some(true)
        );
    }

    #[test]
    fn test_compile_sec_rule_simple() {
        let rule = compile_sec_rule("ARGS \"@rx attack\" \"id:1,deny,log\"").unwrap();
        assert_eq!(rule.metadata().id, 1);
        assert!(rule.has_operator());
    }

    #[test]
    fn test_compile_sec_action_simple() {
        let rule = compile_sec_action("\"id:100,nolog\"").unwrap();
        assert_eq!(rule.metadata().id, 100);
        assert!(!rule.has_operator());
    }

    #[test]
    fn test_compile_sec_rule_rejects_an_unterminated_action_value() {
        // The last rule of Go's `multipart_error.yaml` profile, which Go accepts with a warning
        let error = compile_sec_rule(
            "MULTIPART_STRICT_ERROR \"!@eq 0\" \"id:200003,phase:2,t:none,log,deny,status:400, \
             msg:'Multipart request body failed strict validation.\"",
        )
        .unwrap_err();

        assert!(
            error
                .message
                .contains("unclosed or misplaced quote in the value of action 'msg'"),
            "{}",
            error.message
        );
    }

    #[test]
    fn test_compile_sec_rule_rejects_an_unterminated_action_list() {
        // Go's `parseActionOperator` requires the action list itself to be quoted
        let error = compile_sec_rule("ARGS \"@rx attack\" \"id:1,msg:'unclosed").unwrap_err();

        assert!(error.message.contains("invalid actions"), "{}", error.message);
    }

    #[test]
    fn a_quoted_action_list_ends_at_its_closing_quote() {
        for (list, loads) in [
            (r#""id:1,msg:'x'" SecRule ARGS "@rx b" "id:2""#, false),
            (r#""id:1,msg:'x'" x"#, false),
            (r#""id:1,msg:'x'" "id:2""#, false),
            (r#""id:1,msg:'x'"x""#, false),
            (r#""id:1,msg:'x'"""#, false),
            (r#""id:1,msg:'a "b" c'""#, false),
            (r#""id:1,msg:x\\"y""#, false),
            (r#""id:1,msg:x\""#, false),
            (r#""id:1,msg:'say \"hi\"'""#, true),
            (r#""id:1,msg:'\é'""#, true),
            (r#""id:1,msg:x\\""#, true),
            ("\"id:1\" \t\r\u{a0}", true),
        ] {
            let rule = compile_sec_rule(&format!("ARGS \"@rx a\" {list}"));
            assert_eq!(rule.is_ok(), loads, "SecRule {list}: {rule:?}");
            let action = compile_sec_action(list);
            assert_eq!(action.is_ok(), loads, "SecAction {list}: {action:?}");
        }
    }

    #[test]
    fn sec_action_lists_keep_their_other_quotes() {
        for list in [
            // Not in double quotes: a double quote inside does not end the list
            r#"id:1,msg:'a "b" c'"#,
            r#"id:1,msg:"x""#,
            r#"'id:1,msg:"x"'"#,
            // In double quotes, then in single quotes
            r#""'id:1'""#,
            r#"" 'id:1' ""#,
        ] {
            let rule = compile_sec_action(list);
            assert_eq!(rule.map(|rule| rule.metadata().id), Ok(1), "{list}");
        }
    }

    #[test]
    fn test_compile_sec_marker_simple() {
        let rule = compile_sec_marker("BEGIN_TESTS").unwrap();
        assert_eq!(rule.metadata().id, 0);
        assert!(!rule.has_operator());
        assert_eq!(rule.metadata().sec_mark, Some("BEGIN_TESTS".to_owned()));
    }

    #[test]
    fn test_compile_sec_marker_empty() {
        let result = compile_sec_marker("");
        assert!(result.is_err());
    }

    #[test]
    fn test_compile_sec_marker_lone_quote() {
        // Not a pair of quotes around the label, which is the quote
        let rule = compile_sec_marker("\"").unwrap();
        assert_eq!(rule.metadata().sec_mark.as_deref(), Some("\""));
    }

    #[test]
    fn test_unknown_action_is_a_compile_error() {
        let err = compile_sec_action("id:1,unknownaction").unwrap_err();
        assert!(err.message.contains("unknown action"), "{}", err.message);
    }

    #[test]
    fn test_last_disruptive_action_wins() {
        let rule = compile_sec_action("id:1,deny,setvar:tx.a=1,drop").unwrap();
        let names: Vec<&str> = rule.actions().iter().map(|action| action.name.as_str()).collect();
        assert_eq!(names, ["drop", "setvar"]);
    }

    #[test]
    fn test_default_actions_apply_to_explicit_and_builtin_phases() {
        let mut defaults = DefaultActions::default();
        defaults
            .add(
                "phase:1,log,auditlog,deny,status:403",
                ActionCompileContext::default(),
                &mut Vec::new(),
            )
            .unwrap();
        let context = OperatorContext::default();

        let rule = compile_sec_rule_in(
            "ARGS \"@contains attack\" \"id:1,phase:1,block\"",
            &context,
            &defaults,
            ActionCompileContext::default(),
            &WafConfig::default(),
        )
        .unwrap();
        let names: Vec<&str> = rule.actions().iter().map(|action| action.name.as_str()).collect();
        assert_eq!(names, ["deny"]);
        assert!(rule.metadata().log);
        assert!(rule.metadata().audit_log);
        assert_eq!(rule.metadata().status, 403);

        let rule = compile_sec_rule_in(
            "ARGS \"@contains attack\" \"id:2\"",
            &context,
            &defaults,
            ActionCompileContext::default(),
            &WafConfig::default(),
        )
        .unwrap();
        let names: Vec<&str> = rule.actions().iter().map(|action| action.name.as_str()).collect();
        assert_eq!(names, ["pass"]);
        assert!(rule.metadata().log);
        assert!(rule.metadata().audit_log);
    }
}
