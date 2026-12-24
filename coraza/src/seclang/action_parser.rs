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

//! Action parser for `SecRule` directives.
//!
//! Parses action syntax like:
//! - `id:1,deny,log` - Multiple actions
//! - `id:123` - Action with value
//! - `deny` - Bare action (no value)
//! - `msg:'Attack detected'` - Quoted value
//! - `msg:'O\'Reilly'` - Escaped quotes

use crate::{actions::ActionCompileContext, seclang::CompileError};

/// Fallible result returned by the action parser.
type ParseResult<T> = Result<T, CompileError>;

/// One action from the rule's action list, before compilation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedAction {
    /// Action key/name (lowercase, trimmed)
    pub key: String,

    /// Action value (trimmed, quotes removed); empty if the action has none
    pub value: String,
}

impl ParsedAction {
    /// The action written `key:value`, with its key trimmed and lowercased and its value
    /// trimmed and unquoted.
    fn new(key: &str, value: &str) -> Self {
        let value = value.trim();
        let value = value
            .strip_prefix('"')
            .and_then(|rest| rest.strip_suffix('"'))
            .or_else(|| value.strip_prefix('\'').and_then(|rest| rest.strip_suffix('\'')))
            .unwrap_or(value);
        Self {
            key: key.trim().to_lowercase(),
            value: value.to_owned(),
        }
    }
}

/// Parse the comma-separated actions of a `SecRule`, in order, as name/value pairs.
///
/// Whether each name is a known action is checked when the rule is compiled. Text after the closing quote of a value,
/// or the name of a known action after a blank in an unquoted one, adds one warning to `warnings`: a comma may be
/// missing.
///
/// # Errors
///
/// If a quote never closes, or may hide a later action: see [`ActionList::unclosed`].
pub(crate) fn parse_actions(
    input: &str,
    context: ActionCompileContext<'_>,
    warnings: &mut Vec<String>,
) -> ParseResult<Vec<ParsedAction>> {
    if input.trim().is_empty() {
        return Ok(Vec::new());
    }
    let list = ActionList::split(input, context);
    if let Some(action) = list.unclosed.and_then(|index| list.actions.get(index)) {
        return Err(CompileError::new(format!(
            "unclosed or misplaced quote in the value of action '{}', or a missing comma after it",
            action.key
        )));
    }
    if let Some(action) = list.comma_missing.and_then(|index| list.actions.get(index)) {
        warnings.push(format!(
            "a comma may be missing in or after the value of action '{}': {input}",
            action.key
        ));
    }
    Ok(list.actions)
}

/// Whether the action list `input` has a `chain` action, also when [`parse_actions`] rejects the list. As in Go Coraza,
/// a `chain` inside a badly closed quote (`msg:'open,chain`) is part of that value and does not count.
pub(super) fn declares_chain(input: &str, context: ActionCompileContext<'_>) -> bool {
    ActionList::split(input, context)
        .actions
        .iter()
        .any(|action| action.key == "chain")
}

/// An action list split into its actions, and what is wrong with how it is written.
#[derive(Default)]
struct ActionList {
    /// The actions, in order
    actions: Vec<ParsedAction>,
    /// Index of the first action whose quoted value never closes, or has text after its closing quote and may hide a
    /// later action: that text holds an action name and is not split off, or in the value one is the first word after
    /// a comma, or the last word before a final colon unless a blank and an action that is split off follow the quote
    unclosed: Option<usize>,
    /// Index of the first action whose value has text after its closing quote or, unquoted, holds an action name after
    /// a blank
    comma_missing: Option<usize>,
}

impl ActionList {
    /// Splits `KEY[:VALUE]` actions at their commas, as Go Coraza 3.9.0 does.
    ///
    /// Only a value that starts with a quote (`'`) can hold a comma. Text after its closing quote belongs to the
    /// value, unless it starts with the name of a known action: that is an action of its own.
    fn split(input: &str, context: ActionCompileContext<'_>) -> Self {
        let mut list = Self::default();
        let mut rest = input;
        loop {
            // As in Go Coraza, the first character of the list never separates
            let (key, after_key) = split_at(rest, key_len(rest, usize::from(list.actions.is_empty())));
            let (value, after) = match after_key.strip_prefix(':') {
                Some(text) => split_at(text, list.value_len(text, context)),
                None => ("", after_key),
            };
            list.actions.push(ParsedAction::new(key, value));
            if after.is_empty() {
                return list;
            }
            rest = after.strip_prefix(',').unwrap_or(after);
        }
    }

    /// Length of the value that `text` starts with, noting what is wrong with it.
    fn value_len(&mut self, text: &str, context: ActionCompileContext<'_>) -> usize {
        let Some(quoted) = text.trim_start().strip_prefix('\'') else {
            let value = text.split(',').next().unwrap_or_default();
            let after_blank = value.trim_start().split_once(char::is_whitespace);
            if after_blank.is_some_and(|(_, words)| names_action(words, context)) {
                self.comma_missing.get_or_insert(self.actions.len());
            }
            return value.len();
        };
        let mut escaped = false;
        let Some((content, after)) = quoted.split_once(|c| {
            let closes = c == '\'' && !escaped;
            escaped = c == '\\' && !escaped;
            closes
        }) else {
            self.unclosed.get_or_insert(self.actions.len());
            return text.len();
        };
        // Reads up to the next separator only: a list without commas is not read again for every value
        let starts_with_action = |text: &str| {
            let name = text.split([',', ':']).next().unwrap_or_default().trim();
            !name.is_empty() && context.is_action(name)
        };
        // What follows the closing quote is part of the value, unless it is an action of its own
        let tail = if starts_with_action(after) {
            ""
        } else {
            after.split(',').next().unwrap_or_default()
        };
        if !matches!(after.trim_start().chars().next(), None | Some(',')) {
            self.comma_missing.get_or_insert(self.actions.len());
            // `msg:'C:\',deny,tag:'x'`: the closing quote is the one that opens the value of `tag`.
            // Only the first word counts: `deny` is lost in `msg:'C:\',deny tag:'x'` too.
            let first_word = |part: &str| starts_with_action(part.split_whitespace().next().unwrap_or_default());
            // The quote opens a value in `msg:'C:\' deny tag:'x'` too, but no comma shows it. In `msg:'Bad id:' deny`
            // it does not: a blank and an action follow.
            let last_word = content
                .split_whitespace()
                .rfind(|word| *word != ":")
                .unwrap_or_default();
            let opens_value = content.trim_end().ends_with(':')
                && names_action(last_word, context)
                && !(tail.is_empty() && after.starts_with(char::is_whitespace));
            if opens_value || names_action(tail, context) || content.split(',').skip(1).any(first_word) {
                self.unclosed.get_or_insert(self.actions.len());
            }
        }
        text.len() - after.len() + tail.len()
    }
}

/// Whether `text` holds the name of a known action as a word of its own. A `_`, `-` or `.` inside a word does not end
/// it: `log-in` and `%{rule.id}` name no action.
fn names_action(text: &str, context: ActionCompileContext<'_>) -> bool {
    text.split_inclusive(|c: char| !c.is_alphanumeric() && !matches!(c, '_' | '-' | '.'))
        .any(|word| {
            let name = word.trim_matches(|c: char| !c.is_alphanumeric());
            // The `t` of `don't` is no action
            !name.is_empty() && context.is_action(name) && (!name.eq_ignore_ascii_case("t") || word.ends_with(':'))
        })
}

/// Length of the key `list` starts with: up to a comma, or a colon with no backslash before it, at byte `from` or
/// later.
fn key_len(list: &str, from: usize) -> usize {
    list.match_indices([',', ':'])
        .find(|&(at, separator)| at >= from && (separator == "," || !split_at(list, at).0.ends_with('\\')))
        .map_or(list.len(), |(at, _)| at)
}

/// `text` split at the character boundary `at`.
fn split_at(text: &str, at: usize) -> (&str, &str) {
    text.split_at_checked(at).unwrap_or((text, ""))
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "action parser tests use fixed inputs")]
mod tests {
    use super::*;

    /// `(key, value)` pairs.
    type Pairs<'a> = &'a [(&'a str, &'a str)];

    /// Asserts the actions of each list, and whether it warns.
    fn assert_actions(cases: &[(&str, Pairs<'_>)], warns: bool) {
        for (input, expected) in cases {
            let mut warnings = Vec::new();
            let actions = parse_actions(input, ActionCompileContext::default(), &mut warnings).unwrap();
            let actions: Vec<_> = actions.iter().map(|a| (a.key.as_str(), a.value.as_str())).collect();
            assert_eq!(actions, *expected, "{input}");
            assert_eq!(warnings.len(), usize::from(warns), "{input}: {warnings:?}");
            assert!(warnings.iter().all(|warning| warning.contains(input)), "{warnings:?}");
        }
    }

    #[test]
    fn actions_parse_into_trimmed_lowercase_keys_and_unquoted_values() {
        assert_actions(
            &[
                ("", &[]),
                ("  ", &[]),
                ("deny", &[("deny", "")]),
                ("id:123", &[("id", "123")]),
                ("id:1,deny,log", &[("id", "1"), ("deny", ""), ("log", "")]),
                ("msg:'Attack detected'", &[("msg", "Attack detected")]),
                ("msg:'O\\'Reilly'", &[("msg", "O\\'Reilly")]),
                ("msg:'Hello, World'", &[("msg", "Hello, World")]),
                ("msg: 'Hello, World' ,deny", &[("msg", "Hello, World"), ("deny", "")]),
                ("msg:'Error: Bad request'", &[("msg", "Error: Bad request")]),
                ("DENY,Log,ID:1", &[("deny", ""), ("log", ""), ("id", "1")]),
                ("id : 123 , deny , log", &[("id", "123"), ("deny", ""), ("log", "")]),
                ("msg:\"Double quoted\"", &[("msg", "Double quoted")]),
                (
                    "tag:'x:y,z',setvar:tx.a=b:c",
                    &[("tag", "x:y,z"), ("setvar", "tx.a=b:c")],
                ),
                // Unquoted text without the name of an action after a blank
                ("msg: log ,deny", &[("msg", "log"), ("deny", "")]),
                ("tag:block list,deny", &[("tag", "block list"), ("deny", "")]),
                ("tag:a log-in,deny", &[("tag", "a log-in"), ("deny", "")]),
                ("msg:I don't know,deny", &[("msg", "I don't know"), ("deny", "")]),
                (
                    "logdata:rule %{rule.id},deny",
                    &[("logdata", "rule %{rule.id}"), ("deny", "")],
                ),
                // As in Go Coraza, the first character never separates, nor does an escaped colon in a key
                (",deny", &[(",deny", "")]),
                ("a\\:b,deny", &[("a\\:b", ""), ("deny", "")]),
            ],
            false,
        );
    }

    #[test]
    fn a_backslash_or_an_apostrophe_in_a_value_does_not_hide_the_next_action() {
        assert_actions(
            &[
                ("msg:'C:\\\\',deny", &[("msg", "C:\\\\"), ("deny", "")]),
                ("msg:'it\\'s C:\\\\',deny", &[("msg", "it\\'s C:\\\\"), ("deny", "")]),
                ("msg:'a\\\\\\',b',deny", &[("msg", "a\\\\\\',b"), ("deny", "")]),
                ("setvar:tx.d=C:\\\\,deny", &[("setvar", "tx.d=C:\\\\"), ("deny", "")]),
                ("setvar:tx.d=C:\\,deny", &[("setvar", "tx.d=C:\\"), ("deny", "")]),
                ("tag:O'Reilly,deny", &[("tag", "O'Reilly"), ("deny", "")]),
                (
                    "tag:O'Reilly,deny,tag:O'Brien",
                    &[("tag", "O'Reilly"), ("deny", ""), ("tag", "O'Brien")],
                ),
                ("msg:\\'a,deny", &[("msg", "\\'a"), ("deny", "")]),
            ],
            false,
        );
    }

    #[test]
    fn a_comma_that_may_be_missing_warns() {
        assert_actions(
            &[
                ("tag:foo deny", &[("tag", "foo deny")]),
                ("rev:2 Deny", &[("rev", "2 Deny")]),
                ("logdata:%{MATCHED_VAR} deny", &[("logdata", "%{MATCHED_VAR} deny")]),
                (
                    "setvar:tx.a=1  status:403,log",
                    &[("setvar", "tx.a=1  status:403"), ("log", "")],
                ),
                ("tag:foo t:none", &[("tag", "foo t:none")]),
                ("tag:foo ;deny", &[("tag", "foo ;deny")]),
                ("msg:Please log in,deny", &[("msg", "Please log in"), ("deny", "")]),
                ("msg:'don't panic',deny", &[("msg", "don't panic"), ("deny", "")]),
                ("msg:'Bad id:' deny", &[("msg", "Bad id:"), ("deny", "")]),
                (
                    "msg:'Bad id :' tag:'x',deny",
                    &[("msg", "Bad id :"), ("tag", "x"), ("deny", "")],
                ),
                ("msg:'it's bad',deny", &[("msg", "it's bad"), ("deny", "")]),
                ("msg:'no, it's bad',deny", &[("msg", "no, it's bad"), ("deny", "")]),
                ("msg:'a' deny", &[("msg", "a"), ("deny", "")]),
                ("msg:'a'Deny,log", &[("msg", "a"), ("deny", ""), ("log", "")]),
                (
                    "msg:'a' tag:'b,c' status:403,deny",
                    &[("msg", "a"), ("tag", "b,c"), ("status", "403"), ("deny", "")],
                ),
                ("msg:'a' dney,deny", &[("msg", "'a' dney"), ("deny", "")]),
                ("msg:'a' x:'b,deny", &[("msg", "'a' x:'b"), ("deny", "")]),
            ],
            true,
        );

        // Once, for the first of two values
        let mut warnings = Vec::new();
        parse_actions("msg:'a' tag:b deny", ActionCompileContext::default(), &mut warnings).unwrap();
        assert_eq!(
            warnings,
            ["a comma may be missing in or after the value of action 'msg': msg:'a' tag:b deny"]
        );
    }

    #[test]
    fn a_quoted_value_that_may_hide_an_action_is_an_error_naming_its_action() {
        for (input, action) in [
            ("deny,msg:'open", "msg"),
            ("id:1,msg:'a,b,deny", "msg"),
            ("msg:'C:\\',deny", "msg"),
            ("msg:'a\\", "msg"),
            ("deny,Tag: '", "tag"),
            ("msg:'a' logdata:'b,deny", "logdata"),
            // Closed by the quote that opens a later value, or by an apostrophe
            ("msg:'C:\\',deny,tag:'x'", "msg"),
            ("msg:'open,deny,tag:'x',log", "msg"),
            ("msg:'C:\\',deny,logdata:'tag: x'", "msg"),
            ("msg:'C:\\',deny tag:'x'", "msg"),
            ("msg:'a b,status:403,deny,tag:O'Reilly", "msg"),
            ("msg:'C:\\' deny tag:'x'", "msg"),
            ("msg:'C:\\' deny tag: ' x',log", "msg"),
            ("msg:'C:\\' deny tag :'x'", "msg"),
            ("msg:'C:\\' deny tag : 'x'", "msg"),
            // The hidden value starts with the name of an action
            ("msg:'C:\\' deny msg:'tag:foo'", "msg"),
            ("msg:'C:\\' deny tag:'log,tag:hi'", "msg"),
            // After the closing quote, but not split off
            ("msg:'a' log deny", "msg"),
            ("msg:'a';deny", "msg"),
            ("msg:'a'.Deny,log", "msg"),
            ("msg:'a' x deny:1", "msg"),
            ("msg:'a' x t:none,deny", "msg"),
            ("msg:'don't allow' deny", "msg"),
            ("msg:'a' tag:'b' log deny", "tag"),
        ] {
            let error = parse_actions(input, ActionCompileContext::default(), &mut Vec::new()).unwrap_err();
            assert_eq!(
                error.message,
                format!("unclosed or misplaced quote in the value of action '{action}', or a missing comma after it"),
                "{input}"
            );
        }
    }

    #[test]
    fn chain_is_found_as_the_rule_parser_splits_the_list() {
        for (input, expected) in [
            ("id:1,Chain", true),
            ("tag:O'Reilly,chain", true),
            ("msg:'C:\\\\',chain", true),
            ("msg:'a' chain", true),
            // Rejected lists too: the links of a skipped rule are skipped with it
            ("chain,msg:'open", true),
            ("chain,noSuchAction", true),
            ("msg:'a,chain'", false),
            ("msg:chain", false),
            ("", false),
        ] {
            assert_eq!(
                declares_chain(input, ActionCompileContext::default()),
                expected,
                "{input}"
            );
        }
    }
}
