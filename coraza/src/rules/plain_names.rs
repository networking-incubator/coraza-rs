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

//! One evaluation for the names of a request that nothing in them sets apart.

use crate::{
    collection::{MatchRef, allocation_bytes},
    debug_log::DebugLevel,
    operators::{OperatorOutcome, Outputs},
    rules::RuleOperator,
    transaction::Transaction,
    types::RuleVariable,
};

/// What transformations make of every plain name, see [`is_plain_name`](crate::utils::strings::is_plain_name). A chain
/// does the greatest of what its steps do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum PlainNames {
    /// The name itself.
    Kept,
    /// The name in lower case.
    Lowered,
    /// Anything.
    Changed,
}

impl PlainNames {
    /// What the built-in transformation `name` makes of them.
    pub(super) fn after(name: &str) -> Self {
        match name.to_ascii_lowercase().as_str() {
            "compresswhitespace" | "cssdecode" | "escapeseqdecode" | "htmlentitydecode" | "jsdecode"
            | "removenulls" | "removewhitespace" | "replacecomments" | "replacenulls" | "trim" | "trimleft"
            | "trimright" | "urldecode" | "urldecodeuni" | "utf8tounicode" => Self::Kept,
            "lowercase" => Self::Lowered,
            _ => Self::Changed,
        }
    }
}

/// How many of the `selected` values are plain names, if one evaluation of those, one per line, shows that `operator`
/// misses each; 0 if not. `transformed` is what the chain of the rule makes of them. Nearly every name of a request
/// misses, and a name that PHP changes is there twice.
///
/// A name that misses leaves nothing but its lines in the debug log, so the caller can pass over it. After a 0, each
/// name has to be evaluated on its own.
pub(crate) fn plain_names_missed(
    tx: &Transaction,
    operator: &RuleOperator,
    transformed: PlainNames,
    selected: &[MatchRef<'_>],
) -> usize {
    if transformed == PlainNames::Changed || !operator.miss_covers_lines() || tx.debug_level_enabled(DebugLevel::Debug)
    {
        return 0;
    }
    let plain = || selected.iter().filter(|value| value.plain_name).map(MatchRef::value);
    let (count, size) = plain().fold((0_usize, 0_usize), |(count, size), name| {
        (
            count.saturating_add(1),
            size.saturating_add(name.len()).saturating_add(1),
        )
    });
    if count == 0 || !tx.rule_memory_fits(allocation_bytes(size)) {
        return 0;
    }
    let mut lines = Vec::with_capacity(size);
    for name in plain() {
        lines.extend_from_slice(name);
        lines.push(b'\n');
    }
    if transformed == PlainNames::Lowered {
        lines.make_ascii_lowercase();
    }
    let outcome = operator.evaluate_outcome(tx, RuleVariable::Unknown, &lines, &mut Outputs::new(false));
    if outcome == OperatorOutcome::NotMatched {
        count
    } else {
        0
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "the rules are fixed")]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use super::PlainNames;
    use crate::{
        actions::{ActionCompileContext, RuleMetadata, compile_action},
        debug_log::{DebugEvent, DebugLevel, DebugLogger},
        seclang::Parser,
        utils::strings::is_plain_name,
    };

    #[test]
    fn a_transformation_that_keeps_plain_names_changes_only_their_case() {
        let plain: Vec<u8> = (0..=u8::MAX).filter(|byte| is_plain_name(&[*byte])).collect();
        // Every pair of bytes, and each before what `%`, `&` or `\` makes a character of.
        let after = plain
            .iter()
            .map(|byte| vec![*byte])
            .chain([&b"41"[..], b"lt", b"u0041"].map(<[u8]>::to_vec));
        let mut names: Vec<_> = after
            .flat_map(|after| plain.iter().map(move |byte| [&[*byte], after.as_slice()].concat()))
            .collect();
        names.extend([Vec::new(), b".".to_vec()]);
        assert!(is_plain_name(&[b'a'; 128]) && !is_plain_name(&[b'a'; 129]));
        let mut kept = 0;
        let known = "base64Decode base64DecodeExt base64Encode cmdLine compressWhitespace cssDecode escapeSeqDecode \
            hexDecode hexEncode htmlEntityDecode jsDecode length lowercase md5 normalisePath normalizePath \
            normalisePathWin normalizePathWin removeComments removeCommentsChar removeNulls removeWhitespace \
            replaceComments replaceNulls sha1 trim trimLeft trimRight uppercase urlDecode urlDecodeUni urlEncode \
            utf8toUnicode";
        for name in known.split(' ') {
            let mut metadata = RuleMetadata::new();
            compile_action("t", name, &mut metadata, ActionCompileContext::default()).unwrap();
            let chain = &metadata.transformations;
            let changes = names.iter().any(|input| {
                let mut same = input.clone();
                if chain.plain_names() == PlainNames::Lowered {
                    same.make_ascii_lowercase();
                }
                chain.apply(input) != (same, Vec::new())
            });
            assert_eq!(chain.plain_names() == PlainNames::Changed, changes, "{name}");
            kept += usize::from(!changes);
        }
        assert_eq!(kept, 17);
    }

    /// A transformation of an embedder, which adds a `!`.
    struct AppendMark;

    impl crate::transformations::CustomTransformation for AppendMark {
        fn transform(&self, input: &[u8]) -> crate::transformations::TransformationResult {
            ([input, b"!"].concat(), true, None)
        }
    }

    /// Counts the verdicts of operators.
    struct CountVerdicts(AtomicUsize);

    impl DebugLogger for CountVerdicts {
        fn enabled(&self, _level: DebugLevel) -> bool {
            true
        }

        fn log(&self, _level: DebugLevel, event: &DebugEvent<'_>) {
            if event.message.starts_with("Evaluating operator: ") {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    // The names are evaluated together first, which must neither lose a name that is found on its own nor leave the
    // transaction holding more. With a debug log every name is evaluated on its own.
    #[test]
    fn names_evaluated_together_match_as_they_do_alone() {
        for (operator, actions, names, want) in [
            ("@rx a<b", "t:none", ["x.y", "a<b"], &["a<b"][..]),
            // A miss of the names together is a match of one for a negated operator.
            ("!@pm user", "t:none", ["user.id", "x"], &["x"]),
            // These read the ends of the text, not those of a line.
            (r"@rx \Ab", "t:none", ["a", "b.x"], &["b.x", "b_x"]),
            (r"@rx a\z", "t:none", ["x.a", "b"], &["x.a", "x_a"]),
            ("@rx (?s-m)^b", "t:none", ["a", "b.x"], &["b.x", "b_x"]),
            ("@endsWith a", "t:none", ["a", "b"], &["a"]),
            // No name is as long as the phrase, whose matcher the transaction would keep.
            ("@pm %{tx.none}longer", "t:none", ["a.b", "c"], &[]),
            // Transformations that change only the case of the names, and those that change more.
            ("@rx ^adm", "t:lowercase", ["x", "ADM.x"], &["adm.x", "adm_x"]),
            ("@rx ^adm", "t:cmdLine", ["x", "ADM.x"], &["adm.x", "adm_x"]),
            ("@rx ^ADM", "t:lowercase,t:none", ["x", "ADM.x"], &["ADM.x", "ADM_x"]),
            (
                "@rx ab",
                "t:removeCommentsChar,t:cmdLine,t:trim",
                ["x", "a--b"],
                &["ab"],
            ),
            ("@rx !", "t:custom", ["x", "y"], &["x!", "y!"]),
            // Filed under `key` and `k_b`, which are plain and what they lower to, but not plain themselves.
            ("@rx %u212aey", "t:utf8toUnicode", ["\u{212A}ey", "x"], &["%u212aey"]),
            ("@rx %u212a_b", "t:utf8toUnicode", ["\u{212A}.b", "x"], &["%u212a_b"]),
        ] {
            let mut parser = Parser::new();
            parser.register_transformation("custom", Arc::new(AppendMark));
            let rules = format!(
                "SecDebugLogLevel 9\n\
                 SecRule ARGS_NAMES \"{operator}\" \"id:1,phase:1,pass,{actions}\""
            );
            parser.from_string(&rules).unwrap();
            let waf = parser.into_waf().unwrap();
            let verdicts = Arc::new(CountVerdicts(AtomicUsize::new(0)));
            let mut held = Vec::new();
            for logger in [None, Some(Arc::clone(&verdicts))] {
                let mut tx = waf.new_transaction_with_id("names");
                if let Some(logger) = logger {
                    tx.set_debug_logger(logger);
                }
                for name in names {
                    tx.add_get_argument(name, "");
                }
                assert!(tx.process_request_headers().is_none());
                let found: Vec<_> = tx
                    .matched_rules()
                    .iter()
                    .flat_map(|matched| matched.matches.iter().map(|item| item.value_text()))
                    .collect();
                assert_eq!(found, want, "{operator} {actions}");
                held.push(tx.body_memory_bytes());
            }
            assert_eq!(held.first(), held.last(), "{operator} {actions}");
            let changed = names.iter().filter(|name| name.contains('.')).count();
            assert_eq!(verdicts.0.load(Ordering::Relaxed), names.len() + changed, "{operator}");
        }
    }
}
