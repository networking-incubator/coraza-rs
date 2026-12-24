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

//! The regex of a key: a selector, an exclusion or a `ctl` target.

use std::{borrow::Cow, sync::Arc};

use regex::{Regex, RegexBuilder};

use crate::{
    operators::ascii_perl_classes,
    transformations::RegexText,
    types::RuleVariable,
    utils::lowercase::{lowercase_char, lowercase_key},
};

/// A `/regex/` key, compiled and matched as Go Coraza 3.9.0 does.
#[derive(Debug, Clone)]
pub(crate) struct KeyRegex {
    /// The pattern as written, for comparing: the text of `regex` does not say whether it ignores case.
    pattern: Arc<str>,
    /// The compiled pattern.
    regex: Regex,
    /// Whether each byte of a key is matched as the character of the same value.
    by_byte: bool,
    /// Whether keys are matched in lower case.
    folds_keys: bool,
}

impl KeyRegex {
    /// Compile `pattern` for the keys of `variable`, with the dot matching a line feed.
    pub(crate) fn new(
        variable: RuleVariable,
        pattern: &str,
        case_sensitive_args_keys: bool,
    ) -> Result<Self, regex::Error> {
        let folds_keys = !(case_sensitive_args_keys && variable.has_case_sensitive_keys());
        // Without a capital, ignoring case only adds keys such as `ſ` for `s`, which an exclusion must not cover.
        let ignores_case = folds_keys && pattern.chars().any(|c| lowercase_char(c) != c);
        let by_byte = has_byte_escape(pattern);
        let source = if by_byte {
            // `(?x)` would ignore the characters of these two bytes, which are white space.
            Cow::Owned(
                one_character_per_byte(pattern.as_bytes())
                    .replace('\u{85}', r"\x85")
                    .replace('\u{a0}', r"\xa0"),
            )
        } else {
            Cow::Borrowed(pattern)
        };
        let regex = RegexBuilder::new(&ascii_perl_classes(&source))
            .case_insensitive(ignores_case)
            .dot_matches_new_line(true)
            .build()?;
        Ok(Self {
            pattern: pattern.into(),
            regex,
            by_byte,
            folds_keys,
        })
    }

    /// Whether the regex matches `key`, which is in lower case if keys are matched so.
    ///
    /// `text` is the text its map stores: a UTF-8 key itself, so not checked again, else one the regex must not read.
    pub(crate) fn is_match(&self, key: &[u8], text: &str) -> bool {
        if !self.by_byte && std::ptr::eq(key, text.as_bytes()) {
            return self.regex.is_match(text);
        }
        self.regex.is_match(&text_of(Cow::Borrowed(key), self.by_byte))
    }
}

impl PartialEq for KeyRegex {
    fn eq(&self, other: &Self) -> bool {
        self.pattern == other.pattern && self.folds_keys == other.folds_keys
    }
}

/// A key to check against exclusions, whose number the rules choose while a client chooses the key.
///
/// Its text in lower case, which most exclusions read, is made at once, and each other one when an exclusion first
/// reads it.
pub(crate) struct KeyTexts<'k> {
    /// The key as stored.
    key: &'k [u8],
    /// The text of the key in lower case.
    lowered: Cow<'k, str>,
    /// The text of the key as stored.
    stored: Option<Cow<'k, str>>,
    /// The key as stored, each byte as a character.
    stored_by_byte: Option<Cow<'k, str>>,
    /// The key in lower case, each byte as a character.
    lowered_by_byte: Option<Cow<'k, str>>,
}

impl<'k> KeyTexts<'k> {
    /// Makes the text in lower case: not for a key that no exclusion is about.
    pub(crate) fn new(key: &'k [u8]) -> Self {
        Self {
            key,
            lowered: text_of(lowercase_key(key), false),
            stored: None,
            stored_by_byte: None,
            lowered_by_byte: None,
        }
    }

    /// Whether `regex` matches the key.
    pub(crate) fn matches(&mut self, regex: &KeyRegex) -> bool {
        regex.regex.is_match(self.text(regex.folds_keys, regex.by_byte))
    }

    /// Whether the key in lower case is `literal`, which is in lower case.
    pub(crate) fn lowers_to(&self, literal: &str) -> bool {
        // A key that is not UTF-8 is no literal, not even one that holds U+FFFD. Checked last: it reads the whole key.
        self.lowered == literal && std::str::from_utf8(self.key).is_ok()
    }

    /// The text of the key, in lower case if `folds`, for a regex that matches `by_byte` or not.
    fn text(&mut self, folds: bool, by_byte: bool) -> &str {
        let key = self.key;
        let text = match (folds, by_byte) {
            (false, false) => &mut self.stored,
            (false, true) => &mut self.stored_by_byte,
            (true, false) => return &self.lowered,
            (true, true) => &mut self.lowered_by_byte,
        };
        text.get_or_insert_with(|| {
            let key = if folds { lowercase_key(key) } else { Cow::Borrowed(key) };
            text_of(key, by_byte)
        })
    }
}

/// The text of `key` that a regex reads, each byte as a character if it matches `by_byte`.
fn text_of(key: Cow<'_, [u8]>, by_byte: bool) -> Cow<'_, str> {
    if by_byte && !key.is_ascii() {
        return Cow::Owned(one_character_per_byte(&key));
    }
    match key {
        Cow::Borrowed(key) => RegexText::for_match(key).into_text(),
        Cow::Owned(key) => Cow::Owned(
            String::from_utf8(key)
                .unwrap_or_else(|error| RegexText::for_match(error.as_bytes()).into_text().into_owned()),
        ),
    }
}

/// Each byte as the character of the same value.
fn one_character_per_byte(bytes: &[u8]) -> String {
    bytes.iter().copied().map(char::from).collect()
}

/// Whether `pattern` has a `\xHH` or `\x{H}` escape from 0x80 to 0xff, and none above.
fn has_byte_escape(pattern: &str) -> bool {
    let mut found = false;
    let mut rest = pattern;
    while let Some((_, escape)) = rest.split_once('\\') {
        let digits = match escape.strip_prefix("x{") {
            Some(braced) => braced.split(|c: char| !c.is_ascii_hexdigit()).next(),
            None => escape.strip_prefix('x').and_then(|digits| digits.get(..2)),
        };
        match digits.and_then(|digits| u32::from_str_radix(digits, 16).ok()) {
            Some(0x100..) => return false,
            Some(0x80..) => found = true,
            _ => {},
        }
        // The escaped character is not the start of another escape.
        let mut after = escape.chars();
        after.next();
        rest = after.as_str();
    }
    found
}

#[cfg(test)]
#[expect(clippy::expect_used, reason = "test regexes are fixed")]
mod tests {
    use super::{KeyRegex, KeyTexts};
    use crate::{types::RuleVariable, utils::lowercase::lowercase_key};

    /// Whether `regex` matches `key` with the text that a map stores beside it.
    fn selects(regex: &KeyRegex, key: &[u8]) -> bool {
        regex.is_match(key, &String::from_utf8_lossy(key))
    }

    #[test]
    fn a_key_matches_as_in_go() {
        let rows: &[(&str, &[u8], bool)] = &[
            // A capital makes the regex ignore case, and never changes an escape or a class.
            ("^returnUrl$", b"returnUrl", true),
            ("^returnUrl$", b"RETURNURL", true),
            ("^returnUrl$", b"returnUrl2", false),
            (r"^\S+$", b"x-foo", true),
            (r"^\S+$", b"x\tfoo", false),
            (r"^x\D+$", b"Xab", true),
            (r"^x\D+$", b"X99", false),
            (r"^\W$", b"-", true),
            (r"^\W$", b"a", false),
            (r"^a\Bb$", b"ab", true),
            (r"^\P{L}$", b"1", true),
            (r"^\P{L}$", b"a", false),
            ("^[A-Z]+$", b"abc", true),
            ("^[^A-Z]+$", b"abc", false),
            // Case is written out by `(?-i)`: the key is in lower case, so a capital never matches.
            ("^(?-i)User$", b"User", false),
            ("^(?-i:u)Ser$", b"USER", true),
            // `K` (U+212A) and `İ` have an ASCII lower case, `ſ` only folds to `s`.
            ("^k$", "\u{212a}".as_bytes(), true),
            ("^i$", "\u{130}".as_bytes(), true),
            ("^I$", "\u{130}".as_bytes(), true),
            ("^\u{130}$", "\u{130}".as_bytes(), false),
            ("^s$", "\u{17f}".as_bytes(), false),
            ("^S$", "\u{17f}".as_bytes(), true),
            ("^\u{c9}$", "\u{e9}".as_bytes(), true),
            // The Perl classes and `\b` are ASCII.
            (r"^\w$", "\u{e9}".as_bytes(), false),
            (r"^\d$", "\u{661}".as_bytes(), false),
            (r"\b", "\u{e9}".as_bytes(), false),
            // The dot matches a line feed, `^` and `$` only match at the ends.
            ("^a.b$", b"a\nb", true),
            ("^(?-s)a.b$", b"a\nb", false),
            ("^a$", b"a\n", false),
            ("^a$", b"b\na", false),
            // A byte escape matches the byte, and the character's UTF-8 bytes.
            (r"^a\xff$", b"A\xff", true),
            (r"^\xff$", "\u{ff}".as_bytes(), false),
            (r"^\xc3\xbf$", "\u{ff}".as_bytes(), true),
            (r"^\x{ff}$", b"\xff", true),
            (r"^\xC9$", b"\xe9", true),
            (r"^\xc9$", b"\xe9", false),
            ("^\u{e9}\\xff$", b"\xc3\xa9\xff", true),
            (r"^\x{212a}|\xff$", b"\xff", false),
            // Only the ASCII letters of a key that is not UTF-8 are lowered.
            (r"^\xc3\xa9\xff$", b"\xc3\x89\xff", false),
            (r"\\xff", b"\\xff", true),
            (r"^(?:\\xff|.)$", "\u{e9}".as_bytes(), true),
            // `(?x)` ignores no white space that the pattern does not hold itself.
            (r"(?x)^\s+$", b" ", true),
            (r"(?x)^\S+$", b" ", false),
            (r"(?x)^[\s_]+$", b"_ ", true),
            (r"(?x)^[^\s_]+$", b"a ", false),
            (r"(?x)^[\S]+$", b" ", false),
            (r"(?x)^[^\S]+$", b" ", true),
            ("(?x)^[ ^a]+$", b"a", false),
            ("(?x)^[ ^a]+$", b"b", true),
            (r"^[\s_]+$", b"_ ", true),
            (r"^[^\S]+$", b" ", true),
            ("(?x)^\u{e0}\\xff$", b"\xc3\xa0\xff", true),
            ("(?x)^[\u{e0}\\xff]{3}$", b"\xc3\xa0\xff", true),
            ("(?x)^\u{c5}\\xff$", b"\xc3\x85\xff", true),
            // Otherwise each byte that is not UTF-8 is one replacement character.
            ("^a.$", b"a\xff", true),
            ("^a.$", b"a\xe2\x82", false),
            ("^a..$", b"a\xe2\x82", true),
        ];
        for (pattern, key, matches) in rows {
            let regex = KeyRegex::new(RuleVariable::Args, pattern, false).expect("test regex is valid");
            assert_eq!(
                selects(&regex, &lowercase_key(key)),
                *matches,
                "{pattern:?} against {key:?}"
            );
        }
        // Exclusions share the texts of a key, whatever regex made them first.
        let compile = |case_sensitive_args_keys| {
            rows.iter().map(move |(pattern, ..)| {
                KeyRegex::new(RuleVariable::Args, pattern, case_sensitive_args_keys).expect("test regex is valid")
            })
        };
        let regexes: Vec<_> = compile(false).chain(compile(true)).collect();
        for (_, key, _) in rows {
            let (lowered, mut texts) = (lowercase_key(key), KeyTexts::new(key));
            for regex in regexes.iter().chain(&regexes) {
                let read = if regex.folds_keys { &lowered } else { *key };
                assert_eq!(texts.matches(regex), selects(regex, read), "{regex:?} against {key:?}");
            }
        }
    }

    #[test]
    fn a_literal_is_compared_with_the_key_in_lower_case() {
        for (key, literal, same) in [
            (&b"User"[..], "user", true),
            (b"user2", "user", false),
            ("\u{130}d".as_bytes(), "id", true),
            ("id\u{fffd}".as_bytes(), "id\u{fffd}", true),
            (b"id\xff", "id\u{fffd}", false),
        ] {
            assert_eq!(
                KeyTexts::new(key).lowers_to(literal),
                same,
                "{key:?} against {literal:?}"
            );
        }
    }

    #[test]
    fn only_case_sensitive_argument_keys_keep_their_case() {
        for (variable, case_sensitive_args_keys, folds_keys) in [
            (RuleVariable::Args, false, true),
            (RuleVariable::Args, true, false),
            (RuleVariable::ArgsPath, true, false),
            (RuleVariable::ArgsGetNames, true, false),
            (RuleVariable::RequestHeaders, true, true),
        ] {
            let regex = KeyRegex::new(variable, "^User$", case_sensitive_args_keys).expect("test regex is valid");
            assert_eq!(regex.folds_keys, folds_keys, "{variable:?}, {case_sensitive_args_keys}");
            assert!(selects(&regex, b"User"));
            assert_eq!(
                selects(&regex, b"user"),
                folds_keys,
                "{variable:?}, {case_sensitive_args_keys}"
            );
        }
    }

    #[test]
    fn a_huge_regex_is_refused() {
        for pattern in [
            "A{1000}{1000}".to_owned(),
            r"\W{1000}".repeat(1000),
            format!("{}{}", "(".repeat(1000), ")".repeat(1000)),
        ] {
            assert!(KeyRegex::new(RuleVariable::Args, &pattern, false).is_err());
        }
    }
}
