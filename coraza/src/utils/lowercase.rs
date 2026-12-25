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

//! Key folding shared by the collections, the rule targets, and `ctl`.

use std::borrow::Cow;

/// Lower-case `value` the way Go's `strings.ToLower` does.
///
/// Rust's `str::to_lowercase` applies the full mapping, so U+0130 becomes `i` + U+0307;
/// Go's simple mapping gives `i`. U+0130 is the only character whose
/// full mapping expands, and the first character of any full expansion equals the simple
/// mapping, so taking the first character matches Go for every input. Do not replace this
/// with `str::to_lowercase`: the full mapping splits U+0130 into two code points, which
/// stops `İ` from comparing equal to `i` and starts it comparing equal to the two-code-point
/// sequence Go keeps distinct.
pub(crate) fn lowercase_like_go(value: &str) -> String {
    value.chars().map(lowercase_char).collect()
}

/// Lower-case one character the way Go's `unicode.ToLower` does.
///
/// Rust's full mapping expands U+0130 into `i` + U+0307; the first code point of the
/// expansion is the simple mapping Go applies. U+0130 is the only character whose
/// lowercase full mapping expands, so taking the first works for every input.
pub(crate) fn lowercase_char(character: char) -> char {
    character.to_lowercase().next().unwrap_or(character)
}

/// Lower-case a collection key the way Go Coraza 3.9.0 does: only its ASCII letters if it is not UTF-8.
///
/// Borrowed when it holds nothing to lower-case, as most keys do.
pub(crate) fn lowercase_key(key: &[u8]) -> Cow<'_, [u8]> {
    if !key.iter().any(|b| b.is_ascii_uppercase() || !b.is_ascii()) {
        return Cow::Borrowed(key);
    }
    if key.is_ascii() {
        return Cow::Owned(key.to_ascii_lowercase());
    }
    Cow::Owned(match std::str::from_utf8(key) {
        Ok(text) => lowercase_like_go(text).into_bytes(),
        Err(_) => key.to_ascii_lowercase(),
    })
}

/// Append `text` to `out`, lower-cased the way Go's `strings.ToLower` does.
///
/// Encodes each lowered character straight into `out`, so collection hot paths avoid the
/// allocation [`lowercase_like_go`] makes.
pub(crate) fn push_lowercase_like_go(out: &mut Vec<u8>, text: &str) {
    for character in text.chars() {
        let lowered = lowercase_char(character);
        let mut buffer = [0_u8; 4];
        out.extend_from_slice(lowered.encode_utf8(&mut buffer).as_bytes());
    }
}

/// Whether `text` lower-cased the way Go's `strings.ToLower` does is `lower`, without a lower-cased copy.
///
/// This is lower-casing, not case folding: U+017F (`ſ`) stays itself, as it does in Go, where
/// `strings.EqualFold` would match it with `s`.
pub(crate) fn lowercases_to(text: &str, lower: &str) -> bool {
    // Only U+0130 and U+212A lower-case into ASCII, so an ASCII text, the common case, folds as ASCII.
    if text.is_ascii() {
        return text.eq_ignore_ascii_case(lower);
    }
    text.chars().map(lowercase_char).eq(lower.chars())
}

#[cfg(test)]
mod tests {
    use super::{lowercase_char, lowercase_like_go, lowercases_to, push_lowercase_like_go};

    #[test]
    fn compares_lower_cased_text_like_go() {
        assert!(lowercases_to("Content-Type", "content-type"));
        assert!(lowercases_to("Coo\u{212A}ie", "cookie"));
        assert!(lowercases_to("US-ASC\u{130}\u{130}", "us-ascii"));
        assert!(!lowercases_to("u\u{17F}-a\u{17F}cii", "us-ascii"));
        assert!(!lowercases_to("us-asc\u{131}i", "us-ascii"));
        assert!(!lowercases_to("cookies", "cookie"));
        assert!(!lowercases_to("cooki", "cookie"));
    }

    #[test]
    fn folds_u_0130_like_go() {
        // Go's simple mapping gives `i`; the full mapping would add U+0307.
        assert_eq!(lowercase_like_go("\u{130}"), "i");
        assert_eq!(lowercase_like_go("X-\u{130}"), "x-i");
        assert_eq!(lowercase_like_go("already"), "already");
    }

    #[test]
    fn simple_case_mapping_matches_go() {
        // Go's strings.ToLower uses the simple mapping.
        assert_eq!(lowercase_char('\u{00df}'), '\u{00df}');
        assert_eq!(lowercase_char('\u{0130}'), 'i');
        assert_eq!(lowercase_char('\u{03a3}'), '\u{03c3}');
        assert_eq!(lowercase_char('\u{03c2}'), '\u{03c2}');
    }

    #[test]
    fn push_matches_the_string_helper() {
        for text in [
            "",
            "already",
            "Mixed-ASCII",
            "\u{130}",
            "X-\u{130}",
            "\u{00c4}\u{00df}",
            "\u{03a3}",
        ] {
            let mut pushed = Vec::new();
            push_lowercase_like_go(&mut pushed, text);
            assert_eq!(
                std::str::from_utf8(&pushed),
                Ok(lowercase_like_go(text).as_str()),
                "{text:?}"
            );
        }
    }
}
