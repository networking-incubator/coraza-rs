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

//! Byte-oriented transformations for WAF rule processing.
//!
//! Transformations accept and return bytes so decoding can preserve values
//! that are not valid UTF-8.

mod complex;
mod encoding;
mod escape;
mod html_entities;
mod simple;
mod unicode_bestfit;

pub use complex::html_entity_decode;
pub(crate) use complex::{
    normalise_path, normalise_path_as_go, normalise_path_win, normalise_path_win_as_go, path_can_differ,
    win_path_can_differ,
};
pub use encoding::remove_nulls;
pub(crate) use encoding::{
    base64_decode, base64_decode_ext, base64_encode, hex_decode, hex_encode, length, none, replace_nulls, sha1_hash,
    url_encode,
};
pub use escape::{css_decode, js_decode, url_decode_uni};
pub(crate) use escape::{escape_seq_decode, utf8_to_unicode, utf8_to_unicode_go};
pub use simple::cmd_line;
pub(crate) use simple::{
    cmd_line_go, cmd_line_powershell, cmd_line_primary, compress_whitespace, lowercase, remove_comments,
    remove_comments_char, remove_whitespace, replace_comments, trim, trim_left, trim_right, uppercase, url_decode,
};

/// Result returned by a transformation.
///
/// The tuple contains the transformed bytes, whether the transformation
/// changed the input, and an optional error for logging.
pub type TransformationResult = (Vec<u8>, bool, Option<TransformationError>);

/// A transformation function used by a rule's transformation chain.
pub type Transformation = fn(&[u8]) -> TransformationResult;

/// A transformation supplied by an embedder and selected with a SecLang `t:` action.
///
/// Implementations receive untrusted input bytes. An error leaves the current value
/// unchanged and does not stop later transformations in the chain. Custom
/// transformations run synchronously on the request path; the engine enforces no
/// timeout or output-size bound, and an implementation can panic or block its caller.
/// This trait is for trusted host code, which must bound its own work and output and
/// avoid panics.
pub trait CustomTransformation: Send + Sync {
    /// Transform `input`, returning bytes, whether they changed, and an optional error.
    fn transform(&self, input: &[u8]) -> TransformationResult;
}

/// Returns bytes as text, borrowing valid UTF-8 and replacing invalid sequences.
pub(crate) fn text_of(bytes: &[u8]) -> std::borrow::Cow<'_, str> {
    match std::str::from_utf8(bytes) {
        Ok(text) => std::borrow::Cow::Borrowed(text),
        Err(_) => String::from_utf8_lossy(bytes),
    }
}

/// [`text_of`] for the first `room` bytes of the text, converting no more of `bytes` than they come from: a megabyte
/// that is not UTF-8 is not made three megabytes of text to be cut at once.
///
/// A byte makes at least one byte of text, so a character that starts before `room` in the text starts before `room`
/// in `bytes`, and it ends within three bytes past it. The text of the first `room + 3` bytes is therefore the whole
/// text up to the first character that starts at or after `room`, which is all that a cut at the character boundary at
/// or before `room` keeps: only the character that the end of the prefix splits can differ, and it starts there.
pub(crate) fn text_of_prefix(bytes: &[u8], room: usize) -> std::borrow::Cow<'_, str> {
    text_of(bytes.get(..room.saturating_add(3)).unwrap_or(bytes))
}

/// Text for regular expression matching that maps matches back to input bytes.
///
/// Valid UTF-8 stays borrowed. Otherwise each invalid byte becomes one U+FFFD,
/// as Go's rune decoding does, and [`original_range`](Self::original_range)
/// returns the original byte range of a match or capture.
pub(crate) struct RegexText<'a> {
    /// The decoded text to match.
    text: std::borrow::Cow<'a, str>,
    /// Text byte offset of each replacement character, in increasing order.
    ///
    /// A replacement is three text bytes standing for one original byte, so the
    /// original offset of a text boundary is `boundary - 2 * replacements_before`.
    replacements: Vec<usize>,
}

impl<'a> RegexText<'a> {
    /// Decode `bytes` for matching without collapsing invalid sequences.
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self::with_offsets(bytes, true)
    }

    /// Decode `bytes` for a match-only call, without recording replacement offsets.
    pub(crate) fn for_match(bytes: &'a [u8]) -> Self {
        Self::with_offsets(bytes, false)
    }

    /// Decode `bytes`, optionally recording replacement positions for captures.
    fn with_offsets(bytes: &'a [u8], record_offsets: bool) -> Self {
        let Ok(text) = std::str::from_utf8(bytes) else {
            let (text, replacements) = decode_invalid(bytes, record_offsets);
            return Self {
                text: std::borrow::Cow::Owned(text),
                replacements,
            };
        };
        Self {
            text: std::borrow::Cow::Borrowed(text),
            replacements: Vec::new(),
        }
    }

    /// The decoded text to match.
    pub(crate) fn as_str(&self) -> &str {
        &self.text
    }

    /// The decoded text to match, without a copy.
    pub(crate) fn into_text(self) -> std::borrow::Cow<'a, str> {
        self.text
    }

    /// The original byte range of the text byte range `start..end`.
    pub(crate) fn original_range(&self, start: usize, end: usize) -> std::ops::Range<usize> {
        self.original_offset(start)..self.original_offset(end)
    }

    /// Map a text byte boundary to its original byte offset.
    fn original_offset(&self, boundary: usize) -> usize {
        let replacements = self.replacements.partition_point(|&start| start < boundary);
        boundary.saturating_sub(replacements.saturating_mul(2))
    }
}

/// Decode `bytes` with one U+FFFD per invalid byte, as Go's rune decoding does.
///
/// When `record_offsets` is set, also return the text offset of every replacement
/// character. A replacement is three text bytes for one original byte.
fn decode_invalid(bytes: &[u8], record_offsets: bool) -> (String, Vec<usize>) {
    let mut text = String::with_capacity(bytes.len());
    let mut replacements = Vec::new();
    let mut offset = 0;
    while let Some(remaining) = bytes.get(offset..) {
        if remaining.is_empty() {
            break;
        }
        match std::str::from_utf8(remaining) {
            Ok(valid) => {
                text.push_str(valid);
                break;
            },
            Err(error) => {
                let valid_len = error.valid_up_to();
                if let Some(valid) = remaining
                    .get(..valid_len)
                    .and_then(|bytes| std::str::from_utf8(bytes).ok())
                {
                    text.push_str(valid);
                }
                offset = offset.saturating_add(valid_len);
                if offset < bytes.len() {
                    if record_offsets {
                        replacements.push(text.len());
                    }
                    text.push(char::REPLACEMENT_CHARACTER);
                    offset += 1;
                }
            },
        }
    }
    (text, replacements)
}

/// Error reported by a transformation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransformationError {
    /// Message describing the transformation error.
    message: String,
}

impl TransformationError {
    /// Creates an error from a message.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    /// Returns the error message.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl std::fmt::Display for TransformationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "transformation error: {}", self.message)
    }
}

impl std::error::Error for TransformationError {}

#[cfg(test)]
mod tests {
    use super::{text_of, text_of_prefix};
    use crate::seclang::Parser;

    /// What a cut at `room` keeps of `text`: its first `room` bytes, to the character boundary at or before them.
    fn cut(text: &str, room: usize) -> &str {
        text.get(..text.floor_char_boundary(room)).unwrap_or_default()
    }

    /// The text of a prefix is the whole text as far as a cut keeps it, for every value of up to six bytes made of
    /// bytes that start, continue and spoil characters of one to four bytes, at every cut that can split one.
    #[test]
    fn the_text_of_a_prefix_is_the_whole_text_as_far_as_the_cut_keeps_it() {
        const ALPHABET: [u8; 9] = [b'a', 0xC3, 0xA9, 0xE2, 0x82, 0xAC, 0xF0, 0x9F, 0xFF];
        let mut value = Vec::new();
        let mut checked = 0_usize;
        // Counts in base 9, one digit per byte, for each length up to six.
        for length in 0..=6_u32 {
            for number in 0..ALPHABET.len().pow(length) {
                value.clear();
                let mut rest = number;
                for _ in 0..length {
                    value.extend(ALPHABET.get(rest % ALPHABET.len()));
                    rest /= ALPHABET.len();
                }
                let whole = text_of(&value);
                for room in 0..=4 {
                    let prefix = text_of_prefix(&value, room);
                    assert_eq!(cut(&prefix, room), cut(&whole, room), "{value:02x?} cut at {room}");
                    // The caller cuts only a text longer than the room, so that must not depend on the prefix.
                    assert_eq!(prefix.len() > room, whole.len() > room, "{value:02x?} cut at {room}");
                    checked += 1;
                }
            }
        }
        assert!(checked > 2_000_000, "{checked}");
    }

    /// Only the bytes that survive the cut are converted: a value that fits in the room is converted whole, a longer
    /// one is not.
    #[test]
    fn a_prefix_converts_only_the_bytes_that_survive_the_cut() {
        let value = vec![0xFF; 1_000_000];
        assert_eq!(text_of_prefix(&value, 4096).len(), 3 * (4096 + 3));
        assert_eq!(text_of_prefix(&value, usize::MAX), text_of(&value));
        assert_eq!(text_of_prefix(b"ab\xFF", 4096), "ab\u{fffd}");
        // A valid value is cut inside a character at most, which costs the few bytes of one more.
        assert!(text_of_prefix("\u{e9}".repeat(1_000_000).as_bytes(), 4096).len() <= 4096 + 6);
    }

    /// Proves each listed transformation is reachable from a `SecRule` and affects detection.
    #[test]
    fn comment_and_cmd_line_transformations_are_reachable_from_seclang() {
        for (name, argument, operator) in [
            ("cmdLine", b"C^OMMAND".as_slice(), "@streq command"),
            ("removeComments", b"at/**/tack", "@streq attack"),
            ("removeCommentsChar", b"at/**/tack", "@streq attack"),
            ("replaceComments", b"at/**/tack", "@streq at tack"),
        ] {
            let mut parser = Parser::new();
            let parsed = parser.from_string(&format!("SecRule ARGS \"{operator}\" \"id:90,phase:1,t:{name},deny\""));
            assert!(parsed.is_ok(), "{name}: {:?}", parsed.as_ref().err());
            let waf = parser.into_waf();
            assert!(waf.is_ok(), "{name}: {:?}", waf.as_ref().err());
            let interrupted_by = waf.ok().and_then(|waf| {
                let mut transaction = waf.new_transaction_with_id("transform-reachability");
                transaction.add_get_argument("q", argument);
                transaction
                    .process_request_headers()
                    .map(|interruption| interruption.rule_id)
            });
            assert_eq!(interrupted_by, Some(90), "{name} must interrupt");
        }
    }
}
