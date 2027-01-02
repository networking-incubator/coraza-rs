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

//! Byte-oriented escape sequence decoding transformations.

use super::{TransformationResult, unicode_bestfit::best_fit_ascii};
use crate::utils::strings::x2c;

/// Decodes C-style simple, octal, and hexadecimal escape sequences.
pub(crate) fn escape_seq_decode(input: &[u8]) -> TransformationResult {
    let Some(start) = input.iter().position(|byte| *byte == b'\\') else {
        return (input.to_vec(), false, None);
    };

    let mut output = Vec::with_capacity(input.len());
    output.extend_from_slice(input.get(..start).unwrap_or_default());
    let mut offset = start;
    let mut changed = false;

    while let Some(&byte) = input.get(offset) {
        let suffix = input.get(offset..).unwrap_or_default();
        if byte == b'\\' {
            if let Some(&escaped) = suffix.get(1) {
                if let Some(decoded) = c_escape(escaped) {
                    output.push(decoded);
                    offset += 2;
                    changed = true;
                } else if matches!(escaped, b'x' | b'X') {
                    if let Some(decoded) = suffix.get(2..4).and_then(x2c) {
                        output.push(decoded);
                        offset += 4;
                    } else {
                        output.push(escaped);
                        offset += 2;
                    }
                    changed = true;
                } else if is_octal_digit(escaped) {
                    let digits = suffix.get(1..).unwrap_or_default();
                    let count = octal_digit_count(digits, 3);
                    output.push(octal_value(digits.get(..count).unwrap_or_default()));
                    offset += 1 + count;
                    changed = true;
                } else {
                    output.push(escaped);
                    offset += 2;
                    changed = true;
                }
            } else {
                output.push(byte);
                offset += 1;
            }
        } else {
            output.push(byte);
            offset += 1;
        }
    }

    (output, changed, None)
}

/// Decodes `JavaScript` hexadecimal, Unicode, octal, and simple escapes.
pub fn js_decode(input: &[u8]) -> TransformationResult {
    let Some(start) = input.iter().position(|byte| *byte == b'\\') else {
        return (input.to_vec(), false, None);
    };

    let mut output = Vec::with_capacity(input.len());
    output.extend_from_slice(input.get(..start).unwrap_or_default());
    let mut offset = start;
    let mut changed = false;

    while let Some(&byte) = input.get(offset) {
        let suffix = input.get(offset..).unwrap_or_default();
        if byte == b'\\' {
            if let Some(&escaped) = suffix.get(1) {
                // ES2015 `\u{H...H}`: one to six hex digits after leading zeros and a closing brace.
                if suffix.get(1) == Some(&b'u')
                    && suffix.get(2) == Some(&b'{')
                    && let Some(length) = extended_escape_length(suffix.get(3..).unwrap_or_default())
                {
                    let digits = suffix.get(3..3 + length).unwrap_or_default();
                    let code = digits.iter().fold(0_u32, |code, digit| {
                        (code << 4) | u32::from(hex_value(*digit).unwrap_or_default())
                    });
                    let mut decoded = u8::try_from(code & 0xFF).unwrap_or_default();
                    if (0xFF01..=0xFF5E).contains(&code) {
                        decoded += 0x20;
                    }
                    output.push(decoded);
                    offset += length + 4;
                    changed = true;
                    continue;
                }

                let digits = suffix.get(2..6).unwrap_or_default();
                let unicode_digits =
                    suffix.get(1) == Some(&b'u') && digits.len() == 4 && digits.iter().all(u8::is_ascii_hexdigit);
                if unicode_digits {
                    let upper = digits.get(..2).and_then(x2c);
                    let lower = digits.get(2..4).and_then(x2c);
                    if let (Some(upper), Some(mut decoded)) = (upper, lower) {
                        if upper == 0xFF && decoded > 0 && decoded < 0x5F {
                            decoded += 0x20;
                        }
                        output.push(decoded);
                        offset += 6;
                        changed = true;
                        continue;
                    }
                }

                if escaped == b'x'
                    && let Some(decoded) = suffix.get(2..4).and_then(x2c)
                {
                    output.push(decoded);
                    offset += 4;
                    changed = true;
                    continue;
                }

                if is_octal_digit(escaped) {
                    let octal_digits = suffix.get(1..).unwrap_or_default();
                    let count = octal_digit_count(octal_digits, 3);
                    let count = if count == 3 && escaped > b'3' { 2 } else { count };
                    output.push(octal_value(octal_digits.get(..count).unwrap_or_default()));
                    offset += 1 + count;
                    changed = true;
                    continue;
                }

                output.push(js_escape(escaped));
                offset += 2;
                changed = true;
            } else {
                output.push(byte);
                offset += 1;
            }
        } else {
            output.push(byte);
            offset += 1;
        }
    }

    (output, changed, None)
}

/// Decodes CSS hexadecimal escapes and removes backslashes before other bytes.
pub fn css_decode(input: &[u8]) -> TransformationResult {
    let Some(start) = input.iter().position(|byte| *byte == b'\\') else {
        return (input.to_vec(), false, None);
    };

    let mut output = Vec::with_capacity(input.len());
    output.extend_from_slice(input.get(..start).unwrap_or_default());
    let mut offset = start;

    while let Some(&byte) = input.get(offset) {
        let suffix = input.get(offset..).unwrap_or_default();
        if byte == b'\\' {
            let Some(&escaped) = suffix.get(1) else {
                offset += 1;
                continue;
            };
            let digits = suffix.get(1..).unwrap_or_default();
            let count = hex_digit_count(digits, 6);
            if count > 0 {
                let parsed_code = digits
                    .get(..count)
                    .unwrap_or_default()
                    .iter()
                    .try_fold(0_u32, |value, digit| {
                        hex_value(*digit).map(|digit| (value << 4) | u32::from(digit))
                    });
                let Some(code) = parsed_code else {
                    output.push(escaped);
                    offset += 2;
                    continue;
                };
                let code = match code {
                    0 => u32::from(char::REPLACEMENT_CHARACTER),
                    0xFF01..=0xFF5E => code - 0xFEE0,
                    _ => code,
                };
                let decoded = char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER);
                let mut encoded = [0; 4];
                output.extend_from_slice(decoded.encode_utf8(&mut encoded).as_bytes());
                offset += 1 + count;
                if input.get(offset..).is_some_and(|rest| rest.starts_with(b"\r\n")) {
                    offset += 2;
                } else if input.get(offset).is_some_and(|next| is_css_whitespace(*next)) {
                    offset += 1;
                }
            } else if suffix.starts_with(b"\\\r\n") {
                offset += 3;
            } else if matches!(escaped, b'\n' | b'\r' | b'\x0c') {
                offset += 2;
            } else {
                output.push(escaped);
                offset += 2;
            }
        } else {
            output.push(byte);
            offset += 1;
        }
    }

    (output, true, None)
}

/// Decodes standard URL escapes, plus signs, and IIS `%uHHHH` escapes.
pub fn url_decode_uni(input: &[u8]) -> TransformationResult {
    let Some(start) = input.iter().position(|byte| matches!(*byte, b'%' | b'+')) else {
        return (input.to_vec(), false, None);
    };

    let mut output = Vec::with_capacity(input.len());
    output.extend_from_slice(input.get(..start).unwrap_or_default());
    let mut offset = start;
    let mut changed = false;

    while let Some(&byte) = input.get(offset) {
        let suffix = input.get(offset..).unwrap_or_default();
        if byte == b'%' {
            if matches!(suffix.get(1), Some(b'u' | b'U')) {
                if let Some(code) = suffix.get(2..6).and_then(parse_unicode_code_unit) {
                    let [upper, lower] = code.to_be_bytes();
                    let fallback = if upper == 0xFF && lower > 0 && lower < 0x5F {
                        lower + 0x20
                    } else {
                        lower
                    };
                    output.push(best_fit_ascii(code).unwrap_or(fallback));
                    offset += 6;
                    changed = true;
                    continue;
                }
                output.extend_from_slice(suffix.get(..2).unwrap_or_default());
                offset += 2;
            } else if let Some(decoded) = suffix.get(1..3).and_then(x2c) {
                output.push(decoded);
                offset += 3;
                changed = true;
            } else {
                output.push(byte);
                offset += 1;
            }
        } else if byte == b'+' {
            output.push(b' ');
            offset += 1;
            changed = true;
        } else {
            output.push(byte);
            offset += 1;
        }
    }

    (output, changed, None)
}

/// Encodes non-ASCII UTF-8 characters as IIS-style `%uHHHH` escapes.
///
/// An overlong form is escaped as the character it stands for, since a lenient decoder reads it so. Another byte
/// that is not UTF-8 becomes `%uffHH`, which `t:urlDecodeUni` turns back into that byte; `%u00HH` would give the
/// letter it looks like. Go keeps the byte, so CRS 942100, which has `multiMatch`, misses `1'\xff OR 1=1--` there.
pub(crate) fn utf8_to_unicode(input: &[u8]) -> TransformationResult {
    utf8_escapes(input, true)
}

/// [`utf8_to_unicode`] as Go Coraza 3.9.0 gives it, which keeps a byte that is not UTF-8.
pub(crate) fn utf8_to_unicode_go(input: &[u8]) -> TransformationResult {
    utf8_escapes(input, false)
}

/// [`utf8_to_unicode`], escaping a byte that is not UTF-8 only with `escape_invalid`.
fn utf8_escapes(input: &[u8], escape_invalid: bool) -> TransformationResult {
    if input.is_ascii() {
        return (input.to_vec(), false, None);
    }

    let mut output = Vec::with_capacity(input.len());
    let mut rest = input;
    while let Some(chunk) = rest.utf8_chunks().next() {
        for character in chunk.valid().chars() {
            append_character(&mut output, character);
        }
        rest = rest.get(chunk.valid().len()..).unwrap_or_default();
        let Some(&byte) = rest.first() else {
            break;
        };
        let (code, length) = match decode_overlong(rest) {
            Some(overlong) => overlong,
            None if escape_invalid => (0xFF00 | u32::from(byte), 1),
            None => {
                output.push(byte);
                rest = rest.get(1..).unwrap_or_default();
                continue;
            },
        };
        append_unicode_escape(&mut output, code);
        rest = rest.get(length..).unwrap_or_default();
    }
    let changed = escape_invalid || output != input;
    (output, changed, None)
}

/// Decodes an overlong two, three or four byte UTF-8 form at the start of `bytes` to its code point and length.
fn decode_overlong(bytes: &[u8]) -> Option<(u32, usize)> {
    let (code, length) = match *bytes {
        [lead @ 0xC0..=0xC1, a @ 0x80..=0xBF, ..] => ([0, lead & 0x1F, a], 2),
        [0xE0, a @ 0x80..=0x9F, b @ 0x80..=0xBF, ..] => ([0, a, b], 3),
        [0xF0, a @ 0x80..=0x8F, b @ 0x80..=0xBF, c @ 0x80..=0xBF, ..] => ([a, b, c], 4),
        _ => return None,
    };
    let code = code.iter().fold(0, |code, &byte| (code << 6) | u32::from(byte & 0x3F));
    Some((code, length))
}

/// Returns the decoded byte for a recognized C-style simple escape.
fn c_escape(byte: u8) -> Option<u8> {
    match byte {
        b'a' => Some(b'\x07'),
        b'b' => Some(b'\x08'),
        b'f' => Some(b'\x0c'),
        b'n' => Some(b'\n'),
        b'r' => Some(b'\r'),
        b't' => Some(b'\t'),
        b'v' => Some(b'\x0b'),
        b'\\' => Some(b'\\'),
        b'?' => Some(b'?'),
        b'\'' => Some(b'\''),
        b'"' => Some(b'"'),
        _ => None,
    }
}

/// Returns the decoded byte for a `JavaScript` simple escape, which has no `\a`, unlike C.
fn js_escape(byte: u8) -> u8 {
    match byte {
        b'b' => b'\x08',
        b'f' => b'\x0c',
        b'n' => b'\n',
        b'r' => b'\r',
        b't' => b'\t',
        b'v' => b'\x0b',
        other => other,
    }
}

/// Returns whether a byte is an ASCII octal digit.
fn is_octal_digit(byte: u8) -> bool {
    matches!(byte, b'0'..=b'7')
}

/// Counts leading octal digits up to `limit`.
fn octal_digit_count(digits: &[u8], limit: usize) -> usize {
    let mut count = 0;
    while count < limit && digits.get(count).is_some_and(|byte| is_octal_digit(*byte)) {
        count += 1;
    }
    count
}

/// Parses at most three octal digits and keeps the low byte, as Coraza does.
fn octal_value(digits: &[u8]) -> u8 {
    let value = digits
        .iter()
        .fold(0, |value, digit| value * 8 + u16::from(digit.saturating_sub(b'0')));
    u8::try_from(value & 0xFF).unwrap_or_default()
}

/// Counts leading ASCII hexadecimal digits up to `limit`.
fn hex_digit_count(digits: &[u8], limit: usize) -> usize {
    let mut count = 0;
    while count < limit && digits.get(count).is_some_and(u8::is_ascii_hexdigit) {
        count += 1;
    }
    count
}

/// Returns the number of hex digits in a `\u{...}` escape body, or `None` when the body is empty, unterminated
/// or longer than six digits after its leading zeros, which `JavaScript` allows in any number.
fn extended_escape_length(digits: &[u8]) -> Option<usize> {
    let zeros = digits.iter().take_while(|&&digit| digit == b'0').count();
    let count = zeros + hex_digit_count(digits.get(zeros..).unwrap_or_default(), 6);
    (count > 0 && digits.get(count) == Some(&b'}')).then_some(count)
}

/// Returns the value of an ASCII hexadecimal digit.
fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Returns whether a byte is CSS whitespace.
fn is_css_whitespace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\x0c' | b'\n' | b'\t' | b'\r' | b'\x0b')
}

/// Parses four hexadecimal digits as a UTF-16 code unit.
fn parse_unicode_code_unit(digits: &[u8]) -> Option<u16> {
    if digits.len() != 4 || !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }

    Some(u16::from_be_bytes([
        digits.get(..2).and_then(x2c)?,
        digits.get(2..4).and_then(x2c)?,
    ]))
}

/// Appends ASCII directly and non-ASCII characters as one `%u` escape per code point.
fn append_character(output: &mut Vec<u8>, character: char) {
    if character.is_ascii() {
        output.push(character as u8);
    } else {
        append_unicode_escape(output, u32::from(character));
    }
}

/// Appends a lower-case `%u` escape with at least four hexadecimal digits.
fn append_unicode_escape(output: &mut Vec<u8>, mut code: u32) {
    let mut digits = [b'0'; 6];
    let mut start = digits.len();
    while let Some(position) = start.checked_sub(1) {
        start = position;
        if let Some(slot) = digits.get_mut(position) {
            *slot = hex_digit(u8::try_from(code & 0x0F).unwrap_or_default());
        }
        code >>= 4;
        if code == 0 {
            break;
        }
    }
    if digits.len().saturating_sub(start) < 4 {
        start = digits.len().saturating_sub(4);
    }
    output.extend_from_slice(b"%u");
    output.extend_from_slice(digits.get(start..).unwrap_or_default());
}

/// Returns the lower-case ASCII byte for a hexadecimal nibble.
fn hex_digit(value: u8) -> u8 {
    match value {
        0..=9 => b'0' + value,
        10..=15 => b'a' + (value - 10),
        _ => b'0',
    }
}

#[cfg(test)]
mod tests {
    use super::{css_decode, escape_seq_decode, js_decode, url_decode_uni, utf8_to_unicode, utf8_to_unicode_go};

    fn assert_result(
        transformation: fn(&[u8]) -> super::TransformationResult,
        input: &[u8],
        expected: &[u8],
        expected_changed: bool,
    ) {
        let (output, changed, error) = transformation(input);
        assert_eq!(output, expected);
        assert_eq!(changed, expected_changed);
        assert!(error.is_none());
    }

    #[test]
    fn escape_seq_decode_matches_c_escape_behavior() {
        assert_result(
            escape_seq_decode,
            b"\\a\\b\\f\\n\\r\\t\\v\\?\\'\\\"\\0\\12\\123\\x00\\xff",
            &[
                0x07, 0x08, 0x0C, 0x0A, 0x0D, 0x09, 0x0B, b'?', b'\'', b'"', 0, 10, 83, 0, 255,
            ],
            true,
        );
        assert_result(escape_seq_decode, b"\\8", b"8", true);
        assert_result(escape_seq_decode, b"\\xag", b"xag", true);
        assert_result(escape_seq_decode, b"\\", b"\\", false);
        assert_result(escape_seq_decode, b"\\xff\xfe", b"\xff\xfe", true);
    }

    #[test]
    fn js_decode_matches_javascript_escape_behavior() {
        assert_result(js_decode, b"\\u0048\\x65\\154\\154\\u006f", b"Hello", true);
        assert_result(js_decode, b"\\uff41\\uff21", b"aA", true);
        assert_result(js_decode, b"\\777", b"?7", true);
        assert_result(js_decode, b"\\u123x\\x4z", b"u123xx4z", true);
        assert_result(js_decode, b"\\alert\\b", b"alert\x08", true);
        assert_result(js_decode, b"\\x80\\200", b"\x80\x80", true);
        assert_result(js_decode, b"\\", b"\\", false);
    }

    // Ported from: coraza/internal/transformations/js_decode.go, ES2015 `\u{...}` branch.
    #[test]
    fn js_decode_handles_braced_unicode_escapes() {
        for (input, expected, changed) in [
            (b"\\u{41}".as_slice(), b"A".as_slice(), true),
            (b"\\u{41}\\u{42}", b"AB", true),
            (b"\\u{ff41}", b"a", true),
            (b"\\u{FF21}", b"A", true),
            (b"\\u{0ff01}", b"!", true),
            (b"\\u{7d}", b"}", true),
            (b"a\\u{9}b", b"a\tb", true),
            // Leading zeros do not count.
            (b"\\u{0000041}", b"A", true),
            (b"\\u{0000000000}", b"\x00", true),
            // Only the lower byte survives, whatever the resolved value.
            (b"\\u{1F600}", b"\x00", true),
            (b"\\u{110000}", b"\x00", true),
            (b"\\u{10ffff}", b"\xff", true),
            // Malformed or truncated escapes fall back to the simple escape.
            (b"\\u{}", b"u{}", true),
            (b"\\u{41", b"u{41", true),
            (b"\\u{4141", b"u{4141", true),
            (b"\\u{1000041}", b"u{1000041}", true),
            (b"\\u{0000041", b"u{0000041", true),
            (b"\\u{", b"u{", true),
            (b"no escapes", b"no escapes", false),
        ] {
            assert_result(js_decode, input, expected, changed);
        }
    }

    #[test]
    fn css_decode_handles_hex_points_and_line_continuations() {
        assert_result(css_decode, b"\\48 ello\\ff41", b"Helloa", true);
        assert_result(
            css_decode,
            b"\\123\\1234\\12345\\123456\\0",
            "\u{123}\u{1234}\u{12345}\u{fffd}\u{fffd}".as_bytes(),
            true,
        );
        assert_result(css_decode, b"A\\\nB\\g\\", b"ABg", true);
        assert_result(
            css_decode,
            b"a\\\rl\\\x0ce\\\r\nr\\74\r\n(\\\n\r1)",
            b"alert(\r1)",
            true,
        );
        assert_result(css_decode, b"\\d800", "\u{fffd}".as_bytes(), true);
        assert_result(css_decode, b"\\ff\xfe", b"\xc3\xbf\xfe", true);
    }

    #[test]
    fn url_decode_uni_handles_best_fit_and_invalid_sequences() {
        assert_result(url_decode_uni, b"Hello+%20%u0057orld", b"Hello  World", true);
        assert_result(
            url_decode_uni,
            b"%u201dQuoted%u2019s%u2018 word%u2014dash",
            b"\"Quoted's' word-dash",
            true,
        );
        assert_result(url_decode_uni, b"%uff41%u4e2d%uff80%ff", b"a-\x80\xff", true);
        // Surrogates are decoded independently, never paired.
        assert_result(url_decode_uni, b"%uD83D%uDE00", b"=\x00", true);
        assert_result(
            url_decode_uni,
            b"%uD800%uDC3C%uD800%uDC73%uD800%uDC63",
            b"\x00<\x00s\x00c",
            true,
        );
        assert_result(url_decode_uni, b"%uD83D", b"=", true);
        assert_result(url_decode_uni, b"%uDE00", b"\0", true);
        assert_result(url_decode_uni, b"%uD83D%uGGGG", b"=%uGGGG", true);
        assert_result(url_decode_uni, b"%GG%2%u12%uGGGG", b"%GG%2%u12%uGGGG", false);
        assert_result(url_decode_uni, b"%u12%20", b"%u12 ", true);
    }

    #[test]
    fn utf8_to_unicode_escapes_characters_and_invalid_bytes() {
        assert_result(utf8_to_unicode, b"Hello", b"Hello", false);
        assert_result(utf8_to_unicode, b"caf\xc3\xa9", b"caf%u00e9", true);
        assert_result(utf8_to_unicode, b"\xe4\xb8\xad", b"%u4e2d", true);
        // One escape per code point, not a UTF-16 surrogate pair.
        assert_result(utf8_to_unicode, b"\xf0\x9f\x98\x80", b"%u1f600", true);
        assert_result(utf8_to_unicode, b"a\xff\xa0b", b"a%uffff%uffa0b", true);
        assert_result(
            utf8_to_unicode,
            b"\xa0\xc3\xa9\xe2\x82",
            b"%uffa0%u00e9%uffe2%uff82",
            true,
        );
        for overlong in [b"\xc0\xaf".as_slice(), b"\xe0\x80\xaf", b"\xf0\x80\x80\xaf"] {
            assert_result(utf8_to_unicode, overlong, b"%u002f", true);
        }
        assert_result(utf8_to_unicode, b"\xe0\x9f\xbf\xf0\x8f\xbf\xbf", b"%u07ff%uffff", true);
        // Truncated forms and surrogates are not overlong.
        assert_result(
            utf8_to_unicode,
            b"\xc0a\xe0\x80\xed\xa0\x80",
            b"%uffc0a%uffe0%uff80%uffed%uffa0%uff80",
            true,
        );
        // `t:urlDecodeUni`, which follows in CRS, gives the bytes back.
        let bytes: Vec<u8> = (0x80..=0xFF).collect();
        assert_eq!(url_decode_uni(&utf8_to_unicode(&bytes).0).0, bytes);
    }

    #[test]
    fn utf8_to_unicode_go_keeps_bytes_that_are_not_utf8() {
        assert_result(utf8_to_unicode_go, b"x\xa0y\xe2\x82", b"x\xa0y\xe2\x82", false);
        assert_result(utf8_to_unicode_go, b"\xa0\xc3\xa9\xff", b"\xa0%u00e9\xff", true);
        assert_result(utf8_to_unicode_go, b"\xc0\xaf\xed\xa0\x80", b"%u002f\xed\xa0\x80", true);
    }
}
