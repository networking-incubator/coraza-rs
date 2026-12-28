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

//! Byte-oriented string helpers for Coraza rule processing.

use std::fmt::Write as _;

/// Trim the Unicode whitespace Go's `strings.TrimSpace` removes from both ends.
pub(crate) fn trim_space(value: &[u8]) -> &[u8] {
    let mut start = 0_usize;
    while let Some((character, len)) = decode_first(value.get(start..).unwrap_or_default()) {
        if !character.is_whitespace() {
            break;
        }
        start = start.saturating_add(len);
    }
    let mut end = value.len();
    while let Some((character, len)) = decode_last(value.get(..end).unwrap_or_default()) {
        if !character.is_whitespace() {
            break;
        }
        end = end.saturating_sub(len);
    }
    if start > end {
        return &[];
    }
    value.get(start..end).unwrap_or_default()
}

/// `bytes` without its leading spaces and tabs.
pub(crate) fn trim_space_tab_start(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| !matches!(*byte, b' ' | b'\t'))
        .unwrap_or(bytes.len());
    bytes.get(start..).unwrap_or_default()
}

/// `bytes` without its leading and trailing spaces and tabs, which are not part of a header value (RFC 9110, 5.5).
pub(crate) fn trim_space_tab(bytes: &[u8]) -> &[u8] {
    let rest = trim_space_tab_start(bytes);
    let end = rest
        .iter()
        .rposition(|byte| !matches!(*byte, b' ' | b'\t'))
        .map_or(0, |index| index.saturating_add(1));
    rest.get(..end).unwrap_or_default()
}

/// The longest plain name, which bounds the copy a rule on names makes of them.
const MAX_PLAIN_NAME_BYTES: usize = 128;

/// Whether `name` is short and only of the bytes that ordinary names have, none of which a transformation that
/// `PlainNames::after` lists would decode or remove.
pub(crate) fn is_plain_name(name: &[u8]) -> bool {
    let is_plain = |byte: &u8| matches!(*byte, b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'_' | b'-' | b'.' | b'[' | b']' | b'$' | b':');
    name.len() <= MAX_PLAIN_NAME_BYTES && name.iter().all(is_plain)
}

/// The name PHP files a parameter under when it is not the name that was sent, as Go Coraza 3.9.0's `PHPName`.
#[derive(Clone, Copy)]
pub(crate) struct PhpName<'a> {
    /// The part that gets a `_` for each space, dot and `[`.
    replaced: &'a [u8],
    /// The array index after it, which stays as sent.
    index: &'a [u8],
}

impl<'a> PhpName<'a> {
    /// The PHP name of the decoded `name`, or `None` when PHP keeps it as it is or drops the parameter.
    pub(crate) fn of(name: &'a [u8]) -> Option<Self> {
        let is_replaced = |byte: &u8| matches!(*byte, b' ' | b'.' | b'[');
        // Most names hold none of these bytes, and are read once.
        if !name.iter().any(|byte| *byte == 0 || is_replaced(byte)) {
            return None;
        }
        let read = name.split(|byte| *byte == 0).next().unwrap_or_default();
        let read = read.get(read.iter().position(|byte| *byte != b' ')?..)?;
        let (replaced, index) = match read.iter().position(|byte| *byte == b'[') {
            Some(0) => return None,
            Some(open) => read.split_at_checked(open).filter(|(_, index)| index.contains(&b']')),
            None => None,
        }
        .unwrap_or((read, &[]));
        (read.len() != name.len() || replaced.iter().any(is_replaced)).then_some(Self { replaced, index })
    }

    /// The length of the name.
    pub(crate) fn len(self) -> usize {
        self.replaced.len().saturating_add(self.index.len())
    }

    /// The bytes of the name.
    pub(crate) fn to_vec(self) -> Vec<u8> {
        let mut name = Vec::with_capacity(self.len());
        name.extend(self.replaced.iter().map(|byte| match byte {
            b' ' | b'.' | b'[' => b'_',
            other => *other,
        }));
        name.extend_from_slice(self.index);
        name
    }
}

/// Decode the first UTF-8 character of `value`, if it starts with a valid one.
fn decode_first(value: &[u8]) -> Option<(char, usize)> {
    if let Some(&byte) = value.first()
        && byte.is_ascii()
    {
        return Some((char::from(byte), 1));
    }
    for len in 1..=value.len().min(4) {
        if let Some(character) = value
            .get(..len)
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .and_then(|text| text.chars().next())
        {
            return Some((character, len));
        }
    }
    None
}

/// Decode the last UTF-8 character of `value`, if it ends with a valid one.
fn decode_last(value: &[u8]) -> Option<(char, usize)> {
    if let Some(&byte) = value.last()
        && byte.is_ascii()
    {
        return Some((char::from(byte), 1));
    }
    for len in 1..=value.len().min(4) {
        let start = value.len().saturating_sub(len);
        if let Some(character) = value
            .get(start..)
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .and_then(|text| text.chars().next())
        {
            return Some((character, len));
        }
    }
    None
}

/// Converts exactly two ASCII hexadecimal bytes to their value.
pub fn x2c(input: &[u8]) -> Option<u8> {
    if input.len() != 2 {
        return None;
    }

    let high = hex_value(*input.first()?)?;
    let low = hex_value(*input.get(1)?)?;
    Some(high * 16 + low)
}

/// `value` with its `%XX` escapes decoded, and whether it held an invalid one, which is
/// kept as written.
pub(crate) fn percent_decode_lenient(value: &[u8]) -> (Vec<u8>, bool) {
    let mut decoded = Vec::with_capacity(value.len());
    let mut invalid = false;
    let mut i = 0;
    while let Some(&byte) = value.get(i) {
        let escaped = (byte == b'%')
            .then(|| {
                i.checked_add(1)
                    .and_then(|start| value.get(start..start.checked_add(2)?))
            })
            .flatten()
            // Only ASCII hex digits, as Go's `fromHex` accepts: `u8::from_str_radix`
            // would also take the leading `+` of `%+1`.
            .and_then(x2c);
        if let Some(escaped) = escaped {
            decoded.push(escaped);
            i += 3;
        } else {
            invalid |= byte == b'%';
            decoded.push(byte);
            i += 1;
        }
    }
    (decoded, invalid)
}

/// Converts one ASCII hexadecimal byte to its value.
fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Quote a string using Go's `strconv.Quote` conventions.
pub(crate) fn go_quote(text: &str) -> String {
    let mut quoted = String::with_capacity(text.len() + 2);
    quoted.push('"');
    for character in text.chars() {
        push_go_quoted(&mut quoted, character);
    }
    quoted.push('"');
    quoted
}

/// Quote `bytes` as Go's `%q` quotes a string: valid UTF-8 text is escaped like
/// [`go_quote`], and a byte that is not valid UTF-8 becomes `\xNN`.
pub(crate) fn go_quote_bytes(bytes: &[u8]) -> String {
    let mut quoted = String::with_capacity(bytes.len() + 2);
    quoted.push('"');
    let mut rest = bytes;
    loop {
        match std::str::from_utf8(rest) {
            Ok(text) => {
                for character in text.chars() {
                    push_go_quoted(&mut quoted, character);
                }
                break;
            },
            Err(error) => {
                let valid = error.valid_up_to();
                if let Ok(text) = std::str::from_utf8(rest.get(..valid).unwrap_or_default()) {
                    for character in text.chars() {
                        push_go_quoted(&mut quoted, character);
                    }
                }
                let invalid = error.error_len().unwrap_or_else(|| rest.len().saturating_sub(valid));
                let end = valid.saturating_add(invalid);
                for byte in rest.get(valid..end).unwrap_or_default() {
                    write!(quoted, "\\x{byte:02x}").unwrap_or(());
                }
                rest = rest.get(end..).unwrap_or_default();
            },
        }
    }
    quoted.push('"');
    quoted
}

/// Append `character` to `quoted` as Go's `strconv.Quote` escapes it.
pub(crate) fn push_go_quoted(quoted: &mut String, character: char) {
    match character {
        '"' => quoted.push_str("\\\""),
        '\\' => quoted.push_str("\\\\"),
        '\u{07}' => quoted.push_str("\\a"),
        '\u{08}' => quoted.push_str("\\b"),
        '\u{0c}' => quoted.push_str("\\f"),
        '\n' => quoted.push_str("\\n"),
        '\r' => quoted.push_str("\\r"),
        '\t' => quoted.push_str("\\t"),
        '\u{0b}' => quoted.push_str("\\v"),
        character if (character as u32) < 0x20 || character as u32 == 0x7F => {
            write!(quoted, "\\x{:02x}", character as u32).unwrap_or(());
        },
        character if character.is_control() || matches!(character, '\u{2028}' | '\u{2029}') => {
            write!(quoted, "\\u{:04x}", character as u32).unwrap_or(());
        },
        character => quoted.push(character),
    }
}

#[cfg(test)]
mod tests {
    use super::{PhpName, x2c};

    #[test]
    fn x2c_decodes_ascii_hex_pairs() {
        assert_eq!(x2c(b"00"), Some(0));
        assert_eq!(x2c(b"0a"), Some(10));
        assert_eq!(x2c(b"41"), Some(b'A'));
        assert_eq!(x2c(b"fF"), Some(255));
    }

    #[test]
    fn x2c_rejects_wrong_length_and_non_hex_bytes() {
        for input in [&b""[..], b"1", b"123", b"G1", b"\xff0"] {
            assert_eq!(x2c(input), None);
        }
    }

    #[test]
    fn a_php_name_is_the_one_go_coraza_gives() {
        for (sent, php) in [
            // Kept as sent, or dropped by PHP.
            (&b"user_id"[..], None),
            (b"", None),
            (b"user[id]", None),
            (b"a[b.c]", None),
            (b"a]", None),
            (b"\xff", None),
            (b"[id]", None),
            (b" [id]", None),
            (b"[", None),
            (b"  ", None),
            (b"\0x", None),
            (b" \0x", None),
            (b"user.id", Some(&b"user_id"[..])),
            (b"user id", Some(b"user_id")),
            (b"  user.id", Some(b"user_id")),
            (b" user_id", Some(b"user_id")),
            (b".", Some(b"_")),
            (b"user[id", Some(b"user_id")),
            (b"a[b.c", Some(b"a_b_c")),
            (b"a]b[c", Some(b"a]b_c")),
            (b"a.b[c.d]", Some(b"a_b[c.d]")),
            (b"a.b[c.d]e.f", Some(b"a_b[c.d]e.f")),
            (b"id\0x", Some(b"id")),
            (b"a[b\0]", Some(b"a_b")),
            (b"a.\xff[", Some(b"a_\xff_")),
        ] {
            assert_eq!(PhpName::of(sent).map(PhpName::to_vec).as_deref(), php, "{sent:?}");
        }
    }
}
