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

//! Validation and utility operators for encoding and byte ranges.

use crate::{
    operators::{Operator, Outputs},
    transaction::Transaction,
};

/// Unconditional match operator.
///
/// Forces the rule to always return true, unconditionally matching and firing all associated actions.
#[derive(Debug, Clone, Copy)]
pub struct UnconditionalMatch;

impl Operator for UnconditionalMatch {
    fn evaluate(&self, _tx: &Transaction, _input: &[u8], _out: &mut Outputs) -> bool {
        true
    }
}

/// Creates a new `unconditionalMatch` operator.
pub(crate) fn unconditional_match() -> UnconditionalMatch {
    UnconditionalMatch
}

/// No match operator.
///
/// Forces the rule to always return false, effectively disabling rule matching unconditionally.
#[derive(Debug, Clone, Copy)]
pub struct NoMatch;

impl Operator for NoMatch {
    fn evaluate(&self, _tx: &Transaction, _input: &[u8], _out: &mut Outputs) -> bool {
        false
    }
}

/// Creates a new `noMatch` operator.
pub(crate) fn no_match() -> NoMatch {
    NoMatch
}

/// Byte range validation operator.
///
/// Validates that the byte values used in input fall into the specified range(s).
/// Returns true (violation) if any byte is found outside the allowed ranges.
#[derive(Debug, Clone)]
pub struct ValidateByteRange {
    /// Bitmap of valid bytes (256 possible byte values).
    valid_bytes: Box<[bool; 256]>,
    /// The argument was empty, which Go's factory turns into `unconditionalMatch`.
    unconditional: bool,
}

impl ValidateByteRange {
    /// Creates a new `ValidateByteRange` operator from a comma-separated list of bytes/ranges.
    ///
    /// The list holds single bytes and `start-end` ranges, such as `10,13,32-126`. An empty list matches every
    /// input, as Go's `newValidateByteRange` returns `unconditionalMatch` for it.
    ///
    /// # Errors
    ///
    /// Returns an error if a byte value or range endpoint is outside 0 to 255.
    pub fn new(ranges: &str) -> Result<Self, String> {
        if ranges.is_empty() {
            return Ok(ValidateByteRange {
                valid_bytes: Box::new([false; 256]),
                unconditional: true,
            });
        }

        let mut valid_bytes = [false; 256];

        for range_spec in ranges.split(',') {
            let range_spec = range_spec.trim();
            if range_spec.is_empty() {
                continue;
            }

            if let Some((start_str, end_str)) = range_spec.split_once('-') {
                let start = start_str
                    .trim()
                    .parse::<u8>()
                    .map_err(|error| format!("invalid byte value {start_str:?}: {error}"))?;
                let end = end_str
                    .trim()
                    .parse::<u8>()
                    .map_err(|error| format!("invalid byte value {end_str:?}: {error}"))?;
                if start > end {
                    return Err(format!("invalid byte range {range_spec:?}: start exceeds end"));
                }

                for byte_val in start..=end {
                    if let Some(allowed) = valid_bytes.get_mut(usize::from(byte_val)) {
                        *allowed = true;
                    }
                }
            } else {
                let byte_val = range_spec
                    .parse::<u8>()
                    .map_err(|error| format!("invalid byte value {range_spec:?}: {error}"))?;
                if let Some(allowed) = valid_bytes.get_mut(usize::from(byte_val)) {
                    *allowed = true;
                }
            }
        }

        Ok(ValidateByteRange {
            valid_bytes: Box::new(valid_bytes),
            unconditional: false,
        })
    }
}

impl Operator for ValidateByteRange {
    fn evaluate(&self, _tx: &Transaction, input: &[u8], _out: &mut Outputs) -> bool {
        if self.unconditional {
            return true;
        }
        if input.is_empty() {
            return false;
        }

        for &byte in input {
            if self.valid_bytes.get(usize::from(byte)).is_none_or(|allowed| !allowed) {
                return true;
            }
        }

        false
    }
}

/// Creates a new `validateByteRange` operator.
///
/// # Errors
///
/// Returns an error if a byte value or range endpoint is outside 0 to 255.
pub(crate) fn validate_byte_range(ranges: &str) -> Result<ValidateByteRange, String> {
    ValidateByteRange::new(ranges)
}

/// URL encoding validation operator.
///
/// Validates URL-encoded characters in the input string. Checks that percent-encoding
/// follows proper format (%XX where X is a hexadecimal digit). Returns true if invalid
/// encoding is detected (non-hex characters or incomplete sequences).
#[derive(Debug, Clone, Copy)]
pub struct ValidateUrlEncoding;

impl Operator for ValidateUrlEncoding {
    fn evaluate(&self, _tx: &Transaction, input: &[u8], _out: &mut Outputs) -> bool {
        if input.is_empty() {
            return false;
        }

        let mut i = 0;

        while let Some(&byte) = input.get(i) {
            if byte == b'%' {
                let end = i.saturating_add(3);
                let Some([_, high, low]) = input.get(i..end) else {
                    return true;
                };
                if !high.is_ascii_hexdigit() || !low.is_ascii_hexdigit() {
                    return true;
                }

                i = end;
            } else {
                i += 1;
            }
        }

        false
    }
}

/// Creates a new `validateUrlEncoding` operator.
pub(crate) fn validate_url_encoding() -> ValidateUrlEncoding {
    ValidateUrlEncoding
}

/// UTF-8 encoding validation operator.
///
/// Checks whether the input is a valid UTF-8 encoded string. Detects encoding issues,
/// malformed sequences, and overlong encodings.
#[derive(Debug, Clone, Copy)]
pub struct ValidateUtf8Encoding;

impl Operator for ValidateUtf8Encoding {
    fn evaluate(&self, _tx: &Transaction, input: &[u8], _out: &mut Outputs) -> bool {
        // As in Go Coraza, a match is a value that isn't UTF-8
        std::str::from_utf8(input).is_err()
    }
}

/// Creates a new `validateUtf8Encoding` operator.
pub(crate) fn validate_utf8_encoding() -> ValidateUtf8Encoding {
    ValidateUtf8Encoding
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "operator tests use fixed valid parameters")]
mod tests {
    use super::{
        Operator as _, Outputs, no_match, unconditional_match, validate_byte_range, validate_url_encoding,
        validate_utf8_encoding,
    };
    use crate::transaction::Transaction;

    #[test]
    fn unconditional_and_no_match_operators() {
        let tx = Transaction::new("operator-test");
        assert!(unconditional_match().evaluate(&tx, b"", &mut Outputs::default()));
        assert!(!no_match().evaluate(&tx, b"value", &mut Outputs::default()));
    }

    #[test]
    fn validates_byte_ranges_and_url_encoding() {
        let tx = Transaction::new("operator-test");
        let bytes = validate_byte_range("32-126").unwrap();
        assert!(!bytes.evaluate(&tx, b"printable", &mut Outputs::default()));
        assert!(bytes.evaluate(&tx, b"bad\x00byte", &mut Outputs::default()));
        assert_eq!(
            validate_byte_range("126-32").err().as_deref(),
            Some("invalid byte range \"126-32\": start exceeds end")
        );

        let url = validate_url_encoding();
        assert!(!url.evaluate(&tx, b"/path%20name", &mut Outputs::default()));
        assert!(url.evaluate(&tx, b"/path%2G", &mut Outputs::default()));

        // Go's factory substitutes unconditionalMatch for an empty argument.
        let empty = validate_byte_range("").unwrap();
        assert!(empty.evaluate(&tx, b"TestCase", &mut Outputs::default()));
        assert!(empty.evaluate(&tx, b"", &mut Outputs::default()));
    }

    #[test]
    fn validates_utf8() {
        let tx = Transaction::new("operator-test");
        let utf8 = validate_utf8_encoding();
        assert!(!utf8.evaluate(&tx, b"valid", &mut Outputs::default()));
        assert!(utf8.evaluate(&tx, b"\xff", &mut Outputs::default()));
    }
}
