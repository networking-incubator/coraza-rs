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

//! SQL injection and XSS detection using libperfusion, as Coraza does with
//! libinjection-go.

use crate::{
    operators::{Operator, OperatorOutcome, Outputs},
    transaction::Transaction,
};

/// SQL injection detection operator.
///
/// Detects SQL injection attempts using libinjection's `SQLi` detection algorithm,
/// through `libperfusion::sqli_with_strict_fallback`. It uses the default table,
/// retries with the local dialect identifiers after a miss, and takes `ATTACH`,
/// `COPY`, `DETACH` and `VACUUM` only as a statement after `;`. A value that still
/// misses and holds a control byte that upstream reads on through inside a word
/// (`0x01` to `0x08`, `0x0E` to `0x1F`) is read again by the detector's lexer
/// with those bytes as blanks, inside backtick identifiers too, so
/// `1<0x01>or<0x01>1=1` and `` 1 or `if<0x01>exists`(1) `` match. The lexer does
/// this for every caller of that function, without copying the value.
/// Returns true if SQL injection patterns are detected in the input. When a match
/// is found, the SQL fingerprint (such as `s&sos`) is captured in field 0.
#[derive(Debug, Clone, Copy)]
pub struct DetectSQLi;

impl Operator for DetectSQLi {
    fn evaluate(&self, tx: &Transaction, input: &[u8], out: &mut Outputs) -> bool {
        self.evaluate_outcome(tx, input, out) == OperatorOutcome::Matched
    }

    fn evaluate_outcome(&self, _tx: &Transaction, input: &[u8], out: &mut Outputs) -> OperatorOutcome {
        let Some(fingerprint) = libperfusion::sqli_with_strict_fallback(input) else {
            return OperatorOutcome::NotMatched;
        };
        out.capture(0, fingerprint.as_bytes());
        OperatorOutcome::Matched
    }
}

/// Creates a new `detectSQLi` operator.
pub fn detect_sqli() -> DetectSQLi {
    DetectSQLi
}

/// XSS detection operator.
///
/// Detects cross-site scripting (XSS) attempts using libinjection's XSS detection
/// algorithm. Returns true if XSS patterns are detected in the input.
#[derive(Debug, Clone, Copy)]
pub struct DetectXSS;

impl Operator for DetectXSS {
    fn evaluate(&self, tx: &Transaction, input: &[u8], out: &mut Outputs) -> bool {
        self.evaluate_outcome(tx, input, out) == OperatorOutcome::Matched
    }

    fn evaluate_outcome(&self, _tx: &Transaction, input: &[u8], _out: &mut Outputs) -> OperatorOutcome {
        if libperfusion::xss_with_limit(input, input.len()) {
            OperatorOutcome::Matched
        } else {
            OperatorOutcome::NotMatched
        }
    }
}

/// Creates a new `detectXSS` operator.
pub(crate) fn detect_xss() -> DetectXSS {
    DetectXSS
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "operator tests use fixed valid inputs")]
mod tests {
    use super::{Operator as _, OperatorOutcome, Outputs, detect_sqli, detect_xss};
    use crate::transaction::Transaction;

    /// Return `payload` padded with spaces up to exactly `len` bytes.
    fn padded(payload: &[u8], len: usize) -> Vec<u8> {
        let mut value = payload.to_vec();
        value.resize(len, b' ');
        value
    }

    #[test]
    fn detects_sqli_and_captures_its_fingerprint() {
        let tx = Transaction::new("operator-test");
        let mut out = Outputs::new(true);
        assert!(detect_sqli().evaluate(&tx, b"1' OR '1'='1", &mut out));
        assert!(!out.take_captures().next().unwrap().1.is_empty());
        assert!(!detect_sqli().evaluate(&tx, b"hello", &mut Outputs::default()));
    }

    #[test]
    fn sqli_reads_control_bytes_as_blanks_after_a_miss() {
        // The detector's lexer reads them so on a second pass; the operator only calls it.
        let tx = Transaction::new("operator-test");
        for payload in [
            b"x'\x01or\x01'1'='1".as_slice(),
            b"admin'\x01or\x011=1--",
            b"1\x01or\x011=1",
            b"1;drop\x1ftable\x1fusers",
            b"1\x08or\x081=1",
            b"1\x0eor\x0e1=1",
            // After a double quote the value is read as MySQL only, where a control byte after `--` opens the
            // comment on that pass.
            b"admin\"--\x01",
            b"admin\"--\x01x",
            // A backtick identifier is looked up whole, so `if<0x01>exists` is the function only once the
            // bytes are blanks inside it.
            b"1 or `IF\x01EXISTS`(1",
            b"1 or `if\x0eexists`(1)",
            b"1 or `PROCEDURE\x1fANALYSE`(1)",
        ] {
            let mut out = Outputs::new(true);
            assert_eq!(
                detect_sqli().evaluate_outcome(&tx, payload, &mut out),
                OperatorOutcome::Matched,
                "{}",
                payload.escape_ascii()
            );
            assert!(!out.take_captures().next().unwrap().1.is_empty());
        }

        // DEL opens a MySQL comment without acting as a word separator.
        let mut out = Outputs::new(true);
        assert_eq!(
            detect_sqli().evaluate_outcome(&tx, b"admin\"--\x7f", &mut out),
            OperatorOutcome::Matched
        );
        assert_eq!(out.take_captures().next().unwrap(), (0, b"sc".to_vec()));

        // Nothing is copied, so a long value takes the same pass.
        let mut long = vec![b' '; 4096];
        long.extend_from_slice(b"1\x01or\x011=1");
        assert!(detect_sqli().evaluate(&tx, &long, &mut Outputs::default()));

        // The same payloads with spaces, or with the control bytes the detector already reads as
        // white space, were hits already and still are.
        for payload in [
            b"x' or '1'='1".as_slice(),
            b"1\tor\n1=1",
            b"1\x0bor\x0c1=1",
            b"1\ror\r1=1",
        ] {
            assert!(detect_sqli().evaluate(&tx, payload, &mut Outputs::default()));
        }
        // A control byte alone does not make a value SQL: plain text, a FIX message, delimited
        // records. `0x7F` is not read as a blank: no database is known to read it so.
        for benign in [
            b"hello\x01world".as_slice(),
            b"8=FIX.4.2\x019=65\x0135=A\x0149=SERVER\x0156=CLIENT\x0110=062\x01",
            b"name\x1fvalue\x1eother\x1fthing\x1e",
            b"\x01",
            b"1\x7for\x7f1=1",
            b"1 or `a\x01b`(1)",
            b"1 or `if\x7fexists`(1)",
            b"hello `a\x01b` world",
        ] {
            assert_eq!(
                detect_sqli().evaluate_outcome(&tx, benign, &mut Outputs::default()),
                OperatorOutcome::NotMatched,
                "{}",
                benign.escape_ascii()
            );
        }
    }

    #[test]
    fn detects_xss_in_html_input() {
        let tx = Transaction::new("operator-test");
        assert!(detect_xss().evaluate(&tx, b"<script>alert(1)</script>", &mut Outputs::default()));
        assert!(!detect_xss().evaluate(&tx, b"hello", &mut Outputs::default()));
    }

    #[test]
    fn sqli_scans_an_input_longer_than_max_input_len() {
        let tx = Transaction::new("operator-test");
        let input = padded(b"1' OR '1'='1", libperfusion::MAX_INPUT_LEN + 1);

        assert_eq!(
            detect_sqli().evaluate_outcome(&tx, &input, &mut Outputs::default()),
            OperatorOutcome::Matched
        );
    }

    #[test]
    fn xss_scans_an_input_longer_than_max_input_len() {
        let tx = Transaction::new("operator-test");
        let input = padded(b"<script>alert(1)</script>", libperfusion::MAX_INPUT_LEN + 1);

        assert_eq!(
            detect_xss().evaluate_outcome(&tx, &input, &mut Outputs::default()),
            OperatorOutcome::Matched
        );
    }
}
