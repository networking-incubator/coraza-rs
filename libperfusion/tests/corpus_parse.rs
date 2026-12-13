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

//! Smoke tests for the corpus file parser.
#![expect(clippy::tests_outside_test_module, reason = "integration test binary")]
#![expect(clippy::unwrap_used, reason = "tests")]
#![expect(clippy::print_stderr, reason = "baseline pass/fail reporting")]

mod common;

#[path = "common/reviewed.rs"]
mod reviewed;

use std::{fs, path::Path};

use common::{
    corpus::{DriverKind, ParseError, parse_corpus_file, parse_corpus_str},
    drivers::{
        actual_folding_output, actual_html5_output, actual_sqli_output, actual_tokens_output, actual_xss_output,
        run_baseline,
    },
};
use libperfusion::sqli;

#[test]
fn go_line_handling_trims_markers_and_crlf_but_keeps_standalone_cr() {
    let contents =
        "--TEST--\r\ndesc\r\n \t--INPUT-- \t\r\nfirst  \r\nsecond\t\rcontinued\n \n--EXPECTED--\r\nvalue\r\n";
    let case = parse_corpus_str("test-sqli-space", contents).unwrap();
    assert_eq!(case.input, "first  \nsecond\t\rcontinued");
}

#[test]
fn parse_minimal_fixture() {
    let contents = "\
--TEST--
desc
--INPUT--
SELECT 1
--EXPECTED--
E SELECT
";
    let case = parse_corpus_str("test-x", contents).unwrap();
    assert_eq!(case.name, "test-x");
    assert_eq!(case.description, "desc");
    assert_eq!(case.input, "SELECT 1");
    assert_eq!(case.expected, "E SELECT");
}

#[test]
fn parse_empty_expected_ok() {
    let contents = "\
--TEST--
sqli
--INPUT--
foo
--EXPECTED--
";
    let case = parse_corpus_str("test-sqli-001", contents).unwrap();
    assert_eq!(case.input, "foo");
    assert_eq!(case.expected, "");
}

#[test]
fn parse_missing_input_errors() {
    let contents = "\
--TEST--
only test
--EXPECTED--
1
";
    assert!(matches!(
        parse_corpus_str("bad", contents),
        Err(ParseError::MissingSection { .. })
    ));
}

#[test]
fn all_corpus_files_parse_and_have_a_driver_kind() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus");
    let mut count = 0_usize;
    for entry in fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !(name.starts_with("test-") && name.ends_with(".txt")) {
            continue;
        }
        let case = parse_corpus_file(&path);
        assert!(case.is_ok(), "failed to parse {}: {case:?}", path.display());
        let case = case.unwrap();
        assert!(
            DriverKind::from_name(&case.name).is_some(),
            "no DriverKind for {}",
            case.name
        );
        count += 1;
    }
    assert!(count > 0, "no corpus fixtures found");
}

#[test]
fn driver_kind_from_name_examples() {
    assert_eq!(DriverKind::from_name("test-sqli-001"), Some(DriverKind::Sqli));
    assert_eq!(DriverKind::from_name("test-sqli-1e-001"), Some(DriverKind::Sqli));
    assert_eq!(DriverKind::from_name("test-folding-001"), Some(DriverKind::Folding));
    assert_eq!(DriverKind::from_name("test-tokens-words-002"), Some(DriverKind::Tokens));
    assert_eq!(DriverKind::from_name("test-html5-012"), Some(DriverKind::Html5));
    assert_eq!(DriverKind::from_name("test-xss-001"), Some(DriverKind::Xss));
    assert_eq!(DriverKind::from_name("README"), None);
}

#[test]
fn folding_corpus_baseline() {
    let (passed, failed) = run_baseline(DriverKind::Folding, actual_folding_output);
    eprintln!("folding baseline: {passed} passed, {failed} failed");
    assert!(passed + failed > 0, "no folding fixtures found");
    assert_eq!(failed, 0);
}

#[test]
fn html5_corpus_baseline() {
    let (passed, failed) = run_baseline(DriverKind::Html5, actual_html5_output);
    eprintln!("html5 baseline: {passed} passed, {failed} failed");
    assert!(passed + failed > 0, "no HTML5 fixtures found");
    assert_eq!(failed, 0);
}

#[test]
fn sqli_corpus_baseline() {
    // Fixture verdicts are Go's; a reviewed `go`/`direct` row is a deliberate deviation.
    let reviewed_rows = reviewed::rows("go", "direct");
    let mut reviewed_ids = Vec::new();
    let mut count = 0_usize;
    for line in include_str!("parity/sqli_oracle.tsv")
        .lines()
        .filter(|line| !line.starts_with('#'))
    {
        let fields: Vec<&str> = line.split('\t').collect();
        assert_eq!(fields.len(), 4, "malformed SQL oracle row: {line:?}");
        let filename = fields.first().copied().unwrap();
        let expected_detected = fields.get(2).copied();
        assert!(
            matches!(expected_detected, Some("0" | "1")),
            "invalid SQL oracle boolean for {filename}: {expected_detected:?}"
        );
        let expected_detected = expected_detected == Some("1");
        let expected_fingerprint_hex = fields.get(3).copied().unwrap();
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/corpus")
            .join(filename);
        let case = parse_corpus_file(&path);
        assert!(case.is_ok(), "failed to parse {filename}: {case:?}");
        let case = case.unwrap();
        assert_eq!(DriverKind::from_name(&case.name), Some(DriverKind::Sqli));
        assert_eq!(
            hex_encode(case.expected.as_bytes()),
            expected_fingerprint_hex,
            "fixture fingerprint disagrees with independent Go output for {filename}"
        );

        let actual = sqli(case.input.as_bytes());
        count += 1;
        if reviewed_rows.iter().any(|row| {
            row.id == case.name
                && row.matches(
                    case.input.as_bytes(),
                    &format!("sqli:{}", u8::from(expected_detected)),
                    &format!("sqli:{}", u8::from(actual.is_some())),
                )
        }) {
            reviewed_ids.push(case.name);
            continue;
        }
        assert_eq!(
            actual.is_some(),
            expected_detected,
            "SQL boolean mismatch for {filename}: input={:?}",
            case.input
        );
        assert_eq!(
            actual_sqli_output(&case.input),
            case.expected,
            "SQL fingerprint mismatch for {filename}: input={:?}",
            case.input
        );
    }
    assert!(count > 0, "no SQL oracle fixtures found");
    let mut expected_ids: Vec<&str> = reviewed_rows
        .iter()
        .map(|row| row.id)
        .filter(|id| id.starts_with("test-sqli-"))
        .collect();
    expected_ids.sort_unstable();
    reviewed_ids.sort_unstable();
    assert_eq!(reviewed_ids, expected_ids, "reviewed SQL fixture deviations changed");
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(char::from(HEX.get(usize::from(byte >> 4)).copied().unwrap_or_default()));
        encoded.push(char::from(
            HEX.get(usize::from(byte & 0x0F)).copied().unwrap_or_default(),
        ));
    }
    encoded
}

#[test]
fn xss_corpus_baseline() {
    let (passed, failed) = run_baseline(DriverKind::Xss, actual_xss_output);
    eprintln!("xss baseline: {passed} passed, {failed} failed");
    assert!(passed + failed > 0, "no XSS fixtures found");
    assert_eq!(failed, 0);
}

#[test]
fn tokens_corpus_baseline() {
    let (passed, failed) = run_baseline(DriverKind::Tokens, actual_tokens_output);
    eprintln!("tokens baseline: {passed} passed, {failed} failed");
    assert!(passed + failed > 0, "no tokens fixtures found");
    assert_eq!(failed, 0);
}
