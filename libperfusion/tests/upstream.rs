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
//! libinjection's own test suite, run against the port.
//! The expected-output files of upstream's `tests/` are checked the way
//! `src/testdriver.c` checks them, and the sample files of `data/` the way
//! `src/reader.c` does. Both are read from the checkout `LIBINJECTION_DIR`
//! points at.

#![expect(
    clippy::tests_outside_test_module,
    reason = "Cargo integration test targets consist of tests."
)]

#[path = "upstream_common.rs"]
mod common;

#[path = "common/reviewed.rs"]
mod reviewed;

use common::Case;
use libperfusion::{
    Dialect, HtmlContext as Context, HtmlTokenKind as TokenKind, HtmlTokenizer as Tokenizer, Quote, SqlState, SqlToken,
    SqlTokenType as TokenType, SqlTokenizer as Lexer,
};

/// Runs every `tests/<prefix>*.txt` through `actual` and compares the
/// output with the file's expectation.
fn run_cases(prefix: &str, actual: impl Fn(&[u8]) -> Vec<u8>) {
    let cases = common::cases(prefix);
    let failures: Vec<String> = cases
        .iter()
        .filter_map(|Case { name, input, expected }| {
            let got = actual(input);
            let got = common::rtrim(&got);
            (got != expected).then(|| {
                format!(
                    "{name}\n  input:    {}\n  expected: {}\n  got:      {}",
                    input.escape_ascii(),
                    expected.escape_ascii(),
                    got.escape_ascii()
                )
            })
        })
        .collect();
    assert!(
        failures.is_empty(),
        "{} of {} {prefix}* cases failed:\n{}",
        failures.len(),
        cases.len(),
        failures.join("\n")
    );
}

/// `print_token` in `testdriver.c`. Values go through `%s` there, so they
/// stop at the first NUL.
fn print_token(out: &mut Vec<u8>, token: &SqlToken) {
    out.extend([token.kind().as_byte(), b' ']);
    match token.kind() {
        TokenType::String | TokenType::Variable => {
            if token.kind() == TokenType::Variable {
                out.extend(std::iter::repeat_n(b'@', usize::from(token.variable_count().min(2))));
            }
            if let Some(open) = token.string_open() {
                out.push(open);
            }
            out.extend_from_slice(token.c_value());
            if let Some(close) = token.string_close() {
                out.push(close);
            }
        },
        _ => out.extend_from_slice(token.c_value()),
    }
    out.push(b'\n');
}

#[test]
#[ignore = "upstream corpus comparison; requires upstream test files via LIBINJECTION_DIR"]
fn sqli_tokens() {
    run_cases("test-tokens-", |input| {
        let mut out = Vec::new();
        for token in Lexer::new(input, Quote::None, Dialect::Ansi) {
            print_token(&mut out, &token);
        }
        out
    });
}

#[test]
#[ignore = "upstream corpus comparison; requires upstream test files via LIBINJECTION_DIR"]
fn sqli_folding() {
    run_cases("test-folding-", |input| {
        let mut state = SqlState::new(input);
        let tokens = state.fold(Quote::None, Dialect::Ansi);
        let mut out = Vec::new();
        for token in tokens {
            print_token(&mut out, &token);
        }
        out
    });
}

#[test]
#[ignore = "upstream corpus comparison; requires upstream test files via LIBINJECTION_DIR"]
fn sqli_detection() {
    // An upstream miss that libperfusion flags on purpose is a reviewed
    // `c`/`direct` row: its exact bytes report the miss upstream expects, and
    // every such `test-sqli-` row must be met.
    let rows: Vec<_> = reviewed::rows("c", "direct")
        .into_iter()
        .filter(|row| row.id.starts_with("test-sqli-"))
        .collect();
    // A set, not a count: fixtures can repeat an input, so a duplicate must
    // not stand in for a reviewed row that was never observed.
    let met = std::cell::RefCell::new(std::collections::BTreeSet::new());
    run_cases("test-sqli-", |input| {
        let fingerprint = libperfusion::sqli(input);
        if fingerprint.is_some()
            && let Some(row) = rows.iter().find(|row| row.matches(input, "sqli:0", "sqli:1"))
        {
            met.borrow_mut().insert(row.id);
            return Vec::new();
        }
        fingerprint.map_or_else(Vec::new, |fingerprint| fingerprint.as_bytes().to_vec())
    });
    let required: std::collections::BTreeSet<_> = rows.iter().map(|row| row.id).collect();
    assert_eq!(
        met.into_inner(),
        required,
        "reviewed upstream SQL case deviations changed"
    );
}

#[test]
#[ignore = "upstream corpus comparison; requires upstream test files via LIBINJECTION_DIR"]
fn html5_tokens() {
    run_cases("test-html5-", |input| {
        let mut out = Vec::new();
        for token in Tokenizer::new(input, Context::Data) {
            let kind = match token.kind {
                TokenKind::DataText => "DATA_TEXT",
                TokenKind::TagNameOpen => "TAG_NAME_OPEN",
                TokenKind::TagNameClose => "TAG_NAME_CLOSE",
                TokenKind::TagNameSelfClose => "TAG_NAME_SELFCLOSE",
                TokenKind::TagClose => "TAG_CLOSE",
                TokenKind::AttrName => "ATTR_NAME",
                TokenKind::AttrValue => "ATTR_VALUE",
                TokenKind::TagComment => "TAG_COMMENT",
                TokenKind::Doctype => "DOCTYPE",
            };
            // The text goes through `%s`, so it stops at the first NUL.
            let text = token.text.split(|&b| b == 0).next().unwrap_or_default();
            out.extend_from_slice(format!("{kind},{},", token.text.len()).as_bytes());
            out.extend_from_slice(text);
            out.push(b'\n');
        }
        out
    });
}

/// Counts the samples of `data/<prefix>*.txt` that `detect` flags, and
/// those it does not.
fn count_samples(prefix: &str, detect: impl Fn(&[u8]) -> bool) -> (usize, usize) {
    let samples = common::sample_lines(prefix);
    let flagged = samples.iter().filter(|line| detect(&common::url_decode(line))).count();
    (flagged, samples.len() - flagged)
}

// The SQLi detection count matches upstream at 1b9f5f0. The false-positive
// and XSS counts do not, because the local table and whitelist changes are
// deliberate deviations; every differing sample is listed in the parity
// ledger, `tests/parity/mismatch-ledger.md`.

#[test]
#[ignore = "upstream sample comparison; requires upstream data files via LIBINJECTION_DIR"]
fn sqli_samples() {
    let (flagged, missed) = count_samples("sqli-", |s| libperfusion::sqli(s).is_some());
    assert_eq!((flagged, missed), (85_785, 17));
}

#[test]
#[ignore = "upstream sample comparison; requires upstream data files via LIBINJECTION_DIR"]
fn sqli_false_positive_samples() {
    // Upstream flags 21 of these 423 and passes 402. The narrowed `#`
    // comment whitelist adds four: `7" #2 CIRCULAR NEEDLE`, `"#2 MOM"`,
    // `BAMBOO CHARCOAL SOAP 1 '#`, and `FOO BAR'# BLAH` all have the exact
    // quote-then-hash token shape of the `admin'#` authentication bypass,
    // so no rule separates them. Short numeric booleans add seven: the `1&n`
    // row flags `40 AND FAB`, `7 AND HALF`, `10.00 AND UNDER`, `10 OR LESS`
    // and `9/PLUGS AND TUNNELS`, and no longer sparing `1&1` at three tokens
    // flags `00 AND 3` and `1950 or 1960`; tokens cannot tell them from
    // `0 or 2`. The costs are recorded in the parity ledger.
    let (flagged, passed) = count_samples("false_", |s| libperfusion::sqli(s).is_some());
    assert_eq!((flagged, passed), (32, 391));
}

#[test]
#[ignore = "upstream sample comparison; requires upstream data files via LIBINJECTION_DIR"]
fn xss_samples() {
    // Upstream C flags 81,400 of these 81,420 and the pinned Go main flags
    // 81,391. The pinned C revision carries the 0xFF h5_skip_white fix, so
    // the three data/xss-github-92.txt samples are flagged by every
    // implementation. The local `MATH` tag row closes four of the nine
    // C-only detections -- the `<math><a xlink:href=...>` samples listed in
    // the parity ledger -- so libperfusion flags 81,395.
    let (flagged, missed) = count_samples("xss", libperfusion::xss);
    assert_eq!((flagged, missed), (81_395, 25));
}

/// The checks of `src/test_error_handling.c` that carry over: the port has
/// no error result to return, so what is left is not panicking. The file's
/// normal-input checks are the crate-level doctest.
#[test]
fn edge_cases() {
    assert!(libperfusion::sqli(b"").is_none());
    assert!(libperfusion::sqli(&vec![b'A'; 99_999]).is_none());
    assert!(libperfusion::sqli(b"\0\0\0\0").is_none());

    for pattern in [
        "'''''''''''",
        "\\\\\\\\\\\\\\\\",
        "////////",
        "{{{{{{{{",
        "}}}}}}}}",
        "[[[[[[[[",
        "]]]]]]]]",
        "<<<<<<<<",
        ">>>>>>>>",
    ] {
        std::hint::black_box(libperfusion::sqli(pattern.as_bytes()));
        std::hint::black_box(libperfusion::xss(pattern.as_bytes()));
    }

    assert_eq!(Tokenizer::new(b"<div<div>", Context::Data).count(), 2);
    let nested = b"<div>".repeat(1000);
    assert_eq!(Tokenizer::new(&nested, Context::Data).count(), 2000);
}

#[test]
fn driver_cleanup_is_isolated() -> std::io::Result<()> {
    let first = common::Driver::reserve("collision")?;
    let second = common::Driver::reserve("collision")?;
    std::fs::write(first.executable(), b"first")?;
    std::fs::write(second.executable(), b"second")?;
    let mut directory = first.executable();
    assert!(directory.pop());
    std::fs::write(directory.join("driver.gcno"), b"coverage")?;
    drop(first);
    assert!(!directory.try_exists()?);
    assert_eq!(std::fs::read(second.executable())?, b"second");
    Ok(())
}
