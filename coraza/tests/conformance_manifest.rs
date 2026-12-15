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

//! Drift checks for the conformance manifest, difference ledger and corpus schema.
//!
//! `cargo xtask conformance-check`, which `make test` runs first, regenerates the manifest from source and validates
//! the ledger format and the example case. This file keeps what that task does not check: the pinned Go commit, the
//! variable states, the Go reference of an `unavailable` entry, the reviewed ledger rows, the example's fixture hash
//! and the corpus schema shape.
#![expect(clippy::tests_outside_test_module, reason = "integration test binary")]
#![expect(clippy::unwrap_used, reason = "conformance fixtures are trusted")]

use std::{collections::BTreeSet, fs, path::Path};

use regex::Regex;
use serde_json::Value;

const MANIFEST: &str = include_str!("../conformance/capability-manifest.json");
const LEDGER: &str = include_str!("../conformance/difference-ledger.md");
const SCHEMA: &str = include_str!("../conformance/corpus-schema.json");
const EXAMPLE: &str = include_str!("../conformance/example-case.json");
const TRANSACTION_VARIABLES_SOURCE: &str = include_str!("../src/transaction/variables.rs");
const VARIABLES_SOURCE: &str = include_str!("../src/types/variables.rs");

const GO_COMMIT: &str = "d9cc9befc2721fd217ce1660a0e91aca1157221d";
const EXAMPLE_FIXTURE_SHA: &str = "7dfaa62fe41c266f931e9d05fb8cefd7ecba57c929b11f02af0ef8737fc93c04";
const REVIEWED_LEDGER: [(&str, &str); 19] = [
    (
        "sql-nul-after-hex-prefix",
        "ada05d3c4ccbcb21de99ab1609081812dbe7a37e76a516595d44af97cb6ed02e",
    ),
    (
        "sql-nul-after-hex-prefix-hash",
        "74c8cdb374f247b42999a58680292f04fab7bd6e0da6c2d2bf88de41fc2b8f4b",
    ),
    (
        "xss-soaj1664ashar-pastebin-u6FY1xDA.txt:78",
        "86ec68034c98e8a26e01f68db4c2051938b1b38131344c4876d0ad805cd92227",
    ),
    (
        "xss-soaj1664ashar-pastebin-u6FY1xDA.txt:102",
        "9624e59812bd58fedf68d5e0639fc2a966224641bd3b54bed91700ecaeb7dce5",
    ),
    (
        "xss-xenotix.txt:693",
        "779a6aca1d223eb0a63f0362a44841e48b43bbf505679119dcd3cb07b5c2c8f3",
    ),
    (
        "xss-xenotix.txt:694",
        "55841cd4d4f4ad2d2a678fcc29a7a78534eb3ae4a0a9916a8fa22a30673b5194",
    ),
    (
        "xss-nul-unquoted-value-boundary",
        "705b7a0091fb18e44c6683300e022e8b9c5da00e7617875046b4d7d7da04a771",
    ),
    (
        "raw-0265",
        "8ceda65b55dbd3d4557ea3eef1d140660fb28d983b86b9ce8aa3111aecb3205a",
    ),
    (
        "raw-0043",
        "1cdd835eb77c2bd1acb9003388a4c91e9b294fd01a2fed1b7701b1381f84701a",
    ),
    (
        "raw-0060",
        "f39efb68b9bee584cd30dcf85698b40f92cd709d48dec013d0ab919ca7f412c6",
    ),
    (
        "raw-0075",
        "35d086a03bd3f4508cb19796b772c6faadd39d3aa1e1969ddf130f9ab7a2e06d",
    ),
    (
        "raw-0185",
        "6604812e380cd8d60ac1ba1aa625a046a5bef04607db400cbf0b309c339d0659",
    ),
    (
        "raw-0197",
        "149a459ddfe6a630af91d971882e832a8c67552820cb82b3dc92a57ba9bd3e9c",
    ),
    (
        "raw-0227",
        "dc7bb8a43bc5b39a14663709e677b83f978ba3c54c1425552de5e83e207cbf81",
    ),
    (
        "raw-0292",
        "245ac590dddc9898908c6d974085e33488a08219c48957278145049618d69b38",
    ),
    (
        "raw-0365",
        "58c14b7bcbc569d32c0a70b54939c2c97aa53d4cfd68e17f7e933d515bf87527",
    ),
    (
        "raw-0373",
        "e27f2dcab16bfa5874e2ef0fc3d7702d363446029fdcab9a6d2c64bc8526d373",
    ),
    (
        "request-xml-root-selector",
        "f707b8592127823f559f353e1bed7900ec284294e55b9a1e56d47d6eececcad5",
    ),
    (
        "xml-lowercase-selector",
        "f707b8592127823f559f353e1bed7900ec284294e55b9a1e56d47d6eececcad5",
    ),
];

fn parse_json(name: &str, source: &str) -> Value {
    let parsed = serde_json::from_str(source);
    assert!(parsed.is_ok(), "{name} is not valid JSON: {parsed:?}");
    parsed.unwrap()
}

fn variable_variants() -> Vec<(String, String)> {
    let pattern = Regex::new(r#"\(\s*RuleVariable::(\w+),\s*"([A-Z0-9_]+)"\s*,?\s*\)"#).unwrap();
    pattern
        .captures_iter(VARIABLES_SOURCE)
        .map(|capture| {
            (
                capture.get(1).unwrap().as_str().to_owned(),
                capture.get(2).unwrap().as_str().to_owned(),
            )
        })
        .collect()
}

fn stored_variants() -> BTreeSet<String> {
    let start = TRANSACTION_VARIABLES_SOURCE
        .find("macro_rules! variable_storage")
        .unwrap();
    let end = TRANSACTION_VARIABLES_SOURCE.find("#[derive(Clone, Copy)]").unwrap();
    let body = TRANSACTION_VARIABLES_SOURCE.get(start..end).unwrap();
    let pattern = Regex::new(r"RuleVariable::(\w+)").unwrap();
    pattern
        .captures_iter(body)
        .map(|capture| capture.get(1).unwrap().as_str().to_owned())
        .collect()
}

fn manifest_group<'a>(manifest: &'a Value, group: &str) -> &'a Vec<Value> {
    let entries = manifest
        .get("capability_groups")
        .and_then(|groups| groups.get(group))
        .and_then(Value::as_array);
    assert!(entries.is_some(), "manifest group {group} must be an array");
    entries.unwrap()
}

fn manifest_entry<'a>(manifest: &'a Value, group: &str, name: &str) -> &'a Value {
    let entry = manifest_group(manifest, group).iter().find(|entry| {
        entry.get("names").and_then(Value::as_array).is_some_and(|names| {
            names
                .iter()
                .any(|candidate| candidate.as_str().is_some_and(|value| value.eq_ignore_ascii_case(name)))
        })
    });
    assert!(entry.is_some(), "manifest has no {group} entry for {name}");
    entry.unwrap()
}

fn manifest_names(manifest: &Value, group: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for entry in manifest_group(manifest, group) {
        let entries = entry.get("names").and_then(Value::as_array);
        assert!(entries.is_some(), "{group} entry has no names array");
        for name in entries.unwrap() {
            let name = name.as_str();
            assert!(name.is_some(), "{group} name is not a string");
            names.insert(name.unwrap().to_ascii_lowercase());
        }
    }
    names
}

/// Every `unavailable` entry names the Go source that has the capability: the generated manifest renders a missing
/// `go_reference` as `null`, which only this check rejects.
fn check_unavailable_entries_have_a_go_reference(manifest: &Value) {
    let groups = manifest.get("capability_groups").and_then(Value::as_object).unwrap();
    for (group, entries) in groups {
        for entry in entries.as_array().unwrap() {
            if entry.get("state").and_then(Value::as_str) != Some("unavailable") {
                continue;
            }
            assert!(
                entry
                    .get("go_reference")
                    .and_then(Value::as_str)
                    .is_some_and(|value| !value.is_empty()),
                "{group} unavailable entry has no Go reference: {entry}"
            );
        }
    }
}

fn check_entries_use_the_pinned_revision(manifest: &Value, go_commit: &str) {
    let groups = manifest.get("capability_groups").and_then(Value::as_object).unwrap();
    for (group, entries) in groups {
        for entry in entries.as_array().unwrap() {
            let revision = entry.get("reference_revision").and_then(Value::as_str).unwrap();
            assert_eq!(revision, go_commit, "{group} entry has a different reference revision");
        }
    }
}

fn check_variables(manifest: &Value) {
    let stored = stored_variants();
    let variants = variable_variants();
    let manifest_variables = manifest_names(manifest, "variables");
    let source_variables = variants
        .iter()
        .map(|(_, name)| name.to_ascii_lowercase())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        manifest_variables, source_variables,
        "variable enum and manifest differ"
    );
    for (variant, name) in &variants {
        let state = manifest_entry(manifest, "variables", name)
            .get("state")
            .and_then(Value::as_str)
            .unwrap();
        if stored.contains(variant) {
            assert_eq!(state, "implemented", "stored variable {name} is not implemented");
        } else {
            assert_ne!(state, "implemented", "unstored variable {name} claims implemented");
        }
    }
}

#[test]
fn manifest_is_pinned_and_classifies_capabilities() {
    let manifest = parse_json("capability-manifest.json", MANIFEST);
    let go_commit = manifest
        .get("reference")
        .and_then(|reference| reference.get("go_coraza"))
        .and_then(|go| go.get("commit"))
        .and_then(Value::as_str)
        .unwrap();
    assert_eq!(go_commit, GO_COMMIT);
    check_unavailable_entries_have_a_go_reference(&manifest);
    check_entries_use_the_pinned_revision(&manifest, go_commit);
    check_variables(&manifest);
}

#[test]
fn geo_lookup_and_audit_writer_names_are_pinned() {
    let manifest = parse_json("capability-manifest.json", MANIFEST);
    let geo_lookup = manifest_entry(&manifest, "operators", "geoLookup");
    assert_eq!(geo_lookup.get("state").and_then(Value::as_str), Some("implemented"));
    assert!(
        geo_lookup
            .get("differences")
            .and_then(Value::as_array)
            .is_some_and(|items| items
                .iter()
                .any(|item| item.as_str() == Some("Unconditional-match stub, as in Go.")))
    );

    assert_eq!(
        manifest_names(&manifest, "audit_writers"),
        BTreeSet::from([
            "concurrent".to_owned(),
            "https".to_owned(),
            "serial".to_owned(),
            "syslog".to_owned(),
        ])
    );
}

/// The case ID and fixture hash of each row of the ledger table. `cargo xtask conformance-check` validates the rest of
/// the row.
fn ledger_rows() -> Vec<(String, String)> {
    let mut rows = Vec::new();
    let mut in_table = false;
    for line in LEDGER.lines() {
        if line.starts_with("| Case ID | Fixture SHA-256 | Expected Go | Expected Rust | Reason |") {
            in_table = true;
            continue;
        }
        if !in_table {
            continue;
        }
        if !line.starts_with('|') {
            break;
        }
        let cells = line.trim_matches('|').split('|').map(str::trim).collect::<Vec<_>>();
        let [case_id, hash, ..] = cells.as_slice() else {
            continue;
        };
        if case_id.starts_with("---") {
            continue;
        }
        rows.push((case_id.trim_matches('`').to_owned(), hash.trim_matches('`').to_owned()));
    }
    rows
}

#[test]
fn the_xml_selector_fixture_matches_its_ledger_hash() {
    use sha2::{Digest as _, Sha256};

    // The ledger row is only meaningful if this file still has the bytes both
    // sides were observed on, so keep the inert XML fixture on a checked path.
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/fixtures/request-xml-root-selector.xml");
    let digest = Sha256::digest(fs::read(&path).unwrap());
    let mut actual = String::with_capacity(64);
    for byte in digest {
        for shift in [4_u32, 0] {
            if let Some(digit) = char::from_digit((u32::from(byte) >> shift) & 0x0F, 16) {
                actual.push(digit);
            }
        }
    }
    assert_eq!(
        actual, "f707b8592127823f559f353e1bed7900ec284294e55b9a1e56d47d6eececcad5",
        "request-xml-root-selector.xml changed without updating the ledger"
    );
}

#[test]
fn ledger_rows_are_pinned() {
    let rows = ledger_rows();
    assert_eq!(rows.len(), REVIEWED_LEDGER.len(), "ledger row count changed");
    for (case_id, hash) in &rows {
        assert!(
            REVIEWED_LEDGER
                .iter()
                .any(|(expected_id, expected_hash)| expected_id == case_id && expected_hash == hash),
            "unreviewed ledger row {case_id} {hash}"
        );
    }
    for (case_id, hash) in REVIEWED_LEDGER {
        assert!(
            rows.iter()
                .any(|(actual_id, actual_hash)| actual_id == case_id && actual_hash == hash),
            "reviewed ledger row {case_id} {hash} is missing"
        );
    }
}

#[test]
fn reviewed_cases_are_listed_on_the_capability_they_affect() {
    let manifest = parse_json("capability-manifest.json", MANIFEST);
    let rows = ledger_rows();
    let entry = manifest_group(&manifest, "variables")
        .iter()
        .find(|entry| {
            entry
                .get("names")
                .and_then(Value::as_array)
                .is_some_and(|names| names.iter().any(|name| name.as_str() == Some("REQUEST_XML")))
        })
        .unwrap();
    let fixtures = entry.get("fixtures").and_then(Value::as_array).unwrap();

    // A reviewed case that exercises a capability has to be named on its entry, and the
    // name has to resolve to a reviewed ledger row.
    for fixture in fixtures {
        let case_id = fixture.as_str().unwrap();
        assert!(
            rows.iter().any(|(id, _)| id == case_id),
            "REQUEST_XML lists {case_id}, which is not a ledger row"
        );
    }
    for case_id in ["request-xml-root-selector", "xml-lowercase-selector"] {
        assert!(
            fixtures.iter().any(|fixture| fixture.as_str() == Some(case_id)),
            "REQUEST_XML does not name the reviewed case {case_id}"
        );
    }
}

fn check_schema_shape(schema: &Value) {
    assert_eq!(
        schema.get("$schema").and_then(Value::as_str),
        Some("https://json-schema.org/draft/2020-12/schema"),
        "corpus schema must declare draft 2020-12"
    );
    let defs = schema.get("$defs").and_then(Value::as_object).unwrap();
    for definition in [
        "bytes",
        "text",
        "reference",
        "connection",
        "request",
        "response",
        "processor",
        "phase_call",
        "expected",
    ] {
        assert!(defs.contains_key(definition), "$defs is missing {definition}");
    }
    let bytes_variants = defs
        .get("bytes")
        .and_then(|bytes| bytes.get("oneOf"))
        .and_then(Value::as_array)
        .unwrap();
    assert_eq!(
        bytes_variants.len(),
        2,
        "bytes must allow base64 or a fixture reference"
    );
    assert!(
        bytes_variants.iter().any(|variant| {
            variant
                .get("properties")
                .and_then(|props| props.get("base64"))
                .is_some()
        }),
        "bytes must allow inline base64"
    );
    assert!(
        bytes_variants.iter().any(|variant| {
            variant
                .get("properties")
                .and_then(|props| props.get("fixture"))
                .is_some()
        }),
        "bytes must allow a referenced fixture"
    );
    let expected_required = defs
        .get("expected")
        .and_then(|expected| expected.get("required"))
        .and_then(Value::as_array)
        .unwrap();
    for field in [
        "matches",
        "interruptions",
        "captures",
        "scores",
        "flags",
        "collections",
        "audit",
    ] {
        assert!(
            expected_required
                .iter()
                .any(|required| required.as_str() == Some(field)),
            "expected does not require {field}"
        );
    }
}

#[test]
fn corpus_schema_matches_example() {
    let schema = parse_json("corpus-schema.json", SCHEMA);
    check_schema_shape(&schema);

    let case = parse_json("example-case.json", EXAMPLE);
    let required = schema.get("required").and_then(Value::as_array).unwrap();
    for field in required {
        let field = field.as_str().unwrap();
        assert!(case.get(field).is_some(), "example case is missing {field}");
    }
    let case_sha = case.get("fixture_sha256").and_then(Value::as_str).unwrap();
    assert_eq!(
        case_sha, EXAMPLE_FIXTURE_SHA,
        "example fixture hash changed without review"
    );
    let request = case.get("request").unwrap();
    if let Some(body_sha) = request
        .get("body")
        .and_then(|body| body.get("sha256"))
        .and_then(Value::as_str)
    {
        assert_eq!(
            body_sha, case_sha,
            "case hash and referenced request fixture hash differ"
        );
    }
}

#[test]
fn conformance_files_are_ascii() {
    for (name, contents) in [
        ("capability-manifest.json", MANIFEST),
        ("difference-ledger.md", LEDGER),
        ("corpus-schema.json", SCHEMA),
        ("example-case.json", EXAMPLE),
    ] {
        assert!(
            contents.is_ascii(),
            "{name} contains non-ASCII prose; use printable ASCII instead"
        );
    }
}
