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

//! Replays Go Coraza's engine test profiles against this crate.
//!
//! The fixture is generated from the Go module pinned in
//! `tests/go_profiles/exporter/go.mod`; see `tests/go_profiles/README.md`. Go builds a
//! WAF per stage; this harness compiles one per profile and reuses it across stages,
//! which is equivalent because `Waf` is immutable and every stage gets a fresh
//! transaction. Each stage mirrors the Go runner's lifecycle (`testing/engine.go`) and
//! compares matched rule IDs, the interruption, and the error-log text.

#![cfg(all(feature = "hash-transformations", not(feature = "fips")))]
#![expect(clippy::tests_outside_test_module, reason = "integration test binary")]
#![expect(
    clippy::expect_used,
    reason = "the generated fixture is trusted and stage failures are the test output"
)]
#![expect(
    clippy::print_stdout,
    reason = "the report is the artifact this harness exists to produce"
)]

use std::{
    path::Path,
    sync::{Arc, Mutex},
};

use coraza::{Waf, seclang::Parser};
use serde_json::Value;

#[path = "common/rules_dir.rs"]
mod rules_dir;

const FIXTURE: &str = include_str!("go_profiles/profiles.json");
const FIXTURE_MULTIPHASE: &str = include_str!("go_profiles/profiles-multiphase.json");
/// Files the `operators_with_files` profile loads through `@pmFromFile`/`@ipMatchFromFile`.
const DATA_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/go_profiles/data");
/// Go module release the fixture was exported from.
const FIXTURE_VERSION: &str = "v3.8.2-0.20261114225743-1cfa4f955a19";
/// Build tags of the exported profile set: the upstream default build.
const FIXTURE_BUILD_TAGS: &str = "default";
/// Profiles registered by the default build.
const FIXTURE_PROFILES: usize = 50;
/// Tests those profiles hold.
const FIXTURE_TESTS: usize = 80;
/// Stages those profiles hold.
const FIXTURE_STAGES: usize = 128;
/// Build tag of the multiphase profile set.
const FIXTURE_MULTIPHASE_BUILD_TAGS: &str = "coraza.rule.multiphase_evaluation";
/// Profiles registered by the multiphase build.
const FIXTURE_MULTIPHASE_PROFILES: usize = 55;
/// Tests those profiles hold.
const FIXTURE_MULTIPHASE_TESTS: usize = 85;
/// Stages those profiles hold.
const FIXTURE_MULTIPHASE_STAGES: usize = 134;

/// Expected identity and inventory for one exported Go build profile.
#[derive(Clone, Copy)]
struct FixtureInventory {
    build_tags: &'static str,
    profiles: usize,
    tests: usize,
    stages: usize,
}

/// One expectation the engine did not meet.
struct Mismatch {
    /// Profile from the fixture.
    profile: String,
    /// Stage label, `test title / stage index`.
    stage: String,
    /// What differed.
    detail: String,
}

/// What the cooked transaction produced for one stage.
struct Actual {
    matched: Vec<i64>,
    logs: Vec<String>,
    interruption: Option<(i64, String, i64, String)>,
}

/// Profiles this crate deliberately refuses as written: they use `SecIgnoreRuleCompilationErrors`, which is not a
/// directive here; see `conformance/difference-ledger.md`. The replay drops that line and compares the rest of their
/// behaviour with `Parser::skip_failed_directives`.
const REFUSED_PROFILES: &[&str] = &["chains_ignore_compilation_errors.yaml"];

/// A profile refused as written for `t:md5`, which is not a transformation here; see the same ledger. The replay runs
/// it with `t:sha1`, so that each of its rules keeps its assertion.
const MD5_PROFILE: &str = "transformations.yaml";
/// What the replay changes in it: the transformation, the digest of "1234" that rule 777 expects and the length of a
/// digest that rule 778 expects.
const MD5_AS_SHA1: [(&str, &str); 3] = [
    ("t:md5", "t:sha1"),
    (
        "81dc9bdb52d04dc20036dbd8313ed055",
        "7110eda4d09e062aa5e4a390b0a572ac0d2c0220",
    ),
    ("\"@eq 32\"", "\"@eq 40\""),
];

/// Profiles refused as written for `setenv`, which is not an action here; see the same ledger. The replay runs them
/// with `setvar` and `TX`, so that each of their rules keeps its assertion.
const SETENV_PROFILES: &[&str] = &["direcenvstives.yaml", "variables.yaml"];
/// What the replay changes in them: the action, the variable and the macro that reads it. `env_` keeps the names apart
/// from the `TX` names of the profile.
const SETENV_AS_SETVAR: [(&str, &str); 3] = [
    ("setenv:", "setvar:tx.env_"),
    ("ENV:", "TX:env_"),
    ("%{env.", "%{tx.env_"),
];

/// Profile, stage and detail of every mismatch the multiphase replay must give, in fixture order. Some chains run
/// only in their own phase here (a `setvar` or custom non-disruptive action before the last link, a `SecAction`
/// link, or no id); see `conformance/difference-ledger.md`.
const KNOWN_MULTIPHASE_MISMATCHES: &[(&str, &str, &str)] = &[
    // The starter's counter is added once, not once per phase, so the catch-all rule 20 denies instead of rule 11.
    (
        "chains_multiphase_2.yaml",
        "chains / stage 0",
        "triggered rule multiplicities expected at least [2, 10, 11], actual [2, 10]",
    ),
    (
        "chains_multiphase_2.yaml",
        "chains / stage 0",
        "rule 20 expected not to match, actual matched [2, 10, 20]",
    ),
    (
        "chains_multiphase_2.yaml",
        "chains / stage 0",
        "interruption (rule_id, action, status, data) expected Some((11, \"deny\", 403, \"\")), actual Some((20, \"deny\", 503, \"\"))",
    ),
    // Denied in phase 2, so the phase 1 rule 11 has run by then.
    (
        "chains_multiphase_crs_931130.yaml",
        "931130 / stage 0",
        "rule 11 expected not to match, actual matched [11, 931130]",
    ),
    // Denied in phase 2, so the phase 1 rule 11 has run by then.
    (
        "chains_multiphase_crs_933120.yaml",
        "933120 / stage 0",
        "rule 11 expected not to match, actual matched [11, 933120]",
    ),
    // A `ctl:ruleEngine` runs in its own phase, so the phase 1 rule 60 written after it has run by then.
    (
        "multiphase_ruleengine_off.yaml",
        "Off from a later-phase rule ends the inferred phase / stage 0",
        "rule 60 expected not to match, actual matched [60, 50]",
    ),
];

#[test]
fn replays_go_engine_profiles() {
    replay_go_profiles(
        FIXTURE,
        FixtureInventory {
            build_tags: FIXTURE_BUILD_TAGS,
            profiles: FIXTURE_PROFILES,
            tests: FIXTURE_TESTS,
            stages: FIXTURE_STAGES,
        },
        false,
        &[],
    );
}

#[test]
fn replays_go_engine_profiles_with_multiphase() {
    replay_go_profiles(
        FIXTURE_MULTIPHASE,
        FixtureInventory {
            build_tags: FIXTURE_MULTIPHASE_BUILD_TAGS,
            profiles: FIXTURE_MULTIPHASE_PROFILES,
            tests: FIXTURE_MULTIPHASE_TESTS,
            stages: FIXTURE_MULTIPHASE_STAGES,
        },
        true,
        KNOWN_MULTIPHASE_MISMATCHES,
    );
}

fn replay_go_profiles(fixture_data: &str, inventory: FixtureInventory, multiphase: bool, known: &[(&str, &str, &str)]) {
    let document: Value = serde_json::from_str(fixture_data).expect("fixture is JSON");
    let profiles = fixture(&document, inventory);

    let mut mismatches = Vec::new();
    let mut parse_failures: Vec<(String, String)> = Vec::new();
    let mut stages = 0_usize;
    let mut passed_stages = 0_usize;
    let mut passed_profiles = 0_usize;

    for profile in profiles {
        let name = text(profile, "name").to_owned();
        // Go only warns about the quote this profile leaves open in its last rule; here it is a load error
        let rules = text(profile, "rules").replace("failed strict validation.\"", "failed strict validation.'\"");
        let logs = Arc::new(Mutex::new(Vec::new()));
        let refused = REFUSED_PROFILES.contains(&name.as_str());
        let rules = replayed_rules(&name, rules, multiphase);
        let waf = match compile_profile(&name, &rules, Arc::clone(&logs), multiphase, refused) {
            Ok(waf) => waf,
            Err(error) => {
                parse_failures.push((name.clone(), error));
                continue;
            },
        };

        let mut failed = false;
        let tests = profile.get("tests").and_then(Value::as_array).expect("tests array");
        for test in tests {
            let title = text(test, "title");
            let test_stages = test.get("stages").and_then(Value::as_array).expect("stages array");
            for (index, stage) in test_stages.iter().enumerate() {
                stages += 1;
                let label = format!("{title} / stage {index}");
                let actual = run_stage(&waf, stage, &logs);
                let stage_mismatches = compare(stage, &actual);
                if stage_mismatches.is_empty() {
                    passed_stages += 1;
                } else {
                    failed = true;
                    for detail in stage_mismatches {
                        mismatches.push(Mismatch {
                            profile: name.clone(),
                            stage: label.clone(),
                            detail,
                        });
                    }
                }
            }
        }
        if failed {
            println!("FAIL {name}");
        } else {
            passed_profiles += 1;
            println!("PASS {name}");
        }
    }

    for failure in &parse_failures {
        println!("FAIL {} (does not compile): {}", failure.0, failure.1);
    }
    for mismatch in &mismatches {
        println!("  {} [{}]: {}", mismatch.profile, mismatch.stage, mismatch.detail);
    }
    println!(
        "go engine profiles: {} profiles, {} parsed, {} passed, {} stages, {} stages passed, {} parser rejections, {} mismatches",
        profiles.len(),
        profiles.len() - parse_failures.len(),
        passed_profiles,
        stages,
        passed_stages,
        parse_failures.len(),
        mismatches.len(),
    );

    assert!(
        parse_failures.is_empty(),
        "Go profile replay had parser rejections; see the report above"
    );
    let found: Vec<_> = mismatches
        .iter()
        .map(|found| (found.profile.as_str(), found.stage.as_str(), found.detail.as_str()))
        .collect();
    assert_eq!(found, known, "Go profile replay mismatches are not the known ones");
}

/// Check the fixture's identity and inventory, returning its profiles.
fn fixture(document: &Value, inventory: FixtureInventory) -> &[Value] {
    let source = document.get("source").expect("source");
    assert_eq!(
        text(source, "version"),
        FIXTURE_VERSION,
        "fixture was exported from a different Go module version; regenerate it"
    );
    assert_eq!(
        text(source, "build_tags"),
        inventory.build_tags,
        "fixture was exported from a different build-tag set; regenerate it"
    );
    let profiles = document
        .get("profiles")
        .and_then(Value::as_array)
        .expect("profiles array");
    assert_eq!(
        profiles.len(),
        inventory.profiles,
        "the fixture profile inventory changed; regenerate it"
    );
    let mut tests = 0;
    let mut stages = 0;
    for profile in profiles {
        let profile_tests = profile.get("tests").and_then(Value::as_array).expect("tests array");
        tests += profile_tests.len();
        for test in profile_tests {
            stages += test
                .get("stages")
                .and_then(Value::as_array)
                .expect("stages array")
                .len();
        }
    }
    assert_eq!(
        tests, inventory.tests,
        "the fixture test inventory changed; regenerate it"
    );
    assert_eq!(
        stages, inventory.stages,
        "the fixture stage inventory changed; regenerate it"
    );
    profiles
}

/// The rules the replay loads for a profile, after checking that one it rewrites is refused as written.
fn replayed_rules(name: &str, rules: String, multiphase: bool) -> String {
    if REFUSED_PROFILES.contains(&name) {
        assert_refused(
            name,
            &rules,
            multiphase,
            "unknown directive \"SecIgnoreRuleCompilationErrors\"",
        );
        let kept = rules.replace("SecIgnoreRuleCompilationErrors On\n", "");
        assert_eq!(
            kept.lines().count() + 1,
            rules.lines().count(),
            "{name}: one line is dropped"
        );
        kept
    } else if name == MD5_PROFILE {
        assert_refused(name, &rules, multiphase, "unknown transformation: md5");
        MD5_AS_SHA1.iter().fold(rules, |rules, (md5, sha1)| {
            assert!(rules.contains(md5), "{name}: no {md5}");
            rules.replace(md5, sha1)
        })
    } else if SETENV_PROFILES.contains(&name) {
        assert_refused(name, &rules, multiphase, "unknown action: setenv");
        SETENV_AS_SETVAR
            .iter()
            .fold(rules, |rules, (env, tx)| rules.replace(env, tx))
    } else {
        rules
    }
}

/// Assert that a profile does not load as it is written, with an error that holds `reason`.
fn assert_refused(name: &str, rules: &str, multiphase: bool, reason: &str) {
    let error = compile_profile(name, rules, Arc::default(), multiphase, false).err();
    assert!(
        error.as_deref().is_some_and(|error| error.contains(reason)),
        "{name} is not refused with {reason:?}: {error:?}"
    );
}

/// Compile one profile's rules with the data files its file-backed operators name.
fn compile_profile(
    name: &str,
    rules: &str,
    logs: Arc<Mutex<Vec<String>>>,
    multiphase: bool,
    skip_failed: bool,
) -> Result<Waf, String> {
    let data = rules_dir::load(Path::new(DATA_DIR))?;
    let mut parser = Parser::new().with_rule_data(Arc::new(data));
    parser.config_mut().multiphase_evaluation = multiphase;
    if skip_failed {
        parser.skip_failed_directives();
    }
    parser.on_error_log(move |matched| {
        logs.lock().expect("log lock").push(matched.error_log());
    });
    parser
        .from_string(rules)
        .map_err(|error| format!("parser rejected {name}: {error}"))?;
    parser.compile().map_err(|error| error.to_string())
}

/// Run one stage through the Go runner's lifecycle.
fn run_stage(waf: &Waf, stage: &Value, logs: &Mutex<Vec<String>>) -> Actual {
    logs.lock().expect("log lock").clear();

    let input = stage.get("input").expect("input");
    let output = stage.get("output").expect("output");
    let uri = defaulted(input, "uri", "/");
    let method = defaulted(input, "method", "GET");
    let request_body = text(input, "data");
    let response_body = text(output, "data");

    let mut transaction = waf.new_transaction();
    // The Go runner always calls ProcessConnection with these fixed request values.
    transaction.set_remote_addr("127.0.0.1");
    transaction.set_remote_port(80);
    transaction.set_server_addr(defaulted(input, "dest_addr", ""));
    transaction.set_server_port(0);
    transaction.process_uri(uri, method, "HTTP/1.1");
    for (key, value) in headers(input, "headers") {
        transaction.add_request_header(&key, value);
    }
    // The Go runner's magic content-length is set whenever a request body exists.
    if !request_body.is_empty() {
        transaction.add_request_header("content-length", request_body.len().to_string());
    }
    transaction.process_request_headers();
    transaction.process_request_body(request_body.as_bytes());
    // The Go runner replaces its default Content-Type only when a stage sets headers.
    let response_headers = headers(output, "headers");
    if response_headers.is_empty() {
        transaction.add_response_header("Content-Type", "text/html");
    } else {
        for (key, value) in response_headers {
            transaction.add_response_header(&key, value);
        }
    }
    transaction.process_response_headers(200, "HTTP/1.1");
    transaction.process_response_body(response_body.as_bytes());
    transaction.process_logging().expect("no audit sink is configured");

    Actual {
        matched: transaction
            .matched_rules()
            .iter()
            .map(|matched| i64::from(matched.rule_id()))
            .collect(),
        logs: logs.lock().expect("log lock").clone(),
        interruption: transaction.interruption().map(|value| {
            (
                i64::from(value.rule_id),
                value.action.clone(),
                i64::from(value.status),
                value.data.clone(),
            )
        }),
    }
}

/// Compare one stage's expectations with what the engine produced.
fn compare(stage: &Value, actual: &Actual) -> Vec<String> {
    let output = stage.get("output").expect("output");
    let mut differences = Vec::new();

    let mut expected_triggered = ids(output, "triggered_rules");
    let mut actual_triggered = actual
        .matched
        .iter()
        .filter(|id| expected_triggered.contains(id))
        .copied()
        .collect::<Vec<_>>();
    expected_triggered.sort_unstable();
    actual_triggered.sort_unstable();
    let mut expected = expected_triggered.iter();
    let mut next_expected = expected.next();
    for matched in &actual_triggered {
        if next_expected == Some(matched) {
            next_expected = expected.next();
        }
    }
    if next_expected.is_some() {
        differences.push(format!(
            "triggered rule multiplicities expected at least {expected_triggered:?}, actual {actual_triggered:?}"
        ));
    }
    for expected in ids(output, "non_triggered_rules") {
        if actual.matched.contains(&expected) {
            differences.push(format!(
                "rule {expected} expected not to match, actual matched {:?}",
                actual.matched
            ));
        }
    }

    let expected_interruption = output.get("interruption").map(|expected| {
        (
            number(expected, "rule_id"),
            text(expected, "action").to_owned(),
            number(expected, "status"),
            text(expected, "data").to_owned(),
        )
    });
    if expected_interruption != actual.interruption {
        differences.push(format!(
            "interruption (rule_id, action, status, data) expected {expected_interruption:?}, actual {:?}",
            actual.interruption
        ));
    }

    let log_contains = text(output, "log_contains");
    if !log_contains.is_empty() && !actual.logs.iter().any(|line| line.contains(log_contains)) {
        differences.push(format!("expected a log line containing {log_contains:?}"));
    }
    let no_log_contains = text(output, "no_log_contains");
    if !no_log_contains.is_empty() && actual.logs.iter().any(|line| line.contains(no_log_contains)) {
        differences.push(format!("expected no log line containing {no_log_contains:?}"));
    }

    differences
}

/// No fixture stage forbids a log line, so exercise that branch directly.
#[test]
fn no_log_contains_rejects_the_line_it_names() {
    let stage = serde_json::json!({ "output": { "no_log_contains": "forbidden marker" } });
    let mut actual = Actual {
        matched: Vec::new(),
        logs: vec!["a line with the forbidden marker".to_owned()],
        interruption: None,
    };
    let differences = compare(&stage, &actual);
    assert_eq!(
        differences,
        ["expected no log line containing \"forbidden marker\""],
        "a forbidden log line must be a mismatch"
    );

    actual.logs = vec!["an unrelated line".to_owned()];
    assert!(compare(&stage, &actual).is_empty(), "an absent line must pass");
}

#[test]
fn triggered_rules_compare_multiplicity_without_rejecting_unlisted_matches() {
    let mut actual = Actual {
        matched: vec![1],
        logs: Vec::new(),
        interruption: None,
    };
    let duplicate = serde_json::json!({ "output": { "triggered_rules": [1, 1] } });
    assert_eq!(
        compare(&duplicate, &actual),
        ["triggered rule multiplicities expected at least [1, 1], actual [1]"]
    );

    actual.matched = vec![1, 2, 99];
    let reordered = serde_json::json!({ "output": { "triggered_rules": [2, 1] } });
    assert!(
        compare(&reordered, &actual).is_empty(),
        "the Go profile contract requires expected IDs but permits additional matches"
    );

    actual.matched = vec![1, 1, 2, 99];
    let subset = serde_json::json!({ "output": { "triggered_rules": [1, 2] } });
    assert!(
        compare(&subset, &actual).is_empty(),
        "additional matches are permitted by the Go fixture contract"
    );
}

/// A string field, or `""`.
fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("")
}

/// A string field with a fallback, matching the Go runner's defaults.
fn defaulted<'a>(value: &'a Value, key: &str, fallback: &'a str) -> &'a str {
    let found = text(value, key);
    if found.is_empty() { fallback } else { found }
}

/// An integer field, or zero.
fn number(value: &Value, key: &str) -> i64 {
    value.get(key).and_then(Value::as_i64).unwrap_or(0)
}

/// An array of rule IDs, or an empty list.
fn ids(value: &Value, key: &str) -> Vec<i64> {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(Value::as_i64).collect())
        .unwrap_or_default()
}

/// A stage's header map, in sorted order.
fn headers(value: &Value, key: &str) -> Vec<(String, String)> {
    value
        .get(key)
        .and_then(Value::as_object)
        .map(|map| {
            map.iter()
                .map(|(name, value)| (name.clone(), value.as_str().unwrap_or("").to_owned()))
                .collect()
        })
        .unwrap_or_default()
}
