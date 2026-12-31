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

#![expect(
    clippy::unwrap_used,
    clippy::tests_outside_test_module,
    reason = "custom operator tests use fixed rules"
)]

//! End-to-end tests for parser-registered custom operators.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use coraza::{
    operators::{Operator, OperatorOutcome, Outputs},
    seclang::Parser,
    transaction::Transaction,
};

struct Uninspected(Arc<AtomicUsize>);

impl Operator for Uninspected {
    fn evaluate(&self, _tx: &Transaction, _input: &[u8], _out: &mut Outputs) -> bool {
        false
    }

    fn evaluate_outcome(&self, _tx: &Transaction, _input: &[u8], _out: &mut Outputs) -> OperatorOutcome {
        self.0.fetch_add(1, Ordering::Relaxed);
        OperatorOutcome::NotInspected
    }
}

/// Processes one request whose `q` is `value` against `rules` with `@uninspected` registered, and returns how many
/// times the operator ran, with the transaction.
fn uninspected_calls(rules: &str, value: &str) -> (usize, Transaction) {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut parser = Parser::new();
    parser.register_operator("uninspected", {
        let calls = Arc::clone(&calls);
        Arc::new(move |_| Ok(Box::new(Uninspected(Arc::clone(&calls)))))
    });
    parser.from_string(rules).unwrap();
    let waf = parser.compile().unwrap();
    let mut tx = waf.new_transaction_with_id("uninspected-operator");
    tx.add_get_argument("q", value);
    assert!(tx.process_request_headers().is_none(), "{value:?} must not interrupt");
    (calls.load(Ordering::Relaxed), tx)
}

#[test]
fn custom_operator_without_a_verdict_is_a_miss_even_when_negated() {
    let (calls, tx) = uninspected_calls(
        "SecRule ARGS:q \"@uninspected\" \"id:1,phase:1,pass\"\n\
         SecRule ARGS:q \"!@uninspected\" \"id:2,phase:1,pass\"\n\
         SecRule ARGS:q \"@streq value\" \"id:3,phase:1,pass\"",
        "value",
    );

    assert_eq!(calls, 2);
    assert_eq!(tx.matched_rules().len(), 1);
    assert_eq!(tx.matched_rules().first().map(|matched| matched.rule.id()), Some(3));
    assert!(
        tx.engine_events().is_empty(),
        "an embedder operator with no verdict is a plain miss"
    );
}

/// Matches every value and counts its calls.
struct Always(Arc<AtomicUsize>);

impl Operator for Always {
    fn evaluate(&self, _tx: &Transaction, _input: &[u8], _out: &mut Outputs) -> bool {
        self.0.fetch_add(1, Ordering::Relaxed);
        true
    }
}

#[test]
fn custom_rx_keeps_precedence_under_negation() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut parser = Parser::new();
    parser.register_operator("rx", {
        let calls = Arc::clone(&calls);
        Arc::new(move |_| Ok(Box::new(Always(Arc::clone(&calls)))))
    });
    // The built-in negated `@rx` would fire on this value: its whole value is not `1`.
    parser
        .from_string(
            "SecRuleEngine On\n\
             SecRule ARGS:q \"!@rx ^1$\" \"id:1,phase:1,deny\"\n\
             SecRule ARGS:q \"!^1$\" \"id:2,phase:1,deny\"",
        )
        .unwrap();
    let waf = parser.compile().unwrap();
    let mut tx = waf.new_transaction_with_id("negated-custom-rx");
    tx.add_get_argument("q", "1\nx");

    assert!(tx.process_request_headers().is_none());
    assert_eq!(
        calls.load(Ordering::Relaxed),
        2,
        "both negated forms call the registered operator"
    );
}

/// Counts its calls and matches a value that contains `hit`.
struct ContainsHit(Arc<AtomicUsize>);

impl Operator for ContainsHit {
    fn evaluate(&self, _tx: &Transaction, input: &[u8], _out: &mut Outputs) -> bool {
        self.0.fetch_add(1, Ordering::Relaxed);
        input.windows(3).any(|window| window == b"hit")
    }
}

/// How many times `@contains` ran on one request whose `q` is `value`, and whether the rule matched.
fn calls_for(rule: &str, value: &str) -> (usize, bool) {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut parser = Parser::new();
    parser.register_operator("contains", {
        let calls = Arc::clone(&calls);
        Arc::new(move |_| Ok(Box::new(ContainsHit(Arc::clone(&calls)))))
    });
    parser.from_string(rule).unwrap();
    let waf = parser.compile().unwrap();
    let mut tx = waf.new_transaction_with_id("cmd-line-calls");
    tx.add_get_argument("q", value);
    assert!(tx.process_request_headers().is_none(), "{value:?} must not interrupt");
    (calls.load(Ordering::Relaxed), !tx.matched_rules().is_empty())
}

/// A value is read again only when the first reading missed and `t:cmdLine` found a backtick, and each reading that
/// differs from the ones before it costs one call.
#[test]
fn a_cmd_line_rule_calls_its_operator_once_per_reading_that_differs() {
    let rule = "SecRule ARGS:q \"@contains\" \"id:1,phase:1,pass,t:none,t:cmdLine\"";
    for (value, calls, matched) in [
        // No backtick: one reading.
        ("Plain value", 1, false),
        // The first reading matches: no other is built.
        ("a`hit", 1, true),
        // A backtick the first reading removes: Go's reading is another call.
        ("A`b", 2, false),
        // The same reading as the first, a backtick it keeps: no call for it.
        ("`~", 1, false),
        // An escape `PowerShell` writes as a space is a third.
        ("A`nb", 3, false),
        // The first reading matches before the others are built.
        ("A`hit", 1, true),
        ("hit`nb", 1, true),
    ] {
        assert_eq!(calls_for(rule, value), (calls, matched), "{value:?}");
    }
    // Go's reading of the whole chain is Go's `t:cmdLine` here, with `PowerShell`'s reading between them.
    let rule = "SecRule ARGS:q \"@contains\" \"id:1,phase:1,deny,t:none,t:cmdLine,t:normalizePathWin\"";
    assert_eq!(calls_for(rule, "C:/a`n"), (3, false));
}

/// Under `multiMatch`, Go's reading of one step can be the value of a later one, which the operator is given once.
#[test]
fn a_multi_match_path_rule_calls_its_operator_once_per_value() {
    let rule =
        "SecRule ARGS:q \"@contains\" \"id:1,phase:1,deny,multiMatch,t:none,t:normalizePathWin,t:normalizePath\"";
    // The value, `a//` and `a/`.
    assert_eq!(calls_for(rule, "a/:::$INDEX_ALLOCATION"), (3, false));
}

/// An operator with no verdict is not read again, since the other reading would give it the value twice.
#[test]
fn an_uninspected_value_is_not_read_again() {
    let (calls, _) = uninspected_calls(
        "SecRule ARGS:q \"@uninspected\" \"id:1,phase:1,pass,t:none,t:cmdLine\"",
        "A`nb",
    );

    assert_eq!(calls, 1);
}

/// The same on a `multiMatch` rule, which gives each step its readings up front: a step the operator did not inspect is
/// not read again, and no step is skipped.
#[test]
fn an_uninspected_step_of_a_multi_match_rule_is_not_read_again() {
    let (calls, _) = uninspected_calls(
        "SecRule ARGS:q \"@uninspected\" \"id:1,phase:1,pass,multiMatch,t:none,t:cmdLine\"",
        "A`nb",
    );

    // The original value and the step of `t:cmdLine`: two values, one call each.
    assert_eq!(calls, 2);
}

#[test]
fn unicode_names_resolve_to_the_last_registered_operator() {
    let mut parser = Parser::new();
    let calls = Arc::new(AtomicUsize::new(0));
    parser.register_operator("Åfoo", Arc::new(|_| Err("replaced".to_owned())));
    let seen = Arc::clone(&calls);
    parser.register_operator("åFOO", Arc::new(move |_| Ok(Box::new(Always(Arc::clone(&seen))))));
    parser
        .from_string("SecRule ARGS:q \"@Åfoo\" \"id:1,phase:1,pass\"")
        .unwrap();
    let mut tx = parser.compile().unwrap().new_transaction();
    tx.add_get_argument("q", "value");
    tx.process_request_headers();
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}

#[test]
fn converging_alternatives_are_evaluated_once() {
    struct Group;
    impl coraza::transformations::CustomTransformation for Group {
        fn transform(&self, input: &[u8]) -> coraza::transformations::TransformationResult {
            let grouped = match input {
                b"a`nb" | b"a b" => b"alternative".as_slice(),
                _ => input,
            };
            (grouped.to_vec(), grouped != input, None)
        }
    }
    let calls = Arc::new(AtomicUsize::new(0));
    let mut parser = Parser::new();
    let seen = Arc::clone(&calls);
    parser.register_operator(
        "observe",
        Arc::new(move |_| Ok(Box::new(ContainsHit(Arc::clone(&seen))))),
    );
    parser.register_transformation("group", Arc::new(Group));
    parser
        .from_string("SecRule ARGS:q \"@observe\" \"id:1,phase:1,pass,t:cmdLine,t:group\"")
        .unwrap();
    let mut tx = parser.compile().unwrap().new_transaction();
    tx.add_get_argument("q", "A`nb");
    tx.process_request_headers();
    assert_eq!(
        calls.load(Ordering::Relaxed),
        2,
        "one primary and one distinct alternative"
    );
}

#[test]
fn route_updates_respect_key_identity_and_keep_earlier_segments() {
    use coraza::RuleVariable::{Args, ArgsPath};
    let mut parser = Parser::new();
    parser
        .from_string(r#"SecRule ARGS:q "@restpath /items/{Id}" "id:1,phase:1,pass""#)
        .unwrap();
    let waf = parser.compile().unwrap();
    for repeated in [false, true] {
        let mut tx = waf.new_transaction();
        tx.add_get_argument("id", "query");
        tx.add_path_argument("id", "first");
        tx.add_path_argument("Id", "second");
        tx.add_get_argument("q", "/items/42");
        if repeated {
            tx.add_get_argument("q", "/items/43");
        }
        tx.process_request_headers();
        let added: &[&str] = if repeated { &["42", "43"] } else { &["42"] };
        if let Some(coraza::transaction::VariableCollection::Map(args)) = tx.collection(Args) {
            assert_eq!(args.get("id"), [&["query", "first", "second"], added].concat());
        }
        assert_eq!(tx.get_variable(ArgsPath, Some("Id")).as_deref(), Some("first"));
        assert_eq!(tx.get_variable(Args, Some("Id")).as_deref(), Some("query"));
    }
}
