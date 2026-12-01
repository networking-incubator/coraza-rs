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

#[test]
fn custom_operator_without_a_verdict_is_a_miss_even_when_negated() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut parser = Parser::new();
    parser.register_operator("uninspected", {
        let calls = Arc::clone(&calls);
        Arc::new(move |_| Ok(Box::new(Uninspected(Arc::clone(&calls)))))
    });
    parser
        .from_string(
            "SecRule ARGS:q \"@uninspected\" \"id:1,phase:1,pass\"\n\
             SecRule ARGS:q \"!@uninspected\" \"id:2,phase:1,pass\"\n\
             SecRule ARGS:q \"@streq value\" \"id:3,phase:1,pass\"",
        )
        .unwrap();
    let waf = parser.compile().unwrap();
    let mut tx = waf.new_transaction_with_id("uninspected-custom-operator");
    tx.add_get_argument("q", "value");

    assert!(tx.process_request_headers().is_none());
    assert_eq!(calls.load(Ordering::Relaxed), 2);
    assert_eq!(tx.matched_rules().len(), 1);
    assert_eq!(tx.matched_rules().first().map(|matched| matched.rule.id()), Some(3));
    assert!(
        tx.engine_events().is_empty(),
        "embedder operators do not inherit the built-in host-operator fail-closed policy"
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

/// How many times `operator` ran on one request whose `q` is `value`, and whether the rule matched.
fn calls_for(rule: &str, value: &str, operator: &Arc<AtomicUsize>, name: &str) -> (usize, bool) {
    let mut parser = Parser::new();
    parser.register_operator(name, {
        let calls = Arc::clone(operator);
        Arc::new(move |_| Ok(Box::new(ContainsHit(Arc::clone(&calls)))))
    });
    parser.from_string(rule).unwrap();
    let waf = parser.compile().unwrap();
    let mut tx = waf.new_transaction_with_id("cmd-line-calls");
    tx.add_get_argument("q", value);
    assert!(tx.process_request_headers().is_none(), "{value:?} must not interrupt");
    (operator.load(Ordering::Relaxed), !tx.matched_rules().is_empty())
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
        let counter = Arc::new(AtomicUsize::new(0));
        let (observed, rule_matched) = calls_for(rule, value, &counter, "contains");
        assert_eq!((observed, rule_matched), (calls, matched), "{value:?}");
    }
}

/// A host operator with no verdict is not read again, since the other reading would give it the value twice, and a
/// fail-closed one must still stop the request.
#[test]
fn an_uninspected_value_is_not_read_again() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut parser = Parser::new();
    parser.register_operator("uninspected", {
        let calls = Arc::clone(&calls);
        Arc::new(move |_| Ok(Box::new(Uninspected(Arc::clone(&calls)))))
    });
    parser
        .from_string("SecRule ARGS:q \"@uninspected\" \"id:1,phase:1,pass,t:none,t:cmdLine\"")
        .unwrap();
    let waf = parser.compile().unwrap();
    let mut tx = waf.new_transaction_with_id("uninspected-cmd-line");
    tx.add_get_argument("q", "A`nb");

    assert!(tx.process_request_headers().is_none());
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}

/// The same on a `multiMatch` rule, which gives each step its readings up front: a step the operator did not inspect is
/// not read again, and no step is skipped.
#[test]
fn an_uninspected_step_of_a_multi_match_rule_is_not_read_again() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut parser = Parser::new();
    parser.register_operator("uninspected", {
        let calls = Arc::clone(&calls);
        Arc::new(move |_| Ok(Box::new(Uninspected(Arc::clone(&calls)))))
    });
    parser
        .from_string("SecRule ARGS:q \"@uninspected\" \"id:1,phase:1,pass,multiMatch,t:none,t:cmdLine\"")
        .unwrap();
    let waf = parser.compile().unwrap();
    let mut tx = waf.new_transaction_with_id("uninspected-multi-match");
    tx.add_get_argument("q", "A`nb");

    assert!(tx.process_request_headers().is_none());
    // The original value and the step of `t:cmdLine`: two values, one call each.
    assert_eq!(calls.load(Ordering::Relaxed), 2);
}
