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

//! Deterministic raw-byte checks for parser progress and token bounds.

#![expect(
    clippy::tests_outside_test_module,
    reason = "Cargo integration test targets consist of tests."
)]

#[path = "common/generated.rs"]
mod generated;
#[path = "common/safety.rs"]
mod safety;

const SEED: u64 = 0x8D26_4F73_0AB1_C5E9;

#[test]
fn deterministic_raw_and_grammar_inputs_preserve_parser_progress() {
    let cases = generated::generate(SEED, 193, 10);
    assert_eq!(cases.len(), 768);
    for (case_id, input) in cases {
        safety::exercise(&input, &case_id);
    }
}
