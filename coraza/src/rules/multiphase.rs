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

//! Compile-time and evaluation helpers for Go-compatible multiphase rules.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use ahash::RandomState;

use crate::{
    collection::MatchData,
    rules::{Rule, VariableSpec},
    transaction::{MatchedRule, Transaction},
    types::{RulePhase, RuleVariable},
};

/// Counts, path arguments, and what was read with the headers until it lost its inferred phase: a
/// chain still starts there for them, and a rule without a chain reads the latter at most once.
pub(crate) const fn starts_with_headers(variable: RuleVariable) -> bool {
    use RuleVariable as V;
    matches!(
        variable,
        V::Args
            | V::ArgsNames
            | V::ArgsPath
            | V::ArgsCombinedSize
            | V::Env
            | V::Geo
            | V::Time
            | V::TimeDay
            | V::TimeEpoch
            | V::TimeHour
            | V::TimeMin
            | V::TimeMon
            | V::TimeSec
            | V::TimeWday
            | V::TimeYear
    )
}

/// Whether a top-level variable must be skipped during this phase.
pub(crate) fn multiphase_skip_variable(rule: &Rule, variable: &VariableSpec, phase: RulePhase) -> bool {
    let has_chain = rule.metadata().has_chain;
    let rule_phase = rule.metadata().phase;
    if !has_chain || phase >= rule.chain_min_phase {
        if let Some(minimum) = variable.multiphase_phase() {
            if has_chain {
                // Where macros raised `chain_min_phase`, a link target can fill after it: read the starter in
                // the later phases too, as Go does.
                if minimum < rule.chain_min_phase
                    && phase != rule.chain_min_phase
                    && rule.macro_phase == RulePhase::Unknown
                {
                    return true;
                }
                // Chained variables stay eligible in later phases so later links can match.
            } else if (if minimum < rule.macro_phase { rule_phase } else { minimum }) != phase
                // A count of the arguments is also taken in the rule's own phase: an earlier one has
                // only what the headers brought, a later one has path arguments added since.
                && !(phase == rule_phase && variable.counts_args())
            {
                return true;
            }
        } else if !has_chain && rule_phase != RulePhase::Unknown {
            // No inferred phase: not read before the rule's own. `TX` and the like are read in each
            // later phase too; what `starts_with_headers` names is read once, as when it had a phase.
            return phase < rule_phase || (phase > rule_phase && starts_with_headers(variable.variable()));
        }
    } else if has_chain && phase < rule.chain_min_phase {
        return true;
    }
    false
}

/// The last chain level represented in `matched_values`.
pub(crate) fn matched_chain_depth(matched_values: &[MatchData]) -> usize {
    matched_values
        .iter()
        .map(|matched| matched.chain_level)
        .max()
        .unwrap_or(0)
}

/// The matches one rule evaluation collects for the multiphase duplicate check.
///
/// Go compares the Cartesian products of the per-level matches, but the levels are
/// independent: a candidate chain repeats an earlier record exactly when each of its
/// levels holds a variable, key and value recorded at that level. The counts kept here give
/// the same answer with one hash lookup per match and earlier record.
#[derive(Default)]
pub(crate) struct CollectiveMatches {
    /// Every match collected so far, in order.
    values: Vec<MatchData>,
    /// The counts, built at the first chain-link match of the evaluation, so that an
    /// evaluation without one (a chainless rule, or multiphase off) pays nothing for them.
    index: Option<ChainIndex>,
}

impl CollectiveMatches {
    /// Collect a match, updating the counts once they exist.
    pub(crate) fn push(&mut self, matched: MatchData) {
        #[cfg(test)]
        charge_check_work(1);
        if let Some(index) = &mut self.index {
            index.count(&matched, true);
        }
        self.values.push(matched);
    }

    /// Remove the match collected last.
    fn pop(&mut self) {
        if let (Some(matched), Some(index)) = (self.values.pop(), &mut self.index) {
            index.count(&matched, false);
        }
    }
}

/// The per-level counts of the collected matches and the earlier records of the rule.
struct ChainIndex {
    /// `tx.matched_rules().len()` when built. Records are only appended, so a different
    /// length means a rule was recorded during this evaluation and the index is rebuilt.
    records_seen: usize,
    /// Collected matches per chain level without trailing zeros, so the depth is the last
    /// index and falls again when a duplicate is popped.
    level_counts: Vec<usize>,
    /// The earlier records of the rule being evaluated.
    recorded: Vec<RecordedChain>,
}

impl ChainIndex {
    /// Index the earlier records of `parent_rule_id` and count the matches collected so far.
    fn new(records: &[MatchedRule], parent_rule_id: i32, collected: &[MatchData]) -> Self {
        let mut index = Self {
            records_seen: records.len(),
            level_counts: Vec::new(),
            recorded: records
                .iter()
                .filter(|previous| previous.rule.id == parent_rule_id)
                .map(|previous| RecordedChain::new(&previous.matches))
                .collect(),
        };
        for matched in collected {
            index.count(matched, true);
        }
        index
    }

    /// Count a match in (`collected`) or out of the level counts and the hits of the records.
    fn count(&mut self, matched: &MatchData, collected: bool) {
        let level = matched.chain_level;
        if collected {
            if self.level_counts.len() <= level {
                self.level_counts.resize(level.saturating_add(1), 0);
            }
            if let Some(count) = self.level_counts.get_mut(level) {
                *count = count.saturating_add(1);
            }
        } else {
            if let Some(count) = self.level_counts.get_mut(level) {
                *count = count.saturating_sub(1);
            }
            while self.level_counts.last() == Some(&0) {
                self.level_counts.pop();
            }
        }
        for chain in &mut self.recorded {
            chain.count(matched, collected);
        }
    }

    /// The highest chain level collected so far.
    fn depth(&self) -> usize {
        self.level_counts.len().saturating_sub(1)
    }
}

/// The values recorded at one chain level for one variable, each with the keys that had it. A value
/// is kept once however many keys share it.
type RecordedValues = HashMap<Vec<u8>, HashSet<Arc<str>, RandomState>, RandomState>;

/// One earlier record of the rule and how many collected matches repeat its parts.
struct RecordedChain {
    /// The record's chain depth; only a candidate chain of the same depth can repeat it.
    depth: usize,
    /// Recorded values and their keys by chain level and variable.
    parts: HashMap<(usize, RuleVariable), RecordedValues, RandomState>,
    /// Collected matches at each level `0..=depth` equal to a recorded part of that level.
    hits: Vec<usize>,
    /// Levels in `0..=depth` with at least one hit.
    levels_hit: usize,
}

impl RecordedChain {
    /// Index a record's matches.
    fn new(matches: &[MatchData]) -> Self {
        #[cfg(test)]
        charge_check_work(matches.len());
        let mut parts: HashMap<_, RecordedValues, RandomState> = HashMap::default();
        for matched in matches {
            let values = parts.entry((matched.chain_level, matched.variable)).or_default();
            let key = Arc::clone(&matched.key);
            if let Some(keys) = values.get_mut(matched.value.as_slice()) {
                keys.insert(key);
            } else {
                values.entry(matched.value.clone()).or_default().insert(key);
            }
        }
        let depth = matched_chain_depth(matches);
        Self {
            depth,
            parts,
            hits: vec![0; depth.saturating_add(1)],
            levels_hit: 0,
        }
    }

    /// Count a collected match in (`collected`) or out of the hits, if it repeats a part.
    fn count(&mut self, matched: &MatchData, collected: bool) {
        #[cfg(test)]
        charge_check_work(1);
        let repeated = self
            .parts
            .get(&(matched.chain_level, matched.variable))
            .and_then(|values| values.get(matched.value.as_slice()))
            .is_some_and(|keys| keys.contains(&*matched.key));
        if !repeated {
            return;
        }
        let Some(hits) = self.hits.get_mut(matched.chain_level) else {
            return;
        };
        if collected {
            *hits = hits.saturating_add(1);
            if *hits == 1 {
                self.levels_hit = self.levels_hit.saturating_add(1);
            }
        } else if *hits > 0 {
            *hits -= 1;
            if *hits == 0 {
                self.levels_hit = self.levels_hit.saturating_sub(1);
            }
        }
    }

    /// Whether the collected matches, at `depth`, hold a recorded part at every level.
    fn is_repeated_at(&self, depth: usize) -> bool {
        self.depth == depth && self.levels_hit > depth
    }
}

/// Append a match to this evaluation's candidate chains, removing it if it duplicates a
/// completed chain already recorded by the transaction.
pub(crate) fn is_multiphase_double_evaluation(
    tx: &Transaction,
    parent_rule_id: i32,
    collective_matched_values: &mut CollectiveMatches,
    matched: &MatchData,
) -> bool {
    collective_matched_values.push(matched.clone());
    if matched.chain_level == 0 {
        return false;
    }
    let records = tx.matched_rules();
    if collective_matched_values
        .index
        .as_ref()
        .is_some_and(|index| index.records_seen != records.len())
    {
        collective_matched_values.index = None;
    }
    let index = collective_matched_values
        .index
        .get_or_insert_with(|| ChainIndex::new(records, parent_rule_id, &collective_matched_values.values));
    let depth = index.depth();
    if index.recorded.iter().any(|chain| chain.is_repeated_at(depth)) {
        collective_matched_values.pop();
        return true;
    }
    false
}

#[cfg(test)]
thread_local! {
    /// Duplicate-check work on this thread: matches collected, looked up or indexed.
    static CHECK_WORK: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Count duplicate-check work, which tests read to bound its growth without a clock.
#[cfg(test)]
fn charge_check_work(units: usize) {
    CHECK_WORK.with(|work| work.set(work.get().saturating_add(units)));
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "multiphase helper tests use fixed rules and known matched chains"
)]
mod tests {
    use super::{CHECK_WORK, CollectiveMatches, matched_chain_depth, multiphase_skip_variable};
    use crate::{
        actions::RuleMetadata,
        collection::MatchData,
        rules::{Rule, VariableSpec, multiphase::is_multiphase_double_evaluation},
        seclang::Parser,
        transaction::Transaction,
        types::{RulePhase, RuleVariable},
    };

    /// The quadratic duplicate check the counts replaced, kept as their oracle: whether every
    /// level of the candidate chain already has an equal recorded part.
    fn chain_already_matched(candidate: &[MatchData], recorded: &[MatchData], depth: usize) -> bool {
        (0..=depth).all(|level| {
            candidate
                .iter()
                .filter(|matched| matched.chain_level == level)
                .any(|matched| {
                    recorded.iter().any(|previous| {
                        previous.chain_level == level
                            && previous.variable == matched.variable
                            && previous.key == matched.key
                            && previous.value == matched.value
                    })
                })
        })
    }

    /// The `is_multiphase_double_evaluation` the counts replaced, quadratic in the collected matches.
    fn oracle_double_evaluation(
        tx: &Transaction,
        parent_rule_id: i32,
        collective_matched_values: &mut Vec<MatchData>,
        matched: &MatchData,
    ) -> bool {
        collective_matched_values.push(matched.clone());
        if matched.chain_level == 0 {
            return false;
        }
        let depth = matched_chain_depth(collective_matched_values);
        for previous in tx.matched_rules() {
            if previous.rule.id != parent_rule_id || matched_chain_depth(&previous.matches) != depth {
                continue;
            }
            if chain_already_matched(collective_matched_values, &previous.matches, depth) {
                drop(collective_matched_values.pop());
                return true;
            }
        }
        false
    }

    #[test]
    fn skips_known_variables_outside_their_phase_and_holds_early_chain_inputs() {
        let mut rule = Rule::new();
        rule.metadata_mut().has_chain = true;
        rule.chain_min_phase = RulePhase::RequestBody;

        assert!(multiphase_skip_variable(
            &rule,
            &VariableSpec::new(RuleVariable::RequestURI),
            RulePhase::RequestHeaders
        ));
        assert!(!multiphase_skip_variable(
            &rule,
            &VariableSpec::new(RuleVariable::RequestURI),
            RulePhase::RequestBody
        ));
        assert!(!multiphase_skip_variable(
            &rule,
            &VariableSpec::new(RuleVariable::RequestBody),
            RulePhase::RequestBody
        ));
        assert!(!multiphase_skip_variable(
            &rule,
            &VariableSpec::new(RuleVariable::RequestBody),
            RulePhase::ResponseHeaders
        ));
        assert!(multiphase_skip_variable(
            &rule,
            &VariableSpec::new(RuleVariable::TX),
            RulePhase::RequestHeaders
        ));
        assert!(!multiphase_skip_variable(
            &rule,
            &VariableSpec::new(RuleVariable::TX),
            RulePhase::RequestBody
        ));

        rule.metadata_mut().has_chain = false;
        assert!(!multiphase_skip_variable(
            &rule,
            &VariableSpec::new(RuleVariable::RequestURI),
            RulePhase::RequestHeaders
        ));
        assert!(multiphase_skip_variable(
            &rule,
            &VariableSpec::new(RuleVariable::RequestURI),
            RulePhase::RequestBody
        ));
        assert!(!multiphase_skip_variable(
            &rule,
            &VariableSpec::new(RuleVariable::TX),
            RulePhase::RequestBody
        ));
    }

    #[test]
    fn chain_parts_are_compared_per_level_by_variable_key_and_value() {
        fn part(variable: RuleVariable, value: &str, level: usize) -> MatchData {
            let mut matched = MatchData::new(variable, "", value);
            matched.chain_level = level;
            matched
        }
        // Whether the last match of `candidate`, checked after the others were collected, repeats
        // a recorded chain of rule 1, asserted equal on the counted check and its quadratic oracle.
        fn repeats(tx: &Transaction, candidate: &[MatchData]) -> bool {
            let (last, earlier) = candidate.split_last().expect("candidate has a link match");
            let mut collective = CollectiveMatches::default();
            for matched in earlier {
                collective.push(matched.clone());
            }
            let mut oracle = earlier.to_vec();
            let expected = oracle_double_evaluation(tx, 1, &mut oracle, last);
            let actual = is_multiphase_double_evaluation(tx, 1, &mut collective, last);
            assert_eq!(actual, expected, "counted check and oracle disagree on {candidate:?}");
            actual
        }

        let parent_a = part(RuleVariable::RequestURI, "/a", 0);
        let parent_b = part(RuleVariable::RequestURI, "/b", 0);
        let child_a = MatchData {
            key: "a".into(),
            ..part(RuleVariable::RequestBody, "body", 1)
        };
        let child_b = part(RuleVariable::RequestHeaders, "body", 1);
        let deep = part(RuleVariable::RequestBody, "deep", 2);
        let recorded = vec![parent_a.clone(), parent_b, child_a.clone(), child_b];
        assert_eq!(matched_chain_depth(&recorded), 1);

        let waf = Parser::new().into_waf().expect("empty WAF compiles");
        let mut tx = waf.new_transaction_with_id("multiphase-chain-parts");
        let mut rule = RuleMetadata::new();
        rule.id = 1;
        tx.record_match(rule.clone(), recorded, None);
        tx.record_match(rule, vec![parent_a.clone(), child_a.clone(), deep.clone()], None);

        assert!(repeats(&tx, &[parent_a.clone(), child_a.clone()]));
        let other = part(RuleVariable::RequestURI, "/other", 0);
        assert!(!repeats(&tx, &[other, child_a.clone()]), "level 0 differs");
        let other_variable = part(RuleVariable::ArgsGet, "body", 1);
        assert!(
            !repeats(&tx, &[parent_a.clone(), other_variable]),
            "same value, other variable"
        );
        for key in ["b", "A"] {
            let other_key = MatchData {
                key: key.into(),
                ..child_a.clone()
            };
            assert!(!repeats(&tx, &[parent_a.clone(), other_key]), "same value, key {key}");
        }
        let other_level = part(RuleVariable::RequestURI, "/a", 1);
        assert!(
            !repeats(&tx, &[parent_a.clone(), other_level]),
            "a level 0 part at level 1"
        );

        // A level with no candidate parts, as left by an operatorless link that keeps
        // level 0, can never repeat an earlier chain: Go's generated chain set is empty.
        assert!(repeats(&tx, &[parent_a.clone(), child_a, deep.clone()]));
        assert!(!repeats(&tx, &[parent_a, deep]), "level 1 is missing");
    }

    #[test]
    fn chain_depth_represents_more_than_a_widened_u16() {
        let mut matched = MatchData::new(RuleVariable::RequestURI, "", b"/a".to_vec());

        matched.chain_level = usize::from(u16::MAX) + 1;

        assert_eq!(matched_chain_depth(&[matched]), usize::from(u16::MAX) + 1);
    }

    #[test]
    fn operatorless_chain_link_keeps_level_zero_and_waits_for_the_rules_phase() {
        let mut parser = Parser::new();
        parser.config_mut().multiphase_evaluation = true;
        parser
            .from_string(
                "SecRule REQUEST_URI \"@streq /\" \"id:1,phase:2,pass,chain\"\n\
                 SecAction \"chain\"\n\
                 SecRule REQUEST_URI \"@streq /\" \"setvar:tx.count=+1\"\n\
                 SecRule TX:count \"@eq 1\" \"id:2,phase:2,deny,status:403\"",
            )
            .expect("test rules are valid");
        let waf = parser.into_waf().expect("test WAF compiles");
        let mut tx = waf.new_transaction_with_id("operatorless-chain-level");
        tx.process_uri("/", "GET", "HTTP/1.1");
        tx.process_request_headers();

        assert!(tx.matched_rules().is_empty());

        let interruption = tx
            .process_request_body(b"")
            .expect("the chain counts once and rule 2 fires");
        assert_eq!(interruption.rule_id, 2);
        let matched = tx.matched_rules().first().expect("chain matches in its own phase");
        assert_eq!(
            matched
                .matches
                .iter()
                .map(|matched| matched.chain_level)
                .collect::<Vec<_>>(),
            [0, 0, 2],
            "an operatorless link records level 0 like Go's zero-valued match"
        );
        assert_eq!(tx.get_variable(RuleVariable::TX, Some("count")).as_deref(), Some("1"));
    }

    #[test]
    fn duplicate_check_stays_bounded_for_wide_chains() {
        // Eight chain levels with ten values each: the recorded rule holds 80 matches
        // and the Cartesian product of the per-level values would hold 10^8 chains.
        // Finishing this test under the default timeout is the bound on the work; the
        // duplicate decision itself is asserted exactly.
        let mut rules = String::from("SecRule ARGS \"@contains hit\" \"id:1,phase:2,pass,chain\"\n");
        for _ in 1..7 {
            rules.push_str("SecRule ARGS \"@contains hit\" \"chain\"\n");
        }
        rules.push_str("SecRule ARGS \"@contains hit\" \"setvar:tx.hits=+1\"\n");

        let mut parser = Parser::new();
        parser.config_mut().multiphase_evaluation = true;
        parser.from_string(&rules).expect("stress chain compiles");
        let waf = parser.into_waf().expect("stress WAF compiles");
        let mut tx = waf.new_transaction_with_id("multiphase-wide-chain");
        for index in 0..10 {
            tx.add_get_argument(format!("key{index}"), "hit");
        }

        tx.process_request_headers();
        let recorded = tx.matched_rules().first().expect("wide chain matches");
        assert_eq!(recorded.matches.len(), 80);
        assert_eq!(tx.get_variable(RuleVariable::TX, Some("hits")).as_deref(), Some("10"));

        tx.process_request_body(b"");
        assert_eq!(tx.matched_rules().len(), 1, "the repeated chain is suppressed");
        assert_eq!(tx.get_variable(RuleVariable::TX, Some("hits")).as_deref(), Some("10"));
    }

    #[test]
    fn duplicate_chain_evaluation_is_removed_from_the_collective_matches() {
        let mut parser = Parser::new();
        parser.config_mut().multiphase_evaluation = true;
        parser
            .from_string(
                "SecRequestBodyAccess On\n\
                 SecRule REQUEST_URI \"@contains /\" \"id:1,phase:2,pass,chain\"\n\
                 SecRule REQUEST_BODY \"@contains x\" \"t:none\"",
            )
            .expect("test rules are valid");
        let waf = parser.into_waf().expect("test WAF compiles");
        let mut tx = waf.new_transaction_with_id("duplicate-chain");
        tx.process_uri("/", "POST", "HTTP/1.1");
        tx.add_request_header("content-type", "application/x-www-form-urlencoded");
        tx.process_request_headers();
        tx.process_request_body(b"x");

        let matched = tx.matched_rules().first().expect("chain matched");
        assert_eq!(matched.matches.len(), 2);
        let mut collective = CollectiveMatches::default();
        collective.push(matched.matches[0].clone());
        assert!(is_multiphase_double_evaluation(
            &tx,
            1,
            &mut collective,
            &matched.matches[1]
        ));
        assert_eq!(
            collective.values.len(),
            1,
            "a duplicate was removed from the candidate chain"
        );
        assert_eq!(
            collective.index.as_ref().map(|index| index.level_counts.as_slice()),
            Some([1].as_slice()),
            "the depth falls back with the removed duplicate"
        );

        let mut changed = matched.matches[1].clone();
        changed.value = b"different".to_vec();
        assert!(!is_multiphase_double_evaluation(&tx, 1, &mut collective, &changed));
        assert_eq!(collective.values.len(), 2);
    }

    #[test]
    fn counted_duplicate_check_matches_the_quadratic_oracle() {
        // Generated chains of 1 to 4 levels over few variables and values, so parts repeat: records
        // of the rule, of another rule and of other depths, missing levels, operatorless level 0
        // parts on both sides, duplicates popped mid-sequence and a rule recorded during the evaluation.
        const PARENT: i32 = 7;
        const VARIABLES: [RuleVariable; 3] = [RuleVariable::ArgsGet, RuleVariable::ArgsPost, RuleVariable::Unknown];
        const VALUES: [&str; 2] = ["a", ""];
        fn part(rng: &mut fastrand::Rng, level: usize) -> MatchData {
            if rng.u8(..10) == 0 {
                // Go's zero-valued match of an operatorless link, recorded and collected at level 0.
                return MatchData::new_empty();
            }
            let mut matched = MatchData::new(
                VARIABLES[rng.usize(..VARIABLES.len())],
                // Now and then another key, which does not repeat a `"k"`.
                if rng.u8(..8) == 0 { "K" } else { "k" },
                VALUES[rng.usize(..VALUES.len())],
            );
            matched.chain_level = level;
            matched
        }
        fn record(tx: &mut Transaction, rng: &mut fastrand::Rng, depth: usize) {
            let mut rule = RuleMetadata::new();
            rule.id = if rng.u8(..4) == 0 { PARENT + 1 } else { PARENT };
            let depth = if rng.u8(..4) == 0 { rng.usize(..4) } else { depth };
            let mut matches = Vec::new();
            for level in 0..=depth {
                // One level in six is missing, as an operatorless link leaves it.
                let parts = if rng.u8(..6) == 0 { 0 } else { rng.usize(1..=3) };
                matches.extend((0..parts).map(|_| part(rng, level)));
            }
            if !matches.is_empty() {
                tx.record_match(rule, matches, None);
            }
        }

        let waf = Parser::new().into_waf().expect("empty WAF compiles");
        let mut rng = fastrand::Rng::with_seed(0x0058_3308);
        let (mut checks, mut duplicates) = (0_usize, 0_usize);
        for case in 0..3_000 {
            let mut tx = waf.new_transaction_with_id("multiphase-differential");
            let depth = rng.usize(1..4);
            for _ in 0..rng.usize(..=3) {
                record(&mut tx, &mut rng, depth);
            }
            let mut oracle = Vec::new();
            let mut collective = CollectiveMatches::default();
            for step in 0..rng.usize(1..=24) {
                match rng.u8(..12) {
                    0 => {
                        let matched = MatchData::new_empty();
                        oracle.push(matched.clone());
                        collective.push(matched);
                    },
                    1 => record(&mut tx, &mut rng, depth),
                    _ => {
                        let level = rng.usize(..=depth);
                        let matched = part(&mut rng, level);
                        let expected = oracle_double_evaluation(&tx, PARENT, &mut oracle, &matched);
                        let actual = is_multiphase_double_evaluation(&tx, PARENT, &mut collective, &matched);
                        assert_eq!(actual, expected, "case {case} step {step}: {matched:?}");
                        checks += 1;
                        duplicates += usize::from(expected);
                    },
                }
                assert_eq!(collective.values, oracle, "case {case} step {step}");
                if let Some(index) = &collective.index {
                    assert_eq!(
                        index.depth(),
                        matched_chain_depth(&oracle),
                        "case {case} step {step}: depth"
                    );
                }
            }
        }
        assert!(
            duplicates > 1_000 && checks - duplicates > 1_000,
            "the generated inputs exercise both answers: {duplicates} duplicates in {checks} checks"
        );
    }

    /// Duplicate-check work for the phase 2 pass of `rules` over `get` query and `post` body arguments.
    fn phase_two_check_work(rules: &str, get: usize, post: usize, value: &str) -> usize {
        let mut parser = Parser::new();
        parser.config_mut().multiphase_evaluation = true;
        parser.from_string(rules).expect("test rules are valid");
        let waf = parser.into_waf().expect("test WAF compiles");
        let mut tx = waf.new_transaction_with_id("multiphase-linear");
        tx.process_uri("/", "POST", "HTTP/1.1");
        for index in 0..get {
            tx.add_get_argument(format!("g{index}"), format!("{value}g{index}"));
        }
        tx.process_request_headers();
        for index in 0..post {
            tx.add_post_argument(format!("p{index}"), format!("{value}p{index}"));
        }
        CHECK_WORK.with(|work| work.set(0));
        tx.process_request_body(b"");
        CHECK_WORK.with(std::cell::Cell::get)
    }

    #[test]
    fn multiphase_chain_link_cost_must_be_linear_in_matches() {
        // Work units per argument. Each argument is collected at most twice (parent and link match),
        // looked up once in each of the rule's few earlier records and indexed once per record:
        // 1.0 to 4.8 units at the sizes below. Re-indexing the records at every link match instead
        // of once per evaluation costs about M units per argument (over 100 here).
        const PER_ARGUMENT: usize = 8;

        // A chain link matching N values, with no earlier record of the rule.
        let single = "SecRule REQUEST_URI \"@rx .\" \"id:2,phase:2,pass,nolog,chain\"\n\
                      SecRule ARGS_POST \"@rx 1\" \"t:none\"";
        let base = phase_two_check_work(single, 0, 300, "1");
        let doubled = phase_two_check_work(single, 0, 600, "1");
        assert!(base > 300, "every link match is checked: {base}");
        assert!(
            doubled <= base.saturating_mul(5) / 2 && doubled <= PER_ARGUMENT * 600,
            "doubling the link matches took the duplicate-check work from {base} to {doubled}"
        );

        // M values recorded in phase 1, then N new link matches in phase 2.
        // Doubling N and M together catches N x M work, which grows only 2x per dimension.
        let across = "SecRule ARGS_GET|ARGS_POST \"@rx x\" \"id:3,phase:2,pass,nolog,chain\"\n\
                      SecRule MATCHED_VARS \"@rx x\" \"t:none\"";
        let base = phase_two_check_work(across, 50, 300, "x");
        assert!(base <= PER_ARGUMENT * 350, "M=50 N=300: {base}");
        for (get, post) in [(50, 600), (100, 300), (100, 600)] {
            let work = phase_two_check_work(across, get, post, "x");
            assert!(
                work <= base.saturating_mul(5) / 2 && work <= PER_ARGUMENT * (get + post),
                "M={get} N={post}: doubling took the duplicate-check work from {base} to {work}"
            );
        }
    }

    #[test]
    fn flood_is_blocked_in_both_modes() {
        // CRS 944120 and the 949110 threshold, reduced: cookies and XML values that match the parent
        // and its MATCHED_VARS link. The verdict does not depend on the mode.
        let rules = "SecRuleEngine On\nSecRequestBodyAccess On\n\
            SecAction \"id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=XML\"\n\
            SecRule ARGS|ARGS_NAMES|REQUEST_COOKIES|REQUEST_COOKIES_NAMES|REQUEST_BODY|REQUEST_HEADERS|\
            !REQUEST_HEADERS:Cookie|XML:/*|XML://@* \
            \"@rx (?:clonetransform|xmldecod)er|f(?:orclosure|ilewriter)|in(?:stantiate(?:factory|transformer)|\
            vokertransformer)|(?:prototype(?:clone|serialization)factor|getpropert)y|whileclosure\" \
            \"id:944120,phase:2,block,t:none,t:lowercase,chain\"\n\
            SecRule MATCHED_VARS \"@rx (?:runtime|processbuilder)\" \
            \"setvar:'tx.rce_score=+5',setvar:'tx.inbound_anomaly_score_pl1=+5'\"\n\
            SecRule TX:INBOUND_ANOMALY_SCORE_PL1 \"@ge 5\" \"id:949110,phase:2,deny,status:403\"";
        let cookie: String = (0..100).map(|index| format!("a=xmldecoder runtime{index}; ")).collect();
        let inner: String = (0..400)
            .map(|index| format!("xmldecoder runtime v{index}<i/>"))
            .collect();
        let body = format!("<r>{inner}</r>");
        for multiphase in [false, true] {
            let mut parser = Parser::new();
            parser.config_mut().multiphase_evaluation = multiphase;
            parser.from_string(rules).expect("reduced CRS rules are valid");
            let waf = parser.into_waf().expect("reduced CRS WAF compiles");
            let mut tx = waf.new_transaction_with_id("multiphase-flood");
            tx.process_uri("/x", "POST", "HTTP/1.1");
            tx.add_request_header("Content-Type", "application/xml");
            tx.add_request_header("Cookie", &cookie);
            tx.process_request_headers();
            tx.process_request_body(body.as_bytes());
            let interruption = tx.interruption().expect("the flood is blocked");
            assert_eq!(
                (interruption.rule_id, interruption.status),
                (949_110, 403),
                "multiphase={multiphase}"
            );
        }
    }

    #[test]
    fn duplicate_chain_match_does_not_repeat_nondisruptive_actions() {
        let mut parser = Parser::new();
        parser.config_mut().multiphase_evaluation = true;
        parser
            .from_string(
                "SecRule REQUEST_URI \"@contains /\" \"id:1,phase:2,pass,chain\"\n\
                 SecRule REQUEST_URI \"@contains /\" \"setvar:tx.counter=+1\"\n\
                 SecRule TX:counter \"@eq 1\" \"id:2,phase:2,deny,status:403\"\n\
                 SecRule TX:counter \"@eq 2\" \"id:3,phase:2,deny,status:500\"",
            )
            .expect("test rules are valid");
        let waf = parser.into_waf().expect("test WAF compiles");
        let mut tx = waf.new_transaction_with_id("duplicate-chain-actions");
        tx.process_uri("/", "GET", "HTTP/1.1");
        tx.process_request_headers();
        let interruption = tx.process_request_body(b"").expect("counter rule interrupts");

        assert_eq!(interruption.rule_id, 2);
        assert_eq!(interruption.status, 403);
        assert_eq!(
            tx.matched_rules()
                .iter()
                .map(|matched| matched.rule.id)
                .collect::<Vec<_>>(),
            [1, 2]
        );
    }

    #[test]
    fn top_level_match_runs_nondisruptive_actions_in_each_phase() {
        let mut parser = Parser::new();
        parser.config_mut().multiphase_evaluation = true;
        parser
            .from_string(
                "SecRequestBodyAccess On\n\
                 SecRule ARGS \"@streq yes\" \"id:2,phase:2,pass,setvar:tx.count=+1\"\n\
                 SecRule TX:count \"@eq 2\" \"id:3,phase:2,deny,status:403\"",
            )
            .expect("test rules are valid");
        let waf = parser.into_waf().expect("test WAF compiles");
        let mut tx = waf.new_transaction_with_id("top-level-multiphase-actions");
        tx.process_uri("/?a=yes", "POST", "HTTP/1.1");
        tx.add_request_header("content-type", "application/x-www-form-urlencoded");
        tx.process_request_headers();

        let interruption = tx.process_request_body(b"b=yes").expect("counter rule interrupts");
        assert_eq!(interruption.rule_id, 3);
        assert_eq!(tx.get_variable(RuleVariable::TX, Some("count")).as_deref(), Some("2"));
    }

    /// The id of the interrupting rule of one request with a query, a form body, an optional path
    /// argument `user=attack` added by the integrator before the given phase, and response headers.
    fn decision(rules: &str, multiphase: bool, uri: &str, body: &str, path_argument_before: u8) -> Option<i32> {
        let mut parser = Parser::new();
        parser.config_mut().multiphase_evaluation = multiphase;
        parser
            .from_string(&format!("SecRequestBodyAccess On\n{rules}"))
            .expect("test rules are valid");
        let waf = parser.into_waf().expect("test WAF compiles");
        let mut tx = waf.new_transaction_with_id("multiphase-parity");
        tx.process_uri(uri, "POST", "HTTP/1.1");
        tx.add_request_header("content-type", "application/x-www-form-urlencoded");
        if path_argument_before == 1 {
            tx.add_path_argument("user", "attack");
        }
        tx.process_request_headers();
        if path_argument_before == 2 {
            tx.add_path_argument("user", "attack");
        }
        tx.process_request_body(body.as_bytes());
        tx.add_response_header("x-path", "/u/attack");
        tx.process_response_headers(200, "HTTP/1.1");
        tx.interruption().map(|interruption| interruption.rule_id)
    }

    const DENY: Option<i32> = Some(1);
    const PASS: Option<i32> = None;
    fn rule(targets: &str, operator: &str, phase: u8) -> String {
        format!("SecRule {targets} \"{operator}\" \"id:1,phase:{phase},deny\"")
    }

    fn attack(targets: &str, phase: u8) -> String {
        rule(targets, "@contains attack", phase)
    }

    fn ctl(target: &str, rules: &str) -> String {
        format!("SecAction \"id:3,phase:1,pass,ctl:ruleRemoveTargetById=1;{target}\"\n{rules}")
    }

    fn update(target: &str, rules: &str) -> String {
        format!("{rules}\nSecRuleUpdateTargetById 1 \"{target}\"")
    }

    /// Name, rules, URI, body, path argument phase, and the decision with multiphase off and on.
    type Case<'a> = (&'a str, String, &'a str, &'a str, u8, Option<i32>, Option<i32>);

    fn assert_decisions(cases: &[Case<'_>]) {
        for (name, rules, uri, body, path_argument_before, off, on) in cases {
            for (multiphase, expected) in [(false, off), (true, on)] {
                assert_eq!(
                    decision(rules, multiphase, uri, body, *path_argument_before),
                    *expected,
                    "{name}, multiphase={multiphase}"
                );
            }
        }
    }

    #[test]
    fn multiphase_path_arguments_and_exclusions_decide_as_without_it() {
        let restpath = |phase: u8| format!("SecRule REQUEST_URI \"@restpath /u/{{user}}\" \"id:2,phase:{phase},pass\"");
        // Behind a body argument, so that it runs in phase 2 with multiphase on too.
        let late = "SecRule ARGS_POST:q \"@streq go\" \"id:2,phase:2,pass,chain\"\n\
                    SecRule REQUEST_URI \"@restpath /u/{user}\"";

        #[rustfmt::skip]
        let cases = [
            ("args, path argument", attack("ARGS", 2), "/", "", 1, DENY, DENY),
            ("args, path argument, phase 1", attack("ARGS", 1), "/", "", 1, DENY, DENY),
            ("args, path argument, phase 2 host", attack("ARGS", 2), "/", "", 2, DENY, DENY),
            ("args, path argument, response phase", attack("ARGS", 3), "/", "", 1, DENY, DENY),
            ("args, restpath in phase 1", format!("{}\n{}", restpath(1), attack("ARGS", 2)), "/u/attack", "", 0, DENY, DENY),
            ("args, restpath in phase 2", format!("{late}\n{}", attack("ARGS", 2)), "/u/attack", "q=go", 0, DENY, DENY),
            ("args_path, restpath in phase 2", format!("{late}\n{}", attack("ARGS_PATH:user", 2)), "/u/attack", "q=go", 0, DENY, DENY),
            ("count of a path argument added after phase 2's read", format!("{}\n{late}", rule("&ARGS:user", "@eq 1", 3)), "/u/attack", "q=go", 0, DENY, DENY),
            ("count of a path argument added in a response phase", format!("SecRule RESPONSE_HEADERS:x-path \"@restpath /u/{{user}}\" \"id:2,phase:3,pass\"\n{}", rule("&ARGS", "@gt 0", 3)), "/", "", 0, DENY, DENY),
            ("args_path, phase 2 host", attack("ARGS_PATH", 2), "/", "", 2, DENY, DENY),
            ("args_names, path name", rule("ARGS_NAMES", "@streq user", 2), "/", "", 1, DENY, DENY),
            ("regex selector, path", attack("ARGS:/^us/|!ARGS:blocked", 2), "/", "", 1, DENY, DENY),
            ("regex selector, query", attack("ARGS:/^q/|!ARGS:qx", 2), "/?q=attack", "", 0, DENY, DENY),
            ("regex selector, body", attack("ARGS:/^q/|!ARGS:qx", 2), "/", "q=attack", 0, DENY, DENY),
            ("regex selector and negation", attack("ARGS:/^q/|!ARGS:qx", 2), "/?qx=attack&z=attack", "qx=attack&z=attack", 0, PASS, PASS),
            ("args selector, path argument", attack("ARGS:user", 2), "/", "", 1, DENY, DENY),
            ("query argument", attack("ARGS", 2), "/?q=attack", "", 0, DENY, DENY),
            ("body argument", attack("ARGS", 2), "/", "q=attack", 0, DENY, DENY),
            ("!ARGS:user", attack("ARGS|!ARGS:user", 2), "/", "", 1, PASS, PASS),
            ("!ARGS_NAMES:user", rule("ARGS_NAMES|!ARGS_NAMES:user", "@streq user", 2), "/", "", 1, PASS, PASS),
            ("!ARGS_NAMES:user keeps the value", attack("ARGS|!ARGS_NAMES:user", 2), "/", "", 1, DENY, DENY),
            ("!ARGS_PATH:user leaves ARGS alone", attack("ARGS|!ARGS_PATH:user", 2), "/", "", 1, DENY, DENY),
            ("!ARGS:user leaves ARGS_PATH alone", attack("ARGS_PATH|ARGS|!ARGS:user", 2), "/", "", 1, DENY, DENY),
            ("ctl ARGS:user", ctl("ARGS:user", &attack("ARGS", 2)), "/", "", 1, PASS, PASS),
            ("ctl ARGS_NAMES:user", ctl("ARGS_NAMES:user", &rule("ARGS_NAMES", "@streq user", 2)), "/", "", 1, PASS, PASS),
            ("ctl ARGS:user leaves ARGS_PATH alone", ctl("ARGS:user", &attack("ARGS|ARGS_PATH", 2)), "/", "", 1, DENY, DENY),
            ("update target ARGS:user", update("!ARGS:user", &attack("ARGS", 2)), "/", "", 1, PASS, PASS),
            ("update target ARGS_NAMES:user", update("!ARGS_NAMES:user", &rule("ARGS_NAMES", "@streq user", 2)), "/", "", 1, PASS, PASS),
        ];
        assert_decisions(&cases);
    }

    #[test]
    fn multiphase_counts_and_late_variables() {
        const MORE: &str = "d=4&e=5&f=6";
        // Counts how often the targets of rule 4 match, and denies on a second time.
        let once = |targets: &str| {
            format!(
                "SecAction \"id:5,phase:1,pass,setvar:tx.x=yes\"\n\
                 SecRule {targets} \"@streq yes\" \"id:4,phase:2,pass,setvar:tx.score=+1\"\n\
                 {}",
                rule("TX:score", "@gt 1", 2)
            )
        };

        let chain = |starter: &str, link: &str| {
            format!(
                "SecAction \"id:4,phase:1,pass,setenv:x=yes\"\n\
                 SecAction \"id:5,phase:2,pass,setenv:x=no\"\n\
                 SecRule {starter} \"id:1,phase:2,deny,chain\"\n\
                 SecRule {link} \"t:none\""
            )
        };
        #[rustfmt::skip]
        let cases = [
            ("count over query and body", rule("&ARGS", "@gt 4", 2), "/?a=1&b=2&c=3", MORE, 0, DENY, DENY),
            ("count of names", rule("&ARGS_NAMES", "@gt 4", 2), "/?a=1&b=2&c=3", MORE, 0, DENY, DENY),
            ("count of one key", rule("&ARGS:a", "@gt 1", 2), "/?a=1", "a=2", 0, DENY, DENY),
            ("count with an updated target", update("!ARGS:a", &rule("&ARGS", "@eq 5", 2)), "/?a=1&b=2&c=3", MORE, 0, DENY, DENY),
            ("count with a ctl removal", ctl("ARGS:a", &rule("&ARGS", "@gt 5", 2)), "/?a=1&b=2&c=3", MORE, 0, PASS, PASS),
            ("count is not zero with a body argument", rule("&ARGS", "@eq 0", 2), "/", "a=1", 0, PASS, PASS),
            ("count with a path argument", rule("&ARGS", "@eq 4", 2), "/?a=1&b=2&c=3", "", 1, DENY, DENY),
            ("count in phase 1", rule("&ARGS", "@eq 3", 1), "/?a=1&b=2&c=3", MORE, 0, DENY, DENY),
            ("count in phase 1, query only", rule("&ARGS", "@gt 2", 1), "/?a=1&b=2&c=3", "", 0, DENY, DENY),
            ("count in a response phase", rule("&ARGS", "@gt 5", 3), "/?a=1&b=2&c=3", MORE, 0, DENY, DENY),
            ("count in a response phase adds in both phases", format!(
                "SecRule &ARGS \"@gt 0\" \"id:2,phase:3,pass,setvar:tx.score=+1\"\n{}", rule("TX:score", "@gt 1", 3)), "/?a=1", "", 0, PASS, DENY),
            ("count in a chain link", 
                "SecAction \"id:5,phase:1,pass,setvar:tx.max=4\"\n\
                 SecRule &TX:max \"@eq 1\" \"id:1,phase:2,deny,chain\"\n\
                 SecRule &ARGS \"@gt %{tx.max}\" \"t:none\"".to_owned(), "/?a=1&b=2&c=3", MORE, 0, DENY, DENY),
            ("chain starter on a path argument", chain("ARGS \"@contains attack\"", "REQUEST_METHOD \"@streq POST\""), "/", "", 1, DENY, DENY),
            ("chain link on a path argument", chain("REQUEST_METHOD \"@streq POST\"", "ARGS \"@contains attack\""), "/", "", 1, DENY, DENY),
            // With multiphase on only: a rule also runs after or before its own phase.
            ("phase 1 count, body arguments", rule("&ARGS", "@gt 2", 1), "/", "a=1&b=2&c=3", 0, PASS, DENY),
            ("phase 1 count of names, body arguments", rule("&ARGS_NAMES", "@gt 2", 1), "/", "a=1&b=2&c=3", 0, PASS, DENY),
            ("phase 1 count adds in both phases", format!(
                "SecRule &ARGS \"@gt 0\" \"id:2,phase:1,pass,setvar:tx.score=+1\"\n{}", rule("TX:score", "@eq 2", 2)), "/?a=1", "", 0, PASS, DENY),
            ("phase 1 rule, body argument", attack("ARGS", 1), "/", "q=attack", 0, PASS, DENY),
            ("phase 1 rule, tx set in phase 2", format!(
                "SecAction \"id:4,phase:2,pass,setvar:tx.f=yes\"\n{}", rule("TX:f|ARGS_POST", "@streq yes", 1)), "/", "", 0, PASS, DENY),
            ("phase 1 rule, argument limit of the body", format!(
                "SecArgumentsLimit 1\n{}", rule("ARGUMENTS_LIMIT_REACHED|ARGS_POST:none", "@streq 1", 1)), "/", "a=2&b=3", 0, PASS, DENY),
            ("phase 1 rule, env set in phase 2", format!(
                "SecAction \"id:4,phase:2,pass,setenv:x=yes\"\n{}", rule("ENV:x|ARGS_POST", "@streq yes", 1)), "/", "", 0, PASS, PASS),
            ("chain link read with the headers", chain("REQUEST_METHOD \"@streq POST\"", "ENV:x|ARGS_POST \"@streq yes\""), "/", "", 0, PASS, DENY),
            ("chain starter count read with the headers", chain("&ARGS \"@eq 1\"", "REQUEST_METHOD \"@streq POST\""), "/?a=1", "b=2", 0, PASS, DENY),
            ("combined size with a body", rule("ARGS_COMBINED_SIZE", "@gt 256", 2), "/", &format!("a={}", "x".repeat(300)), 0, DENY, DENY),
            ("env set in phase 2", format!(
                "SecAction \"id:4,phase:2,pass,setenv:x=yes\"\n{}", rule("ENV:x", "@streq yes", 2)), "/", "", 0, DENY, DENY),
            ("tx is read once", once("TX:x|ARGS_GET"), "/", "", 0, PASS, PASS),
            ("env is read once", format!("SecAction \"id:6,phase:1,pass,setenv:x=yes\"\n{}", once("ENV:x|ARGS_GET")), "/", "", 0, PASS, PASS),
        ];
        assert_decisions(&cases);
    }

    #[test]
    fn multiphase_waits_for_the_variables_in_macros() {
        const METHOD: &str = "REQUEST_METHOD \"@streq POST\"";
        // A chain of rule 1, with `operator` on the link at `position` of three.
        fn chain(position: usize, operator: &str) -> String {
            let mut operators = ["@streq POST"; 3];
            if let Some(slot) = operators.get_mut(position) {
                *slot = operator;
            }
            let [starter, middle, last] = operators;
            format!(
                "SecRule REQUEST_METHOD \"{starter}\" \"id:1,phase:2,deny,chain\"\n\
                 SecRule REQUEST_METHOD \"{middle}\" \"chain\"\n\
                 SecRule REQUEST_METHOD \"{last}\""
            )
        }
        let method = |operator: &str, phase| rule("REQUEST_METHOD", operator, phase);
        let set = |target: &str, action: &str| format!("SecRule {target} \"id:2,phase:2,pass,{action}\"");
        let read = |actions: &str, variable: &str| format!("{actions}\n{}", rule(variable, "@streq attack", 2));
        let user = "setvar:tx.u=%{ARGS_POST.u}";
        let tx_chain = format!(
            "SecRule ARGS_POST:u \"@streq attack\" \"id:2,phase:2,pass,chain\"\n\
             SecRule {METHOD} \"setvar:tx.m=POST\""
        );
        // A phase 1 rule that sees what rule 2 set only if rule 2 ran with the headers.
        let early = |operator: &str, action: &str| {
            format!(
                "SecRule REQUEST_METHOD \"{operator}\" \"id:2,phase:2,pass,{action}\"\n{}",
                rule("TX:early", "@eq 1", 1)
            )
        };
        // A phase 2 rule run with the headers would use up the `skip` of rule 2 and turn the engine off.
        let skip = format!(
            "SecRule {METHOD} \"id:2,phase:1,pass,skip:1\"\n\
             SecRule REQUEST_METHOD \"@streq %{{ARGS_POST.m}}\" \"id:5,phase:2,pass\"\n\
             SecAction \"id:3,phase:1,pass,ctl:ruleEngine=Off\"\n{}",
            rule("REQUEST_METHOD", "@streq POST", 1)
        );
        // Rule 1 must not run, in `DetectionOnly`, before the `ctl` of rule 2.
        let ctl = |rule_2: &str| {
            format!(
                "SecRuleEngine DetectionOnly\nSecAction \"id:4,phase:1,pass,setvar:tx.m=POST,setenv:m=POST\"\n{rule_2}\n{}",
                method("@streq POST", 2)
            )
        };
        let ctl_rule =
            |operator: &str| format!("SecRule REQUEST_METHOD \"{operator}\" \"id:2,phase:2,pass,ctl:ruleEngine=On\"");
        let ctl_chain = format!(
            "SecRule REQUEST_METHOD \"@streq %{{tx.m}}\" \"id:2,phase:2,pass,chain\"\n\
             SecRule {METHOD} \"ctl:ruleEngine=On\""
        );

        let negated_ctl = "SecRule ARGS_GET \"!@streq %{ARGS_POST.b}\" \"id:2,phase:2,pass,ctl:ruleEngine=On\"";

        #[rustfmt::skip]
        let cases = [
            ("operator, body", method("@streq %{ARGS_POST.m}", 2), "/", "m=POST", 0, DENY, DENY),
            ("negated operator, body", method("!@streq %{ARGS_POST.m}", 2), "/", "m=POST", 0, PASS, PASS),
            ("negated operator, response", rule("REQUEST_URI", "!@streq %{RESPONSE_HEADERS.x-path}", 3), "/u/attack", "", 0, PASS, PASS),
            ("negated pm, body", method("!@pm %{ARGS_POST.m}", 2), "/", "m=GET", 0, DENY, DENY),
            ("within, body", method("@within %{ARGS_POST.m}", 2), "/", "m=POST", 0, DENY, DENY),
            ("updated target", update("REQUEST_METHOD", &rule("ARGS_POST:none", "@streq %{ARGS_POST.m}", 2)), "/", "m=POST", 0, DENY, DENY),
            ("setvar, body", read(&set(METHOD, user), "TX:u"), "/", "u=attack", 0, DENY, DENY),
            ("setvar key, body", read(&set(METHOD, "setvar:tx.%{ARGS_POST.u}=attack"), "TX:k"), "/", "u=k", 0, DENY, DENY),
            ("setenv, body", read(&set(METHOD, "setenv:u=%{ARGS_POST.u}"), "ENV:u"), "/", "u=attack", 0, DENY, DENY),
            ("chain setvar, body", read(&format!("SecRule {METHOD} \"id:2,phase:2,pass,chain\"\nSecRule {METHOD} \"{user}\""), "TX:u"), "/", "u=attack", 0, DENY, DENY),
            ("starter", chain(0, "!@streq %{ARGS_POST.m}"), "/", "m=POST", 0, PASS, PASS),
            ("middle link", chain(1, "!@streq %{ARGS_POST.m}"), "/", "m=POST", 0, PASS, PASS),
            ("last link", chain(2, "!@streq %{ARGS_POST.m}"), "/", "m=POST", 0, PASS, PASS),
            ("last link matches", chain(2, "@streq %{ARGS_POST.m}"), "/", "m=POST", 0, DENY, DENY),
            ("tx set in phase 2", format!("SecAction \"id:4,phase:2,pass,setvar:tx.m=POST\"\n{}", method("@streq %{tx.m}", 2)), "/", "", 0, DENY, DENY),
            ("tx set by a chain", format!("{tx_chain}\n{}", method("@streq %{tx.m}", 2)), "/", "u=attack", 0, DENY, DENY),
            ("skip of phase 1", skip, "/", "m=POST", 0, DENY, DENY),
            // With multiphase on only: what still runs early, or past its phase.
            ("tx in setvar runs early", early("@streq POST", "setvar:tx.early=1%{tx.none}"), "/", "", 0, PASS, DENY),
            ("macro ready with its target runs early", early("@streq %{REQUEST_METHOD}", "setvar:tx.early=1"), "/", "", 0, PASS, DENY),
            ("msg and logdata macros run early", early("@streq POST", "setvar:tx.early=1,msg:'%{ARGS_POST.m}',logdata:'%{ARGS_POST.m}'"), "/", "", 0, PASS, DENY),
            ("phase 1 rule, body macro", method("!@streq %{ARGS_POST.m}", 1), "/", "m=POST", 0, DENY, DENY),
            ("phase 1 rule, body target and macro", rule("ARGS_POST:a", "@streq %{ARGS_POST.b}", 1), "/", "a=x&b=x", 0, PASS, DENY),
            ("ctl behind a negated body macro", ctl(negated_ctl), "/?q=attack", "", 0, DENY, DENY),
            ("ctl behind a body macro", ctl(&ctl_rule("@streq %{ARGS_POST.m}")), "/", "m=POST", 0, DENY, PASS),
            ("ctl behind a tx macro", ctl(&ctl_rule("@streq %{tx.m}")), "/", "", 0, DENY, DENY),
            ("ctl behind an env macro", ctl(&ctl_rule("@streq %{ENV.m}")), "/", "", 0, DENY, DENY),
            ("ctl on a chain link, tx macro", ctl(&ctl_chain), "/", "", 0, DENY, DENY),
        ];
        assert_decisions(&cases);
    }

    #[test]
    fn multiphase_reads_the_starter_of_a_held_chain_in_later_phases() {
        // The starter waits for the body, and the link target is filled in phase 3.
        let chain = |link: &str, actions: &str| {
            format!(
                "SecRule REQUEST_METHOD \"@streq POST\" \"id:1,phase:3,{actions},chain\"\n\
                 SecRule {link} \"@streq %{{ARGS_POST.p}}\" \"t:none\""
            )
        };
        let flag = format!(
            "SecAction \"id:4,phase:3,pass,setvar:tx.flag=secret\"\n{}",
            chain("TX:flag", "deny")
        );
        // The same values match with the body and again with the response headers.
        let once = format!(
            "SecRule REQUEST_METHOD \"@streq %{{ARGS_POST.m}}\" \"id:2,phase:3,pass,chain\"\n\
             SecRule REQUEST_URI \"@beginsWith /\" \"setvar:tx.s=+1\"\n{}",
            rule("TX:s", "@gt 1", 3)
        );

        let count = "SecAction \"id:4,phase:3,pass,setvar:tx.flag=secret\"\n\
                     SecRule &REQUEST_HEADERS \"@gt 0\" \"id:1,phase:3,deny,chain\"\n\
                     SecRule TX:flag \"@streq %{ARGS_POST.p}\" \"t:none\""
            .to_owned();
        // The last link counts its own matches, so reading the starter in another phase would count twice.
        let again = |value: &str| {
            format!(
                "SecAction \"id:10,phase:1,pass,setvar:tx.s=0\"\n\
                 SecRule REQUEST_METHOD \"@streq POST\" \"id:2,phase:3,pass,chain\"\n\
                 SecRule ARGS_POST:a|TX:s \"@ge 0\" \"setvar:tx.s=+1,setvar:tx.m={value}\"\n{}",
                rule("TX:s", "@gt 1", 3)
            )
        };

        #[rustfmt::skip]
        let cases = [
            ("count starter", count, "/", "p=secret", 0, DENY, DENY),
            ("a macro ready with the link is not a reason to read again", again("%{REQUEST_METHOD}"), "/", "m=POST", 0, PASS, PASS),
            ("a body macro ready with the link is not either", again("%{ARGS_POST.m}"), "/", "m=POST", 0, PASS, PASS),
            ("response header link", chain("REQUEST_HEADERS:x-a|RESPONSE_HEADERS:x-path", "deny"), "/", "p=/u/attack", 0, DENY, DENY),
            ("tx link set in phase 3", flag, "/", "p=secret", 0, DENY, DENY),
            ("a chain repeated in a later phase scores once", once, "/", "m=POST", 0, PASS, PASS),
        ];
        assert_decisions(&cases);
    }

    #[test]
    fn multiphase_waits_for_the_names_a_held_rule_writes() {
        const METHOD: &str = "REQUEST_METHOD \"@streq POST\"";
        // A held chain writes `tx.<name>`; a `setvar` or `setenv` that expands it must not run before.
        let held = |name: &str, action: &str, read: &str| {
            format!(
                "SecRule REQUEST_URI \"@beginsWith /\" \"id:90,phase:2,pass,chain,setvar:tx.{name}=attack\"\n\
                 SecRule {METHOD} \"t:none\"\n\
                 SecRule ARGS_GET \"!@streq zz\" \"id:2,phase:2,pass,{action}\"\n{}",
                rule(read, "@contains attack", 2)
            )
        };
        let second_hop = held("x", "setvar:tx.y=%{tx.x}", "TX:r").replace(
            "SecRule TX:r",
            "SecRule ARGS_GET \"!@streq zz\" \"id:3,phase:2,pass,setvar:tx.r=%{tx.y}\"\nSecRule TX:r",
        );
        let late_writer = format!(
            "SecRule REQUEST_METHOD \"!@streq %{{ARGS_POST.m}}\" \"id:2,phase:3,pass,setvar:tx.x=attack\"\n\
             SecRule {METHOD} \"id:3,phase:3,pass,setvar:tx.r=%{{tx.x}}\"\n{}",
            rule("TX:r", "@streq attack", 3)
        );
        let early = format!(
            "SecRule REQUEST_METHOD \"@streq POST\" \"id:2,phase:2,pass,setvar:tx.early=1%{{tx.b}}\"\n{}",
            rule("TX:early", "@eq 1", 1)
        );
        let other_name = format!(
            "SecRule REQUEST_URI \"@beginsWith /\" \"id:90,phase:2,pass,chain,setvar:tx.a_%{{REQUEST_METHOD}}=1\"\n\
             SecRule {METHOD}\n{early}"
        );
        #[rustfmt::skip]
        let cases = [
            ("setvar of a held tx name", held("x", "setvar:tx.r=%{tx.x}", "TX:r"), "/?q=attack", "", 0, DENY, DENY),
            ("setenv of a held tx name", held("x", "setenv:r=%{tx.x}", "ENV:r"), "/?q=attack", "", 0, DENY, DENY),
            ("held name read in a written name", held("x", "setvar:tx.r_%{tx.x}=attack", "TX:r_attack"), "/?q=attack", "", 0, DENY, DENY),
            ("held name is a macro", held("%{REQUEST_METHOD}", "setvar:tx.r=%{tx.post}", "TX:r"), "/?q=attack", "", 0, DENY, DENY),
            ("held name starts with a macro", held("a_%{REQUEST_METHOD}", "setvar:tx.r=%{tx.a_post}", "TX:r"), "/?q=attack", "", 0, DENY, DENY),
            ("another name keeps the early run", other_name, "/", "", 0, PASS, DENY),
            ("name of a later-phase rule held by a body macro", late_writer, "/", "m=GET", 0, DENY, DENY),
            ("name held through a second rule", second_hop, "/?q=attack", "", 0, DENY, DENY),
        ];
        assert_decisions(&cases);
    }

    #[test]
    fn multiphase_keeps_the_order_of_the_writes_to_a_held_name() {
        // Rule 2 is held by its body macro, rule 3 writes the same name with the headers.
        let writes = |first: &str, second: &str, read: &str, phase: u8| {
            format!(
                "SecRule REQUEST_METHOD \"!@streq %{{ARGS_POST.m}}\" \"id:2,phase:2,pass,setvar:tx.score{first}\"\n\
                 SecRule REQUEST_METHOD \"@streq POST\" \"id:3,phase:2,pass,setvar:tx.score{second}\"\n{}",
                rule("TX:score", read, phase)
            )
        };

        let deleted = format!(
            "SecAction \"id:4,phase:1,pass,setvar:tx.score=5\"\n{}",
            writes("=0", "=+1", "@eq 1", 2).replace("setvar:tx.score=0", "setvar:!tx.score")
        );

        let macro_name = writes("_post=7", "_%{REQUEST_METHOD}=+1", "@ge 8", 2).replace("TX:score ", "TX:score_post ");
        // A removal with a value is still a removal, by the held rule or by the later one.
        let removed = deleted.replace("setvar:!tx.score", "setvar:!tx.score=+0");
        let removes = writes("=+1", "=0", "@eq 0", 2)
            .replace("setvar:tx.score=0", "setvar:!tx.score=+0")
            .replace("TX:score ", "&TX:score ");

        #[rustfmt::skip]
        let cases = [
            ("add to a set name", writes("=7", "=+1", "@ge 8", 2), "/", "m=GET", 0, DENY, DENY),
            ("subtract from a set name", writes("=7", "=-1", "@eq 6", 2), "/", "m=GET", 0, DENY, DENY),
            ("add to a deleted name", deleted, "/", "m=GET", 0, DENY, DENY),
            ("a macro name can meet a held name", macro_name, "/", "m=GET", 0, DENY, DENY),
            ("add to a name removed with a value", removed, "/", "m=GET", 0, DENY, DENY),
            ("remove with a value a name added to", removes, "/", "m=GET", 0, DENY, DENY),
            ("set a name added to", writes("=+1", "=7", "@eq 7", 2), "/", "m=GET", 0, DENY, DENY),
            // With multiphase on only: two additions commute, so the second still runs early.
            ("add to a name added to", writes("=+1", "=+1", "@ge 1", 1), "/", "m=GET", 0, PASS, DENY),
        ];
        assert_decisions(&cases);
    }

    #[test]
    fn multiphase_reads_late_targets_in_their_phase_without_using_a_phase_1_skip() {
        let targets = [
            ("&ARGS", "@gt 0"),
            ("ENV:x", "@streq yes"),
            ("ARGS_PATH", "@streq attack"),
            ("ARGS_COMBINED_SIZE", "@gt 0"),
        ];
        for (target, operator) in targets {
            for phase in [1, 2, 3] {
                let alone = format!(
                    "SecAction \"id:4,phase:1,pass,setenv:x=yes\"\n{}",
                    rule(target, operator, phase)
                );
                // A phase 2 rule that ran with the headers would use up the `skip` of a phase 1 rule.
                let skipped = format!(
                    "SecRule REQUEST_METHOD \"@streq POST\" \"id:2,phase:1,pass,skip:1\"\n\
                     SecRule {target} \"{operator}\" \"id:5,phase:{phase},pass\"\n\
                     SecAction \"id:3,phase:1,pass,ctl:ruleEngine=Off\"\n{}",
                    rule("REQUEST_METHOD", "@streq POST", 1)
                );
                for rules in [alone, skipped] {
                    let skips = rules.contains("skip:1");
                    // A phase 1 rule is the one that `skip` drops.
                    let expected = if skips && phase == 1 { PASS } else { DENY };
                    assert_decisions(&[(target, rules, "/?a=1", "", 1, expected, expected)]);
                }
            }
        }
    }

    #[test]
    fn multiphase_reads_path_arguments_before_the_other_sources() {
        let added = "SecRule ARGS \"@restpath /u/{id}\" \"id:1,phase:1,pass,setvar:tx.hits=+1\"";
        let last = "SecRule ARGS \"@rx .\" \"id:1,phase:1,pass,setvar:tx.last=%{MATCHED_VAR}\"";
        for (rules, variable, multiphase, expected) in [
            // The path argument a rule adds is not one of its own targets.
            (added, "hits", false, "1"),
            (added, "hits", true, "1"),
            // Without multiphase `ARGS` is in the order of arrival, here the path argument last.
            (last, "last", false, "path"),
            (last, "last", true, "/u/%2Fu%2F42"),
        ] {
            let mut parser = Parser::new();
            parser.config_mut().multiphase_evaluation = multiphase;
            parser.from_string(rules).expect("test rules are valid");
            let waf = parser.into_waf().expect("test WAF compiles");
            let mut tx = waf.new_transaction_with_id("multiphase-order");
            tx.process_uri("/?q=/u/%252Fu%252F42", "GET", "HTTP/1.1");
            if variable == "last" {
                tx.add_path_argument("user", "path");
            }
            tx.process_request_headers();
            let value = tx.get_variable(RuleVariable::TX, Some(variable));
            assert_eq!(value.as_deref(), Some(expected), "{variable}, multiphase={multiphase}");
        }
    }

    #[test]
    fn multiphase_takes_a_logging_count_after_an_interruption() {
        for multiphase in [false, true] {
            let mut parser = Parser::new();
            parser.config_mut().multiphase_evaluation = multiphase;
            parser
                .from_string(
                    "SecRule &ARGS \"@gt 0\" \"id:1,phase:5,pass,log\"\n\
                     SecRule REQUEST_METHOD \"@streq GET\" \"id:2,phase:1,deny\"",
                )
                .expect("test rules are valid");
            let waf = parser.into_waf().expect("test WAF compiles");
            let mut tx = waf.new_transaction_with_id("multiphase-logging-count");
            tx.process_uri("/?a=1", "GET", "HTTP/1.1");
            tx.process_request_headers();
            assert!(tx.process_logging().is_ok());
            assert!(
                tx.matched_rules().iter().any(|matched| matched.rule.id == 1),
                "multiphase={multiphase}"
            );
        }
    }

    #[test]
    fn multiphase_chain_repeats_count_once_and_new_keys_count() {
        /// A chain starting at rule 2 and a deny of rule 1 on `tx.<name>`.
        fn chain(links: &[(&str, &str)], deny: &str) -> String {
            let mut rules = String::new();
            for (index, (target, actions)) in links.iter().enumerate() {
                let head = if index == 0 { "id:2,phase:2,pass," } else { "" };
                let next = if index + 1 < links.len() { "chain," } else { "" };
                let directive = if target.is_empty() {
                    "SecAction".to_owned()
                } else {
                    format!("SecRule {target}")
                };
                rules.push_str(&[&directive, " \"", head, next, actions, "\"\n"].concat());
            }
            format!("{rules}SecRule {deny} \"id:1,phase:2,deny\"")
        }
        const METHOD: &str = "REQUEST_METHOD \"@streq POST\"";
        const EVIL: &str = "ARGS \"@streq evil\"";
        const ADD: &str = "setvar:tx.s=+5";
        // A flag cleared by a `SecAction` and set again by one link of a chain.
        fn reset(set: &str, read: &str, links: &[(&str, bool)]) -> String {
            let on = format!("{set}=1");
            let links: Vec<_> = links
                .iter()
                .map(|(target, sets)| (*target, if *sets { on.as_str() } else { "t:none" }))
                .collect();
            let rules = chain(&links, &format!("{read} \"@eq 1\""));
            format!("SecAction \"id:3,phase:2,pass,{set}=0\"\n{rules}")
        }
        // A deny chain with `starter` actions, after a `SecAction` of the same phase.
        let excluded = |action: &str, starter: &str| {
            let pass = if action == "allow" { "" } else { "pass," };
            format!(
                "SecAction \"id:3,phase:2,{pass}{action}\"\n\
                 SecRule REQUEST_METHOD \"@streq POST\" \"id:1,phase:2,deny,chain,{starter}\"\n\
                 SecRule REQUEST_URI \"@beginsWith /\" \"t:none\""
            )
        };
        // A `ctl` on a starter must reach a header rule that runs, only, with the headers.
        let early_ctl = |ctl: &str| {
            format!(
                "SecRule REQUEST_HEADERS:Content-Type \"@contains urlencoded\" \"id:2,phase:2,pass,chain,{ctl}\"\n\
                 SecRule REQUEST_METHOD \"@streq POST\" \"t:none\"\n\
                 SecRule REQUEST_HEADERS:Content-Type \"@contains form\" \"id:1,phase:2,deny\""
            )
        };
        let signals = format!(
            "SecRule ARGS_GET:t \"@streq 1\" \"id:3,phase:1,pass,setvar:tx.signal_tool=1\"\n\
             SecRule ARGS_POST:u \"@streq 1\" \"id:4,phase:2,pass,setvar:tx.signal_user=1\"\n{}",
            chain(
                &[(METHOD, "t:none"), ("TX:/^signal_/ \"@eq 1\"", ADD)],
                "TX:s \"@ge 10\""
            )
        );
        let same_value = |deny| chain(&[(EVIL, "t:none"), ("MATCHED_VARS \"@streq evil\"", ADD)], deny);
        let flag = |links: &[&str]| {
            let mut all: Vec<_> = links.iter().map(|target| (*target, "setvar:tx.f=0")).collect();
            all.push((METHOD, "setvar:tx.f=1"));
            chain(&all, "TX:f \"@eq 1\"")
        };
        let uri = "REQUEST_URI \"@beginsWith /\"";
        let starter_adds = |deny| chain(&[(EVIL, ADD), (METHOD, "t:none")], deny);

        #[rustfmt::skip]
        let cases = [
            ("two TX keys, one value, set in different phases", signals, "/?t=1", "u=1", 0, DENY, DENY),
            ("same value in a query and a body argument", same_value("TX:s \"@ge 10\""), "/?a=evil", "b=evil", 0, DENY, DENY),
            ("a repeated match scores once", same_value("TX:s \"@gt 5\""), "/?a=evil", "", 0, PASS, PASS),
            ("starter does not undo the last link", flag(&[uri]), "/", "", 0, DENY, DENY),
            ("middle link does not undo the last link", flag(&[uri, METHOD]), "/", "", 0, DENY, DENY),
            ("starter and last link score once", chain(&[(uri, ADD), (METHOD, ADD)], "TX:s \"@gt 10\""), "/", "", 0, PASS, PASS),
            ("starter scores each value once", starter_adds("TX:s \"@eq 10\""), "/?a=evil", "b=evil", 0, DENY, DENY),
            ("starter scores no value twice", starter_adds("TX:s \"@gt 10\""), "/?a=evil", "b=evil", 0, PASS, PASS),
            ("a path argument scores once", chain(&[("ARGS \"@streq attack\"", ADD), (METHOD, "t:none")], "TX:s \"@gt 5\""), "/", "", 1, PASS, PASS),
            ("SecAction link", chain(&[(uri, "t:none"), ("", "setvar:tx.s=+1"), (METHOD, "t:none")], "TX:s \"@gt 1\""), "/", "", 0, PASS, PASS),
            ("a count scores once", chain(&[("&ARGS \"@gt 0\"", ADD), (METHOD, "t:none")], "TX:s \"@gt 5\""), "/?a=1", "b=1", 0, PASS, PASS),
            ("starter sets before the last link, with two values", chain(&[(EVIL, "setvar:tx.f=0"), (METHOD, "setvar:tx.f=1")], "TX:f \"@eq 1\""), "/?a=evil", "b=evil", 0, DENY, DENY),
            ("starter sets again after a reset", reset("setvar:tx.a", "TX:a", &[(uri, true), (METHOD, false)]), "/", "", 0, DENY, DENY),
            ("starter sets again after a reset of ENV", reset("setenv:a", "ENV:a", &[(uri, true), (METHOD, false)]), "/", "", 0, DENY, DENY),
            ("middle link sets again after a reset", reset("setvar:tx.a", "TX:a", &[(uri, false), (METHOD, true), (uri, false)]), "/", "", 0, DENY, DENY),
            ("chain without id is not repeated", format!(
                "SecRule {uri} \"phase:2,pass,chain\"\nSecRule {METHOD} \"{ADD}\"\n\
                 SecRule TX:s \"@gt 5\" \"id:1,phase:2,deny\""), "/", "", 0, PASS, PASS),
            // A chain that runs early is not reached by what its own phase does before it.
            ("metadata actions on the starter keep the early run", excluded("ctl:ruleRemoveById=1",
                "t:none,t:lowercase,log,msg:m,tag:t,logdata:d,capture,multiMatch,status:403"), "/", "", 0, PASS, DENY),
            ("removed before a chain with a starter setvar", excluded("ctl:ruleRemoveById=1", ADD), "/", "", 0, PASS, PASS),
            ("allowed before a chain with a starter setvar", excluded("allow", ADD), "/", "", 0, PASS, PASS),
            ("starter ctl turns the engine on in time", format!("SecRuleEngine DetectionOnly\n{}", early_ctl("ctl:ruleEngine=On")), "/", "", 0, DENY, DENY),
            ("starter ctl removes a rule in time", early_ctl("ctl:ruleRemoveById=1"), "/", "", 0, PASS, PASS),
            // Such a link has an operator, so it is no `SecAction`: it must not hold the chain.
            ("starter ctl before a link with every target excluded", format!(
                "SecRuleEngine DetectionOnly\n\
                 SecRule REQUEST_URI \"@beginsWith /\" \"id:2,phase:2,pass,chain,ctl:ruleEngine=On\"\n\
                 SecRule !ARGS:a \"@streq x\" \"t:none\"\n{}", rule("REQUEST_URI", "@beginsWith /", 2)), "/", "", 0, DENY, DENY),
            ("phase 1 chain with a body target and a starter setvar", format!(
                "SecRule {METHOD} \"id:1,phase:1,deny,chain,{ADD}\"\nSecRule &ARGS_POST \"@eq 0\" \"t:none\""), "/", "", 0, DENY, DENY),
        ];
        assert_decisions(&cases);
    }

    #[test]
    fn a_later_phase_chain_with_a_starter_setvar_denies_in_its_own_phase() {
        for phase in [3, 4] {
            let mut parser = Parser::new();
            parser.config_mut().multiphase_evaluation = true;
            parser
                .from_string(&format!(
                    "SecRule REQUEST_URI \"@streq /\" \"id:1,phase:{phase},deny,chain,setvar:tx.a=1\"\n\
                     SecRule REQUEST_METHOD \"@streq GET\" \"t:none\""
                ))
                .expect("test rules are valid");
            let waf = parser.into_waf().expect("test WAF compiles");
            let mut tx = waf.new_transaction_with_id("multiphase-late-chain");
            tx.process_uri("/", "GET", "HTTP/1.1");
            assert!(tx.process_request_headers().is_none(), "phase {phase}");
            assert!(tx.process_request_body(b"").is_none(), "phase {phase}");
            let mut interruption = tx.process_response_headers(200, "HTTP/1.1");
            if phase == 4 {
                assert!(interruption.is_none());
                interruption = tx.process_response_body(b"");
            }
            assert_eq!(interruption.map(|found| found.rule_id), Some(1), "phase {phase}");
        }
    }

    #[test]
    fn chain_phase_unknown_variable_does_not_open_the_root_gate() {
        let mut parser = Parser::new();
        parser.config_mut().multiphase_evaluation = true;
        parser
            .from_string(
                "SecRequestBodyAccess On\n\
                 SecRule REQUEST_URI \"@streq /\" \"id:10,phase:1,pass,setvar:tx.flag=yes\"\n\
                 SecRule ARGS_POST:foo \"@streq yes\" \"id:11,phase:2,pass,chain\"\n\
                 SecRule TX:flag \"@streq yes\" \"t:none,setvar:tx.count=+1\"",
            )
            .expect("test rules are valid");
        let waf = parser.into_waf().expect("test WAF compiles");
        let mut tx = waf.new_transaction_with_id("chain-phase-unknown-gate");
        tx.process_uri("/", "GET", "HTTP/1.1");
        tx.add_post_argument("foo", "yes");

        tx.process_request_headers();
        assert!(tx.matched_rules().iter().all(|matched| matched.rule_id() != 11));
        assert_eq!(tx.get_variable(RuleVariable::TX, Some("count")), None);

        tx.process_request_body(b"");
        assert!(tx.matched_rules().iter().any(|matched| matched.rule_id() == 11));
        assert_eq!(tx.get_variable(RuleVariable::TX, Some("count")).as_deref(), Some("1"));
    }
}
