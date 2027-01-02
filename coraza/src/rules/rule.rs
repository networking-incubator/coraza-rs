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

//! Compiled SecLang rule data.

use std::{borrow::Cow, mem::size_of};

use crate::{
    actions::{ActionImplementation, ActionType, CompiledAction, Effect, RuleMetadata},
    collection::{MATCH_SLOT_BYTES, MatchData, MatchLocation, allocation_bytes, match_key_bytes},
    debug_log::{DebugEvent, DebugField, DebugLevel},
    operators::{Macro, OperatorOutcome, Outputs},
    rules::{
        Reading, RuleOperator, TransformationValue, VariableSpec,
        multiphase::{
            CollectiveMatches, is_multiphase_double_evaluation, multiphase_skip_variable, read_in_part,
            starts_with_headers,
        },
        plain_names_missed,
    },
    transaction::Transaction,
    transformations::{TransformationError, lowercase},
    types::{RulePhase, RuleVariable},
};

/// A rule compiled from SecLang for transaction evaluation.
#[derive(Debug, Clone)]
pub(crate) struct Rule {
    /// Rule metadata compiled from actions.
    metadata: RuleMetadata,
    /// Variables inspected by this rule.
    variables: Vec<VariableSpec>,
    /// Operator that checks selected variable values.
    pub(crate) operator: Option<RuleOperator>,
    /// Actions retained for transaction evaluation.
    actions: Vec<CompiledAction>,
    /// Phases inferred from the declared phase and selected variables.
    pub(crate) inferred_phases: u8,
    /// Earliest phase at which a complete chain can be evaluated; a rule without a chain reads nothing before it.
    pub(crate) chain_min_phase: RulePhase,
    /// The operator as written, for the macros in its argument, until the rules are finalized.
    pub(crate) operator_text: String,
    /// Whether this rule's own variables include a phase-unknown variable.
    pub(crate) has_phase_unknown_variable: bool,
    /// Whether this rule explicitly declares a disruptive action, excluding inherited defaults.
    pub(crate) explicit_disruptive: bool,
    /// Following rules in a chain.
    pub(crate) chain: Vec<Rule>,
}

/// The most bytes of an expanded `msg` or `logdata` kept for one match.
const MAX_MATCH_TEXT_BYTES: usize = 4096;

/// A selected value deferred until its transaction borrow has ended.
enum PendingMatch {
    /// The candidate already evaluated before releasing the selection borrow.
    PreEvaluated {
        /// Variable name used for reporting the result.
        variable: RuleVariable,
        /// Captures or path arguments produced by the operator.
        outputs: Outputs,
        /// Outcome from the first candidate evaluation.
        outcome: OperatorOutcome,
        /// Materialized candidate only when it matched.
        matched: Option<MatchData>,
    },
    /// A snapshot needed because actions or outputs can mutate the selected source.
    Owned(MatchData),
    /// A stable collection position that can be resolved after each prior result.
    Located {
        /// Variable name used for reporting the result.
        variable: RuleVariable,
        /// Source collection and entry position.
        location: MatchLocation,
    },
}

/// The selected value an operator result is for, as the log and the match name it.
#[derive(Clone, Copy)]
struct ValueRef<'a> {
    /// The id of the rule being evaluated, which a chain link logs as its own.
    rule_id: i32,
    /// The variable the value came from.
    variable: RuleVariable,
    /// The key of the value in the variable.
    key: &'a str,
    /// Whether the value is a count.
    count: bool,
    /// The match the rule made before this value, whose key a match of this one shares when it is the same.
    previous: Option<&'a MatchData>,
}

/// An operator result and the match it made, if any: the captures it left, its outcome, and the match.
type Verdict = (Outputs, OperatorOutcome, Option<MatchData>);

/// Whether the action can let a request through. See [`Effect`].
fn lets_through(action: &CompiledAction) -> bool {
    matches!(action.effect(), Effect::Skips | Effect::Loosens)
}

/// Whether a `deny` of a rule evaluating now ends the request: not in `DetectionOnly`, and not in phase 5. Only then is
/// a path read as Go does, since what a match on that reading leaves behind could let a later rule let the request
/// through.
fn deny_ends_request(tx: &Transaction) -> bool {
    tx.rule_engine() == crate::types::RuleEngineStatus::On && tx.last_phase() != Some(RulePhase::Logging)
}

/// What a rule keeps of an operator's `outputs` on the value of a `multiMatch` slot: nothing for a miss of a value only
/// Go has, as for a miss of an alternate, so that no capture of it reaches a later value or rule.
fn kept_outputs(go_only: bool, outcome: OperatorOutcome, outputs: Outputs) -> Outputs {
    if go_only && outcome == OperatorOutcome::NotMatched {
        return Outputs::new(outputs.wants_captures());
    }
    outputs
}

impl Rule {
    /// Creates an empty rule.
    pub(crate) fn new() -> Self {
        Self {
            metadata: RuleMetadata::new(),
            variables: Vec::new(),
            operator: None,
            actions: Vec::new(),
            inferred_phases: 0,
            chain_min_phase: RulePhase::Unknown,
            operator_text: String::new(),
            has_phase_unknown_variable: false,
            explicit_disruptive: false,
            chain: Vec::new(),
        }
    }

    /// Adds a variable to the rule.
    pub(crate) fn add_variable(mut self, variable: VariableSpec) -> Self {
        self.variables.push(variable);
        self
    }

    /// Sets the rule's operator.
    pub(crate) fn with_operator(mut self, operator: RuleOperator) -> Self {
        self.operator = Some(operator);
        self
    }

    #[cfg(test)]
    /// Reports whether an operator was compiled.
    pub(crate) fn has_operator(&self) -> bool {
        self.operator.is_some()
    }

    /// Adds an action, replacing any earlier disruptive action.
    pub(crate) fn push_action(&mut self, action: CompiledAction) {
        if action.action_type() == ActionType::Disruptive
            && let Some(existing) = self
                .actions
                .iter_mut()
                .find(|existing| existing.action_type() == ActionType::Disruptive)
        {
            *existing = action;
            return;
        }
        self.actions.push(action);
    }

    /// Returns the rule metadata.
    pub(crate) fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    /// Returns mutable rule metadata.
    pub(crate) fn metadata_mut(&mut self) -> &mut RuleMetadata {
        &mut self.metadata
    }

    /// Returns the variables in source order.
    pub(crate) fn variables(&self) -> &[VariableSpec] {
        &self.variables
    }

    /// Returns the actions in source order.
    pub(crate) fn actions(&self) -> &[CompiledAction] {
        &self.actions
    }

    /// Split `ARGS` and `ARGS_NAMES` after the entire variable expression, including
    /// its negations, has been compiled.
    pub(crate) fn split_args_variables(&mut self) {
        let mut variables = Vec::with_capacity(self.variables.len());
        for variable in self.variables.drain(..) {
            match variable.split_args() {
                Ok(split) => variables.extend(split),
                Err(variable) => variables.push(variable),
            }
        }
        self.variables = variables;
    }

    /// Read `ARGS` and `ARGS_NAMES` whole again, in the order they have without multiphase evaluation. With
    /// `keep_body` their body parts stay as well, for a run after the rule's phase.
    pub(crate) fn join_args_variables(&mut self, keep_body: bool) {
        self.variables.retain_mut(|variable| variable.join_args(keep_body));
        self.chain.iter_mut().for_each(|link| link.join_args_variables(false));
    }

    /// Whether nothing the rule does lets a request through: no action of any link can, or a match only ends the
    /// request. See [`Effect`].
    fn lets_nothing_through(&self) -> bool {
        let links = std::iter::once(self).chain(&self.chain);
        self.denies() || !links.flat_map(|link| &link.actions).any(lets_through)
    }

    /// Whether a match of the whole rule only ends the request.
    fn denies(&self) -> bool {
        let links = || std::iter::once(self).chain(&self.chain);
        let ends = |action: &CompiledAction| ["deny", "drop", "redirect"].iter().any(|name| action.is_builtin(name));
        // A host action can do anything on a match, such as turn the engine off before the `deny` applies.
        let hosted = links()
            .flat_map(|link| &link.actions)
            .any(|action| matches!(action.implementation, ActionImplementation::Custom(_)));
        // In a chain, what a link before the last sets stays when a later one fails.
        self.actions.iter().any(ends)
            && !hosted
            && !links()
                .flat_map(|link| &link.actions)
                .any(|action| action.argument.starts_with("ruleEngine=") && lets_through(action))
            && !links()
                .take(self.chain.len())
                .flat_map(|link| &link.actions)
                .any(lets_through)
    }

    /// Once actions are final, leave Go's reading of a path only to the link whose match ends the request: the last one
    /// of a rule that denies. What any other match does stays, as `TX`, `MATCHED_VAR` or a severity, and can let a
    /// later rule let the request through.
    pub(crate) fn finalize_path_readings(&mut self) {
        // A host action can do anything when Go's reading matches, such as run a phase that turns the engine off before
        // the `deny` applies, so a rule with one reads a path one way (see [`Self::denies`]).
        let ending = usize::from(self.denies());
        std::iter::once(&mut self.metadata)
            .chain(self.chain.iter_mut().map(|link| &mut link.metadata))
            .rev()
            .skip(ending)
            .for_each(|metadata| metadata.transformations.read_paths_once());
    }

    /// Mark the `@restpath` operators of a rule whose match can let a request through, or the `!@restpath` that ends a
    /// rule that only denies, once its actions are final.
    pub(crate) fn finalize_restpath(&mut self) {
        use RuleVariable::{
            Args, ArgsCombinedSize, ArgsNames, ArgsPath, MatchedVar, MatchedVarName, MatchedVars, MatchedVarsNames,
        };
        /// How a macro that reads what matched starts, in any case.
        const MATCHED: &[u8] = b"%{matched_var";
        if self.lets_nothing_through() {
            // Reading a path as written too only adds matches. As in [`Self::finalize_path_readings`], only the link
            // whose match ends the request does: the last one of a rule that denies.
            if self.denies()
                && let Some(operator) = self
                    .chain
                    .last_mut()
                    .map_or(&mut self.operator, |link| &mut link.operator)
            {
                operator.set_reads_as_written();
            }
            return;
        }
        let links = || std::iter::once(&*self).chain(&self.chain);
        let reads = |wanted: &[RuleVariable]| {
            let mut read = self.chain.iter().flat_map(|link| &link.variables);
            read.any(|variable| wanted.contains(&variable.variable()))
        };
        // Whether what matched shows later: as a severity, which is a score, or to a later link that reads it, as a
        // variable or by a macro.
        let shown = self.metadata.severity.is_some()
            || reads(&[MatchedVar, MatchedVarName, MatchedVars, MatchedVarsNames])
            || self.chain.iter().any(|link| {
                let directive = link.metadata.raw.as_bytes();
                directive
                    .windows(MATCHED.len())
                    .any(|text| text.eq_ignore_ascii_case(MATCHED))
            });
        // What scores, sets or adds inspection must not lose a match of ours.
        let only_skips = !shown
            && links()
                .flat_map(|link| &link.actions)
                .all(|action| matches!(action.effect(), Effect::Logs | Effect::Skips));
        // `ARGS` and `ARGS_NAMES`, which are split later, hold the path arguments too.
        let path_arguments = [Args, ArgsNames, ArgsPath, ArgsCombinedSize];
        // `msg` and `logdata` are not among the actions: the rule reads what they hold back through `RULE`.
        let logs_them = links()
            .flat_map(|link| [&link.metadata.msg, &link.metadata.log_data])
            .flatten()
            .any(|text| text.variables().any(|(variable, _)| path_arguments.contains(&variable)));
        // A macro reads them as a target does, in the operator or an action of any link. A text that does not parse
        // whole counts too, so that a broken one fails closed.
        let names_them = |text: &String| {
            text.contains("%{")
                && Macro::new(text).map_or(true, |parsed| {
                    parsed.variables().any(|(variable, key)| {
                        let reads_back = variable == RuleVariable::Rule && matches!(key, Some("msg" | "logdata"));
                        path_arguments.contains(&variable) || logs_them && reads_back
                    })
                })
        };
        let operators = links().map(|link| &link.operator_text);
        let arguments = links().flat_map(|link| &link.actions).map(|action| &action.argument);
        // The head's targets count too: they read what an earlier rule captured.
        let reads_path_arguments = links()
            .flat_map(|link| &link.variables)
            .map(VariableSpec::variable)
            .any(|target| path_arguments.contains(&target) || logs_them && target == RuleVariable::Rule)
            || operators.chain(arguments).any(names_them);
        // A host action can read them too, as in a phase it runs.
        let hosted = links()
            .flat_map(|link| &link.actions)
            .any(|action| matches!(action.implementation, ActionImplementation::Custom(_)));
        let links = self.chain.iter_mut().filter_map(|link| link.operator.as_mut());
        for operator in self.operator.iter_mut().chain(links) {
            operator.set_deciding(only_skips, reads_path_arguments || hosted);
        }
    }

    /// Calculate per-rule inferred phases and return whether this rule has an
    /// unknown-phase variable. Nothing is read before `wait`, see [`waits`](super::multiphase::waits).
    pub(crate) fn finalize_multiphase(&mut self, wait: RulePhase) -> bool {
        self.inferred_phases = 1_u8 << self.metadata.phase.as_int();
        self.has_phase_unknown_variable = false;
        for variable in &self.variables {
            match variable.variable().min_phase() {
                Some(phase) => self.inferred_phases |= 1_u8 << phase.max(wait).as_int(),
                None => self.has_phase_unknown_variable = true,
            }
            // A rule without a chain has nothing to read there: running it would use up a `skip`.
            if self.metadata.has_chain && starts_with_headers(variable.variable()) {
                self.inferred_phases |= 1_u8 << RulePhase::RequestHeaders.as_int();
            }
        }

        let mut chain_min_phase = wait;
        for link in &mut self.chain {
            link.finalize_multiphase(RulePhase::Unknown);
            // A link is not scheduled: this holds the phase of its rule.
            link.chain_min_phase = self.metadata.phase;
            if let Some(minimum) = link
                .variables
                .iter()
                .filter_map(|spec| match spec.variable() {
                    // A count of the arguments is whole only with the body.
                    _ if spec.counts_args() => Some(RulePhase::RequestBody),
                    variable if starts_with_headers(variable) => Some(RulePhase::RequestHeaders),
                    variable => variable.min_phase(),
                })
                .min()
            {
                chain_min_phase = chain_min_phase.max(minimum);
            }
        }
        // A chain does not run after its own phase, so a link that fills later is read there, as it is written.
        let late = chain_min_phase > self.metadata.phase;
        let once = self.metadata.has_chain && self.chain_runs_once();
        if late || once {
            chain_min_phase = self.metadata.phase;
        }
        self.chain_min_phase = chain_min_phase;
        self.operator_text = String::new();
        self.has_phase_unknown_variable
    }

    /// Whether evaluating the chain in more than one phase could change what it does: a link but
    /// the last would run its actions again, after what later rules set; a `SecAction` link, which
    /// has no targets, the same; and a chain without id is not recorded, so all of it would repeat.
    /// A `ctl` does not hold the chain: one about rules or bodies makes the rule wait for its phase
    /// and does nothing after it, and one for the logs may run again.
    fn chain_runs_once(&self) -> bool {
        let mut all_but_last = std::iter::once(self).chain(&self.chain).take(self.chain.len());
        self.metadata.id == 0
            || self
                .chain
                .iter()
                .any(|link| link.operator.is_none() && link.variables.is_empty())
            || all_but_last.any(|rule| {
                rule.actions.iter().any(|action| {
                    // A `ctl` that selects a custom body processor is still a `ctl`; a host action
                    // registered under that name is not.
                    action.action_type() == ActionType::Nondisruptive
                        && (action.name != "ctl" || matches!(action.implementation, ActionImplementation::Custom(_)))
                })
            })
    }

    /// Whether the Go multiphase phase gate selects this rule for `phase`.
    pub(crate) fn should_evaluate_in_phase(&self, phase: RulePhase, multiphase: bool) -> bool {
        if self.metadata.phase == RulePhase::Unknown || self.metadata.phase == phase {
            return true;
        }
        if !multiphase {
            return false;
        }
        if !self.metadata.has_chain {
            return self.inferred_phases & (1_u8 << phase.as_int()) != 0;
        }

        self.chain_min_phase <= phase
            && phase <= self.metadata.phase
            && (self.inferred_phases & ((1_u8 << (phase.as_int() + 1)) - 2) != 0 || self.has_phase_unknown_variable)
    }

    /// Evaluate this rule and its chain against a transaction.
    pub(crate) fn evaluate(&self, tx: &mut Transaction, phase: RulePhase) {
        self.evaluate_and_record(tx, phase);
        // What the rule held and did not record, its dropped matches and its copies, is given back.
        tx.end_rule_memory();
    }

    /// [`Rule::evaluate`] up to what it must give back once it is done.
    fn evaluate_and_record(&self, tx: &mut Transaction, phase: RulePhase) {
        tx.debug_log(DebugLevel::Debug, "Evaluating rule", || {
            [DebugField::RuleId(self.metadata.id), DebugField::Phase(phase.as_int())]
        });
        let mut collective_matched_values = CollectiveMatches::default();
        let mut inspection_refused = false;
        let matched_values = self.matches_chain(
            tx,
            self.metadata.id,
            phase,
            true,
            0,
            &mut collective_matched_values,
            &mut inspection_refused,
        );
        // The memory budget ended the evaluation: nothing is recorded for the rule, and no rule runs after it.
        if tx.rule_memory_stopped() {
            return;
        }
        // A refused inspection leaves a chain incomplete: the links matched so
        // far are not a match of the rule, so nothing is recorded for it. A
        // rule without a chain keeps the values it matched before the refusal.
        if matched_values.is_empty() || (inspection_refused && !self.chain.is_empty()) {
            tx.debug_log(DebugLevel::Debug, "Rule evaluation finished without a match", || {
                [DebugField::RuleId(self.metadata.id)]
            });
            return;
        }

        if self.metadata.id != 0 {
            let mut rule = self.metadata.clone();
            for link in &self.chain {
                rule.raw.push_str(" \n");
                rule.raw.push_str(&link.metadata.raw);
            }
            let disruptive_action = self
                .actions
                .iter()
                .find(|action| action.action_type() == ActionType::Disruptive)
                .map(|action| match action.name.as_str() {
                    "allow" => "allow",
                    "deny" => "deny",
                    "drop" => "drop",
                    "pass" if action.is_builtin("pass") => "pass",
                    "redirect" => "redirect",
                    "block" => "block",
                    _ => "custom",
                });
            tx.record_match(rule, matched_values, disruptive_action);
            // The record did not fit: the rule is not recorded, so it does not score or deny either, and the phase
            // stops with the memory 503 instead of a denial that `matched_rules()` cannot show.
            if tx.rule_memory_stopped() {
                return;
            }
            // A late match does not raise it for later rules; the audit entry takes it from the match.
            if let Some(severity) = self.metadata.severity
                && !tx.after_own_phase()
            {
                tx.raise_highest_severity(severity);
            }
        }

        if !inspection_refused {
            for action in &self.actions {
                if action.action_type() != ActionType::Nondisruptive {
                    tx.debug_log(DebugLevel::Debug, "Evaluating action", || {
                        [DebugField::RuleId(self.metadata.id), DebugField::Text(&action.name)]
                    });
                    action.evaluate(&self.metadata, tx);
                }
            }
        }
        tx.debug_log(DebugLevel::Debug, "Finished rule evaluation", || {
            [DebugField::RuleId(self.metadata.id)]
        });
    }

    /// Match this rule and its chain, running nondisruptive actions at each link.
    #[expect(
        clippy::too_many_arguments,
        reason = "phase and shared chain state are explicit across recursive rule evaluation"
    )]
    fn matches_chain(
        &self,
        tx: &mut Transaction,
        id: i32,
        phase: RulePhase,
        top_level: bool,
        chain_level: usize,
        collective_matched_values: &mut CollectiveMatches,
        inspection_refused: &mut bool,
    ) -> Vec<MatchData> {
        if !top_level {
            Self::log_chain_evaluation(tx, "Evaluating chain link", id, self.metadata.id, chain_level);
        }
        let matched_values = (|| {
            if self.metadata.sec_mark.is_some() {
                return Vec::new();
            }
            if tx.multiphase_evaluation() && top_level && self.metadata.has_chain && phase < self.chain_min_phase {
                return Vec::new();
            }
            let mut matched_values = self.match_values(
                tx,
                id,
                phase,
                top_level,
                chain_level,
                collective_matched_values,
                inspection_refused,
            );
            if matched_values.is_empty() || *inspection_refused || tx.rule_memory_stopped() {
                return matched_values;
            }
            let own_matches = matched_values.len();

            let mut chain_level = chain_level;
            for link in &self.chain {
                if tx.rule_engine() == crate::types::RuleEngineStatus::Off {
                    return Vec::new();
                }
                chain_level += 1;
                let link_matches = link.matches_chain(
                    tx,
                    id,
                    phase,
                    false,
                    chain_level,
                    collective_matched_values,
                    inspection_refused,
                );
                // The budget ended the evaluation: nothing is recorded for the rule, so the merge that would grow the
                // list of its matches is not made.
                if tx.rule_memory_stopped() {
                    return Vec::new();
                }
                if *inspection_refused {
                    matched_values.extend(link_matches);
                    return matched_values;
                }
                if link_matches.is_empty() {
                    return Vec::new();
                }
                matched_values.extend(link_matches);
            }
            if !self.chain.is_empty() {
                let (message, data) = self.describe_match(tx);
                // Each match keeps its own copy of the text.
                let text_bytes = allocation_bytes(message.len()).saturating_add(allocation_bytes(data.len()));
                for matched in matched_values.iter_mut().take(own_matches) {
                    if !tx.charge_rule_matches(text_bytes) {
                        break;
                    }
                    matched.message.clone_from(&message);
                    matched.data.clone_from(&data);
                }
            }
            matched_values
        })();
        if !top_level {
            Self::log_chain_evaluation(tx, "Finished chain link evaluation", id, self.metadata.id, chain_level);
        }
        matched_values
    }

    /// Log a chain link with both its compiled ID and its position under the parent rule.
    fn log_chain_evaluation(tx: &Transaction, message: &'static str, parent_id: i32, link_id: i32, level: usize) {
        tx.debug_log_with(DebugLevel::Debug, |logger| {
            let identity = format!("parent_rule_id={parent_id} chain_level={level}");
            let fields = [DebugField::RuleId(link_id), DebugField::Text(&identity)];
            logger.log(
                DebugLevel::Debug,
                &DebugEvent {
                    message,
                    fields: &fields,
                },
            );
        });
    }

    /// Match the values selected by this rule and run per-match actions.
    #[expect(
        clippy::too_many_arguments,
        reason = "phase and shared chain state are explicit across recursive rule evaluation"
    )]
    #[expect(
        clippy::too_many_lines,
        reason = "Borrowed misses and owned matches share one ordered operator/action loop."
    )]
    fn match_values(
        &self,
        tx: &mut Transaction,
        id: i32,
        phase: RulePhase,
        top_level: bool,
        chain_level: usize,
        collective_matched_values: &mut CollectiveMatches,
        inspection_refused: &mut bool,
    ) -> Vec<MatchData> {
        // What `RULE` keeps of them is cut like what a match keeps: the expansion reads the previous rule's matched
        // value, and the collection holds its buffers for as long as the transaction lives.
        let message = self
            .metadata
            .msg
            .as_ref()
            .map(|value| value.expand_capped(tx, MAX_MATCH_TEXT_BYTES));
        let log_data = self
            .metadata
            .log_data
            .as_ref()
            .map(|value| value.expand_capped(tx, MAX_MATCH_TEXT_BYTES));
        let severity = self.metadata.severity.map_or("unknown", |value| value.as_str());
        tx.set_rule_variables(id, message, &self.metadata.rev, log_data, severity);

        if self.restpath_refuses(tx, id, phase, top_level) && tx.refuse_restpath(id) {
            *inspection_refused = true;
            return Vec::new();
        }

        let Some(operator) = &self.operator else {
            if !self.variables.is_empty() || self.metadata.sec_mark.is_some() {
                return Vec::new();
            }
            // Go zero-values the match of an operatorless link instead of assigning
            // its chain depth (internal/corazawaf/rule.go:215-233).
            let mut matched = MatchData::new_empty();
            if !tx.charge_rule_matches(MATCH_SLOT_BYTES) {
                return Vec::new();
            }
            if tx.multiphase_evaluation() {
                collective_matched_values.push(matched.clone());
            }
            tx.record_matched_variable(&matched);
            // The record did not fit: the evaluation is over, and the rule's actions do not run.
            if tx.rule_memory_stopped() {
                return Vec::new();
            }
            self.run_nondisruptive_actions(tx);
            if tx.rule_memory_stopped() {
                return Vec::new();
            }
            if self.chain.is_empty() {
                (matched.message, matched.data) = self.describe_match(tx);
                if !Self::charge_text(tx, &matched) {
                    return Vec::new();
                }
            }
            return vec![matched];
        };

        let mut matched_values = Vec::new();
        for variable in &self.variables {
            if tx.multiphase_evaluation() && !top_level && read_in_part(variable, phase, self.chain_min_phase) {
                continue;
            }
            if tx.multiphase_evaluation() && top_level && multiphase_skip_variable(self, variable, phase) {
                // What the rule was passed over for in an earlier phase, it reads in its own.
                let read_in = variable.multiphase_phase().map(|ready| ready.max(self.chain_min_phase));
                let missed = |read_in: RulePhase| tx.passed_over() & (1_u8 << read_in.as_int()) != 0;
                if phase != self.metadata.phase || !read_in.is_some_and(missed) {
                    continue;
                }
            }
            tx.debug_log(DebugLevel::Debug, "Selecting rule variable", || {
                [DebugField::RuleId(id), DebugField::Variable(variable.variable().name())]
            });
            let count = variable.is_count();
            let pending = if self.metadata.multi_match {
                let owned = tx.find_matches_for_rule(variable, id);
                // The list that holds them pending; a selection the budget cut short has stopped it.
                if !tx.charge_rule_scratch(allocation_bytes(owned.len().saturating_mul(size_of::<PendingMatch>()))) {
                    return matched_values;
                }
                owned.into_iter().map(PendingMatch::Owned).collect()
            } else {
                // The list of the selected values is charged as it grows, and gone with the rule. A selection that
                // did not fit the budget is cut short, and has stopped the evaluation.
                let borrowed_values = tx.find_match_refs_for_rule(variable, id);
                if tx.rule_memory_stopped() {
                    return matched_values;
                }
                let mut missed = 0;
                if borrowed_values.len() > 1 {
                    let transformed = self.metadata.transformations.plain_names();
                    missed = plain_names_missed(tx, operator, transformed, &borrowed_values);
                }
                // Every name missed, or nothing was selected.
                if missed == borrowed_values.len() {
                    continue;
                }
                let mut pending = Vec::new();
                let snapshot_rest = self.must_snapshot_match_values(variable.variable());
                for (index, value) in borrowed_values.iter().enumerate() {
                    if missed > 0 && value.plain_name {
                        continue;
                    }
                    let target = ValueRef {
                        rule_id: id,
                        variable: value.variable(),
                        key: value.key(),
                        count,
                        previous: matched_values.last(),
                    };
                    let Some((outputs, outcome, matched)) =
                        self.evaluate_single_value(tx, operator, target, value.value())
                    else {
                        Self::log_operator_outcome(tx, id, value.variable(), OperatorOutcome::NotMatched);
                        continue;
                    };

                    // The list that holds this value and those after it is made at once, to the size it is charged:
                    // it is gone with the rule, like the list of the selected values.
                    let left = borrowed_values.len().saturating_sub(index);
                    if tx.rule_budget_is_armed()
                        && !tx.charge_rule_scratch(allocation_bytes(left.saturating_mul(size_of::<PendingMatch>())))
                    {
                        return matched_values;
                    }
                    pending.reserve_exact(left);
                    pending.push(PendingMatch::PreEvaluated {
                        variable: value.variable(),
                        outputs,
                        outcome,
                        matched,
                    });
                    let mut source = value;
                    for remaining in borrowed_values.iter().skip(index + 1) {
                        if snapshot_rest {
                            // A copy of each value that is left, which lives as long as the rule does.
                            let previous = match pending.last() {
                                Some(PendingMatch::Owned(previous)) => Some((source, previous)),
                                _ => None,
                            };
                            let Some(copy) = remaining.copy_after(previous, |bytes| tx.charge_rule_scratch(bytes))
                            else {
                                return matched_values;
                            };
                            source = remaining;
                            pending.push(PendingMatch::Owned(copy));
                        } else if let Some(location) = remaining.location() {
                            pending.push(PendingMatch::Located {
                                variable: remaining.variable(),
                                location,
                            });
                        } else {
                            pending.push(PendingMatch::Owned(remaining.to_owned()));
                        }
                    }
                    break;
                }
                pending
            };
            // Most variables of a request match nothing: skip the setup below.
            if pending.is_empty() {
                continue;
            }
            // Where the source or the snapshot of the last match stores its key.
            let mut last_key = None;
            for value in pending {
                match value {
                    PendingMatch::PreEvaluated {
                        variable,
                        outputs,
                        outcome,
                        matched,
                    } => {
                        if !self.apply_operator_result(
                            tx,
                            id,
                            chain_level,
                            collective_matched_values,
                            &mut matched_values,
                            variable,
                            outputs,
                            outcome,
                            matched,
                        ) {
                            return matched_values;
                        }
                    },
                    PendingMatch::Owned(value) => {
                        let stored = std::ptr::from_ref(&*value.key);
                        if self.metadata.multi_match {
                            let chain = &self.metadata.transformations;
                            let (slots, errors) = chain.multimatch(&value.value, true, deny_ends_request(tx));
                            Self::log_transformation_errors(tx, id, value.variable, &errors);
                            let mut go_missed = None;
                            for slot in slots {
                                let made = matched_values.len();
                                // One result per step of the chain, so a step counts once, whichever reading matched.
                                let target = ValueRef {
                                    rule_id: id,
                                    variable: value.variable,
                                    key: Self::key_of(&value.key, last_key, &matched_values),
                                    count,
                                    previous: matched_values.last(),
                                };
                                Self::log_operator_argument(tx, id, value.variable, slot.primary.as_bytes());
                                let mut outputs = Outputs::new(self.metadata.capture);
                                let outcome = operator.evaluate_outcome(
                                    tx,
                                    value.variable,
                                    slot.primary.as_bytes(),
                                    &mut outputs,
                                );
                                let outputs = kept_outputs(slot.go_only, outcome, outputs);
                                let other = (outcome == OperatorOutcome::NotMatched
                                    && slot.alternates.iter().any(Option::is_some))
                                .then(|| {
                                    let readings = slot.alternates.into_iter().flatten();
                                    self.evaluate_readings(tx, operator, target, readings)
                                })
                                .flatten();
                                let (outputs, outcome, matched) = other.unwrap_or_else(|| {
                                    let values =
                                        (value.variable, slot.primary.as_bytes(), &*value.value, &mut go_missed);
                                    let outcome = self.read_as_written(tx, operator, values, outcome);
                                    let matched = (outcome == OperatorOutcome::Matched)
                                        .then(|| Self::new_match(tx, target, slot.primary))
                                        .flatten();
                                    (outputs, outcome, matched)
                                });
                                if !self.apply_operator_result(
                                    tx,
                                    id,
                                    chain_level,
                                    collective_matched_values,
                                    &mut matched_values,
                                    value.variable,
                                    outputs,
                                    outcome,
                                    matched,
                                ) {
                                    return matched_values;
                                }
                                if matched_values.len() > made {
                                    last_key = Some(stored);
                                }
                            }
                        } else {
                            let made = matched_values.len();
                            let target = ValueRef {
                                rule_id: id,
                                variable: value.variable,
                                key: Self::key_of(&value.key, last_key, &matched_values),
                                count,
                                previous: matched_values.last(),
                            };
                            let (outputs, outcome, matched) = self
                                .evaluate_single_value(tx, operator, target, &value.value)
                                .unwrap_or_else(|| self.plain_miss());
                            if !self.apply_operator_result(
                                tx,
                                id,
                                chain_level,
                                collective_matched_values,
                                &mut matched_values,
                                value.variable,
                                outputs,
                                outcome,
                                matched,
                            ) {
                                return matched_values;
                            }
                            if matched_values.len() > made {
                                last_key = Some(stored);
                            }
                        }
                    },
                    PendingMatch::Located { variable, location } => {
                        let result = {
                            let Some(value) = tx.find_match_ref_at(variable, location) else {
                                continue;
                            };
                            let stored = std::ptr::from_ref(value.key());
                            let target = ValueRef {
                                rule_id: id,
                                variable: value.variable(),
                                key: Self::key_of(value.key(), last_key, &matched_values),
                                count,
                                previous: matched_values.last(),
                            };
                            let (outputs, outcome, matched) = self
                                .evaluate_single_value(tx, operator, target, value.value())
                                .unwrap_or_else(|| self.plain_miss());
                            (value.variable(), outputs, outcome, matched, stored)
                        };
                        let made = matched_values.len();
                        if !self.apply_operator_result(
                            tx,
                            id,
                            chain_level,
                            collective_matched_values,
                            &mut matched_values,
                            result.0,
                            result.1,
                            result.2,
                            result.3,
                        ) {
                            return matched_values;
                        }
                        if matched_values.len() > made {
                            last_key = Some(result.4);
                        }
                    },
                }
            }
        }
        matched_values
    }

    /// `key`, or the key of the last of the matches `made` when `last_key`, the place that one was stored in, is where
    /// `key` is: [`MatchData::shared_key`] then sees one text instead of comparing a long name for each match.
    ///
    /// Equal addresses mean the same text: every key of the selection is allocated before the loop over it starts, and
    /// nothing changes the collection while the loop runs, or its values were copied first (see
    /// [`Self::must_snapshot_match_values`]). The address of a freed snapshot cannot appear again among the pending
    /// ones, because they were all alive together.
    fn key_of<'a>(key: &'a str, last_key: Option<*const str>, made: &'a [MatchData]) -> &'a str {
        match made.last() {
            Some(last) if last_key == Some(std::ptr::from_ref(key)) => &last.key,
            _ => key,
        }
    }

    /// Warn once with all the errors of the transformations of one value.
    fn log_transformation_errors(
        tx: &Transaction,
        rule_id: i32,
        variable: RuleVariable,
        errors: &[TransformationError],
    ) {
        if !errors.is_empty() {
            tx.debug_log_fields(DebugLevel::Warn, "Error transforming argument for rule", || {
                let mut fields = Vec::with_capacity(errors.len().saturating_add(2));
                fields.push(DebugField::RuleId(rule_id));
                fields.push(DebugField::Variable(variable.name()));
                fields.extend(errors.iter().map(|error| DebugField::Text(error.message())));
                fields
            });
        }
    }

    /// Whether an operator result is a plain miss: no match, and no capture to keep.
    fn is_miss(outcome: OperatorOutcome, outputs: &Outputs) -> bool {
        outcome == OperatorOutcome::NotMatched && outputs.is_empty()
    }

    /// The result of a value that did not match and left nothing to keep.
    fn plain_miss(&self) -> Verdict {
        (Outputs::new(self.metadata.capture), OperatorOutcome::NotMatched, None)
    }

    /// Whether this link of a rule that can let a request through reads the request two ways: Go's answer for a value
    /// differs from the one the rule gives, the path as sent and the decoded one disagree, a transformation changes
    /// what Go reads in a path with an escape, or a target, a macro or a host action may read path arguments that Go
    /// and we capture differently.
    fn restpath_refuses(&self, tx: &Transaction, id: i32, phase: RulePhase, top_level: bool) -> bool {
        let Some((operator, as_go, reads_path_arguments)) =
            self.operator.as_ref().and_then(RuleOperator::deciding_rest_path)
        else {
            return false;
        };
        let escaped = operator.has_escape(tx);
        // Without an escape the two differ only in how far a `!@restpath` reads, or by a `%2F` of the template: a rule
        // that answers as Go takes Go's answer there.
        if !escaped && (as_go || !(operator.negated() || operator.template_escapes())) {
            return false;
        }
        let chain = &self.metadata.transformations;
        let lowercases = chain.iter_names().any(|name| name.eq_ignore_ascii_case("lowercase"));
        for variable in &self.variables {
            if tx.multiphase_evaluation() && top_level && multiphase_skip_variable(self, variable, phase) {
                continue;
            }
            let values = tx.find_match_refs_for_rule(variable, id);
            if tx.rule_memory_stopped() {
                return false;
            }
            for value in values {
                let raw = value.value();
                // Every value the operator reads: each step under `multiMatch`, else the last one, and the other
                // readings of the chain.
                let (primary, readings, _) = chain.apply_primary_cow(raw);
                let others: Vec<Cow<'_, [u8]>> = if self.metadata.multi_match {
                    let (slots, _) = chain.apply_multimatch_slots(raw);
                    slots
                        .into_iter()
                        .flat_map(|slot| {
                            let alternates = slot.alternates.into_iter().flatten().map(Cow::Owned);
                            std::iter::once(Cow::Owned(slot.primary.into_owned())).chain(alternates)
                        })
                        .collect()
                } else {
                    Reading::ALL
                        .into_iter()
                        .filter(|&reading| readings.has(reading))
                        .filter_map(|reading| chain.apply_reading_fallback(raw, &primary, reading).0)
                        .map(Cow::Owned)
                        .collect()
                };
                // What a transformed value is compared with: the path as sent, lowercased if the rule does that.
                let untransformed = if lowercases {
                    Cow::Owned(lowercase(raw).0)
                } else {
                    Cow::Borrowed(raw)
                };
                let last = (!self.metadata.multi_match).then_some(&*primary);
                for candidate in others.iter().map(|other| &**other).chain(last) {
                    let before = if candidate == raw { raw } else { &*untransformed };
                    let variable = value.variable();
                    let (mut theirs, mut ours) = (Outputs::default(), Outputs::default());
                    let go = operator.evaluate_variable(tx, (variable, candidate), &mut theirs, true);
                    let main = operator.evaluate_variable(tx, (variable, candidate), &mut ours, false);
                    if !as_go && main != go
                        || escaped && operator.disagrees(tx, variable, (candidate, before), go)
                        || reads_path_arguments && !theirs.same_path_arguments(&ours)
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Evaluate the operator on one value of a rule without `multiMatch`, and make the match if there is one. `None` is
    /// a plain miss: no match, and no capture to keep, which is what nearly every value of a request gives.
    ///
    /// A value is read as the transformations give it. When that does not match, it is read again: where `t:cmdLine`
    /// found a backtick in the value, as Go's `t:cmdLine` gives it and then as `PowerShell` does; and where Go's path
    /// transformations can give another output while a `deny` ends the request, as Go gives the whole chain. Each is
    /// read only if the ones before it missed, and only if it differs from them. See [`Self::evaluate_readings`]. The
    /// value counts once: the result is that of the first reading that matched, or the first reading's when none did.
    ///
    /// A result of [`OperatorOutcome::NotInspected`] is final, as a match is: it has no verdict for the
    /// value, and a second reading would give the operator the value twice.
    fn evaluate_single_value(
        &self,
        tx: &Transaction,
        operator: &RuleOperator,
        target: ValueRef<'_>,
        input: &[u8],
    ) -> Option<Verdict> {
        let ValueRef { rule_id, variable, .. } = target;
        let chain = &self.metadata.transformations;
        let (candidate, others, errors) = chain.apply_primary_cow(input);
        let others = others.keep_path(deny_ends_request(tx));
        Self::log_transformation_errors(tx, rule_id, variable, &errors);
        Self::log_operator_argument(tx, rule_id, variable, &candidate);
        let mut outputs = Outputs::new(self.metadata.capture);
        let outcome = operator.evaluate_outcome(tx, variable, &candidate, &mut outputs);
        // A miss with captures (a negated operator whose pattern matched) is read again too: the captures are kept
        // when no other reading matches.
        if others.any() && outcome == OperatorOutcome::NotMatched {
            let readings = Reading::ALL
                .into_iter()
                .filter(|&reading| others.has(reading))
                .filter_map(|reading| {
                    let (reading, errors) = chain.apply_reading_fallback(input, &candidate, reading);
                    Self::log_transformation_errors(tx, rule_id, variable, &errors);
                    reading
                });
            if let Some(other) = self.evaluate_readings(tx, operator, target, readings) {
                return Some(other);
            }
        }
        let outcome = self.read_as_written(tx, operator, (variable, &candidate, input, &mut None), outcome);
        if Self::is_miss(outcome, &outputs) {
            return None;
        }
        let matched = (outcome == OperatorOutcome::Matched)
            .then(|| Self::new_match(tx, target, TransformationValue::from(candidate)))
            .flatten();
        Some((outputs, outcome, matched))
    }

    /// Evaluate the operator on other readings of a value whose first reading missed, in order, until one gives a
    /// verdict that is not a miss: a match, or a value the operator did not inspect. Returns that result and the match
    /// if there is one, or `None` when every reading missed, so that the caller keeps the first reading's result and
    /// with it its captures, which a negated operator leaves where its pattern matched. Each reading has its argument
    /// and its outcome in the log, the outcome of the last being the caller's to log.
    ///
    /// The alternatives can converge after a later transformation, so each is evaluated only if it differs from those
    /// that missed. Only what a match keeps, `new_match`, is charged as any.
    #[cold]
    fn evaluate_readings(
        &self,
        tx: &Transaction,
        operator: &RuleOperator,
        target: ValueRef<'_>,
        readings: impl Iterator<Item = Vec<u8>>,
    ) -> Option<Verdict> {
        let ValueRef { rule_id, variable, .. } = target;
        let mut missed = Vec::new();
        for reading in readings {
            if missed.contains(&reading) {
                continue;
            }
            // The one before it missed.
            Self::log_operator_outcome(tx, rule_id, variable, OperatorOutcome::NotMatched);
            Self::log_operator_argument(tx, rule_id, variable, &reading);
            let mut outputs = Outputs::new(self.metadata.capture);
            let outcome = operator.evaluate_outcome(tx, variable, &reading, &mut outputs);
            if outcome != OperatorOutcome::NotMatched {
                let matched = (outcome == OperatorOutcome::Matched)
                    .then(|| Self::new_match(tx, target, TransformationValue::Owned(reading)))
                    .flatten();
                return Some((outputs, outcome, matched));
            }
            missed.push(reading);
        }
        None
    }

    /// The outcome of `value`, made of `raw`, which no reading of the chain matched. For a `!@restpath` that
    /// [`Self::finalize_restpath`] marked, it is a match where a transformation changed the path and Go Coraza, which
    /// reads the template as written, misses what its own transformations make of `raw`, and only while the rule's
    /// `deny` ends the request. Asked after the other readings, so that what they capture is published as before.
    /// `go_missed` keeps Go's answer for `raw`, which is the same for every step of it.
    fn read_as_written(
        &self,
        tx: &Transaction,
        operator: &RuleOperator,
        (variable, value, raw, go_missed): (RuleVariable, &[u8], &[u8], &mut Option<bool>),
        outcome: OperatorOutcome,
    ) -> OperatorOutcome {
        let Some(rest_path) = operator.as_written_rest_path() else {
            return outcome;
        };
        let go_misses =
            |value: &[u8]| !rest_path.evaluate_variable(tx, (variable, value), &mut Outputs::default(), true);
        let missed = outcome == OperatorOutcome::NotMatched
            && deny_ends_request(tx)
            && rest_path.changed_path(tx, variable, value)
            && *go_missed.get_or_insert_with(|| {
                self.metadata
                    .transformations
                    .any_as_go(raw, self.metadata.multi_match, go_misses)
            });
        if missed { OperatorOutcome::Matched } else { outcome }
    }

    /// Log an operator argument only at Trace level, where value exposure is explicit.
    fn log_operator_argument(tx: &Transaction, rule_id: i32, variable: RuleVariable, input: &[u8]) {
        tx.debug_log_with(DebugLevel::Trace, |logger| {
            let text = crate::transformations::text_of(input);
            let fields = [
                DebugField::RuleId(rule_id),
                DebugField::Variable(variable.name()),
                DebugField::Text(&text),
            ];
            logger.log(
                DebugLevel::Trace,
                &DebugEvent {
                    message: "Evaluating operator argument",
                    fields: &fields,
                },
            );
        });
    }

    /// Record the operator's match verdict without including the inspected value.
    fn log_operator_outcome(tx: &Transaction, rule_id: i32, variable: RuleVariable, outcome: OperatorOutcome) {
        let message = match outcome {
            OperatorOutcome::Matched => "Evaluating operator: MATCH",
            OperatorOutcome::NotMatched => "Evaluating operator: NO MATCH",
            OperatorOutcome::NotInspected => "Evaluating operator: NOT INSPECTED",
        };
        tx.debug_log(DebugLevel::Debug, message, || {
            [DebugField::RuleId(rule_id), DebugField::Variable(variable.name())]
        });
    }

    /// Expand this rule's `msg` and `logdata` against the current matched variables, each cut to
    /// [`MAX_MATCH_TEXT_BYTES`].
    ///
    /// CRS's `logdata` expands `%{MATCHED_VAR}`, so a match of a large value would keep a second copy of it in its
    /// data, and one more in its message where that expands it too. Go keeps both whole; here they are what the
    /// audit log's part `K` and `matched_rules()` report, and every match keeps its own. The matched value
    /// (`MatchData::value`) is not cut: the multiphase duplicate check compares it by equality.
    fn describe_match(&self, tx: &Transaction) -> (String, String) {
        let expand = |value: &Option<Macro>| {
            value
                .as_ref()
                .map(|value| value.expand_capped(tx, MAX_MATCH_TEXT_BYTES).into_owned())
                .unwrap_or_default()
        };
        (expand(&self.metadata.msg), expand(&self.metadata.log_data))
    }

    /// Whether the operator can add path arguments.
    pub(crate) fn may_write_path_arguments(&self) -> bool {
        self.operator
            .as_ref()
            .is_some_and(RuleOperator::may_write_path_arguments)
    }

    /// Whether per-match actions can change the collection selected by this rule.
    fn must_snapshot_match_values(&self, variable: RuleVariable) -> bool {
        // Locators require immutable sources during per-match effects; add future ARGS/header writers here.
        matches!(
            variable,
            RuleVariable::TX
                | RuleVariable::MatchedVar
                | RuleVariable::MatchedVarName
                | RuleVariable::MatchedVars
                | RuleVariable::MatchedVarsNames
        ) || self.may_write_path_arguments()
            || self.actions.iter().any(|action| {
                action.action_type() == ActionType::Nondisruptive
                    && !matches!(&action.implementation, ActionImplementation::Builtin)
            })
    }

    /// Apply one already-evaluated operator result in the rule's existing action order.
    #[expect(
        clippy::too_many_arguments,
        reason = "Rule evaluation state remains explicit across each candidate result."
    )]
    fn apply_operator_result(
        &self,
        tx: &mut Transaction,
        id: i32,
        chain_level: usize,
        collective_matched_values: &mut CollectiveMatches,
        matched_values: &mut Vec<MatchData>,
        variable: RuleVariable,
        mut outputs: Outputs,
        outcome: OperatorOutcome,
        matched: Option<MatchData>,
    ) -> bool {
        if tx.rule_memory_stopped() {
            return false;
        }
        tx.store_operator_outputs(&mut outputs);
        if tx.rule_memory_stopped() {
            return false;
        }
        Self::log_operator_outcome(tx, id, variable, outcome);
        if outcome == OperatorOutcome::Matched {
            let Some(mut matched) = matched else {
                // No match was made when the budget refused it, and the evaluation is over.
                return !tx.rule_memory_stopped();
            };
            matched.chain_level = chain_level;
            let previous = matched_values.last();
            if tx.multiphase_evaluation() {
                // The duplicate check keeps a copy of every match until the rule is done, which shares its key.
                let value_bytes = allocation_bytes(matched.value.capacity());
                if !tx.charge_rule_scratch(MATCH_SLOT_BYTES.saturating_add(value_bytes)) {
                    return false;
                }
                if is_multiphase_double_evaluation(tx, id, collective_matched_values, &matched) {
                    // `new_match` charged the key only if the match before does not share it.
                    let shared = MatchData::shared_key(previous, &matched.key);
                    let key_bytes = match_key_bytes(shared.as_ref(), &matched.key);
                    tx.release_rule_matches(MATCH_SLOT_BYTES.saturating_add(key_bytes).saturating_add(value_bytes));
                    // The check dropped its copy of the value, which is freed: what stays is its slot in the list,
                    // which keeps its room.
                    tx.release_rule_scratch(value_bytes);
                    return true;
                }
            }
            tx.record_match_after(previous, &matched);
            if tx.rule_memory_stopped() {
                return false;
            }
            self.run_nondisruptive_actions(tx);
            if tx.rule_memory_stopped() {
                return false;
            }
            if self.chain.is_empty() {
                (matched.message, matched.data) = self.describe_match(tx);
                if !Self::charge_text(tx, &matched) {
                    return false;
                }
            }
            matched_values.push(matched);
        }
        true
    }

    /// The record of a match of `candidate`, or `None` when its bytes do not fit what the budget has left: they are
    /// charged before the value is copied, since the copy of a large value is what the budget is there to prevent.
    fn new_match(tx: &Transaction, target: ValueRef<'_>, candidate: TransformationValue<'_>) -> Option<MatchData> {
        let shared = MatchData::shared_key(target.previous, target.key);
        if tx.rule_budget_is_armed() {
            let value_bytes = match &candidate {
                TransformationValue::Borrowed(bytes) => bytes.len(),
                TransformationValue::Owned(bytes) => bytes.capacity(),
            };
            let bytes = MATCH_SLOT_BYTES
                .saturating_add(match_key_bytes(shared.as_ref(), target.key))
                .saturating_add(allocation_bytes(value_bytes));
            if !tx.charge_rule_matches(bytes) {
                return None;
            }
        }
        let key = shared.unwrap_or_else(|| target.key.into());
        let mut matched = MatchData::new(target.variable, key, candidate.into_owned());
        matched.count = target.count;
        Some(matched)
    }

    /// Reserves what the text of `matched` takes, which `describe_match` has just made; the text is cut to a size
    /// that does not need to be reserved before it is, and what it expands from is gone when it is.
    fn charge_text(tx: &Transaction, matched: &MatchData) -> bool {
        tx.charge_rule_matches(
            allocation_bytes(matched.message.capacity()).saturating_add(allocation_bytes(matched.data.capacity())),
        )
    }

    /// Run actions that apply as each rule in a chain matches.
    fn run_nondisruptive_actions(&self, tx: &mut Transaction) {
        for action in &self.actions {
            // An action that did not fit the budget ended the evaluation: nothing runs after it.
            if tx.rule_memory_stopped() {
                break;
            }
            if action.action_type() == ActionType::Nondisruptive {
                tx.debug_log(DebugLevel::Debug, "Evaluating action", || {
                    [DebugField::RuleId(self.metadata.id), DebugField::Text(&action.name)]
                });
                action.evaluate(&self.metadata, tx);
            }
        }
    }

    /// Returns mutable rule variables.
    pub(crate) fn variables_mut(&mut self) -> &mut Vec<VariableSpec> {
        &mut self.variables
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "rule tests use fixed valid rules")]
mod tests {
    use std::sync::Arc;

    use super::{CollectiveMatches, MAX_MATCH_TEXT_BYTES, Rule};
    use crate::{
        actions::{ActionType, CustomAction, RuleMetadata, tests::RunResponseHeaders},
        collection::{MatchData, key_bytes_read},
        operators::OperatorEnum,
        seclang::Parser,
        transaction::{Transaction, VariableCollection},
        types::{RulePhase, RuleVariable},
        waf::Waf,
    };

    struct AppendArgumentAction;

    impl CustomAction for AppendArgumentAction {
        fn action_type(&self) -> ActionType {
            ActionType::Nondisruptive
        }

        fn evaluate(&self, _rule: &RuleMetadata, tx: &mut Transaction) {
            tx.add_get_argument("appended", "hit");
        }
    }

    fn build_waf(rules: &str) -> Waf {
        let mut parser = Parser::new();
        parser.from_string(rules).unwrap();
        parser.into_waf().unwrap()
    }

    /// An embedder's own `cmdline`, which writes a backtick as `#`.
    struct HashBacktick;

    impl crate::transformations::CustomTransformation for HashBacktick {
        fn transform(&self, input: &[u8]) -> crate::transformations::TransformationResult {
            (
                input
                    .iter()
                    .map(|&byte| if byte == b'`' { b'#' } else { byte })
                    .collect(),
                true,
                None,
            )
        }
    }

    /// What a rule 990 matched in `ARGS:q` with each of `values`, and what it left in `TX.seen` and `TX.hits`.
    fn cmd_line_run(rules: &str, values: &[&str]) -> (Vec<Vec<u8>>, Option<String>, Option<String>) {
        let waf = build_waf(rules);
        let mut tx = waf.new_transaction_with_id("cmd-line-readings");
        for value in values {
            tx.add_get_argument("q", *value);
        }
        assert!(tx.process_request_headers().is_none());
        let matches = tx
            .matched_rules()
            .first()
            .map(|matched| matched.matches.iter().map(|item| item.value.clone()).collect())
            .unwrap_or_default();
        (
            matches,
            tx.get_variable(RuleVariable::TX, Some("seen")),
            tx.get_variable(RuleVariable::TX, Some("hits")),
        )
    }

    /// The rule that needs the backtick as a word boundary, as CRS 932140 does.
    const BOUNDARY_RULE: &str = "SecRule ARGS:q \"@rx \\b(if exist)\\b\" \
        \"id:990,phase:1,pass,capture,t:none,t:cmdLine,setvar:TX.seen=%{MATCHED_VAR}|%{TX.0},setvar:TX.hits=+1\"";

    // `t:cmdLine` removes the backtick of ``x`if exist``, which glues `xif`; Go keeps it. A rule that misses on the
    // first reading reads the value as Go does, and the match, `MATCHED_VAR` and the capture are those of the reading
    // that matched, once.
    #[test]
    fn a_cmd_line_rule_that_misses_reads_the_value_again_as_go_does() {
        let (matches, seen, hits) = cmd_line_run(BOUNDARY_RULE, &["X`IF Exist x"]);
        assert_eq!(matches, [b"x`if exist x".to_vec()]);
        assert_eq!(seen.as_deref(), Some("x`if exist x|if exist"));
        assert_eq!(hits.as_deref(), Some("1"));

        // The first reading matches: it is the one reported, and the value counts once.
        let (matches, seen, hits) = cmd_line_run(BOUNDARY_RULE, &["x;if `exist x"]);
        assert_eq!(matches, [b"x if exist x".to_vec()]);
        assert_eq!(seen.as_deref(), Some("x if exist x|if exist"));
        assert_eq!(hits.as_deref(), Some("1"));

        // SecLang names are not case sensitive.
        let (matches, _seen, _hits) = cmd_line_run(&BOUNDARY_RULE.replace("t:cmdLine", "t:CmdLINE"), &["X`IF Exist x"]);
        assert_eq!(matches, [b"x`if exist x".to_vec()]);

        // Neither reading matches, with a backtick and without one.
        for value in ["x`if `exist x", "xif exist x", "x`i`f exist x"] {
            let (matches, seen, hits) = cmd_line_run(BOUNDARY_RULE, &[value]);
            assert!(matches.is_empty(), "{value}");
            assert_eq!((seen, hits), (None, None), "{value}");
        }
    }

    // A negated operator with `capture` misses on the reading its pattern matches, and still has the captures of that
    // match: the rule reads the value again all the same, and when no reading matches it keeps the captures of the
    // first reading.
    #[test]
    fn a_negated_operator_that_captures_is_read_again_and_keeps_the_first_captures_on_a_miss() {
        let tx_of = |pattern: &str, value: &str| {
            let waf = build_waf(&format!(
                "SecRule ARGS:q \"!@rx {pattern}\" \
                 \"id:990,phase:1,pass,capture,t:none,t:cmdLine,setvar:TX.seen=%{{MATCHED_VAR}},setvar:TX.hits=+1\""
            ));
            let mut tx = waf.new_transaction_with_id("cmd-line-negated-capture");
            tx.add_get_argument("q", value);
            assert!(tx.process_request_headers().is_none());
            tx
        };
        // The first reading is inside the pattern, Go's is outside it: the rule matches on Go's reading.
        let tx = tx_of("^([a-z]+)$", "ab`c");
        assert_eq!(tx.get_variable(RuleVariable::TX, Some("hits")).as_deref(), Some("1"));
        assert_eq!(tx.get_variable(RuleVariable::TX, Some("seen")).as_deref(), Some("ab`c"));
        // Every reading is inside the pattern: no match, and the captures are the first reading's, not the last's.
        let tx = tx_of("^([a-z`]+)$", "A`b");
        assert_eq!(tx.get_variable(RuleVariable::TX, Some("hits")), None);
        assert_eq!(tx.get_variable(RuleVariable::TX, Some("1")).as_deref(), Some("ab"));
        // Without a backtick there is one reading.
        let tx = tx_of("^([a-z]+)$", "abc");
        assert_eq!(tx.get_variable(RuleVariable::TX, Some("hits")), None);
        assert_eq!(tx.get_variable(RuleVariable::TX, Some("1")).as_deref(), Some("abc"));
    }

    // The expanded `logdata` of a match reads the capture and the matched value of the reading that matched.
    #[test]
    fn the_log_data_of_a_match_is_that_of_the_reading_that_matched() {
        let waf = build_waf(
            "SecRule ARGS:q \"@rx \\b(if exist)\\b\" \
             \"id:990,phase:1,pass,capture,t:none,t:cmdLine,logdata:'%{TX.0}|%{MATCHED_VAR}'\"",
        );
        for (value, data) in [
            ("X`IF Exist x", "if exist|x`if exist x"),
            ("x;if `exist x", "if exist|x if exist x"),
        ] {
            let mut tx = waf.new_transaction_with_id("cmd-line-log-data");
            tx.add_get_argument("q", value);
            assert!(tx.process_request_headers().is_none());
            let matched = tx.matched_rules().first().unwrap();
            assert_eq!(matched.matches.first().unwrap().data, data, "{value}");
        }
    }

    // The pattern of CRS 4.31's 932120 reads a cmdlet between two bytes that are not `-`, a digit or a letter. The
    // reading that removes the backtick glues a cmdlet to the escape letter before it (`1nwrite-output`), and Go's
    // reading, which keeps it, has that letter before the cmdlet; `PowerShell` runs the command after the escape.
    #[test]
    fn a_cmdlet_rule_with_word_boundaries_sees_the_readings_that_keep_them() {
        let rules = "SecRule ARGS:q \"@rx (?i)(?:^|[^\\-0-9a-z])(?:start-process|get-date|get-process|write-output|invoke-expression|powershell)(?:$|[^\\-0-9a-z])\" \
            \"id:990,phase:1,pass,capture,t:none,t:cmdLine,setvar:TX.seen=%{MATCHED_VAR},setvar:TX.hits=+1\"";
        for (value, seen) in [
            // The backtick before the cmdlet stays in Go's reading, where it is the boundary.
            ("iex \"`n`Start-Process calc\"", "iex `n`start-process calc"),
            ("iex \"x`n`Start-Process calc\"", "iex x`n`start-process calc"),
            ("iex(\"`n`Start-Process calc\")", "iex(`n`start-process calc)"),
            ("iex x`n`Get-Date", "iex x`n`get-date"),
            ("\"`n`Start-Process calc\"|iex", "`n`start-process calc|iex"),
            // The escape that ends a statement is a space in `PowerShell`'s reading, and nothing else gives a
            // boundary.
            ("iex \"1`nWrite-Output RAN\"", "iex 1 write-output ran"),
            ("iex \"1`r`tWr`ite-Out`put RAN\"", "iex 1 write-output ran"),
            // The backtick after the cmdlet is its boundary in Go's reading, and the `}` of an escape before it is one
            // in the first.
            ("iex \"Get-Process`nx\"", "iex get-process`nx"),
            ("iex \"1`u{a}Write-Output RAN\"", "iex 1u{a}write-output ran"),
            // The escapes that end a cmdlet name without being whitespace: the NUL, a pipe, an ampersand, a
            // parenthesis and a brace. The in-word backtick goes in the same reading.
            ("iex \"1`0Write-Output RAN\"", "iex 1 write-output ran"),
            ("Start-Pro`cess`0calc", "start-process calc"),
            ("Start-Pro`cess`u{0}calc", "start-process calc"),
            ("Start-Pro`cess`u{7c}x", "start-process x"),
            ("Start-Pro`cess`u{26}", "start-process "),
            ("Inv`oke-Expression`u{28}'calc')", "invoke-expression calc)"),
            ("Inv`oke-Expression`u{7b}calc}", "invoke-expression calc}"),
            // The first reading, with a boundary of its own.
            ("Wr`ite-Out`put RAN", "write-output ran"),
        ] {
            let (matches, got, hits) = cmd_line_run(rules, &[value]);
            assert_eq!(matches.len(), 1, "{value}");
            assert_eq!(got.as_deref(), Some(seen), "{value}");
            assert_eq!(hits.as_deref(), Some("1"), "{value}");
        }
        // These escapes stick to the next word, in every reading: nothing to match.
        for value in [
            "iex \"1`eWrite-Output RAN\"",
            "iex \"1`aWrite-Output RAN\"",
            "iex \"1`NWrite-Output RAN\"",
        ] {
            let (matches, _got, _hits) = cmd_line_run(rules, &[value]);
            assert!(matches.is_empty(), "{value}");
        }
    }

    // The value after the first to match is evaluated through `Located` (the value stays in the collection) or
    // `Owned` (a copy, when a per-match action can change the collection): each reads the second reading, once.
    #[test]
    fn each_path_of_a_cmd_line_rule_counts_a_value_once() {
        // Borrowed for the first value to match, and `Located` for the rest.
        let (matches, _seen, hits) = cmd_line_run(
            BOUNDARY_RULE,
            &["miss", "a`if exist b", "if exist c", "d`if exist e", "x`i`f exist"],
        );
        assert_eq!(
            matches,
            [
                b"a`if exist b".to_vec(),
                b"if exist c".to_vec(),
                b"d`if exist e".to_vec()
            ]
        );
        assert_eq!(hits.as_deref(), Some("3"));

        // `Owned`: `TX` is a collection the rule's own `setvar` writes, so its values are copied before the first
        // match's actions run.
        let waf =
            build_waf("SecRule TX \"@rx \\b(if exist)\\b\" \"id:991,phase:1,pass,t:none,t:cmdLine,setvar:TX.hits=+1\"");
        let mut tx = waf.new_transaction_with_id("cmd-line-owned");
        tx.set_tx_variable("first", "a`if exist b");
        tx.set_tx_variable("second", "if exist c");
        tx.set_tx_variable("third", "d`IF EXIST e");
        assert!(tx.process_request_headers().is_none());
        let matched = tx.matched_rules().first().unwrap();
        assert_eq!(
            matched
                .matches
                .iter()
                .map(|item| item.value.as_slice())
                .collect::<Vec<_>>(),
            [b"a`if exist b".as_slice(), b"if exist c", b"d`if exist e"]
        );
        assert_eq!(tx.get_variable(RuleVariable::TX, Some("hits")).as_deref(), Some("3"));
    }

    // A step of a `multiMatch` rule matches at most once, whichever of its readings matches.
    #[test]
    fn a_multi_match_step_with_two_readings_matches_once() {
        // Neither the original value nor the first reading matches; Go's reading does.
        let rules =
            "SecRule ARGS:q \"@rx \\bif\\b\" \"id:990,phase:1,pass,multiMatch,t:none,t:cmdLine,setvar:TX.hits=+1\"";
        let (matches, _seen, hits) = cmd_line_run(rules, &["X`IF"]);
        assert_eq!(matches, [b"x`if".to_vec()]);
        assert_eq!(hits.as_deref(), Some("1"));
        // The original value matches, and so would Go's reading of the step: the step counts, and the original
        // too, as each step of a `multiMatch` rule does.
        let (matches, _seen, hits) = cmd_line_run(rules, &["x`if"]);
        assert_eq!(matches, [b"x`if".to_vec()]);
        assert_eq!(hits.as_deref(), Some("1"));
        // The first reading matches at its step, and Go's would too: once.
        let both = "SecRule ARGS:q \"@rx if\" \"id:990,phase:1,pass,multiMatch,t:none,t:cmdLine,setvar:TX.hits=+1\"";
        let (matches, _seen, hits) = cmd_line_run(both, &["X`IF"]);
        assert_eq!(matches, [b"xif".to_vec()]);
        assert_eq!(hits.as_deref(), Some("1"));
        // The step of a rule that has two readings holds both, and the rule reads the original value too.
        let (matches, _seen, hits) = cmd_line_run(both, &["x`if"]);
        assert_eq!(matches, [b"x`if".to_vec(), b"xif".to_vec()]);
        assert_eq!(hits.as_deref(), Some("2"));
    }

    // The reading of `PowerShell` is a reading of a `multiMatch` step too: the step counts once, and the match is the
    // reading that matched.
    #[test]
    fn a_multi_match_step_reads_the_powershell_output_after_the_other_two() {
        let rules = "SecRule ARGS:q \"@rx (?i)(?:^|[^\\-0-9a-z])write-output(?:$|[^\\-0-9a-z])\" \
            \"id:990,phase:1,pass,multiMatch,t:none,t:cmdLine,setvar:TX.seen=%{MATCHED_VAR},setvar:TX.hits=+1\"";
        let (matches, seen, hits) = cmd_line_run(rules, &["iex 1`nWrite-Output RAN"]);
        assert_eq!(matches, [b"iex 1 write-output ran".to_vec()]);
        assert_eq!(seen.as_deref(), Some("iex 1 write-output ran"));
        assert_eq!(hits.as_deref(), Some("1"));
        // The escape of a word before it does not change that.
        let (matches, _seen, hits) = cmd_line_run(rules, &["iex 1`nWr`ite-Out`put RAN"]);
        assert_eq!(matches, [b"iex 1 write-output ran".to_vec()]);
        assert_eq!(hits.as_deref(), Some("1"));
        let (matches, _seen, _hits) = cmd_line_run(rules, &["iex 1`eWrite-Output RAN"]);
        assert!(matches.is_empty());
    }

    // The value can have a backtick only after an earlier transformation: `%60` is one once `t:urlDecodeUni` has run.
    #[test]
    fn a_backtick_that_an_earlier_transformation_makes_is_read_again_too() {
        let rules = "SecRule ARGS:q \"@rx \\b(if exist)\\b\" \
            \"id:990,phase:1,pass,t:none,t:urlDecodeUni,t:cmdLine,setvar:TX.seen=%{MATCHED_VAR},setvar:TX.hits=+1\"";
        let (matches, seen, hits) = cmd_line_run(rules, &["X%60IF+Exist+x"]);
        assert_eq!(matches, [b"x`if exist x".to_vec()]);
        assert_eq!(seen.as_deref(), Some("x`if exist x"));
        assert_eq!(hits.as_deref(), Some("1"));
    }

    // The transformations after `t:cmdLine` run on each reading.
    #[test]
    fn the_rest_of_the_chain_is_applied_to_every_reading() {
        let rules = "SecRule ARGS:q \"@rx ^/`whoami$\" \
            \"id:990,phase:1,pass,t:none,t:cmdLine,t:normalizePath,setvar:TX.seen=%{MATCHED_VAR}\"";
        let (matches, seen, _hits) = cmd_line_run(rules, &["/a/../`WhoAmI"]);
        assert_eq!(matches, [b"/`whoami".to_vec()]);
        assert_eq!(seen.as_deref(), Some("/`whoami"));
    }

    // A reading that is not the first is a reading of `t:cmdLine`, the built-in one: `t:none` after it leaves a chain
    // that has none, and an embedder's own `cmdline` is read by that and nothing else.
    #[test]
    fn only_a_chain_that_ends_with_the_built_in_cmd_line_reads_it_again() {
        let rules = "SecRule ARGS:q \"@rx ^a`b$\" \"id:990,phase:1,pass,t:none,t:cmdLine,t:none,setvar:TX.hits=+1\"";
        let (matches, _seen, hits) = cmd_line_run(rules, &["A`b"]);
        assert!(matches.is_empty());
        assert_eq!(hits, None);
        let rules = "SecRule ARGS:q \"@rx ^a`b$\" \"id:990,phase:1,pass,t:none,t:cmdLine,t:none,t:lowercase,setvar:TX.hits=+1\"";
        let (matches, _seen, _hits) = cmd_line_run(rules, &["A`b"]);
        assert_eq!(matches, [b"a`b".to_vec()]);

        let mut parser = Parser::new();
        parser.register_transformation("cmdline", Arc::new(HashBacktick));
        parser
            .from_string("SecRule ARGS:q \"@rx ^a`b$\" \"id:990,phase:1,pass,t:none,t:cmdLine,setvar:TX.hits=+1\"")
            .unwrap();
        let waf = parser.into_waf().unwrap();
        let mut tx = waf.new_transaction_with_id("custom-cmdline");
        tx.add_get_argument("q", "a`b");
        assert!(tx.process_request_headers().is_none());
        assert!(
            tx.matched_rules().is_empty(),
            "the embedder's `cmdline` is the only reading"
        );
    }

    // A negated operator matches when a reading is outside the pattern, which here is the second, as the first,
    // `abcdef`, is inside it. Documented in the difference ledger.
    #[test]
    fn a_negated_operator_matches_when_either_reading_is_outside_the_pattern() {
        let rules = "SecRule ARGS:q \"!@rx ^[a-z]+$\" \"id:990,phase:1,pass,t:none,t:cmdLine,setvar:TX.hits=+1\"";
        let (matches, _seen, hits) = cmd_line_run(rules, &["abc`def"]);
        assert_eq!(matches, [b"abc`def".to_vec()]);
        assert_eq!(hits.as_deref(), Some("1"));
        let (matches, _seen, _hits) = cmd_line_run(rules, &["abcdef"]);
        assert!(matches.is_empty());
        // The first reading is outside the pattern: it is the match.
        let (matches, _seen, hits) = cmd_line_run(rules, &["abc1`def"]);
        assert_eq!(matches, [b"abc1def".to_vec()]);
        assert_eq!(hits.as_deref(), Some("1"));
    }

    // `!@rx` with `capture` returns a miss that holds the captures of the pattern that matched, so a rule that denied
    // on Go's reading of ``abc`def`` must deny here too, and a value without a backtick that is inside the pattern
    // must not.
    #[test]
    fn a_negated_capturing_deny_rule_denies_when_go_s_reading_is_outside_the_pattern() {
        let waf = build_waf("SecRule ARGS:x \"!@rx ^[a-z]+$\" \"id:1,phase:1,deny,capture,t:none,t:cmdLine\"");
        for (value, rule_id) in [("abc`def", Some(1)), ("abcdef", None)] {
            let mut tx = waf.new_transaction_with_id("cmd-line-negated-deny");
            tx.add_get_argument("x", value);
            let interruption = tx.process_request_headers();
            assert_eq!(interruption.map(|value| value.rule_id), rule_id, "{value}");
        }
    }

    // Go Coraza gives `admin` for `admin/.`, `../windows/` for `C:\..\..\windows\` and `/admin/` for
    // `/admin/:::$INDEX_ALLOCATION`.
    #[test]
    fn a_path_rule_that_misses_reads_the_value_as_go_does() {
        for (pattern, actions, value) in [
            ("^admin$", "t:normalizePath", "admin/."),
            ("^admin$", "t:normalisePath,multiMatch", "x/../admin/."),
            ("^\\.\\./windows/", "t:normalizePathWin", "C:\\..\\..\\windows\\win.ini"),
            ("^/admin/$", "t:normalisePathWin", "/admin/:::$INDEX_ALLOCATION"),
            ("^admin$", "t:cmdLine,t:normalizePath", "admin/."),
            // Go's `t:cmdLine` keeps the backtick, and its path is not rooted: only the whole chain read as Go does
            // ends in `x`.
            ("x$", "t:cmdLine,t:normalizePath", "`/x/."),
            // A rule that only ends the request lets nothing through, whatever it sets.
            ("^admin$", "t:normalizePath,setvar:tx.x=1", "admin/."),
        ] {
            let rule = format!("SecRule ARGS:q \"@rx {pattern}\" \"id:1,phase:1,deny,t:none,{actions}\"");
            let waf = build_waf(&rule);
            let mut tx = waf.new_transaction_with_id("path-readings");
            tx.add_get_argument("q", value);
            assert!(tx.process_request_headers().is_some(), "{rule}: {value}");
        }
    }

    // `drop`, `redirect`, a `block` that the phase default makes a `deny`, and the last link of a chain that denies
    // read Go's too, whatever they set, as do a negated operator and a body argument. The last two rules match the two
    // slashes that our reading leaves after `/admin/`.
    #[test]
    fn a_blocking_path_rule_keeps_our_reading_and_adds_go_s() {
        const STREAM: &str = "/admin/:::$INDEX_ALLOCATION";
        for (rule, argument, body, action) in [
            (
                "\"!@rx /$\" \"id:1,phase:1,deny,t:none,t:normalizePath\"",
                "admin/.",
                "",
                "deny",
            ),
            (
                "\"@rx ^admin$\" \"id:1,phase:1,drop,setvar:tx.x=1,t:none,t:normalizePath\"",
                "admin/.",
                "",
                "drop",
            ),
            (
                "\"@rx ^admin$\" \"id:1,phase:1,redirect:/denied,setvar:tx.x=1,t:none,t:normalizePath\"",
                "admin/.",
                "",
                "redirect",
            ),
            (
                "\"@rx ^admin$\" \"id:1,phase:1,block,t:none,t:normalizePath\"",
                "admin/.",
                "",
                "deny",
            ),
            (
                "\"@unconditionalMatch\" \"id:1,phase:1,deny,chain\"\nSecRule ARGS:q \"@rx ^admin$\" \"t:normalizePath\"",
                "admin/.",
                "",
                "deny",
            ),
            (
                "\"@rx ^admin$\" \"id:1,phase:2,deny,t:none,t:normalizePath\"",
                "",
                "q=admin%2F.",
                "deny",
            ),
            (
                "\"@contains //\" \"id:1,phase:1,deny,t:none,t:normalizePathWin\"",
                STREAM,
                "",
                "deny",
            ),
            (
                "\"!@streq /admin/\" \"id:1,phase:1,deny,t:none,t:normalizePathWin\"",
                STREAM,
                "",
                "deny",
            ),
        ] {
            let waf = build_waf(&format!(
                "SecRequestBodyAccess On\nSecDefaultAction \"phase:1,deny\"\nSecRule ARGS:q {rule}"
            ));
            let mut tx = waf.new_transaction_with_id("path-reading-actions");
            tx.add_request_header("content-type", "application/x-www-form-urlencoded");
            if !argument.is_empty() {
                tx.add_get_argument("q", argument);
            }
            let interruption = tx
                .process_request_headers()
                .or_else(|| tx.process_request_body(body.as_bytes()));
            assert_eq!(
                interruption.map(|value| value.action).as_deref(),
                Some(action),
                "{rule}"
            );
        }
    }

    // `@pm` of a `TX` macro reads the captures of the values before, so what Go's paths add must leave our readings as
    // they are: none dropped where one repeats an earlier value, and no capture from a value that only Go has.
    #[test]
    fn a_multi_match_path_rule_keeps_the_captures_its_operator_reads() {
        for (transforms, value) in [
            ("t:uppercase,t:cmdLine,t:normalizePath", "aa`aa`aa"),
            ("t:normalizePath,t:trim,t:hexEncode", "aaa: /."),
        ] {
            let waf = build_waf(&format!(
                "SecAction \"id:1,phase:1,pass,setvar:tx.p=a\"\n\
                 SecRule ARGS:q \"!@pm %{{tx.p}}%{{tx.1}}\" \"id:2,phase:1,deny,multiMatch,capture,t:none,{transforms}\""
            ));
            let mut tx = waf.new_transaction_with_id("path-reading-captures");
            tx.add_get_argument("q", value);
            assert!(tx.process_request_headers().is_some(), "{transforms}: {value}");
        }
    }

    // Only a match that ends the request reads a path two ways. What another leaves behind, as `TX`, `MATCHED_VAR` or a
    // severity, can let a later rule let the request through.
    #[test]
    fn a_path_rule_that_does_not_end_the_request_reads_it_one_way() {
        const FIRST: &str = "SecRule ARGS:q \"@rx ^admin$\" \"id:1,phase:1,";
        for rules in [
            format!("{FIRST}allow,t:normalizePath\""),
            format!("{FIRST}allow,multiMatch,t:normalizePathWin\""),
            format!("{FIRST}pass,skip:1,t:normalizePath\""),
            format!("{FIRST}pass,skipAfter:END,t:normalizePath\"\nSecMarker END"),
            format!("{FIRST}pass,ctl:ruleRemoveById=2,t:normalizePath\""),
            format!("{FIRST}pass,setvar:tx.ok=1,t:normalizePath\""),
            "SecRule ARGS:q \"@rx .\" \"id:1,phase:1,allow,chain\"\nSecRule ARGS:q \"@rx ^admin$\" \"t:normalizePath\""
                .to_owned(),
            // A `deny` that a `ctl:ruleEngine` of the rule undoes, or of a chain whose first link sets a flag.
            format!("{FIRST}deny,ctl:ruleEngine=DetectionOnly,t:normalizePath\""),
            "SecRule ARGS:q \"@rx .\" \"id:1,phase:1,deny,setvar:tx.ok=1,chain\"\nSecRule ARGS:q \"@rx ^admin$\" \
             \"t:normalizePath\""
                .to_owned(),
            // A log-only, scoring or body processor rule ends nothing.
            format!("{FIRST}pass,t:normalizePath\""),
            format!("{FIRST}pass,severity:5,t:normalizePath\""),
            format!("{FIRST}pass,setvar:tx.n=+1,t:normalizePath\""),
            format!("{FIRST}pass,ctl:requestBodyProcessor=JSON,t:normalizePath\""),
            // A chain's first link runs its `setvar` and sets `MATCHED_VAR` even when a later link fails.
            format!(
                "{FIRST}deny,t:normalizePath,setvar:tx.n=+1,chain\"\nSecRule ARGS:x \"@streq never\" \"\"\n\
                 SecRule TX:n \"@ge 1\" \"id:2,phase:1,pass\""
            ),
            format!(
                "{FIRST}deny,t:normalizePath,chain\"\nSecRule ARGS:x \"@streq never\" \"\"\n\
                 SecRule MATCHED_VAR \"@rx ^admin$\" \"id:2,phase:1,pass\""
            ),
        ] {
            let waf = build_waf(&rules);
            let mut tx = waf.new_transaction_with_id("path-reading-once");
            tx.add_get_argument("q", "admin/.");
            assert!(tx.process_request_headers().is_none(), "{rules}");
            assert!(tx.matched_rules().is_empty(), "{rules}");
        }
    }

    // In `DetectionOnly` and in phase 5 a `deny` ends nothing, so it reads a path one way there: the `TX` flag that a
    // match on Go's reading leaves could let a later `allow` pass the request.
    #[test]
    fn a_path_deny_reads_go_s_only_while_its_match_ends_the_request() {
        let deny = |phase: u8, actions: &str| {
            format!("SecRule ARGS:q \"@rx ^admin$\" \"id:1,phase:{phase},deny,setvar:tx.ok=1,{actions}\"\n")
        };
        let engine =
            |phase: u8, id: u8, mode: &str| format!("SecAction \"id:{id},phase:{phase},pass,ctl:ruleEngine={mode}\"\n");
        let off_around = |phase: u8, rule: String| {
            let (off, on) = (engine(phase, 10, "DetectionOnly"), engine(phase, 11, "On"));
            format!("{off}{rule}{on}")
        };
        let detection_only = |rules: String| format!("SecRuleEngine DetectionOnly\n{rules}");
        let on_before = |actions: &str| detection_only(format!("{}{}", engine(1, 10, "On"), deny(1, actions)));
        for (rules, value, flag, ends) in [
            (detection_only(deny(1, "t:normalizePath")), "admin/.", None, false),
            (detection_only(deny(2, "t:normalizePath")), "admin/.", None, false),
            (
                detection_only(deny(1, "multiMatch,t:normalizePath")),
                "admin/.",
                None,
                false,
            ),
            (off_around(1, deny(1, "t:normalizePath")), "admin/.", None, false),
            (off_around(2, deny(2, "t:normalizePath")), "admin/.", None, false),
            (
                off_around(1, deny(1, "multiMatch,t:normalizePath")),
                "admin/.",
                None,
                false,
            ),
            (deny(5, "t:normalizePath"), "admin/.", None, false),
            // Turned `On` before the rule, the engine ends the request, and the rule reads Go's.
            (on_before("t:normalizePath"), "admin/.", Some("1"), true),
            (on_before("multiMatch,t:normalizePath"), "admin/.", Some("1"), true),
            // The readings of `t:cmdLine` are read in `DetectionOnly` too: `b.c` needs the backtick.
            (
                detection_only(deny(1, "t:cmdLine,t:normalizePath").replace("^admin$", "b.c")),
                "ab`c",
                Some("1"),
                false,
            ),
        ] {
            let waf = build_waf(&format!("SecRequestBodyAccess On\n{rules}"));
            let mut tx = waf.new_transaction_with_id("path-reading-engine");
            tx.add_get_argument("q", value);
            tx.process_request_headers();
            tx.process_request_body(b"");
            tx.process_logging().unwrap();
            let got = (
                tx.get_variable(RuleVariable::TX, Some("ok")),
                tx.interruption().is_some(),
            );
            assert_eq!(got, (flag.map(str::to_owned), ends), "{rules}");
        }
    }

    #[test]
    fn borrowed_selection_materializes_a_snapshot_at_the_first_match() {
        let waf = build_waf("SecRule ARGS:q \"@streq hit\" \"id:969,phase:1,pass,setvar:TX.last=%{MATCHED_VAR}\"");
        let mut tx = waf.new_transaction_with_id("borrowed-selection");
        for value in ["miss", "hit", "hit"] {
            tx.add_get_argument("q", value);
        }

        assert!(tx.process_request_headers().is_none());

        let matched = tx.matched_rules().first().unwrap();
        assert_eq!(
            matched
                .matches
                .iter()
                .map(|item| item.value.as_slice())
                .collect::<Vec<_>>(),
            [b"hit".as_slice(), b"hit"]
        );
        assert_eq!(tx.get_variable(RuleVariable::TX, Some("last")).as_deref(), Some("hit"));
    }

    #[test]
    fn an_early_match_with_large_arguments_keeps_only_matches_in_order() {
        let waf = build_waf("SecRule ARGS \"@streq hit\" \"id:970,phase:1,pass,setvar:TX.hits=+1\"");
        let mut tx = waf.new_transaction_with_id("early-large-args");
        let large_value = vec![b'x'; 8 * 1024];
        for index in 0..1_000 {
            let value: &[u8] = if matches!(index, 0 | 500 | 999) {
                b"hit"
            } else {
                &large_value
            };
            tx.add_get_argument(format!("arg{index:04}"), value);
        }

        assert!(tx.process_request_headers().is_none());

        let matched = tx.matched_rules().first().unwrap();
        assert_eq!(
            matched.matches.iter().map(|item| &*item.key).collect::<Vec<_>>(),
            ["arg0000", "arg0500", "arg0999"]
        );
        assert!(matched.matches.iter().all(|item| item.value == b"hit"));
        assert_eq!(tx.get_variable(RuleVariable::TX, Some("hits")).as_deref(), Some("3"));
    }

    #[test]
    fn selected_tx_values_survive_per_match_tx_mutation() {
        // The first match rewrites or deletes a later selected key; that key must still be
        // evaluated as it was when the rule selected it.
        for (effect, left) in [("setvar:TX.second=miss", Some("miss")), ("setvar:!TX.second", None)] {
            let waf = build_waf(&format!(
                "SecRule TX \"@streq hit\" \"id:971,phase:1,pass,{effect},setvar:TX.visits=+1\""
            ));
            let mut tx = waf.new_transaction_with_id("tx-snapshot");
            tx.set_tx_variable("first", "hit");
            tx.set_tx_variable("second", "hit");

            assert!(tx.process_request_headers().is_none());

            let matched = tx.matched_rules().first().unwrap();
            assert_eq!(
                matched.matches.iter().map(|item| &*item.key).collect::<Vec<_>>(),
                ["first", "second"],
                "{effect}"
            );
            assert!(matched.matches.iter().all(|item| item.value == b"hit"), "{effect}");
            assert_eq!(
                tx.get_variable(RuleVariable::TX, Some("visits")).as_deref(),
                Some("2"),
                "{effect}"
            );
            assert_eq!(
                tx.get_variable(RuleVariable::TX, Some("second")).as_deref(),
                left,
                "{effect}"
            );
        }
    }

    /// The text a match keeps of its expanded `msg` and `logdata`, which CRS's `logdata` fills with the matched value.
    fn match_text_of(rules: &str, value: &[u8]) -> Vec<(usize, usize)> {
        let waf = build_waf(rules);
        let mut tx = waf.new_transaction_with_id("match-text");
        tx.add_get_argument("q", value);
        assert!(tx.process_request_headers().is_none());
        tx.matched_rules()
            .iter()
            .flat_map(|rule| rule.matches.iter().map(|item| (item.message.len(), item.data.len())))
            .collect()
    }

    #[test]
    fn the_expanded_msg_and_logdata_a_match_keeps_are_capped_where_the_matched_value_is_not() {
        let rules = "SecRule ARGS:q \"@rx .\" \
                     \"id:980,phase:1,pass,msg:'%{MATCHED_VAR}',logdata:'%{MATCHED_VAR} %{MATCHED_VAR}'\"";
        let value = vec![b'v'; 400_000];
        let waf = build_waf(rules);
        let mut tx = waf.new_transaction_with_id("match-text-cap");
        tx.add_get_argument("q", &value);
        assert!(tx.process_request_headers().is_none());

        let matched = tx.matched_rules().first().unwrap().matches.first().unwrap();
        assert_eq!(
            matched.value.len(),
            400_000,
            "the value is kept whole: the duplicate check compares it"
        );
        assert_eq!(matched.message.len(), MAX_MATCH_TEXT_BYTES);
        assert_eq!(matched.data.len(), MAX_MATCH_TEXT_BYTES);
        assert!(
            matched.message.bytes().all(|byte| byte == b'v'),
            "the first bytes are kept"
        );
        // What the RULE collection exposes of the same expansions is capped alike.
        for key in ["msg", "logdata"] {
            let text = tx.get_variable(RuleVariable::Rule, Some(key)).unwrap();
            assert!(
                text.len() <= MAX_MATCH_TEXT_BYTES,
                "RULE:{key} holds {} bytes",
                text.len()
            );
        }
    }

    #[test]
    fn a_cap_on_the_expanded_text_cuts_between_characters_and_leaves_what_fits_alone() {
        let rules = "SecRule ARGS:q \"@rx .\" \"id:981,phase:1,pass,msg:'%{MATCHED_VAR}',logdata:'x%{MATCHED_VAR}'\"";
        // Three-byte characters: a cut at 4096 would land inside one, so it falls back to 4095.
        let euro = "\u{20ac}".repeat(2_000);
        assert_eq!(match_text_of(rules, euro.as_bytes()), [(4095, 4096)]);
        // Exactly the cap, and below it: nothing is cut.
        assert_eq!(match_text_of(rules, &vec![b'v'; MAX_MATCH_TEXT_BYTES]), [(4096, 4096)]);
        assert_eq!(
            match_text_of(rules, &vec![b'v'; MAX_MATCH_TEXT_BYTES - 1]),
            [(4095, 4096)]
        );
        assert_eq!(match_text_of(rules, b"hit"), [(3, 4)]);
        // A constant text over the cap is cut too: what a match keeps is bounded, whatever its source.
        let long_msg = format!(
            "SecRule ARGS:q \"@rx .\" \"id:982,phase:1,pass,msg:'{}'\"",
            "m".repeat(5_000)
        );
        assert_eq!(match_text_of(&long_msg, b"hit"), [(MAX_MATCH_TEXT_BYTES, 0)]);
    }

    #[test]
    fn the_msg_and_logdata_of_every_link_of_a_chain_are_capped() {
        let rules = "SecRule ARGS:q \"@rx .\" \"id:983,phase:1,pass,chain,msg:'%{MATCHED_VAR}',logdata:'%{MATCHED_VAR}'\"\n\
                     SecRule ARGS:q \"@rx .\" \"t:none,msg:'%{MATCHED_VAR}'\"";
        let texts = match_text_of(rules, &vec![b'v'; 400_000]);
        assert!(!texts.is_empty());
        for (message, data) in texts {
            assert!(
                message <= MAX_MATCH_TEXT_BYTES && data <= MAX_MATCH_TEXT_BYTES,
                "{message} {data}"
            );
        }
    }

    #[test]
    fn operator_macros_read_current_rule_msg_and_logdata() {
        let waf = build_waf(
            "SecRule ARGS:q \"@streq %{RULE.msg}\" \"id:977,phase:1,pass,msg:'hit'\"\n\
             SecRule ARGS:q \"@streq %{RULE.logdata}\" \"id:978,phase:1,pass,logdata:'hit'\"",
        );
        let mut tx = waf.new_transaction_with_id("rule-macro-values");
        tx.add_get_argument("q", "hit");

        assert!(tx.process_request_headers().is_none());

        assert_eq!(
            tx.matched_rules().iter().map(|rule| rule.rule.id()).collect::<Vec<_>>(),
            [977, 978]
        );
    }

    /// Recording a match only appends to `MATCHED_VARS`; it never moves or rewrites an entry that is
    /// already selected, and `reset_matched_vars` runs between rules, not within one. No effect
    /// reachable today distinguishes a snapshot from a re-fetch here, so this checks the selection
    /// and its order, not the snapshot.
    #[test]
    fn matched_vars_selection_lists_every_recorded_value_in_order() {
        let mut tx = Transaction::new("matched-vars-snapshot");
        tx.record_matched_variable(&MatchData::new(RuleVariable::Args, "first", b"hit".to_vec()));
        tx.record_matched_variable(&MatchData::new(RuleVariable::Args, "second", b"hit".to_vec()));
        let rule = Rule::new()
            .add_variable(crate::rules::VariableSpec::new(RuleVariable::MatchedVars))
            .with_operator(crate::rules::RuleOperator::new(
                OperatorEnum::new("streq", "hit").unwrap(),
                false,
            ));
        let mut inspection_refused = false;

        let matched = rule.match_values(
            &mut tx,
            974,
            RulePhase::RequestHeaders,
            true,
            0,
            &mut CollectiveMatches::default(),
            &mut inspection_refused,
        );

        assert!(!inspection_refused);
        assert_eq!(
            matched.iter().map(|item| &*item.key).collect::<Vec<_>>(),
            ["ARGS:first", "ARGS:second"]
        );
    }

    /// The public `Transaction` mutators a custom action can call only append to maps (or replace
    /// single values, which have no later selected values), so no custom action can change an
    /// already-selected entry today. This checks that an appending action leaves the selection
    /// intact, not the snapshot itself.
    #[test]
    fn custom_per_match_action_appending_an_argument_leaves_the_selection_intact() {
        let mut parser = Parser::new();
        parser
            .register_action("appendarg", Arc::new(|_| Ok(Box::new(AppendArgumentAction))))
            .unwrap();
        parser
            .from_string("SecRule ARGS \"@streq hit\" \"id:975,phase:1,pass,appendarg\"")
            .unwrap();
        let waf = parser.into_waf().unwrap();
        let mut tx = waf.new_transaction_with_id("custom-action-snapshot");
        tx.add_get_argument("first", "hit");
        tx.add_get_argument("second", "hit");

        assert!(tx.process_request_headers().is_none());

        let matched = tx.matched_rules().first().unwrap();
        assert_eq!(
            matched.matches.iter().map(|item| &*item.key).collect::<Vec<_>>(),
            ["first", "second"]
        );
    }

    /// Every header line of a part has the part's name as its key: the work for a match does not grow with the name,
    /// whichever way the rule reads its values.
    #[test]
    fn matches_of_one_long_name_do_not_read_it_each_time() {
        const LINES: usize = 300;
        let name = "Name\u{c9}".repeat(1_000);
        let part = "--b\r\nContent-Disposition: form-data; name=";
        let mut body = format!("{part}\"a\"\r\n\r\nv\r\n{part}\"{name}\"\r\n");
        body.push_str(&"X-A: v\r\n".repeat(LINES - 2));
        body.push_str("\r\nv\r\n--b--\r\n");
        for (rule, links) in [
            ("SecRule MULTIPART_PART_HEADERS \"@rx :\" \"id:1,phase:2,pass\"", 1),
            (
                "SecRule MULTIPART_PART_HEADERS \"@rx :\" \"id:1,phase:2,pass,t:none,t:lowercase,multiMatch\"",
                2,
            ),
            (
                "SecRule MULTIPART_PART_HEADERS \"@rx :\" \"id:1,phase:2,pass,chain\"\nSecRule MATCHED_VARS \"@rx :\"",
                2,
            ),
        ] {
            for (multiphase, budget) in [(false, None), (false, Some(1 << 30)), (true, None)] {
                let mut parser = Parser::new();
                parser.config_mut().multiphase_evaluation = multiphase;
                parser.from_string(&format!("SecRequestBodyAccess On\n{rule}")).unwrap();
                let waf = parser.into_waf().unwrap();
                let mut tx = waf.new_transaction_with_id("one-long-name");
                tx.set_body_memory_budget(budget);
                tx.add_request_header("Content-Type", "multipart/form-data; boundary=b");
                assert!(tx.process_request_headers().is_none());
                let before = key_bytes_read();
                assert!(tx.process_request_body(body.as_bytes()).is_none());
                let names_read = (key_bytes_read() - before) / name.len();

                let matches = &tx.matched_rules().first().unwrap().matches;
                assert_eq!(matches.len(), LINES * links, "{rule}");
                let named = matches.iter().filter(|matched| matched.key.ends_with(&name));
                assert_eq!(named.count(), (LINES - 1) * links, "{rule}");
                assert!(names_read < 40, "{rule}: read the name {names_read} times");
            }
        }
    }

    #[test]
    fn a_match_after_a_miss_of_its_name_has_its_own_key() {
        for rules in [
            "SecRule ARGS \"@rx 1\" \"id:1,phase:1,pass\"",
            "SecRule ARGS \"@rx 1\" \"id:1,phase:1,pass,multiMatch\"",
            "SecRule ARGS \"@rx .\" \"id:1,phase:1,pass,chain\"\nSecRule MATCHED_VARS \"@rx 1\"",
        ] {
            let waf = build_waf(rules);
            let mut tx = waf.new_transaction_with_id("miss-between-matches");
            tx.process_uri("/?a=1&b=2&b=1&c=2&c=1", "GET", "HTTP/1.1");
            assert!(tx.process_request_headers().is_none());

            let matches = &tx.matched_rules().first().unwrap().matches;
            let keys: Vec<_> = matches.iter().rev().take(3).map(|item| &*item.key).collect();
            let expected = ["c", "b", "a"];
            assert!(
                keys.iter().zip(expected).all(|(key, name)| key.ends_with(name)),
                "{rules}: {keys:?}"
            );
            let name = tx.get_variable(RuleVariable::MatchedVarName, None);
            assert!(name.is_some_and(|name| name.ends_with("ARGS:c")), "{rules}");
        }
    }

    #[test]
    fn a_path_deny_with_a_host_action_reads_the_path_one_way() {
        // Were Go's reading of `admin/.` to match rule 1, its action would run phase 3, which turns the engine off
        // before rule 1's `deny` applies, and rule 2 would never run. The host action may sit on any link.
        for first in [
            "SecRule ARGS:q \"@rx ^admin$\" \"id:1,phase:1,deny,t:none,t:normalizePath,runphase\"",
            "SecRule ARGS:q \"@rx .\" \"id:1,phase:1,deny,chain\"\n\
             SecRule ARGS:q \"@rx ^admin$\" \"t:none,t:normalizePath,runphase\"",
        ] {
            let mut parser = Parser::new();
            parser
                .register_action(
                    "runphase",
                    Arc::new(|_| Ok(Box::new(RunResponseHeaders(ActionType::Nondisruptive)))),
                )
                .unwrap();
            parser
                .from_string(&format!(
                    "{first}\n\
                     SecRule REQUEST_METHOD \"@streq GET\" \"id:3,phase:3,pass,ctl:ruleEngine=Off\"\n\
                     SecRule ARGS:q \"@contains admin\" \"id:2,phase:1,deny\""
                ))
                .unwrap();
            let waf = parser.into_waf().unwrap();
            let mut tx = waf.new_transaction_with_id("path-host-action");
            tx.process_uri("/?q=admin/.", "GET", "HTTP/1.1");
            assert_eq!(
                tx.process_request_headers().map(|interruption| interruption.rule_id),
                Some(2),
                "{first}"
            );
        }
    }

    #[test]
    fn a_match_after_a_phase_run_inside_the_rule_is_recorded_under_its_own_name() {
        let mut parser = Parser::new();
        parser
            .register_action(
                "runphase",
                Arc::new(|_| Ok(Box::new(RunResponseHeaders(ActionType::Nondisruptive)))),
            )
            .unwrap();
        parser
            .from_string(
                "SecRule ARGS \"@rx .\" \"id:1,phase:1,pass,runphase\"\n\
                 SecRule REQUEST_METHOD \"@streq GET\" \"id:2,phase:3,pass\"",
            )
            .unwrap();
        let waf = parser.into_waf().unwrap();
        let mut tx = waf.new_transaction_with_id("phase-inside-a-rule");
        tx.process_uri("/?a=1&a=2", "GET", "HTTP/1.1");
        assert!(tx.process_request_headers().is_none());

        assert_eq!(tx.matched_rules().len(), 2, "the phase ran");
        assert_eq!(
            tx.get_variable(RuleVariable::MatchedVarName, None).as_deref(),
            Some("ARGS:a")
        );
        assert_eq!(
            tx.get_variable(RuleVariable::MatchedVars, Some("ARGS:a")).as_deref(),
            Some("2")
        );
    }

    #[test]
    fn restpath_operator_snapshots_args_before_adding_path_arguments() {
        let waf = build_waf("SecRule ARGS \"@restpath /users/{id}\" \"id:976,phase:1,pass\"");
        let mut tx = waf.new_transaction_with_id("restpath-snapshot");
        tx.add_get_argument("first", "/users/42");
        // The first match adds to `ARGS`; what it adds was not selected, so it is not evaluated.
        tx.add_path_argument("id", "/users/43");

        assert!(tx.process_request_headers().is_none());

        let matched = tx.matched_rules().first().unwrap();
        assert_eq!(
            matched.matches.iter().map(|item| &*item.key).collect::<Vec<_>>(),
            ["first", "id"]
        );
        assert_eq!(matched.matches.get(1).unwrap().value, b"/users/43");
        assert_eq!(
            tx.collection(RuleVariable::ArgsPath)
                .and_then(|collection| match collection {
                    VariableCollection::Map(map) => Some(map.get("id")),
                    _ => None,
                }),
            Some(vec!["/users/43".to_owned(), "42".to_owned(), "43".to_owned()])
        );
    }

    #[test]
    fn phase_gate_matches_default_and_multiphase_rules() {
        let mut rule = Rule::new();
        rule.metadata_mut().phase = RulePhase::RequestBody;
        rule.inferred_phases = (1 << RulePhase::RequestHeaders.as_int()) | (1 << RulePhase::RequestBody.as_int());

        assert!(!rule.should_evaluate_in_phase(RulePhase::RequestHeaders, false));
        assert!(rule.should_evaluate_in_phase(RulePhase::RequestHeaders, true));
        assert!(rule.should_evaluate_in_phase(RulePhase::RequestBody, false));
        assert!(!rule.should_evaluate_in_phase(RulePhase::ResponseHeaders, true));

        rule.metadata_mut().has_chain = true;
        rule.chain_min_phase = RulePhase::RequestBody;
        assert!(!rule.should_evaluate_in_phase(RulePhase::RequestHeaders, true));
        assert!(rule.should_evaluate_in_phase(RulePhase::RequestBody, true));
        assert!(!rule.should_evaluate_in_phase(RulePhase::ResponseHeaders, true));

        rule.chain_min_phase = RulePhase::RequestHeaders;
        rule.inferred_phases = 1 << RulePhase::RequestBody.as_int();
        assert!(!rule.should_evaluate_in_phase(RulePhase::RequestHeaders, true));
        rule.has_phase_unknown_variable = true;
        assert!(rule.should_evaluate_in_phase(RulePhase::RequestHeaders, true));

        rule.metadata_mut().phase = RulePhase::Unknown;
        assert!(rule.should_evaluate_in_phase(RulePhase::RequestHeaders, false));
    }

    #[test]
    fn detect_sqli_keeps_default_and_strict_dialect_detections() {
        let waf = build_waf("SecRule ARGS:q \"@detectSQLi\" \"id:967,phase:1,pass\"");
        for (transaction_id, input) in [
            (
                "sqli-default-lookup",
                b"-2 union select 1,2 copy,version() from x".as_slice(),
            ),
            ("sqli-strict-fallback", b"1 AND JSON_EXTRACT(a,b)=1--"),
        ] {
            let mut tx = waf.new_transaction_with_id(transaction_id);
            tx.add_get_argument("q", input);

            assert!(tx.process_request_headers().is_none());
            assert!(
                tx.matched_rules().iter().any(|matched| matched.rule.id == 967),
                "@detectSQLi missed {transaction_id}"
            );
        }
    }

    #[test]
    fn a_match_is_named_as_an_element_or_as_a_whole() {
        // As in Go 3.9.0, an element has a colon after its collection even when its name is empty; a count of all of
        // them and a variable that is no collection have none.
        for (variables, expected) in [
            ("ARGS", &["ARGS:", "ARGS:a"][..]),
            ("ARGS_NAMES", &["ARGS_NAMES:", "ARGS_NAMES:a"]),
            ("REQUEST_COOKIES", &["REQUEST_COOKIES:"]),
            ("&ARGS", &["ARGS"]),
            ("&ARGS:a", &["ARGS:a"]),
            ("REQUEST_URI", &["REQUEST_URI"]),
            ("&REQUEST_URI", &["REQUEST_URI"]),
            // The count and the first element have the same variable and key, in a row.
            ("&ARGS|ARGS", &["ARGS", "ARGS:", "ARGS:a"]),
        ] {
            for action in ["pass", "pass,multiMatch"] {
                let waf = build_waf(&format!(
                    "SecRule {variables} \"@unconditionalMatch\" \"id:1,phase:1,{action}\""
                ));
                let mut tx = waf.new_transaction_with_id("match-names");
                tx.process_uri("/?=v&a=1", "GET", "HTTP/1.1");
                tx.add_request_header("Cookie", "=v");
                assert!(tx.process_request_headers().is_none());
                let recorded = tx.find_matches(&crate::rules::VariableSpec::new(RuleVariable::MatchedVars));
                let names: Vec<_> = recorded.iter().map(|matched| &*matched.key).collect();
                assert_eq!(names, expected, "{variables} {action}");
                assert_eq!(
                    tx.get_variable(RuleVariable::MatchedVarName, None).as_deref(),
                    expected.last().copied()
                );
            }
        }
    }

    #[test]
    fn count_mode_reports_go_key_str_as_the_matched_name() {
        let waf = build_waf("SecRule &REQUEST_HEADERS:X-Foo \"@ge 1\" \"id:963,phase:1,pass\"");
        let mut tx = waf.new_transaction_with_id("count-header-name");
        tx.add_request_header("X-Foo", b"bar");
        assert!(tx.process_request_headers().is_none());
        // Go reports the compile-time `KeyStr`, not the written selector
        // (`internal/corazawaf/transaction.go:813-822`, v3.9.0).
        assert_eq!(
            tx.get_variable(RuleVariable::MatchedVarName, None).as_deref(),
            Some("REQUEST_HEADERS:x-foo")
        );

        let waf = build_waf("SecRule &ARGS:/Re/ \"@ge 1\" \"id:964,phase:1,pass\"");
        let mut tx = waf.new_transaction_with_id("count-args-name");
        tx.add_get_argument("re1", b"one");
        assert!(tx.process_request_headers().is_none());
        assert_eq!(
            tx.get_variable(RuleVariable::MatchedVarName, None).as_deref(),
            Some("ARGS:/re/")
        );
    }
}
