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
    collections::{BTreeSet, HashMap, HashSet},
    sync::Arc,
};

use ahash::RandomState;

use crate::{
    actions::ActionImplementation,
    collection::MatchData,
    operators::Macro,
    rules::{Rule, RuleOperator, VariableSpec, key_regex::KeyRegex, variable::VariableKey},
    transaction::{MatchedRule, Transaction},
    types::{RulePhase, RuleVariable},
    utils::lowercase_like_go,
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

/// The phase from which a chain reads `variable` whole: before it, a count or what a body writes holds another value
/// than the one the rule reads in its own phase.
fn whole_from(variable: &VariableSpec) -> Option<RulePhase> {
    use RuleVariable as V;
    match variable.variable() {
        // What rules write, and what `waits` orders.
        V::TX | V::MatchedVar | V::MatchedVarName | V::MatchedVars | V::MatchedVarsNames | V::Rule => None,
        V::ArgsCombinedSize => Some(RulePhase::RequestBody),
        other if starts_with_headers(other) => variable.multiphase_phase(),
        V::ResBodyError
        | V::ResBodyErrorMsg
        | V::ResBodyProcessor
        | V::ResBodyProcessorError
        | V::ResBodyProcessorErrorMsg => Some(RulePhase::ResponseBody),
        _ => variable.multiphase_phase().or(Some(RulePhase::RequestBody)),
    }
}

/// Whether a chain reads `variable` before it is whole and before the phase of its rule, where it reads it
/// whatever it holds, as without multiphase evaluation.
pub(crate) fn read_in_part(variable: &VariableSpec, phase: RulePhase, rule_phase: RulePhase) -> bool {
    phase < rule_phase && whole_from(variable).is_some_and(|whole| phase < whole)
}

/// Whether a top-level variable must be skipped during this phase.
pub(crate) fn multiphase_skip_variable(rule: &Rule, variable: &VariableSpec, phase: RulePhase) -> bool {
    let has_chain = rule.metadata().has_chain;
    let rule_phase = rule.metadata().phase;
    if has_chain && read_in_part(variable, phase, rule_phase) {
        return true;
    }
    if !has_chain && rule_phase == RulePhase::RequestHeaders {
        // A phase 1 rule reads `ARGS` whole in its phase, and in a later one only the body part split off it.
        let whole = matches!(variable.variable(), RuleVariable::Args | RuleVariable::ArgsNames) && !variable.is_count();
        let body_part = variable.written() != variable.variable();
        if phase == rule_phase && body_part || phase != rule_phase && whole {
            return true;
        }
    }
    if !has_chain || phase >= rule.chain_min_phase {
        if let Some(minimum) = variable.multiphase_phase() {
            if has_chain {
                // Read again in the rule's own phase, where every link is filled; a chain that matched before is
                // a duplicate there.
                if minimum < rule.chain_min_phase && phase != rule.chain_min_phase && phase != rule_phase {
                    return true;
                }
                // Chained variables stay eligible in later phases so later links can match.
            } else if minimum.max(rule.chain_min_phase) != phase
                // In its own phase a rule also reads what is filled later, as without multiphase evaluation, and
                // takes a count of the arguments again: an earlier one has only what the headers brought, a later
                // one has path arguments added since.
                && !(phase == rule_phase && (minimum > rule_phase || variable.counts_args()))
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

/// Whether `rule` uses its own last match, other than to log it: in a target or an operator of a later link, or in an
/// action.
fn takes_match(rule: &Rule) -> bool {
    use RuleVariable as V;
    let links = || std::iter::once(rule).chain(&rule.chain);
    let captured = links().any(|link| link.metadata().capture);
    let matched = |variable: V| variable.name().starts_with("MATCHED_VAR");
    let target = rule.chain.iter().flat_map(Rule::variables).any(|target| {
        // A test of all of `MATCHED_VARS` asks whether any matched value passes, so what passes on a part of the values
        // passes on all of them. A count, a key, an exclusion or a name can differ on a part.
        let any_value = target.variable() == V::MatchedVars && target.selects_every_value();
        matched(target.variable()) && !any_value || captured && target.variable() == V::TX && target.selects_captures()
    });
    // Log text only shows the match, so no rule waits for it.
    let actions = links()
        .flat_map(Rule::actions)
        .filter(|action| !matches!(action.name.as_str(), "msg" | "logdata"));
    let operators = rule.chain.iter().map(|link| link.operator_text.as_str());
    let mut texts = operators.chain(actions.map(|action| action.argument.as_str()));
    target
        || texts.any(|text| {
            text.contains("%{")
                && Macro::new(text).is_ok_and(|parsed| {
                    parsed.variables().any(|(variable, key)| match key.map(str::as_bytes) {
                        Some([b'0'..=b'9']) if variable == V::TX => captured,
                        _ => matched(variable),
                    })
                })
        })
}

/// What a rule does that depends on the order rules run in, each with the name, id or label it is about.
///
/// A rule run before its own phase passes every rule written before it that has not run yet. That is only safe for
/// a rule that can do no more than interrupt, log or add to a number, and that depends on nothing a passed rule
/// does. Any other rule waits for its own phase, which only gives up an early interruption. After that phase, where
/// a rule reads what was filled later, it only interrupts and logs.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Use {
    /// Can keep the rule with this id, tag or message, or a target of it, from running; any rule, when it is empty,
    /// which is also said of what writes or reads state that rules share outside `TX`.
    Removes,
    /// Does anything else that is as written only in its own phase.
    Binds,
    /// Writes this `TX` name.
    Sets,
    /// Writes a name that starts with this text and goes on with a macro.
    Opens,
    /// Leaves something else than a number that is not negative in the name.
    Texts,
    /// Adds a number to the name.
    Adds,
    /// Reads the name as the operand of a sum, where a larger number hides nothing.
    Sums,
    /// Reads the name anywhere else.
    Tests,
}

/// What one rule and its links do.
#[derive(Default)]
struct Order<'a> {
    /// The uses, with a name folded as `TX` folds it.
    uses: Vec<(Use, String)>,
    /// `TX` targets that test every name (`None`) or those a key regex matches.
    keys: Vec<Option<&'a KeyRegex>>,
    /// The phase from which the other variables its macros read are filled.
    ready: Option<RulePhase>,
    /// Whether it reads what the rules before it left behind: an earlier match, or the highest severity.
    follows: bool,
    /// Whether a macro read so far is of a match.
    matched: bool,
    /// The `TX` names it reads where a larger number than as written can let a request through.
    strict: Vec<String>,
}

impl<'a> Order<'a> {
    /// Collect what `rule` and its links do.
    fn of(rule: &'a Rule) -> Self {
        let mut order = Self::default();
        let links = || std::iter::once(rule).chain(&rule.chain);
        order.read(&rule.operator_text, Use::Tests);
        // There it is still the match of an earlier rule; anywhere after it, the rule's own.
        order.follows |= std::mem::take(&mut order.matched);
        rule.chain
            .iter()
            .for_each(|link| order.read(&link.operator_text, Use::Tests));
        for operator in links().filter_map(|link| link.operator.as_ref()) {
            order.read(operator.unnamed_reads(), Use::Tests);
        }
        order.strict = order.reads().map(str::to_owned).collect();
        // Whether a `skip` here acts on request data before the phase of its rule.
        let mut ready = links()
            .flat_map(Rule::variables)
            .filter_map(VariableSpec::multiphase_phase);
        let early_data = ready.any(|ready| ready < rule.metadata().phase);
        order.follows |= rule.variables().iter().any(|target| {
            matches!(
                target.variable(),
                RuleVariable::MatchedVar | RuleVariable::MatchedVarName
            )
        }) || links()
            .flat_map(Rule::variables)
            .any(|target| target.variable() == RuleVariable::HighestSeverity);
        // A later link can test what an earlier one matched.
        let retested = rule.chain.iter().any(|link| {
            link.operator_text.to_ascii_uppercase().contains("%{MATCHED_VAR")
                || link
                    .variables()
                    .iter()
                    .any(|target| target.variable().name().starts_with("MATCHED_VAR"))
        });
        // The name of a match of `ARGS`, and which match is last, are as written only where `ARGS` is read whole.
        let args = |target: &VariableSpec| matches!(target.variable(), RuleVariable::Args | RuleVariable::ArgsNames);
        if takes_match(rule) && links().flat_map(Rule::variables).any(args) {
            order.ready = Some(RulePhase::Logging);
        }
        for link in links() {
            let targets = link.variables().iter();
            for target in targets.filter(|target| target.variable() == RuleVariable::TX) {
                match target.key() {
                    Some(VariableKey::String(key)) => {
                        let name = key.clone();
                        let larger = !retested
                            && link.metadata().transformations.keeps_numbers()
                            && link
                                .operator
                                .as_ref()
                                .is_some_and(RuleOperator::matches_more_when_larger);
                        order.strict.extend((!larger).then(|| name.clone()));
                        order.uses.push((Use::Tests, name));
                    },
                    Some(VariableKey::Regex(keys)) => order.keys.push(Some(keys)),
                    None => order.keys.push(None),
                }
            }
            for action in link.actions() {
                let host = matches!(action.implementation, ActionImplementation::Custom(_));
                if action.name == "setvar" && !host {
                    order.write(&action.argument);
                    continue;
                }
                order.read(&action.argument, Use::Tests);
                let (command, value) = action.argument.split_once('=').unwrap_or((&action.argument, ""));
                // Only a target removal has a target behind a `;`; a tag or a message is compared whole.
                let target = value
                    .split_once(';')
                    .filter(|_| command.starts_with("ruleRemoveTarget"));
                let selector = target.map_or(value, |(selector, _)| selector);
                let plain = !selector.starts_with('0') && selector.bytes().all(|digit| digit.is_ascii_digit());
                let (used, name) = match action.name.as_str() {
                    // Path arguments, `ENV` and what a host action does, which is anything, any later rule may read.
                    _ if host || action.name == "setenv" => (Use::Removes, ""),
                    // What is read of a body is as written only when the `ctl` acts in its own phase.
                    "ctl" if command.contains("Body") => (Use::Binds, ""),
                    // Only rules after a `skip` on request data, which ran early until now, keep their place.
                    "skip" | "skipafter" if !early_data => (Use::Binds, ""),
                    "allow" | "skip" | "skipafter" => (Use::Removes, ""),
                    // A range, or an id that is not written as a rule has it, is taken as any rule.
                    "ctl" if command == "ruleEngine" || (command.ends_with("ById") && !plain) => (Use::Removes, ""),
                    "ctl" if command.starts_with("rule") => (Use::Removes, selector),
                    _ => continue,
                };
                order.uses.push((used, name.to_owned()));
            }
        }
        if order.follows || links().any(Rule::may_write_path_arguments) {
            order.uses.push((Use::Removes, String::new()));
        }
        // Capture writes survive the rule. Hold the whole chain and any reader that would pass it.
        if links().any(|link| link.metadata().capture) {
            order.uses.extend((0..10).map(|slot| (Use::Sets, slot.to_string())));
        }
        // What a rule does beyond blocking, logging and adding may be what a larger number lets through.
        let adds = |(used, _): &(Use, String)| matches!(used, Use::Texts | Use::Adds | Use::Sums | Use::Tests);
        if !order.uses.iter().all(adds) {
            order.strict = order.reads().map(str::to_owned).collect();
        }
        if rule.variables().iter().any(|target| {
            matches!(
                target.variable(),
                RuleVariable::MatchedVars | RuleVariable::MatchedVarsNames
            )
        }) {
            order.uses.push((Use::Binds, String::new()));
        }
        order
    }

    /// Where matching the key regexes of `orders` with the names would take long, make each target read every name.
    fn bound_key_matches(orders: &mut [Self]) {
        let targets: usize = orders.iter().map(|order| order.keys.len()).sum();
        let uses: usize = orders.iter().map(|order| order.uses.len()).sum();
        if targets.saturating_mul(uses) > MAX_KEY_MATCHES {
            for order in orders {
                order.keys.fill(None);
            }
        }
    }

    /// The `TX` names it reads.
    fn reads(&self) -> impl Iterator<Item = &str> {
        let reads = self
            .uses
            .iter()
            .filter(|(used, _)| matches!(used, Use::Sums | Use::Tests));
        reads.map(|(_, name)| name.as_str())
    }

    /// Record what the macros of `text` read, the `TX` names as `used`.
    fn read(&mut self, text: &str, used: Use) {
        use RuleVariable as V;
        let parsed = text.contains("%{").then(|| Macro::new(text).ok()).flatten();
        for (variable, key) in parsed.iter().flat_map(Macro::variables) {
            match (variable, key) {
                // Set by the match that expands the macro.
                (V::MatchedVar | V::MatchedVarName, _) => self.matched = true,
                (V::MatchedVars | V::MatchedVarsNames, _) => {},
                (V::TX, Some(key)) => {
                    // The JSON processors keep the whole body in these two.
                    let body = match key {
                        "json_request_body" => Some(RulePhase::RequestBody),
                        "json_response_body" => Some(RulePhase::ResponseBody),
                        _ => None,
                    };
                    self.ready = self.ready.max(body);
                    self.uses.push((used, key.to_owned()));
                },
                // One without a phase is as written only in the rule's own phase.
                _ => {
                    self.follows |= variable == V::HighestSeverity;
                    self.ready = self.ready.max(variable.min_phase().or(Some(RulePhase::Logging)));
                },
            }
        }
    }

    /// Record what a `setvar` writes and what its macros read. It adds when its name has no macro and its value is
    /// `+` and a number, or `+` and one macro of a `TX` name, which must then hold nothing but a number.
    fn write(&mut self, setvar: &str) {
        let assignment = setvar.split_once('.').map_or("", |(_, assignment)| assignment);
        let (name, value) = assignment.split_once('=').unwrap_or((assignment, ""));
        let (open, name) = (name.contains("%{"), name.split("%{").next().unwrap_or_default());
        let number = |text: &str| text.is_empty() || text.parse::<u32>().is_ok();
        let operand = value.strip_prefix('+').filter(|_| !open && !setvar.starts_with('!'));
        let source = operand.and_then(|operand| operand.strip_suffix('}')?.split_at_checked(5));
        let source = source.is_some_and(|(start, key)| start.eq_ignore_ascii_case("%{tx.") && !key.contains('}'));
        let used = match (open, source || operand.is_some_and(number)) {
            (true, _) => Use::Opens,
            (_, true) => Use::Adds,
            _ => Use::Sets,
        };
        let text = !number(value.strip_prefix('+').unwrap_or(value));
        self.uses.extend(text.then(|| (Use::Texts, lowercase_like_go(name))));
        self.uses.push((used, lowercase_like_go(name)));
        self.read(setvar, if source { Use::Sums } else { Use::Tests });
    }
}

/// Each `TX` target with a key regex is matched with the written names. Past this many targets times uses of names,
/// every such target reads every name instead, which only holds rules back and keeps loading near linear.
const MAX_KEY_MATCHES: usize = 1 << 20;

/// For each rule, the phase before which it reads nothing.
pub(crate) fn waits(rules: &[Rule]) -> Vec<RulePhase> {
    let mut orders: Vec<Order<'_>> = rules.iter().map(Order::of).collect();
    Order::bound_key_matches(&mut orders);
    // Where each thing is done: the phase and the place in the list of each rule that does it, in that order.
    let mut index = HashMap::<_, Vec<_>, RandomState>::default();
    for (at, (order, rule)) in orders.iter().zip(rules).enumerate() {
        let place = (rule.metadata().phase.max(RulePhase::RequestHeaders), at);
        for (used, name) in &order.uses {
            index.entry((*used, name.as_str())).or_default().push(place);
        }
    }
    for places in index.values_mut() {
        places.sort_unstable();
    }
    // Where any name is written, which is what a target without a key reads.
    let written = index
        .iter()
        .filter(|((used, _), _)| matches!(used, Use::Sets | Use::Adds | Use::Opens));
    let mut written: Vec<_> = written.flat_map(|(_, places)| places).copied().collect();
    written.sort_unstable();
    // The rules before the last one that reads what they leave behind keep their order among themselves.
    let followers = orders
        .iter()
        .zip(rules)
        .enumerate()
        .filter(|(_, (order, rule))| order.follows && rule.metadata().phase < RulePhase::Logging);
    let follower = followers
        .map(|(at, (_, rule))| (rule.metadata().phase.max(RulePhase::RequestHeaders), at))
        .max();
    let lengths = index
        .keys()
        .filter(|(used, _)| *used == Use::Opens)
        .map(|(_, name)| name.len());
    let lengths: BTreeSet<usize> = lengths.collect();
    let strict = strict_names(&orders, rules, &index);
    let wait = |(at, (order, rule)): (usize, (&Order<'_>, &Rule))| {
        let (meta, id) = (rule.metadata(), rule.metadata().id.to_string());
        // A rule that ran with the headers would pass the rules that run before it as written, and after it then.
        let (from, to) = ((RulePhase::RequestHeaders, at), (meta.phase, at));
        let passed = |places: &Vec<(RulePhase, usize)>| {
            let next = places.get(places.partition_point(|place| *place <= from));
            next.is_some_and(|place| *place < to)
        };
        let passes = |used, name: &str| index.get(&(used, name)).is_some_and(passed);
        // A name written with a macro can be any name that starts like it; `all` is for one written by any rule.
        let opens = |name: &str, all: bool| {
            let mut starts = lengths
                .iter()
                .filter_map(|length| index.get(&(Use::Opens, name.get(..*length)?)));
            starts.any(|places| all || passed(places))
        };
        let tags = meta.tags.iter().map(String::as_str);
        let msg = meta.msg.as_ref().map(Macro::as_str);
        let mut labels = tags.chain(msg).chain(["", &id]);
        // A target with a key regex or without a key reads any name that is written and that it can match.
        let reads = |keys: Option<&KeyRegex>| match keys {
            None => passed(&written),
            Some(keys) => index.iter().any(|((used, name), places)| {
                let matched = match used {
                    Use::Sets | Use::Adds => matches_key(keys, name),
                    Use::Opens => true,
                    _ => false,
                };
                matched && passed(places)
            }),
        };
        let held = |(used, name): &(Use, String)| {
            let set = || passes(Use::Sets, name) || opens(name, false);
            // What can hold a text: a capture, and a name that any rule writes a text to or with a macro.
            let capture = matches!(name.as_bytes(), [b'0'..=b'9']);
            let text = || capture || index.contains_key(&(Use::Texts, name.as_str())) || opens(name, true);
            match used {
                Use::Texts => false,
                Use::Sums | Use::Tests => (*used == Use::Sums && text()) || set() || passes(Use::Adds, name),
                // Run early, it can differ from as written, which a strict reader must not see.
                Use::Adds => set() || passes(Use::Tests, name) || strict.contains(name.as_str()),
                _ => true,
            }
        };
        let held = meta.phase > RulePhase::RequestHeaders
            && (follower.is_some_and(|follower| to < follower)
                || labels.any(|label| passes(Use::Removes, label))
                || order.uses.iter().any(held)
                || order.keys.iter().copied().any(reads));
        let ready = order.ready.map_or(RulePhase::Unknown, |ready| ready.min(meta.phase));
        if held { meta.phase } else { ready }
    };
    orders.iter().zip(rules).enumerate().map(wait).collect()
}

/// The phase and the place in the list of each rule that does a thing to a name.
type Index<'a> = HashMap<(Use, &'a str), Vec<(RulePhase, usize)>, RandomState>;

/// The names whose larger number can let a request through, itself or through what is summed from it.
fn strict_names<'a>(orders: &'a [Order<'_>], rules: &[Rule], index: &Index<'a>) -> HashSet<&'a str, RandomState> {
    let mut strict = HashSet::default();
    // The names added to that no key regex has matched yet, so that equal targets are not compared with all of them.
    let added = index.keys().filter(|(used, _)| *used == Use::Adds);
    let mut rest: Vec<&str> = added.map(|(_, name)| *name).collect();
    // A rule of the logging phase decides nothing.
    let deciding = orders.iter().zip(rules);
    for (order, _) in deciding.filter(|(_, rule)| rule.metadata().phase < RulePhase::Logging) {
        strict.extend(order.strict.iter().map(String::as_str));
        // A target with a key regex or without a key is strict about every name it can match.
        for keys in &order.keys {
            rest.retain(|name| {
                let matched = keys.is_none_or(|keys| matches_key(keys, name));
                if matched {
                    strict.insert(*name);
                }
                !matched
            });
        }
    }
    // What decides an addition to a strict name is strict too. A rule is read once, however many names it adds to.
    let mut seen = HashSet::<usize, RandomState>::default();
    let mut todo: Vec<&str> = strict.iter().copied().collect();
    while let Some(name) = todo.pop() {
        let adders = index.get(&(Use::Adds, name)).into_iter().flatten();
        for (_, at) in adders.filter(|(phase, at)| *phase < RulePhase::Logging && seen.insert(*at)) {
            let reads = orders.get(*at).into_iter().flat_map(Order::reads);
            todo.extend(reads.filter(|read| strict.insert(*read)));
        }
    }
    strict
}

/// Whether a `TX` target with the key regex `keys` reads `name`.
fn matches_key(keys: &KeyRegex, name: &str) -> bool {
    #[cfg(test)]
    charge_check_work(1);
    keys.is_match(name.as_bytes(), name)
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
    /// Work on this thread that tests bound: matches collected, looked up or indexed by the duplicate check, and key
    /// regexes matched with names at load.
    static CHECK_WORK: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Count work, which tests read to bound its growth without a clock.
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
        rule_data::Memory,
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
        rule.chain_min_phase = RulePhase::Unknown;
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
        let schema = Memory::new([("schema.json".to_owned(), b"{}".to_vec())]);
        let mut parser = Parser::new().with_rule_data(std::sync::Arc::new(schema));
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
        tx.add_response_header("content-type", "text/plain");
        tx.process_response_headers(200, "HTTP/1.1");
        tx.process_response_body(b"an attack");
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
    fn loading_matches_key_regex_targets_with_names_only_within_its_budget() {
        let matches = |rules: usize| {
            let rule = |id| format!("SecRule TX:/^k/ \"@eq 1\" \"id:{id},phase:2,pass,setvar:tx.n{id}=+1\"\n");
            let mut parser = Parser::new();
            parser.config_mut().multiphase_evaluation = true;
            parser
                .from_string(&(1..=rules).map(rule).collect::<String>())
                .expect("test rules are valid");
            CHECK_WORK.with(|work| work.set(0));
            parser.into_waf().expect("test WAF compiles");
            CHECK_WORK.with(std::cell::Cell::get)
        };
        assert!(matches(100) > 0);
        // 1,100 targets and as many uses of names are past the budget, so none is matched with any.
        assert_eq!(matches(1_100), 0);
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
            // An exclusion names the variable a target was written with, not a part of it or the whole it belongs to.
            ("ctl ARGS leaves ARGS_GET alone", ctl("ARGS", &attack("ARGS_GET:q", 2)), "/?q=attack", "", 0, DENY, DENY),
            ("ctl ARGS:q leaves ARGS_POST alone", ctl("ARGS:q", &attack("ARGS_POST", 2)), "/", "q=attack", 0, DENY, DENY),
            ("ctl ARGS_NAMES leaves ARGS_GET_NAMES alone", ctl("ARGS_NAMES", &rule("ARGS_GET_NAMES", "@streq q", 2)), "/?q=1", "", 0, DENY, DENY),
            ("ctl ARGS_GET:q leaves ARGS alone", ctl("ARGS_GET:q", &attack("ARGS", 2)), "/?q=attack", "", 0, DENY, DENY),
            ("ctl by tag leaves ARGS_GET alone", format!("SecAction \"id:3,phase:1,pass,ctl:ruleRemoveTargetByTag=t;ARGS\"\n{}", attack("ARGS_GET", 2).replace("deny", "deny,tag:t")), "/?q=attack", "", 0, DENY, DENY),
            ("!ARGS:q leaves ARGS_GET alone", attack("ARGS_GET|!ARGS:q", 2), "/?q=attack", "", 0, DENY, DENY),
            ("!ARGS_GET:q leaves ARGS alone", attack("ARGS|!ARGS_GET:q", 2), "/?q=attack", "", 0, DENY, DENY),
            ("update target !ARGS:q leaves ARGS_POST alone", update("!ARGS:q", &attack("ARGS_POST", 2)), "/", "q=attack", 0, DENY, DENY),
            // So a rule that lets a request through keeps its target as well.
            ("ctl ARGS leaves an allow on ARGS_GET alone", format!("{}\nSecAction \"id:2,phase:2,deny\"",
                ctl("ARGS", &attack("ARGS_GET:q", 2).replace("deny", "allow"))), "/?q=attack", "", 0, PASS, PASS),
            ("!ARGS:q leaves a count of ARGS_GET alone", rule("&ARGS_GET|!ARGS:q", "@eq 0", 2), "/?q=1", "", 0, PASS, PASS),
            ("update target ARGS:user", update("!ARGS:user", &attack("ARGS", 2)), "/", "", 1, PASS, PASS),
            ("update target ARGS_NAMES:user", update("!ARGS_NAMES:user", &rule("ARGS_NAMES", "@streq user", 2)), "/", "", 1, PASS, PASS),
        ];
        assert_decisions(&cases);
    }

    #[test]
    fn multiphase_runs_early_only_what_keeps_the_written_order() {
        const P: &str = "SecRule REQUEST_METHOD \"@streq POST\"";
        const U: &str = "SecRule REQUEST_URI \"@beginsWith /\"";
        const BODY: &str = "SecRule ARGS_POST:a \"@streq attack\" \"id:1,phase:2,deny\"";
        const READ: &str = "SecRule TX:s \"@ge 5\" \"id:1,phase:2,deny\"";
        const SET: &str = "setvar:tx.m=%{ARGS_POST.m}";
        let deny = rule("REQUEST_URI", "@beginsWith /", 2);
        let early = READ.replace("phase:2", "phase:1");
        // As CRS reads its scores with the headers: through a second sum, which a larger number does not change.
        let total = format!(
            "SecAction \"id:4,phase:1,pass,setvar:tx.b=+%{{tx.s}}\"\n{}",
            early.replace("TX:s", "TX:b")
        );
        let case = |name, rules: String, off, on| (name, rules, "/attack", "m=GET&a=attack&p=POST", 0, off, on);
        let mut cases = Vec::new();
        // A rule that decides which rules run stays where it is written, and so does a header rule after it.
        let actions = "allow allow:phase allow:request pass,skip:1 pass,skipAfter:M pass,ctl:ruleEngine=Off";
        for action in actions.split(' ').chain(["pass,ctl:ruleRemoveById=1"]) {
            let flow = |phase: u8| format!("{P} \"id:2,phase:{phase},{action}\"");
            let pair = |first: &str, second: &str| format!("{first}\n{second}\nSecMarker M");
            let waits = format!("{P} \"id:1,phase:2,deny,{SET}\"");
            cases.extend([
                case(action, pair(BODY, &flow(2)), DENY, DENY),
                case(action, pair(&flow(2), BODY), PASS, PASS),
                case(action, pair(&deny, &flow(2)), DENY, DENY),
                case(action, pair(&flow(2), &deny), PASS, PASS),
                case(action, pair(&waits, &flow(2)), DENY, DENY),
            ]);
            // What ends or skips phase 1 does not hide a rule of phase 2 that runs early there.
            if action == "allow:phase" || action.contains("skip") {
                cases.push(case(action, pair(&flow(1), &deny), DENY, DENY));
            }
        }
        #[rustfmt::skip]
        cases.extend([
            case("macro of a body variable", rule("REQUEST_METHOD", "@streq %{ARGS_POST.p}", 2), DENY, DENY),
            case("negated macro of a body variable", rule("REQUEST_METHOD", "!@streq %{ARGS_POST.p}", 2), PASS, PASS),
            case("allow waits for its macro, header deny after", format!("{P} \"id:2,phase:2,allow,{SET}\"\n{deny}"), PASS, PASS),
            case("value of a name written with a macro", format!("{P} \"id:2,phase:2,pass,setvar:tx.m_%{{REQUEST_METHOD}}=POST\"\n{}", rule("REQUEST_METHOD", "@streq %{tx.m_post}", 2)), DENY, DENY),
            case("macro of a sum that a rule before it adds", format!("SecRule ARGS_POST:a \"@streq attack\" \"id:2,phase:2,pass,setvar:tx.s=+5\"\n{}", rule("REQUEST_URI", "!@contains %{tx.s}", 2)), DENY, DENY),
            case("value of a rule that waits", format!("{P} \"id:2,phase:2,pass,{SET},setvar:tx.w=5\"\n{P} \"id:3,phase:2,pass,setvar:tx.s=+%{{tx.w}}\"\n{READ}"), DENY, DENY),
            case("value of a chain that runs once", format!("{U} \"id:2,phase:2,pass,chain,setvar:tx.x=POST\"\n{P}\n{}", rule("REQUEST_METHOD", "@streq %{tx.x}", 2)), DENY, DENY),
            case("reset, then sum", format!("SecAction \"id:2,phase:2,pass,setvar:tx.s=0\"\n{P} \"id:3,phase:2,pass,setvar:tx.s=+5\"\n{READ}"), DENY, DENY),
            case("sum, then reset", format!("{P} \"id:3,phase:2,pass,setvar:tx.s=+5\"\nSecAction \"id:2,phase:2,pass,setvar:tx.s=0\"\n{READ}"), PASS, PASS),
            case("a text is not a sum", format!("{P} \"id:2,phase:2,pass,{SET},setvar:tx.x=+a\"\n{P} \"id:3,phase:2,pass,setvar:tx.x=+b\"\n{}", rule("TX:x", "@streq +b", 2)), DENY, DENY),
            case("setenv", format!("{P} \"id:2,phase:2,pass,{SET},setenv:k=safe\"\n{P} \"id:3,phase:2,pass,setenv:k=attack\"\n{}", rule("ENV:k", "@streq attack", 2)), DENY, DENY),
            case("removal of a value before its phase", format!("SecAction \"id:2,phase:1,pass,setvar:tx.s=5\"\n{P} \"id:3,phase:2,pass,setvar:!tx.s\"\n{early}"), DENY, DENY),
            case("removed by a rule that cannot run early", format!("SecRule REQBODY_PROCESSOR \"@streq URLENCODED\" \"id:2,phase:2,pass,ctl:ruleRemoveById=1\"\n{deny}"), PASS, PASS),
            case("removed by a range of ids", format!("SecRule REQBODY_PROCESSOR \"@streq URLENCODED\" \"id:2,phase:2,pass,ctl:ruleRemoveById=1-3\"\n{deny}"), PASS, PASS),
            case("target removed by tag", format!("SecRule &ARGS_POST \"@gt 0\" \"id:2,phase:2,pass,ctl:ruleRemoveTargetByTag=t;REQUEST_URI\"\n{}", deny.replace("deny", "deny,tag:t")), PASS, PASS),
            case("engine turned on before a header deny", format!("SecRuleEngine DetectionOnly\n{P} \"id:2,phase:2,pass,ctl:ruleEngine=On\"\n{deny}"), DENY, DENY),
            case("skip counts the rules of its phase", format!("{P} \"id:2,phase:2,pass,skip:1\"\nSecAction \"id:3,phase:2,pass\"\n{deny}"), DENY, DENY),
            case("allow of phase 1 does not act on body data", format!("SecRule ARGS_POST:a \"@streq attack\" \"id:2,phase:1,allow\"\n{BODY}"), DENY, DENY),
            case("sum tested in phase 1", format!("{P} \"id:2,phase:2,pass,setvar:tx.s=+5\"\n{early}"), PASS, PASS),
            // Still early: a sum, also of a value set with the headers or beside a `ctl` for the logs.
            case("sum summed in phase 1", format!("{P} \"id:2,phase:2,pass,setvar:tx.s=+5\"\n{total}"), PASS, DENY),
            case("sum of a phase 1 value", format!("SecAction \"id:2,phase:1,pass,setvar:tx.w=5\"\n{P} \"id:3,phase:2,pass,ctl:auditLogParts=+E,setvar:tx.s=+%{{tx.w}}\"\n{total}"), PASS, DENY),
            case("sum of a phase 1 rule on body data", format!("SecRule ARGS \"@streq attack\" \"id:2,phase:1,pass,setvar:tx.s=+5\"\n{READ}"), PASS, PASS),
        ]);
        assert_decisions(&cases);
    }

    #[test]
    fn multiphase_keeps_exclusions_sums_and_body_settings_as_written() {
        const P: &str = "SecRule REQUEST_METHOD \"@streq POST\"";
        const BODY: &str = "SecRule ARGS_POST:a \"@streq attack\" \"id:1,phase:2,deny\"";
        const READ: &str = "SecRule TX:s \"@ge 5\" \"id:1,phase:2,deny\"";
        let deny = rule("REQUEST_URI", "@beginsWith /", 2);
        // The query is `g=attack&n=x`, the body `a=attack&b=attack2`.
        let case = |name, rules: String, off, on| (name, rules, "/?g=attack&n=x", "a=attack&b=attack2", 0, off, on);
        let get = rule("ARGS_GET:g", "@streq attack", 2);
        let remove = "SecAction \"id:2,phase:2,pass,ctl:ruleRemoveTargetById=1;ARGS\"";
        let add = "SecRule ARGS_POST:a \"@streq attack\" \"id:2,phase:2,pass,setvar:tx.s=+5\"";
        let text = format!("{P} \"id:3,phase:2,pass,setvar:tx.s=+%{{ARGS_GET.n}}\"");
        let five = format!("{P} \"id:2,phase:1,pass,setvar:tx.s=+5\"");
        let minus = format!("{P} \"id:3,phase:2,pass,setvar:tx.s=-5\"");
        let ctl = |actions: &str| format!("{P} \"id:2,phase:2,pass,{actions}\"");
        let json = rule("REQBODY_ERROR", "@eq 1", 2);
        let never = "SecRule REQUEST_METHOD \"@streq PUT\" \"id:3,phase:2,allow\"";
        let response = "SecResponseBodyAccess On\nSecResponseBodyMimeType text/plain";
        let own = |second: &str, actions: &str| {
            let first = "SecRule REQUEST_HEADERS:content-type";
            let adds = format!("\"@rx ^[aR1-9]\" \"id:2,phase:2,pass,{actions}setvar:tx.u=+1\"");
            format!("{first}|{second} {adds}\n{}", rule("TX:u", "@ge 2", 2))
        };
        let named = |target: &str, link: &str| {
            format!("SecRule {target} \"@rx ^(attack|g)$\" \"id:1,phase:2,deny,chain\"\nSecRule {link}")
        };
        #[cfg(feature = "validate-schema")]
        let schema = |name: &str, phase: u8, target: &str, reader_phase: u8| {
            let set = format!("\"id:2,phase:{phase},pass,setvar:tx.{name}=+123\"");
            let check = rule(target, "@validateSchema schema.json", reader_phase);
            format!("{check}\nSecRule REQUEST_HEADERS:content-type \"@rx .\" {set}")
        };
        let off =
            "SecRule RESPONSE_HEADERS:x-path \"@contains attack\" \"id:2,phase:3,pass,ctl:responseBodyAccess=Off\"";
        let on = format!("{P} \"id:3,phase:3,pass,ctl:responseBodyAccess=On\"");
        let leak = rule("RESPONSE_BODY", "@contains attack", 4);
        #[rustfmt::skip]
        let cases = [
            case("removal of ARGS leaves a later ARGS_GET rule", format!("{}\n{remove}", get.replace("phase:2", "phase:3")), DENY, DENY),
            case("removal of ARGS before an ARGS_GET rule", format!("{remove}\n{get}"), DENY, DENY),
            case("removal of ARGS before an ARGS rule", format!("{remove}\n{}", get.replace("ARGS_GET", "ARGS")), PASS, PASS),
            case("removal of ARGS after an ARGS rule", format!("{}\n{remove}", get.replace("ARGS_GET", "ARGS")), DENY, DENY),
            case("sum of a text after the test", format!("{add}\n{READ}\n{text}"), DENY, DENY),
            case("sum of a text before the test", format!("{add}\n{text}\n{READ}"), DENY, DENY),
            case("sum of a text written with a macro, after another", format!("SecAction \"id:4,phase:1,pass,setvar:tx.f_%{{REQUEST_METHOD}}=a,setvar:tx.g=b\"\n{}\n{P} \"id:3,phase:2,pass,setvar:tx.s=+%{{tx.f_post}}\"\n{}", add.replace("+5", "+%{tx.g}"), rule("TX:s", "@streq 0", 2)), DENY, DENY),
            case("sum of a negative value before a second sum", format!("SecAction \"id:4,phase:1,pass,setvar:tx.w=-5\"\n{five}\n{P} \"id:3,phase:2,pass,setvar:tx.s=+%{{tx.w}}\"\nSecAction \"id:5,phase:1,pass,setvar:tx.b=+%{{tx.s}}\"\n{}", rule("TX:b", "@ge 5", 1)), DENY, DENY),
            case("subtraction after the test", format!("{five}\n{READ}\n{minus}"), DENY, DENY),
            case("subtraction before the test", format!("{five}\n{minus}\n{READ}"), PASS, PASS),
            case("sum after a test for a missing value", format!("{}\n{}", rule("&TX:s", "@eq 0", 2), ctl("setvar:tx.s=+5")), DENY, DENY),
            case("sum after a test by a key regex", format!("{}\n{}", rule("&TX:/^s/", "@eq 0", 2), ctl("setvar:tx.s=+5")), DENY, DENY),
            case("sum before a test for a missing value", format!("{}\n{}", ctl("setvar:tx.s=+5"), rule("&TX:s", "@eq 0", 2)), PASS, PASS),
            case("sum of a later phase after a macro of its name", format!("{}\n{}", rule("ARGS_POST:a", "!@streq %{tx.s}", 2), ctl("setvar:tx.s=+5").replace("phase:2", "phase:3")), DENY, DENY),
            case("body turned off after the body", format!("{BODY}\n{}", ctl("ctl:requestBodyAccess=Off")), DENY, DENY),
            case("body turned off before the body rule", format!("{}\n{BODY}", ctl("ctl:requestBodyAccess=Off")), DENY, DENY),
            case("response body turned off, then on", format!("{response}\n{off}\n{on}\n{leak}"), DENY, DENY),
            case("response body turned on, then off", format!("{response}\n{on}\n{off}\n{leak}"), PASS, PASS),
            // As on the main branch, more than is written: a `skip` that reads no request data holds no rule back.
            case("skipAfter without a target", format!("SecAction \"id:2,phase:2,pass,skipAfter:M\"\n{deny}\nSecMarker M"), PASS, DENY),
            // A body `ctl` acts in the phase of its rule, so never before the body it is about.
            case("body turned on", format!("SecRequestBodyAccess Off\n{}\n{BODY}", ctl("ctl:requestBodyAccess=On")), PASS, PASS),
            case("body turned on after the body rule", format!("SecRequestBodyAccess Off\n{BODY}\n{}", ctl("ctl:requestBodyAccess=On")), PASS, PASS),
            case("body turned on behind an allow", format!("SecRequestBodyAccess Off\n{never}\n{}\n{BODY}", ctl("ctl:requestBodyAccess=On")), PASS, PASS),
            case("body processor", format!("{}\n{json}", ctl("ctl:requestBodyProcessor=JSON")), PASS, PASS),
            case("body processor that hides the body", format!("{}\n{}", ctl("ctl:forceRequestBodyVariable=On,ctl:requestBodyProcessor=JSON,setvar:tx.x=1"), rule("REQUEST_BODY", "@contains attack", 2)), DENY, DENY),
            case("response body turned on behind a skip", format!("SecResponseBodyAccess Off\nSecResponseBodyMimeType text/plain\n{}\n{on}\n{leak}", ctl("skip:1").replace("id:2,phase:2", "id:4,phase:3")), PASS, PASS),
            // After its own phase a rule writes nothing.
            case("late sum before an allow", format!("SecRule ARGS \"@streq attack2\" \"id:5,phase:1,pass,setvar:tx.ok=+1\"\nSecRule TX:/^ok$/ \"@ge 1\" \"id:6,phase:2,allow\"\n{deny}"), DENY, DENY),
            case("negative sum after its phase", format!("{five}\nSecRule ARGS_POST:a \"@streq attack\" \"id:3,phase:1,pass,setvar:tx.s=+-5\"\n{READ}"), DENY, DENY),
            case("skip of a chain with request data in a link", format!("SecAction \"id:4,phase:1,pass,setvar:tx.x=1\"\nSecRule TX:x \"@eq 1\" \"id:2,phase:2,pass,skipAfter:M,chain\"\n{P}\n{deny}\nSecMarker M"), PASS, PASS),
            case("removal by a tag with a semicolon", format!("{}\n{}", ctl("ctl:ruleRemoveByTag=a;b"), deny.replace("deny", "deny,tag:'a;b'")), PASS, PASS),
            case("removal by a message with a semicolon", format!("{}\n{}", ctl("ctl:ruleRemoveByMsg=a;b"), deny.replace("deny", "deny,msg:'a;b'")), PASS, PASS),
            // A chain is ready in the phase of its rule at the latest, and reads its starter again there.
            case("chain link that fills after the phase of the rule", format!("{P} \"id:1,phase:2,deny,chain\"\nSecRule RESPONSE_STATUS \"!@streq 200\""), DENY, DENY),
            case("ctl on the starter of a chain with a response link", format!("{P} \"id:2,phase:1,pass,chain,ctl:ruleRemoveById=3\"\nSecRule RESPONSE_STATUS \"@eq 0\"\n{}\n{BODY}", deny.replace("id:1,phase:2,deny", "id:3,phase:2,allow")), DENY, DENY),
            case("chain link that counts the arguments", format!("{P} \"id:1,phase:2,deny,chain\"\nSecRule &ARGS:a \"@eq 0\""), PASS, PASS),
            case("chain starter read again in the phase of the rule", format!("{P} \"id:1,phase:3,deny,chain\"\nSecRule ARGS_POST:none|RESPONSE_HEADERS:x-path \"@contains attack\""), DENY, DENY),
            // A rule that sets a value still reads late what is filled after its phase, but sets nothing then.
            case("phase 1 deny on body data, with a value", rule("ARGS", "@streq attack2", 1).replace("deny", "deny,setvar:tx.f=1"), PASS, DENY),
            case("phase 1 deny on body data, with a ctl", rule("ARGS", "@streq attack2", 1).replace("deny", "deny,ctl:ruleRemoveById=9"), PASS, DENY),
            case("phase 1 ctl on body data removes no rule", format!("SecRule ARGS \"@streq attack2\" \"id:2,phase:1,pass,ctl:ruleRemoveById=1\"\n{BODY}"), DENY, DENY),
            case("phase 1 sum on body data, with a skipAfter", format!("SecRule ARGS \"@streq attack2\" \"id:2,phase:1,pass,skipAfter:M,setvar:tx.s=+5\"\nSecMarker M\n{READ}"), PASS, PASS),
            case("phase 1 deny on body data, value by default", format!("SecDefaultAction \"phase:1,log,pass,setvar:tx.x=1\"\n{}", rule("ARGS", "@streq attack2", 1)), PASS, DENY),
            case("phase 1 deny on body data, with a value that a rule reads", format!("{}\n{}", rule("ARGS", "@streq attack2", 1).replace("deny", "deny,setvar:tx.f=1"), rule("TX:f", "@eq 2", 2).replace("id:1", "id:2")), PASS, DENY),
            case("phase 1 value on body data that a rule reads", format!("SecRule ARGS \"@streq attack2\" \"id:2,phase:1,pass,setvar:tx.f=1\"\n{}", rule("TX:f", "@eq 1", 2)), PASS, PASS),
            // In its own phase a rule also reads what is filled later, as without multiphase evaluation.
            case("unfilled variable read by a deny, then allow:phase", format!("SecAction \"id:2,phase:2,allow:phase\"\n{}", rule("REQBODY_ERROR", "!@eq 1", 1)), DENY, DENY),
            case("unfilled variable read by an allow", format!("{}\n{deny}", rule("REQBODY_ERROR", "!@eq 1", 1).replace("id:1", "id:3").replace("deny", "allow")), PASS, PASS),
            // A name is one name however `TX` folds it.
            case("name that folds to an ASCII one", format!("{P} \"id:2,phase:2,pass,setvar:tx.\u{212a}=POST\"\n{}", rule("REQUEST_METHOD", "@streq %{TX.k}", 2)), DENY, DENY),
            case("start of a name with a macro that folds to an ASCII one", format!("{P} \"id:2,phase:2,pass,setvar:tx.\u{130}_%{{REQUEST_METHOD}}=POST\"\n{}", rule("REQUEST_METHOD", "@streq %{TX.i_post}", 2)), DENY, DENY),
            // A rule reads its own matches and captures with all its targets.
            case("own matches", own("MATCHED_VARS", ""), DENY, DENY),
            case("own match count", own("&MATCHED_VARS", ""), DENY, DENY),
            case("own match names", own("MATCHED_VARS_NAMES", ""), DENY, DENY),
            case("own capture", own("TX:0", "capture,"), DENY, DENY),
            // The name of a match of `ARGS` is as written.
            case("name of an ARGS match", named("ARGS", "MATCHED_VAR_NAME \"@beginsWith ARGS:\""), DENY, DENY),
            case("names of ARGS matches", named("ARGS", "MATCHED_VARS_NAMES \"@streq ARGS:g\""), DENY, DENY),
            case("name of an ARGS_NAMES match", named("ARGS_NAMES", "MATCHED_VAR_NAME \"@beginsWith ARGS_NAMES:\""), DENY, DENY),
            case("name of an ARGS match in a macro", format!("SecAction \"id:9,phase:1,pass,setvar:tx.w=ARGS:\"\n{}", named("ARGS", "TX:w \"@within %{MATCHED_VAR_NAME}\"")), DENY, DENY),
            // `@validateSchema` reads the body documents without naming them.
            #[cfg(feature = "validate-schema")]
            case("schema check of a body document set in a later phase", schema("json_request_body", 3, "ARGS_POST:a", 2), DENY, DENY),
            #[cfg(feature = "validate-schema")]
            case("schema check of a response document set early in its phase", format!("{response}\n{}", schema("json_response_body", 4, "RESPONSE_BODY", 4)), DENY, DENY),
        ];
        assert_decisions(&cases);
    }

    #[test]
    fn multiphase_takes_the_last_match_of_args_as_written() {
        // `/p/attack?g=x`: the path argument comes after the query, so the last match of `ARGS` is `attack`.
        let last = |name, rules: String| {
            let writer = "SecRule REQUEST_URI \"@restpath /p/{user}\" \"id:2,phase:1,pass\"";
            (name, format!("{writer}\n{rules}"), "/p/attack?g=x", "", 0, DENY, DENY)
        };
        let link = |second: &str| {
            let first = "SecRule ARGS \"@rx (.*)\" \"id:1,phase:1,deny,capture,chain\"";
            format!("{first}\nSecRule {second}")
        };
        let value = |actions: &str| {
            let first = format!("SecRule ARGS \"@rx (.*)\" \"id:3,phase:1,pass,{actions}\"");
            format!("{first}\n{}", rule("TX:v", "@streq attack", 2))
        };
        // No rule writes path arguments: `ARGS` read whole keeps the values of a name together, so its last match is
        // `attack` and not the last value of the body.
        let repeated = |name, head: &str, links: &str, uri, body| {
            let rules = format!("SecRule ARGS {head},chain\"\nSecRule {links}");
            (name, rules, uri, body, 0, DENY, DENY)
        };
        let (uri, body) = ("/x?x=benign&y=attack", "x=benign2");
        assert_decisions(&[
            last("match in a later link", link("MATCHED_VAR \"@streq attack\"")),
            last("capture in a later link", link("TX:1 \"@streq attack\"")),
            last(
                "capture in a later operator",
                link("REQUEST_BASENAME \"@streq %{TX.1}\""),
            ),
            last("match in a value", value("setvar:tx.v=%{MATCHED_VAR}")),
            last("capture in a value", value("capture,setvar:tx.v=%{TX.1}")),
            repeated(
                "match after a body macro in the head",
                "\"!@streq %{ARGS_POST.zz}\" \"id:1,phase:3,deny",
                "MATCHED_VAR \"@streq attack\"",
                uri,
                body,
            ),
            repeated(
                "match before a body macro in a third link",
                "\"@rx .\" \"id:1,phase:3,deny",
                "MATCHED_VAR \"@streq attack\" \"chain\"\nSecRule REQUEST_METHOD \"!@streq %{ARGS_POST.zz}\"",
                uri,
                body,
            ),
            repeated(
                "capture of a repeated name in the body",
                "\"@rx ^(.*)$\" \"id:1,phase:2,deny,capture",
                "TX:1 \"@streq attack\"",
                "/x?a=benign",
                "b=attack&a=benign2",
            ),
        ]);

        // A link that tests all of `MATCHED_VARS` does not make its rule wait, which then blocks before a rule written
        // after it. A count, a key, an exclusion or a name can differ on a part of `ARGS`, so with one the rule waits.
        let linked = |name, link: &str, after: &str, off, on| {
            let first = "SecRule ARGS \"@rx .\" \"id:1,phase:2,deny,chain\"";
            let rules = format!("{first}\nSecRule {link}\n{after}");
            (name, rules, "/x?g=attack", "b=1", 0, off, on)
        };
        let (any, next) = ("MATCHED_VARS \"@streq attack\"", "SecAction \"id:9,phase:1,deny\"");
        assert_decisions(&[
            linked("any matched value", any, next, Some(9), DENY),
            linked("count of the matched values", "&MATCHED_VARS \"@eq 1\"", "", PASS, PASS),
            linked(
                "keyed matched values",
                "MATCHED_VARS:ARGS:g \"@streq attack\"",
                "",
                DENY,
                DENY,
            ),
            linked(
                "matched values with an exclusion",
                "MATCHED_VARS|!MATCHED_VARS:ARGS_GET:g \"@streq attack\"",
                "",
                DENY,
                DENY,
            ),
            linked(
                "names of the matched values",
                "MATCHED_VARS_NAMES \"@streq ARGS:g\"",
                "",
                DENY,
                DENY,
            ),
        ]);
    }

    #[test]
    fn multiphase_names_the_match_of_a_phase_1_rule_as_written() {
        let args = "SecRule ARGS \"@rx .\" \"id:3,phase:1,pass\"";
        let allow = format!(
            "SecRule REQUEST_METHOD \"@streq POST\" \"id:1,phase:2,deny\"\n{args}\n\
             SecRule MATCHED_VAR_NAME \"!@streq ARGS:g\" \"id:4,phase:1,allow\""
        );
        let deny = format!("{args}\nSecRule MATCHED_VAR_NAME \"@streq ARGS:g\" \"id:1,phase:1,deny\"");
        assert_decisions(&[
            ("read by an allow", allow, "/x?g=1", "", 0, DENY, DENY),
            ("read by a deny", deny, "/x?g=attack", "", 0, DENY, DENY),
        ]);
    }

    #[test]
    fn multiphase_reads_only_the_body_again_for_a_phase_1_rule() {
        let excepted = |action: &str| {
            format!(
                "SecRule ARGS_GET:x \"@streq benign\" \"id:2,phase:1,{action}\"\n\
                 SecRule ARGS \"@streq attack\" \"id:1,phase:1,deny\"\nSecMarker M"
            )
        };
        let attack = |targets| rule(targets, "@streq attack", 1);
        let updated = format!(
            "{}\nSecRuleUpdateTargetById 1 \"ARGS\"",
            rule("REQUEST_METHOD", "@streq attack", 1)
        );
        let query = "/x?x=benign&y=attack";
        assert_decisions(&[
            (
                "excepted by allow:phase",
                excepted("allow:phase"),
                query,
                "x=1",
                0,
                PASS,
                PASS,
            ),
            (
                "excepted by skipAfter",
                excepted("pass,skipAfter:M"),
                query,
                "x=1",
                0,
                PASS,
                PASS,
            ),
            ("in the query", attack("ARGS"), "/x?g=attack", "p=attack", 0, DENY, DENY),
            ("in the body", attack("ARGS"), "/x?g=1", "p=attack", 0, PASS, DENY),
            ("in a body name", attack("ARGS_NAMES"), "/x", "attack=1", 0, PASS, DENY),
            (
                "under a body key",
                attack("ARGS:/^p/|!ARGS:q"),
                "/x",
                "p=attack",
                0,
                PASS,
                DENY,
            ),
            (
                "under an excluded key",
                attack("ARGS|!ARGS:p"),
                "/x",
                "p=attack",
                0,
                PASS,
                PASS,
            ),
            ("in an added target", updated, "/x", "p=attack", 0, PASS, DENY),
        ]);

        let mut parser = Parser::new();
        parser.config_mut().multiphase_evaluation = true;
        parser
            .from_string("SecRequestBodyAccess On\nSecRule ARGS \"@streq attack\" \"id:1,phase:1,pass,log\"")
            .expect("test rules are valid");
        let mut tx = parser.into_waf().expect("test WAF compiles").new_transaction();
        tx.process_uri("/x?g=attack", "POST", "HTTP/1.1");
        tx.add_request_header("content-type", "application/x-www-form-urlencoded");
        tx.add_post_argument("early", "attack");
        tx.process_request_headers();
        tx.process_request_body(b"p=attack");
        let read: Vec<Vec<_>> = tx
            .matched_rules()
            .iter()
            .map(|record| {
                record
                    .matches
                    .iter()
                    .map(|found| (found.variable, &*found.key))
                    .collect()
            })
            .collect();
        // The query once; the argument a connector added before the headers once in each phase, as before.
        let (args, post) = (RuleVariable::Args, RuleVariable::ArgsPost);
        assert_eq!(
            read,
            [vec![(args, "g"), (args, "early")], vec![(post, "early"), (post, "p")]]
        );
    }

    #[test]
    fn multiphase_publishes_captures_in_rule_order() {
        let check = |name, rules: &str| (name, rules.to_owned(), "/", "a=POST", 0, DENY, DENY);
        assert_decisions(&[
            check(
                "no early write",
                r#"SecRule REQUEST_METHOD "@rx (POST)" "id:2,phase:2,pass,capture"
SecRule &TX:1 "@eq 0" "id:1,phase:1,deny""#,
            ),
            check(
                "reader waits for capture",
                r#"SecRule ARGS_POST:a "@rx (POST)" "id:2,phase:2,pass,capture"
SecRule REQUEST_METHOD "@streq %{TX.1}" "id:1,phase:2,deny""#,
            ),
            check(
                "late write",
                r#"SecRule ARGS_POST:a "@rx (POST)" "id:2,phase:1,pass,capture"
SecRule &TX:1 "@eq 0" "id:1,phase:2,deny""#,
            ),
            check(
                "repeated chain",
                r#"SecRule REQUEST_METHOD "@streq POST" "id:2,phase:2,pass,chain"
SecRule REQUEST_METHOD "@rx (POST)" "capture"
SecAction "id:3,phase:1,pass,setvar:tx.1=earlier"
SecRule TX:1 "@streq POST" "id:1,phase:2,deny""#,
            ),
        ]);
    }

    #[test]
    fn multiphase_late_runs_and_body_texts() {
        assert_decisions(&[
            (
                "body text read by a macro",
                "SecAction \"id:2,phase:1,pass,ctl:requestBodyProcessor=JSON\"\n\
                 SecRule REQUEST_METHOD \"@within %{TX.json_request_body}\" \"id:1,phase:2,deny\""
                    .to_owned(),
                "/",
                "[\"POST\"]",
                0,
                DENY,
                DENY,
            ),
            (
                "earlier match",
                "SecRule ARGS_POST:a \"@streq attack\" \"id:2,phase:1,pass\"\n\
                 SecRule MATCHED_VAR \"!@streq attack\" \"id:1,phase:2,deny\""
                    .to_owned(),
                "/",
                "a=attack",
                0,
                DENY,
                DENY,
            ),
            (
                "severity",
                "SecRule ARGS_POST:a \"@streq attack\" \"id:2,phase:1,pass,severity:2\"\n\
                 SecRule HIGHEST_SEVERITY \"@eq 255\" \"id:1,phase:2,deny\""
                    .to_owned(),
                "/",
                "a=attack",
                0,
                DENY,
                DENY,
            ),
            (
                "path argument",
                "SecRule REQUEST_BODY \"@restpath /x/{id}\" \"id:2,phase:1,pass\"\n\
                 SecRule &ARGS_PATH \"@gt 0\" \"id:3,phase:2,allow\"\n\
                 SecRule REQUEST_METHOD \"@streq POST\" \"id:1,phase:2,deny\""
                    .to_owned(),
                "/",
                "/x/7",
                0,
                DENY,
                DENY,
            ),
        ]);
    }

    #[test]
    fn multiphase_holds_a_sum_that_a_strict_reader_must_not_see_early() {
        assert_decisions(&[
            (
                "skip on a body argument over a sum",
                "SecRule ARGS_POST:p \"@streq attack\" \"id:3,phase:2,pass,skip:1\"\n\
                 SecRule REQUEST_METHOD \"@streq POST\" \"id:4,phase:2,pass,setvar:tx.ok=+1\"\n\
                 SecRule TX:ok \"@ge 1\" \"id:5,phase:2,allow\"\n\
                 SecRule ARGS \"@streq attack\" \"id:1,phase:2,deny\""
                    .to_owned(),
                "/",
                "p=attack",
                0,
                DENY,
                DENY,
            ),
            (
                "skipAfter on TX over a sum",
                "SecAction \"id:2,phase:1,pass,setvar:tx.bad=1\"\n\
                 SecRule TX:bad \"@eq 1\" \"id:3,phase:2,pass,skipAfter:E\"\n\
                 SecRule REQUEST_METHOD \"@streq POST\" \"id:4,phase:2,pass,setvar:tx.ok=+1\"\n\
                 SecMarker E\n\
                 SecRule TX:ok \"@ge 1\" \"id:5,phase:2,allow\"\n\
                 SecRule ARGS \"@streq attack\" \"id:1,phase:2,deny\""
                    .to_owned(),
                "/",
                "p=attack",
                0,
                DENY,
                DENY,
            ),
            (
                "skipped sum read by an allow",
                "SecAction \"id:3,phase:2,pass,skip:1\"\n\
                 SecRule REQUEST_METHOD \"@streq POST\" \"id:4,phase:2,pass,setvar:tx.ok=+1\"\n\
                 SecRule TX:ok \"@ge 1\" \"id:5,phase:2,allow\"\n\
                 SecRule REQUEST_METHOD \"@streq POST\" \"id:1,phase:2,deny\""
                    .to_owned(),
                "/",
                "a=1",
                0,
                DENY,
                DENY,
            ),
            (
                "sum that a transformation turns into a smaller number",
                "SecRule &ARGS \"@ge 1\" \"id:3,phase:3,pass,setvar:tx.s=+33\"\n\
                 SecRule TX:s \"@gt 2\" \"id:1,phase:3,deny,t:hexDecode\""
                    .to_owned(),
                "/?a=1",
                "",
                0,
                DENY,
                DENY,
            ),
            (
                "sum taken before an addition, read by an allow",
                "SecRule REQUEST_HEADERS:x-n|ARGS_POST \"@streq 1\" \"id:3,phase:2,pass,setvar:tx.a=+%{tx.b}\"\n\
                 SecRule REQUEST_METHOD \"@streq POST\" \"id:4,phase:2,pass,setvar:tx.b=+1\"\n\
                 SecRule TX:a \"@ge 1\" \"id:5,phase:2,allow\"\n\
                 SecRule REQUEST_METHOD \"@streq POST\" \"id:1,phase:2,deny\""
                    .to_owned(),
                "/",
                "a=1",
                0,
                DENY,
                DENY,
            ),
        ]);
    }

    #[test]
    fn multiphase_holds_what_a_later_rule_would_see_differently() {
        assert_decisions(&[
            (
                "a later link tests the match of a list read in part",
                "SecRule ARGS_GET:a|ARGS_POST:b \"@rx .\" \"id:2,phase:2,pass,chain\"\n\
                 SecRule MATCHED_VAR \"@streq 1\" \"setvar:tx.ok=+1\"\n\
                 SecRule TX:ok \"@eq 1\" \"id:5,phase:2,allow\"\n\
                 SecRule REQUEST_METHOD \"@streq POST\" \"id:1,phase:2,deny\""
                    .to_owned(),
                "/?a=1",
                "b=2",
                0,
                DENY,
                DENY,
            ),
            (
                "a later link counts the matches of a list read in part",
                "SecRule ARGS_GET:a|ARGS_POST:b \"@rx .\" \"id:2,phase:2,pass,chain\"\n\
                 SecRule &MATCHED_VARS \"@eq 1\" \"setvar:tx.ok=+1\"\n\
                 SecRule TX:ok \"@eq 1\" \"id:5,phase:2,allow\"\n\
                 SecRule REQUEST_METHOD \"@streq POST\" \"id:1,phase:2,deny\""
                    .to_owned(),
                "/?a=1",
                "b=2",
                0,
                DENY,
                DENY,
            ),
            (
                "a rule reads the name it adds to",
                "SecRule TX:s|ARGS_GET:a \"@rx .\" \"id:3,phase:2,pass,setvar:tx.s=+1\"\n\
                 SecRule ARGS_GET:a \"@streq %{tx.s}\" \"id:1,phase:2,deny\""
                    .to_owned(),
                "/?a=1",
                "b=2",
                0,
                DENY,
                DENY,
            ),
            (
                "a chain counts a body name of a JSON processor",
                "SecAction \"id:2,phase:1,pass,ctl:requestBodyProcessor=JSON\"\n\
                 SecRule REQUEST_METHOD \"@streq POST\" \"id:3,phase:2,pass,chain\"\n\
                 SecRule &TX:json_request_body \"@eq 0\" \"setvar:tx.ok=+1\"\n\
                 SecRule TX:ok \"@eq 1\" \"id:5,phase:2,allow\"\n\
                 SecRule REQUEST_METHOD \"@streq POST\" \"id:1,phase:2,deny\""
                    .to_owned(),
                "/",
                "{\"a\":1}",
                0,
                DENY,
                DENY,
            ),
            (
                "a body name of a JSON processor that a rule writes",
                "SecRule REQUEST_METHOD \"@streq POST\" \"id:2,phase:3,pass,setvar:tx.json_request_body=POST\"\n\
                 SecRule REQUEST_METHOD \"@streq %{TX.json_request_body}\" \"id:1,phase:3,deny\""
                    .to_owned(),
                "/",
                "",
                0,
                DENY,
                DENY,
            ),
            (
                "ARGS of a rule that waits, beside path arguments",
                "SecRule REQUEST_URI \"@restpath /x/{id}\" \"id:4,phase:2,pass\"\n\
                 SecRule ARGS \"@rx .\" \"id:3,phase:2,pass\"\n\
                 SecRule MATCHED_VAR \"@streq 2\" \"id:5,phase:2,allow\"\n\
                 SecRule REQUEST_METHOD \"@streq POST\" \"id:1,phase:2,deny\""
                    .to_owned(),
                "/x/u1?g=1",
                "p=1&q=2",
                0,
                DENY,
                DENY,
            ),
            (
                "a later link tests a sum through its match",
                "SecAction \"id:2,phase:2,pass,skip:1\"\n\
                 SecRule REQUEST_METHOD \"@streq POST\" \"id:3,phase:2,pass,setvar:tx.score=+1\"\n\
                 SecRule REQUEST_METHOD \"@streq POST\" \"id:4,phase:2,pass,setvar:tx.score=+1\"\n\
                 SecRule TX:score \"@gt 0\" \"id:1,phase:2,deny,chain\"\n\
                 SecRule MATCHED_VAR \"@lt 2\""
                    .to_owned(),
                "/",
                "a=1",
                0,
                DENY,
                DENY,
            ),
        ]);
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
        // With a `setvar`, so that it waited for its own phase anyway: only the fence holds what comes after.
        let restpath = "SecRule REQUEST_URI \"@restpath /u/{user}\" \"id:2,phase:2,pass,setvar:tx.seen=1\"";
        let chained = |writer: &str, link: &str| {
            format!("{writer}\nSecRule REQUEST_METHOD \"@streq POST\" \"id:1,phase:2,deny,chain\"\nSecRule {link}")
        };
        // Allows when the chain still counts nothing after the writer.
        let sum = |writer: &str, count: &str| {
            format!(
                "{writer}\nSecRule REQUEST_METHOD \"@streq POST\" \"id:3,phase:2,pass,chain\"\n\
                 SecRule {count} \"@eq 0\" \"setvar:tx.ok=+1\"\nSecRule TX:ok \"@eq 1\" \"id:4,phase:2,allow\"\n{}",
                rule("REQUEST_METHOD", "@streq POST", 2)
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
            ("phase 1 count adds nothing after its phase", format!(
                "SecRule &ARGS \"@gt 0\" \"id:2,phase:1,pass,setvar:tx.score=+1\"\n{}", rule("TX:score", "@eq 2", 2)), "/?a=1", "", 0, PASS, PASS),
            ("phase 1 rule, body argument", attack("ARGS", 1), "/", "q=attack", 0, PASS, DENY),
            ("phase 1 rule, tx set in phase 2", format!(
                "SecAction \"id:4,phase:2,pass,setvar:tx.f=yes\"\n{}", rule("TX:f|ARGS_POST", "@streq yes", 1)), "/", "", 0, PASS, DENY),
            ("phase 1 rule, argument limit of the body", format!(
                "SecArgumentsLimit 1\n{}", rule("ARGUMENTS_LIMIT_REACHED|ARGS_POST:none", "@streq 1", 1)), "/", "a=2&b=3", 0, PASS, DENY),
            ("phase 1 rule, env set in phase 2", format!(
                "SecAction \"id:4,phase:2,pass,setenv:x=yes\"\n{}", rule("ENV:x|ARGS_POST", "@streq yes", 1)), "/", "", 0, PASS, PASS),
            ("chain link read with the headers", chain("REQUEST_METHOD \"@streq POST\"", "ENV:x|ARGS_POST \"@streq yes\""), "/", "", 0, PASS, PASS),
            ("chain starter count read with the headers",
                "SecRule &ARGS \"@eq 1\" \"id:1,phase:2,deny,chain\"\n\
                 SecRule REQUEST_METHOD \"@streq POST\" \"t:none\"".to_owned(), "/?a=1", "b=2", 0, PASS, PASS),
            ("chain link count read with the headers",
                "SecRule REQUEST_METHOD \"@streq POST\" \"id:1,phase:2,deny,chain\"\n\
                 SecRule REQUEST_HEADERS:x-n|&ARGS_POST \"@eq 0\" \"t:none\"".to_owned(), "/", "b=2", 0, PASS, PASS),
            ("chain link reads what the body writes, with the headers",
                "SecRule REQUEST_METHOD \"@streq POST\" \"id:1,phase:2,deny,chain\"\n\
                 SecRule REQUEST_HEADERS:x-n|ARGS_COMBINED_SIZE \"@lt 1\" \"t:none\"".to_owned(), "/", "b=2", 0, PASS, PASS),
            ("combined size with a body", rule("ARGS_COMBINED_SIZE", "@gt 256", 2), "/", &format!("a={}", "x".repeat(300)), 0, DENY, DENY),
            ("env set in phase 2", format!(
                "SecAction \"id:4,phase:2,pass,setenv:x=yes\"\n{}", rule("ENV:x", "@streq yes", 2)), "/", "", 0, DENY, DENY),
            ("tx is read once", once("TX:x|ARGS_GET"), "/", "", 0, PASS, PASS),
            ("env is read once", format!("SecAction \"id:6,phase:1,pass,setenv:x=yes\"\n{}", once("ENV:x|ARGS_GET")), "/", "", 0, PASS, PASS),
            // What a rule writes outside `TX`, and what rules leave behind: no rule runs early past them.
            ("path argument count, summed into an allow", sum(restpath, "&ARGS_PATH:user"), "/u/x", "", 0, DENY, DENY),
            ("path argument count in a chain", chained(restpath, "&ARGS_PATH:user \"@eq 0\""), "/u/x", "", 0, PASS, PASS),
            ("count of names before a later path argument", format!("{}\n{restpath}", rule("&ARGS_NAMES", "@eq 0", 3)), "/u/x", "", 0, PASS, PASS),
            ("env, summed into an allow", sum("SecAction \"id:2,phase:2,pass,setenv:x=yes\"", "&ENV:x"), "/", "", 0, DENY, DENY),
            ("highest severity in a chain", chained("SecAction \"id:2,phase:2,pass,severity:2\"", "HIGHEST_SEVERITY \"@gt 2\""), "/", "", 0, PASS, PASS),
            ("matched value of the rule written before", format!(
                "SecRule REQUEST_METHOD \"@streq POST\" \"id:2,phase:2,pass,setvar:tx.a=1\"\n\
                 SecRule REQUEST_URI \"@contains attack\" \"id:3,phase:2,pass\"\n{}",
                rule("MATCHED_VAR", "@contains attack", 2)), "/?q=attack", "", 0, DENY, DENY),
            // A key regex or no key reads every name it can match, and the first operator an earlier match.
            ("TX names by a regex, summed into an allow", sum("SecAction \"id:2,phase:2,pass,setvar:tx.seen_1=1\"", "&TX:/^seen/"), "/", "", 0, DENY, DENY),
            ("TX name written with a macro, read by a regex", sum("SecAction \"id:2,phase:2,pass,setvar:tx.seen_%{REQUEST_METHOD}=1\"", "&TX:/^seen_p/"), "/", "", 0, DENY, DENY),
            ("TX without a key", chained(
                "SecAction \"id:3,phase:1,pass,setvar:tx.z=zero\"\nSecAction \"id:2,phase:2,pass,setvar:tx.z=1\"",
                "TX \"@streq zero\""), "/", "", 0, PASS, PASS),
            ("earlier match in the first operator", format!(
                "SecRule REQUEST_METHOD \"@streq POST\" \"id:2,phase:2,pass,setvar:tx.a=1\"\n{}",
                rule("REQUEST_METHOD", "@streq %{MATCHED_VAR}", 2)), "/", "", 0, DENY, DENY),
            ("earlier match in the first operator, negated", format!(
                "SecRule REQUEST_METHOD \"@streq POST\" \"id:2,phase:2,pass,setvar:tx.a=1\"\n{}",
                rule("REQUEST_METHOD", "!@streq %{MATCHED_VAR}", 2)), "/", "", 0, PASS, PASS),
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
    fn multiphase_reads_path_arguments_of_phase_1_in_the_order_of_arrival() {
        let added = "SecRule ARGS \"@restpath /u/{id}\" \"id:1,phase:1,pass,setvar:tx.hits=+1\"";
        let last = "SecRule ARGS \"@rx .\" \"id:1,phase:1,pass,setvar:tx.last=%{MATCHED_VAR}\"";
        // The last match as the next rule finds it.
        let next = "SecRule ARGS \"@rx .\" \"id:1,phase:1,pass\"\n\
                    SecRule MATCHED_VAR \"@rx .\" \"id:2,phase:1,pass,setvar:tx.last=%{MATCHED_VAR}\"";
        for (rules, variable, multiphase, expected) in [
            // The path argument a rule adds is not one of its own targets.
            (added, "hits", false, "1"),
            (added, "hits", true, "1"),
            // `ARGS` is in the order of arrival, here the path argument last: a phase 1 rule reads it whole.
            (last, "last", false, "path"),
            (last, "last", true, "path"),
            (next, "last", false, "path"),
            (next, "last", true, "path"),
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
    fn multiphase_lets_the_logging_phase_hold_no_rule_back() {
        for rules in [
            "SecRule HIGHEST_SEVERITY \"@lt 3\" \"id:2,phase:5,pass\"",
            "SecRule TX:t \"@eq 1\" \"id:3,phase:2,deny\"\n\
             SecRule REQUEST_METHOD \"@streq NOPE\" \"id:2,phase:5,pass,setvar:tx.t=+%{tx.score}\"",
        ] {
            let mut parser = Parser::new();
            parser.config_mut().multiphase_evaluation = true;
            let rules = format!(
                "SecRule ARGS_POST:q \"@streq 1\" \"id:4,phase:2,pass,skip:1\"\n\
                 SecRule REQUEST_METHOD \"@streq XXX\" \"id:5,phase:2,pass\"\n\
                 SecRule REQUEST_METHOD \"@streq POST\" \"id:1,phase:2,deny,setvar:tx.score=+1\"\n\
                 {rules}"
            );
            parser.from_string(&rules).expect("test rules are valid");
            let waf = parser.into_waf().expect("test WAF compiles");
            let mut tx = waf.new_transaction_with_id("multiphase-logging-reader");
            tx.process_uri("/", "POST", "HTTP/1.1");
            assert_eq!(
                tx.process_request_headers().map(|interruption| interruption.rule_id),
                DENY,
                "{rules}"
            );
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
            // A chain that a `ctl` of its own phase can remove waits for it.
            ("removed before a chain with metadata actions on the starter", excluded("ctl:ruleRemoveById=1",
                "t:none,t:lowercase,log,msg:m,tag:t,logdata:d,capture,multiMatch,status:403"), "/", "", 0, PASS, PASS),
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
