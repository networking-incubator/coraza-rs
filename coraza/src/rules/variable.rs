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

//! Selects values from single-value and map collections for rule evaluation.

use std::borrow::Cow;

use super::{KeyRegex, KeyTexts};
#[cfg(test)]
use crate::collection::MatchData;
use crate::{
    body_processors::budget::{RuleBudget, push_growth},
    collection::{IndexedValue, Map, MatchLocation, MatchRef, Single},
    types::{RulePhase, RuleVariable},
    utils::lowercase_like_go,
};

/// A borrowed collection selected for a rule variable.
#[derive(Clone, Copy)]
pub(crate) enum CollectionView<'a> {
    /// A key-value collection such as `ARGS` or `REQUEST_HEADERS`.
    Map(&'a Map),
    /// A single-value collection such as `REQUEST_URI`.
    Single(&'a Single),
    /// A collection whose keys are exposed as values, such as `ARGS_NAMES`.
    Names(RuleVariable, &'a Map),
}

impl CollectionView<'_> {
    /// The variable identifier exposed by this view.
    fn variable(self) -> RuleVariable {
        match self {
            Self::Map(map) => map.variable(),
            Self::Single(single) => single.variable(),
            Self::Names(variable, _) => variable,
        }
    }
}

/// Key selector for a rule variable.
#[derive(Debug, Clone)]
pub(crate) enum VariableKey {
    /// Match one key, ignoring case.
    String(String),
    /// Match keys selected by a regular expression.
    Regex(KeyRegex),
}

/// A key excluded from a variable's matches.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct VariableException {
    /// A literal key to exclude, or `None` when using a regex.
    key: Option<String>,
    /// A regex matching keys to exclude, or `None` when using a literal.
    regex: Option<KeyRegex>,
}

impl VariableException {
    /// Create a literal-key exception.
    pub(crate) fn new_string(key: &str) -> Self {
        Self {
            key: Some(lowercase_like_go(key)),
            regex: None,
        }
    }

    /// Create a regex-key exception.
    pub(crate) fn new_regex(regex: KeyRegex) -> Self {
        Self {
            key: None,
            regex: Some(regex),
        }
    }

    /// Whether `key` is excluded.
    pub(crate) fn excludes(&self, key: &mut KeyTexts<'_>) -> bool {
        if let Some(regex) = &self.regex {
            return key.matches(regex);
        }
        self.key
            .as_ref()
            .is_some_and(|excluded| excluded.is_empty() || key.lowers_to(excluded))
    }
}

/// Selects collection values by key, regex, exclusions, or count.
#[derive(Debug, Clone)]
pub(crate) struct VariableSpec {
    /// The variable identifier selected by this specification.
    variable: RuleVariable,
    /// Optional literal or regex key selector.
    key: Option<VariableKey>,
    /// The selector text reported for count-mode matches, as Go's compile-time `KeyStr`.
    count_key: String,
    /// Whether to return a count instead of the matching values.
    count: bool,
    /// Keys excluded from the selected values.
    exceptions: Vec<VariableException>,
    /// The path argument part of a split `ARGS` or `ARGS_NAMES`: it reads `ARGS_PATH` under the
    /// combined name, so exclusions of the combined variable reach it and those of `ARGS_PATH` do not.
    path_args: bool,
    /// The combined variable the rule was written with, for the query or body part multiphase evaluation split
    /// off it: an exclusion names that one, and one of `ARGS` leaves a target written as `ARGS_GET` alone.
    written: Option<RuleVariable>,
}

impl VariableSpec {
    /// Select every value from `variable`.
    pub(crate) fn new(variable: RuleVariable) -> Self {
        Self {
            variable,
            key: None,
            count_key: String::new(),
            count: false,
            exceptions: Vec::new(),
            path_args: false,
            written: None,
        }
    }

    /// Select the value stored under one key.
    ///
    /// The key is lowered, as in Go Coraza's default build, which shows in the key a count reports.
    pub(crate) fn new_string(variable: RuleVariable, key: &str) -> Self {
        let key = lowercase_like_go(key);
        Self {
            variable,
            count_key: key.clone(),
            key: Some(VariableKey::String(key)),
            count: false,
            exceptions: Vec::new(),
            path_args: false,
            written: None,
        }
    }

    /// Select values whose keys match `regex`.
    ///
    /// A count-mode match reports the pattern with its slashes, lowered, as Go Coraza's `KeyStr`.
    /// Only that text is lowered: `regex` is compiled from the pattern as written.
    pub(crate) fn new_regex(variable: RuleVariable, regex: KeyRegex) -> Self {
        Self {
            variable,
            count_key: format!("/{}/", lowercase_like_go(regex.pattern())),
            key: Some(VariableKey::Regex(regex)),
            count: false,
            exceptions: Vec::new(),
            path_args: false,
            written: None,
        }
    }

    /// Enable count mode, returning the number of selected values.
    pub(crate) fn set_count(&mut self, count: bool) {
        self.count = count;
    }

    /// Whether this gives the number of the selected values.
    pub(crate) fn is_count(&self) -> bool {
        self.count
    }

    /// Whether a keyless exclusion, such as `!ARGS` after `ARGS`, took every value.
    pub(crate) fn selects_nothing(&self) -> bool {
        self.exceptions
            .iter()
            .any(|exception| exception.key.as_deref() == Some(""))
    }

    /// Exclude a key without regard to case.
    pub(crate) fn add_exception_string(&mut self, key: &str) {
        self.exceptions.push(VariableException::new_string(key));
    }

    /// Exclude keys matched by `regex`.
    pub(crate) fn add_exception_regex(&mut self, regex: KeyRegex) {
        self.exceptions.push(VariableException::new_regex(regex));
    }

    /// Return the matches from the collection associated with this variable.
    #[cfg(test)]
    pub(crate) fn get_matches(&self, collection: Option<CollectionView<'_>>) -> Vec<MatchData> {
        self.get_matches_filter(collection, |_, _| false)
    }

    /// Return borrowed matches so non-matching rule evaluations avoid copying values.
    pub(crate) fn get_match_refs<'a>(
        &'a self,
        collection: Option<CollectionView<'a>>,
        budget: &RuleBudget,
    ) -> Vec<MatchRef<'a>> {
        self.get_match_refs_filter(collection, |_, _| false, budget)
    }

    /// Return matches after excluding transaction-local targets before count aggregation.
    #[cfg(test)]
    pub(crate) fn get_matches_filter(
        &self,
        collection: Option<CollectionView<'_>>,
        excluded: impl FnMut(RuleVariable, &[u8]) -> bool,
    ) -> Vec<MatchData> {
        self.get_match_refs_filter(collection, excluded, &RuleBudget::default())
            .iter()
            .map(MatchRef::to_owned)
            .collect()
    }

    /// Whether an exception of this specification names `key`.
    fn excepts(&self, key: &[u8]) -> bool {
        let mut key = KeyTexts::new(key);
        self.exceptions.iter().any(|exception| exception.excludes(&mut key))
    }

    /// Return borrowed matches after excluding transaction-local targets before count aggregation.
    ///
    /// The list grows by doubling, and under a rule budget every growth is charged before it is made (see
    /// [`RuleBudget::charge_scratch_growth`]): a collection of any number of values, which no argument limit bounds
    /// for `MULTIPART_PART_HEADERS`, cannot make a list larger than the budget has left. A refused charge ends the
    /// selection with the values found so far, and the budget reports the stop; the caller must check it.
    pub(crate) fn get_match_refs_filter<'a>(
        &'a self,
        collection: Option<CollectionView<'a>>,
        mut excluded: impl FnMut(RuleVariable, &[u8]) -> bool,
        budget: &RuleBudget,
    ) -> Vec<MatchRef<'a>> {
        let Some(collection) = collection.filter(|view| {
            [self.variable, self.source()].contains(&view.variable())
                || (self.variable == RuleVariable::XML && view.variable() == RuleVariable::RequestXML)
        }) else {
            return Vec::new();
        };

        let mut matches = Vec::new();
        let mut count: usize = 0;
        let count_mode = self.count;
        let armed = budget.is_armed();
        {
            let mut record = |variable, key: &'a str, value: &'a [u8], plain_name, location| {
                if count_mode {
                    count = count.saturating_add(1);
                } else {
                    if armed
                        && matches.len() == matches.capacity()
                        && !budget.charge_scratch_growth(push_growth(
                            matches.len(),
                            matches.capacity(),
                            size_of::<MatchRef<'a>>(),
                        ))
                    {
                        return;
                    }
                    matches.push(MatchRef {
                        variable,
                        key,
                        value: Cow::Borrowed(value),
                        plain_name,
                        location: Some(location),
                    });
                }
            };
            // Values added in a row under one name share it, so what the exceptions said of it holds for all of them:
            // a client sends a multipart part name once, and it is the key of every header of the part.
            let mut last: Option<(&'a [u8], bool)> = None;
            let mut keep = |variable: RuleVariable, key: &'a [u8]| {
                if let Some((name, kept)) = last
                    && std::ptr::eq(name, key)
                {
                    return kept;
                }
                let kept = (self.exceptions.is_empty() || !self.excepts(key)) && !excluded(variable, key);
                last = Some((key, kept));
                kept
            };

            match (collection, &self.key) {
                (CollectionView::Map(map), _) => self.select(map, false, |selected| {
                    if keep(self.variable, selected.key) {
                        record(
                            self.variable,
                            selected.key_text,
                            selected.value,
                            false,
                            MatchLocation::of(&selected, map, false),
                        );
                    }
                }),
                (CollectionView::Names(variable, map), _) => self.select(map, true, |selected| {
                    if keep(variable, selected.key) {
                        // Go exposes the raw name bytes as the value, so keep them exact.
                        record(
                            variable,
                            selected.key_text,
                            selected.key,
                            selected.plain_key(),
                            MatchLocation::of(&selected, map, true),
                        );
                    }
                }),
                (CollectionView::Single(single), None) => {
                    if keep(single.variable(), b"") {
                        record(
                            single.variable(),
                            "",
                            single.get_bytes(),
                            false,
                            MatchLocation::Single {
                                variable: single.variable(),
                            },
                        );
                    }
                },
                (CollectionView::Single(_), Some(_)) => {},
            }
        }

        if self.count {
            vec![MatchRef {
                variable: self.variable,
                key: &self.count_key,
                value: Cow::Owned(count.to_string().into_bytes()),
                plain_name: false,
                location: None,
            }]
        } else {
            matches
        }
    }

    /// Whether this gives the operator the values of `variable`: not their count, and with no exclusion.
    pub(crate) fn gives_values_of(&self, variable: RuleVariable) -> bool {
        self.variable == variable && !self.count && self.exceptions.is_empty()
    }

    /// The variable identifier selected by this specification.
    pub(crate) fn variable(&self) -> RuleVariable {
        self.variable
    }

    /// Copy this selector for one of the phase-specific argument collections.
    fn with_variable(&self, variable: RuleVariable) -> Self {
        Self {
            variable,
            key: self.key.clone(),
            count_key: self.count_key.clone(),
            count: self.count,
            exceptions: self.exceptions.clone(),
            path_args: self.path_args,
            written: Some(self.variable),
        }
    }

    /// Split the combined argument collections into their sources while retaining their selector
    /// state. A count stays whole: one count per source would compare each with the rule's limit.
    pub(crate) fn split_args(self) -> Result<[Self; 3], Self> {
        let &[get, post] = self.variable.multiphase_split() else {
            return Err(self);
        };
        if self.count || self.path_args {
            return Err(self);
        }
        let (get, post) = (self.with_variable(get), self.with_variable(post));
        // The path part comes first: in the same phase, a rule that adds path arguments as it reads
        // the others does not read them back, and its last match is one of the query or the body.
        Ok([
            Self {
                path_args: true,
                ..self
            },
            get,
            post,
        ])
    }

    /// Undo [`VariableSpec::split_args`] in a list: the path part is the specification as written, and the others,
    /// which this returns `false` for, go, but for the body part with `keep_body`.
    pub(crate) fn join_args(&mut self, keep_body: bool) -> bool {
        self.path_args = false;
        !matches!(self.written, Some(RuleVariable::Args | RuleVariable::ArgsNames))
            || keep_body && matches!(self.variable, RuleVariable::ArgsPost | RuleVariable::ArgsPostNames)
    }

    /// The key selector, if any.
    pub(crate) fn key(&self) -> Option<&VariableKey> {
        self.key.as_ref()
    }

    /// Whether it selects every value of its variable: no key, exclusion or count.
    pub(crate) fn selects_every_value(&self) -> bool {
        self.key.is_none() && !self.count && self.exceptions.is_empty()
    }

    /// Whether a `TX` target with this selector can read a capture.
    pub(crate) fn selects_captures(&self) -> bool {
        let mut captures = (0..10).map(|capture: u8| capture.to_string());
        match &self.key {
            Some(VariableKey::String(key)) => captures.any(|capture| capture == *key),
            Some(VariableKey::Regex(keys)) => captures.any(|capture| keys.is_match(capture.as_bytes(), &capture)),
            None => true,
        }
    }

    /// The variable an exclusion of this target names: the one the rule was written with.
    pub(crate) fn written(&self) -> RuleVariable {
        self.written.unwrap_or(self.variable)
    }

    /// The variable whose collection this specification reads.
    pub(crate) fn source(&self) -> RuleVariable {
        if self.path_args {
            RuleVariable::ArgsPath
        } else {
            self.variable
        }
    }

    /// Whether this is a count of the combined argument collections, which is not split.
    pub(crate) fn counts_args(&self) -> bool {
        self.count && matches!(self.variable, RuleVariable::Args | RuleVariable::ArgsNames)
    }

    /// The phase this target is ready in under multiphase evaluation, or `None` when no phase can
    /// be inferred.
    pub(crate) fn multiphase_phase(&self) -> Option<RulePhase> {
        if self.path_args {
            None
        } else {
            self.variable.min_phase()
        }
    }

    /// Visit the map entries selected by this specification, with keys as stored.
    ///
    /// A selector with a key also finds the values read under it by another name, see `Map::php_names`: after those
    /// sent under it, and under that name, which the exclusions then see. The values sent under other names are found
    /// once, under the sent name.
    /// `names` is set for the names views, which list both names of such a value but count it once.
    /// A count reads what it does without the folded JSON names and the JSON names read as values.
    fn select<'a>(&'a self, map: &'a Map, names: bool, mut found: impl FnMut(IndexedValue<'a>)) {
        if map.has_php_names() {
            self.select_with_php_names(map, names, &mut found);
        } else {
            self.select_sent(map, found);
        }
    }

    /// The values [`VariableSpec::select`] finds by the name they were sent under.
    fn select_sent<'a>(&'a self, map: &'a Map, found: impl FnMut(IndexedValue<'a>)) {
        match &self.key {
            Some(VariableKey::Regex(regex)) => map
                .iter_matching_indexed(|key, text| regex.is_match(key, text))
                .for_each(found),
            Some(VariableKey::String(key)) if !key.is_empty() => {
                map.iter_key_bytes_indexed(key.as_bytes()).for_each(found);
            },
            _ => map.iter_bytes_indexed().for_each(found),
        }
    }

    /// [`VariableSpec::select`] for a map with PHP names. Kept out of line: few requests have one.
    #[inline(never)]
    fn select_with_php_names<'a>(&'a self, map: &'a Map, names: bool, found: &mut dyn FnMut(IndexedValue<'a>)) {
        self.select_sent(map, &mut *found);
        let (count, lists_both) = (self.count, names && !self.count);
        match &self.key {
            Some(VariableKey::Regex(regex)) => map
                .iter_php_names_matching_indexed(|key, text| regex.is_match(key, text), lists_both, count)
                .for_each(found),
            Some(VariableKey::String(key)) if !key.is_empty() => {
                map.iter_php_name_indexed(key.as_bytes(), count).for_each(found);
            },
            // Without a key, the values are found by their sent names above: what is left is a name read as a value.
            _ if !count => map
                .iter_php_names_matching_indexed(|_, _| true, names, false)
                .for_each(found),
            _ => {},
        }
    }
}

#[cfg(test)]
#[expect(clippy::expect_used, reason = "test regex patterns are fixed and valid")]
mod tests {
    use super::{CollectionView, KeyRegex, KeyTexts, VariableException, VariableSpec};
    use crate::{
        body_processors::budget::RuleBudget,
        collection::{Map, Single},
        types::RuleVariable,
    };

    fn key_regex(pattern: &str) -> KeyRegex {
        KeyRegex::new(pattern).expect("test regex is valid")
    }

    fn excludes(exception: &VariableException, key: &str) -> bool {
        exception.excludes(&mut KeyTexts::new(key.as_bytes()))
    }

    fn args() -> Map {
        let mut map = Map::new(RuleVariable::Args);
        map.add("id", b"123");
        map.add("user", b"alice");
        map.add("user", b"bob");
        map
    }

    #[test]
    fn selects_a_string_key_and_preserves_value_bytes() {
        let mut map = Map::new(RuleVariable::Args);
        map.add("id", b"\xff");

        let matches = VariableSpec::new_string(RuleVariable::Args, "id").get_matches(Some(CollectionView::Map(&map)));

        assert_eq!(matches.len(), 1);
        assert_eq!(matches.first().map(|matched| &*matched.key), Some("id"));
        assert_eq!(
            matches.first().map(|matched| matched.value.as_slice()),
            Some(&b"\xff"[..])
        );
    }

    #[test]
    fn a_selection_is_charged_for_each_growth_of_its_list_before_the_list_grows_and_stops_at_the_budget() {
        use crate::collection::{MatchRef, allocation_bytes};

        let mut map = Map::new(RuleVariable::Args);
        for index in 0..1_000 {
            map.add(&format!("k{index}"), b"v");
        }
        let spec = VariableSpec::new(RuleVariable::Args);
        let view = || Some(CollectionView::Map(&map));

        // Without a budget, nothing is charged and everything is selected.
        let unarmed = RuleBudget::default();
        assert_eq!(spec.get_match_refs(view(), &unarmed).len(), 1_000);
        assert!(!unarmed.is_stopped());

        // With room, what is charged is what the list holds: its chunk, whatever the number of growths on the way.
        let mut budget = RuleBudget::default();
        budget.arm(10_000_000, 0);
        let selected = spec.get_match_refs(view(), &budget);
        assert_eq!(selected.len(), 1_000);
        assert_eq!(
            10_000_000 - budget.remaining(),
            allocation_bytes(selected.capacity() * size_of::<MatchRef<'_>>())
        );
        assert!(!budget.is_stopped());
        budget.end_rule();
        assert_eq!(budget.remaining(), 10_000_000, "the list is given back with the rule");

        // Without room, the list stops growing at the budget instead of at the end of the collection: the growth that
        // does not fit is not made, and what was charged is never more than the budget.
        for room in [0, 100, 5_000, 40_000, 100_000] {
            let mut budget = RuleBudget::default();
            budget.arm(room, 0);
            let selected = spec.get_match_refs(view(), &budget);
            assert!(budget.is_stopped(), "room for {room} bytes");
            assert!(
                selected.len() < 1_000,
                "room for {room} bytes: {} selected",
                selected.len()
            );
            assert!(
                allocation_bytes(selected.capacity() * size_of::<MatchRef<'_>>()) <= room,
                "room for {room} bytes: the list holds {} bytes",
                allocation_bytes(selected.capacity() * size_of::<MatchRef<'_>>())
            );
        }
    }

    #[test]
    fn an_exclusion_is_decided_again_for_each_name_and_holds_for_all_its_values() {
        let mut map = Map::new(RuleVariable::MultipartPartHeaders);
        for (key, value) in [
            ("FOO", "1"),
            ("FOO", "2"),
            ("Foo", "3"),
            ("foo", "4"),
            ("Bar", "5"),
            ("BAR", "6"),
            ("BAR", "7"),
            ("", "8"),
            ("", "9"),
        ] {
            map.add(key, value);
        }
        let values = |spec: &VariableSpec, excluded: &dyn Fn(&[u8]) -> bool| -> String {
            spec.get_matches_filter(Some(CollectionView::Map(&map)), |_, key| excluded(key))
                .iter()
                .map(|matched| String::from_utf8_lossy(&matched.value).into_owned())
                .collect()
        };
        let all = VariableSpec::new(RuleVariable::MultipartPartHeaders);
        let mut by_name = all.clone();
        by_name.add_exception_string("foo");
        let mut by_regex = all.clone();
        by_regex.add_exception_regex(key_regex("^b"));
        assert_eq!(values(&all, &|_| false), "123456789");
        assert_eq!(values(&by_name, &|_| false), "56789");
        assert_eq!(values(&by_regex, &|_| false), "123489");
        assert_eq!(values(&by_name, &|key| key.is_empty()), "567");
        // `ctl` is asked for each spelling, not for the key they are filed under.
        assert_eq!(values(&all, &|key| key == b"FOO" || key == b"BAR"), "34589");
    }

    #[test]
    fn borrowed_matches_keep_collection_values_borrowed() {
        let mut map = Map::new(RuleVariable::Args);
        map.add("id", b"value");

        let spec = VariableSpec::new(RuleVariable::Args);
        let matches = spec.get_match_refs(Some(CollectionView::Map(&map)), &RuleBudget::default());

        assert_eq!(matches.len(), 1);
        assert!(
            matches
                .first()
                .is_some_and(crate::collection::MatchRef::value_is_borrowed)
        );
        assert_eq!(matches.first().map(crate::collection::MatchRef::key), Some("id"));
        assert_eq!(
            matches.first().map(crate::collection::MatchRef::value),
            Some(&b"value"[..])
        );
    }

    #[test]
    fn the_key_of_a_selected_value_is_the_text_the_map_stores_even_when_the_name_is_not_utf8() {
        let mut map = Map::new(RuleVariable::Args);
        map.add_bytes(b"a\xff", "1");
        map.add_bytes(b"a\xfe", "2");
        map.add("ok", "3");
        let stored: Vec<&str> = map.iter().map(|(key, _)| key).collect();

        let spec = VariableSpec::new(RuleVariable::Args);
        let view = || Some(CollectionView::Map(&map));
        let selected = spec.get_match_refs(view(), &RuleBudget::default());
        let keys: Vec<&str> = selected.iter().map(crate::collection::MatchRef::key).collect();
        assert_eq!(keys, ["a\u{fffd}", "a\u{fffd}", "ok"]);
        // Each is the very text the map keeps, which no selection copies.
        for (key, stored) in keys.iter().zip(&stored) {
            assert!(std::ptr::eq(*key, *stored), "{key:?} was copied");
        }
        // The names view reports the same text, and the exact bytes as the value.
        let names = VariableSpec::new(RuleVariable::ArgsNames);
        let selected = names.get_match_refs(
            Some(CollectionView::Names(RuleVariable::ArgsNames, &map)),
            &RuleBudget::default(),
        );
        assert_eq!(
            selected.first().map(crate::collection::MatchRef::key),
            Some("a\u{fffd}")
        );
        assert_eq!(
            selected.first().map(crate::collection::MatchRef::value),
            Some(&b"a\xff"[..])
        );
        // A budget that fits charges the list and nothing for the keys, which are what the collection already holds.
        let mut budget = RuleBudget::default();
        budget.arm(1_000_000, 0);
        let selected = spec.get_match_refs(view(), &budget);
        assert_eq!(
            1_000_000 - budget.remaining(),
            crate::collection::allocation_bytes(selected.capacity() * size_of::<crate::collection::MatchRef<'_>>())
        );
    }

    #[test]
    fn selects_regex_keys() {
        let map = args();
        let regex = key_regex("us.*");
        let matches = VariableSpec::new_regex(RuleVariable::Args, regex).get_matches(Some(CollectionView::Map(&map)));

        assert_eq!(matches.len(), 2);
        assert!(matches.iter().all(|matched| &*matched.key == "user"));
    }

    #[test]
    fn empty_string_key_selects_all_values() {
        let map = args();
        let matches = VariableSpec::new_string(RuleVariable::Args, "").get_matches(Some(CollectionView::Map(&map)));

        assert_eq!(matches.len(), 3);
    }

    #[test]
    fn excludes_keys_case_insensitively() {
        let mut map = Map::new(RuleVariable::RequestHeaders);
        map.add("Host", b"example.test");
        map.add("Cookie", b"a=b");
        let mut spec = VariableSpec::new(RuleVariable::RequestHeaders);
        spec.add_exception_string("HOST");

        let matches = spec.get_matches(Some(CollectionView::Map(&map)));

        assert_eq!(matches.len(), 1);
        assert_eq!(matches.first().map(|matched| &*matched.key), Some("Cookie"));
    }

    #[test]
    fn literal_exceptions_lower_keys_like_go() {
        // Go lowers `İ` to `i`, so a literal `İ` exception is stored as `i` and still matches
        // that lowered key, while the two-code-point `i` + U+0307 form stays distinct.
        let exception = VariableException::new_string("\u{130}");

        assert_eq!(exception.key.as_deref(), Some("i"));
        assert!(excludes(&exception, "\u{130}"));
        assert!(!excludes(&exception, "i\u{307}"));
    }

    #[test]
    fn regex_exceptions_match_the_lowered_key() {
        // Go folds U+0130 to `i`, as `strings.ToLower` does, so the pattern sees `i`.
        for (pattern, key, excluded) in [
            ("^user$", "user", true),
            ("^user$", "USER", true),
            ("^user$", "user2", false),
            ("^i$", "\u{130}", true),
            ("^USER$", "user", true),
        ] {
            assert_eq!(
                excludes(&VariableException::new_regex(key_regex(pattern)), key),
                excluded,
                "{pattern:?} against {key:?}"
            );
        }
    }

    #[test]
    fn regex_exceptions_and_count_mode_apply_after_selection() {
        let map = args();
        let exception = key_regex("^user$");
        let mut spec = VariableSpec::new(RuleVariable::Args);
        spec.add_exception_regex(exception);
        spec.set_count(true);

        let matches = spec.get_matches(Some(CollectionView::Map(&map)));

        assert_eq!(matches.len(), 1);
        assert_eq!(matches.first().map(|matched| matched.value.as_slice()), Some(&b"1"[..]));
    }

    #[test]
    fn names_view_literal_selector_is_folded_as_the_map_folds_its_keys() {
        let mut folded_header = Map::new(RuleVariable::RequestHeaders);
        folded_header.add("X-Foo", "value");
        let mut folded_arg = Map::new(RuleVariable::Args);
        folded_arg.add("Id", "value");
        let mut folded_get = Map::new(RuleVariable::ArgsGet);
        folded_get.add("Id", b"secret");

        for (variable, map, selector, found) in [
            (
                RuleVariable::RequestHeadersNames,
                &folded_header,
                "x-foo",
                Some("X-Foo"),
            ),
            (
                RuleVariable::RequestHeadersNames,
                &folded_header,
                "X-Foo",
                Some("X-Foo"),
            ),
            (RuleVariable::ArgsNames, &folded_arg, "Id", Some("Id")),
            (RuleVariable::ArgsNames, &folded_arg, "id", Some("Id")),
            (RuleVariable::ArgsGetNames, &folded_get, "Id", Some("Id")),
            (RuleVariable::ArgsGetNames, &folded_get, "id", Some("Id")),
        ] {
            let matches =
                VariableSpec::new_string(variable, selector).get_matches(Some(CollectionView::Names(variable, map)));
            let values: Vec<_> = matches.iter().map(|matched| matched.value.as_slice()).collect();
            let expected: Vec<_> = found.map(str::as_bytes).into_iter().collect();
            assert_eq!(values, expected, "{variable:?} with selector {selector:?}");
        }
    }

    #[test]
    fn names_view_returns_keys_as_values() {
        let map = args();
        let matches = VariableSpec::new(RuleVariable::ArgsNames)
            .get_matches(Some(CollectionView::Names(RuleVariable::ArgsNames, &map)));

        assert_eq!(matches.len(), 3);
        assert!(matches.iter().any(|matched| matched.value == b"id"));
        assert_eq!(matches.iter().filter(|matched| matched.value == b"user").count(), 2);
    }

    #[test]
    fn selects_single_values_and_counts_them() {
        let mut single = Single::new(RuleVariable::RequestURI);
        single.set(b"/\xff");

        let matched = VariableSpec::new(RuleVariable::RequestURI).get_matches(Some(CollectionView::Single(&single)));
        let mut count = VariableSpec::new(RuleVariable::RequestURI);
        count.set_count(true);
        let counted = count.get_matches(Some(CollectionView::Single(&single)));

        assert_eq!(matched.len(), 1);
        assert_eq!(matched.first().map(|item| item.value.as_slice()), Some(&b"/\xff"[..]));
        assert_eq!(counted.first().map(|item| item.value.as_slice()), Some(&b"1"[..]));
    }

    #[test]
    fn mismatched_or_missing_collections_have_no_matches() {
        let map = args();
        let spec = VariableSpec::new(RuleVariable::Args);

        assert!(spec.get_matches(None).is_empty());
        assert!(
            spec.get_matches(Some(CollectionView::Single(&Single::new(RuleVariable::RequestURI))))
                .is_empty()
        );
        assert!(
            spec.get_matches(Some(CollectionView::Map(&Map::new(RuleVariable::TX))))
                .is_empty()
        );
        assert_eq!(spec.get_matches(Some(CollectionView::Map(&map))).len(), 3);
    }

    #[test]
    fn args_matches_every_byte_key() {
        // The decoded names of `/?%ff=a&%fe=b`.
        let mut map = Map::new(RuleVariable::Args);
        map.add_bytes(b"\xff", b"a");
        map.add_bytes(b"\xfe", b"b");

        let matches = VariableSpec::new(RuleVariable::Args).get_matches(Some(CollectionView::Map(&map)));

        assert_eq!(matches.len(), 2);
        assert!(matches.iter().any(|matched| matched.value == b"a"));
        assert!(matches.iter().any(|matched| matched.value == b"b"));
    }

    #[test]
    fn names_view_returns_raw_key_bytes() {
        let mut map = Map::new(RuleVariable::Args);
        map.add_bytes(b"\xff", b"a");
        map.add_bytes(b"\xfe", b"b");
        map.add_bytes(b"a\0b", b"c");

        let matches = VariableSpec::new(RuleVariable::ArgsNames)
            .get_matches(Some(CollectionView::Names(RuleVariable::ArgsNames, &map)));

        assert_eq!(matches.len(), 3);
        assert!(matches.iter().any(|matched| matched.value == b"\xff"));
        assert!(matches.iter().any(|matched| matched.value == b"\xfe"));
        assert!(matches.iter().any(|matched| matched.value == b"a\0b"));
    }

    #[test]
    fn count_mode_reports_the_constructor_selector_text() {
        let mut map = Map::new(RuleVariable::Args);
        map.add("re1", b"one");
        let regex = key_regex("re");
        let mut spec = VariableSpec::new_regex(RuleVariable::Args, regex);
        spec.set_count(true);

        let matches = spec.get_matches(Some(CollectionView::Map(&map)));

        assert_eq!(matches.len(), 1);
        assert_eq!(matches.first().map(|matched| &*matched.key), Some("/re/"));
        assert_eq!(matches.first().map(|matched| matched.value.as_slice()), Some(&b"1"[..]));
    }

    #[test]
    fn args_split_preserves_selectors_counts_and_exceptions() {
        let mut literal = VariableSpec::new_string(RuleVariable::Args, "user");
        literal.add_exception_string("blocked");
        let [path, get, post] = literal.split_args().expect("ARGS splits");
        assert_eq!(path.source(), RuleVariable::ArgsPath);
        assert!(matches!(&path.key, Some(super::VariableKey::String(key)) if key == "user"));
        assert_eq!(path.exceptions, get.exceptions);
        assert!(!path.exceptions.is_empty());
        assert_eq!(get.variable(), RuleVariable::ArgsGet);
        assert_eq!(post.variable(), RuleVariable::ArgsPost);
        assert_eq!(
            get.key.as_ref().map(|key| match key {
                super::VariableKey::String(key) => key.as_str(),
                super::VariableKey::Regex(_) => "regex",
            }),
            Some("user")
        );
        assert_eq!(get.exceptions, post.exceptions);

        let mut regex = VariableSpec::new_regex(RuleVariable::ArgsNames, key_regex("^user"));
        regex.add_exception_regex(key_regex("blocked"));
        let mut count = regex.clone();
        count.set_count(true);
        assert!(count.split_args().is_err(), "a count stays whole");
        let [path_names, get_names, post_names] = regex.split_args().expect("ARGS_NAMES splits");
        assert!(path_names.split_args().is_err(), "a second split changes nothing");
        assert_eq!(get_names.variable(), RuleVariable::ArgsGetNames);
        assert_eq!(post_names.variable(), RuleVariable::ArgsPostNames);
        assert_eq!(get_names.count_key, "/^user/");
        assert_eq!(get_names.exceptions, post_names.exceptions);
        assert!(matches!(get_names.key, Some(super::VariableKey::Regex(_))));
    }

    #[test]
    fn regex_selectors_match_the_lossy_key_text_without_merging() {
        let mut args = Map::new(RuleVariable::Args);
        args.add_bytes(b"id\xff", b"a");
        args.add_bytes(b"id\xfe", b"b");
        let regex = key_regex("^id");

        let matches = VariableSpec::new_regex(RuleVariable::Args, regex).get_matches(Some(CollectionView::Map(&args)));

        assert_eq!(matches.len(), 2);
        assert!(matches.iter().all(|matched| &*matched.key == "id\u{fffd}"));
        assert!(matches.iter().any(|matched| matched.value == b"a"));
        assert!(matches.iter().any(|matched| matched.value == b"b"));

        let mut headers = Map::new(RuleVariable::RequestHeaders);
        headers.add_bytes(b"X-Key\xff", b"a");
        headers.add_bytes(b"X-Key\xfe", b"b");
        let regex = key_regex("^x-key");

        let matches = VariableSpec::new_regex(RuleVariable::RequestHeaders, regex)
            .get_matches(Some(CollectionView::Map(&headers)));

        assert_eq!(matches.len(), 2);
        assert!(matches.iter().all(|matched| &*matched.key == "X-Key\u{fffd}"));
    }
}
