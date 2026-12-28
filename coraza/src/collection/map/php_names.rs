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

//! The names PHP gives the arguments and files of a [`Map`].

use std::mem::size_of;

use indexmap::IndexMap;

use super::{Growth, IndexedValue, Key, Map, Spelling, allocation_bytes, index_growth, index_table_bytes};

/// See `Map::php_names`. The names are filed as [`Map::lookup_key`] files a key.
pub(super) type PhpNames = IndexMap<Key, Vec<PhpNamed>, ahash::RandomState>;

/// A value of a map filed under its PHP name: the position of the value, which is not stored twice.
pub(super) struct PhpNamed {
    /// The PHP name in the case it was sent in.
    spelling: Spelling,
    /// Index of the map entry of the sent name.
    entry_index: usize,
    /// Index of the value under that entry.
    value_index: usize,
}

/// Bytes of one value in the list of its PHP name.
pub(crate) const PHP_NAMED_BYTES: usize = size_of::<PhpNamed>();

impl Map {
    /// The `value_index`th value under the `entry_index`th PHP name.
    pub(super) fn php_named_at(&self, entry_index: usize, value_index: usize) -> Option<IndexedValue<'_>> {
        let (name, values) = self.php_names.as_deref()?.get_index(entry_index)?;
        self.php_named(entry_index, value_index, name, values.get(value_index)?)
    }

    /// The value `named`, which is the `value_index`th under the `entry_index`th PHP name, `name`.
    fn php_named<'a>(
        &'a self,
        entry_index: usize,
        value_index: usize,
        name: &'a Key,
        named: &'a PhpNamed,
    ) -> Option<IndexedValue<'a>> {
        let (_, values) = self.data.get_index(named.entry_index)?;
        Some(IndexedValue {
            entry_index,
            value_index,
            php_name: true,
            key: named.spelling.as_bytes(name),
            map_key: name,
            key_text: named.spelling.text(name),
            value: values.get(named.value_index)?.value(),
        })
    }

    /// Whether PHP changes the name of any value.
    pub(crate) fn has_php_names(&self) -> bool {
        self.php_names.is_some()
    }

    /// The values whose PHP name is `key` and not the name they were sent under.
    pub(crate) fn iter_php_name_indexed(&self, key: &[u8]) -> impl Iterator<Item = IndexedValue<'_>> + '_ {
        self.php_names
            .as_deref()
            .and_then(|names| names.get_full(self.lookup_key(key).as_ref()))
            .into_iter()
            .flat_map(move |(entry_index, name, values)| {
                values
                    .iter()
                    .enumerate()
                    .filter_map(move |(value_index, named)| self.php_named(entry_index, value_index, name, named))
            })
    }

    /// The values whose (lookup) PHP name `matches` accepts and whose sent name it does not, unless `both`.
    pub(crate) fn iter_php_names_matching_indexed<'a>(
        &'a self,
        matches: impl Fn(&[u8], &str) -> bool + Copy + 'a,
        both: bool,
    ) -> impl Iterator<Item = IndexedValue<'a>> {
        let sent_matches = move |entry_index| {
            self.data
                .get_index(entry_index)
                .is_some_and(|(key, _)| matches(key.as_bytes(), key.text()))
        };
        self.php_names
            .as_deref()
            .into_iter()
            .flatten()
            .enumerate()
            .filter(move |(_, (name, _))| matches(name.as_bytes(), name.text()))
            .flat_map(move |(entry_index, (name, values))| {
                // A client can repeat one long name many times: its values in a row cost one match.
                let mut last = None;
                let mut sent_matches = move |entry| match last {
                    Some((checked, matched)) if checked == entry => matched,
                    _ => {
                        let matched = sent_matches(entry);
                        last = Some((entry, matched));
                        matched
                    },
                };
                values
                    .iter()
                    .enumerate()
                    .filter(move |(_, named)| both || !sent_matches(named.entry_index))
                    .filter_map(move |(value_index, named)| self.php_named(entry_index, value_index, name, named))
            })
    }

    /// [`Map::add_bytes`] for an argument or a file, which is filed under `php_name` too, the name PHP gives it if that
    /// is another.
    pub(crate) fn add_named(&mut self, key: &[u8], php_name: Option<&[u8]>, value: impl AsRef<[u8]>) {
        let lookup = self.lookup_key(key);
        self.add_filed(key, &lookup, value.as_ref());
        if let Some(name) = php_name {
            self.add_php_name(&lookup, name);
        }
    }

    /// Files the last value added under the map key `lookup` under its PHP name, `name`, too.
    pub(crate) fn add_php_name(&mut self, lookup: &[u8], name: &[u8]) {
        let Some((entry_index, _, values)) = self.data.get_full(lookup) else {
            return;
        };
        let value_index = values.len().saturating_sub(1);
        let lookup = self.lookup_key(name);
        let named = PhpNamed {
            spelling: Spelling::new(name, &lookup),
            entry_index,
            value_index,
        };
        let names = self.php_names.get_or_insert_default();
        match names.get_mut(lookup.as_ref()) {
            Some(values) => values.push(named),
            None => {
                names.insert(Key::from_slice(&lookup), vec![named]);
            },
        }
    }

    /// PHP names hold positions, which only an append or a reset keeps right: nothing else changes `ARGS*` or `FILES*`.
    pub(super) fn assert_no_php_names(&self) {
        debug_assert!(self.php_names.is_none(), "the PHP names would point at other values");
    }

    /// What the first value under a new PHP name takes besides the name: the list of one it starts, the growth of a
    /// full table, and what holds the table if there is none.
    pub(crate) fn new_php_name_growth(&self) -> Growth {
        let (len, capacity, holder) = match self.php_names.as_deref() {
            Some(names) => (names.len(), names.capacity(), 0),
            None => (0, 0, allocation_bytes(size_of::<PhpNames>())),
        };
        index_growth::<(Key, Vec<PhpNamed>)>(len, capacity).plus(Growth {
            grown: holder.saturating_add(allocation_bytes(PHP_NAMED_BYTES)),
            freed: 0,
        })
    }

    /// The length and capacity of the list of `lookup`, a PHP name as [`Map::lookup_key`] files it, if it is held.
    pub(crate) fn php_name_shape(&self, lookup: &[u8]) -> Option<(usize, usize)> {
        let values = self.php_names.as_deref()?.get(lookup)?;
        Some((values.len(), values.capacity()))
    }

    /// What the PHP names allocate.
    pub(super) fn php_names_bytes(&self) -> usize {
        let Some(names) = self.php_names.as_deref() else {
            return 0;
        };
        let holder = allocation_bytes(size_of::<PhpNames>());
        let table = index_table_bytes::<(Key, Vec<PhpNamed>)>(names.capacity());
        names
            .iter()
            .fold(holder.saturating_add(table), |total, (name, values)| {
                let list = allocation_bytes(values.capacity().saturating_mul(PHP_NAMED_BYTES));
                let total = total.saturating_add(name.allocated_bytes()).saturating_add(list);
                values.iter().fold(total, |total, named| {
                    total.saturating_add(named.spelling.allocated_bytes())
                })
            })
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "the values were just found")]
mod tests {
    use super::Map;
    use crate::types::RuleVariable;

    #[test]
    fn php_names_find_their_values_until_a_reset() {
        let resets: [fn(&mut Map); 3] = [Map::reset, Map::reset_for_reuse, Map::reset_and_release];
        for reset in resets {
            let mut map = Map::new(RuleVariable::Args);
            for (key, name, value) in [
                ("a.a", Some(&b"a_a"[..]), "1"),
                ("b", None, "2"),
                ("A.a", Some(b"A_a"), "3"),
                ("c.c", Some(b"c_c"), "4"),
                ("a a", Some(b"a_a"), "5"),
                ("a.a", None, "6"),
            ] {
                map.add_named(key.as_bytes(), name, value);
            }
            let found: Vec<_> = map
                .iter_php_name_indexed(b"A_A")
                .map(|found| {
                    let again = map.value_at(found.entry_index, found.value_index, true).unwrap();
                    assert_eq!((again.key, again.value), (found.key, found.value));
                    (found.key_text, found.value)
                })
                .collect();
            assert_eq!(found, [("a_a", &b"1"[..]), ("A_a", b"3"), ("a_a", b"5")]);

            // The values of the next request take the places of these.
            reset(&mut map);
            map.add("a.a", "7");
            assert_eq!(map.iter_php_name_indexed(b"a_a").count(), 0);
        }
    }
}
