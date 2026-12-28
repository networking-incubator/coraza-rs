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

//! Collection types for storing and retrieving variable data.
//!
//! # Collection types
//!
//! - [`Single`] - a variable with one value
//! - [`Map`] - a variable with values selected by key

use std::{borrow::Cow, sync::Arc};

use crate::types::RuleVariable;

mod map;
mod single;

pub use map::Map;
#[cfg(test)]
use map::note_key_read;
pub(crate) use map::{
    ALLOCATION_OVERHEAD_BYTES, ARC_COUNTS_BYTES, FIRST_INSERT_OVERHEAD_BYTES, Growth, INSERT_OVERHEAD_BYTES,
    IndexedValue, KEY_COPIES_PER_INSERT, KEY_RETAINED_BYTES_PER_BYTE, PHP_NAMED_BYTES, VALUE_ENTRY_BYTES,
    allocation_bytes, fold_scratch_bytes, grown_list_capacity, index_capacity_for, index_growth, index_table_bytes,
    key_bytes, map_capacity_bytes, vec_grown_capacity,
};
#[cfg(test)]
pub(crate) use map::{key_bytes_read, keys_scanned};
pub use single::Single;

/// Metadata about a matched variable during rule evaluation.
///
/// Contains information about which variable matched (e.g., ARGS, HEADERS),
/// the specific key (e.g., "id" in ARGS:id), and the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchData {
    /// The variable that matched (e.g., `ARGS`, `REQUEST_HEADERS`).
    pub variable: RuleVariable,
    /// The specific key (e.g., "id" for ARGS:id), empty if no key; matches in a row of one key share its text
    pub key: Arc<str>,
    /// The value of the variable, as bytes
    pub value: Vec<u8>,
    /// The rule's `msg`, as expanded for this match; empty when not expanded or unset
    pub message: String,
    /// The rule's `logdata`, as expanded for this match; empty when not expanded or unset
    pub data: String,
    /// Chain depth for this match (parent is 0), matching Go's `int` depth.
    pub chain_level: usize,
    /// Whether the value is a count, such as `&ARGS`, and not an element of the collection
    pub(crate) count: bool,
}

/// What a match takes in the list that holds it, which a list that doubles holds twice over at most.
pub(crate) const MATCH_SLOT_BYTES: usize = 2 * size_of::<MatchData>();

/// What the key of a match allocates: nothing when it is empty or `shared` with the match before, see
/// [`MatchData::shared_key`].
pub(crate) fn match_key_bytes(shared: Option<&Arc<str>>, key: &str) -> usize {
    if shared.is_some() || key.is_empty() {
        0
    } else {
        allocation_bytes(key.len().saturating_add(ARC_COUNTS_BYTES))
    }
}

/// Whether two keys are the same. The address is compared first, because all headers of a multipart part share one
/// name, which can be very long; otherwise the texts are compared.
fn same_text(one: &str, other: &str) -> bool {
    if std::ptr::eq(one, other) {
        return true;
    }
    #[cfg(test)]
    note_key_read(other.len());
    one == other
}

/// A stable position for fetching one selected value after its collection borrow ends.
#[derive(Debug, Clone, Copy)]
pub(crate) enum MatchLocation {
    /// A value in a map, optionally exposing the key as the selected value.
    Map {
        /// The transaction collection that owns the map.
        source: RuleVariable,
        /// Entry position in insertion order.
        entry_index: usize,
        /// Value position for repeated keys.
        value_index: usize,
        /// Whether this selector returns the key bytes rather than the stored value.
        names: bool,
        /// Whether the value was selected by its PHP name, see [`IndexedValue::php_name`].
        php_name: bool,
    },
    /// A single-value collection.
    Single {
        /// The transaction collection that owns the value.
        variable: RuleVariable,
    },
}

impl MatchLocation {
    /// Where the value `selected` of `map` is found again, its key instead of it if `names`.
    pub(crate) fn of(selected: &IndexedValue<'_>, map: &Map, names: bool) -> Self {
        Self::Map {
            source: map.variable(),
            entry_index: selected.entry_index,
            value_index: selected.value_index,
            names,
            php_name: selected.php_name,
        }
    }
}

/// A selected match that borrows collection values until an operator reports a result.
pub(crate) struct MatchRef<'a> {
    /// The selected variable.
    pub(crate) variable: RuleVariable,
    /// The lossy key reported to actions and logs, which the collection stores as text and so is never copied.
    pub(crate) key: &'a str,
    /// The original selected bytes.
    pub(crate) value: Cow<'a, [u8]>,
    /// Whether the value is a name of a collection and a plain one, see [`IndexedValue::plain_key`].
    pub(crate) plain_name: bool,
    /// The source position, if this match can be fetched again after releasing its borrow.
    pub(crate) location: Option<MatchLocation>,
}

impl MatchRef<'_> {
    /// The variable this match refers to.
    pub(crate) fn variable(&self) -> RuleVariable {
        self.variable
    }

    /// The lossy text key reported to rule actions and logs.
    pub(crate) fn key(&self) -> &str {
        self.key
    }

    /// The selected value bytes.
    pub(crate) fn value(&self) -> &[u8] {
        &self.value
    }

    /// The source position, if this match came from a transaction collection.
    pub(crate) fn location(&self) -> Option<MatchLocation> {
        self.location
    }

    /// Copy this match when an operator result requires mutation of its collection.
    pub(crate) fn to_owned(&self) -> MatchData {
        MatchData::new(self.variable, self.key, self.value.as_ref())
    }

    /// [`MatchRef::to_owned`] for a list whose last item is `previous`, the value and its copy: the key is shared with
    /// it when it is the same. What is copied goes through `charge` first, and nothing is copied when that refuses it.
    pub(crate) fn copy_after(
        &self,
        previous: Option<(&MatchRef<'_>, &MatchData)>,
        charge: impl FnOnce(usize) -> bool,
    ) -> Option<MatchData> {
        let shared = if self.key.is_empty() {
            Some(Arc::default())
        } else {
            previous
                .filter(|(source, _)| same_text(source.key, self.key))
                .map(|(_, copy)| Arc::clone(&copy.key))
        };
        let key_bytes = match_key_bytes(shared.as_ref(), self.key);
        charge(key_bytes.saturating_add(allocation_bytes(self.value.len()))).then(|| {
            let key = shared.unwrap_or_else(|| self.key.into());
            MatchData::new(self.variable, key, self.value.as_ref())
        })
    }

    #[cfg(test)]
    pub(crate) fn value_is_borrowed(&self) -> bool {
        matches!(self.value, Cow::Borrowed(_))
    }
}

impl MatchData {
    /// Create a new `MatchData` instance.
    pub(crate) fn new(variable: RuleVariable, key: impl Into<Arc<str>>, value: impl Into<Vec<u8>>) -> Self {
        Self {
            variable,
            key: key.into(),
            value: value.into(),
            message: String::new(),
            data: String::new(),
            chain_level: 0,
            count: false,
        }
    }

    /// The key of `previous`, if it is `key`. A request sends a long part name once for any number of headers, so a
    /// copy for each match would multiply it. All empty keys share one text, which is not allocated.
    pub(crate) fn shared_key(previous: Option<&Self>, key: &str) -> Option<Arc<str>> {
        if key.is_empty() {
            return Some(Arc::default());
        }
        previous
            .filter(|previous| same_text(&previous.key, key))
            .map(|previous| Arc::clone(&previous.key))
    }

    /// The value as text, invalid UTF-8 replaced with U+FFFD.
    pub fn value_text(&self) -> Cow<'_, str> {
        crate::transformations::text_of(&self.value)
    }

    /// Create an empty `MatchData` instance for operator-less rules.
    ///
    /// Used for rules without operators (`SecAction`, `SecMarker`) that always match.
    pub(crate) fn new_empty() -> Self {
        Self::new(RuleVariable::Unknown, Arc::<str>::default(), Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use std::{borrow::Cow, sync::Arc};

    use super::{MatchData, MatchRef, allocation_bytes};
    use crate::types::RuleVariable;

    #[test]
    fn a_copy_shares_the_key_of_the_one_before_wherever_it_is_stored() {
        let (name, elsewhere) = ("name".to_owned(), "name".to_owned());
        let value = |key| MatchRef {
            variable: RuleVariable::Args,
            key,
            value: Cow::Borrowed(b"v"),
            plain_name: false,
            location: None,
        };
        let source = value(&name);
        let copy = source.to_owned();
        for (key, shared) in [(&*name, true), (&*elsewhere, true), ("other", false)] {
            let mut charged = 0;
            let next = value(key).copy_after(Some((&source, &copy)), |bytes| {
                charged = bytes;
                true
            });
            assert!(next.is_some_and(|next| *next.key == *key && Arc::ptr_eq(&next.key, &copy.key) == shared));
            assert_eq!(charged == allocation_bytes(1), shared, "{key}");
        }
    }

    #[test]
    fn value_text_borrows_valid_utf8() {
        let matched = MatchData::new(RuleVariable::Args, "id", b"value".to_vec());

        assert!(matches!(matched.value_text(), Cow::Borrowed("value")));
    }

    #[test]
    fn value_text_replaces_invalid_utf8_without_mutating_value() {
        let matched = MatchData::new(RuleVariable::Args, "id", b"\xff".to_vec());

        assert_eq!(matched.value_text(), "\u{fffd}");
        assert_eq!(matched.value, b"\xff");
    }
}
