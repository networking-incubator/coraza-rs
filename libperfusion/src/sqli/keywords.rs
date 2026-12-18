// Copyright (c) 2012-2016, Nick Galbreath
// Copyright (c) 2017-2024, libinjection Contributors
// Copyright 2026 Coraza Kubernetes Operator contributors.
//
// SPDX-License-Identifier: BSD-3-Clause
// See the crate's LICENSE for the complete terms.
#![cfg_attr(
    not(test),
    expect(
        clippy::missing_docs_in_private_items,
        reason = "Private lookup tables and helpers implement the documented SQL lookup trait."
    )
)]
use core::{cell::Cell, cmp::Ordering};

use super::{
    keyword_table::{SQL_KEYWORDS, STRICT_SQL_KEYWORDS},
    token::{TOKEN_SIZE, TokenType},
};

/// SQL lookup used by the tokenizer, phrase folder, and fingerprint checker.
///
/// Implementations can borrow caller-owned data; passing `&lookup` to the
/// parser keeps that configuration in place across reparses.
pub trait SqlLookup {
    /// Classify a keyword, word, or phrase.
    fn lookup_word(&self, word: &[u8]) -> Option<TokenType>;

    /// Classify a multi-byte SQL operator. By default, operators use the same
    /// table as words. The three-byte comparison defaults to an operator when
    /// the lookup declines to classify it.
    ///
    /// ```
    /// use libperfusion::{Dialect, Quote, SqlLookup, SqlTokenType, SqlTokenizer};
    /// struct AllComparisons;
    /// impl SqlLookup for AllComparisons {
    ///     fn lookup_word(&self, _: &[u8]) -> Option<SqlTokenType> {
    ///         None
    ///     }
    ///
    ///     fn lookup_operator(&self, bytes: &[u8]) -> Option<SqlTokenType> {
    ///         (bytes == b"<=>").then_some(SqlTokenType::LogicOperator)
    ///     }
    ///
    ///     fn is_fingerprint(&self, _: &[u8]) -> bool {
    ///         false
    ///     }
    /// }
    /// let mut tokens = SqlTokenizer::with_lookup(b"<=>", Quote::None, Dialect::Ansi, AllComparisons);
    /// assert_eq!(tokens.next().unwrap().kind(), SqlTokenType::LogicOperator);
    /// ```
    fn lookup_operator(&self, operator: &[u8]) -> Option<TokenType> {
        self.lookup_word(operator)
    }

    /// Whether `fingerprint` is in the detector's deny list.
    fn is_fingerprint(&self, fingerprint: &[u8]) -> bool;

    /// Whether `word`, which this lookup read as a bareword, is a statement
    /// word that the folder retypes [`Tsql`](TokenType::Tsql) when it directly
    /// follows a `;`. No word is, by default.
    #[inline]
    fn is_statement_after_semicolon(&self, _word: &[u8]) -> bool {
        false
    }
}

impl<T: SqlLookup + ?Sized> SqlLookup for &T {
    fn lookup_word(&self, word: &[u8]) -> Option<TokenType> {
        (**self).lookup_word(word)
    }

    fn lookup_operator(&self, operator: &[u8]) -> Option<TokenType> {
        (**self).lookup_operator(operator)
    }

    fn is_fingerprint(&self, fingerprint: &[u8]) -> bool {
        (**self).is_fingerprint(fingerprint)
    }

    fn is_statement_after_semicolon(&self, word: &[u8]) -> bool {
        (**self).is_statement_after_semicolon(word)
    }
}

/// The keyword, operator, and fingerprint tables shipped with libperfusion.
///
/// The `strict-sql-lookup` Cargo feature adds local dialect identifiers that
/// improve some detections but can reclassify upstream `UNION` column names.
#[derive(Clone, Copy, Debug, Default)]
pub struct BuiltinSqlLookup;

impl SqlLookup for BuiltinSqlLookup {
    fn lookup_word(&self, word: &[u8]) -> Option<TokenType> {
        lookup_word(word)
    }

    fn is_fingerprint(&self, fingerprint: &[u8]) -> bool {
        fingerprint_is_listed(self, fingerprint)
    }
}

pub(crate) const BUILTIN_SQL_LOOKUP: BuiltinSqlLookup = BuiltinSqlLookup;

/// The upstream-compatible lookup, tracking whether a strict-only identifier
/// occurs. The statement words (strict entries typed `Tsql`) read as plain
/// barewords and are not tracked: they only count after a `;`.
pub(crate) struct DefaultSqlLookup<'a> {
    pub(crate) saw_strict_word: &'a Cell<bool>,
}

impl SqlLookup for DefaultSqlLookup<'_> {
    fn lookup_word(&self, word: &[u8]) -> Option<TokenType> {
        let (ty, strict) = lookup_entry(word)?;
        if strict {
            if ty != TokenType::Tsql {
                self.saw_strict_word.set(true);
            }
            return None;
        }
        Some(ty)
    }

    fn is_fingerprint(&self, fingerprint: &[u8]) -> bool {
        fingerprint_is_listed(self, fingerprint)
    }

    fn is_statement_after_semicolon(&self, word: &[u8]) -> bool {
        is_statement_word(word)
    }
}

/// The default lookup with the local dialect identifiers overlaid, except for
/// the statement words, which stay barewords.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct StrictSqlLookup;

impl SqlLookup for StrictSqlLookup {
    fn lookup_word(&self, word: &[u8]) -> Option<TokenType> {
        match lookup_entry(word)? {
            (TokenType::Tsql, true) => None,
            (ty, _) => Some(ty),
        }
    }

    fn is_fingerprint(&self, fingerprint: &[u8]) -> bool {
        fingerprint_is_listed(self, fingerprint)
    }

    fn is_statement_after_semicolon(&self, word: &[u8]) -> bool {
        is_statement_word(word)
    }
}

/// Whether `word` is a statement word: a strict-table entry typed `Tsql`
/// (ATTACH, COPY, DETACH, VACUUM).
fn is_statement_word(word: &[u8]) -> bool {
    matches!(lookup_entry(word), Some((TokenType::Tsql, true)))
}

fn fingerprint_is_listed(lookup: &impl SqlLookup, fingerprint: &[u8]) -> bool {
    if fingerprint.is_empty() || fingerprint.len() > super::MAX_TOKENS {
        return false;
    }

    let mut key = [b'0'; super::MAX_TOKENS + 1];
    for (dst, src) in key[1..].iter_mut().zip(fingerprint) {
        *dst = src.to_ascii_uppercase();
    }
    lookup.lookup_word(&key[..=fingerprint.len()]) == Some(TokenType::Fingerprint)
}

/// Upstream's `cstrcasecmp`: compares the upper-case C string `a` with the
/// arbitrary bytes `b`, upper-casing `b` on the fly.
///
/// `a` stands in for a NUL-terminated string, and must hold no NUL of its
/// own. Its terminator meeting a NUL in `b` is "less", not "equal".
pub(crate) fn cstrcasecmp(a: &[u8], b: &[u8]) -> Ordering {
    // Upstream subtracts `char`s, signed on its reference platform. Only
    // keys that cannot be in the ASCII table are affected.
    let compare = |ca: u8, cb: u8| ca.cast_signed().cmp(&cb.cast_signed());

    // Every keyword lookup comes down to this loop, which is why it walks
    // the two strings together rather than index into `a`.
    for (&ca, cb) in a.iter().zip(b.iter().map(u8::to_ascii_uppercase)) {
        if ca != cb {
            return compare(ca, cb);
        }
    }
    match b.get(a.len()).map(u8::to_ascii_uppercase) {
        // `b` goes on past the end of `a`: its next byte meets the NUL.
        Some(0) => Ordering::Less,
        Some(cb) => compare(0, cb),
        None if a.len() == b.len() => Ordering::Equal,
        // `a` goes on past the end of `b`.
        None => Ordering::Greater,
    }
}

/// Slots in [`SLOTS`]: a power of two, some three times the number of words.
const SLOT_COUNT: usize = 1 << 15;

/// The most comparisons a lookup may take: what a binary search over the
/// table, upstream's way, takes every time.
const MAX_PROBES: usize = 14;

/// An empty slot.
const EMPTY: u16 = u16::MAX;

/// FNV-1a over the key as the comparison sees it: upper-cased.
const fn hash(key: &[u8]) -> usize {
    let mut hash: u32 = 0x811C_9DC5;
    let mut i = 0;
    while i < key.len() {
        hash = (hash ^ key[i].to_ascii_uppercase() as u32).wrapping_mul(0x0100_0193);
        i += 1;
    }
    // The low bits of FNV are its weakest: fold the high ones in.
    ((hash ^ (hash >> 15)) as usize) & (SLOT_COUNT - 1)
}

/// A hash table over [`SQL_KEYWORDS`] and [`STRICT_SQL_KEYWORDS`]: each slot
/// holds the index of a word, or [`EMPTY`]. An index past the end of
/// [`SQL_KEYWORDS`] counts on into the strict identifiers. A word sits in the
/// first free slot from its hash on.
///
/// The strict identifiers go in first. With the `strict-sql-lookup` feature
/// they are in both tables, and a lookup must meet the strict entry first to
/// know the word is one.
static SLOTS: [u16; SLOT_COUNT] = {
    let builtin = SQL_KEYWORDS.len();
    let total = builtin + STRICT_SQL_KEYWORDS.len();
    assert!(total < EMPTY as usize, "keyword indices must fit in u16");
    let mut slots = [EMPTY; SLOT_COUNT];
    let mut i = 0;
    while i < total {
        // Strict identifiers first, then the builtin table.
        let index = if i < STRICT_SQL_KEYWORDS.len() {
            builtin + i
        } else {
            i - STRICT_SQL_KEYWORDS.len()
        };
        let word = if index < builtin {
            SQL_KEYWORDS[index].0
        } else {
            STRICT_SQL_KEYWORDS[index - builtin].0
        };
        let mut slot = hash(word.as_bytes());
        while slots[slot] != EMPTY {
            slot = (slot + 1) & (SLOT_COUNT - 1);
        }
        // The assertion above proves every index fits in u16.
        #[expect(
            clippy::cast_possible_truncation,
            reason = "the combined table length is checked against u16::MAX above"
        )]
        let index = index as u16;
        slots[slot] = index;
        i += 1;
    }

    // A lookup goes through one run of taken slots at most, whatever the
    // key: no input can make it cost more than a binary search would.
    let mut run = 0;
    let mut i = 0;
    while i < 2 * SLOT_COUNT {
        run = if slots[i & (SLOT_COUNT - 1)] == EMPTY {
            0
        } else {
            run + 1
        };
        assert!(run <= MAX_PROBES, "keyword probe runs must stay bounded");
        i += 1;
    }
    slots
};

/// Looks `key` up in the one table that holds keywords, operators and
/// fingerprints alike.
///
/// Upstream does a binary search over it (`bsearch_keyword_type`), which
/// finds the same words: those `key` equals by [`cstrcasecmp`]. Done that
/// way, the lookups were half of what detecting `SQLi` cost.
///
/// A strict-only identifier is a word only with the `strict-sql-lookup`
/// feature; without it the builtin lookup does not know the word.
pub(crate) fn lookup_word(key: &[u8]) -> Option<TokenType> {
    match lookup_entry(key)? {
        (ty, false) => Some(ty),
        (ty, true) => cfg!(feature = "strict-sql-lookup").then_some(ty),
    }
}

/// Looks `key` up among the builtin words and the strict-only identifiers
/// in one probe, reporting whether the word found is a strict-only one.
#[inline]
fn lookup_entry(key: &[u8]) -> Option<(TokenType, bool)> {
    if !key.is_ascii() {
        return lookup_unicode_entry(key);
    }
    lookup_ascii_entry(key)
}

/// Looks up a valid UTF-8 word using Go's Unicode uppercase behavior for
/// characters whose uppercase form is a single ASCII byte. SQL table keys
/// are ASCII; other Unicode uppercase results cannot match them.
/// Keep conversion outlined: inlining it slows large ASCII miss scans.
#[inline(never)]
fn lookup_unicode_entry(key: &[u8]) -> Option<(TokenType, bool)> {
    let word = core::str::from_utf8(key).ok()?;
    let mut upper = [0; TOKEN_SIZE];
    let mut len = 0;
    for ch in word.chars() {
        let mut uppercase = ch.to_uppercase();
        let mapped = uppercase.next()?;
        if uppercase.next().is_some() || !mapped.is_ascii() || len == upper.len() {
            return None;
        }
        upper[len] = mapped as u8;
        len += 1;
    }
    lookup_ascii_entry(&upper[..len])
}

#[inline]
fn lookup_ascii_entry(key: &[u8]) -> Option<(TokenType, bool)> {
    let mut slot = hash(key);
    loop {
        let index = SLOTS[slot];
        if index == EMPTY {
            return None;
        }
        let index = usize::from(index);
        // The bounds check the builtin table needs anyway is what tells a
        // strict identifier apart, so a builtin word costs what it always did.
        let ((word, ty), strict) = match SQL_KEYWORDS.get(index) {
            Some(&entry) => (entry, false),
            None => (STRICT_SQL_KEYWORDS[index - SQL_KEYWORDS.len()], true),
        };
        if cstrcasecmp(word.as_bytes(), key) == Ordering::Equal {
            return Some((ty, strict));
        }
        slot = (slot + 1) & (SLOT_COUNT - 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_table_entry_is_found() {
        for &(word, ty) in &SQL_KEYWORDS {
            assert_eq!(lookup_word(word.as_bytes()), Some(ty), "{word}");
            assert_eq!(lookup_word(word.to_ascii_lowercase().as_bytes()), Some(ty), "{word}");
        }
    }

    #[test]
    fn strict_lookup_finds_its_entries_and_keeps_them_out_of_the_default_table() {
        let saw_strict_word = Cell::new(false);
        let default = DefaultSqlLookup {
            saw_strict_word: &saw_strict_word,
        };
        let strict = StrictSqlLookup;

        for &(word, ty) in &STRICT_SQL_KEYWORDS {
            // The statement words stay barewords in both passes, and only
            // identifiers count as a strict word that asks for a retry.
            let statement = ty == TokenType::Tsql;
            assert_eq!(lookup_entry(word.as_bytes()), Some((ty, true)), "{word}");
            for word in [word.to_owned(), word.to_ascii_lowercase()] {
                assert_eq!(
                    strict.lookup_word(word.as_bytes()),
                    (!statement).then_some(ty),
                    "{word}"
                );
                assert_eq!(
                    strict.is_statement_after_semicolon(word.as_bytes()),
                    statement,
                    "{word}"
                );
                assert_eq!(
                    default.is_statement_after_semicolon(word.as_bytes()),
                    statement,
                    "{word}"
                );
            }
            assert_eq!(default.lookup_word(word.as_bytes()), None, "{word}");
            assert_eq!(saw_strict_word.get(), !statement, "{word}");
            saw_strict_word.set(false);
            // The builtin lookup knows the word only with the feature, and
            // never takes a word after a `;` for a statement.
            assert_eq!(
                lookup_word(word.as_bytes()),
                cfg!(feature = "strict-sql-lookup").then_some(ty),
                "{word}"
            );
            assert!(
                !BuiltinSqlLookup.is_statement_after_semicolon(word.as_bytes()),
                "{word}"
            );
        }
        assert_eq!(
            STRICT_SQL_KEYWORDS
                .iter()
                .filter(|&&(_, ty)| ty == TokenType::Tsql)
                .count(),
            4
        );
    }

    #[test]
    fn builtin_words_are_never_reported_as_strict() {
        let saw_strict_word = Cell::new(false);
        let default = DefaultSqlLookup {
            saw_strict_word: &saw_strict_word,
        };
        for &(word, ty) in &SQL_KEYWORDS {
            if STRICT_SQL_KEYWORDS.iter().any(|&(strict, _)| strict == word) {
                continue;
            }
            assert_eq!(lookup_entry(word.as_bytes()), Some((ty, false)), "{word}");
            assert_eq!(default.lookup_word(word.as_bytes()), Some(ty), "{word}");
            assert_eq!(StrictSqlLookup.lookup_word(word.as_bytes()), Some(ty), "{word}");
            assert!(!default.is_statement_after_semicolon(word.as_bytes()), "{word}");
        }
        assert!(!saw_strict_word.get());
    }

    /// `cstrcasecmp` as upstream writes it, one byte at a time.
    fn upstream_cstrcasecmp(a: &[u8], b: &[u8]) -> Ordering {
        for (i, cb) in b.iter().map(u8::to_ascii_uppercase).enumerate() {
            let ca = a.get(i).copied().unwrap_or(0);
            if ca != cb {
                return ca.cast_signed().cmp(&cb.cast_signed());
            }
            if ca == 0 {
                return Ordering::Less;
            }
        }
        if a.len() == b.len() {
            Ordering::Equal
        } else {
            Ordering::Greater
        }
    }

    #[test]
    fn compares_as_upstream_does() {
        let tails: [&[u8]; 6] = [b"", b"\0", b"A", b"z", b"\x7f", b"\xff"];
        for (i, &(word, _)) in SQL_KEYWORDS.iter().enumerate() {
            let word = word.as_bytes();
            assert!(!word.contains(&0), "a NUL in the table");

            // Every prefix of the word, in lower case, with something
            // appended, against the word and its neighbour in the table.
            let neighbour = SQL_KEYWORDS[(i + 1) % SQL_KEYWORDS.len()].0.as_bytes();
            for cut in 0..=word.len() {
                for tail in tails {
                    let key = [&word[..cut].to_ascii_lowercase(), tail].concat();
                    for a in [word, neighbour] {
                        assert_eq!(
                            cstrcasecmp(a, &key),
                            upstream_cstrcasecmp(a, &key),
                            "{} against {}",
                            a.escape_ascii(),
                            key.escape_ascii()
                        );
                    }
                }
            }
        }
    }

    /// Upstream's `bsearch_keyword_type`, to check [`lookup_word`] against.
    fn upstream_lookup(key: &[u8]) -> Option<TokenType> {
        let mut left = 0;
        let mut right = SQL_KEYWORDS.len() - 1;
        while left < right {
            let pos = left.midpoint(right);
            if cstrcasecmp(SQL_KEYWORDS[pos].0.as_bytes(), key) == Ordering::Less {
                left = pos + 1;
            } else {
                right = pos;
            }
        }
        let (word, ty) = SQL_KEYWORDS[left];
        (cstrcasecmp(word.as_bytes(), key) == Ordering::Equal).then_some(ty)
    }

    #[test]
    fn finds_what_upstream_finds() {
        let check = |key: &[u8]| {
            assert_eq!(lookup_word(key), upstream_lookup(key), "{}", key.escape_ascii());
        };

        // Nothing, and every one and two bytes there are: the operators.
        check(b"");
        for a in 0..=u8::MAX {
            check(&[a]);
            for b in 0..=u8::MAX {
                check(&[a, b]);
            }
        }

        // Every word of the table, whole and cut short, in lower case and
        // with something appended.
        let tails: [&[u8]; 6] = [b"", b"\0", b"A", b"z", b" ", b"\xff"];
        for &(word, _) in &SQL_KEYWORDS {
            let word = word.as_bytes();
            for cut in [word.len() - 1, word.len()] {
                for tail in tails {
                    check(&[&word[..cut].to_ascii_lowercase(), tail].concat());
                }
            }
        }
    }

    #[test]
    fn unicode_uppercase_matches_ascii_keywords_and_phrases() {
        assert_eq!(lookup_word("unıon".as_bytes()), Some(TokenType::Union));
        assert_eq!(lookup_word("ſelect".as_bytes()), Some(TokenType::Expression));
        assert_eq!(lookup_word("unıon all".as_bytes()), Some(TokenType::Union));
        assert_eq!(lookup_word("select ſleep".as_bytes()), None);
    }
}
