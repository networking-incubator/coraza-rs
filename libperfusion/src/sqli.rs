// Copyright (c) 2012-2016, Nick Galbreath
// Copyright (c) 2017-2024, libinjection Contributors
// Copyright 2026 Coraza Kubernetes Operator contributors.
//
// SPDX-License-Identifier: BSD-3-Clause
// See the crate's LICENSE for the complete terms.
//! SQL injection detection: tokenize, fold, and match the resulting
//! fingerprint against the known-bad list.

#![cfg_attr(
    not(test),
    expect(
        clippy::missing_docs_in_private_items,
        reason = "Private SQL parser state and helpers implement the documented SQL API."
    )
)]
mod api;
mod fold;
#[cfg_attr(
    not(feature = "internals"),
    expect(unreachable_pub, reason = "The table is reexported only for source-integrity tests.")
)]
pub(crate) mod keyword_table;
mod keywords;
pub(crate) mod lexer;
pub(crate) mod token;

use core::{cmp::Ordering, fmt};

pub use api::{SqlState, SqlStatistics, SqlToken, SqlTokenizer};

use self::{
    keywords::{BUILTIN_SQL_LOOKUP, DefaultSqlLookup, StrictSqlLookup, cstrcasecmp},
    lexer::Lexer,
    token::{Token, TokenType},
};
pub use self::{
    keywords::{BuiltinSqlLookup, SqlLookup},
    lexer::{Dialect, Quote},
    token::TokenType as SqlTokenType,
};
use crate::bytes::{contains, find_byte, find_slice};

/// The most tokens a folded input, and so a fingerprint, can have.
pub(crate) const MAX_TOKENS: usize = 5;

/// The pattern an input was recognised by: one byte for each of its (up to
/// five) folded tokens, e.g. `s&1c` for string, logic operator, number,
/// comment.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Fingerprint {
    bytes: [u8; MAX_TOKENS],
    len: u8,
}

impl Fingerprint {
    /// Collects the token types up to the first cleared slot, where
    /// upstream's NUL-terminated fingerprint would end.
    fn from_tokens(tokens: &[Token]) -> Self {
        let mut fingerprint = Self::default();
        for token in tokens.iter().take(MAX_TOKENS) {
            if token.ty == TokenType::Null {
                break;
            }
            fingerprint.bytes[usize::from(fingerprint.len)] = token.ty.as_byte();
            fingerprint.len += 1;
        }
        fingerprint
    }

    /// The fingerprint of an input that cannot be tokenized reliably.
    fn evil() -> Self {
        let mut fingerprint = Self::default();
        fingerprint.bytes[0] = TokenType::Evil.as_byte();
        fingerprint.len = 1;
        fingerprint
    }

    /// The fingerprint as bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// The fingerprint as a string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        // Every byte is a `TokenType` discriminant, all of them ASCII.
        core::str::from_utf8(self.as_bytes()).unwrap_or_default()
    }
}

impl AsRef<[u8]> for Fingerprint {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl AsRef<str> for Fingerprint {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Fingerprint").field(&self.as_str()).finish()
    }
}

impl PartialEq<str> for Fingerprint {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for Fingerprint {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

pub(crate) struct State<'a, L = BuiltinSqlLookup> {
    input: &'a [u8],
    lexer: Lexer<'a, L>,
    /// One more slot than a fingerprint needs, since a sixth token is
    /// sometimes read to decide the type of the fifth.
    pub tokens: [Token; MAX_TOKENS + 1],
    fingerprint: Fingerprint,
    folded_len: usize,
}

impl<'a> State<'a, BuiltinSqlLookup> {
    pub(crate) fn new(input: &'a [u8], quote: Quote, dialect: Dialect) -> Self {
        Self::with_lookup(input, quote, dialect, BUILTIN_SQL_LOOKUP)
    }
}

impl<'a, L: SqlLookup> State<'a, L> {
    pub(crate) fn with_lookup(input: &'a [u8], quote: Quote, dialect: Dialect, lookup: L) -> Self {
        Self {
            input,
            lexer: Lexer::with_lookup(input, quote, dialect, lookup),
            tokens: [Token::default(); MAX_TOKENS + 1],
            fingerprint: Fingerprint::default(),
            folded_len: 0,
        }
    }

    /// Resets this parser while retaining its input, context, and lookup.
    pub(crate) fn reset(&mut self) {
        let quote = self.lexer.quote;
        let dialect = self.lexer.dialect;
        self.lexer.reset(quote, dialect);
        self.tokens = [Token::default(); MAX_TOKENS + 1];
        self.fingerprint = Fingerprint::default();
        self.folded_len = 0;
    }

    /// Fingerprints the input in the given context.
    pub(crate) fn fingerprint(&mut self, quote: Quote, dialect: Dialect) -> Fingerprint {
        let tlen = self.fold_in_context(quote, dialect);

        // PHP's backquote "comment": a trailing, empty, unclosed backtick
        // bareword is turned into a comment.
        if tlen > 2 {
            let last = &mut self.tokens[tlen - 1];
            if last.ty == TokenType::Bareword
                && last.str_open == Some(b'`')
                && last.len == 0
                && last.str_close.is_none()
            {
                last.ty = TokenType::Comment;
            }
        }

        // An 'X' anywhere means the input could not be tokenized reliably
        // (nested comments and the like): the whole pattern becomes "X".
        // Folding can hand back a sixth token in that case, so this looks at
        // the tokens rather than at the five a fingerprint holds.
        let tokens = &self.tokens[..tlen];
        self.fingerprint = if tokens.iter().any(|token| token.ty == TokenType::Evil) {
            self.tokens[0].mark_evil();
            self.tokens[1].ty = TokenType::Null;
            Fingerprint::evil()
        } else {
            Fingerprint::from_tokens(tokens)
        };

        self.fingerprint
    }

    /// Whether the fingerprint is on the list of known `SQLi` patterns.
    fn blacklist(&self) -> bool {
        let fingerprint = self.fingerprint.as_bytes();
        if fingerprint.is_empty() {
            return false;
        }

        self.lexer.lookup.is_fingerprint(fingerprint)
    }

    /// The whole end-of-line comment that `token` starts.
    ///
    /// A token keeps at most `TOKEN_SIZE - 1` bytes, so its value is not the
    /// whole of a longer comment: the comment is read from the input, up to
    /// its line break.
    fn eol_comment(&self, token: &Token) -> &[u8] {
        let rest = self.input.get(token.pos..).unwrap_or_default();
        rest.get(..find_byte(rest, 0, b'\n').unwrap_or(rest.len()))
            .unwrap_or_default()
    }

    /// Second-guesses a blacklisted fingerprint to cut false positives.
    /// Returns `true` if the input is still considered `SQLi`.
    fn not_whitelist(&self) -> bool {
        let fingerprint = self.fingerprint.as_bytes();
        let tokens = &self.tokens;
        let stats = &self.lexer.stats;

        // SQL Server's audit log skips anything mentioning 'sp_password',
        // which makes it a known companion of SQLi in a trailing comment.
        if matches!(fingerprint.len(), 2 | 3)
            && fingerprint.last() == Some(&TokenType::Comment.as_byte())
            && find_slice(self.input, b"sp_password").is_some()
        {
            return true;
        }

        match fingerprint.len() {
            // Very small patterns are hard to tell from normal input.
            2 => {
                if fingerprint[1] == TokenType::Union.as_byte() {
                    // "1 union" alone has plenty of innocent readings; with
                    // folding or comments involved it does not.
                    return stats.tokens != 2;
                }

                // A '#' comment. Upstream suppresses these outright because a
                // bare '#' in free text was a common false positive, but '#'
                // is MySQL's end-of-line comment and the standard terminator
                // in authentication-bypass payloads. Narrow the suppression
                // the same way the '-' case below is narrowed: it is only
                // SQLi when it closes an unterminated string and ends the
                // input ("admin'#"), not when it merely appears in text.
                // `str_open` is None when the string was opened by the
                // surrounding query rather than by the input, which is what
                // separates an injection that closes it ("admin'#") from a
                // self-contained literal followed by a comment ("'abc' #x").
                //
                // The comment is the last of two tokens, so only bytes the
                // lexer skips as white space can follow its line break: it
                // ends the input, whatever its length, and with or without
                // the line break an application may trim.
                if tokens[1].byte(0) == b'#' {
                    return tokens[0].ty == TokenType::String && tokens[0].str_open.is_none();
                }

                // For "nc", only a "/*" comment counts: trailing "--" and
                // "#" comments are not SQLi.
                if tokens[0].ty == TokenType::Bareword
                    && tokens[1].ty == TokenType::Comment
                    && tokens[1].byte(0) != b'/'
                {
                    return false;
                }

                if tokens[0].ty == TokenType::Number && tokens[1].ty == TokenType::Comment {
                    // "1c" ending in a "/*" comment is SQLi.
                    if tokens[1].byte(0) == b'/' {
                        return true;
                    }

                    // Base64-looking values such as "1234-ABCDEFEhfhihwuefi--"
                    // also come out as "1c", so make sure the "1" really is
                    // a plain number followed by the comment. This has to
                    // look at the input: folding may have merged tokens.
                    if stats.tokens > 2 {
                        // Folding went on: highly likely SQLi.
                        return true;
                    }

                    // The byte after the number. Upstream indexes with the
                    // token's length instead of its end, which is wrong when
                    // whitespace comes first ("\t1--"): this adds the offset.
                    // It does compare a `char` that is signed on its
                    // reference platform, so bytes above 127 count as
                    // whitespace.
                    let after = tokens[0].pos + tokens[0].len;
                    return match self.input.get(after) {
                        Some(&ch) if ch.cast_signed() <= 32 => true,
                        Some(b'/') => self.input.get(after + 1) == Some(&b'*'),
                        Some(b'-') => self.input.get(after + 1) == Some(&b'-'),
                        _ => false,
                    };
                }

                // Many people put "--" in plain text, so upstream flags only
                // a bare "--" that ends the input: "admin'--" but not
                // "admin'-- ". MySQL requires white space or a control
                // character after "--" for it to open a comment, so "-- " is
                // the more canonical terminator and suppressing it inverts
                // the whitelist relative to exploitability. Keep the
                // suppression for prose, but let the comment through when
                // its body is entirely white space, or when it follows a
                // string the input closed without opening and white space or
                // a control byte follows the "--" ("admin'-- -"), as the '#'
                // case above does. Without that byte it is how a flag is
                // quoted in text ("'--force' option"), so "admin'--x", a
                // comment outside MySQL, stays suppressed as it is upstream.
                // The MySQL lexer accepts DEL directly and the other
                // non-whitespace controls on the fallback pass.
                if tokens[1].len > 2 && tokens[1].byte(0) == b'-' {
                    let body = self.eol_comment(&tokens[1]).get(2..).unwrap_or_default();
                    let closes_string = tokens[0].ty == TokenType::String && tokens[0].str_open.is_none();
                    let opens = |byte: u8| lexer::is_white(byte) || byte.is_ascii_control();
                    let spaced = body.first().copied().is_some_and(opens);
                    let blank = body.iter().all(|&byte| self.lexer.is_blank(byte));
                    if !((closes_string && spaced) || blank) {
                        return false;
                    }
                }
            },
            3 => {
                if matches!(fingerprint, b"sos" | b"s&s") {
                    // "...foo' + 'bar...": no opening quote, no closing
                    // quote, and the same quote in between. Anything else
                    // of this shape is not SQLi.
                    return tokens[0].str_open.is_none()
                        && tokens[2].str_close.is_none()
                        && tokens[0].str_close == tokens[2].str_open;
                } else if matches!(fingerprint, b"s&n" | b"n&1") {
                    // "sexy and 17" is not SQLi, "sexy and 17<18" is. A number on
                    // the left is not prose: `1 or 1` and `0 or 'a'` broaden a
                    // numeric `WHERE`, so `1&1`, `1&v` and `1&s` are not spared.
                    if stats.tokens == 3 {
                        return false;
                    }
                } else if tokens[1].ty == TokenType::Keyword {
                    // Unless it is "INTO OUTFILE" or "INTO DUMPFILE" (MySQL),
                    // treat it as safe.
                    let keyword = tokens[1].value();
                    if keyword.len() < 5 || cstrcasecmp(b"INTO", &keyword[..4]) != Ordering::Equal {
                        return false;
                    }
                }
            },
            _ => {},
        }

        true
    }

    /// Fingerprints the input in the given context, returning the
    /// fingerprint if it is `SQLi` there.
    fn check(&mut self, quote: Quote, dialect: Dialect) -> Option<Fingerprint> {
        let fingerprint = self.fingerprint(quote, dialect);
        self.check_fingerprint().then_some(fingerprint)
    }

    /// Whether the fingerprint last taken is `SQLi`: a known pattern that the
    /// false-positive checks let through.
    pub(crate) fn check_fingerprint(&self) -> bool {
        self.blacklist() && self.not_whitelist()
    }

    pub(crate) fn folded_tokens(&self) -> &[Token] {
        &self.tokens[..self.folded_len]
    }

    pub(crate) fn fold_in_context(&mut self, quote: Quote, dialect: Dialect) -> usize {
        self.lexer.reset(quote, dialect);
        self.tokens = [Token::default(); MAX_TOKENS + 1];
        self.fingerprint = Fingerprint::default();
        self.folded_len = self.fold();
        self.folded_len
    }

    pub(crate) fn stats(&self) -> lexer::Stats {
        self.lexer.stats
    }

    /// Whether the last pass met syntax that `MySQL` reads differently.
    fn reparse_as_mysql(&self) -> bool {
        let stats = &self.lexer.stats;
        stats.comment_ddx != 0 || stats.comment_hash != 0
    }

    /// [`check`](Self::check), then once more as `MySQL` if that could differ.
    /// Returns the fingerprint and the dialect it was found in.
    fn check_ansi_then_mysql_dialect(&mut self, quote: Quote) -> Option<(Fingerprint, Dialect)> {
        if let Some(fingerprint) = self.check(quote, Dialect::Ansi) {
            return Some((fingerprint, Dialect::Ansi));
        }
        if self.reparse_as_mysql() {
            return self.check(quote, Dialect::Mysql).map(|fp| (fp, Dialect::Mysql));
        }
        None
    }
}

pub(crate) fn detect(input: &[u8]) -> Option<Fingerprint> {
    detect_with_dialect(input).map(|(fp, _)| fp)
}

pub(crate) fn detect_with_dialect(input: &[u8]) -> Option<(Fingerprint, Dialect)> {
    if input.is_empty() {
        return None;
    }
    let mut state = State::new(input, Quote::None, Dialect::Ansi);
    detect_state(&mut state)
}

/// Try the upstream-compatible lookup first, then the strict dialect table on
/// a miss when the default pass saw one of its identifiers. In both passes
/// ATTACH, COPY, DETACH and VACUUM are barewords, except directly after a `;`
/// (see `SqlLookup::is_statement_after_semicolon`); they never cause the retry.
///
/// An input that still misses and holds a control byte that upstream reads on
/// through inside a word (see [`lexer::has_unread_control_byte`]) is read once
/// more, the same two ways, with the lexer's `control_bytes_end_words` set, so
/// `1<0x01>or<0x01>1=1` reads as `1 or 1=1`. One that misses again and holds a
/// backtick is read a third time with `control_bytes_blank_in_backticks` set
/// too, so `` `if<0x01>exists` `` is the function `IF EXISTS`. It comes last to
/// keep the second's hits: `` 1<0x01>or<0x01>`if<0x01>exists` `` is `1&n`
/// there, and the function would give `1&f`, which is not listed. These
/// readings scan the same bytes again, without a copy, and only after a miss,
/// so they can turn a miss into a hit but never a hit into a miss.
pub(crate) fn detect_with_strict_fallback(input: &[u8]) -> Option<Fingerprint> {
    if input.is_empty() {
        return None;
    }

    if let Some(fingerprint) = detect_default_then_strict(input, false, false) {
        return Some(fingerprint);
    }
    if !lexer::has_unread_control_byte(input) {
        return None;
    }
    if let Some(fingerprint) = detect_default_then_strict(input, true, false) {
        return Some(fingerprint);
    }
    if !contains(input, b'`') {
        return None;
    }
    detect_default_then_strict(input, true, true)
}

/// The default lookup, then the strict one if the default pass missed and saw
/// a strict-only identifier, each with the lexer's `control_bytes_end_words`
/// and `control_bytes_blank_in_backticks` set as given.
fn detect_default_then_strict(input: &[u8], end_words: bool, blank_in_backticks: bool) -> Option<Fingerprint> {
    let saw_strict_word = core::cell::Cell::new(false);
    let lookup = DefaultSqlLookup {
        saw_strict_word: &saw_strict_word,
    };
    let mut state = State::with_lookup(input, Quote::None, Dialect::Ansi, lookup);
    state.lexer.control_bytes_end_words = end_words;
    state.lexer.control_bytes_blank_in_backticks = blank_in_backticks;
    if let Some((fingerprint, _)) = detect_state(&mut state) {
        return Some(fingerprint);
    }
    if !saw_strict_word.get() {
        return None;
    }

    let mut state = State::with_lookup(input, Quote::None, Dialect::Ansi, StrictSqlLookup);
    state.lexer.control_bytes_end_words = end_words;
    state.lexer.control_bytes_blank_in_backticks = blank_in_backticks;
    detect_state(&mut state).map(|(fingerprint, _)| fingerprint)
}

pub(crate) fn detect_state<L: SqlLookup>(state: &mut State<'_, L>) -> Option<(Fingerprint, Dialect)> {
    let input = state.input;
    if input.is_empty() {
        return None;
    }

    // The input as-is.
    if let Some(result) = state.check_ansi_then_mysql_dialect(Quote::None) {
        return Some(result);
    }

    // If the input has a single quote, test it as if it sat inside a
    // single-quoted string: "1' = 1" is read as "'1' = 1".
    if contains(input, b'\'')
        && let Some(result) = state.check_ansi_then_mysql_dialect(Quote::Single)
    {
        return Some(result);
    }

    // The same with a double quote, which only MySQL uses for strings.
    if contains(input, b'"') {
        return state
            .check(Quote::Double, Dialect::Mysql)
            .map(|fp| (fp, Dialect::Mysql));
    }

    None
}

#[cfg(test)]
mod tests {
    use super::{detect_default_then_strict, detect_with_strict_fallback, lexer};

    /// What the generated inputs are made of: SQL words, operators, quotes,
    /// comments, brackets, halves of backtick phrases and literals whose
    /// reading depends on the byte after them.
    const FRAGMENTS: [&[u8]; 39] = [
        b"1",
        b"0",
        b"'",
        b"\"",
        b"or",
        b"OR",
        b"and",
        b"union",
        b"select",
        b"from",
        b"where",
        b"@@version",
        b"@x",
        b"--",
        b"-",
        b"#",
        b"/*",
        b"*/",
        b"=",
        b"(",
        b")",
        b",",
        b";",
        b"drop",
        b"table",
        b"1.5f",
        b"0x1f",
        b"admin",
        b"JSON_EXTRACT",
        b"copy",
        b"sleep",
        b"$1",
        b"[",
        b"]",
        b"`",
        b"`if",
        b"exists`(1)",
        b"`procedure",
        b"analyse`(1)",
    ];

    /// What goes after a fragment: nothing, white space, the control bytes
    /// that the second reading treats as blanks, and bytes it leaves alone.
    const SEPARATORS: [&[u8]; 10] = [
        b"",
        b" ",
        b"\x01",
        b"\x08",
        b"\x0e",
        b"\x1f",
        b"\x01\x1f",
        b"\t",
        b"\x7f",
        b"\0",
    ];

    /// A xorshift generator, so that every run checks the same inputs.
    struct Random(u64);

    impl Random {
        /// A number below `bound`, which is at most 256.
        fn below(&mut self, bound: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            usize::from(self.0.to_be_bytes()[0]) % bound
        }
    }

    /// `input` with the bytes of [`lexer::has_unread_control_byte`] replaced
    /// by spaces: how `@detectSQLi` read a missed value again before the
    /// lexer could.
    fn spaced(input: &[u8]) -> Vec<u8> {
        input
            .iter()
            .map(|&byte| {
                if lexer::has_unread_control_byte(&[byte]) {
                    b' '
                } else {
                    byte
                }
            })
            .collect()
    }

    #[test]
    fn control_byte_reading_matches_the_input_with_spaces() {
        let mut random = Random(0x9E37_79B9_7F4A_7C15);
        // How many inputs only the second reading, and only the third, flag.
        let mut gained = [0_usize; 2];
        for _ in 0..10_000 {
            let mut input = Vec::new();
            for _ in 0..=random.below(6) {
                input.extend_from_slice(FRAGMENTS[random.below(FRAGMENTS.len())]);
                input.extend_from_slice(SEPARATORS[random.below(SEPARATORS.len())]);
            }

            // The same verdict and fingerprint as the copy with spaces, the
            // strict lookup included, once backtick identifiers read the
            // control bytes as blanks too.
            let expected = detect_default_then_strict(&spaced(&input), false, false);
            assert_eq!(
                detect_default_then_strict(&input, true, true),
                expected,
                "{}",
                input.escape_ascii()
            );

            // The public function reads it so only after misses, so a hit
            // stays the hit, and its fingerprint, of an earlier reading.
            let first = detect_default_then_strict(&input, false, false);
            let second = detect_default_then_strict(&input, true, false);
            assert_eq!(
                detect_with_strict_fallback(&input),
                first.or(second).or(expected),
                "{}",
                input.escape_ascii()
            );
            gained[0] += usize::from(first.is_none() && second.is_some());
            gained[1] += usize::from(first.or(second).is_none() && expected.is_some());
        }
        assert!(
            gained.iter().all(|&count| count > 0),
            "no generated input needed a later reading: {gained:?}"
        );
    }
}
