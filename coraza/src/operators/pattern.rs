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

//! Pattern operators: `@rx`, `@pm` (inline, file and dataset), `@within` and `@strmatch`.

use std::{mem::size_of, ops::Range, path::Path};

use aho_corasick::{AhoCorasick, MatchKind};

use super::{Datasets, Macro, MacroError, Operator, Outputs, simple::contains_bytes};
use crate::{
    rule_data::{FileSystem, RuleData},
    transaction::Transaction,
    transformations::RegexText,
    utils::{lowercase::push_lowercase_like_go, lowercase_like_go, strings::x2c},
};

/// Regular expression operator: dot-all, and multi-line unless the rule negates it.
#[derive(Debug, Clone)]
pub struct Rx {
    /// Compiled pattern.
    regex: CompiledRx,
    /// See [`Rx::miss_covers_lines`].
    miss_covers_lines: bool,
}

impl Rx {
    /// Whether a line matches on its own only if the text it is in matches.
    pub(super) fn miss_covers_lines(&self) -> bool {
        self.miss_covers_lines
    }
}

/// Whether a multi-line `pattern` reads the ends of a line as those of a text: `^`, `$` and `\b` do, but not `\A` and
/// `\z`, nor `^` and `$` once `m` is turned off. A pattern that only looks so is refused too.
fn reads_lines_as_texts(pattern: &str) -> bool {
    !pattern.contains(r"\A")
        && !pattern.contains(r"\z")
        && pattern.split('?').skip(1).all(|rest| {
            let end = rest.find(|c: char| !c.is_ascii_alphabetic() && c != '-');
            let flags = rest.get(..end.unwrap_or(rest.len())).unwrap_or_default();
            !(flags.contains('-') && flags.contains('m'))
        })
}

/// A compiled pattern that matches either Unicode text or raw bytes.
#[derive(Debug, Clone)]
enum CompiledRx {
    /// A Unicode regular expression over Go-decoded text.
    Text(regex::Regex),
    /// A byte regular expression for patterns that spell invalid UTF-8 bytes.
    Bytes(regex::bytes::Regex),
}

impl CompiledRx {
    /// Compile a pattern with dot-all, and with multi-line `^` and `$` when `multiline` is set.
    ///
    /// Both paths take the same flags. Go compiles text as `(?sm)` and a byte pattern raw.
    fn new(pattern: &str, multiline: bool) -> Result<Self, regex::Error> {
        if spells_non_utf8_bytes(pattern) {
            // Byte-path Latin-1 folding under `(?i)` is not implemented.
            let pattern = unbrace_byte_escapes(&ascii_perl_classes(pattern));
            regex::bytes::RegexBuilder::new(&pattern)
                .unicode(false)
                .dot_matches_new_line(true)
                .multi_line(multiline)
                .build()
                .map(Self::Bytes)
        } else {
            let pattern = ascii_perl_classes(pattern);
            let flags = if multiline { "(?sm)" } else { "(?s)" };
            regex::Regex::new(&format!("{flags}{pattern}")).map(Self::Text)
        }
    }

    /// Check whether the pattern matches the supplied bytes.
    fn is_match(&self, input: &[u8]) -> bool {
        match self {
            Self::Text(regex) => regex.is_match(RegexText::for_match(input).as_str()),
            Self::Bytes(regex) => regex.is_match(input),
        }
    }

    /// Return the match and all capture groups as bytes.
    fn captures(&self, input: &[u8]) -> Option<Vec<Option<Vec<u8>>>> {
        match self {
            Self::Text(regex) => {
                let text = RegexText::new(input);
                regex.captures(text.as_str()).map(|captures| {
                    captures
                        .iter()
                        .map(|group| {
                            group.map(|group| {
                                let range = text.original_range(group.start(), group.end());
                                input.get(range).unwrap_or_default().to_vec()
                            })
                        })
                        .collect()
                })
            },
            Self::Bytes(regex) => regex.captures(input).map(|captures| {
                captures
                    .iter()
                    .map(|group| group.map(|group| group.as_bytes().to_vec()))
                    .collect()
            }),
        }
    }
}

/// Rewrite Go's ASCII-only Perl classes as Unicode-disabled inline groups.
///
/// Go defines `\b`, `\B`, `\w`, `\W`, `\d`, `\D`, `\s` and `\S` in terms of
/// ASCII. Escaped literals such as `\\w` and `\b` inside a character class
/// (a backspace there) are left alone.
pub(crate) fn ascii_perl_classes(pattern: &str) -> std::borrow::Cow<'_, str> {
    let mut result = String::with_capacity(pattern.len());
    let mut changed = false;
    let mut offset = 0;

    while let Some(rest) = pattern.get(offset..) {
        let Some(character) = rest.chars().next() else {
            break;
        };
        let length = character.len_utf8();

        if character == '['
            && let Some(end) = class_end(pattern, offset)
        {
            let class = pattern.get(offset..end).unwrap_or_default();
            if let Some(rewritten) = rewrite_class(class) {
                result.push_str(&rewritten);
                changed = true;
            } else {
                result.push_str(class);
            }
            offset = end;
            continue;
        }

        if character == '\\' {
            if let Some(escaped) = rest.get(length..).and_then(|tail| tail.chars().next()) {
                let escaped_length = escaped.len_utf8();
                match escaped {
                    '<' => result.push_str(r"\x3c"),
                    '>' => result.push_str(r"\x3e"),
                    'b' | 'B' => {
                        result.push_str("(?-u:\\");
                        result.push(escaped);
                        result.push(')');
                    },
                    // A class, not `(?-u:\w)`: under `(?i)` Go folds the ASCII
                    // word class to `ſ` and Kelvin sign, as the class does.
                    'w' => result.push_str("[0-9A-Za-z_]"),
                    'W' => result.push_str("[^0-9A-Za-z_]"),
                    'd' => result.push_str("[0-9]"),
                    'D' => result.push_str("[^0-9]"),
                    // Rust's ASCII `\s` includes vertical tab; Go's does not. `(?x)` ignores a plain space.
                    's' => result.push_str(r"[\t\n\x0c\r\x20]"),
                    'S' => result.push_str(r"[^\t\n\x0c\r\x20]"),
                    _ => {
                        result.push('\\');
                        result.push(escaped);
                    },
                }
                changed |= matches!(escaped, '<' | '>' | 'b' | 'B' | 'w' | 'W' | 'd' | 'D' | 's' | 'S');
                offset += length + escaped_length;
                continue;
            }
            result.push('\\');
            offset += length;
            continue;
        }

        result.push(character);
        offset += length;
    }

    if changed {
        std::borrow::Cow::Owned(result)
    } else {
        std::borrow::Cow::Borrowed(pattern)
    }
}

/// The byte offset just past a `[:name:]` POSIX class, or `None` if it is not one.
fn posix_class_end(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'[') || bytes.get(start + 1) != Some(&b':') {
        return None;
    }
    let mut offset = start + 2;
    while offset + 1 < bytes.len() {
        if bytes.get(offset) == Some(&b':') && bytes.get(offset + 1) == Some(&b']') {
            return Some(offset + 2);
        }
        offset += 1;
    }
    None
}

/// The byte offset just past the character class starting at `start`.
fn class_end(pattern: &str, start: usize) -> Option<usize> {
    let bytes = pattern.as_bytes();
    let mut offset = start.checked_add(1)?;
    if bytes.get(offset) == Some(&b'^') {
        offset += 1;
    }
    let mut first = true;
    while let Some(&byte) = bytes.get(offset) {
        match byte {
            b'\\' => {
                offset = offset.saturating_add(2);
                first = false;
            },
            b'[' if bytes.get(offset + 1) == Some(&b':') => {
                // Only `[:name:]` is a POSIX class; `[.` and `[=` are literal
                // brackets in Go. An unterminated `[:` stays a literal `[` so a
                // later `]` still closes the class.
                if let Some(end) = posix_class_end(bytes, offset) {
                    offset = end;
                } else {
                    offset += 1;
                }
                first = false;
            },
            b']' if first => {
                offset += 1;
                first = false;
            },
            b']' => return Some(offset + 1),
            _ => {
                offset += 1;
                first = false;
            },
        }
    }
    None
}

/// Rewrite one character class containing a Perl class or Rust-only class syntax.
///
/// Rust's regex supports class nesting, so `[\s\S]` becomes
/// `[[\t\n\x0c\r\x20][^\t\n\x0c\r\x20]]`, which is exhaustive, and `[^\W]` becomes
/// `[^[^0-9A-Za-z_]]`, the ASCII word class. Rust's class-set operators and nested
/// `[` syntax are escaped so Go's literal reading survives. This preserves Go's
/// positive and negative semantics without lookaround (which the regex crate does
/// not support).
fn rewrite_class(class: &str) -> Option<String> {
    let inner = class.strip_prefix('[')?.strip_suffix(']')?;
    // Go treats `--` as a range/literal run while Rust reads it as class
    // difference. Leave those classes alone rather than guess; ordinary ranges
    // and the exhaustive `[\s\S]`/`[\w\W]` forms are handled below.
    //
    // shortcut: a class containing `--` keeps its pre-existing Rust parsing;
    // a full Go class parser is needed before rewriting hyphen runs.
    if inner.contains("--") {
        return None;
    }
    let mut rewritten = String::with_capacity(class.len());
    rewritten.push('[');
    let mut offset = 0;
    if inner.as_bytes().first() == Some(&b'^') {
        rewritten.push('^');
        offset = 1;
    }
    let mut changed = false;

    while let Some(&byte) = inner.as_bytes().get(offset) {
        if byte == b'\\' {
            let Some(escaped) = inner.get(offset + 1..).and_then(|tail| tail.chars().next()) else {
                rewritten.push('\\');
                offset += 1;
                continue;
            };
            let replacement = match escaped {
                '<' => Some(r"\x3c"),
                '>' => Some(r"\x3e"),
                'w' => Some("[0-9A-Za-z_]"),
                'W' => Some("[^0-9A-Za-z_]"),
                'd' => Some("[0-9]"),
                'D' => Some("[^0-9]"),
                's' => Some(r"[\t\n\x0c\r\x20]"),
                'S' => Some(r"[^\t\n\x0c\r\x20]"),
                _ => None,
            };
            if let Some(replacement) = replacement {
                rewritten.push_str(replacement);
                changed = true;
            } else {
                rewritten.push('\\');
                rewritten.push(escaped);
            }
            offset += 1 + escaped.len_utf8();
            continue;
        }

        // Rust treats `&&`, `--` and `~~` as class-set operators; Go treats
        // those bytes literally. A raw `[` starts a nested class in Rust, and
        // `]`/`^` are only literal in specific class positions. Escape them so
        // the nested-class wrapper does not change the original set.
        if byte == b'['
            && let Some(end) = posix_class_end(inner.as_bytes(), offset)
        {
            rewritten.push_str(inner.get(offset..end).unwrap_or_default());
            offset = end;
            continue;
        }
        match byte {
            b'&' => {
                rewritten.push_str(r"\x26");
                changed = true;
            },
            b'~' => {
                rewritten.push_str(r"\x7e");
                changed = true;
            },
            b'[' => {
                rewritten.push_str(r"\x5b");
                changed = true;
            },
            b']' => {
                rewritten.push_str(r"\x5d");
                changed = true;
            },
            // After only white space, `^` negates the class under `(?x)` and is literal without the flag.
            b'^' if rewritten.trim_end() != "[" => {
                rewritten.push_str(r"\x5e");
                changed = true;
            },
            _ => {
                let length = inner
                    .get(offset..)
                    .and_then(|tail| tail.chars().next())
                    .map_or(1, char::len_utf8);
                rewritten.push_str(inner.get(offset..offset.saturating_add(length)).unwrap_or_default());
                offset += length;
                continue;
            },
        }
        offset += 1;
    }

    rewritten.push(']');
    changed.then_some(rewritten)
}

/// Whether escaped bytes in `pattern` form invalid UTF-8.
fn spells_non_utf8_bytes(pattern: &str) -> bool {
    let bytes = pattern.as_bytes();
    let mut spelled = Vec::with_capacity(bytes.len());
    let mut offset = 0;
    while let Some(rest) = bytes.get(offset..) {
        if rest.is_empty() {
            break;
        }
        if let Some((byte, length)) = byte_escape(rest) {
            spelled.push(byte);
            offset += length;
        } else {
            let Some(byte) = rest.first().copied() else {
                break;
            };
            spelled.push(byte);
            offset += 1;
            if byte == b'\\'
                && let Some(escaped) = rest.get(1).copied()
            {
                spelled.push(escaped);
                offset += 1;
            }
        }
    }
    std::str::from_utf8(&spelled).is_err()
}

/// Convert braced byte escapes to the syntax accepted by the byte regex engine.
fn unbrace_byte_escapes(pattern: &str) -> String {
    let mut result = String::with_capacity(pattern.len());
    let mut rest = pattern;
    while !rest.is_empty() {
        if let Some((byte, length)) = byte_escape(rest.as_bytes()) {
            result.push_str("\\x");
            result.push(hex_digit(byte >> 4));
            result.push(hex_digit(byte & 0x0F));
            let Some(tail) = rest.get(length..) else {
                result.push_str(rest);
                break;
            };
            rest = tail;
            continue;
        }

        let Some(character) = rest.chars().next() else {
            break;
        };
        let escaped_length = if character == '\\' {
            rest.get(1..)
                .and_then(|tail| tail.chars().next())
                .map_or(0, char::len_utf8)
        } else {
            0
        };
        let length = character.len_utf8() + escaped_length;
        let Some(segment) = rest.get(..length) else {
            result.push_str(rest);
            break;
        };
        result.push_str(segment);
        let Some(tail) = rest.get(length..) else {
            break;
        };
        rest = tail;
    }
    result
}

/// Convert one hexadecimal nibble to a lowercase ASCII digit.
fn hex_digit(nibble: u8) -> char {
    if nibble < 10 {
        char::from(b'0' + nibble)
    } else {
        char::from(b'a' + nibble - 10)
    }
}

/// Decode an ASCII `\\xHH` or `\\x{HH}` escape at the start of `pattern`.
fn byte_escape(pattern: &[u8]) -> Option<(u8, usize)> {
    let decode = |digits: &[u8]| digits.iter().all(u8::is_ascii_hexdigit).then(|| x2c(digits))?;
    match pattern {
        [b'\\', b'x', b'{', high, low, b'}', ..] => Some((decode(&[*high, *low])?, 6)),
        [b'\\', b'x', b'{', digit, b'}', ..] => Some((decode(&[b'0', *digit])?, 5)),
        [b'\\', b'x', high, low, ..] => Some((decode(&[*high, *low])?, 4)),
        _ => None,
    }
}

impl Operator for Rx {
    fn evaluate(&self, _tx: &Transaction, input: &[u8], out: &mut Outputs) -> bool {
        // Most values miss, and a match-only search allocates nothing, so the capturing search runs
        // only on a hit. Both read the same decoded text, so they agree.
        if !self.regex.is_match(input) {
            return false;
        }
        if !out.wants_captures() {
            return true;
        }
        let Some(groups) = self.regex.captures(input) else {
            return false;
        };
        for (index, group) in groups.iter().take(10).enumerate() {
            out.capture(index, group.as_deref().unwrap_or(&[]));
        }
        true
    }
}

/// Create a regular expression operator.
///
/// The pattern is compiled verbatim when the rule loads, as Go's `newRX` does;
/// `%{...}` is not expanded. `.` matches a newline, and `^` and `$` also match at
/// each line, so an anchored pattern matches when one line of the value does.
///
/// # Errors
///
/// Returns an error for an invalid regular expression.
pub fn rx(pattern: &str) -> Result<Rx, Box<dyn std::error::Error>> {
    Ok(Rx {
        regex: CompiledRx::new(pattern, true)?,
        miss_covers_lines: reads_lines_as_texts(pattern),
    })
}

/// Create the regular expression operator of a negated rule (`!@rx`).
///
/// Unlike [`rx`], `^` and `$` anchor the whole value: a negated anchored pattern is an
/// allow-list, and one matching line must not satisfy it. Without the multi-line flag a
/// pattern only matches less, so the negated rule only fires more.
pub(crate) fn rx_for_negated_rule(pattern: &str) -> Result<Rx, Box<dyn std::error::Error>> {
    Ok(Rx {
        regex: CompiledRx::new(pattern, false)?,
        miss_covers_lines: false,
    })
}

/// Case-insensitive matching for any of the space-separated phrases.
#[derive(Debug, Clone)]
pub struct Pm {
    /// Phrases with transaction variable references parsed.
    macro_param: Macro,
    /// Matcher compiled once when the parameter has no variable references.
    cached_matcher: Option<AhoCorasick>,
    /// Dynamic parameters are compiled when first seen on a transaction.
    dynamic: bool,
    /// Shortest phrase length in bytes; zero when an empty phrase is present.
    min_pattern_len: usize,
}

/// The last macro-expanded phrase set evaluated by one transaction.
///
/// A request can choose these phrases, and `aho_corasick` builds every kind of its automaton in quadratic time for some
/// lists, distinct and sorted ones too: the phrases `~0 ~1 ... ~00 ~01 ...` all begin with `~`, which is not one of
/// them. This Aho-Corasick automaton takes linear time for every list, once the phrases are sorted.
#[derive(Debug)]
pub(crate) struct DynamicPmMatcher {
    /// The [`phrase_forms`] of the macro expansion this matcher represents, with ASCII letters lower-cased.
    patterns: String,
    /// The distinct beginnings of the phrases, the shorter ones first.
    states: Vec<PhraseState>,
    /// The state that each byte leads to from state 0, where most of an input is read.
    starts: Vec<u32>,
    /// Shortest phrase size used to skip impossible inputs.
    min_pattern_len: usize,
}

/// The beginning of a phrase, as a state of [`DynamicPmMatcher`]; state 0 is the empty one.
#[derive(Debug, Default)]
struct PhraseState {
    /// Last byte.
    byte: u8,
    /// First of the states that are longer by one byte: in byte order, up to the `children` of the next state.
    children: u32,
    /// The longest other state that this one ends with, or [`NO_STATE`] when that would lose a phrase already found.
    fallback: u32,
    /// Length of the phrase to report in this state.
    phrase_len: Option<u32>,
}

/// The index of no state: the search ends. The highest body limit leaves the real ones far below it.
const NO_STATE: u32 = u32::MAX;

impl DynamicPmMatcher {
    /// Build a matcher for the lower-cased [`phrase_forms`] of one macro expansion.
    pub(crate) fn new(patterns: String) -> Self {
        let (states, starts) = phrase_states(&patterns);
        Self {
            states,
            starts,
            min_pattern_len: shortest_phrase(&patterns),
            patterns,
        }
    }

    /// Estimate bytes retained by this transaction's cached matcher.
    pub(crate) fn retained_memory_bytes(&self) -> usize {
        size_of::<Self>()
            .saturating_add(self.patterns.capacity())
            .saturating_add(self.states.capacity().saturating_mul(size_of::<PhraseState>()))
            .saturating_add(self.starts.capacity().saturating_mul(size_of::<u32>()))
    }

    /// Include the temporary phrase-reference vector used while compiling.
    pub(crate) fn estimated_memory_bytes(&self) -> usize {
        let phrase_descriptors = self
            .patterns
            .split(' ')
            .count()
            .saturating_mul(size_of::<&str>())
            .saturating_mul(2);
        self.retained_memory_bytes().saturating_add(phrase_descriptors)
    }

    /// Evaluate the compiled phrases, preserving the empty-pattern and capture behavior.
    pub(crate) fn evaluate(&self, input: &[u8], out: &mut Outputs) -> bool {
        if !out.wants_captures() {
            return self.find(input).is_some();
        }
        capture_phrases(input, out, |rest| self.find(rest))
    }

    /// The leftmost phrase in `input`, and the longest of those that start there.
    ///
    /// With an empty phrase in the list, the match may be a later one, exactly as in the matcher of a static `@pm`.
    fn find(&self, input: &[u8]) -> Option<Range<usize>> {
        let mut found = (self.min_pattern_len == 0).then_some(0..0);
        let mut index = 0;
        for (position, byte) in input.iter().enumerate() {
            index = next_state(&self.states, &self.starts, index, byte.to_ascii_lowercase());
            if index == 0 && found.is_some() {
                break;
            }
            let Some(state) = self.states.get(index) else { break };
            let end = position + 1;
            if let Some(len) = state.phrase_len {
                found = Some(end - len as usize..end);
            }
        }
        found
    }

    /// Whether this cache entry represents the requested expansion.
    pub(crate) fn matches_patterns(&self, patterns: &str) -> bool {
        self.patterns == patterns
    }
}

impl Pm {
    /// Not for phrases from a macro: the transaction keeps the matcher built for the first value that is as long as one
    /// of them, which the lines can be when no value is.
    pub(super) fn miss_covers_lines(&self) -> bool {
        !self.dynamic
    }
}

impl Operator for Pm {
    fn evaluate(&self, tx: &Transaction, input: &[u8], out: &mut Outputs) -> bool {
        if self.dynamic {
            let patterns = phrase_forms(&self.macro_param.expand_for_operator(tx));
            if input.len() < shortest_phrase(&patterns) {
                return false;
            }
            return tx.evaluate_dynamic_pm(patterns, input, out);
        }
        self.cached_matcher
            .as_ref()
            .is_some_and(|matcher| evaluate_pm_matcher(matcher, self.min_pattern_len, input, out))
    }
}

/// Create a case-insensitive phrase matcher from space-separated patterns.
///
/// # Errors
///
/// Returns an error for malformed macro syntax.
pub fn pm(patterns: &str) -> Result<Pm, MacroError> {
    let macro_param = Macro::new(patterns)?;
    let dynamic = patterns.contains("%{");
    let patterns = phrase_forms(patterns);
    let min_pattern_len = shortest_phrase(&patterns);
    let cached_matcher = if dynamic { None } else { compile_pm_matcher(&patterns) };
    Ok(Pm {
        macro_param,
        cached_matcher,
        dynamic,
        min_pattern_len,
    })
}

/// The phrases, and lower-cased too those that have other than ASCII letters to lower: `t:lowercase` and the matcher
/// fold only ASCII letters, so a phrase such as `É` is searched for in both forms.
///
/// The full mapping of a final `Σ` or of `İ` gives another text than Go's, which is searched for as well.
fn phrase_forms(patterns: &str) -> String {
    if patterns.is_ascii() {
        return patterns.to_ascii_lowercase();
    }
    let mut forms = patterns.to_owned();
    let (go, full) = (lowercase_like_go(patterns), patterns.to_lowercase());
    // Lower-casing neither adds nor removes a space, so the phrases pair up.
    for ((phrase, go), full) in patterns.split(' ').zip(go.split(' ')).zip(full.split(' ')) {
        for (lower, known) in [(go, phrase), (full, go)] {
            if !lower.eq_ignore_ascii_case(known) {
                forms.push(' ');
                forms.push_str(lower);
            }
        }
    }
    // The matcher built for the phrases is kept only while its size, spare capacity included, is within a limit.
    forms.shrink_to_fit();
    forms
}

/// Compile phrases split the way Go's `strings.Split` does, retaining empty phrases.
fn compile_pm_matcher(patterns: &str) -> Option<AhoCorasick> {
    let dict: Vec<&str> = patterns.split(' ').collect();
    AhoCorasick::builder()
        .match_kind(MatchKind::LeftmostLongest)
        .ascii_case_insensitive(true)
        .build(&dict)
        .ok()
}

/// The `states` and the `starts` of a [`DynamicPmMatcher`] for lower-cased phrases.
fn phrase_states(patterns: &str) -> (Vec<PhraseState>, Vec<u32>) {
    let mut phrases: Vec<&[u8]> = patterns.split(' ').map(str::as_bytes).collect();
    phrases.sort_unstable();
    let id = |index: usize| u32::try_from(index).unwrap_or(NO_STATE);
    let mut states = vec![PhraseState {
        phrase_len: phrases.first().filter(|phrase| phrase.is_empty()).map(|_| 0),
        ..PhraseState::default()
    }];
    let mut starts = vec![0; 256];
    // The phrases that begin with each state, and its length. A phrase is read once for each of its bytes.
    let mut groups = vec![(phrases.as_slice(), 0)];
    let mut index = 0;
    while let (Some(&(group, len)), Some(state)) = (groups.get(index), states.get_mut(index)) {
        state.children = id(groups.len());
        let parent_fallback = state.fallback as usize;
        for longer in group.chunk_by(|one, next| one.get(len) == next.get(len)) {
            let Some((phrase, &byte)) = longer.first().and_then(|phrase| Some((phrase, phrase.get(len)?))) else {
                continue;
            };
            // A phrase sorts before the longer ones that begin with it.
            let (fallback, phrase_len) = if phrase.len() == len + 1 {
                (NO_STATE, u32::try_from(len + 1).ok())
            } else if index == 0 {
                (0, None)
            } else {
                let fallback = next_state(&states, &starts, parent_fallback, byte);
                (id(fallback), states.get(fallback).and_then(|state| state.phrase_len))
            };
            if index == 0
                && let Some(start) = starts.get_mut(usize::from(byte))
            {
                *start = id(states.len());
            }
            states.push(PhraseState {
                byte,
                children: 0,
                fallback,
                phrase_len,
            });
            groups.push((longer, len + 1));
        }
        index += 1;
    }
    states.shrink_to_fit();
    (states, starts)
}

/// The state that `byte` leads to from state `index` or, when it has none, from its fallbacks.
fn next_state(states: &[PhraseState], starts: &[u32], mut index: usize, byte: u8) -> usize {
    while let Some(state) = states.get(index) {
        if index == 0 {
            return starts.get(usize::from(byte)).map_or(0, |start| *start as usize);
        }
        let first = state.children as usize;
        let end = states
            .get(index + 1)
            .map_or(states.len(), |next| next.children as usize);
        let children = states.get(first..end).unwrap_or_default();
        if let Ok(child) = children.binary_search_by_key(&byte, |child| child.byte) {
            return first + child;
        }
        index = state.fallback as usize;
    }
    NO_STATE as usize
}

/// The shortest phrase length in bytes, including empty phrases.
fn shortest_phrase(patterns: &str) -> usize {
    patterns.split(' ').map(str::len).min().unwrap_or(0)
}

/// Match phrases, and capture them when captures are enabled.
fn evaluate_pm_matcher(matcher: &AhoCorasick, min_len: usize, input: &[u8], out: &mut Outputs) -> bool {
    if input.len() < min_len {
        return false;
    }
    if !out.wants_captures() {
        return matcher.is_match(input);
    }
    capture_phrases(input, out, |rest| {
        matcher.find_iter(rest).next().map(|found| found.range())
    })
}

/// Capture up to ten phrases that `find` finds.
fn capture_phrases(input: &[u8], out: &mut Outputs, find: impl Fn(&[u8]) -> Option<Range<usize>>) -> bool {
    let mut matched = false;
    // Go restarts matching after each match's start, so overlapping phrases are captured.
    let mut offset = 0;
    for index in 0..10 {
        let Some(found) = input.get(offset..).and_then(&find) else {
            break;
        };
        let (start, end) = (offset + found.start, offset + found.end);
        out.capture(index, input.get(start..end).unwrap_or_default());
        matched = true;
        offset = start + 1;
    }
    matched
}

/// Case-insensitive phrase matching from a file, with one phrase per line.
#[derive(Debug, Clone)]
pub struct PmFromFile {
    /// Phrase matcher built from the file contents.
    phrases: Phrases,
}

/// A fixed phrase matcher shared by file and dataset operators.
#[derive(Debug, Clone)]
struct Phrases {
    /// Case-insensitive multi-pattern matcher.
    matcher: AhoCorasick,
}

impl Phrases {
    /// Build a matcher from phrases, each also lower-cased when it has other than ASCII letters to lower, as in
    /// [`phrase_forms`]. Bytes that are not UTF-8 are kept.
    ///
    /// # Errors
    ///
    /// Returns an error if the phrase set cannot be compiled.
    fn new(mut patterns: Vec<Vec<u8>>) -> Result<Self, String> {
        for index in 0..patterns.len() {
            let Some(phrase) = patterns.get(index).filter(|phrase| !phrase.is_ascii()) else {
                continue;
            };
            let mut lower = Vec::with_capacity(phrase.len());
            for chunk in phrase.utf8_chunks() {
                push_lowercase_like_go(&mut lower, chunk.valid());
                lower.extend_from_slice(chunk.invalid());
            }
            if !lower.eq_ignore_ascii_case(phrase) {
                patterns.push(lower);
            }
        }
        let matcher = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .ascii_case_insensitive(true)
            .build(patterns)
            .map_err(|error| format!("failed to build matcher: {error}"))?;
        Ok(Self { matcher })
    }

    /// Test the input and record up to ten matches when captures are enabled.
    fn evaluate(&self, input: &[u8], out: &mut Outputs) -> bool {
        if !out.wants_captures() {
            return self.matcher.is_match(input);
        }
        let mut matched = false;
        // Go restarts matching after each match's start (its `Find` loop advances
        // one byte past it), so overlapping phrases after a match are still
        // captured: `@pm abc bcd` on `xabcyzabcde` captures abc, abc, bcd.
        // `find_iter` is non-overlapping, so search from `start + 1` in a loop.
        let mut offset = 0;
        for index in 0..10 {
            let Some(rest) = input.get(offset..) else { break };
            let Some(found) = self.matcher.find_iter(rest).next() else {
                break;
            };
            let start = offset + found.start();
            let end = offset + found.end();
            out.capture(index, input.get(start..end).unwrap_or_default());
            matched = true;
            offset = start + 1;
        }
        matched
    }
}

impl PmFromFile {
    /// Read phrases from `file_path`, ignoring blank lines and comments.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read.
    pub fn new(file_path: impl AsRef<Path>) -> Result<Self, String> {
        Self::with_rule_data(file_path, &FileSystem)
    }

    /// Read phrases from `file_path` through `rule_data`, ignoring blank lines and comments.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read.
    pub(crate) fn with_rule_data(file_path: impl AsRef<Path>, rule_data: &dyn RuleData) -> Result<Self, String> {
        let file_path = file_path.as_ref();
        let content = rule_data
            .read(file_path)
            .map_err(|error| format!("failed to read {}: {error}", file_path.display()))?;
        let patterns = content
            .split(|byte| *byte == b'\n')
            .map(crate::utils::strings::trim_space)
            .filter(|line| !line.is_empty() && !line.starts_with(b"#"))
            .map(<[u8]>::to_vec)
            .collect();
        Ok(Self {
            phrases: Phrases::new(patterns)?,
        })
    }
}

impl Operator for PmFromFile {
    fn evaluate(&self, _tx: &Transaction, input: &[u8], out: &mut Outputs) -> bool {
        self.phrases.evaluate(input, out)
    }
}

/// Case-insensitive phrase matching from a named dataset.
#[derive(Debug, Clone)]
pub struct PmFromDataset {
    /// Phrase matcher built from the dataset contents.
    phrases: Phrases,
}

impl Operator for PmFromDataset {
    fn evaluate(&self, _tx: &Transaction, input: &[u8], out: &mut Outputs) -> bool {
        self.phrases.evaluate(input, out)
    }
}

/// Create a phrase matcher from dataset `name`.
///
/// # Errors
///
/// Returns an error if the dataset is missing or cannot be compiled.
pub(crate) fn pm_from_dataset(name: &str, datasets: &Datasets) -> Result<PmFromDataset, String> {
    let items = datasets
        .get(name)
        .ok_or_else(|| format!("dataset \"{name}\" not found"))?;
    let patterns = items.iter().map(|item| item.as_bytes().to_vec()).collect();
    Ok(PmFromDataset {
        phrases: Phrases::new(patterns)?,
    })
}

/// Match when the input occurs within the macro-expanded parameter.
#[derive(Debug, Clone)]
pub struct Within {
    /// Haystack with transaction variable references parsed.
    macro_param: Macro,
}

impl Operator for Within {
    fn evaluate(&self, tx: &Transaction, input: &[u8], _out: &mut Outputs) -> bool {
        contains_bytes(self.macro_param.expand_for_operator(tx).as_bytes(), input)
    }
}

/// Create a `within` operator.
///
/// # Errors
///
/// Returns an error for malformed macro syntax.
pub fn within(haystack: &str) -> Result<Within, MacroError> {
    Ok(Within {
        macro_param: Macro::new(haystack)?,
    })
}

/// Case-sensitive substring matching, compatible with `strmatch`.
#[derive(Debug, Clone)]
pub struct StrMatch {
    /// Needle with transaction variable references parsed.
    macro_param: Macro,
}

impl Operator for StrMatch {
    fn evaluate(&self, tx: &Transaction, input: &[u8], _out: &mut Outputs) -> bool {
        contains_bytes(input, self.macro_param.expand_for_operator(tx).as_bytes())
    }
}

/// Create a `strmatch` operator.
///
/// # Errors
///
/// Returns an error for malformed macro syntax.
pub(crate) fn strmatch(pattern: &str) -> Result<StrMatch, MacroError> {
    Ok(StrMatch {
        macro_param: Macro::new(pattern)?,
    })
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "operator tests use fixed valid patterns")]
mod tests {
    use super::{Operator as _, Outputs, Rx, pm, rx, rx_for_negated_rule, strmatch, within};
    use crate::transaction::Transaction;

    #[test]
    fn regex_uses_multiline_and_dotall_defaults() {
        let tx = Transaction::new("operator-test");
        let mut out = Outputs::default();
        assert!(rx("^b$").unwrap().evaluate(&tx, b"a\nb\nc", &mut out));
        assert!(rx("hello.*world").unwrap().evaluate(&tx, b"hello\nworld", &mut out));
    }

    #[test]
    fn negated_rule_regex_anchors_the_whole_value_and_keeps_dotall() {
        let tx = Transaction::new("operator-test");
        let mut out = Outputs::default();
        assert!(!rx_for_negated_rule("^b$").unwrap().evaluate(&tx, b"a\nb\nc", &mut out));
        assert!(rx_for_negated_rule("^b$").unwrap().evaluate(&tx, b"b", &mut out));
        assert!(
            rx_for_negated_rule("hello.*world")
                .unwrap()
                .evaluate(&tx, b"hello\nworld", &mut out)
        );
        // The byte path takes the same flags.
        assert!(rx(r"^\xff$").unwrap().evaluate(&tx, b"a\n\xff\nb", &mut out));
        assert!(
            !rx_for_negated_rule(r"^\xff$")
                .unwrap()
                .evaluate(&tx, b"a\n\xff\nb", &mut out)
        );
        assert!(
            rx_for_negated_rule(r"\xff.*end")
                .unwrap()
                .evaluate(&tx, b"\xff\nend", &mut out)
        );
    }

    #[test]
    fn regex_matches_non_utf8_byte_escapes() {
        let tx = Transaction::new("operator-test");
        let mut out = Outputs::default();
        assert!(rx(r"\xff").unwrap().evaluate(&tx, b"\xff", &mut out));
        // Unlike Go's raw `binaryregexp`, the byte path is dot-all like the text path.
        assert!(rx(r"\xff.*end").unwrap().evaluate(&tx, b"\xff\nend", &mut out));
        assert!(!rx(r"\xff").unwrap().evaluate(&tx, "\u{00ff}".as_bytes(), &mut out));
        assert!(rx(r"\\xff").unwrap().evaluate(&tx, br"\xff", &mut out));
    }

    #[test]
    fn escaped_angle_brackets_are_literals_like_go() {
        let tx = Transaction::new("operator-test");
        let matches = |pattern: &str, input: &[u8]| rx(pattern).unwrap().evaluate(&tx, input, &mut Outputs::default());

        assert!(matches(r"\<\?php", b"<?php system('id');"));
        assert!(matches(r"=\>", b"x=>y"));
        assert!(!matches(r"\<script", b"script"));
        assert!(matches(r"\<script", b"<script"));
        assert!(matches(r"[\<\>]", b"<"));
        assert!(matches(r"[\<\>]", b">"));
    }

    #[test]
    fn byte_regexes_use_go_classes_and_dotall() {
        let tx = Transaction::new("operator-test");
        let matches = |pattern: &str, input: &[u8]| rx(pattern).unwrap().evaluate(&tx, input, &mut Outputs::default());

        assert!(matches(r"\xff\S", b"\xff\x0b"), "Go's \\S includes vertical tab");
        assert!(matches(r"\xff.b", b"\xff\nb"));
        assert!(matches(r"\xff[a&&b]", b"\xff&"));
    }

    /// Values with a newline before, after and inside `bases`, as an attacker adds one.
    fn with_newlines(bases: &[&[u8]]) -> Vec<Vec<u8>> {
        let mut inputs = Vec::new();
        for base in bases {
            inputs.push(base.to_vec());
            for (before, after) in [(&b"\n"[..], &b""[..]), (b"", b"\n"), (b"abc\n", b""), (b"", b"\nabc")] {
                inputs.push([before, base, after].concat());
            }
            let mut middle = base.to_vec();
            middle.insert(base.len() / 2, b'\n');
            inputs.push(middle);
            inputs.push(
                base.iter()
                    .map(|&byte| if byte == b' ' { b'\n' } else { byte })
                    .collect(),
            );
        }
        inputs
    }

    fn hits(operator: &Rx, input: &[u8]) -> bool {
        operator.evaluate(&Transaction::new("operator-test"), input, &mut Outputs::default())
    }

    /// The distinct negated, anchored `@rx` patterns of CRS v4.31.0: dropping the multi-line flag
    /// for a negated rule can only make the pattern match less, so the rule can only fire more.
    #[test]
    fn negated_rule_regex_never_matches_more_than_the_positive_one() {
        const PATTERNS: [&str; 15] = [
            r"(?i)^(?:connect (?:(?:[0-9]{1,3}\.){3}[0-9]{1,3}\.?(?::[0-9]+)?|[\--9A-Z_a-z]+:[0-9]+)|options \*|[a-z]{3,10}[\s\x0b]+(?:[0-9A-Z_a-z]{3,7}?://[\--9A-Z_a-z]*(?::[0-9]+)?)?/[^#\?]*(?:\?[^\s\x0b#]*)?(?:#[^\s\x0b]*)?)[\s\x0b]+[\.-9A-Z_a-z]+$",
            r#"(?i)^(?:&(?:(?:[acegilnorsuz]acut|[aeiou]grav|[aino]tild)e|[c-elnr-tz]caron|(?:[cgklnr-t]cedi|[aeiouy]um)l|[aceg-josuwy]circ|[au]ring|a(?:mp|pos)|nbsp|oslash);|[^"';=\x5c])*$"#,
            r"^\d+$",
            "^0?$",
            "^OPTIONS$",
            "^0$",
            r#"(?i)^[\w/.+*-]+(?:\s?;\s*(?:action|boundary|charset|component|start(?:-info)?|type|version)\s?=\s?['"\w.()+,/:=?<>@#*-]+)*$"#,
            r#"(?i)^(?:(?:\*|[^!"\(\),/:-\?\[-\]\{\}]+)/(?:\*|[^!"\(\),/:-\?\[-\]\{\}]+)|\*)(?:[\s\x0b]*;[\s\x0b]*(?:charset[\s\x0b]*=[\s\x0b]*"?(?:iso-8859-15?|utf-8|windows-1252)\b"?|(?:[^\s\x0b-"\(\),/:-\?\[-\]c\{\}]|c(?:[^!"\(\),/:-\?\[-\]h\{\}]|h(?:[^!"\(\),/:-\?\[-\]a\{\}]|a(?:[^!"\(\),/:-\?\[-\]r\{\}]|r(?:[^!"\(\),/:-\?\[-\]s\{\}]|s(?:[^!"\(\),/:-\?\[-\]e\{\}]|e[^!"\(\),/:-\?\[-\]t\{\}]))))))[^!"\(\),/:-\?\[-\]\{\}]*[\s\x0b]*=[\s\x0b]*[^!\(\),/:-\?\[-\]\{\}]+);?)*(?:[\s\x0b]*,[\s\x0b]*(?:(?:\*|[^!"\(\),/:-\?\[-\]\{\}]+)/(?:\*|[^!"\(\),/:-\?\[-\]\{\}]+)|\*)(?:[\s\x0b]*;[\s\x0b]*(?:charset[\s\x0b]*=[\s\x0b]*"?(?:iso-8859-15?|utf-8|windows-1252)\b"?|(?:[^\s\x0b-"\(\),/:-\?\[-\]c\{\}]|c(?:[^!"\(\),/:-\?\[-\]h\{\}]|h(?:[^!"\(\),/:-\?\[-\]a\{\}]|a(?:[^!"\(\),/:-\?\[-\]r\{\}]|r(?:[^!"\(\),/:-\?\[-\]s\{\}]|s(?:[^!"\(\),/:-\?\[-\]e\{\}]|e[^!"\(\),/:-\?\[-\]t\{\}]))))))[^!"\(\),/:-\?\[-\]\{\}]*[\s\x0b]*=[\s\x0b]*[^!\(\),/:-\?\[-\]\{\}]+);?)*)*$"#,
            "^(?:OPTIONS|CONNECT)$",
            r"^(?:(?:max-age=[0-9]+|min-fresh=[0-9]+|no-cache|no-store|no-transform|only-if-cached|max-stale(?:=[0-9]+)?)(?:\s*\,\s*|$)){1,7}$",
            r"(?i)br|compress|deflate|(?:pack200-)?gzip|identity|\*|^$|aes128gcm|exi|zstd|x-(?:compress|gzip)",
            r"^(?:\?[01])?$",
            r"^[,\-0-9=A-Z_a-z]+$",
            r"^(?:ey[\-0-9A-Z_a-z]+\.ey[\-0-9A-Z_a-z]+\.)?[\-0-9A-Z_a-z]+$",
            "^404$",
        ];
        let inputs = with_newlines(&[
            b"123",
            b"0",
            b"",
            b"abc",
            b"x' or 1=1-- .jpg",
            b"x,0x41'",
            b"1;--",
            b"GET / HTTP/1.1",
            b"OPTIONS",
            b"text/html;q=0.9",
            b"no-cache, max-age=0",
            b"gzip",
            b"?1",
            b"eyJ.eyJ.sig",
            b"404",
        ]);
        let mut differ = 0;
        for pattern in PATTERNS {
            let (positive, negated) = (rx(pattern).unwrap(), rx_for_negated_rule(pattern).unwrap());
            for input in &inputs {
                let (wide, whole) = (hits(&positive, input), hits(&negated, input));
                assert!(
                    !whole || wide,
                    "{pattern}: matches only without the multi-line flag on {input:?}"
                );
                differ += usize::from(wide != whole);
            }
        }
        assert!(differ > 0, "the inputs must exercise a value where the flags differ");
    }

    /// The CRS v4.31.0 `@rx` patterns that take the byte path: dot-all closes the 933180 newline
    /// bypass, and each flag added on that path only widens what the pattern matches.
    #[test]
    fn byte_path_dotall_compiles_closes_933180_and_is_monotone() {
        const CLASS: &str = r"[!-\+\-:->@\[\]\^`\{-~]|\x{c2}\x{b4}|\x{e2}\x80[\x98\x99]";
        const REST: &str = r"[^!-\+\-:->@\[\]\^`\{-~]*?";
        let sql_char_runs = [12, 8, 6, 3, 2].map(|count| format!("((?:(?:{CLASS}){REST}){{{count}}})"));
        let php_call = r"\$+(?:[A-Z_a-z\x7f-\x{ff}][0-9A-Z_a-z\x7f-\x{ff}]*|[\s\x0b]*\{[^\}]+\})(?:[\s\x0b]|\[(?:[^\[\]]|\[[^\]]+\])+\]|\{[^\}]+\}|/(?:\*[^\*]*\*+(?:[^\*/][^\*]*\*+)*/|/[^\n\r]*[\n\r])|#[^\n\r]*[\n\r])*\(.*\)";
        let mut patterns = vec![
            php_call,
            r"(?i)(?:a(?:cap|f[ps]|ttachment)|b(?:eshare|itcoin|lob)|c(?:a(?:llto|p)|id|vs|ompress.(?:zlib|bzip2))|d(?:a(?:v|ta)|ict|n(?:s|tp))|e(?:d2k|xpect)|f(?:(?:ee)?d|i(?:le|nger|sh)|tps?)|g(?:it|o(?:pher)?|lob)|h(?:323|ttps?)|i(?:ax|cap|(?:ma|p)ps?|rc[6s]?)|ja(?:bbe)?r|l(?:dap[is]?|ocal_file)|m(?:a(?:ilto|ven)|ms|umble)|n(?:e(?:tdoc|ws)|fs|ntps?)|ogg|p(?:aparazzi|h(?:ar|p)|op(?:2|3s?)|r(?:es|oxy)|syc)|r(?:mi|sync|tm(?:f?p)?|ar)|s(?:3|ftp|ips?|m(?:[bs]|tps?)|n(?:ews|mp)|sh(?:2(?:.(?:s(?:hell|(?:ft|c)p)|exec|tunnel))?)?|vn(?:\+ssh)?)|t(?:e(?:amspeak|lnet)|ftp|urns?)|u(?:dp|nreal|t2004)|v(?:entrilo|iew-source|nc)|w(?:ebcal|ss?)|x(?:mpp|ri)|zip):/?/?(?:[0-9]{7,10}|(?:0x[0-9a-f]{2}\.){3}0x[0-9a-f]{2}|0x(?:[0-9a-f]{8}|[0-9a-f]{16})|(?:0{1,4}[0-9]{1,3}\.){3}0{1,4}[0-9]{1,3}|[0-9]{1,3}\.(?:[0-9]{1,3}\.[0-9]{5}|[0-9]{8})|(?:\x5c\x5c[\-0-9a-z]\.?_?)+|\[[0-:a-f]+(?:[\.0-9]+|%[0-9A-Z_a-z]+)?\]|[a-z][\-\.0-9A-Z_a-z]{1,255}:[0-9]{1,5}(?:#?[\s\x0b]*&?@(?:(?:[0-9]{1,3}\.){3}[0-9]{1,3}|[a-z][\-\.0-9A-Z_a-z]{1,255}):[0-9]{1,5}/?)+|[\.0-9]{0,11}(?:\x{e2}(?:\x91[\xa0-\x{bf}]|\x92[\x80-\x{bf}]|\x93[\x80-\x{a9}\x{ab}-\x{bf}])|\x{e3}\x80\x82)+)",
            r"\x{bc}[^>\x{be}]*[>\x{be}]|<[^\x{be}]*\x{be}",
            r"\x{bc}[\s\x0b]*/[\s\x0b]*[^>\x{be}]*[>\x{be}]|<[\s\x0b]*/[\s\x0b]*[^\x{be}]*\x{be}",
            r"\xac\xed\x00\x05",
        ];
        patterns.extend(sql_char_runs.iter().map(String::as_str));
        let inputs = with_newlines(&[
            b"$f('id')",
            b"$_GET[a]($_GET[b])",
            b"x,0x41'",
            b"<script>alert(1)</script>",
            b"\xbcscript\xbe",
            b"gopher://127.0.0.1:70/x",
            b"\xac\xed\x00\x05",
            b"\xff\xfe\x80 \xc2\xb4 \xe2\x80\x98",
            b"union select 1 from dual",
        ]);
        for pattern in &patterns {
            // `(?-s)` restores the flagless compile this path used before.
            let raw = rx_for_negated_rule(&format!("(?-s){pattern}")).unwrap();
            let (dotall, both) = (rx_for_negated_rule(pattern).unwrap(), rx(pattern).unwrap());
            for input in &inputs {
                let (r, d, b) = (hits(&raw, input), hits(&dotall, input), hits(&both, input));
                assert!(!r || d, "{pattern}: matches without dot-all only, on {input:?}");
                assert!(
                    !d || b,
                    "{pattern}: matches without the multi-line flag only, on {input:?}"
                );
            }
        }
        assert!(
            !hits(&rx(&format!("(?-s){php_call}")).unwrap(), b"$f(\n'id')"),
            "the flagless compile missed it"
        );
        assert!(
            hits(&rx(php_call).unwrap(), b"$f(\n'id')"),
            "933180 sees a call split by a newline"
        );
    }

    #[test]
    fn regex_captures_at_most_ten_groups() {
        let tx = Transaction::new("operator-test");
        let operator = rx("(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)").unwrap();
        let mut out = Outputs::new(true);
        assert!(operator.evaluate(&tx, b"abcdefghij", &mut out));
        let captures: Vec<_> = out.take_captures().collect();
        assert_eq!(captures.len(), 10);
        assert_eq!(captures.first(), Some(&(0, b"abcdefghij".to_vec())));
        assert_eq!(captures.last(), Some(&(9, b"i".to_vec())));
    }

    #[test]
    fn regex_match_and_captures_agree_and_a_miss_captures_nothing() {
        let tx = Transaction::new("operator-test");
        let inputs: [&[u8]; 12] = [
            b"",
            b"union  select",
            b"aab",
            b"aa",
            b"\x80",
            b"bar12",
            b"a\xffb",
            b"\x01",
            b"x select y",
            b"b",
            b"\xe2\x82",
            b"\xc3\xa9\xff",
        ];
        for pattern in [
            r"(?i)union\s+select",
            "^(a+)(b)?$",
            r"\x80",
            r"(?:foo|bar)(\d+)",
            r"[\x00-\x1f]",
            r"\bselect\b",
            "^$",
            "(a)|(b)",
            "(é)(.)",
            "a(.*)b",
        ] {
            let operator = rx(pattern).unwrap();
            for input in inputs {
                let captured = operator.regex.captures(input);
                assert_eq!(
                    operator.regex.is_match(input),
                    captured.is_some(),
                    "{pattern} on {}",
                    input.escape_ascii()
                );
                // The operator reports the same verdict with and without captures, and a miss leaves none.
                let mut out = Outputs::new(true);
                assert_eq!(operator.evaluate(&tx, input, &mut out), captured.is_some());
                assert_eq!(
                    operator.evaluate(&tx, input, &mut Outputs::default()),
                    captured.is_some()
                );
                let groups: Vec<_> = out.take_captures().collect();
                let expected: Vec<_> = captured
                    .unwrap_or_default()
                    .into_iter()
                    .take(10)
                    .map(Option::unwrap_or_default)
                    .enumerate()
                    .collect();
                assert_eq!(groups, expected, "{pattern} on {}", input.escape_ascii());
            }
        }
    }

    #[test]
    fn regex_does_not_expand_macros() {
        let mut tx = Transaction::new("operator-test");
        tx.set_tx_variable("pattern", b"abc");

        // `%{2,}` is the regex quantifier over `%`, not a transaction variable.
        let operator = rx("%{2,}").unwrap();
        assert!(operator.evaluate(&tx, b"%%", &mut Outputs::default()));
        assert!(!operator.evaluate(&tx, b"abc", &mut Outputs::default()));
    }

    #[test]
    fn invalid_patterns_are_errors() {
        assert!(rx("(").is_err());
    }

    #[test]
    fn perl_classes_are_ascii_only_like_go() {
        let tx = Transaction::new("operator-test");
        let matches = |pattern: &str, input: &[u8]| rx(pattern).unwrap().evaluate(&tx, input, &mut Outputs::default());

        assert!(matches(r"\bfoo\b", "éfooé".as_bytes()));
        assert!(matches(r"\bselect\b", "éselecté".as_bytes()));
        assert!(!matches(r"^[\w.-]+$", "naïve".as_bytes()));
        assert!(!matches(r"\d", "٣".as_bytes()));
        assert!(!matches(r"\s", "\u{a0}".as_bytes()));
        assert!(!matches(r"\s", b"\x0b"), "Go's \\s excludes vertical tab");
        assert!(matches(r"\S", b"\x0b"), "Go's \\S includes vertical tab");
        assert!(matches(r"\W", "é".as_bytes()));
        // Go's `(?i)\w` folds the ASCII class to ſ and Kelvin sign; `(?-u:\w)` would not.
        assert!(matches(r"(?i)\w", "ſ".as_bytes()));
        assert!(!matches(r"(?i)\W", "ſ".as_bytes()));
        assert!(matches(r"\Bfoo", b"xfoo"));
        // `.` stays Unicode-aware.
        assert!(matches("^.$", "é".as_bytes()));
        // Nested classes keep the negation ASCII-only.
        assert!(!matches(r"[^\W]", "é".as_bytes()));
        assert!(matches(r"[\W]", "é".as_bytes()));
        assert!(matches(r"[^\d]", "١".as_bytes()));
        // A '-' after a class escape is literal, not a range beside the expansion.
        assert!(matches(r"[\w-a]", b"-"));
        assert!(matches(r"[\w-.]", b"."));
        // A positive class and its negation stay exhaustive after the rewrite.
        assert!(matches(r"[\s\S]", b"\x0b"));
        assert!(matches(r"[\s\S]", "\u{a0}".as_bytes()));
        assert!(matches(r"[\w\W]", "é".as_bytes()));
        assert!(matches(r"[\d\D]", "١".as_bytes()));
        assert!(matches(r"[^\W_]", b"a"));
        assert!(!matches(r"[^\W_]", b"_"));
        assert!(!matches(r"[^\W_]", "é".as_bytes()));
    }

    #[test]
    fn perl_space_classes_hold_the_space_under_the_x_flag() {
        let tx = Transaction::new("operator-test");
        for (pattern, input, matched) in [
            (r"union\s+select", "union select", true),
            (r"^\S+$", "a b", false),
            (r"^[\s_]+$", "_ ", true),
            (r"^[^\s_]+$", "a b", false),
            (r"^[\S]+$", "a b", false),
            (r"^[^\S]+$", " ", true),
        ] {
            // Without and with the flag, as text and as bytes.
            for pattern in [
                pattern.to_owned(),
                format!("(?x){pattern}"),
                format!(r"(?x){pattern}|\xff"),
            ] {
                assert_eq!(
                    rx(&pattern)
                        .unwrap()
                        .evaluate(&tx, input.as_bytes(), &mut Outputs::default()),
                    matched,
                    "{pattern} against {input:?}"
                );
            }
        }
    }

    #[test]
    fn class_rewrite_escapes_rust_only_syntax() {
        let tx = Transaction::new("operator-test");
        let matches = |pattern: &str, input: &[u8]| rx(pattern).unwrap().evaluate(&tx, input, &mut Outputs::default());

        // Rust's class-set operators must not swallow Go's literal bytes.
        assert!(matches(r"[\w&&]", b"&"));
        assert!(matches(r"[\w~~]", b"~"));
        assert!(matches(r"[\w[]", b"["));
        assert!(matches(r"[\w^]", b"^"));
        // `(?x)` ignores the space, so this `^` negates the class.
        assert!(!matches("(?x)^[ ^a]+$", b"a"));
        assert!(matches("(?x)^[ ^a]+$", b"b"));
        // The rewrite also covers Rust-only class syntax when no Perl class is present.
        assert!(matches("[&&]", b"&"));
        assert!(matches("[a&&b]", b"&"));
        assert!(matches("[~~]", b"~"));
        assert!(matches("[[]", b"["));
    }

    #[test]
    fn posix_class_scanning_treats_dot_and_equals_as_literal_brackets() {
        let tx = Transaction::new("operator-test");
        let matches = |pattern: &str, input: &[u8]| rx(pattern).unwrap().evaluate(&tx, input, &mut Outputs::default());

        assert!(matches("[[.]", b"["));
        assert!(matches("[[.]", b"."));
        assert!(!matches("[[.]", b"]"));
        assert!(matches("[[=]", b"["));
        assert!(matches("[[=]", b"="));
        assert!(!matches("[[=]", b"]"));
        assert!(matches(r"[\w[.]", b"["));
        assert!(matches(r"[\w[.]", b"."));
        assert!(matches(r"[\w[.]", b"a"));
    }

    #[test]
    fn perl_class_scanner_leaves_literals_and_class_backspace_alone() {
        use super::ascii_perl_classes;

        assert_eq!(
            ascii_perl_classes(r"\bfoo\b [\b] \\w \d \S"),
            r"(?-u:\b)foo(?-u:\b) [\b] \\w [0-9] [^\t\n\x0c\r\x20]"
        );
        assert_eq!(ascii_perl_classes(r"[\w.-]+"), "[[0-9A-Za-z_].-]+");
        assert_eq!(ascii_perl_classes(r"[[:alpha:]\w]"), "[[:alpha:][0-9A-Za-z_]]");
        assert_eq!(ascii_perl_classes(r"[\W-a]"), "[[^0-9A-Za-z_]-a]");
    }

    #[test]
    fn invalid_utf8_is_one_replacement_character_per_byte() {
        let tx = Transaction::new("operator-test");
        let mut out = Outputs::default();

        assert!(rx("^..$").unwrap().evaluate(&tx, b"\xff\xfe", &mut out));
        assert!(!rx("^.$").unwrap().evaluate(&tx, b"\xff\xfe", &mut out));
        assert!(rx("^.$").unwrap().evaluate(&tx, "é".as_bytes(), &mut out));
    }

    #[test]
    fn captures_return_the_original_invalid_bytes() {
        let tx = Transaction::new("operator-test");
        let mut out = Outputs::new(true);

        assert!(rx("a(.*)b").unwrap().evaluate(&tx, b"a\xffb", &mut out));
        assert_eq!(
            out.take_captures().collect::<Vec<_>>(),
            [(0, b"a\xffb".to_vec()), (1, b"\xff".to_vec())]
        );

        // A valid multibyte character before the invalid byte keeps its bytes too.
        let mut out = Outputs::new(true);
        assert!(rx("(é)(.)").unwrap().evaluate(&tx, b"\xc3\xa9\xff", &mut out));
        assert_eq!(
            out.take_captures().collect::<Vec<_>>(),
            [
                (0, b"\xc3\xa9\xff".to_vec()),
                (1, b"\xc3\xa9".to_vec()),
                (2, b"\xff".to_vec()),
            ]
        );
    }

    #[test]
    fn phrase_operators_match_case_insensitively_and_capture_matches() {
        let tx = Transaction::new("operator-test");
        let operator = pm("admin guest").unwrap();
        let mut out = Outputs::new(true);
        assert!(operator.evaluate(&tx, b"ADMIN and guest", &mut out));
        assert_eq!(
            out.take_captures().collect::<Vec<_>>(),
            [(0, b"ADMIN".to_vec()), (1, b"guest".to_vec())]
        );
    }

    #[test]
    fn phrase_operators_capture_the_longest_overlapping_phrase() {
        // Go's LeftmostLongest result is `abc`, even though `ab` is the first pattern.
        let mut tx = Transaction::new("operator-test");
        tx.set_tx_variable("phrases", b"ab abc");

        let directory = tempfile::tempdir().unwrap();
        let phrase_file = directory.path().join("phrases.data");
        std::fs::write(&phrase_file, b"ab\nabc\n").unwrap();
        let file_operator = super::PmFromFile::new(&phrase_file).unwrap();
        let datasets = super::Datasets::from([("phrases".to_owned(), vec!["ab".to_owned(), "abc".to_owned()])]);
        let dataset_operator = super::pm_from_dataset("phrases", &datasets).unwrap();

        let assert_longest = |operator: &dyn super::Operator| {
            let mut out = Outputs::new(true);
            assert!(operator.evaluate(&tx, b"abc", &mut out));
            assert_eq!(out.take_captures().collect::<Vec<_>>(), [(0, b"abc".to_vec())]);
        };

        assert_longest(&pm("ab abc").unwrap());
        assert_longest(&pm("%{TX.phrases}").unwrap());
        assert_longest(&file_operator);
        assert_longest(&dataset_operator);
    }

    #[test]
    fn phrase_operators_capture_overlapping_phrases_like_go() {
        // Go restarts matching after each match's start, so overlapping phrases after
        // a match are still captured: `@pm abc bcd` on `xabcyzabcde` captures abc, abc, bcd.
        let mut tx = Transaction::new("operator-test");
        tx.set_tx_variable("phrases", b"abc bcd");

        let directory = tempfile::tempdir().unwrap();
        let phrase_file = directory.path().join("phrases.data");
        std::fs::write(&phrase_file, b"abc\nbcd\n").unwrap();
        let file_operator = super::PmFromFile::new(&phrase_file).unwrap();
        let datasets = super::Datasets::from([("phrases".to_owned(), vec!["abc".to_owned(), "bcd".to_owned()])]);
        let dataset_operator = super::pm_from_dataset("phrases", &datasets).unwrap();

        let assert_overlap = |operator: &dyn super::Operator| {
            let mut out = Outputs::new(true);
            assert!(operator.evaluate(&tx, b"xabcyzabcde", &mut out));
            assert_eq!(
                out.take_captures().collect::<Vec<_>>(),
                [(0, b"abc".to_vec()), (1, b"abc".to_vec()), (2, b"bcd".to_vec())]
            );
            // With only `abc` and `bcd` as phrases, a lone `abc` captures once.
            let mut out = Outputs::new(true);
            assert!(operator.evaluate(&tx, b"abc", &mut out));
            assert_eq!(out.take_captures().collect::<Vec<_>>(), [(0, b"abc".to_vec())]);
        };

        assert_overlap(&pm("abc bcd").unwrap());
        assert_overlap(&pm("%{TX.phrases}").unwrap());
        assert_overlap(&file_operator);
        assert_overlap(&dataset_operator);
    }

    #[test]
    fn phrase_operators_capture_phrases_overlapping_the_end_of_input() {
        // A match ending exactly at the end of input must not stop the capture
        // loop: the suffix phrase starting inside it is still captured, as in
        // Go (`@pm abc bc` on `abc` captures abc then bc).
        let tx = Transaction::new("operator-test");
        let operator = pm("abc bc").unwrap();
        let mut out = Outputs::new(true);
        assert!(operator.evaluate(&tx, b"abc", &mut out));
        assert_eq!(
            out.take_captures().collect::<Vec<_>>(),
            [(0, b"abc".to_vec()), (1, b"bc".to_vec())]
        );

        let directory = tempfile::tempdir().unwrap();
        let phrase_file = directory.path().join("phrases.data");
        std::fs::write(&phrase_file, b"abc\nbc\n").unwrap();
        let file_operator = super::PmFromFile::new(&phrase_file).unwrap();
        let mut out = Outputs::new(true);
        assert!(file_operator.evaluate(&tx, b"abc", &mut out));
        assert_eq!(
            out.take_captures().collect::<Vec<_>>(),
            [(0, b"abc".to_vec()), (1, b"bc".to_vec())]
        );
    }

    #[test]
    fn phrase_operators_keep_empty_phrases_like_go() {
        let mut tx = Transaction::new("operator-test");
        tx.set_tx_variable("empty", b"");

        for patterns in ["", "   ", " \t\n ", "%{TX.empty}"] {
            let operator = pm(patterns).unwrap();
            assert!(operator.evaluate(&tx, b"", &mut Outputs::default()));
            assert!(operator.evaluate(&tx, b"anything", &mut Outputs::default()));
        }
        // `@pm foo  bar` splits into `foo`, ``, `bar`; the empty phrase matches.
        assert!(
            pm("foo  bar")
                .unwrap()
                .evaluate(&tx, b"nothing", &mut Outputs::default())
        );
        assert!(
            !pm("foo bar")
                .unwrap()
                .evaluate(&tx, b"nothing", &mut Outputs::default())
        );
    }

    #[test]
    fn pm_from_file_reads_bytes_and_accepts_an_empty_file() {
        let tx = Transaction::new("operator-test");
        let directory = tempfile::tempdir().unwrap();
        let phrases = directory.path().join("phrases.data");
        std::fs::write(&phrases, b"# comment\nBAD\xffWORD\nNeedle\n\xC3\x89T\xC3\xA9\n").unwrap();
        let operator = super::PmFromFile::new(&phrases).unwrap();
        assert!(operator.evaluate(&tx, b"a NEEDLE here", &mut Outputs::default()));
        // A phrase that is not ASCII matches as `t:lowercase` leaves it, and lower-cased.
        assert!(operator.evaluate(&tx, b"bad\xffword", &mut Outputs::default()));
        for input in ["\u{c9}t\u{e9}", "\u{e9}t\u{e9}"] {
            assert!(operator.evaluate(&tx, input.as_bytes(), &mut Outputs::default()));
            let listed = pm("x \u{c9}T\u{e9}").unwrap();
            assert!(listed.evaluate(&tx, input.as_bytes(), &mut Outputs::default()));
        }

        let empty = directory.path().join("empty.data");
        std::fs::write(&empty, " \u{2003}# only comments\n\u{a0}\n").unwrap();
        let operator = super::PmFromFile::new(&empty).unwrap();
        assert!(!operator.evaluate(
            &tx,
            " \u{2003}# only comments\n\u{a0}\n".as_bytes(),
            &mut Outputs::default()
        ));
    }

    #[test]
    fn only_a_phrase_with_other_than_ascii_letters_to_lower_is_searched_for_in_two_forms() {
        for (patterns, forms) in [
            ("Foo  BAR", "foo  bar"),
            ("\u{e9}t\u{e9}  \u{f1} abc", "\u{e9}t\u{e9}  \u{f1} abc"),
            ("\u{c9}t\u{e9}  Abc T\u{e9}", "\u{c9}t\u{e9}  Abc T\u{e9} \u{e9}t\u{e9}"),
            // Go's mapping and the full one differ.
            ("\u{39f}\u{3a3}", "\u{39f}\u{3a3} \u{3bf}\u{3c3} \u{3bf}\u{3c2}"),
            ("\u{130}", "\u{130} i i\u{307}"),
        ] {
            let found = super::phrase_forms(patterns);
            assert_eq!(found, forms);
            assert_eq!(
                found.capacity(),
                found.len(),
                "spare capacity counts against the matcher cache"
            );
        }

        let directory = tempfile::tempdir().unwrap();
        let phrases = directory.path().join("phrases.data");
        std::fs::write(&phrases, "\u{e9}t\u{e9}\nT\u{e9}\nAbc\n\u{c9}\n").unwrap();
        let operator = super::PmFromFile::new(&phrases).unwrap();
        assert_eq!(
            operator.phrases.matcher.patterns_len(),
            5,
            "four lines, and one lower-cased"
        );

        let datasets = super::Datasets::from([("phrases".to_owned(), vec!["\u{c9}T\u{c9}".to_owned()])]);
        let operator = super::pm_from_dataset("phrases", &datasets).unwrap();
        assert!(operator.phrases.matcher.is_match("\u{e9}t\u{e9}"));

        // `É` is lowered next to a byte that is not UTF-8.
        let phrases = super::Phrases::new(vec![b"\xc3\x89\xff".to_vec()]).unwrap();
        assert!(phrases.matcher.is_match(b"\xc3\xa9\xff"));
    }

    #[test]
    fn phrase_and_substring_operators_expand_macros() {
        let mut tx = Transaction::new("operator-test");
        tx.set_tx_variable("terms", b"bad request");
        tx.set_tx_variable("needle", b"needle");

        assert!(
            pm("%{TX.terms}")
                .unwrap()
                .evaluate(&tx, b"BAD request", &mut Outputs::default())
        );
        assert!(
            within("a long parameter")
                .unwrap()
                .evaluate(&tx, b"long", &mut Outputs::default())
        );
        assert!(
            strmatch("%{TX.needle}")
                .unwrap()
                .evaluate(&tx, b"a needle here", &mut Outputs::default())
        );
        assert!(
            !strmatch("Needle")
                .unwrap()
                .evaluate(&tx, b"needle", &mut Outputs::default())
        );
    }

    #[test]
    fn dynamic_pm_reuses_only_the_current_expansion() {
        let mut tx = Transaction::new("operator-test");
        tx.set_tx_variable("terms", b"bad");
        let operator = pm("%{TX.terms}").unwrap();

        assert!(operator.evaluate(&tx, b"bad", &mut Outputs::default()));
        tx.set_tx_variable("terms", b"good");
        assert!(!operator.evaluate(&tx, b"bad", &mut Outputs::default()));
        assert!(operator.evaluate(&tx, b"good", &mut Outputs::default()));
    }

    /// At least `count` words, the shorter ones first and the empty one included.
    fn all_words(letters: &str, count: usize) -> Vec<String> {
        let mut words = vec![String::new()];
        let mut index = 0;
        while words.len() < count {
            let word = words.get(index).cloned().unwrap();
            words.extend(letters.chars().map(|letter| format!("{word}{letter}")));
            index += 1;
        }
        words
    }

    #[test]
    fn phrases_of_a_macro_match_like_static_ones() {
        let mut tx = Transaction::new("operator-test");
        let mut assert_same = |phrases: &str, inputs: &[&[u8]]| {
            tx.set_tx_variable("phrases", phrases);
            let operators = [pm(phrases).unwrap(), pm("%{TX.phrases}").unwrap()];
            for input in inputs {
                let [expected, found] = operators.each_ref().map(|operator| {
                    let mut out = Outputs::new(true);
                    let matched = operator.evaluate(&tx, input, &mut out);
                    assert_eq!(operator.evaluate(&tx, input, &mut Outputs::default()), matched);
                    (matched, out.take_captures().collect::<Vec<_>>())
                });
                assert_eq!(found, expected, "{phrases:?} in {input:?}");
            }
        };

        assert_same("a", &[b"aaaaaaaaaaaaaaa"]);
        assert_same("he She hers HIS she", &[b"usHErs, tHIS and she"]);
        assert_same("abcd bc abce c", &[b"abcxabceabcdab"]);
        assert_same("\0 a\0B", &[b"xA\0b\0"]);
        assert_same("\u{c9}T caf\u{e9}", &[b"\xc3\x89t \xc3\xa9T \xc3 CAF\xc3\xa9 \xff"]);

        // Every pair of phrases of up to three letters in every input of up to five.
        let words = all_words("ab", 63);
        let inputs: Vec<&[u8]> = words.iter().map(String::as_bytes).collect();
        for one in words.iter().take(15) {
            for other in words.iter().take(15) {
                assert_same(&format!("{one} {other}"), &inputs);
            }
        }

        let mut out = Outputs::new(true);
        assert!(pm("a").unwrap().evaluate(&tx, &[b'a'; 15], &mut out));
        assert_eq!(out.take_captures().count(), 10);
    }

    #[test]
    fn hostile_phrases_of_a_macro_take_linear_time_and_memory() {
        // A quadratic step in the build or in the search takes minutes for any of these.
        const SIZE: usize = 256 * 1024;
        let long = || "z".repeat(SIZE);
        // All begin with `~`, which is not one of them: quadratic in `aho_corasick`, distinct and sorted too.
        let nested = all_words("0123456789abcdefghijklmnopqrstuvwxyz", 100_000).join(" ~");
        for (phrases, input, expected) in [
            (long(), "x".repeat(SIZE), false),
            (long(), format!("{}y", "z".repeat(SIZE - 1)).repeat(2), false),
            (long(), long(), true),
            (" ".repeat(SIZE), long(), true),
            (format!("{}zx", "zy ".repeat(SIZE / 3)), long(), false),
            (nested.trim_start().to_owned(), "~".repeat(SIZE), false),
        ] {
            let matcher = super::DynamicPmMatcher::new(phrases);
            assert_eq!(matcher.evaluate(input.as_bytes(), &mut Outputs::new(true)), expected);
            assert!(matcher.retained_memory_bytes() < 32 * matcher.patterns.len());
        }
    }

    #[test]
    fn pm_minimum_length_keeps_empty_phrases_and_equal_length_matches() {
        let tx = Transaction::new("operator-test");
        let operator = pm("longerphrase").unwrap();
        assert!(!operator.evaluate(&tx, b"short", &mut Outputs::default()));
        assert!(operator.evaluate(&tx, b"longerphrase", &mut Outputs::default()));

        let empty_phrase = pm(" phrase").unwrap();
        assert!(empty_phrase.evaluate(&tx, b"", &mut Outputs::default()));
    }
}
