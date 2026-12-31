// Copyright (c) 2012-2016, Nick Galbreath
// Copyright (c) 2017-2024, libinjection Contributors
// Copyright 2026 Coraza Kubernetes Operator contributors.
//
// SPDX-License-Identifier: BSD-3-Clause
// See the crate's LICENSE for the complete terms.
//! A pure Rust port of [libinjection], which detects SQL injection and
//! cross-site scripting in user input by tokenizing it rather than matching
//! regular expressions.
//!
//! The port follows libinjection 4.0.1 (`1b9f5f0`); its deliberate deviations
//! are listed in the repository's `libperfusion/tests/parity/mismatch-ledger.md`. The port
//! uses `std` for accelerated byte searches and does not allocate while
//! detecting.
//!
//! Inputs are bytes: decode them (URL-decoding, for instance) the way the
//! application that will consume them does before checking them.
//!
//! ```
//! let fingerprint = libperfusion::sqli(b"1' OR '1'='1").unwrap();
//! assert_eq!(fingerprint, "s&sos");
//! assert!(libperfusion::sqli(b"hello world 123").is_none());
//!
//! assert!(libperfusion::xss(b"<script>alert('xss')</script>"));
//! assert!(!libperfusion::xss(b"<p>Hello World</p>"));
//! ```
//!
//! # License
//!
//! Being derived from libinjection, this crate is distributed under the same
//! BSD 3-Clause license, with libinjection's copyright notice: see `LICENSE`.
//!
//! [libinjection]: https://github.com/libinjection/libinjection

#![forbid(unsafe_code)]

#[expect(
    clippy::indexing_slicing,
    reason = "The const byte-set builder and span/cspan helpers index [bool; 256] by u8 values \
              (always 0..=255) and guard loop indices against slice length."
)]
mod bytes;
#[expect(
    clippy::indexing_slicing,
    reason = "The HTML tokenizer advances through bounds-checked byte positions."
)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "HTML state handlers share Option<Token> so EOF transitions compose directly."
)]
mod html5;
#[expect(
    clippy::indexing_slicing,
    reason = "The SQL scanner and fixed token window maintain bounded byte and slot positions."
)]
mod sqli;
mod xss;

pub use html5::{Context as HtmlContext, Token as HtmlToken, TokenKind as HtmlTokenKind, Tokenizer as HtmlTokenizer};
pub use sqli::{
    BuiltinSqlLookup, Dialect, Fingerprint, Quote, SqlLookup, SqlState, SqlStatistics, SqlToken, SqlTokenType,
    SqlTokenizer,
};

/// Ported table constants for exact source-integrity tests. Not stable API.
#[cfg(feature = "internals")]
#[doc(hidden)]
pub mod internals {
    /// Ported tables, exposed only for source-integrity tests.
    pub mod tables {
        pub use crate::{
            sqli::{keyword_table::SQL_KEYWORDS, lexer::Parser},
            xss::{
                Attribute,
                tables::{BLACK_ATTR_EVENTS, BLACK_ATTRS, BLACK_TAGS},
            },
        };
    }
}

/// Suggested input bound for callers that want to limit per-call scan work.
///
/// The convenience detection functions scan the complete input regardless of
/// length. Use [`sqli_with_limit()`] or [`xss_with_limit()`] to scan a prefix.
pub const MAX_INPUT_LEN: usize = 65_536;

/// Checks `input` for SQL injection.
///
/// The input is tested as-is, and as if it continued a single- or
/// double-quoted string. Returns the fingerprint of the first of these
/// readings that matches a known SQL injection pattern, or `None` if the
/// input looks benign.
#[must_use]
pub fn sqli(input: &[u8]) -> Option<Fingerprint> {
    sqli::detect(input)
}

/// Checks `input` with the upstream-compatible lookup, then retries with local
/// dialect identifiers if the first pass misses.
///
/// The lookup is the default table, plus the dialect identifiers (such as
/// `JSON_EXTRACT`) on a retry, plus `ATTACH`, `COPY`, `DETACH` and `VACUUM`
/// only as a statement directly after a `;`. Elsewhere those four stay
/// ordinary words, and seeing one never causes a retry. The retry is gated on
/// a strict-only identifier after a default miss.
///
/// An input that still misses and holds `0x01` to `0x08` or `0x0E` to `0x1F`
/// is read once more, the same two ways, with those bytes as blanks: SQL Server
/// is reported to read them so, but upstream's lexer reads on through them
/// inside a word, so `1<0x01>or<0x01>1=1` is one word there. Inside a quoted
/// token they stay bytes of its value. If that misses too and the input holds a
/// backtick, it is read a third time with them as blanks in backtick identifiers
/// as well, so `` `if<0x01>exists` `` reads as the function `IF EXISTS`. These
/// readings scan the same bytes again without copying them, and they run only
/// after a miss, so they can turn a miss into a hit but never a hit into a miss.
/// One call runs at most six detector passes, an input without a backtick at
/// most four, and one without such a byte at most two. This function has no
/// bounded variant: callers that need a work bound must pre-slice the input.
/// [`sqli()`] does not use these retries. Its lookup is unchanged, but it scans
/// inputs of any length (see [`MAX_INPUT_LEN`]).
#[must_use]
pub fn sqli_with_strict_fallback(input: &[u8]) -> Option<Fingerprint> {
    sqli::detect_with_strict_fallback(input)
}

/// Like [`sqli()`], but also returns which [`Dialect`] the match was found in.
#[must_use]
pub fn sqli_with_dialect(input: &[u8]) -> Option<(Fingerprint, Dialect)> {
    sqli::detect_with_dialect(input)
}

/// Checks `input` for SQL injection, scanning at most `max_bytes`.
///
/// Equivalent to `sqli(&input[..max_bytes.min(input.len())])`.
#[must_use]
pub fn sqli_with_limit(input: &[u8], max_bytes: usize) -> Option<Fingerprint> {
    sqli::detect(input.get(..max_bytes.min(input.len())).unwrap_or_default())
}

/// Checks `input` for cross-site scripting.
///
/// The input is tested as HTML, and as if it continued an attribute value,
/// unquoted or quoted with `'`, `"` or a backtick. Returns `true` if any of
/// these readings holds a tag, attribute or URL that can run script.
#[must_use]
pub fn xss(input: &[u8]) -> bool {
    xss::detect(input)
}

/// Like [`xss()`], but also returns which [`HtmlContext`] the match was found in.
///
/// Returns `None` if the input looks benign.
#[must_use]
pub fn xss_with_context(input: &[u8]) -> Option<HtmlContext> {
    xss::detect_with_context(input)
}

/// Checks `input` for cross-site scripting in one caller-selected HTML context.
#[must_use]
pub fn xss_in_context(input: &[u8], context: HtmlContext) -> bool {
    xss::is_xss(input, context, None)
}

/// Checks `input` for cross-site scripting, scanning at most `max_bytes`.
///
/// Equivalent to `xss(&input[..max_bytes.min(input.len())])`.
///
/// [`xss()`] scans the whole input however large it is; this function is the
/// bounded form for callers that impose their own scan budget.
#[must_use]
pub fn xss_with_limit(input: &[u8], max_bytes: usize) -> bool {
    xss::detect(input.get(..max_bytes.min(input.len())).unwrap_or_default())
}

/// Checks `input` for script-executing constructs in a CSS declaration.
///
/// The HTML contexts of [`xss()`] only see a value once it is inside a tag,
/// so a value reflected directly into a `style="..."` attribute or a
/// `<style>` block -- `background:url(javascript:alert(1))`,
/// `width:expression(alert(1))` -- reaches them in the one form they cannot
/// read. Use this when a field is known to land in CSS.
#[must_use]
pub fn xss_in_css_value(input: &[u8]) -> bool {
    xss::is_css_value_xss(input)
}
