// Copyright (c) 2012-2016, Nick Galbreath
// Copyright (c) 2017-2024, libinjection Contributors
// Copyright 2026 Coraza Kubernetes Operator contributors.
//
// SPDX-License-Identifier: BSD-3-Clause
// See the crate's LICENSE for the complete terms.
//! The SQL tokenizer: a first-byte dispatch into one small scanner per
//! token shape, kept function-for-function with upstream's `parse_*`.

#![cfg_attr(
    not(test),
    expect(
        clippy::missing_docs_in_private_items,
        reason = "Private scanner steps preserve upstream tokenization behavior and are implementation details."
    )
)]
use super::{
    keywords::{BUILTIN_SQL_LOOKUP, BuiltinSqlLookup, SqlLookup},
    token::{TOKEN_SIZE, Token, TokenType},
};
use crate::bytes::{byte_set, cspan, find_byte, find_pair, find_slice, span};

/// How the input is assumed to sit inside the surrounding SQL statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Quote {
    /// The input is taken as-is.
    None,
    /// The input continues a string opened with `'` before it.
    Single,
    /// The input continues a string opened with `"` before it.
    Double,
}

impl Quote {
    fn delimiter(self) -> Option<u8> {
        match self {
            Quote::None => None,
            Quote::Single => Some(b'\''),
            Quote::Double => Some(b'"'),
        }
    }
}

/// SQL dialect rules that affect comments and token interpretation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dialect {
    /// ANSI SQL syntax.
    Ansi,
    /// `MySQL` syntax, including `#` comments and `MySQL` comment rules.
    Mysql,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    /// `--x` comments: a comment in ANSI SQL, two unary operators in `MySQL`.
    pub comment_ddx: usize,
    /// `#`: an operator in ANSI SQL, an end-of-line comment in `MySQL`.
    pub comment_hash: usize,
    /// Tokens produced, before any folding.
    pub tokens: usize,
    /// Tokens removed by folding rules.
    pub folds: usize,
}

/// The scanner a token's first byte selects (upstream's `char_parse_map`).
#[cfg_attr(
    not(feature = "internals"),
    expect(
        unreachable_pub,
        reason = "The hidden internals feature reexports this parser for table tests."
    )
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Parser {
    /// Whitespace.
    White,
    /// A one-byte operator.
    Operator1,
    /// An operator that may include following bytes.
    Operator2,
    /// An otherwise unclassified byte.
    Other,
    /// A single byte that is its own token type.
    Char(TokenType),
    /// A hash sign.
    Hash,
    /// A dash.
    Dash,
    /// A slash.
    Slash,
    /// A backslash.
    Backslash,
    /// A quoted string.
    String,
    /// A bare word.
    Word,
    /// A variable beginning with `@`.
    Var,
    /// A number.
    Number,
    /// A backtick-delimited token.
    Tick,
    /// A Unicode string prefix.
    Ustring,
    /// An Oracle `Q'...'` string prefix.
    Qstring,
    /// An Oracle `NQ'...'` string prefix.
    Nqstring,
    /// A hexadecimal string prefix.
    Xstring,
    /// A binary string prefix.
    Bstring,
    /// An escaped string prefix.
    Estring,
    /// A bracket-delimited word.
    Bword,
    /// A money-like token beginning with `$`.
    Money,
}

impl Parser {
    /// Selects the token scanner for `ch`.
    #[cfg_attr(
        not(feature = "internals"),
        expect(
            unreachable_pub,
            reason = "The hidden internals feature reexports this parser for table tests."
        )
    )]
    // Inlined by hand: with more than one lookup instantiated the compiler
    // stops folding this per-byte dispatch into the scanner on its own.
    #[inline(always)]
    pub const fn for_byte(ch: u8) -> Self {
        match ch {
            0..=32 | 127 | 0xA0 => Parser::White,
            b'!' | b'&' | b'*' | b':' | b'<' | b'=' | b'>' | b'|' => Parser::Operator2,
            b'"' | b'\'' => Parser::String,
            b'#' => Parser::Hash,
            b'$' => Parser::Money,
            b'%' | b'+' | b'^' | b'~' => Parser::Operator1,
            b'(' => Parser::Char(TokenType::LeftParens),
            b')' => Parser::Char(TokenType::RightParens),
            b',' => Parser::Char(TokenType::Comma),
            b';' => Parser::Char(TokenType::Semicolon),
            b'{' => Parser::Char(TokenType::LeftBrace),
            b'}' => Parser::Char(TokenType::RightBrace),
            b'-' => Parser::Dash,
            b'.' | b'0'..=b'9' => Parser::Number,
            b'/' => Parser::Slash,
            b'?' | b']' => Parser::Other,
            b'@' => Parser::Var,
            b'B' | b'b' => Parser::Bstring,
            b'E' | b'e' => Parser::Estring,
            b'N' | b'n' => Parser::Nqstring,
            b'Q' | b'q' => Parser::Qstring,
            b'U' | b'u' => Parser::Ustring,
            b'X' | b'x' => Parser::Xstring,
            b'[' => Parser::Bword,
            b'\\' => Parser::Backslash,
            b'`' => Parser::Tick,
            b'A'..=b'Z' | b'a'..=b'z' | b'_' | 128..=255 => Parser::Word,
        }
    }
}

static WHITE: [bool; 256] = byte_set(b" \t\n\x0b\x0c\r\xa0");
static WORD_END: [bool; 256] = byte_set(b" []{}<>:\\?=@!#~+-*/&|^%(),';\t\n\x0b\x0c\r\"\xa0");
static VARIABLE_END: [bool; 256] = byte_set(b" <>:\\?=@!#~+-*/&|^%(),';\t\n\x0b\x0c\r'`\"");
/// [`WORD_END`] plus the bytes of [`is_unread_control`], for a lexer with
/// `control_bytes_end_words` set. Not upstream's: it only reads again an input
/// that missed.
static WORD_END_WITH_CONTROL: [bool; 256] = byte_set(
    b" []{}<>:\\?=@!#~+-*/&|^%(),';\t\n\x0b\x0c\r\"\xa0\
      \x01\x02\x03\x04\x05\x06\x07\x08\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f",
);
/// [`VARIABLE_END`] plus the bytes of [`is_unread_control`], as
/// [`WORD_END_WITH_CONTROL`] is to [`WORD_END`].
static VARIABLE_END_WITH_CONTROL: [bool; 256] = byte_set(
    b" <>:\\?=@!#~+-*/&|^%(),';\t\n\x0b\x0c\r'`\"\
      \x01\x02\x03\x04\x05\x06\x07\x08\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f",
);
static MONEY_DIGITS: [bool; 256] = byte_set(b"0123456789.,");
static LETTERS: [bool; 256] = byte_set(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ");
static HEX_DIGITS: [bool; 256] = byte_set(b"0123456789ABCDEFabcdef");
static BINARY_DIGITS: [bool; 256] = byte_set(b"01");

pub(super) fn is_white(ch: u8) -> bool {
    WHITE[usize::from(ch)]
}

/// Whether `ch` is a control byte that [`Parser::for_byte`] skips as white
/// space before a token but that neither [`WORD_END`] nor [`VARIABLE_END`]
/// stops at, so `1<0x01>or<0x01>1=1` reads as `1` and the one word
/// `or<0x01>1`: `0x01` to `0x08` and `0x0E` to `0x1F`.
///
/// SQL Server is reported to read them as blanks: sqlmap's `space2mssqlblank`
/// uses `0x01` to `0x0F`, and `0x10` to `0x1F` rest on secondary sources. NUL
/// ends a word already (`byte_set` adds it to every set), and `0x7F` is left
/// out: no database is known to read it as a blank.
const fn is_unread_control(ch: u8) -> bool {
    matches!(ch, 0x01..=0x08 | 0x0E..=0x1F)
}

/// Whether `input` holds a byte of [`is_unread_control`], which a lexer
/// with `control_bytes_end_words` set reads differently.
///
/// `detect_with_strict_fallback` asks this over the whole input after every
/// miss, where the detector itself may have stopped after a few tokens. So it
/// folds the two range tests over 64 bytes at a time with no branch per byte,
/// which the compiler vectorizes; an early-exit `any` tests a byte at a time.
pub(crate) fn has_unread_control_byte(input: &[u8]) -> bool {
    let (chunks, rest) = input.as_chunks::<64>();
    for chunk in chunks {
        // `0x01..=0x08` and `0x0E..=0x1F`, as `is_unread_control` reads them.
        let hit = chunk.iter().fold(0_u8, |acc, &b| {
            acc | u8::from(b.wrapping_sub(0x01) < 0x08) | u8::from(b.wrapping_sub(0x0E) < 0x12)
        });
        if hit != 0 {
            return true;
        }
    }
    rest.iter().copied().any(is_unread_control)
}

/// Whether the byte after `preceding` is escaped: an odd run of backslashes
/// ends `preceding`.
fn is_backslash_escaped(preceding: &[u8]) -> bool {
    preceding.iter().rev().take_while(|&&b| b == b'\\').count() % 2 == 1
}

/// Whether the delimiter at `at` is doubled (`''`), which escapes it.
fn is_double_delim_escaped(s: &[u8], at: usize) -> bool {
    s.get(at + 1) == Some(&s[at])
}

fn find_string_delimiter(s: &[u8], from: usize, delim: u8) -> Option<usize> {
    if s.get(from) == Some(&delim) {
        Some(from)
    } else {
        find_byte(s, from, delim)
    }
}

/// Scans a `delim`-quoted string whose body starts `offset` bytes after
/// `pos`. With `offset == 0` the opening quote is the simulated one of
/// [`Quote`].
fn parse_string_core(s: &[u8], pos: usize, st: &mut Token, delim: u8, offset: usize) -> usize {
    let start = pos + offset;
    st.str_open = (offset > 0).then_some(delim);

    let mut qpos = find_string_delimiter(s, start, delim);
    loop {
        match qpos {
            None => {
                // No closing quote: the string runs to the end of input.
                st.assign(TokenType::String, start, &s[start..]);
                st.str_close = None;
                return s.len();
            },
            Some(q) if is_backslash_escaped(&s[start..q]) => {
                qpos = find_string_delimiter(s, q + 1, delim);
            },
            Some(q) if is_double_delim_escaped(s, q) => {
                qpos = find_string_delimiter(s, q + 2, delim);
            },
            Some(q) => {
                st.assign(TokenType::String, start, &s[start..q]);
                st.str_close = Some(delim);
                return q + 1;
            },
        }
    }
}

pub(crate) struct Lexer<'a, L = BuiltinSqlLookup> {
    s: &'a [u8],
    pos: usize,
    pub(crate) quote: Quote,
    pub(crate) dialect: Dialect,
    pub(crate) lookup: L,
    /// Whether the bytes of [`is_unread_control`] are read as blanks, as if
    /// they were spaces: they end words and variables, and they count as the
    /// white space that opens a `--` comment, keeps a number's float suffix
    /// and makes up a blank comment body ([`Self::is_blank`]). Where a token
    /// starts they are skipped either way.
    ///
    /// Inside a quoted token they stay bytes of its value, in a backtick
    /// identifier too unless [`Self::control_bytes_blank_in_backticks`] is set.
    ///
    /// Off by default, as upstream reads them; [`Self::reset`] keeps it. Only
    /// the later readings of an input that missed turn it on (see
    /// `detect_with_strict_fallback`), so they can add a detection but never
    /// remove one.
    pub(crate) control_bytes_end_words: bool,
    /// Whether the bytes of [`is_unread_control`] are spaces in a backtick
    /// identifier, which is looked up whole ([`Self::parse_tick`]), so
    /// `` `if<0x01>exists` `` is the function `IF EXISTS`. Off by default;
    /// [`Self::reset`] keeps it.
    pub(crate) control_bytes_blank_in_backticks: bool,
    pub stats: Stats,
}

impl<'a> Lexer<'a, BuiltinSqlLookup> {
    pub(crate) fn new(s: &'a [u8], quote: Quote, dialect: Dialect) -> Self {
        Self::with_lookup(s, quote, dialect, BUILTIN_SQL_LOOKUP)
    }
}

impl<'a, L: SqlLookup> Lexer<'a, L> {
    pub(crate) fn with_lookup(s: &'a [u8], quote: Quote, dialect: Dialect, lookup: L) -> Self {
        Self {
            s,
            pos: 0,
            quote,
            dialect,
            lookup,
            control_bytes_end_words: false,
            control_bytes_blank_in_backticks: false,
            stats: Stats::default(),
        }
    }

    /// Whether `ch` is white space in a blank comment body: [`is_white`], and
    /// with `control_bytes_end_words` set the bytes of [`is_unread_control`]
    /// too, as the scanners then read them where a `--` comment opens and
    /// after a number's float suffix.
    pub(super) fn is_blank(&self, ch: u8) -> bool {
        is_white(ch) || (self.control_bytes_end_words && is_unread_control(ch))
    }

    pub(crate) fn reset(&mut self, quote: Quote, dialect: Dialect) {
        self.pos = 0;
        self.quote = quote;
        self.dialect = dialect;
        self.stats = Stats::default();
    }

    fn parse_operator1(&self, pos: usize, cur: &mut Token) -> usize {
        cur.assign_char(TokenType::Operator, pos, self.s[pos]);
        pos + 1
    }

    fn parse_other(&self, pos: usize, cur: &mut Token) -> usize {
        cur.assign_char(TokenType::Unknown, pos, self.s[pos]);
        pos + 1
    }

    fn parse_char(&self, pos: usize, cur: &mut Token, ty: TokenType) -> usize {
        cur.assign_char(ty, pos, self.s[pos]);
        pos + 1
    }

    fn parse_eol_comment(&self, pos: usize, cur: &mut Token) -> usize {
        let s = self.s;
        match find_byte(s, pos, b'\n') {
            None => {
                cur.assign(TokenType::Comment, pos, &s[pos..]);
                s.len()
            },
            Some(end) => {
                cur.assign(TokenType::Comment, pos, &s[pos..end]);
                end + 1
            },
        }
    }

    /// In ANSI mode `#` is an operator; in `MySQL` mode it starts an
    /// end-of-line comment, like `--`.
    fn parse_hash(&mut self, pos: usize, cur: &mut Token) -> usize {
        self.stats.comment_hash += 1;
        if self.dialect == Dialect::Mysql {
            self.stats.comment_hash += 1;
            self.parse_eol_comment(pos, cur)
        } else {
            cur.assign_char(TokenType::Operator, pos, b'#');
            pos + 1
        }
    }

    fn parse_dash<const CONTROL: bool>(&mut self, pos: usize, cur: &mut Token) -> usize {
        let s = self.s;

        // Five cases:
        // 1) --[white]    always a SQL comment
        // 2) --[EOF]      a comment
        // 3) --[notwhite] in MySQL, not a comment but two unary operators
        // 4) --[notwhite] a comment for everyone else
        // 5) -[not dash]  '-' is a unary operator
        // With `control_bytes_end_words` set, the unread control bytes are
        // white here, as MySQL opens the comment on a control character too.
        // MySQL also opens it on DEL, which is not a word separator.
        let double_dash = s.get(pos + 1) == Some(&b'-');
        if double_dash
            && s.get(pos + 2).is_none_or(|&next| {
                is_white(next)
                    || (CONTROL && is_unread_control(next))
                    || (next == 0x7F && self.dialect == Dialect::Mysql)
            })
        {
            self.parse_eol_comment(pos, cur)
        } else if double_dash && self.dialect == Dialect::Ansi {
            self.stats.comment_ddx += 1;
            self.parse_eol_comment(pos, cur)
        } else {
            cur.assign_char(TokenType::Operator, pos, b'-');
            pos + 1
        }
    }

    fn parse_slash(&self, pos: usize, cur: &mut Token) -> usize {
        let s = self.s;
        let slen = s.len();
        if pos + 1 == slen || s[pos + 1] != b'*' {
            return self.parse_operator1(pos, cur);
        }

        // Skip over the initial "/*".
        let body = pos + 2;
        let close = find_pair(&s[body..], b'*', b'/').map(|i| body + i);
        let clen = match close {
            // Runs to the end of input.
            None => slen - pos,
            Some(close) => close + 2 - pos,
        };

        // PostgreSQL allows nested comments, which cannot be tokenized this
        // way, and MySQL's "/*!" conditional comments are an automatic ban.
        // So are MariaDB's "/*M!" ones, which upstream reads as plain comments.
        // The nested-comment scan covers the '*' of the closing "*/" too.
        let nested = close.is_some_and(|close| find_pair(&s[body..=close], b'/', b'*').is_some());
        let mysql_conditional = matches!(s.get(body..), Some([b'!', ..] | [b'M', b'!', ..]));
        let ty = if nested || mysql_conditional {
            TokenType::Evil
        } else {
            TokenType::Comment
        };

        cur.assign(ty, pos, &s[pos..pos + clen]);
        pos + clen
    }

    fn parse_backslash(&self, pos: usize, cur: &mut Token) -> usize {
        let s = self.s;
        // MySQL's alias for NULL, "\N" (capital N only).
        if s.get(pos + 1) == Some(&b'N') {
            cur.assign(TokenType::Number, pos, &s[pos..pos + 2]);
            pos + 2
        } else {
            cur.assign_char(TokenType::Backslash, pos, s[pos]);
            pos + 1
        }
    }

    fn parse_operator2(&self, pos: usize, cur: &mut Token) -> usize {
        let s = self.s;
        let slen = s.len();
        if pos + 1 >= slen {
            return self.parse_operator1(pos, cur);
        }

        if s[pos..].starts_with(b"<=>") {
            let operator = &s[pos..pos + 3];
            let kind = self.lookup.lookup_operator(operator).unwrap_or(TokenType::Operator);
            cur.assign(kind, pos, operator);
            return pos + 3;
        }

        let pair = &s[pos..pos + 2];
        if let Some(ty) = self.lookup.lookup_operator(pair) {
            cur.assign(ty, pos, pair);
            return pos + 2;
        }

        if s[pos] == b':' {
            // ':' alone is not an operator.
            cur.assign_char(TokenType::Colon, pos, b':');
            pos + 1
        } else {
            self.parse_operator1(pos, cur)
        }
    }

    /// A string opened by the `'` or `"` at `pos`.
    fn parse_string(&self, pos: usize, cur: &mut Token) -> usize {
        parse_string_core(self.s, pos, cur, self.s[pos], 1)
    }

    /// `PostgreSQL`'s `E'escaped'` and `MySQL`'s `N'national'` strings.
    fn parse_estring<const CONTROL: bool>(&self, pos: usize, cur: &mut Token) -> usize {
        let s = self.s;
        if pos + 2 >= s.len() || s[pos + 1] != b'\'' {
            return self.parse_word::<CONTROL>(pos, cur);
        }
        parse_string_core(s, pos, cur, b'\'', 2)
    }

    /// `U&'unicode'` strings.
    fn parse_ustring<const CONTROL: bool>(&self, pos: usize, cur: &mut Token) -> usize {
        let s = self.s;
        if pos + 2 < s.len() && s[pos + 1] == b'&' && s[pos + 2] == b'\'' {
            let end = self.parse_string(pos + 2, cur);
            cur.str_open = Some(b'u');
            if cur.str_close == Some(b'\'') {
                cur.str_close = Some(b'u');
            }
            end
        } else {
            self.parse_word::<CONTROL>(pos, cur)
        }
    }

    /// Oracle's `q'[...]'` strings, `offset` bytes after `start`.
    fn parse_qstring_core<const CONTROL: bool>(&self, start: usize, offset: usize, cur: &mut Token) -> usize {
        let s = self.s;
        let slen = s.len();
        let pos = start + offset;

        if pos >= slen || (s[pos] != b'q' && s[pos] != b'Q') || pos + 2 >= slen || s[pos + 1] != b'\'' {
            return self.parse_word::<CONTROL>(start, cur);
        }

        let open = s[pos + 2];
        // Upstream compares a `char`, signed on its reference platform, so
        // bytes above 127 are rejected along with the control characters.
        if open.cast_signed() < 33 {
            return self.parse_word::<CONTROL>(start, cur);
        }
        let close = match open {
            b'(' => b')',
            b'[' => b']',
            b'{' => b'}',
            b'<' => b'>',
            other => other,
        };

        let body = pos + 3;
        cur.str_open = Some(b'q');
        match find_pair(&s[body..], close, b'\'') {
            None => {
                cur.assign(TokenType::String, body, &s[body..]);
                cur.str_close = None;
                slen
            },
            Some(end) => {
                cur.assign(TokenType::String, body, &s[body..body + end]);
                cur.str_close = Some(b'q');
                body + end + 2
            },
        }
    }

    fn parse_qstring<const CONTROL: bool>(&self, pos: usize, cur: &mut Token) -> usize {
        self.parse_qstring_core::<CONTROL>(pos, 0, cur)
    }

    /// `MySQL`'s `N'string'` or `Oracle`'s `nq'[...]'`.
    fn parse_nqstring<const CONTROL: bool>(&self, pos: usize, cur: &mut Token) -> usize {
        let s = self.s;
        if pos + 2 < s.len() && s[pos + 1] == b'\'' {
            return self.parse_estring::<CONTROL>(pos, cur);
        }
        self.parse_qstring_core::<CONTROL>(pos, 1, cur)
    }

    /// `b'0101'` and `x'ff'` literals: a number if every byte up to the
    /// closing quote is in `digits`, a plain word otherwise.
    fn parse_radix_string<const CONTROL: bool>(&self, pos: usize, cur: &mut Token, digits: &[bool; 256]) -> usize {
        let s = self.s;
        let slen = s.len();
        if pos + 2 >= slen || s[pos + 1] != b'\'' {
            return self.parse_word::<CONTROL>(pos, cur);
        }

        let wlen = span(&s[pos + 2..], digits);
        if pos + 2 + wlen >= slen || s[pos + 2 + wlen] != b'\'' {
            return self.parse_word::<CONTROL>(pos, cur);
        }
        cur.assign(TokenType::Number, pos, &s[pos..pos + wlen + 3]);
        pos + wlen + 3
    }

    /// SQL Server's `[bracketed words]`.
    fn parse_bword(&self, pos: usize, cur: &mut Token) -> usize {
        let s = self.s;
        match find_byte(s, pos, b']') {
            None => {
                cur.assign(TokenType::Bareword, pos, &s[pos..]);
                s.len()
            },
            Some(end) => {
                cur.assign(TokenType::Bareword, pos, &s[pos..=end]);
                end + 1
            },
        }
    }

    fn parse_word<const CONTROL: bool>(&self, pos: usize, cur: &mut Token) -> usize {
        let s = self.s;
        let word_end = if CONTROL { &WORD_END_WITH_CONTROL } else { &WORD_END };
        let prefix_end = (pos + TOKEN_SIZE).min(s.len());
        let prefix_len = cspan(&s[pos..prefix_end], word_end);
        cur.assign(TokenType::Bareword, pos, &s[pos..pos + prefix_len]);

        // Look inside the word for '.' and '`': if what precedes one is a
        // keyword ("SELECT.1", "SELECT`column`"), the token ends there.
        for i in 0..cur.len {
            let delim = cur.byte(i);
            if delim == b'.' || delim == b'`' {
                match self.lookup.lookup_word(&cur.value()[..i]) {
                    Some(ty) if ty != TokenType::Bareword => {
                        *cur = Token::default();
                        cur.assign(ty, pos, &s[pos..pos + i]);
                        return pos + i;
                    },
                    _ => {},
                }
            }
        }

        // Otherwise look up the whole word, '.' included. A word too long
        // for the token buffer was truncated and is left a bareword.
        let wlen = prefix_len
            + if prefix_len == TOKEN_SIZE {
                cspan(&s[pos + prefix_len..], word_end)
            } else {
                0
            };
        if wlen < TOKEN_SIZE {
            cur.ty = self.lookup.lookup_word(cur.value()).unwrap_or(TokenType::Bareword);
        }
        pos + wlen
    }

    /// `MySQL` backticks: a cross between a string and a bareword.
    fn parse_tick(&self, pos: usize, cur: &mut Token) -> usize {
        let end = parse_string_core(self.s, pos, cur, b'`', 1);
        if self.control_bytes_blank_in_backticks {
            cur.blank(is_unread_control);
        }
        cur.ty = if self.lookup.lookup_word(cur.value()) == Some(TokenType::Function) {
            TokenType::Function
        } else {
            TokenType::Bareword
        };
        end
    }

    fn parse_var<const CONTROL: bool>(&self, start: usize, cur: &mut Token) -> usize {
        let s = self.s;
        let mut pos = start + 1;

        // Move past an optional second '@'.
        if s.get(pos) == Some(&b'@') {
            pos += 1;
            cur.count = 2;
        } else {
            cur.count = 1;
        }

        // MySQL allows @@`version` and @'quoted' names.
        match s.get(pos) {
            Some(b'`') => {
                let end = self.parse_tick(pos, cur);
                cur.ty = TokenType::Variable;
                return end;
            },
            Some(b'\'' | b'"') => {
                let end = self.parse_string(pos, cur);
                cur.ty = TokenType::Variable;
                return end;
            },
            _ => {},
        }

        let xlen = if CONTROL {
            cspan(&s[pos..], &VARIABLE_END_WITH_CONTROL)
        } else {
            cspan(&s[pos..], &VARIABLE_END)
        };
        cur.assign(TokenType::Variable, pos, &s[pos..pos + xlen]);
        pos + xlen
    }

    fn parse_money<const CONTROL: bool>(&self, pos: usize, cur: &mut Token) -> usize {
        let s = self.s;
        let slen = s.len();

        if pos + 1 == slen {
            cur.assign_char(TokenType::Bareword, pos, b'$');
            return slen;
        }

        // $1,000.00 or $1.000,00 are fine; so is $....,,,111.
        let xlen = span(&s[pos + 1..], &MONEY_DIGITS);
        if xlen == 1 && s[pos + 1] == b'.' {
            // "$." is parsed as a word.
            return self.parse_word::<CONTROL>(pos, cur);
        }
        if xlen > 0 {
            cur.assign(TokenType::Number, pos, &s[pos..pos + 1 + xlen]);
            return pos + 1 + xlen;
        }

        if s[pos + 1] == b'$' {
            // "$$": a string that runs to the next "$$".
            let body = pos + 2;
            cur.str_open = Some(b'$');
            return match find_pair(&s[body..], b'$', b'$') {
                None => {
                    cur.assign(TokenType::String, body, &s[body..]);
                    cur.str_close = None;
                    slen
                },
                Some(end) => {
                    cur.assign(TokenType::String, body, &s[body..body + end]);
                    cur.str_close = Some(b'$');
                    body + end + 2
                },
            };
        }

        // Neither a number nor "$$": maybe a PostgreSQL "$tag$ ... $tag$".
        let xlen = span(&s[pos + 1..], &LETTERS);
        if xlen == 0 || pos + xlen + 1 == slen || s[pos + xlen + 1] != b'$' {
            // "$" followed by something else: emit it alone and move on.
            cur.assign_char(TokenType::Bareword, pos, b'$');
            return pos + 1;
        }

        let body = pos + xlen + 2;
        let tag = &s[pos..body];
        cur.str_open = Some(b'$');
        match find_slice(&s[body..], tag) {
            None => {
                cur.assign(TokenType::String, body, &s[body..]);
                cur.str_close = None;
                slen
            },
            Some(end) => {
                cur.assign(TokenType::String, body, &s[body..body + end]);
                cur.str_close = Some(b'$');
                body + end + tag.len()
            },
        }
    }

    fn parse_number<const CONTROL: bool>(&self, start: usize, cur: &mut Token) -> usize {
        let s = self.s;
        let slen = s.len();
        let mut pos = start;

        if s[pos] == b'0' && pos + 1 < slen {
            let digits = match s[pos + 1] {
                b'X' | b'x' => Some(&HEX_DIGITS),
                b'B' | b'b' => Some(&BINARY_DIGITS),
                _ => None,
            };
            if let Some(digits) = digits {
                let xlen = span(&s[pos + 2..], digits);
                let ty = if xlen == 0 {
                    TokenType::Bareword
                } else {
                    TokenType::Number
                };
                cur.assign(ty, pos, &s[pos..pos + 2 + xlen]);
                return pos + 2 + xlen;
            }
        }

        while pos < slen && s[pos].is_ascii_digit() {
            pos += 1;
        }

        if pos < slen && s[pos] == b'.' {
            pos += 1;
            while pos < slen && s[pos].is_ascii_digit() {
                pos += 1;
            }
            if pos - start == 1 {
                // Only the '.' was read.
                cur.assign_char(TokenType::Dot, start, b'.');
                return pos;
            }
        }

        let mut have_e = false;
        let mut have_exp = false;
        if pos < slen && (s[pos] == b'E' || s[pos] == b'e') {
            have_e = true;
            pos += 1;
            if pos < slen && (s[pos] == b'+' || s[pos] == b'-') {
                pos += 1;
            }
            while pos < slen && s[pos].is_ascii_digit() {
                have_exp = true;
                pos += 1;
            }
        }

        // Oracle's float and double suffixes. "1.2f" at the end of input,
        // before whitespace (with `CONTROL`, an unread control byte too) or ';'
        // keeps the suffix; "1fUNION" is read as "1f UNION"; anything else
        // ("123FROM") leaves it for the next token.
        if pos < slen && matches!(s[pos], b'd' | b'D' | b'f' | b'F') {
            let keeps_suffix = match s.get(pos + 1) {
                None => true,
                Some(&next) => {
                    is_white(next) || (CONTROL && is_unread_control(next)) || matches!(next, b';' | b'u' | b'U')
                },
            };
            if keeps_suffix {
                pos += 1;
            }
        }

        // "1.e", "10.10E" and ".E" have an exponent marker but no exponent.
        // MySQL ignores them while parsing ("1.e(1)" is "(1)"), so they are
        // dropped here too rather than turned into a number.
        if !have_e || have_exp {
            cur.assign(TokenType::Number, start, &s[start..pos]);
        }
        pos
    }

    /// Reads the next token into `cur`, clearing it first. Returns whether
    /// there was a token.
    ///
    /// Folding has tokens written straight into its slots with this:
    /// handing them over by value is a good part of what tokenizing costs.
    #[inline]
    pub(crate) fn next_into(&mut self, cur: &mut Token) -> bool {
        // Two copies of the scanners, chosen once per token, so that
        // upstream's reading tests no flag in its loops: testing it there made
        // long inputs a third slower (`scaling`'s `attack_after_whitespace`).
        if self.control_bytes_end_words {
            self.next_into_with::<true>(cur)
        } else {
            self.next_into_with::<false>(cur)
        }
    }

    /// [`Self::next_into`], with `CONTROL` for `control_bytes_end_words`.
    #[inline]
    fn next_into_with<const CONTROL: bool>(&mut self, cur: &mut Token) -> bool {
        let s = self.s;
        *cur = Token::default();

        // At the start of input in a quoted context, pretend the input
        // opens with that quote.
        if self.pos == 0
            && !s.is_empty()
            && let Some(delim) = self.quote.delimiter()
        {
            self.pos = parse_string_core(s, 0, cur, delim, 0);
            self.stats.tokens += 1;
            return true;
        }

        while self.pos < s.len() {
            let pos = self.pos;
            self.pos = match Parser::for_byte(s[pos]) {
                Parser::White => pos + 1,
                Parser::Operator1 => self.parse_operator1(pos, cur),
                Parser::Operator2 => self.parse_operator2(pos, cur),
                Parser::Other => self.parse_other(pos, cur),
                Parser::Char(ty) => self.parse_char(pos, cur, ty),
                Parser::Hash => self.parse_hash(pos, cur),
                Parser::Dash => self.parse_dash::<CONTROL>(pos, cur),
                Parser::Slash => self.parse_slash(pos, cur),
                Parser::Backslash => self.parse_backslash(pos, cur),
                Parser::String => self.parse_string(pos, cur),
                Parser::Word => self.parse_word::<CONTROL>(pos, cur),
                Parser::Var => self.parse_var::<CONTROL>(pos, cur),
                Parser::Number => self.parse_number::<CONTROL>(pos, cur),
                Parser::Tick => self.parse_tick(pos, cur),
                Parser::Ustring => self.parse_ustring::<CONTROL>(pos, cur),
                Parser::Qstring => self.parse_qstring::<CONTROL>(pos, cur),
                Parser::Nqstring => self.parse_nqstring::<CONTROL>(pos, cur),
                Parser::Xstring => self.parse_radix_string::<CONTROL>(pos, cur, &HEX_DIGITS),
                Parser::Bstring => self.parse_radix_string::<CONTROL>(pos, cur, &BINARY_DIGITS),
                Parser::Estring => self.parse_estring::<CONTROL>(pos, cur),
                Parser::Bword => self.parse_bword(pos, cur),
                Parser::Money => self.parse_money::<CONTROL>(pos, cur),
            };

            if cur.ty != TokenType::Null {
                self.stats.tokens += 1;
                return true;
            }
        }
        false
    }
}

impl<L: SqlLookup> Iterator for Lexer<'_, L> {
    type Item = Token;

    fn next(&mut self) -> Option<Token> {
        let mut token = Token::default();
        self.next_into(&mut token).then_some(token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_byte_operator_preserves_the_default_span() {
        let mut lexer = Lexer::new(b" <=> ", Quote::None, Dialect::Ansi);
        assert!(
            lexer
                .next()
                .is_some_and(|token| token.ty == TokenType::Operator && token.value() == b"<=>")
        );
        assert!(lexer.next().is_none());
    }

    #[test]
    fn parse_string_skips_escaped_and_doubled_delimiters() {
        let input = b"'\\''''x";
        let mut token = Token::default();

        assert_eq!(parse_string_core(input, 0, &mut token, b'\'', 1), 6);
        assert_eq!(token.value(), [b'\\', b'\'', b'\'', b'\'']);
        assert_eq!(token.str_open, Some(b'\''));
        assert_eq!(token.str_close, Some(b'\''));
    }

    #[test]
    fn repeated_and_dot_words_keep_token_contents_and_positions() {
        const REPEATS: usize = 8_192;
        let input = b"AND.".repeat(REPEATS);
        let tokens: Vec<_> = Lexer::new(&input, Quote::None, Dialect::Ansi).collect();

        assert_eq!(tokens.len(), REPEATS * 2);
        for (index, pair) in tokens.as_chunks::<2>().0.iter().enumerate() {
            let keyword = &pair[0];
            assert_eq!(keyword.ty, TokenType::LogicOperator);
            assert_eq!(keyword.pos, index * 4);
            assert_eq!(keyword.value(), b"AND");

            let dot = &pair[1];
            assert_eq!(dot.ty, TokenType::Dot);
            assert_eq!(dot.pos, index * 4 + 3);
            assert_eq!(dot.value(), b".");
        }
    }

    /// The token types of `input`, with `control_bytes_end_words` set as given.
    fn kinds(input: &[u8], dialect: Dialect, control_bytes_end_words: bool) -> Vec<TokenType> {
        let mut lexer = Lexer::new(input, Quote::None, dialect);
        lexer.control_bytes_end_words = control_bytes_end_words;
        lexer.map(|token| token.ty).collect()
    }

    #[test]
    fn control_tables_add_exactly_the_unread_control_bytes() {
        for byte in 0..=u8::MAX {
            let at = usize::from(byte);
            assert_eq!(
                WORD_END_WITH_CONTROL[at],
                WORD_END[at] || is_unread_control(byte),
                "{byte:#04x}"
            );
            assert_eq!(
                VARIABLE_END_WITH_CONTROL[at],
                VARIABLE_END[at] || is_unread_control(byte),
                "{byte:#04x}"
            );
            // The bytes skipped as white space before a token that a word reads
            // on through, but for 0x7F.
            let unread = Parser::for_byte(byte) == Parser::White && !WORD_END[at] && byte != 0x7F;
            assert_eq!(has_unread_control_byte(&[byte]), unread, "{byte:#04x}");
        }
        assert!(!has_unread_control_byte(b""));
        assert!(!has_unread_control_byte(b"1 or\t1=1\r\n\x7f\0\xa0"));
        assert!(has_unread_control_byte(b"plain text\x1f"));
    }

    #[test]
    fn control_byte_scan_finds_every_byte_in_and_after_whole_chunks() {
        // Two whole 64-byte chunks and a remainder of two: each byte value at
        // the edges of each part, in a filler that holds none of them.
        let mut input = [b'a'; 130];
        for byte in 0..=u8::MAX {
            for at in [0, 1, 62, 63, 64, 127, 128, 129] {
                input[at] = byte;
                assert_eq!(
                    has_unread_control_byte(&input),
                    is_unread_control(byte),
                    "{byte:#04x} at {at}"
                );
                input[at] = b'a';
            }
        }
        // Only whole chunks, and a chunk holding every other byte value.
        assert!(has_unread_control_byte(&[[b'a'; 127].as_slice(), b"\x1f"].concat()));
        let others: Vec<u8> = (0..=u8::MAX).filter(|&byte| !is_unread_control(byte)).collect();
        assert!(others.len() > 64);
        assert!(!has_unread_control_byte(&others));
    }

    #[test]
    fn unread_control_bytes_are_blanks_only_when_set() {
        let spaced = kinds(b"1 or 1=1", Dialect::Ansi, false);
        for byte in 0x01..=0x1F {
            let input = [b"1".as_slice(), &[byte], b"or", &[byte], b"1=1"].concat();
            // Set, every one of them ends the word as a space does.
            assert_eq!(kinds(&input, Dialect::Ansi, true), spaced, "{byte:#04x}");
            // Upstream reads on through those that are not white space.
            assert_eq!(
                kinds(&input, Dialect::Ansi, false) == spaced,
                is_white(byte),
                "{byte:#04x}"
            );
        }
        assert_eq!(
            kinds(b"1\x01or\x011=1", Dialect::Ansi, false),
            [
                TokenType::Number,
                TokenType::Bareword,
                TokenType::Operator,
                TokenType::Number
            ]
        );

        // A variable, a MySQL "--" comment and a float suffix read them as a
        // space too.
        for (input, spaced, dialect) in [
            (b"@x\x1for\x1f1".as_slice(), b"@x or 1".as_slice(), Dialect::Ansi),
            (b"--\x01x", b"-- x", Dialect::Mysql),
            (b"1f\x0eunion", b"1f union", Dialect::Ansi),
        ] {
            assert_eq!(
                kinds(input, dialect, true),
                kinds(spaced, dialect, false),
                "{}",
                input.escape_ascii()
            );
            assert_ne!(
                kinds(input, dialect, false),
                kinds(spaced, dialect, false),
                "{}",
                input.escape_ascii()
            );
        }

        // Neither 0x7F nor the body of a string changes.
        for input in [b"1\x7for\x7f1=1".as_slice(), b"'a\x01b' x"] {
            assert_eq!(
                kinds(input, Dialect::Ansi, true),
                kinds(input, Dialect::Ansi, false),
                "{}",
                input.escape_ascii()
            );
        }
        let string = Lexer::new(b"'a\x01b'", Quote::None, Dialect::Ansi).next();
        assert_eq!(string.as_ref().map(Token::value), Some(b"a\x01b".as_slice()));
    }

    #[test]
    fn reset_keeps_control_bytes_end_words() {
        let mut lexer = Lexer::new(b"or\x01x", Quote::None, Dialect::Ansi);
        lexer.control_bytes_end_words = true;
        lexer.reset(Quote::None, Dialect::Mysql);
        assert!(lexer.control_bytes_end_words);
        assert_eq!(lexer.next().map(|token| token.ty), Some(TokenType::LogicOperator));
    }
}
