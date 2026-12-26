// Copyright 2009 The Go Authors. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! The part of Go's `encoding/xml` `Decoder` (`src/encoding/xml/xml.go`) that Go
//! Coraza's XML body processor uses, set up as it sets it up: `Strict` off, but without the HTML elements as
//! `AutoClose`, which closes them where they open and so refuses `<link>https://e/</link>`. Name spaces aren't
//! translated, since the body processor reads no names. Unlike Go, it also refuses what would make a backend's parser
//! see other text than it does: a reference that is not to a predefined entity or a character, a
//! DOCTYPE with more than its name and comments, any other directive, and a character XML does
//! not allow in a comment or instruction; and it tells an input that ends within a token, which
//! loses the token, from one that ends between two. Where a body limit cut the input, a reference or an unquoted
//! attribute value it ends in ends there instead, as written.

use std::fmt;

use super::{
    Limits,
    tables::{FIRST, HTML_VOID, SECOND},
};
use crate::{
    body_processors::budget::{self, MemoryBudget, RULE_RESERVE_AFTER_STOP_BYTES, push_growth},
    collection::{ALLOCATION_OVERHEAD_BYTES, Growth, allocation_bytes},
};

/// An element's name as written: `prefix:local`, or `local` alone
#[derive(Debug, Clone)]
pub(super) struct Name {
    /// Namespace prefix before the colon, if present.
    space: String,
    /// Element name after the colon, or the full name without a prefix.
    local: String,
}

impl Name {
    /// Whether it is that of an HTML element that is always empty, in any case and with any prefix.
    pub(super) fn is_void(&self) -> bool {
        HTML_VOID.iter().any(|html| equal_fold(html, &self.local))
    }
}

/// What [`Decoder::token`] reads, as far as the body processor needs it
#[derive(Debug)]
pub(super) enum Token {
    /// A start tag; the values of its attributes went to the sink as they were read
    Start {
        /// Parsed element name.
        name: Name,
    },

    /// An end tag, or the end of an element that the end tag of an outer one closes
    End(Name),

    /// Text, from character data or a CDATA section, its references replaced
    CharData(String),

    /// A comment, processing instruction or directive
    Other,
}

/// Why [`Decoder::token`] can't read on
#[derive(Debug)]
pub(super) enum DecodeError {
    /// Reading on would take the decoder past the memory budget its host set; there is no Go counterpart.
    MemoryBudget {
        /// The budget the host set, in bytes.
        budget: usize,
    },

    /// Reading on would publish more values than the argument limit allows; there is no Go counterpart.
    ArgumentLimit {
        /// The limit, in values.
        limit: usize,
    },

    /// The input ended within an element, or within a token, which is then lost: Go's `SyntaxError` "unexpected EOF".
    /// A reference, or an unquoted attribute value, is no such token where a body limit cut the input: it ends
    /// there instead.
    UnexpectedEof {
        /// Current one-based line number.
        line: usize,
        /// Whether it ended within a token rather than between two.
        in_token: bool,
    },

    /// Go's `SyntaxError`: what's wrong, on which line (from 1)
    Syntax {
        /// Current one-based line number.
        line: usize,
        /// Description of the malformed input.
        message: String,
    },

    /// The `<?xml ...?>` declaration is of a version or an encoding Go doesn't read
    Declaration(String),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::MemoryBudget { budget } => {
                write!(f, "parsed XML exceeds the {budget} byte body memory budget")
            },
            DecodeError::ArgumentLimit { limit } => {
                write!(f, "parsed XML exceeds the {limit} value argument limit")
            },
            DecodeError::UnexpectedEof { line, .. } => {
                write!(f, "XML syntax error on line {line}: unexpected EOF")
            },
            DecodeError::Syntax { line, message } => {
                write!(f, "XML syntax error on line {line}: {message}")
            },
            DecodeError::Declaration(message) => f.write_str(message),
        }
    }
}

/// Where [`Decoder::text`] stops
#[derive(Clone, Copy, PartialEq)]
enum TextEnd {
    /// Character data: at the next `<`
    Markup,
    /// An attribute value: at its closing quote
    Quote(u8),
    /// A CDATA section: at `]]>`
    Cdata,
}

/// Reads an XML document's tokens, as Go's `Decoder.Token` does.
pub(super) struct Decoder<'a> {
    /// Input document bytes.
    input: &'a [u8],
    /// Byte offset of the next input byte.
    offset: usize,
    /// One-based line number at the current offset.
    line: usize,
    /// The names of the elements open, innermost last
    open: Vec<Name>,
    /// The end tag to give before reading on: the end of `<a/>`, or one that closed an
    /// element of another name first (Go's `needClose` and `toClose`)
    pending_end: Option<Name>,
    /// What `pending_end` was charged while it waits, which a limited budget keeps reserved until the name is read
    /// again: a long mismatched end tag name is held across tokens, after the scratch it was read in was given back
    pending_charged: usize,
    /// The memory its host allows it, which charges everything the decoder holds, values and scratch alike
    memory: MemoryBudget,
    /// The most values the sink may hold, and elements that may be open
    limits: Limits,
    /// Whether a body limit cut the input: a reference or an unquoted attribute value it ends in then ends there, as
    /// written
    cut: bool,
    /// Stack entries already charged against `memory`: the stack's high-water mark, as it never shrinks
    open_charged: usize,
    /// Scratch bytes charged against `memory` since the token began, given back when it ends
    scratch: usize,
    /// Attribute values the last start tag read has handed over, which it takes back if it is not opened; `None`
    /// once anything else is read
    tag_attributes: Option<usize>,
    /// Whether an element has started, after which no directive is accepted
    past_prolog: bool,
    /// The first error that keeps the values read: an `&` that starts no reference, or nesting past the depth limit
    kept_error: Option<DecodeError>,
    /// Where the attribute values with a tab or a line end in them start, for
    /// [`Decoder::publish_normalized_attributes`]
    with_blanks: Vec<usize>,
    /// The error for a budget with no room to keep where one of them starts
    lost_blanks: Option<DecodeError>,
    /// Where the token read last begins
    token_start: usize,
    /// Bytes of the names of the elements open now
    open_name_bytes: usize,
    /// The most `open_name_bytes` has reached, which is what has been charged for names
    name_bytes_charged: usize,
}

/// Bytes the names of an open element hold: those in the stack and the ones of the token that opened it, which the
/// caller still holds.
fn name_bytes(name: &Name) -> usize {
    name.local
        .len()
        .saturating_add(name.space.len())
        .saturating_mul(2)
        .saturating_add(4 * ALLOCATION_OVERHEAD_BYTES)
}

/// How much of a value an error message quotes when the decoder has a budget to keep.
const EXCERPT_BYTES: usize = 64;

impl<'a> Decoder<'a> {
    /// Create a decoder over an XML document that holds what it reads within the host's `memory` budget: it reads
    /// ahead to size what it is about to allocate, and charges that first. An unlimited budget changes nothing.
    /// A sink that holds as many values as `limits` allows takes no more. `cut` tells that a body limit discarded the
    /// rest of the body, which ends the input where the document did not.
    pub(super) fn new(input: &'a [u8], memory: MemoryBudget, limits: Limits, cut: bool) -> Self {
        Self {
            input,
            offset: 0,
            line: 1,
            open: Vec::new(),
            pending_end: None,
            pending_charged: 0,
            memory,
            limits,
            cut,
            open_charged: 0,
            scratch: 0,
            tag_attributes: None,
            past_prolog: false,
            kept_error: None,
            with_blanks: Vec::new(),
            lost_blanks: None,
            token_start: 0,
            open_name_bytes: 0,
            name_bytes_charged: 0,
        }
    }

    /// Gives back `bytes` that [`Decoder::reserve`] reserved beyond what a stored value keeps.
    pub(super) fn release(&mut self, bytes: usize) {
        self.memory.refund(bytes);
    }

    /// Reserves `bytes` of the host's memory budget, which is a no-op without one. The list of the values to normalize
    /// gives way where they fit without it, so that it never costs a value as written.
    ///
    /// # Errors
    ///
    /// [`DecodeError::MemoryBudget`] when the budget cannot cover it. The budget is not reduced then.
    pub(super) fn reserve(&mut self, bytes: usize) -> Result<(), DecodeError> {
        if self.memory.charge(bytes) {
            return Ok(());
        }
        let list = allocation_bytes(self.with_blanks.capacity().saturating_mul(size_of::<usize>()));
        if !self.memory.charge(bytes.saturating_sub(list)) {
            return Err(self.over_budget());
        }
        self.memory.refund(list.saturating_sub(bytes));
        self.with_blanks = Vec::new();
        self.lost_blanks = Some(self.over_budget());
        Ok(())
    }

    /// The error for what the memory budget has no room for.
    fn over_budget(&self) -> DecodeError {
        DecodeError::MemoryBudget {
            budget: self.memory.limit(),
        }
    }

    /// Admits one more value into a sink that holds `count`.
    ///
    /// # Errors
    ///
    /// [`DecodeError::ArgumentLimit`] when the sink already holds as many as the limit allows.
    pub(super) fn admit(&self, count: usize) -> Result<(), DecodeError> {
        if count < self.limits.values {
            Ok(())
        } else {
            Err(DecodeError::ArgumentLimit {
                limit: self.limits.values,
            })
        }
    }

    /// Whether the host set a memory budget, which is when the decoder looks ahead to size its scratch.
    fn is_limited(&self) -> bool {
        self.memory.is_limited()
    }

    /// What storing a value of `len` bytes takes, asked only when there is a budget to charge it to: what `cost` says
    /// for its length, and the buffer of `capacity` it was read into, which is held beside the copy of its length the
    /// collection trims it to.
    pub(super) fn cost(&self, len: usize, capacity: usize, cost: impl FnOnce(usize) -> Growth) -> Growth {
        if !self.is_limited() {
            return Growth::default();
        }
        let read_into = allocation_bytes(capacity);
        let read_into = if read_into > allocation_bytes(len) {
            read_into
        } else {
            0
        };
        cost(len).plus(Growth {
            grown: read_into,
            freed: read_into,
        })
    }

    /// Reserves `bytes` for a buffer the decoder is about to fill. It stays reserved until
    /// [`Decoder::release_scratch_to`], which every token does at its end.
    fn scratch(&mut self, bytes: usize) -> Result<(), DecodeError> {
        self.reserve(bytes)?;
        self.scratch = self.scratch.saturating_add(bytes);
        Ok(())
    }

    /// Gives back what [`Decoder::scratch`] reserved since the scratch was `mark`, all of it for `0`: the buffers it
    /// covered are gone, or are now values, which the caller charges for itself.
    fn release_scratch_to(&mut self, mark: usize) {
        let release = self.scratch.saturating_sub(mark);
        self.memory.refund(release);
        self.scratch = mark;
    }

    /// What to reserve for a buffer about to be read: nothing without a budget, as it then grows while it is filled,
    /// and with one `bound`, the most it can take, charged as scratch first.
    fn scratch_for(&mut self, bound: impl FnOnce(&Self) -> usize) -> Result<usize, DecodeError> {
        if !self.is_limited() {
            return Ok(0);
        }
        let bound = bound(self);
        self.scratch(bound.saturating_add(ALLOCATION_OVERHEAD_BYTES))?;
        Ok(bound)
    }

    /// The length of the input from the offset to the first byte `stop` accepts, or to its end.
    fn run_len(&self, stop: impl Fn(u8) -> bool) -> usize {
        let rest = self.input.get(self.offset..).unwrap_or_default();
        rest.iter().position(|&b| stop(b)).unwrap_or(rest.len())
    }

    /// The length of the input from the offset through the first `end`, or to its end.
    fn through(&self, end: &[u8]) -> usize {
        let rest = self.input.get(self.offset..).unwrap_or_default();
        memchr::memmem::find(rest, end).map_or(rest.len(), |at| at.saturating_add(end.len()))
    }

    /// The most bytes the text read up to `end` can take: the input up to its end, which references and line
    /// ends only shorten.
    fn text_bound(&self, end: TextEnd) -> usize {
        let rest = self.input.get(self.offset..).unwrap_or_default();
        match end {
            TextEnd::Markup => memchr::memchr(b'<', rest).unwrap_or(rest.len()),
            TextEnd::Quote(quote) => memchr::memchr2(quote, b'<', rest).unwrap_or(rest.len()),
            TextEnd::Cdata => self.through(b"]]>"),
        }
    }

    /// The next token, or `None` at the end of the input when no element is open, or at a start tag nested past the
    /// depth limit, which `kept_error` then reports.
    ///
    /// An end tag closes the elements open until one of its local name.
    ///
    /// # Errors
    ///
    /// If the input is malformed as Go's decoder reads it, with `Strict` off, or ends
    /// within a token or an element.
    pub(super) fn token(&mut self, sink: &mut dyn super::Sink) -> Result<Option<Token>, DecodeError> {
        let token = self.next_checked_token(sink);
        self.release_scratch_to(0);
        token
    }

    /// [`Decoder::token`], before the scratch it reserved is given back.
    fn next_checked_token(&mut self, sink: &mut dyn super::Sink) -> Result<Option<Token>, DecodeError> {
        let token = match self.raw_token(sink)? {
            Some(token) => token,
            None if self.open.is_empty() => return Ok(None),
            None => {
                return Err(DecodeError::UnexpectedEof {
                    line: self.line,
                    in_token: false,
                });
            },
        };
        Ok(Some(match token {
            Token::Start { name } => {
                if self.open.len() >= self.limits.depth {
                    // What was read is kept for the rules, as for a bad reference, but nothing is read on.
                    let error = self.syntax_error("max recursion reached while reading xml object");
                    self.kept_error.get_or_insert(error);
                    return Ok(None);
                }
                // Each level is held until it closes: its entry in the stack, which keeps its capacity, and its names.
                if self.open.len() >= self.open_charged {
                    // Two entries a level pay for the grown stack, the first allocation's four at level one; the old
                    // one beside it while it grows is covered by `name_bytes` of the levels below, their tokens gone.
                    self.reserve(match self.open_charged {
                        0 => allocation_bytes(4 * size_of::<Name>()),
                        1 => 0,
                        _ => 2 * size_of::<Name>(),
                    })?;
                    self.open_charged = self.open.len().saturating_add(1);
                }
                self.open_name_bytes = self.open_name_bytes.saturating_add(name_bytes(&name));
                if self.open_name_bytes > self.name_bytes_charged {
                    self.reserve(self.open_name_bytes - self.name_bytes_charged)?;
                    self.name_bytes_charged = self.open_name_bytes;
                }
                self.past_prolog = true;
                self.open.push(name.clone());
                Token::Start { name }
            },
            Token::End(name) => Token::End(self.pop_element(name)?),
            token => token,
        }))
    }

    /// Closes the innermost element for the end tag `name`, and gives the name of the
    /// element it closed. An end tag of another local name closes it all the same, and is
    /// read again for the next element out (Go's `popElement`, not `Strict`).
    fn pop_element(&mut self, name: Name) -> Result<Name, DecodeError> {
        let Some(open) = self.open.pop() else {
            let shown = self.shown(&name.local);
            return Err(self.syntax_error(format!("unexpected end element </{shown}>")));
        };
        self.open_name_bytes = self.open_name_bytes.saturating_sub(name_bytes(&open));
        if open.local != name.local {
            self.hold_end(name, true)?;
            return Ok(open);
        }
        if open.space != name.space {
            let space = if name.space.is_empty() { r#""""# } else { &name.space };
            let (open_local, open_space) = (self.shown(&open.local), self.shown(&open.space));
            let (local, space) = (self.shown(&name.local), self.shown(space));
            return Err(self.syntax_error(format!(
                "element <{open_local}> in space {open_space} closed by </{local}> in space {space}"
            )));
        }
        Ok(name)
    }

    /// The next token as written (Go's `rawToken`), or `None` at the end of the input.
    fn raw_token(&mut self, sink: &mut dyn super::Sink) -> Result<Option<Token>, DecodeError> {
        // A start tag that a token follows was opened, and keeps its attributes.
        self.tag_attributes = None;
        self.token_start = self.offset;
        if let Some(name) = self.pending_end.take() {
            // The name is a token now, which holds it until the token ends and gives its scratch back.
            self.scratch = self.scratch.saturating_add(std::mem::take(&mut self.pending_charged));
            return Ok(Some(Token::End(name)));
        }
        let Some(b) = self.getc() else {
            return Ok(None);
        };
        if b != b'<' {
            self.ungetc();
            return Ok(Some(Token::CharData(self.text(TextEnd::Markup, false)?)));
        }
        let token = match self.mustgetc()? {
            b'/' => {
                let name = self
                    .nsname()?
                    .ok_or_else(|| self.syntax_error("expected element name after </"))?;
                self.space();
                if self.mustgetc()? != b'>' {
                    let shown = self.shown(&name.local);
                    return Err(self.syntax_error(format!("invalid characters between </{shown} and >")));
                }
                Token::End(name)
            },
            b'?' => {
                self.processing_instruction()?;
                Token::Other
            },
            b'!' => match self.mustgetc()? {
                b'-' => {
                    self.comment()?;
                    Token::Other
                },
                b'[' => {
                    for &expected in b"CDATA[" {
                        if self.mustgetc()? != expected {
                            return Err(self.syntax_error("invalid <![ sequence"));
                        }
                    }
                    Token::CharData(self.text(TextEnd::Cdata, false)?)
                },
                first => {
                    self.directive(first)?;
                    Token::Other
                },
            },
            _ => {
                self.ungetc();
                self.start_tag(sink)?
            },
        };
        Ok(Some(token))
    }

    /// Reads a processing instruction, after its `<?`, and checks it if it is an `xml` declaration, in any case.
    fn processing_instruction(&mut self) -> Result<(), DecodeError> {
        let target = self
            .name()?
            .ok_or_else(|| self.syntax_error("expected target name after <?"))?;
        self.space();
        // Only the declaration's content is read, so any other instruction is skipped without buffering it.
        let keep = target.eq_ignore_ascii_case("xml");
        let mut content = Vec::new();
        if keep {
            content.reserve_exact(self.scratch_for(|decoder| decoder.through(b"?>"))?);
        }
        let (mut b0, mut b1) = (0, 0);
        loop {
            let b = self.mustgetc()?;
            if b1 == b'?' && b == b'>' {
                break;
            }
            self.skippable(b0, b1, b)?;
            if keep {
                content.push(b);
            }
            (b0, b1) = (b1, b);
        }
        content.pop();
        self.declaration(&content)
    }

    /// Checks every pseudo-attribute of an `xml` declaration's `content`, which is empty for any other instruction.
    ///
    /// # Errors
    ///
    /// A version other than 1.0, an encoding other than UTF-8, which a backend may decode into text this parser never
    /// sees, a `standalone` other than `yes` or `no`, and anything else that is not one of these with a quoted value.
    fn declaration(&mut self, content: &[u8]) -> Result<(), DecodeError> {
        let mut rest = content.trim_ascii();
        while !rest.is_empty() {
            let Some([name, value, after]) = pseudo_attribute(rest) else {
                return Err(self.syntax_error("malformed XML declaration"));
            };
            // Quoted as Go's %q quotes, but for unprintable characters, escaped as Rust escapes
            // them, and bytes that aren't UTF-8, replaced
            match name {
                b"version" if value != b"1.0" => {
                    let shown = self.excerpt(value)?;
                    return Err(DecodeError::Declaration(format!(
                        "xml: unsupported version {shown:?}; only version 1.0 is supported",
                    )));
                },
                b"encoding" if !value.eq_ignore_ascii_case(b"utf-8") => {
                    let shown = self.excerpt(value)?;
                    return Err(DecodeError::Declaration(format!(
                        "xml: encoding {shown:?} declared but Decoder.CharsetReader is nil",
                    )));
                },
                b"version" | b"encoding" => {},
                // Any other value could hold a `>`, where libxml2 in recover mode ends the declaration.
                b"standalone" if matches!(value, b"yes" | b"no") => {},
                _ => return Err(self.syntax_error("malformed XML declaration")),
            }
            rest = after.trim_ascii_start();
        }
        Ok(())
    }

    /// Keeps `name` as the end tag to give before reading on, charging what it holds while it waits when there is a
    /// budget. A name that is the token being read, and so no longer held as one, takes over the scratch it was read
    /// in (`moved`), which would be given back at the token's end while the name is still alive; one that is a copy
    /// of a name the token keeps is charged on its own.
    fn hold_end(&mut self, name: Name, moved: bool) -> Result<(), DecodeError> {
        if self.is_limited() {
            let bytes = name
                .local
                .len()
                .saturating_add(name.space.len())
                .saturating_add(2 * ALLOCATION_OVERHEAD_BYTES);
            let taken = if moved { bytes.min(self.scratch) } else { 0 };
            self.reserve(bytes.saturating_sub(taken))?;
            self.scratch = self.scratch.saturating_sub(taken);
            self.pending_charged = self.pending_charged.saturating_add(bytes);
        }
        self.pending_end = Some(name);
        Ok(())
    }

    /// `text` as an error message quotes it: all of it, as Go does, unless there is a budget, which bounds what the
    /// message keeps to the first [`EXCERPT_BYTES`] bytes (ended at a character boundary) and a marker for the rest.
    /// The message outlives the scratch the name was read in, and is stored more than once, so it cannot be the
    /// size of the input.
    fn shown<'t>(&self, text: &'t str) -> std::borrow::Cow<'t, str> {
        if self.is_limited() {
            budget::excerpt(text, EXCERPT_BYTES)
        } else {
            std::borrow::Cow::Borrowed(text)
        }
    }

    /// `bytes` as text for an error message. Without a budget that is all of them, as Go quotes them. With one it is
    /// the first [`EXCERPT_BYTES`], the message's own storage reserved first, so that a value the declaration or a
    /// name is made of, which is held beside it, is not copied whole into a second buffer past the budget.
    fn excerpt(&mut self, bytes: &[u8]) -> Result<String, DecodeError> {
        if !self.is_limited() {
            return Ok(String::from_utf8_lossy(bytes).into_owned());
        }
        let shown = bytes.get(..EXCERPT_BYTES).unwrap_or(bytes);
        // The text of the bytes, which a lossy view can triple, and the message quoting it, which escapes can multiply
        // again.
        self.scratch(
            EXCERPT_BYTES
                .saturating_mul(16)
                .saturating_add(4 * ALLOCATION_OVERHEAD_BYTES),
        )?;
        let mut text = String::from_utf8_lossy(shown).into_owned();
        if shown.len() < bytes.len() {
            text.push_str("...");
        }
        Ok(text)
    }

    /// Reads a comment, after its `<!-`.
    fn comment(&mut self) -> Result<(), DecodeError> {
        if self.mustgetc()? != b'-' {
            return Err(self.syntax_error("invalid sequence <!- not part of <!--"));
        }
        let (mut b0, mut b1) = (0, 0);
        loop {
            let b = self.mustgetc()?;
            if b0 == b'-' && b1 == b'-' {
                if b != b'>' {
                    return Err(self.syntax_error(r#"invalid sequence "--" not allowed in comments"#));
                }
                return Ok(());
            }
            self.skippable(b0, b1, b)?;
            (b0, b1) = (b1, b);
        }
    }

    /// Checks the byte `b` of a comment or processing instruction, after `b0` and `b1`.
    ///
    /// # Errors
    ///
    /// When `b` ends a character XML does not allow: a control character but tab and line ends, U+FFFE or U+FFFF.
    /// Go skips them with the rest, but libxml2 in recover mode ends the comment or instruction there and reads what
    /// follows as markup.
    #[inline]
    fn skippable(&self, b0: u8, b1: u8, b: u8) -> Result<(), DecodeError> {
        let code = match (b0, b1, b) {
            (_, _, 0x20..0xBE | b'\t' | b'\n' | b'\r') => return Ok(()),
            (_, _, 0..0x20) => u32::from(b),
            (0xEF, 0xBF, 0xBE) => 0xFFFE,
            (0xEF, 0xBF, 0xBF) => 0xFFFF,
            _ => return Ok(()),
        };
        Err(self.syntax_error(format!("illegal character code U+{code:04X}")))
    }

    /// Reads a directive such as `<!DOCTYPE ...>`, after its `<!`, from its `first` byte:
    /// up to its `>`, its comments skipped.
    ///
    /// # Errors
    ///
    /// Any directive but a DOCTYPE before the first element, and a DOCTYPE with an internal subset, an external
    /// identifier, a literal or a markup declaration in it, a word or another character before or after its root
    /// name but blanks, comments and the end, or a root name that is no XML name (checked when a delimiter ends it,
    /// as an element's is, so a bare `<!DOCTYPE 1a>` is refused and one the input ends in is not). A comment in it is
    /// read, and refused when malformed, as one between tags. Go skips a directive whole, but a backend's parser reads
    /// a DOCTYPE, and the entities it declares or fetches expand there into text this one never sees; libxml2 in
    /// recover mode also takes `<!DOCTYPE` with the root name glued to it, before 2.15 skips just the quote of a
    /// literal and reads what follows as a subset or the root element, and within an element skips just the `<!` of a
    /// directive and reads what it quotes or nests as markup. No valid document has another directive, a literal
    /// outside an external identifier or a subset, or a word after the root name of a DOCTYPE that has neither. A bare
    /// `<!DOCTYPE name>` is skipped as in Go.
    fn directive(&mut self, first: u8) -> Result<(), DecodeError> {
        if self.past_prolog {
            return Err(self.syntax_error("directive after the first element is not accepted"));
        }
        // Its words outside comments, from the first byte, which must start one.
        let mut words = DirectiveWords::default();
        let mut b = first;
        loop {
            let root_len = words.take(b).map_err(|cause| self.syntax_error(cause))?;
            // The root name just ended, at this byte: it must be an XML name, as an element's is.
            let root_end = self.offset.saturating_sub(1);
            let root = root_end
                .checked_sub(root_len)
                .and_then(|start| self.input.get(start..root_end));
            if root_len > 0 && !root.is_some_and(is_name) {
                return Err(self.syntax_error("DOCTYPE root name is not an XML name"));
            }
            match b {
                b'>' => return Ok(()),
                b'\'' | b'"' => return Err(self.syntax_error("DOCTYPE with a literal is not accepted")),
                b'[' => return Err(self.syntax_error("DOCTYPE with an internal subset is not accepted")),
                b'<' => {
                    for &expected in b"!-" {
                        if self.mustgetc()? != expected {
                            return Err(self.syntax_error("DOCTYPE with a markup declaration is not accepted"));
                        }
                    }
                    // As between tags, so a comment is malformed in both or in neither.
                    self.comment()?;
                },
                // Between its keyword and its root name, and past the root name, a DOCTYPE has blanks, comments and
                // its end, and nothing else is well formed.
                _ if (words.names_root() || words.awaits_root())
                    && b.is_ascii()
                    && !is_name_byte(b)
                    && !matches!(b, b' ' | b'\t' | b'\r' | b'\n') =>
                {
                    return Err(self.syntax_error(MORE_THAN_ROOT_NAME));
                },
                _ => {},
            }
            b = match self.mustgetc() {
                Ok(b) => b,
                Err(eof) => {
                    // A word past the root name that the input ends in is refused as one a delimiter ended: it is
                    // already more than a root name, however much a body limit cut off it.
                    words.end().map_err(|cause| self.syntax_error(cause))?;
                    return Err(eof);
                },
            };
        }
    }

    /// Reads a start tag, from its name. An attribute without a value has its local name
    /// for one, and an unquoted value is the run of letters, digits, `_`, `:` and `-`
    /// (not `Strict`).
    ///
    /// A single start tag can hold as many attributes as the body has bytes, so each value is admitted under the
    /// argument limit and charged as it is read, and handed to the sink at once, instead of waiting in a list beside
    /// the collection it joins. A tag the budget or the limit ends in leaves them with the caller, who drops them by
    /// [`Decoder::discard_attributes`], as a token that was never returned never had them. One the
    /// input ends in, as a body limit cut it, keeps them.
    fn start_tag(&mut self, sink: &mut dyn super::Sink) -> Result<Token, DecodeError> {
        self.tag_attributes = Some(0);
        let name = self
            .nsname()?
            .ok_or_else(|| self.syntax_error("expected element name after <"))?;
        loop {
            self.space();
            match self.mustgetc()? {
                b'/' => {
                    if self.mustgetc()? != b'>' {
                        return Err(self.syntax_error("expected /> in element"));
                    }
                    self.hold_end(name.clone(), false)?;
                    break;
                },
                b'>' => break,
                _ => self.ungetc(),
            }
            // The attribute's own buffers are given back when it is read; the element's name, which the tag holds
            // to its end, keeps what it reserved.
            let mark = self.scratch;
            let attribute = self
                .nsname()?
                .ok_or_else(|| self.syntax_error("expected attribute name in element"))?;
            self.space();
            let value = if self.mustgetc()? == b'=' {
                self.space();
                let start = self.offset;
                let value = self.attribute_value(false)?;
                self.note_blanks(start);
                value
            } else {
                self.ungetc();
                attribute.local
            };
            self.release_scratch_to(mark);
            self.publish_attribute(value, sink)?;
            self.tag_attributes = Some(self.unfinished_attributes().saturating_add(1));
        }
        Ok(Token::Start { name })
    }

    /// Hands an attribute value to the sink, admitted and charged first.
    fn publish_attribute(&mut self, value: String, sink: &mut dyn super::Sink) -> Result<(), DecodeError> {
        self.admit(sink.value_count())?;
        let cost = self.cost(value.len(), value.capacity(), |len| sink.attribute_cost(len));
        self.reserve(cost.grown)?;
        sink.attribute(value);
        self.release(cost.freed);
        Ok(())
    }

    /// Notes the attribute value just read, from `start`, if it has a tab or a line end in it.
    fn note_blanks(&mut self, start: usize) {
        let written = self.input.get(start..self.offset).unwrap_or_default();
        if memchr::memchr3(b'\t', b'\r', b'\n', written).is_none() {
            return;
        }
        let starts = &mut self.with_blanks;
        let growth = push_growth(starts.len(), starts.capacity(), size_of::<usize>());
        if self.memory.charge(growth.grown) {
            starts.push(start);
            self.memory.refund(growth.freed);
        } else {
            self.lost_blanks = Some(self.over_budget());
        }
    }

    /// Takes back the attribute values that the start tag the budget or the limit ended in, or the one read last, had
    /// handed over.
    pub(super) fn discard_attributes(&mut self, sink: &mut dyn super::Sink) {
        sink.discard_attributes(self.unfinished_attributes());
        while self.with_blanks.pop_if(|start| *start > self.token_start).is_some() {}
    }

    /// Hands over the attribute values with a tab or a line end in them once more, as an XML parser gives them to an
    /// application, see [`Decoder::text`], until one does not fit. It comes after the document, so that they take no
    /// room from a value as written.
    ///
    /// # Errors
    ///
    /// The argument limit, or the memory budget, also where it had no room to keep where one of them starts.
    pub(super) fn publish_normalized_attributes(&mut self, sink: &mut dyn super::Sink) -> Result<(), DecodeError> {
        if !self.with_blanks.is_empty() {
            // The rules need room to record a match on a value as written. Nothing is read after this, so it stays
            // reserved.
            self.reserve(RULE_RESERVE_AFTER_STOP_BYTES)?;
        }
        for start in std::mem::take(&mut self.with_blanks) {
            self.offset = start;
            let value = self.attribute_value(true)?;
            self.release_scratch_to(0);
            self.publish_attribute(value, sink)?;
        }
        self.lost_blanks.take().map_or(Ok(()), Err)
    }

    /// Whether the end tag that closed the element whose end was read last is that of an outer one, which it closes
    /// next.
    pub(super) const fn closes_outer_element(&self) -> bool {
        self.pending_end.is_some()
    }

    /// Whether what was read last is a start tag, or the part of one that an input ended in.
    pub(super) const fn ended_in_start_tag(&self) -> bool {
        self.tag_attributes.is_some()
    }

    /// How many attribute values the start tag that the input, the budget or the limit ended in, or the one read last,
    /// had handed over.
    fn unfinished_attributes(&self) -> usize {
        self.tag_attributes.unwrap_or_default()
    }

    /// Reads an attribute's value, after its `=` (Go's `attrval`). An unquoted value that a body limit cut the input
    /// in ends there, like a quoted one, and keeps what it had read. `blanks_as_spaces` is that of [`Decoder::text`].
    fn attribute_value(&mut self, blanks_as_spaces: bool) -> Result<String, DecodeError> {
        let b = self.mustgetc()?;
        if b == b'"' || b == b'\'' {
            return self.text(TextEnd::Quote(b), blanks_as_spaces);
        }
        self.ungetc();
        let mut value = String::new();
        value.reserve_exact(self.scratch_for(|decoder| {
            decoder.run_len(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'-')))
        })?);
        loop {
            let b = match self.mustgetc() {
                Ok(b) => b,
                // A body limit cut the value: what it read is kept, as for a quoted one.
                Err(DecodeError::UnexpectedEof { .. }) if self.cut => return Ok(value),
                Err(error) => return Err(error),
            };
            if b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'-') {
                value.push(char::from(b));
            } else {
                self.ungetc();
                return Ok(value);
            }
        }
    }

    /// Reads text up to `end`, past it for a quote or `]]>`. Outside CDATA sections, the
    /// entities XML predefines and numeric character references are replaced, and any other
    /// `&` is kept as written, see [`Decoder::kept_error`]; `\r\n` and `\r` read as `\n`. With `blanks_as_spaces`
    /// these, `\n` and `\t` read as a space, as XML 1.0 section 3.3.3 normalizes an attribute value, but not the
    /// character a reference such as `&#10;` stands for.
    /// Text that reaches the end of the input ends there, but for a CDATA section's, and so does the text of a
    /// reference that a body limit cut the input in.
    fn text(&mut self, end: TextEnd, blanks_as_spaces: bool) -> Result<String, DecodeError> {
        let (mut b0, mut b1) = (0, 0);
        let mut text = Vec::new();
        // The text cannot outgrow the input it is read from, so under a budget the buffer is sized once, and charged,
        // instead of doubling past the budget on the way to a value the budget would then refuse.
        text.reserve_exact(self.scratch_for(|decoder| decoder.text_bound(end))?);
        loop {
            let Some(b) = self.getc() else {
                if end == TextEnd::Cdata {
                    return Err(self.syntax_error("unexpected EOF in CDATA section"));
                }
                break;
            };
            if !matches!(end, TextEnd::Quote(_)) && b0 == b']' && b1 == b']' && b == b'>' {
                if end == TextEnd::Cdata {
                    text.truncate(text.len().saturating_sub(2));
                    break;
                }
                return Err(self.syntax_error("unescaped ]]> not in CDATA section"));
            }
            if b == b'<' && end != TextEnd::Cdata {
                if end != TextEnd::Markup {
                    return Err(self.syntax_error("unescaped < inside quoted string"));
                }
                self.ungetc();
                break;
            }
            if end == TextEnd::Quote(b) {
                break;
            }
            if b == b'&' && end != TextEnd::Cdata {
                self.reference(&mut text)?;
                (b0, b1) = (0, 0);
                continue;
            }
            match b {
                b'\n' if b1 == b'\r' => {},
                b'\t' | b'\r' | b'\n' if blanks_as_spaces => text.push(b' '),
                b'\r' => text.push(b'\n'),
                _ => text.push(b),
            }
            (b0, b1) = (b1, b);
        }
        self.characters(text)
    }

    /// Reads an entity or character reference, after its `&`, onto `text`: what `&name;` to one of the five entities
    /// XML predefines, or `&#N;` or `&#xN;` to a character, stands for. Any other is an error of the document, as in
    /// Go's `Strict` mode, because a backend may expand it to text this parser never sees, or drop it. It is kept as
    /// written, so that the rules still inspect what is around it. One that a body limit cut is kept as written too,
    /// and is no error.
    ///
    /// # Errors
    ///
    /// The memory budget.
    fn reference(&mut self, text: &mut Vec<u8>) -> Result<(), DecodeError> {
        let start = text.len();
        text.push(b'&');
        let mut next = self.getc();
        while let Some(b) = next.filter(|&b| !b.is_ascii() || is_name_byte(b) || b == b'#') {
            text.push(b);
            next = self.getc();
        }
        let name = text.get(start.saturating_add(1)..).unwrap_or_default();
        if next == Some(b';')
            && let Some(replacement) = entity(name).filter(|&c| is_in_character_range(c))
        {
            text.truncate(start);
            text.extend_from_slice(replacement.encode_utf8(&mut [0; 4]).as_bytes());
            return Ok(());
        }
        if next.is_some() {
            self.ungetc();
        } else if self.cut {
            return Ok(());
        }
        if self.kept_error.is_none() {
            let end = if next == Some(b';') { ";" } else { " (no semicolon)" };
            self.kept_error = Some(self.unknown_entity(name, end)?);
        }
        Ok(())
    }

    /// The error for a reference to `name`, as written up to `end`, which stands for nothing; out of line, as `text`
    /// inlines [`Decoder::reference`].
    #[cold]
    #[inline(never)]
    fn unknown_entity(&mut self, name: &[u8], end: &str) -> Result<DecodeError, DecodeError> {
        let shown = self.excerpt(name)?;
        Ok(self.syntax_error(format!("invalid character entity &{shown}{end}")))
    }

    /// The first error read so far that keeps the values: an `&` that starts no reference to a predefined entity or a
    /// character, or nesting past the depth limit.
    pub(super) const fn kept_error(&self) -> Option<&DecodeError> {
        self.kept_error.as_ref()
    }

    /// `text` as a string, if it's UTF-8 of the characters XML allows.
    fn characters(&self, text: Vec<u8>) -> Result<String, DecodeError> {
        // The first offending character decides, as Go reads them in order
        for chunk in text.utf8_chunks() {
            if let Some(c) = chunk.valid().chars().find(|&c| !is_in_character_range(c)) {
                return Err(self.syntax_error(format!("illegal character code U+{:04X}", u32::from(c))));
            }
            if !chunk.invalid().is_empty() {
                break;
            }
        }
        String::from_utf8(text).map_err(|_error| self.syntax_error("invalid UTF-8"))
    }

    /// Reads a name, split at its colon if it has one between other characters (Go's
    /// `nsname`); `None` if there is no name, or one with more colons.
    fn nsname(&mut self) -> Result<Option<Name>, DecodeError> {
        // The name itself is reserved as it is read; what is left to reserve is the two halves it may be split
        // into beside it.
        let Some(name) = self.name()? else {
            return Ok(None);
        };
        if name.matches(':').count() > 1 {
            return Ok(None);
        }
        if self.is_limited() && name.contains(':') {
            self.scratch(name.len().saturating_add(2 * ALLOCATION_OVERHEAD_BYTES))?;
        }
        Ok(Some(match name.split_once(':') {
            Some((space, local)) if !space.is_empty() && !local.is_empty() => Name {
                space: space.to_owned(),
                local: local.to_owned(),
            },
            _ => Name {
                space: String::new(),
                local: name,
            },
        }))
    }

    /// Reads a name, `None` if there is none.
    ///
    /// # Errors
    ///
    /// If the bytes it reads as one aren't a valid XML name.
    fn name(&mut self) -> Result<Option<String>, DecodeError> {
        let mut name = Vec::new();
        // Whatever the name is for, it is read whole before anything is known about it, so it is reserved first.
        name.reserve_exact(self.scratch_for(|decoder| decoder.run_len(|b| b.is_ascii() && !is_name_byte(b)))?);
        if !self.read_name(&mut name)? {
            return Ok(None);
        }
        if !is_name(&name) {
            let shown = self.excerpt(&name)?;
            return Err(self.syntax_error(format!("invalid XML name: {shown}")));
        }
        let name = String::from_utf8(name).map_err(|_error| self.syntax_error("invalid UTF-8"))?;
        Ok(Some(name))
    }

    /// Reads what may be a name onto `name`: up to an ASCII character no name has, any
    /// byte past ASCII included. `false` if there is none.
    fn read_name(&mut self, name: &mut Vec<u8>) -> Result<bool, DecodeError> {
        let mut read = false;
        loop {
            let b = self.mustgetc()?;
            if b.is_ascii() && !is_name_byte(b) {
                self.ungetc();
                return Ok(read);
            }
            name.push(b);
            read = true;
        }
    }

    /// Skips spaces, tabs and line ends.
    fn space(&mut self) {
        while let Some(b) = self.getc() {
            if !matches!(b, b' ' | b'\r' | b'\n' | b'\t') {
                self.ungetc();
                return;
            }
        }
    }

    /// Read one byte, advancing the input offset and line count.
    fn getc(&mut self) -> Option<u8> {
        let b = *self.input.get(self.offset)?;
        self.offset += 1;
        if b == b'\n' {
            self.line += 1;
        }
        Some(b)
    }

    /// Read one byte or report that the input ended.
    fn mustgetc(&mut self) -> Result<u8, DecodeError> {
        self.getc().ok_or(DecodeError::UnexpectedEof {
            line: self.line,
            in_token: true,
        })
    }

    /// Steps back over the byte [`Self::getc`] just read.
    fn ungetc(&mut self) {
        self.offset = self.offset.saturating_sub(1);
        if self.input.get(self.offset) == Some(&b'\n') {
            self.line = self.line.saturating_sub(1);
        }
    }

    /// Create a syntax error at the current line.
    fn syntax_error(&self, message: impl Into<String>) -> DecodeError {
        DecodeError::Syntax {
            line: self.line,
            message: message.into(),
        }
    }
}

/// Why a DOCTYPE with a word, or a character that is none, before or after its root name is refused.
const MORE_THAN_ROOT_NAME: &str = "DOCTYPE with more than its root name is not accepted";

/// What the words of a directive, outside its comments, say about it: whether it is a DOCTYPE, and whether it has
/// a word past its root name. Only as much of a word as the longest keyword is kept, so nothing allocates.
#[derive(Default)]
struct DirectiveWords {
    /// The start of the word being read.
    word: [u8; 7],
    /// The length of the word being read, which may pass what `word` holds.
    len: usize,
    /// The words read before it, the root name counted with a keyword it is glued to.
    count: usize,
}

impl DirectiveWords {
    /// Whether the root name has ended: the `DOCTYPE` keyword and the word after it, or a word glued to the keyword.
    const fn names_root(&self) -> bool {
        self.count >= 2
    }

    /// Whether the `DOCTYPE` keyword has ended and the root name has not begun.
    const fn awaits_root(&self) -> bool {
        self.count == 1 && self.len == 0
    }

    /// Reads the next byte of the directive outside comments. Returns the length of the root name this byte ends, which
    /// is the bytes before it, or 0 if it ends none: a root name has a delimiter after it, and one the input ends in
    /// is not checked, as a body limit may have cut it inside a character or before the rest of it.
    ///
    /// # Errors
    ///
    /// Why the directive is refused: its first word does not start with `DOCTYPE`, in any case, or there is a word
    /// after the root name. A lenient backend may take any of these spellings, and a well-formed DOCTYPE with
    /// nothing else in it has none; `SYSTEM` and `PUBLIC`, in any case, start the external identifier it may not
    /// have either.
    fn take(&mut self, b: u8) -> Result<usize, &'static str> {
        if !b.is_ascii() || is_name_byte(b) {
            if let Some(slot) = self.word.get_mut(self.len) {
                *slot = b;
            }
            self.len = self.len.saturating_add(1);
            return Ok(0);
        }
        let mut root_len = 0;
        if self.count == 0 {
            // libxml2 takes `<!DOCTYPE` with anything after it for a DOCTYPE, the root name glued to it included.
            if self.len < self.word.len() || !self.word.eq_ignore_ascii_case(b"DOCTYPE") {
                return Err("directive other than a DOCTYPE is not accepted");
            }
            root_len = self.len.saturating_sub(self.word.len());
            self.count = if root_len > 0 { 2 } else { 1 };
        } else if self.len > 0 {
            self.end()?;
            root_len = self.len;
            self.count = 2;
        }
        self.len = 0;
        Ok(root_len)
    }

    /// Checks the word being read once it has ended, by a delimiter or by the end of the input.
    ///
    /// # Errors
    ///
    /// Why a word is refused: a first word that is no prefix of `DOCTYPE` in any case (a body limit that cut
    /// `<!ELE` could not have made a DOCTYPE of it), a word after the root name: `SYSTEM` and `PUBLIC`, in any case,
    /// start an external identifier, and any other word is more than the root name. The root name itself, and a word
    /// cut inside the keyword or after it (the root name glued to it), are not refused, so a body limit may cut a
    /// DOCTYPE there.
    fn end(&self) -> Result<(), &'static str> {
        if self.len == 0 {
            return Ok(());
        }
        if self.count == 0 {
            // `word` holds the first 7 bytes, so a longer word is a prefix only if it starts with the whole keyword.
            let start = self.word.get(..self.len).unwrap_or(&self.word);
            return if b"DOCTYPE"
                .get(..start.len())
                .is_some_and(|keyword| keyword.eq_ignore_ascii_case(start))
            {
                Ok(())
            } else {
                Err("directive other than a DOCTYPE is not accepted")
            };
        }
        if !self.names_root() {
            return Ok(());
        }
        // A word longer than `word` is no keyword.
        let word = self.word.get(..self.len).unwrap_or_default();
        Err(
            if word.eq_ignore_ascii_case(b"SYSTEM") || word.eq_ignore_ascii_case(b"PUBLIC") {
                "DOCTYPE with an external identifier is not accepted"
            } else {
                MORE_THAN_ROOT_NAME
            },
        )
    }
}

/// What the reference `&name;` stands for: an entity XML predefines, or the character `#N` or `#xN`.
fn entity(name: &[u8]) -> Option<char> {
    match name {
        b"lt" => Some('<'),
        b"gt" => Some('>'),
        b"amp" => Some('&'),
        b"apos" => Some('\''),
        b"quot" => Some('"'),
        _ => {
            let digits = std::str::from_utf8(name.strip_prefix(b"#")?).ok()?;
            let code = match digits.strip_prefix('x') {
                Some(digits) => u32::from_str_radix(digits, 16),
                None => digits.parse(),
            };
            char::from_u32(code.ok()?)
        },
    }
}

/// Splits the first `name = "value"` off an `xml` declaration: its name, its value, and what follows. `None` if there
/// is none.
fn pseudo_attribute(declaration: &[u8]) -> Option<[&[u8]; 3]> {
    let (name, rest) = declaration.split_at_checked(memchr::memchr(b'=', declaration)?)?;
    let (&quote, rest) = rest.get(1..)?.trim_ascii_start().split_first()?;
    if !matches!(quote, b'"' | b'\'') {
        return None;
    }
    let (value, rest) = rest.split_at_checked(memchr::memchr(quote, rest)?)?;
    Some([name.trim_ascii_end(), value, rest.get(1..)?])
}

/// Go's `strings.EqualFold(ascii, name)` for an ASCII `ascii`: besides ASCII letters
/// themselves, only the Kelvin sign and long s fold to ASCII letters.
fn equal_fold(ascii: &str, name: &str) -> bool {
    if name.is_ascii() {
        return name.eq_ignore_ascii_case(ascii);
    }
    let fold = |c: char| match c {
        '\u{212A}' => 'k',
        '\u{017F}' => 's',
        c => c.to_ascii_lowercase(),
    };
    name.chars().map(fold).eq(ascii.chars().map(fold))
}

/// Whether XML allows `c` in a document (its `Char`).
fn is_in_character_range(c: char) -> bool {
    matches!(c, '\u{09}' | '\u{0A}' | '\u{0D}' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..)
}

/// Whether an ASCII byte can continue an XML name.
fn is_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'.' | b'-')
}

/// Whether `name` is UTF-8 of an XML name: a character of [`FIRST`], then of [`FIRST`]
/// or [`SECOND`].
fn is_name(name: &[u8]) -> bool {
    let Ok(name) = std::str::from_utf8(name) else {
        return false;
    };
    let mut chars = name.chars();
    chars.next().is_some_and(|c| in_table(FIRST, c)) && chars.all(|c| in_table(FIRST, c) || in_table(SECOND, c))
}

/// Whether `c` is in `table`, as Go's `unicode.Is` decides for a table of 16-bit ranges.
/// It searches a long table by bisection, which, since ranges of a stride other than 1
/// overlap others, can give another answer than looking at every range.
fn in_table(table: &[(u16, u16, u16)], c: char) -> bool {
    let Some(&(_, last, _)) = table.last() else {
        return false;
    };
    let c = match u16::try_from(u32::from(c)) {
        Ok(c) if c <= last => c,
        _ => return false,
    };
    let holds = |&(low, _, stride): &(u16, u16, u16)| stride == 1 || (c - low) % stride == 0;
    if table.len() <= 18 || c <= 0xFF {
        return table
            .iter()
            .find(|&&(low, high, _)| c < low || c <= high)
            .is_some_and(|range| c >= range.0 && holds(range));
    }
    let (mut lo, mut hi) = (0, table.len());
    while lo < hi {
        let m = (lo + hi) / 2;
        let Some(&(low, high, _)) = table.get(m) else {
            return false;
        };
        if low <= c && c <= high {
            return table.get(m).is_some_and(holds);
        }
        if c < low {
            hi = m;
        } else {
            lo = m + 1;
        }
    }
    false
}
