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

//! Multipart/form-data parser (RFC 7578).
//!
//! This implementation follows the Go stdlib mime/multipart closely
//! for maximum compatibility.

use std::{cell::Cell, collections::LinkedList, mem::size_of};

use super::{
    is_token_name,
    media_type::{self, to_lower, trim_space},
    quoted, quoted_printable,
};
use crate::{
    body_processors::budget::{self, MemoryBudget},
    collection::{ALLOCATION_OVERHEAD_BYTES, allocation_bytes},
    utils::strings::{percent_decode_lenient, trim_space_tab, trim_space_tab_start},
};

/// What a parse asks before it copies a header block: whether the host's memory budget has room for it.
type Reserve<'r> = &'r dyn Fn(&[u8]) -> Result<(), ParseError>;

/// An error from parsing a multipart body.
#[derive(Debug)]
pub(super) enum ParseError {
    /// A part header line has an invalid name or value; holds the offending
    /// logical line, quoted.
    MalformedHeaderLine(String),
    /// A part header line has no colon; holds the offending first physical
    /// line, quoted.
    MissingColon(String),
    /// A part's header block starts with a folded line; holds that line, quoted.
    InitialLine(String),
    /// A delimiter line Go's reader expected to open a part; holds the line, quoted.
    UnexpectedLine(String),
    /// A folded first header line is longer than Go's `textproto` reads for it.
    MessageTooLarge,
    /// A part has missing or malformed headers.
    MalformedHeaders(String),
    /// The body is not a complete multipart message.
    Parse(String),
    /// The body exceeds one of the parser's resource budgets.
    Limit(String),
    /// A part's quoted-printable body cannot be decoded; holds the message of Go's reader.
    Decode(String),
    /// Reading the next part would take the parser past the memory budget the host set. That is a capacity
    /// event, not a violation of the multipart format, so it does not set the strict error.
    Budget,
}

/// How much of a header line or delimiter line a failure quotes when the parser has a memory budget: the message
/// is kept, and stored more than once, long after the buffers it was made from are given back.
const QUOTED_EXCERPT_BYTES: usize = 256;

/// What the host's memory budget stopping the parser says.
const BUDGET_MESSAGE: &str = "body memory budget exceeded";

impl ParseError {
    /// This failure with the line it quotes cut to a short excerpt, for a parse that has a memory budget. The
    /// header parse reserves what it takes while it runs, which does not cover the message that outlives it.
    pub(super) fn bounded(self) -> Self {
        let cut = |line: String| budget::excerpt(&line, QUOTED_EXCERPT_BYTES).into_owned();
        match self {
            Self::MalformedHeaderLine(line) => Self::MalformedHeaderLine(cut(line)),
            Self::MissingColon(line) => Self::MissingColon(cut(line)),
            Self::InitialLine(line) => Self::InitialLine(cut(line)),
            Self::UnexpectedLine(line) => Self::UnexpectedLine(cut(line)),
            // A quoted-printable error quotes the rest of its line, up to the 4096-byte line buffer and more.
            Self::Decode(message) => Self::Decode(cut(message)),
            other => other,
        }
    }

    /// Render this failure the way Go's `mime/multipart` reports it, when it has an
    /// equivalent there. Go returns these strings from `NextPart` unchanged, so they
    /// reach `REQBODY_PROCESSOR_ERROR_MSG`.
    pub(super) fn go_message(&self) -> String {
        match self {
            ParseError::MalformedHeaderLine(line) => format!("malformed MIME header line: {line}"),
            ParseError::MissingColon(line) => format!("malformed MIME header: missing colon: {line}"),
            ParseError::InitialLine(line) => format!("malformed MIME header initial line: {line}"),
            // Go's `nextPart` reports this one directly, without the `NextPart` prefix.
            ParseError::UnexpectedLine(line) => format!("multipart: expecting a new Part; got line {line}"),
            // Go's `multipart.ErrMessageTooLarge`, which `textproto` reports for a folded
            // first header line longer than its 80-byte probe.
            ParseError::MessageTooLarge => "multipart: message too large".to_owned(),
            ParseError::MalformedHeaders(message) => format!("malformed MIME header: {message}"),
            ParseError::Parse(message) => match message.as_str() {
                "boundary is empty" => "multipart: boundary is empty".to_owned(),
                // No delimiter line, or a body that ends mid-content: Go's `NextPart`
                // wraps `io.EOF` this way.
                "no boundary found" | "missing final boundary" => "multipart: NextPart: EOF".to_owned(),
                _ => format!("multipart: NextPart: {message}"),
            },
            // Go's processor returns the quoted-printable reader's error from the copy of the part, unchanged.
            ParseError::Decode(message) => message.clone(),
            // Rust-only hardening budgets; the conformance ledger records the prefix.
            ParseError::Limit(message) => format!("malformed multipart: limit exceeded: {message}"),
            ParseError::Budget => format!("malformed multipart: limit exceeded: {BUDGET_MESSAGE}"),
        }
    }

    /// Whether this is the host's memory budget stopping the parser.
    pub(super) const fn is_budget(&self) -> bool {
        matches!(self, Self::Budget)
    }
}

/// The charset and language of an RFC 5987 `filename*` parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FilenameEncoding {
    /// e.g. `UTF-8`
    pub(crate) charset: Vec<u8>,
    /// e.g. `en`; may be empty
    pub(crate) language: Vec<u8>,
}

/// A part's headers, in order: each name as sent, and its value bytes.
pub(crate) type Headers = Vec<(String, Vec<u8>)>;

/// A single part in a multipart message
#[derive(Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "these flags report independent Coraza multipart conditions"
)]
pub(crate) struct Part<'a> {
    /// Form field name (from Content-Disposition name parameter), exactly as sent;
    /// empty when the disposition is not `form-data` or was rejected
    pub(crate) name: Vec<u8>,

    /// Filename, if this is a file upload: from the Content-Disposition `filename*`
    /// parameter, decoded, or else from `filename`
    pub(crate) filename: Option<Vec<u8>>,

    /// The `filename` parameter, when `filename*` gave a different name
    pub(crate) alt_filename: Option<Vec<u8>>,

    /// The other readings of a quoted `filename` and `filename*` that hold a backslash; each may repeat a name
    pub(crate) backslash_filenames: [Option<Vec<u8>>; 2],

    /// The charset and language of the `filename*` parameter
    pub(crate) filename_encoding: Option<FilenameEncoding>,

    /// Whether another parser may find no filename, or reads the file as text: a file here is then published as a
    /// field too
    pub(crate) also_field: bool,

    /// Whether its Content-Disposition is malformed, or written so that other parsers read another name or filename
    pub(crate) malformed_disposition: bool,

    /// Its headers, in order: each name as sent, and its value bytes
    pub(crate) headers: Headers,

    /// Whether the part repeats a header, or a parameter of its Content-Disposition
    pub(crate) repeats_header: bool,

    /// Whether its Content-Disposition `filename*` is quoted, which RFC 5987 forbids, or any of its parameters is
    /// quoted so that other parsers end the value elsewhere
    pub(crate) invalid_quoting: bool,

    /// The part body as it was sent
    pub(crate) data: &'a [u8],

    /// Whether the part declared `Content-Transfer-Encoding: quoted-printable`, which Go's `NextPart` decodes the
    /// body for (and hides from the headers; this parser keeps it there). [`MultipartParser`] decodes it as it
    /// reads the part.
    pub(crate) quoted_printable: bool,

    /// The body decoded from quoted-printable, in place of `data`, when decoding changed it
    pub(crate) decoded: Option<Vec<u8>>,

    /// Whether decoding reached what Go's reader reports as `io.ErrUnexpectedEOF`: a `==` before a line end does,
    /// and so does the end of a part whose body was cut or has no closing delimiter. Go's processor then flags the
    /// strict error, unless the limit cut the body, and reads no further part.
    pub(crate) unexpected_eof: bool,
}

impl<'a> Part<'a> {
    /// The part body as Go publishes it: decoded when the part is quoted-printable, else as it was sent.
    pub(crate) fn body(&self) -> &[u8] {
        self.decoded.as_deref().unwrap_or(self.data)
    }

    /// The part body as it was sent, when decoding changed it: a backend that does not decode the body acts on this
    /// text, so the rules see it besides [`Part::body`].
    pub(crate) fn as_sent(&self) -> Option<&'a [u8]> {
        self.decoded.as_ref().map(|_| self.data)
    }

    /// The names the part publishes: each reading of its filename that is not empty, once.
    pub(crate) fn published_filenames(&self) -> impl Iterator<Item = &[u8]> + Clone {
        let [plain, extended] = &self.backslash_filenames;
        let names =
            [&self.filename, &self.alt_filename, plain, extended].map(|name| name.as_deref().unwrap_or_default());
        names
            .into_iter()
            .enumerate()
            .filter(move |&(index, name)| !name.is_empty() && !names.iter().take(index).any(|&earlier| earlier == name))
            .map(|(_, name)| name)
    }

    /// Whether the part is published as a field: it names no file, or other parsers may not see the name.
    pub(crate) fn is_field(&self) -> bool {
        self.also_field || self.published_filenames().next().is_none()
    }

    /// Bytes the part holds until it is dropped: its node in the list the parser returns (the part and two links),
    /// and its own buffers beyond the body it borrows: its names, and its list of headers with each one's name and
    /// value, all by the capacity the buffers keep, which a decoded name can leave well above its length.
    pub(crate) fn owned_bytes(&self) -> usize {
        let [plain, extended] = &self.backslash_filenames;
        let optional = |bytes: &Option<Vec<u8>>| bytes.as_ref().map_or(0, |bytes| allocation_bytes(bytes.capacity()));
        let encoding = self.filename_encoding.as_ref().map_or(0, |encoding| {
            allocation_bytes(encoding.charset.capacity()).saturating_add(allocation_bytes(encoding.language.capacity()))
        });
        let list = allocation_bytes(self.headers.capacity().saturating_mul(size_of::<(String, Vec<u8>)>()))
            .saturating_add(optional(&self.decoded));
        self.headers
            .iter()
            .fold(list, |total, (name, value)| {
                total
                    .saturating_add(allocation_bytes(name.capacity()))
                    .saturating_add(allocation_bytes(value.capacity()))
            })
            .saturating_add(allocation_bytes(self.name.capacity()))
            .saturating_add(optional(&self.filename))
            .saturating_add(optional(&self.alt_filename))
            .saturating_add(optional(plain))
            .saturating_add(optional(extended))
            .saturating_add(encoding)
            .saturating_add(allocation_bytes(size_of::<Self>() + 2 * size_of::<usize>()))
    }
}

/// The header whose value selects the body's transfer encoding.
const ENCODING_HEADER: &str = "Content-Transfer-Encoding";

/// Maximum boundary length in bytes.
///
/// RFC 2046 requires a boundary of at most 70 characters. Go's
/// `mime/multipart` has no explicit length check, but its 4096-byte read
/// buffer makes a delimiter line much longer than about 4090 bytes fail.
/// This is a Rust-only hardening limit at that same effective bound, well above
/// real clients and RFC 2046.
const MAX_BOUNDARY_LEN: usize = 4090;

/// Maximum number of parts in one body.
///
/// Go Coraza reads parts with `mime/multipart.Reader.NextPart`, which has no
/// part limit. Go's `ReadForm` caps a form at 1000 parts; this parser adopts
/// that constant as a Rust-only budget.
const MAX_PARTS: usize = 1000;

/// Maximum raw bytes in one part's header block.
///
/// This is Go's `maxMIMEHeaderSize` (`10 << 20`). Go charges that budget as
/// key bytes, value bytes and 200 bytes per distinct header; this parser caps
/// the raw header block with the same constant.
const MAX_HEADER_BLOCK: usize = 10 << 20;

/// Maximum header lines in one part.
///
/// This is the default of Go's `multipartmaxheaders` setting.
const MAX_PART_HEADERS: usize = 10_000;

/// Longest folded first header line Go's `textproto` quotes in its error.
///
/// `readMIMEHeader` reads that line with `readLineSlice(errorLimit)`, whose
/// `errorLimit` is 80 bytes, so a longer one fails with `message too large` instead
/// (`net/textproto/reader.go`, go1.27.3).
const TEXT_PROTO_INITIAL_LINE_LIMIT: usize = 80;

/// Maximum raw header bytes across every part in one body.
///
/// Rust-only hardening: Go Coraza accumulates each part's headers in
/// `MULTIPART_PART_HEADERS` without a whole-body budget.
const MAX_TOTAL_HEADER_BYTES: usize = 10 << 20;

/// Length of a line, with its line ending, from which PHP splits it and so may read other headers.
const LONG_LINE: usize = 4096;

/// Multipart parser for RFC 7578 multipart/form-data
pub(super) struct MultipartParser<'a> {
    /// Boundary marker from the content type.
    boundary: Vec<u8>,
    /// Complete request body borrowed for parsing.
    data: &'a [u8],
    /// Whether `data` holds only the prefix a body limit retained.
    truncated: bool,
    /// What the parts it reads may still hold, charged as each is read.
    memory: Cell<MemoryBudget>,
    /// Set when a body cut by the limit ended the parse before its closing delimiter, so that parts may follow
    /// the last one read.
    cut_open: Cell<bool>,
    /// The message of the first quoted-printable body that could not be decoded. The parts after it are read, as a
    /// backend that does not stop there would, and the parse reports this error when it ends.
    decode_error: Cell<Option<String>>,
    /// Whether a body could not be decoded, kept after `parse` reports a budget stop over that error.
    decode_failed: Cell<bool>,
    /// Set by text that another parser may read as a delimiter, as another part or as other headers, and by a part
    /// that declares another multipart body.
    ambiguous: Cell<bool>,
}

impl<'a> MultipartParser<'a> {
    /// Create a parser for the multipart body `data`; `boundary` has no leading dashes.
    pub(super) fn new(boundary: impl AsRef<[u8]>, data: &'a [u8]) -> Self {
        Self {
            boundary: boundary.as_ref().to_vec(),
            data,
            truncated: false,
            memory: Cell::new(MemoryBudget::default()),
            cut_open: Cell::new(false),
            decode_error: Cell::new(None),
            decode_failed: Cell::new(false),
            ambiguous: Cell::new(false),
        }
    }

    /// Limit what the parts hold to `memory`, which is what the host can spare for this body.
    pub(super) fn with_memory_budget(self, memory: MemoryBudget) -> Self {
        self.memory.set(memory);
        self
    }

    /// What is left of the budget after the parts read so far.
    pub(super) fn memory_left(&self) -> MemoryBudget {
        self.memory.get()
    }

    /// Whether the parse has a memory budget, which is when what it quotes in an error is an excerpt.
    fn is_bounded(&self) -> bool {
        self.memory.get().is_limited()
    }

    /// Whether a quoted-printable body could not be decoded, even if a budget stop was reported instead.
    pub(super) fn decode_failed(&self) -> bool {
        self.decode_failed.get()
    }

    /// Whether the parse of a body cut by the limit stopped before the closing delimiter, with no error.
    pub(super) fn cut_open(&self) -> bool {
        self.cut_open.get()
    }

    /// Whether another parser may read other parts in the body, however the parse ended.
    pub(super) fn ambiguous(&self) -> bool {
        self.ambiguous.get()
    }

    /// The position after the spaces and tabs at `pos`, which follows the marker of a delimiter that opens a part. Some
    /// parsers take a padded line for content, so padding makes the body ambiguous.
    fn skip_padding(&self, pos: usize) -> usize {
        let end = skip_lwsp(self.data, pos);
        if end != pos {
            self.ambiguous.set(true);
        }
        end
    }

    /// Marks the body ambiguous when text follows the closing delimiter, which ends at `pos`, or when padding makes its
    /// line long; the line is `len` bytes without padding. An opening delimiter line is never long, as
    /// [`MAX_BOUNDARY_LEN`] bounds it, and its padding is ambiguous anyway.
    fn check_epilogue(&self, pos: usize, len: usize) {
        let padding = skip_lwsp(self.data, pos).saturating_sub(pos);
        let is_long = len.saturating_add(padding) >= LONG_LINE;
        if is_long || !is_blank(self.data.get(pos..).unwrap_or_default()) {
            self.ambiguous.set(true);
        }
    }

    /// Takes `bytes` from the budget, or fails with the budget error and takes nothing.
    fn reserve(&self, bytes: usize) -> Result<(), ParseError> {
        let mut memory = self.memory.get();
        let charged = memory.charge(bytes);
        self.memory.set(memory);
        if charged { Ok(()) } else { Err(ParseError::Budget) }
    }

    /// Gives `bytes` back.
    fn release(&self, bytes: usize) {
        let mut memory = self.memory.get();
        memory.refund(bytes);
        self.memory.set(memory);
    }

    /// Reads the part in `data` into `parts`, with [`header_parse_cost`] reserved while its headers are parsed and
    /// the part, charged what it holds, is built. A part that does not fit leaves the parts before it in `parts`.
    /// `truncated` carries the delimiter markers of a part a body limit cut, whose partial delimiter is trimmed.
    fn read_part(
        &self,
        parts: &mut LinkedList<Part<'a>>,
        data: &'a [u8],
        total_header_bytes: &mut usize,
        truncated: Option<(&[u8], &[u8])>,
    ) -> Result<(), ParseError> {
        let held = Cell::new(0_usize);
        let reserve = |block: &[u8]| {
            if !self.is_bounded() {
                return Ok(());
            }
            let cost = header_parse_cost(block);
            self.reserve(cost)?;
            held.set(cost);
            Ok(())
        };
        let parsed = match truncated {
            Some(_) => parse_truncated_part(data, total_header_bytes, &reserve),
            None => parse_part(data, total_header_bytes, &reserve).map(Some),
        };
        let mut stopped = None;
        let kept = parsed.and_then(|part| {
            let Some(mut part) = part else {
                return Ok(None);
            };
            // Before any charge below can fail, so that a budget stop keeps the flag.
            if !self.ambiguous.get() && declares_multipart(&part.headers) {
                self.ambiguous.set(true);
            }
            if let Some((dash_boundary, nl_boundary)) = truncated {
                part.data = trim_truncated_part_data(part.data, dash_boundary, nl_boundary);
            }
            if part.quoted_printable {
                stopped = self.decode_body(&mut part, truncated.is_some())?;
            }
            if self.is_bounded() {
                self.reserve(part.owned_bytes())?;
            }
            Ok(Some(part))
        });
        self.release(held.get());
        // The part is published as far as it was decoded, which is more than Go's processor publishes of a part
        // whose body fails: it returns the error before it adds a field's data to `ARGS_POST`, or a file to
        // `FILES`, and only the temporary file keeps what was decoded. Fail closed: a payload before a byte Go
        // rejects must not be hidden from the rules, and the part counts toward `FILES_COMBINED_SIZE`. Go's
        // processor also reads no further part. Here the parts after it are read and published, as they are what
        // a backend that does not stop at that byte would act on, and the error is reported when the parse ends.
        if let Some(quoted_printable::Stop::Error(message)) = stopped {
            let first = self.decode_error.take().unwrap_or(message);
            self.decode_error.set(Some(first));
            self.decode_failed.set(true);
        }
        if let Some(part) = kept? {
            parts.push_back(part);
        }
        Ok(())
    }

    /// Decodes the quoted-printable body of `part` into a copy it keeps, as Go's `NextPart` does as the part is
    /// read, and returns why decoding stopped early, if it did. `cut` is whether the body ended inside the part.
    ///
    /// A decoded body is never longer than what was sent, so what the copy can take is charged before it is made
    /// and given back once the part, which then holds the copy, is charged what it keeps.
    fn decode_body(&self, part: &mut Part<'a>, cut: bool) -> Result<Option<quoted_printable::Stop>, ParseError> {
        let reserved = if self.is_bounded() {
            allocation_bytes(part.data.len())
        } else {
            0
        };
        self.reserve(reserved)?;
        let end = if cut {
            quoted_printable::End::UnexpectedEof
        } else {
            quoted_printable::End::Eof
        };
        let (mut decoded, stopped) = quoted_printable::decode(part.data, end);
        // Recorded before any charge below can fail, so a budget stop still reports the malformed part as strict.
        if matches!(stopped, Some(quoted_printable::Stop::Error(_))) {
            self.decode_failed.set(true);
        }
        // A body that decoding did not change is the same text twice: keep one copy, the one in the request.
        if decoded != part.data {
            // The copy is as long as what was sent; it keeps only what it decoded. Trimming it allocates the decoded
            // length beside the full buffer until the buffer is freed, so that is charged around the trim.
            let trimmed = if self.is_bounded() {
                allocation_bytes(decoded.len())
            } else {
                0
            };
            if let Err(error) = self.reserve(trimmed) {
                self.release(reserved);
                return Err(error);
            }
            decoded.shrink_to_fit();
            self.release(trimmed);
            part.decoded = Some(decoded);
        }
        part.unexpected_eof = stopped == Some(quoted_printable::Stop::UnexpectedEof);
        self.release(reserved);
        Ok(stopped)
    }

    /// Mark `data` as the prefix a body limit retained under `ProcessPartial`.
    ///
    /// Go's body processor then sees `io.ErrUnexpectedEOF` instead of a final
    /// boundary and inspects the parts it has (`flagUnexpectedEOF`).
    pub(super) fn truncated(mut self, truncated: bool) -> Self {
        self.truncated = truncated;
        self
    }

    /// Parse all parts from the multipart body
    ///
    /// Returns the parts read before parsing stopped, and why it stopped: Go's
    /// `NextPart` loop publishes each part as it reads it, so an error on a later
    /// part must not discard the parts before it.
    pub(super) fn parse(&self) -> (LinkedList<Part<'a>>, Option<ParseError>) {
        let mut parts = LinkedList::new();
        let error = self.collect_parts(&mut parts).err();
        // The first body that could not be decoded is the error Go reports, whatever the parts after it hold; only
        // the host's memory budget, which says the parse did not read what it could not afford, is reported over it.
        let decode = self.decode_error.take().map(ParseError::Decode);
        let error = match (error, decode) {
            (Some(error), _) if error.is_budget() => Some(error),
            (error, decode) => decode.or(error),
        };
        (parts, error)
    }

    /// `parse` for a fixture that either parses cleanly or whose error is all the
    /// test reads: the parts an error collected are dropped.
    #[cfg(test)]
    fn parse_ok(&self) -> Result<Vec<Part<'a>>, ParseError> {
        match self.parse() {
            (_parts, Some(error)) => Err(error),
            (parts, None) => Ok(parts.into_iter().collect()),
        }
    }

    /// Append every part to `parts`, returning why parsing stopped.
    fn collect_parts(&self, parts: &mut LinkedList<Part<'a>>) -> Result<(), ParseError> {
        if self.boundary.is_empty() {
            return Err(ParseError::Parse("boundary is empty".to_owned()));
        }
        if self.boundary.len() > MAX_BOUNDARY_LEN {
            let length = self.boundary.len();
            return Err(ParseError::Limit(format!(
                "boundary length {length} exceeds {MAX_BOUNDARY_LEN}"
            )));
        }

        // Initial boundary: --{boundary}
        // Subsequent boundaries: \r\n--{boundary} or \n--{boundary}
        // Final boundary: --{boundary}--
        let mut boundary_marker = Vec::with_capacity(self.boundary.len().saturating_add(2));
        boundary_marker.extend_from_slice(b"--");
        boundary_marker.extend_from_slice(&self.boundary);
        let boundary_table = prefix_table(&boundary_marker);

        // The first delimiter must begin a line. Go's mime/multipart reads
        // complete preamble lines and skips them, so a marker inside one is
        // preamble text, not a delimiter.
        let Some((first_boundary, nl)) = find_first_boundary(self.data, &boundary_marker, &boundary_table) else {
            // A body cut by the limit can end before any complete delimiter; Go's
            // `NextPart` wraps that `io.EOF` and the processor keeps zero parts.
            return if self.truncated {
                self.cut_open.set(true);
                self.ambiguous.set(!is_cut_before_parts(self.data, &boundary_marker));
                Ok(())
            } else {
                Err(ParseError::Parse("no boundary found".to_owned()))
            };
        };
        // A parser that splits lines at CRLF only reads other lines in a body framed by bare LFs that holds a CRLF.
        let mixes_line_endings = nl == b"\n" && memchr::memmem::find(self.data, b"\r\n").is_some();
        self.ambiguous
            .set(mixes_line_endings || !is_blank(self.data.get(..first_boundary).unwrap_or_default()));
        let after_boundary = first_boundary
            .checked_add(boundary_marker.len())
            .ok_or_else(|| ParseError::Parse("boundary position overflow".to_owned()))?;
        // Skip the linear whitespace Go allows between a boundary and its
        // line ending, then look for a closing marker before the line ending.
        let mut pos = self.skip_padding(after_boundary);
        // Go fixes the line ending at the first delimiter and keeps it for every later
        // one: it starts in CRLF mode, and a first delimiter line that ends in a bare LF
        // switches it to LF (`mime/multipart/multipart.go`, `isBoundaryDelimiterLine`,
        // go1.27.3).
        let mut nl_boundary_marker = nl.to_vec();
        nl_boundary_marker.extend_from_slice(&boundary_marker);

        let mut closed = self
            .data
            .get(pos..)
            .is_some_and(|remaining| remaining.starts_with(b"--"));
        if !closed {
            pos = skip_line_ending(self.data, pos);
        }
        let mut total_header_bytes = 0_usize;
        let cut = Some((boundary_marker.as_slice(), nl_boundary_marker.as_slice()));

        while !closed {
            if parts.len() >= MAX_PARTS {
                return Err(ParseError::Limit(format!("body has more than {MAX_PARTS} parts")));
            }

            let remaining = self
                .data
                .get(pos..)
                .ok_or_else(|| ParseError::Parse("missing final boundary".to_owned()))?;
            if !self.ambiguous.get() && is_ambiguous_header_block(remaining, nl) {
                self.ambiguous.set(true);
            }
            let found = find_next_boundary(self, remaining, &boundary_marker, &boundary_table, nl);
            let (part_end, boundary_start) = match found {
                Some(found) => found,
                None if self.truncated => {
                    // Go reads this last part until the limit's `io.ErrUnexpectedEOF`,
                    // trims the partial delimiter it stopped on, and keeps the part.
                    self.read_part(parts, remaining, &mut total_header_bytes, cut)?;
                    self.cut_open.set(true);
                    return Ok(());
                },
                None => {
                    // A body that stops before its final delimiter still publishes the
                    // part in progress: Go's `NextPart` returns it, and only reading it
                    // fails with `io.ErrUnexpectedEOF`. A partial delimiter at the end is
                    // trimmed like the limit-truncated case.
                    self.read_part(parts, remaining, &mut total_header_bytes, cut)?;
                    return Err(ParseError::Parse("missing final boundary".to_owned()));
                },
            };
            let next_boundary_pos = pos
                .checked_add(part_end)
                .ok_or_else(|| ParseError::Parse("boundary position overflow".to_owned()))?;
            let boundary_marker_pos = pos
                .checked_add(boundary_start)
                .ok_or_else(|| ParseError::Parse("boundary position overflow".to_owned()))?;

            let part_data = self
                .data
                .get(pos..next_boundary_pos)
                .ok_or_else(|| ParseError::Parse("invalid part range".to_owned()))?;
            // The line ending before the marker belongs to the delimiter, unless it is the
            // blank line that ended the headers: Go reads that as the header terminator
            // and then an empty body (`scanUntilBoundary`'s `total == 0` case).
            let part_data = if find_header_end(part_data).is_some() {
                part_data
            } else {
                self.data
                    .get(pos..boundary_marker_pos)
                    .ok_or_else(|| ParseError::Parse("invalid part range".to_owned()))?
            };

            self.read_part(parts, part_data, &mut total_header_bytes, None)?;

            // Go reports a bad delimiter line only after the part before it was read, so
            // the strict error follows a published part.
            let delimiter = delimiter_kind(self.data, boundary_marker_pos, &boundary_marker, nl, self.is_bounded())?;
            if matches!(delimiter, Delimiter::Final) {
                pos = boundary_marker_pos.saturating_add(boundary_marker.len());
                closed = true;
                break;
            }

            // Move past the boundary and the linear whitespace that may
            // separate it from the line ending.
            pos = boundary_marker_pos
                .checked_add(boundary_marker.len())
                .ok_or_else(|| ParseError::Parse("boundary position overflow".to_owned()))?;
            pos = self.skip_padding(pos);

            pos = skip_line_ending(self.data, pos);
        }

        if closed {
            // `pos` is at the two closing dashes.
            self.check_epilogue(pos.saturating_add(2), nl_boundary_marker.len().saturating_add(2));
            Ok(())
        } else {
            Err(ParseError::Parse("missing final boundary".to_owned()))
        }
    }
}

/// Parse the last part of a body that ends before its closing delimiter, cut by a body limit or ended by the client.
/// The caller reports the latter as `missing final boundary`.
///
/// An unfinished header block gives no part. Its lines, the unfinished one too, are checked as Go's
/// `ReadMIMEHeader` checks them before it reaches `io.EOF`: a name without its colon, a lone carriage return and any
/// other bad line are errors, while a cut after the colon of a good line or after a line ending is not.
fn parse_truncated_part<'a>(
    data: &'a [u8],
    total_header_bytes: &mut usize,
    reserve: Reserve<'_>,
) -> Result<Option<Part<'a>>, ParseError> {
    if find_header_end(data).is_none() {
        // `data` is empty when nothing follows the delimiter line: nothing to check or to charge.
        if !data.is_empty() {
            if data.len() > MAX_HEADER_BLOCK {
                return Err(ParseError::Limit(format!(
                    "part header block is {} bytes, limit is {MAX_HEADER_BLOCK}",
                    data.len()
                )));
            }
            reserve(data)?;
            parse_headers(data)?;
        }
        return Ok(None);
    }
    parse_part(data, total_header_bytes, reserve).map(Some)
}

/// Strip the partial delimiter Go's `scanUntilBoundary` withholds from a part cut
/// by the limit, so a truncated closing boundary is not part of the field value.
fn trim_truncated_part_data<'a>(data: &'a [u8], dash_boundary: &[u8], nl_boundary: &[u8]) -> &'a [u8] {
    if dash_boundary.starts_with(data) {
        return data.get(..0).unwrap_or_default();
    }
    let Some(newline) = data
        .iter()
        .rposition(|&byte| byte == nl_boundary.first().copied().unwrap_or_default())
    else {
        return data;
    };
    let suffix = data.get(newline..).unwrap_or_default();
    if nl_boundary.starts_with(suffix) {
        return data.get(..newline).unwrap_or_default();
    }
    data
}

/// What reading a body holds besides its parts, from the `Content-Type` it is read with: the media type, parsed as
/// [`header_parse_cost`] bounds a part's disposition, and the parser's copy of the boundary with the two markers and
/// the prefix table built from it.
pub(super) fn setup_cost(content_type: &[u8]) -> usize {
    header_parse_cost(content_type)
        .saturating_add(content_type.len().saturating_mul(3 + size_of::<usize>()))
        .saturating_add(4 * ALLOCATION_OVERHEAD_BYTES)
}

/// The most the parse of a header block can hold at once, for the host's budget to reserve before it starts.
///
/// The headers are copied out of the block, a folded one is joined beside them, the duplicate check keeps each
/// name, and the disposition is read into parameters that are copied again as the name, the filename and its
/// alternatives are chosen: well under a dozen copies of the block, however it is made up. Every `;` can start a
/// parameter and every line a header, each with an entry the vectors and maps grow by twice and an allocation of
/// its own.
fn header_parse_cost(block: &[u8]) -> usize {
    /// What the copies of one header's name and value add besides their bytes: the entry in the part's list and in
    /// the duplicate check, grown by up to twice, and two allocations.
    const HEADER_BYTES: usize =
        2 * (size_of::<(String, Vec<u8>)>() + size_of::<String>() + 8) + 3 * ALLOCATION_OVERHEAD_BYTES;
    /// What one parameter adds: its slice in the duplicate check, its entry in the parsed list and in the media
    /// type's index, and the allocations of the copies of its name and value.
    const PARAM_BYTES: usize = size_of::<&[u8]>() + 3 * size_of::<HeaderParam>() + 4 * ALLOCATION_OVERHEAD_BYTES;
    let (mut lines, mut params) = (1_usize, 1_usize);
    for &byte in block {
        match byte {
            b'\n' => lines = lines.saturating_add(1),
            b';' => params = params.saturating_add(1),
            _ => {},
        }
    }
    block
        .len()
        .saturating_mul(12)
        .saturating_add(
            lines
                .min(MAX_PART_HEADERS.saturating_add(1))
                .saturating_mul(HEADER_BYTES),
        )
        .saturating_add(params.saturating_mul(PARAM_BYTES))
}

/// Parse a single part (headers + body)
///
/// `total_header_bytes` accumulates the raw header bytes of every part parsed
/// from the same body.
///
/// `reserve` is told the header block once it is within the limits and before anything is copied out of it, and
/// can refuse it.
fn parse_part<'a>(
    data: &'a [u8],
    total_header_bytes: &mut usize,
    reserve: Reserve<'_>,
) -> Result<Part<'a>, ParseError> {
    let (header_end, separator_len) =
        find_header_end(data).ok_or_else(|| ParseError::MalformedHeaders("no blank line after headers".to_owned()))?;

    if header_end > MAX_HEADER_BLOCK {
        return Err(ParseError::Limit(format!(
            "part header block is {header_end} bytes, limit is {MAX_HEADER_BLOCK}"
        )));
    }
    *total_header_bytes = total_header_bytes
        .checked_add(header_end)
        .ok_or_else(|| ParseError::Limit("total header bytes overflow".to_owned()))?;
    if *total_header_bytes > MAX_TOTAL_HEADER_BYTES {
        return Err(ParseError::Limit(format!(
            "total header bytes exceed {MAX_TOTAL_HEADER_BYTES}"
        )));
    }

    let header_data = data
        .get(..header_end)
        .ok_or_else(|| ParseError::MalformedHeaders("invalid header range".to_owned()))?;
    let body_start = header_end
        .checked_add(separator_len)
        .ok_or_else(|| ParseError::MalformedHeaders("invalid body offset".to_owned()))?;

    // The boundary prefix is excluded from part_data, so preserve all part bytes.
    let body_data = data
        .get(body_start..)
        .ok_or_else(|| ParseError::MalformedHeaders("invalid body range".to_owned()))?;

    reserve(header_data)?;
    let headers = parse_headers(header_data)?;

    // Go's `NextPart` reads the first `Content-Transfer-Encoding` value and, when it is `quoted-printable` in any
    // case, decodes the body (`mime/multipart/multipart.go`, go1.27.4). It then removes the header, every copy of
    // it, from the part headers. This parser keeps them all, so that rules which match the header, CRS 922120 among
    // them, see what they saw before the body was decoded, and a repeated copy is flagged as any repeated header.
    let quoted_printable =
        header(&headers, ENCODING_HEADER).is_some_and(|value| value.eq_ignore_ascii_case(b"quoted-printable"));

    let disposition = extract_content_disposition(&headers);
    let ambiguity = header(&headers, "content-disposition")
        .filter(|value| !value.is_empty())
        .map(disposition_ambiguity)
        .unwrap_or_default();
    // Go stores each part header under its canonical key, or under its raw name when it
    // holds a space (`canonicalMIMEHeaderKey`'s `noCanon` path), so only token names
    // fold case: `Content- Disposition` and `content- disposition` are distinct keys.
    let mut seen_headers = std::collections::HashSet::with_capacity(headers.len());
    let repeats_header =
        disposition.repeats_param || headers.iter().any(|(name, _)| !seen_headers.insert(header_key(name)));
    // Django, python-multipart, multiparty and formidable 1 read the last one, this engine the first.
    let repeats_disposition = repeats_header
        && headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("content-disposition"))
            .count()
            > 1;

    Ok(Part {
        name: disposition.name,
        filename: disposition.filename,
        alt_filename: disposition.alt_filename,
        backslash_filenames: disposition.backslash_filenames,
        filename_encoding: disposition.filename_encoding,
        also_field: disposition.malformed_extended_filename || ambiguity.hides_filename || repeats_disposition,
        malformed_disposition: disposition.malformed_extended_filename
            || disposition.bytes_outside_charset
            || ambiguity.spelling,
        headers,
        repeats_header,
        invalid_quoting: disposition.quoted_extended_filename || ambiguity.quoting,
        data: body_data,
        quoted_printable,
        decoded: None,
        unexpected_eof: false,
    })
}

/// The key Go's part header map holds `name` under, for comparison only: a token name
/// folds case, while a name with a space stays as sent
/// (`canonicalMIMEHeaderKey`'s `noCanon` path).
fn header_key(name: &str) -> String {
    if is_token_name(name) {
        name.to_ascii_lowercase()
    } else {
        name.to_owned()
    }
}

/// The value of the first header named `name`, whatever its case.
fn header<'a>(headers: &'a Headers, name: &str) -> Option<&'a [u8]> {
    headers
        .iter()
        .find(|(header, _)| header.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_slice())
}

/// Whether a `Content-Type` among `headers` declares another multipart body: a backend may read parts and files in
/// what this parser reads as one value. A value that holds `multipart/`, in any case, does. Go Coraza's
/// `isNestedMultipart` also wants `boundary`, but Netty takes the next parameter's value as the inner boundary,
/// whatever its name.
fn declares_multipart(headers: &Headers) -> bool {
    headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .any(|(_, value)| {
            value.split_inclusive(|&byte| byte == b'/').any(|run| {
                run.last_chunk::<10>().is_some_and(|word| word.eq_ignore_ascii_case(b"multipart/"))
                    // Go's `strings.ToLower` lowers U+0130 to `i`.
                    || run.last_chunk::<11>().is_some_and(|word| word.eq_ignore_ascii_case("mult\u{130}part/".as_bytes()))
            })
        })
}

/// Parse headers from header data, in order, each name as sent.
///
/// Go's `textproto.ReadMIMEHeader` folds a line that starts with a space or a tab
/// into the previous header's value, joined by one space, and trims spaces and tabs
/// from the ends of every physical line (`net/textproto/reader.go`,
/// `readContinuedLineSlice`, go1.27.3). It also accepts a space inside a header
/// name and keeps the name raw instead of canonicalizing it
/// (`net/textproto/reader.go`, `canonicalMIMEHeaderKey`, go.dev/issue/34540), which
/// is how CRS 922130 sees a `Content- Disposition` part header.
///
/// Values keep their exact bytes, as Go's `textproto` keeps them: an invalid
/// UTF-8 value must not collapse into another one.
fn parse_headers(data: &[u8]) -> Result<Headers, ParseError> {
    let mut headers = Vec::new();
    let mut lines = physical_lines(data).peekable();

    // The first line cannot be a fold: `ReadMIMEHeader` peeks for a leading space or
    // tab before it reads any header line.
    if let Some(first) = lines.peek()
        && is_fold(first)
    {
        if first.len() > TEXT_PROTO_INITIAL_LINE_LIMIT {
            return Err(ParseError::MessageTooLarge);
        }
        return Err(ParseError::InitialLine(quoted(first)));
    }

    while let Some(line) = lines.next() {
        // A truly empty line ends the header block; a line of only spaces or tabs is
        // a fold, which Go's reader joins to the previous value.
        if line.is_empty() {
            break;
        }
        // One logical header line: the first physical line, plus every fold after it.
        let first = trim_space_tab(line);
        let mut folded: Option<Vec<u8>> = None;
        while let Some(continuation) = lines.next_if(|next| is_fold(next)) {
            let joined = folded.get_or_insert_with(|| first.to_vec());
            joined.push(b' ');
            joined.extend_from_slice(trim_space_tab(continuation));
        }
        let logical = folded.as_deref().unwrap_or(first);

        if headers.len() >= MAX_PART_HEADERS {
            return Err(ParseError::Limit(format!(
                "part has more than {MAX_PART_HEADERS} headers"
            )));
        }
        // Go's `mustHaveFieldNameColon` requires the field name on the first line,
        // before any continuation is read.
        if !line.contains(&b':') {
            return Err(ParseError::MissingColon(quoted(line)));
        }
        let colon = logical
            .iter()
            .position(|&byte| byte == b':')
            .ok_or_else(|| ParseError::MissingColon(quoted(line)))?;
        let name = logical.get(..colon).unwrap_or_default();
        // A name is token bytes and spaces, as `canonicalMIMEHeaderKey` accepts them;
        // surrounding spaces stay unless they are the whole name, which Go's
        // `bytes.Cut` leaves empty and rejects.
        if name.is_empty()
            || !name
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~ ".contains(byte))
        {
            return Err(ParseError::MalformedHeaderLine(quoted(logical)));
        }
        let value = logical.get(colon.saturating_add(1)..).unwrap_or_default();
        if value.iter().any(|&byte| (byte < 0x20 && byte != b'\t') || byte == 0x7F) {
            return Err(ParseError::MalformedHeaderLine(quoted(logical)));
        }
        // A header name is confined to token bytes and spaces, which are ASCII.
        let Ok(name) = std::str::from_utf8(name) else {
            return Err(ParseError::MalformedHeaderLine(quoted(logical)));
        };
        // Only the leading whitespace goes, as in Go's `TrimLeft`: the physical lines
        // were already trimmed at both ends, and a trailing fold leaves one space.
        headers.push((name.to_owned(), trim_space_tab_start(value).to_vec()));
    }

    Ok(headers)
}

/// Whether other parsers may read the header block at the start of `part` differently. `nl` is the line ending of the
/// body, which holds no CRLF when that is a bare LF, and the last line may be one the limit cut.
///
/// They may split or join lines at a line ending other than `nl`, a long line or a fold, skip a blank line before the
/// headers, take a name with a space for another one, or keep the blanks after a Content-Disposition as part of it.
fn is_ambiguous_header_block(part: &[u8], nl: &[u8]) -> bool {
    for (index, line) in part.split_inclusive(|&byte| byte == b'\n').enumerate() {
        let ended = line.strip_suffix(nl);
        if ended.is_none() && line.ends_with(b"\n") {
            return true;
        }
        let text = ended.unwrap_or_else(|| strip_carriage_return(line));
        if text.is_empty() {
            return index == 0;
        }
        let mut name = text.iter().take_while(|&&byte| byte != b':');
        let padded_disposition = ended.is_some()
            && matches!(text.last(), Some(b' ' | b'\t'))
            && text
                .get(..20)
                .is_some_and(|name| name.eq_ignore_ascii_case(b"content-disposition:"));
        // The header parse reports a second carriage return, but not after a budget stop or a cut.
        if text.ends_with(b"\r")
            || line.len() >= LONG_LINE
            || is_fold(text)
            || name.any(|&byte| byte == b' ')
            || padded_disposition
        {
            return true;
        }
    }
    false
}

/// The physical lines of `data`, without their line endings, split as Go's
/// `bufio.Reader.ReadLine` splits them: it drops the `\r` of a CRLF ending only, so a
/// bare `\r` stays in the line.
fn physical_lines(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    data.split_inclusive(|&byte| byte == b'\n')
        .map(|line| match line.strip_suffix(b"\n") {
            Some(line) => strip_carriage_return(line),
            None => line,
        })
}

/// `line` without the `\r` of a CRLF ending.
fn strip_carriage_return(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

/// Whether `line` continues the previous header line: Go's `textproto` folds a line
/// that starts with a space or a tab into that header's value.
fn is_fold(line: &[u8]) -> bool {
    line.first().is_some_and(|byte| matches!(byte, b' ' | b'\t'))
}

/// The `filename*` charsets rule 200007 of Go Coraza v3.9.0's recommended configuration allows, in any case.
const FILENAME_CHARSETS: [&[u8]; 3] = [b"utf-8", b"us-ascii", b"iso-8859-1"];

/// What a part's Content-Disposition header says.
#[expect(
    clippy::struct_excessive_bools,
    reason = "these flags report independent Coraza multipart conditions"
)]
struct ContentDisposition {
    /// The part name from `Content-Disposition`, exactly as sent; empty unless the
    /// disposition parses as `form-data` and carries a name.
    name: Vec<u8>,
    /// `filename*` decoded, or else `filename`
    filename: Option<Vec<u8>>,
    /// `filename`, when `filename*` gave a different one
    alt_filename: Option<Vec<u8>>,
    /// `filename` without its backslashes, and `filename*` with them, where they hold any
    backslash_filenames: [Option<Vec<u8>>; 2],
    /// The charset and language of `filename*`
    filename_encoding: Option<FilenameEncoding>,
    /// Whether the header is present and does not parse, continues `filename` (`filename*0`), or has a `filename*`
    /// that isn't `charset'language'value`, names a charset outside [`FILENAME_CHARSETS`], holds an invalid escape,
    /// decodes to nothing or stands without a non-empty plain `filename`
    malformed_extended_filename: bool,
    /// Whether `filename*` decodes to a byte its charset does not have: a parser that converts it stores another name
    bytes_outside_charset: bool,
    /// Whether a parameter appears more than once; the last one counts
    repeats_param: bool,
    /// Whether `filename*` is a quoted string
    quoted_extended_filename: bool,
}

/// Extract the part name, filename and metadata from the Content-Disposition header.
///
/// Example: `form-data; name="field"; filename="file.txt"`
///
/// Go reads all of it from `mime.ParseMediaType`. `Part.parseContentDisposition` empties
/// the parameters when that parse fails, so neither the name nor a filename survives a
/// rejected header, and `Part.FormName` returns the name only when the media type is
/// exactly `form-data` (`mime/multipart/multipart.go:76-111`, go1.27.3). Coraza's
/// `originFileName` does not check the media type, so a part with any other disposition
/// still keeps its filename (`internal/bodyprocessors/multipart.go:285-300`, v3.8.1).
fn extract_content_disposition(headers: &Headers) -> ContentDisposition {
    let disposition = header(headers, "content-disposition").unwrap_or_default();
    let params = parse_header_params(disposition);
    let param = |name: &[u8]| {
        params
            .iter()
            .rev()
            .find(|param| param.name.as_slice() == name)
            .map(|param| param.value.clone())
    };
    let mut seen_params = std::collections::HashSet::with_capacity(params.len());
    let has_duplicate_param = params.iter().any(|param| !seen_params.insert(param.name.as_slice()));
    let quoted_extended_filename = params
        .iter()
        .any(|param| param.name.as_slice() == b"filename*" && param.quoted);

    // Go reads the name from `mime.ParseMediaType`, which resolves RFC 2231
    // `name*` and `name*0`/`name*1*` continuations (`mime/mediatype.go:160-230`).
    let Some(parsed) = media_type::parse(disposition).ok() else {
        // A part with no Content-Disposition simply carries no name, filename or
        // metadata. Only a header that is present but unparseable is a discrepancy
        // worth reporting, which is what Go's `originFileName` flags.
        return ContentDisposition {
            name: Vec::new(),
            filename: None,
            alt_filename: None,
            backslash_filenames: [None, None],
            filename_encoding: None,
            malformed_extended_filename: !disposition.is_empty(),
            bytes_outside_charset: false,
            repeats_param: !disposition.is_empty() && has_duplicate_param,
            quoted_extended_filename: false,
        };
    };
    let resolved = |name: &[u8]| parsed.param(name).map(<[u8]>::to_vec);
    let name = if parsed.media_type() == b"form-data" {
        resolved(b"name").unwrap_or_default()
    } else {
        Vec::new()
    };

    // As Go Coraza reads RFC 5987's `filename*=charset'language'value`
    let plain = param(b"filename");
    // Go Coraza reads the plain `filename` a second time straight from the header with `findParam`, for the
    // `filename*` and continuation branches below, where `mime.ParseMediaType` may have replaced it.
    let raw_plain = raw_param(disposition, b"filename");
    let raw_extended = raw_param(disposition, b"filename*");
    // Werkzeug stores `shell.p\hp` as `shell.php`. A backslash is no error: clients send Windows paths.
    let unescaped_plain = raw_plain
        .filter(|raw| raw.contains(&b'\\'))
        .and_then(|raw| unquote(raw, |_| true));
    // `filename` below is `filename*` without its backslashes, which Go Coraza keeps.
    let kept_extended = raw_extended.filter(|raw| raw.contains(&b'\\')).and_then(|raw| {
        let extended = coraza_unquote(raw);
        let value = extended.splitn(3, |&byte| byte == b'\'').nth(2)?;
        Some(percent_decode_lenient(value).0)
    });
    let continuation = has_filename_continuation(&params);
    // PHP, python-multipart and formidable 1 ignore `filename*` and its continuations. Those that join a
    // continuation do not agree on its segments: Django reads an empty filename from `filename=a; filename*1=""`.
    let no_plain = plain.as_ref().is_none_or(Vec::is_empty);
    let mut content_disposition = ContentDisposition {
        name,
        filename: plain.clone(),
        alt_filename: None,
        backslash_filenames: [unescaped_plain, kept_extended],
        filename_encoding: None,
        malformed_extended_filename: continuation,
        bytes_outside_charset: false,
        repeats_param: false,
        quoted_extended_filename,
    };
    if let Some(raw) = raw_extended {
        let extended = unquote(raw, |_| true).unwrap_or_else(|| raw.to_vec());
        let segments: Vec<&[u8]> = extended.splitn(3, |&byte| byte == b'\'').collect();
        match segments.as_slice() {
            [charset, language, value] => {
                let (decoded, invalid_escape) = percent_decode_lenient(value);
                content_disposition.alt_filename = raw_plain
                    .map(coraza_unquote)
                    .filter(|raw| !raw.is_empty() && raw.as_slice() != decoded.as_slice());
                // Parsers disagree on an empty one: beside a `filename`, Django reads a field and this engine a file.
                // Bytes that are not empty here can be in another charset: `utf-16''%FF%FE` is only a byte order mark.
                content_disposition.malformed_extended_filename |= invalid_escape
                    || no_plain
                    || decoded.is_empty()
                    || !FILENAME_CHARSETS
                        .iter()
                        .any(|known| charset.eq_ignore_ascii_case(known));
                // Decoders reject the C1 controls of iso-8859-1 or read them as windows-1252.
                content_disposition.bytes_outside_charset = decoded.iter().any(|byte| match byte {
                    0x80..=0x9F => !charset.eq_ignore_ascii_case(b"utf-8"),
                    0xA0..=0xFF => charset.eq_ignore_ascii_case(b"us-ascii"),
                    _ => false,
                });
                content_disposition.filename = Some(decoded);
                content_disposition.filename_encoding = Some(FilenameEncoding {
                    charset: (*charset).to_vec(),
                    language: (*language).to_vec(),
                });
            },
            _ => content_disposition.malformed_extended_filename = true,
        }
    } else if continuation {
        // Go does not reassemble a `filename*N` continuation itself
        // (`internal/bodyprocessors/multipart.go:originFileName`). It keeps the raw
        // plain `filename` as the primary reading and exposes ParseMediaType's
        // continuation-resolved value as `altFilename` when it differs.
        if let Some(raw) = raw_plain {
            content_disposition.filename = Some(coraza_unquote(raw));
        }
        if let Some(resolved) = parsed.param(b"filename")
            && !resolved.is_empty()
            && content_disposition.filename.as_deref() != Some(resolved)
        {
            content_disposition.alt_filename = Some(resolved.to_vec());
        }
    }
    content_disposition
}

/// How a Content-Disposition is written that other parsers read differently from this one, so that they may find
/// another name, or a field where this one finds a file.
#[derive(Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "these flags report independent Coraza multipart conditions"
)]
struct Ambiguity {
    /// Its quoting: a parser may end a value elsewhere
    quoting: bool,
    /// Its type, parameter names, white space or encoding: a parser may miss a parameter or read another value
    spelling: bool,
    /// Whether that parameter or value may be the filename, so that a parser reads a field
    hides_filename: bool,
}

/// Checks the raw Content-Disposition `value`, whose parameters are read whatever this finds.
///
/// Browsers and HTTP libraries write `form-data; name="field"; filename="file.txt"`. This makes the checks
/// Go Coraza v3.9.0 makes on how the value is written (`internal/bodyprocessors/multipart.go`, `originFileName`);
/// [`extract_content_disposition`] checks what `filename*` holds, and the difference ledger lists what only Go flags.
/// A value `mime.ParseMediaType` rejects is malformed already, a `"` inside an unquoted value among them.
fn disposition_ambiguity(value: &[u8]) -> Ambiguity {
    let mut segments = split_header_params(value);
    let disposition_type = segments.next().unwrap_or_default();
    let mut found = Ambiguity {
        quoting: disposition_type.contains(&b'\''),
        spelling: disposition_type != b"form-data",
        hides_filename: false,
    };
    let (mut names_file, mut loose) = (false, false);
    for segment in segments {
        let mut halves = segment.splitn(2, |&byte| byte == b'=');
        let key = halves.next().unwrap_or_default();
        let Some(sent) = halves.next() else {
            loose = true;
            continue;
        };
        let written = trim_space_tab_start(key);
        match written {
            b"name" => {},
            b"filename" | b"filename*" => names_file = true,
            _ => found.spelling = true,
        }
        loose |= key.strip_prefix(b" ") != Some(written);
        let (name, value) = (trim_space(key), trim_space(sent));
        found.spelling |= value.len() != sent.len();

        found.quoting |= key.contains(&b'\'');
        // What only changes the text of `filename` leaves a filename, as in `it's.txt`, which .NET sends unquoted.
        let is_filename = || name.eq_ignore_ascii_case(b"filename");
        if value.starts_with(b"\"") {
            // The quote ends the value, so the backslash before it is itself escaped. A parser that does not see
            // that reads on into the next parameters.
            let escapes = value.contains(&b'\\');
            found.quoting |= value.ends_with(b"\\\"") || (escapes && name.eq_ignore_ascii_case(b"name"));
            found.hides_filename |= escapes && !is_filename() && memchr::memmem::find(value, b"\\\"").is_some();
        } else {
            // `filename*=charset'language'value` holds two single quotes; elsewhere one opens a string for PHP.
            let expected = if name.eq_ignore_ascii_case(b"filename*") { 2 } else { 0 };
            let single_quotes = value.iter().filter(|&&byte| byte == b'\'').count() > expected;
            let special = value.iter().any(|byte| b"{}*".contains(byte));
            found.quoting |= single_quotes || special;
            found.hides_filename |= special || (single_quotes && (!is_filename() || value.starts_with(b"'")));
        }
    }
    // Without a filename the part is a field to every parser and its data is inspected as one, so only the
    // separators next to a filename can hide data. Go does not flag `name="field";` either.
    found.spelling |= names_file && loose;
    found.hides_filename |= found.spelling;
    // An encoded-word in a filename, as .NET and Spring send it, is a filename to a parser that does not decode it.
    found.spelling |= has_encoded_word(value);
    found
}

/// Whether `value` may hold an RFC 2047 encoded-word, `=?` followed later by `?=`, its backslashes left out as a
/// parser that unescapes first leaves them out.
fn has_encoded_word(value: &[u8]) -> bool {
    let mut opened = false;
    let mut previous = 0;
    for &byte in value.iter().filter(|&&byte| byte != b'\\') {
        match [previous, byte] {
            [b'=', b'?'] if !opened => {
                opened = true;
                // The `?` that opens the word does not close it.
                previous = 0;
                continue;
            },
            [b'?', b'='] if opened => return true,
            _ => {},
        }
        previous = byte;
    }
    false
}

/// The raw value of the first parameter named `name`, unquoted by Go Coraza's
/// `findParam`: surrounding white space is trimmed as `strings.TrimSpace` trims it, Unicode
/// white space included, and the quoted string, if any, is kept.
///
/// Go compares the name with `strings.EqualFold`, which matches ASCII case alone for the names
/// asked here: neither holds `k` or `s`, the only letters a non-ASCII character folds to.
fn raw_param<'a>(header: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    split_header_params(header).find_map(|part| {
        let part = trim_space(part);
        let equals = part.iter().position(|&byte| byte == b'=')?;
        let key = trim_space(part.get(..equals).unwrap_or_default());
        key.eq_ignore_ascii_case(name)
            .then(|| trim_space(part.get(equals.saturating_add(1)..).unwrap_or_default()))
    })
}

/// Go Coraza's `unquoteIfQuoted`: the content of a quoted string without the backslash before a `"` or a `\`.
/// A value that is not a quoted string is returned as sent.
fn coraza_unquote(value: &[u8]) -> Vec<u8> {
    unquote(value, |byte| matches!(byte, b'"' | b'\\')).unwrap_or_else(|| value.to_vec())
}

/// Whether a parameter continues `filename` under RFC 2231 (`filename*0`,
/// `filename*1*`, ...).
fn has_filename_continuation(params: &[HeaderParam]) -> bool {
    params.iter().any(|param| {
        let key = param.name.as_slice();
        let key = key.strip_suffix(b"*").unwrap_or(key);
        key.strip_prefix(b"filename*")
            .is_some_and(|digits| !digits.is_empty() && digits.iter().all(u8::is_ascii_digit))
    })
}

/// One `name=value` parameter of a header.
#[derive(Debug, PartialEq)]
struct HeaderParam {
    /// Lowercase name
    name: Vec<u8>,
    /// Value, without its quotes
    value: Vec<u8>,
    /// Whether the value was a quoted string
    quoted: bool,
}

/// Parse header parameters like: `form-data; name="value"; filename="file.txt"`, in order
///
/// As in Go Coraza, a `;` inside a quoted string doesn't end the parameter, and a
/// quoted value is unquoted as Go's `mime` package does it. Names and values are trimmed of
/// Unicode white space and names lower-cased with `strings.ToLower`, as Go Coraza's
/// `hasFilenameContinuation` and `hasDuplicateParam` read them, so `;\u{a0}filename=` names a
/// file here as it does there and in `mime.ParseMediaType`.
fn parse_header_params(header: &[u8]) -> Vec<HeaderParam> {
    let mut params = Vec::new();

    for part in split_header_params(header) {
        let part = trim_space(part);

        if let Some(equals) = part.iter().position(|&byte| byte == b'=') {
            let name = to_lower(trim_space(part.get(..equals).unwrap_or_default()));
            let value = trim_space(part.get(equals.saturating_add(1)..).unwrap_or_default());
            let unquoted = unquote(value, is_mime_special);
            params.push(HeaderParam {
                name,
                quoted: unquoted.is_some(),
                value: unquoted.unwrap_or_else(|| value.to_vec()),
            });
        }
    }

    params
}

/// The `;`-separated parts of `header`, a `;` in a quoted string (where a backslash
/// escapes the next character) not separating them.
fn split_header_params(header: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut in_quotes = false;
    let mut escaped = false;
    header.split(move |&byte| {
        if escaped {
            escaped = false;
            return false;
        }
        match byte {
            b'\\' => escaped = in_quotes,
            b'"' => in_quotes = !in_quotes,
            _ => {},
        }
        byte == b';' && !in_quotes
    })
}

/// Whether Go's `mime` package drops the backslash before `byte`, one of RFC 2045's special characters. It keeps
/// the others for the paths MSIE sends unescaped (`"C:\dev\x.txt"`).
fn is_mime_special(byte: u8) -> bool {
    b"()<>@,;:\\\"/[]?=".contains(&byte)
}

/// The content of `value` if it is a quoted string, without each backslash that escapes a byte `escapable` accepts.
fn unquote(value: &[u8], escapable: impl Fn(u8) -> bool) -> Option<Vec<u8>> {
    let inner = value.strip_prefix(b"\"")?.strip_suffix(b"\"")?;
    let mut unquoted = Vec::with_capacity(inner.len());
    let mut i = 0;
    while let Some(&byte) = inner.get(i) {
        match inner.get(i.saturating_add(1)) {
            Some(&next) if byte == b'\\' && escapable(next) => {
                unquoted.push(next);
                i += 1;
            },
            _ => unquoted.push(byte),
        }
        i += 1;
    }
    Some(unquoted)
}

/// The offset where the headers end and the length of the separator after them, or `None` without a blank line.
fn find_header_end(data: &[u8]) -> Option<(usize, usize)> {
    // A part whose first line is blank has an empty header block. RFC 2046 lets a body
    // part carry no header fields, and Go's `textproto.ReadMIMEHeader` returns an empty
    // header for it, so `NextPart` publishes the part and keeps reading. That blank
    // line is the whole separator: the part data starts right after it. Without this
    // case the part would be rejected as malformed and every later part would go uninspected.
    if data.starts_with(b"\r\n") {
        return Some((0, 2));
    }
    if data.starts_with(b"\n") {
        return Some((0, 1));
    }
    // The first blank physical line ends the headers, so scan left to right: searching
    // for `\r\n\r\n` first would pick a later one inside a body whose headers ended
    // with a bare `\n\n` and start the part data past the real separator.
    for (pos, &byte) in data.iter().enumerate() {
        let rest = data.get(pos..).unwrap_or_default();
        let separator_len = match byte {
            b'\r' if rest.starts_with(b"\r\n\r\n") => 4,
            b'\r' if rest.starts_with(b"\r\n\n") => 3,
            b'\n' if rest.starts_with(b"\n\r\n") => 3,
            b'\n' if rest.starts_with(b"\n\n") => 2,
            _ => continue,
        };
        return Some((pos, separator_len));
    }
    None
}

/// Skip linear whitespace (spaces and tabs) at the given position.
///
/// Go's `mime/multipart` accepts optional linear whitespace after a boundary
/// marker and after a closing marker's dashes (`skipLWSPChar`).
fn skip_lwsp(data: &[u8], pos: usize) -> usize {
    let mut end = pos;
    while data.get(end).is_some_and(|byte| matches!(*byte, b' ' | b'\t')) {
        end = end.saturating_add(1);
    }
    end
}

/// Skip a line ending (CRLF or LF) at the given position
fn skip_line_ending(data: &[u8], pos: usize) -> usize {
    let Some(remaining) = data.get(pos..) else {
        return data.len();
    };
    if remaining.starts_with(b"\r\n") {
        pos.saturating_add(2)
    } else if remaining.starts_with(b"\n") {
        pos.saturating_add(1)
    } else {
        pos
    }
}

/// A delimiter line Go's `mime/multipart` accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Delimiter {
    /// `--boundary` followed by linear whitespace and the body's line ending.
    Part,
    /// `--boundary--` followed by linear whitespace and the line ending or end of input.
    Final,
}

/// Find the first delimiter, with the line ending it fixes for the whole body.
///
/// Go's `mime/multipart` skips complete preamble lines, so a marker inside one is
/// preamble text, not a delimiter. It starts in CRLF mode: only a first delimiter that
/// ends in a bare LF switches the reader to LF, and a closing marker must end in CRLF or
/// the input, so a first line such as `--b--\n` stays preamble
/// (`isBoundaryDelimiterLine`, go1.27.3).
fn find_first_boundary(data: &[u8], marker: &[u8], table: &[usize]) -> Option<(usize, &'static [u8])> {
    let start = find_subsequence_where(data, marker, table, |data, start| {
        let starts_line = start == 0
            || start
                .checked_sub(1)
                .and_then(|before| data.get(before))
                .is_some_and(|byte| *byte == b'\n');
        starts_line && first_delimiter_nl(data, start, marker).is_some()
    })?;
    Some((start, first_delimiter_nl(data, start, marker)?))
}

/// The line ending the first delimiter at `marker_start` fixes for the body, if that line
/// is the first delimiter at all.
fn first_delimiter_nl(data: &[u8], marker_start: usize, marker: &[u8]) -> Option<&'static [u8]> {
    let after_marker = marker_start.checked_add(marker.len())?;
    let tail = data.get(after_marker..)?;
    let ended = skip_lwsp_slice(tail);
    if ended.starts_with(b"\r\n") {
        return Some(b"\r\n");
    }
    if ended.starts_with(b"\n") {
        return Some(b"\n");
    }
    // Go's `isFinalBoundary` requires the closing dashes right after the marker:
    // linear whitespace before them makes the line no delimiter at all.
    let closing = skip_lwsp_slice(tail.strip_prefix(b"--")?);
    (closing.is_empty() || closing.starts_with(b"\r\n")).then_some(&b"\r\n"[..])
}

/// Find the next delimiter, returning the end of the part body and the marker position.
///
/// `nl` is the line ending of the body's first delimiter: Go's part reader ends a part
/// where such a line ending is followed by the marker, so a marker behind another line
/// ending stays part of the body. Another parser may end the part at such a marker, so it makes the body ambiguous,
/// unless it is a delimiter line that the limit cut.
///
/// Kept out of line: inlined into [`MultipartParser::parse`], the per-byte scan spills registers to the stack, which
/// costs about 6 % more instructions on a 1 `MiB` upload.
#[inline(never)]
fn find_next_boundary(
    parser: &MultipartParser<'_>,
    data: &[u8],
    marker: &[u8],
    table: &[usize],
    nl: &[u8],
) -> Option<(usize, usize)> {
    let mut cut = false;
    let marker_pos = find_subsequence_where(data, marker, table, |data, start| {
        if is_delimiter_candidate(data, start, marker, nl) {
            return true;
        }
        // The search ends at a cut delimiter: a marker of dashes only would be found again inside it.
        cut = parser.truncated && is_cut_delimiter(data, start, marker, nl);
        if !cut {
            parser.ambiguous.set(true);
        }
        cut
    })
    .filter(|_| !cut)?;
    let line_feed_pos = marker_pos.checked_sub(1)?;
    // In CRLF mode the carriage return belongs to the delimiter; in LF mode Go's reader
    // looks for a bare LF, so the carriage return stays in the part body.
    let part_end = if nl == b"\r\n" {
        line_feed_pos
            .checked_sub(1)
            .filter(|&carriage_return_pos| data.get(carriage_return_pos) == Some(&b'\r'))
            .unwrap_or(line_feed_pos)
    } else {
        line_feed_pos
    };
    Some((part_end, marker_pos))
}

/// Whether the line at `marker_start` is where Go's part reader ends a part: it starts
/// after `nl`, and the marker is followed by a byte that can begin a delimiter
/// (`matchAfterPrefix`). Whether the line really is a delimiter is
/// [`delimiter_kind`]'s decision.
///
/// A line that never ends is not a candidate: Go's reader ends there with `io.EOF`, and
/// only a closing marker may end the input.
fn is_delimiter_candidate(data: &[u8], marker_start: usize, marker: &[u8], nl: &[u8]) -> bool {
    let starts_line = marker_start
        .checked_sub(nl.len())
        .and_then(|before| data.get(before..marker_start))
        .is_some_and(|ending| ending == nl);
    if !starts_line {
        return false;
    }
    let Some(tail) = marker_start
        .checked_add(marker.len())
        .and_then(|after| data.get(after..))
    else {
        return false;
    };
    // `matchAfterPrefix`: a space, tab or line ending can follow the marker, and so can a
    // closing `--`, but a single dash cannot.
    let can_follow = match tail.first() {
        Some(b' ' | b'\t' | b'\r' | b'\n') => true,
        Some(b'-') => tail.get(1) == Some(&b'-'),
        _ => false,
    };
    if !can_follow {
        return false;
    }
    tail.contains(&b'\n') || closing_marker_at_eof(tail)
}

/// Whether `data` ends inside the delimiter line at `marker_start`.
fn is_cut_delimiter(data: &[u8], marker_start: usize, marker: &[u8], nl: &[u8]) -> bool {
    data.split_at_checked(marker_start)
        .is_some_and(|(before, line)| before.ends_with(nl) && is_cut_line(line, marker, nl))
}

/// Whether `line` starts with `marker` and can be a delimiter line without its line feed. Only a closing one may be
/// padded, and not so much that the line is a long one.
fn is_cut_line(line: &[u8], marker: &[u8], nl: &[u8]) -> bool {
    line.strip_prefix(marker)
        .is_some_and(|tail| match tail.strip_prefix(b"--") {
            Some(closing) => line.len().saturating_add(1) < LONG_LINE && nl.starts_with(skip_lwsp_slice(closing)),
            None => tail == b"-" || nl.starts_with(tail),
        })
}

/// Whether `data`, cut before its first delimiter, holds only blanks and the start of that delimiter.
fn is_cut_before_parts(data: &[u8], marker: &[u8]) -> bool {
    let line_feed = data.iter().rposition(|&byte| byte == b'\n');
    let (before, line) = data.split_at(line_feed.map_or(0, |line_feed| line_feed.saturating_add(1)));
    is_blank(before) && (is_blank(line) || marker.starts_with(line) || is_cut_line(line, marker, b"\r\n"))
}

/// Whether `text` holds only spaces, tabs, line endings, vertical tabs and form feeds.
fn is_blank(text: &[u8]) -> bool {
    text.iter().all(|byte| matches!(byte, b' ' | b'\t'..=b'\r'))
}

/// Whether `tail`, which starts just after a boundary marker, is `--` followed by linear
/// whitespace and the end of the input, which Go accepts as the final boundary.
fn closing_marker_at_eof(tail: &[u8]) -> bool {
    let Some(closing) = tail.strip_prefix(b"--") else {
        return false;
    };
    skip_lwsp_slice(closing).is_empty()
}

/// Classify the delimiter line at `marker_start`, which [`is_delimiter_candidate`] found.
///
/// A line that is no delimiter under `nl` is one Go reports as
/// `multipart: expecting a new Part; got line "<line>"`, quoted as sent.
///
/// With `bounded`, only the first bytes of a long delimiter line are quoted, as the whole of it would be allocated
/// beyond what the host's budget reserved.
fn delimiter_kind(
    data: &[u8],
    marker_start: usize,
    marker: &[u8],
    nl: &[u8],
    bounded: bool,
) -> Result<Delimiter, ParseError> {
    let after_marker = marker_start.saturating_add(marker.len());
    let tail = data.get(after_marker..).unwrap_or_default();
    if skip_lwsp_slice(tail).starts_with(nl) {
        return Ok(Delimiter::Part);
    }
    // The closing dashes must follow the marker directly, as in Go's `isFinalBoundary`.
    if let Some(closing) = tail.strip_prefix(b"--") {
        let closing = skip_lwsp_slice(closing);
        if closing.is_empty() || closing.starts_with(nl) {
            return Ok(Delimiter::Final);
        }
    }
    let line = data.get(marker_start..).unwrap_or_default();
    let line_len = line
        .iter()
        .position(|&byte| byte == b'\n')
        .map_or(line.len(), |index| index.saturating_add(1));
    let line = line.get(..line_len).unwrap_or_default();
    let line = if bounded {
        line.get(..QUOTED_EXCERPT_BYTES.saturating_add(1).min(line.len()))
            .unwrap_or(line)
    } else {
        line
    };
    Err(ParseError::UnexpectedLine(quoted(line)))
}

/// `bytes` without its leading spaces and tabs.
fn skip_lwsp_slice(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| !matches!(*byte, b' ' | b'\t'))
        .unwrap_or(bytes.len());
    bytes.get(start..).unwrap_or_default()
}

/// Build the prefix-function table of `pattern` for a linear-time search.
fn prefix_table(pattern: &[u8]) -> Vec<usize> {
    let mut table = vec![0; pattern.len()];
    let mut matched = 0_usize;
    for index in 1..pattern.len() {
        let byte = pattern.get(index).copied().unwrap_or_default();
        while matched > 0 && pattern.get(matched).copied() != Some(byte) {
            matched = table.get(matched.saturating_sub(1)).copied().unwrap_or(0);
        }
        if pattern.get(matched).copied() == Some(byte) {
            matched = matched.saturating_add(1);
        }
        if let Some(slot) = table.get_mut(index) {
            *slot = matched;
        }
    }
    table
}

/// Find the first occurrence of `needle` in `haystack` that `accept` approves,
/// in O(haystack + needle) time with a precomputed [`prefix_table`].
fn find_subsequence_where(
    haystack: &[u8],
    needle: &[u8],
    table: &[usize],
    mut accept: impl FnMut(&[u8], usize) -> bool,
) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    let mut matched = 0_usize;
    for (index, byte) in haystack.iter().copied().enumerate() {
        while matched > 0 && needle.get(matched).copied() != Some(byte) {
            matched = table.get(matched.saturating_sub(1)).copied().unwrap_or(0);
        }
        if needle.get(matched).copied() == Some(byte) {
            matched = matched.saturating_add(1);
        }
        if matched == needle.len() {
            let start = index.saturating_add(1).saturating_sub(needle.len());
            if accept(haystack, start) {
                return Some(start);
            }
            matched = table.get(matched.saturating_sub(1)).copied().unwrap_or(0);
        }
    }
    None
}

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "parser tests use fixed multipart fixtures"
)]
mod tests {
    use super::{super::go_flags_the_cut, *};

    #[test]
    fn test_multipart_with_file() {
        let body = b"--boundary\r\n\
Content-Disposition: form-data; name=\"file\"; filename=\"test.txt\"\r\n\
Content-Type: text/plain\r\n\
\r\n\
file content\r\n\
--boundary--";

        let parser = MultipartParser::new("boundary", body);
        let parts = parser.parse_ok().unwrap();

        assert_eq!(parts.len(), 1);
        let part = parts.first().unwrap();
        assert_eq!(part.name.as_slice(), b"file");
        assert_eq!(part.filename.as_deref(), Some(&b"test.txt"[..]));
        assert_eq!(header(&part.headers, "Content-Type"), Some(&b"text/plain"[..]));
        assert_eq!(part.data, b"file content");
    }

    /// The fields RFC 2231 affects in one part.
    type Rfc2231Fields = (Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>, bool);

    /// Parse one part and return the fields RFC 2231 affects.
    fn rfc2231_fields(disposition: &str) -> Rfc2231Fields {
        let body = format!("--b\r\nContent-Disposition: {disposition}\r\n\r\nv\r\n--b--");
        let parts = MultipartParser::new("b", body.as_bytes()).parse_ok().unwrap();
        let part = parts.first().unwrap();
        (
            part.name.clone(),
            part.filename.clone(),
            part.alt_filename.clone(),
            part.malformed_disposition,
        )
    }

    #[test]
    fn decodes_rfc_2231_names_like_go() {
        // The decoding is `media_type`'s; this checks that the part name comes from it.
        assert_eq!(rfc2231_fields("form-data; name*0=long; name*1=name").0, b"longname");
    }

    #[test]
    fn a_quoted_extended_filename_is_read_without_and_with_its_backslashes() {
        // This engine reads a quoted `filename*` without its backslashes. Go Coraza 3.9.0 keeps them, and that
        // reading is in `backslash_filenames`.
        let disposition = disposition_of(br#"form-data; name=f; filename*="utf-8''x.p\hp""#);
        assert_eq!(disposition.filename.as_deref(), Some(&b"x.php"[..]));
        assert_eq!(disposition.alt_filename, None);
        assert_eq!(disposition.backslash_filenames, [None, Some(br"x.p\hp".to_vec())]);
    }

    #[test]
    fn decodes_rfc_2231_filenames_and_keeps_continuation_readings() {
        let (_, filename, alt, malformed) = rfc2231_fields("form-data; name=f; filename*=utf-8''%FF.txt");
        assert_eq!(filename.as_deref(), Some(&b"\xff.txt"[..]));
        assert_eq!(alt, None);
        assert!(malformed, "PHP reads a field without a plain filename");

        // Whatever the charset, the escapes are decoded to bytes, as Coraza's own
        // originFileName does; a charset outside the list is flagged, and so is a byte the charset does not have.
        for (charset, byte, flagged) in [
            ("iso-8859-1", 0xFF, false),
            ("ISO-8859-1", 0xFF, false),
            ("iso-8859-1", 0xA0, false),
            ("iso-8859-1", 0x9F, true),
            ("ISO-8859-1", 0x80, true),
            ("iso-8859-1", 0x7F, false),
            ("UTF-8", 0xFF, false),
            ("UTF-8", 0x85, false),
            ("US-ASCII", 0xFF, true),
            ("us-ascii", 0x80, true),
            ("us-ascii", 0x7F, false),
            ("", 0xFF, true),
            ("utf-16", 0xFF, true),
            ("utf-8-sig", 0xFF, true),
            ("punycode", 0xFF, true),
            ("latin1", 0xFF, true),
        ] {
            let (_, filename, _, malformed) = rfc2231_fields(&format!(
                "form-data; name=f; filename=a; filename*={charset}''%{byte:X}.txt"
            ));
            assert_eq!(filename, Some([&[byte], &b".txt"[..]].concat()), "{charset} {byte:X}");
            assert_eq!(malformed, flagged, "{charset} {byte:X}");
        }

        // Go does not reassemble a continuation itself for the primary filename.
        // It keeps the raw plain `filename` and exposes ParseMediaType's resolved
        // reading as altFilename.
        let (_, filename, alt, malformed) =
            rfc2231_fields("form-data; name=f; filename=\"plain.txt\"; filename*0=\"long\"; filename*1=\".txt\"");
        assert_eq!(filename.as_deref(), Some(&b"plain.txt"[..]));
        assert_eq!(alt.as_deref(), Some(&b"long.txt"[..]));
        assert!(malformed);
    }

    #[test]
    fn a_plain_filename_fallback_uses_coraza_unquoting() {
        // Go Coraza reads the plain `filename` with `findParam` and `unquoteIfQuoted`, which drops only the backslash
        // before a `"` or a `\` (`internal/bodyprocessors/multipart.go`, v3.9.0), and then without any backslash.
        let body = b"--b\r\n\
Content-Disposition: form-data; name=\"f\"; filename=\"C:\\dev\\x.txt\"; filename*=utf-8''a.txt\r\n\
\r\n\
DATA\r\n\
--b--\r\n";
        let parts = MultipartParser::new("b", body).parse_ok().unwrap();
        let part = parts.first().unwrap();
        assert_eq!(part.filename.as_deref(), Some(&b"a.txt"[..]));
        assert_eq!(part.alt_filename.as_deref(), Some(&b"C:\\dev\\x.txt"[..]));
        assert_eq!(part.backslash_filenames, [Some(b"C:devx.txt".to_vec()), None]);

        // The continuation reading keeps the raw plain filename as its primary reading,
        // with ParseMediaType's resolved value as the alternate one.
        let body = b"--b\r\n\
Content-Disposition: form-data; name=\"f\"; filename=\"C:\\dev\\x.txt\"; filename*0=\"long\"; filename*1=\".txt\"\r\n\
\r\n\
DATA\r\n\
--b--\r\n";
        let parts = MultipartParser::new("b", body).parse_ok().unwrap();
        let part = parts.first().unwrap();
        assert_eq!(part.filename.as_deref(), Some(&b"C:\\dev\\x.txt"[..]));
        assert_eq!(part.backslash_filenames, [Some(b"C:devx.txt".to_vec()), None]);
        assert_eq!(part.alt_filename.as_deref(), Some(&b"long.txt"[..]));
    }

    #[test]
    fn repeated_filename_parameters_yield_no_filename_like_go() {
        // `mime.ParseMediaType` rejects the repeated parameter, so
        // `Part.parseContentDisposition` empties the parameters: Go's `FormName` and
        // `originFileName` return nothing at all (`mime/multipart/multipart.go:76-111`,
        // `internal/bodyprocessors/multipart.go:285-300`). The discrepancy still reaches
        // MULTIPART_DUPLICATE_PART_HEADER and MULTIPART_STRICT_ERROR.
        let headers = vec![(
            "Content-Disposition".to_owned(),
            br#"form-data; name="upload"; filename="safe.jpg"; filename="shell.php""#.to_vec(),
        )];
        let disposition = extract_content_disposition(&headers);
        assert!(disposition.name.is_empty());
        assert_eq!(disposition.filename, None);
        assert_eq!(disposition.alt_filename, None);
        assert!(disposition.malformed_extended_filename);
        assert!(disposition.repeats_param);

        // Repeated identical values are not a parse error for Go either.
        let headers = vec![(
            "Content-Disposition".to_owned(),
            br#"form-data; name="upload"; filename="same.jpg"; filename="same.jpg""#.to_vec(),
        )];
        let disposition = extract_content_disposition(&headers);
        assert_eq!(disposition.name.as_slice(), b"upload");
        assert_eq!(disposition.filename.as_deref(), Some(&b"same.jpg"[..]));
        assert!(!disposition.malformed_extended_filename);
        assert!(!disposition.repeats_param);
    }

    /// What a part whose `Content-Disposition` is `value` says.
    fn disposition_of(value: &[u8]) -> ContentDisposition {
        extract_content_disposition(&vec![("Content-Disposition".to_owned(), value.to_vec())])
    }

    #[test]
    fn disposition_parameters_are_trimmed_of_the_white_space_go_trims() {
        // `mime.ParseMediaType` and the `strings.TrimSpace` of Go Coraza's `findParam`, `hasFilenameContinuation` and
        // `hasDuplicateParam` trim every one of these.
        for space in media_type::GO_SPACES {
            // Go reads `x.php` as the file name in each shape (`mime.ParseMediaType`, `findParam`).
            for value in [
                format!("form-data; name=\"f\";{space}filename=\"x.php\""),
                format!("form-data; name=\"f\"; filename{space}=\"x.php\""),
                format!("form-data; name=\"f\"; filename={space}x.php{space}"),
                format!("form-data; name=\"f\"; filename=\"x.php\"{space}"),
                format!("form-data; name=\"f\"; filename=a;{space}filename*=utf-8''x.php"),
                format!("form-data; name=\"f\"; filename=a; filename*={space}utf-8''x.php{space}"),
            ] {
                let disposition = disposition_of(value.as_bytes());
                assert_eq!(disposition.name.as_slice(), b"f", "{value:?}");
                assert_eq!(disposition.filename.as_deref(), Some(&b"x.php"[..]), "{value:?}");
                assert!(!disposition.malformed_extended_filename, "{value:?}");
                assert!(!disposition.repeats_param, "{value:?}");
            }
            // A quoted `filename*` is invalid quoting in Go however it is spaced.
            let value = format!("form-data; name=\"f\";{space}filename*=\"utf-8''x.php\"{space}");
            let disposition = disposition_of(value.as_bytes());
            assert_eq!(disposition.filename.as_deref(), Some(&b"x.php"[..]), "{value:?}");
            assert!(disposition.quoted_extended_filename, "{value:?}");
            // A continuation is flagged, and both readings kept, as Go's `hasFilenameContinuation` does.
            let value = format!("form-data; name=\"f\"; filename=\"a.txt\";{space}filename*0=\"x.php\"");
            let disposition = disposition_of(value.as_bytes());
            assert_eq!(disposition.filename.as_deref(), Some(&b"a.txt"[..]), "{value:?}");
            assert_eq!(disposition.alt_filename.as_deref(), Some(&b"x.php"[..]), "{value:?}");
            assert!(disposition.malformed_extended_filename, "{value:?}");
            // A repeated name is a duplicate, which `mime.ParseMediaType` rejects.
            let value = format!("form-data; name=\"f\"; filename=\"a.txt\";{space}filename=\"x.php\"");
            let disposition = disposition_of(value.as_bytes());
            assert_eq!(disposition.filename, None, "{value:?}");
            assert!(disposition.malformed_extended_filename, "{value:?}");
            assert!(disposition.repeats_param, "{value:?}");
        }
    }

    #[test]
    fn a_disposition_other_parsers_read_differently_is_ambiguous() {
        // Invalid quoting: single quotes, an escaped backslash before the closing quote, a backslash in a name, and
        // braces or an asterisk in an unquoted value.
        let quoting = [
            "form-data; name=q; filename='a.txt'",
            "form-data; name=f; filename*=utf-8''it's.txt",
            r#"form-data; name="q"; filename="a\\""#,
            r#"form-data; name="i\d""#,
            "form-data; name={q}",
            "form-data; name=q; filename={x}",
            "form-data; name=q; filename=shell.php*.txt",
            "form-data; name=q; filename*=utf-8''{x}",
        ];
        let spelling = [
            // The type and the parameter names.
            "Form-Data; name=q",
            "attachment; filename=a.txt",
            "form-data ; name=q",
            "form-data; NAME=q",
            "form-data; name=q; FileName=a.txt",
            "form-data; name=q; FILENAME*=utf-8''a.txt",
            "form-data; name=q; size=1",
            "form-data; name =q",
            "form-data;\u{a0}name=q",
            // Loose separators next to a filename, and white space around a value.
            "form-data; name=q;filename=a.txt",
            "form-data;name=q; filename=a.txt",
            "form-data; name=q;  filename=a.txt",
            "form-data; name=q;\tfilename=a.txt",
            "form-data; name=q; filename=a.txt;",
            "form-data; name=q;filename*=utf-8''a.txt",
            "form-data; name=q ; filename=a.txt",
            "form-data; name=q; filename= a.txt",
            "form-data; name=\u{a0}\"q\"",
            // An encoded-word, also once its backslashes are removed.
            "form-data; name=\"=?UTF-8?B?aWQ=?=\"",
            r#"form-data; name="q"; filename="=\?UTF-8?B?YQ=?\=""#,
        ];
        let both = [
            "form-data; name=q; x='; filename=a.txt; y='",
            "form-data; name=q; x'=1",
            "form'data; name=q",
            r#"form-data; a="z\\"; filename="n.txt"; b="z\\""#,
            r#"form-data; NAME="i\d""#,
        ];
        let neither = [
            "form-data",
            "form-data; name=q; filename=\"\"",
            "form-data; name=\"it's {a}*[]\"; filename=\"it's a{b}*.txt\"",
            r#"form-data; name="q"; filename="C:\dev\a.txt""#,
            r#"form-data; name="q"; filename="q\"r\\s.txt""#,
            "form-data; name=q; filename=a.txt; filename*=utf-8''a.txt",
            "form-data; name=\"é\"; filename=\"résumé 日本.txt\"",
            "form-data; name=\"q\"; filename=\" a;name=b ; c.txt \"",
            // Loose separators without a filename.
            "form-data;name=\"q\";",
            // Not an encoded-word.
            "form-data; name=\"a?=b=?\"; filename=\"c\"",
            "form-data; name=\"a=?=b\"",
        ];
        for (values, quoting, spelling) in [
            (&quoting[..], true, false),
            (&spelling, false, true),
            (&both, true, true),
            (&neither, false, false),
        ] {
            for value in values {
                let found = disposition_ambiguity(value.as_bytes());
                assert_eq!((found.quoting, found.spelling), (quoting, spelling), "{value}");
            }
        }
        // `mime.ParseMediaType` rejects a double quote inside an unquoted value.
        assert!(rfc2231_fields("form-data; name=f; filename=a\"b").3);
    }

    #[test]
    fn a_rejected_disposition_finds_the_duplicate_names_go_finds() {
        // Go's `hasDuplicateParam` compares `strings.ToLower(strings.TrimSpace(key))`, which maps U+0130 to `i` and
        // every byte that is not UTF-8 to U+FFFD.
        for value in [
            b"form-data; F\xc4\xb0LENAME=a; filename=b".as_slice(),
            b"form-data; a\xff=1; a\xfe=2",
            b"form-data; a\xff=1; a\xef\xbf\xbd=2",
            b"form-data; a\xe2\x82=1; a\xef\xbf\xbd\xef\xbf\xbd=2",
        ] {
            let disposition = disposition_of(value);
            assert!(disposition.malformed_extended_filename, "{value:?}");
            assert!(disposition.repeats_param, "{value:?}");
        }
        // U+0131 (dotless `ı`) has no lower-case mapping to `i`.
        let disposition = disposition_of(b"form-data; f\xc4\xb1lename=a; filename=b");
        assert!(disposition.malformed_extended_filename);
        assert!(!disposition.repeats_param);
    }

    #[test]
    fn truncated_bodies_keep_the_parts_read_before_the_limit() {
        let file_body = b"--a\n\
Content-Disposition: form-data; name=\"f\"; filename=\"x.txt\"\n\
Content-Type: text/plain\n\
\n\
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n\
--a--\n";
        let parts = MultipartParser::new("a", &file_body[..150])
            .truncated(true)
            .parse_ok()
            .unwrap();
        let part = parts.first().unwrap();
        assert_eq!(part.name.as_slice(), b"f");
        assert_eq!(part.filename.as_deref(), Some(&b"x.txt"[..]));
        assert!(part.data.iter().all(|&byte| byte == b'A'));

        let field_body = b"--a\n\
Content-Disposition: form-data; name=\"t\"\n\
\n\
BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\n\
--a--\n";
        let parts = MultipartParser::new("a", &field_body[..150])
            .truncated(true)
            .parse_ok()
            .unwrap();
        assert_eq!(parts.first().unwrap().data, b"B".repeat(104).as_slice());

        // The closing boundary itself was cut: the partial delimiter is not part
        // of the field value.
        let closing_body = b"--a\n\
Content-Disposition: form-data; name=\"u\"\n\
\n\
DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD\n\
--a--\n";
        let parts = MultipartParser::new("a", &closing_body[..150])
            .truncated(true)
            .parse_ok()
            .unwrap();
        assert_eq!(parts.first().unwrap().data, b"D".repeat(100).as_slice());
    }

    #[test]
    fn truncated_bodies_still_reject_malformed_headers() {
        let body = b"--a\nBad Header\n\nvalue";
        assert!(MultipartParser::new("a", body).truncated(true).parse_ok().is_err());

        // A header block cut before its blank line is discarded, as Go's reader
        // reports no part for it.
        let body = b"--a\nContent-Disposition: form-data; name=\"t\"";
        let parts = MultipartParser::new("a", body).truncated(true).parse_ok().unwrap();
        assert!(parts.is_empty());
    }

    #[test]
    fn a_limit_cut_inside_a_header_block_is_an_error_where_go_has_one() {
        let field = "Content-Disposition: form-data; name=f";
        let file = "Content-Disposition: form-data; name=u; filename=\"a.txt\"\nContent-Type: text/plain";
        // Continuation lines, which need no colon.
        let folded = "Content-Disposition: form-data;\n name=f;\n\tx=y";
        for nl in ["\r\n", "\n"] {
            for (first, second) in [(field, file), (file, field), (folded, file), (file, folded)] {
                let delimiter = format!("--b{nl}");
                let first = format!("{first}\n\n").replace('\n', nl);
                let second = format!("{second}\n\n").replace('\n', nl);
                let head = format!("{delimiter}{first}v{nl}{delimiter}");
                let body = format!("{head}{second}PAY{nl}--b--{nl}");
                let blocks = [
                    delimiter.len()..delimiter.len() + first.len(),
                    head.len()..head.len() + second.len(),
                ];
                for cut in 0..=body.len() {
                    let read = body.as_bytes().get(..cut).unwrap();
                    let parser = MultipartParser::new("b", read).truncated(true);
                    let (parts, error) = parser.parse();
                    let flagged = blocks.iter().any(|block| go_flags_the_cut(read, block));
                    assert_eq!(error.is_some(), flagged, "{cut} of {body:?}");
                    let inside = blocks.iter().any(|block| block.start < cut && cut < block.end);
                    assert!(!inside || error.is_some() || parser.cut_open(), "{cut} of {body:?}");
                    // The parts before the cut are kept.
                    let complete = blocks.iter().filter(|block| block.end <= cut).count();
                    assert_eq!(parts.len(), complete, "{cut} of {body:?}");
                }
            }
        }
    }

    #[test]
    fn an_unfinished_header_block_is_checked_as_go_reads_it() {
        // The last column: whether the lines are well formed, so that the oracle of the cut tests is checked too.
        for (block, flagged, checks_the_oracle) in [
            ("", false, true),
            ("\r", true, true),
            // A first line that is a fold.
            (" ", true, true),
            ("\t", true, true),
            // Names.
            ("X Y", true, true),
            ("X Y: 1", false, true),
            ("X(:", true, false),
            (":", true, false),
            // Values.
            ("X: a\u{1}", true, false),
            ("X: a\r", true, true),
            ("X: a\r\n", false, true),
            // Folds.
            ("X: a\r\n ", false, true),
            ("X: a\r\n \r", true, true),
            ("X: a\r\n b", false, true),
            // A bad complete line stays an error.
            ("XA\r\nX: a", true, false),
            ("X: a\u{1}\r\nY:", true, false),
            // Lines that look like a delimiter.
            ("X: a\r\n--", true, false),
            ("X: a\r\n--b-", true, false),
        ] {
            let body = format!("--b\r\n{block}");
            let parser = MultipartParser::new("b", body.as_bytes()).truncated(true);
            let (parts, error) = parser.parse();
            assert_eq!(error.is_some(), flagged, "{body:?}");
            assert!(parts.is_empty(), "{body:?}");
            if checks_the_oracle {
                let rest = "--b\r\n".len()..usize::MAX;
                assert_eq!(go_flags_the_cut(body.as_bytes(), &rest), flagged, "{body:?}");
            }
        }
    }

    #[test]
    fn a_bad_unfinished_header_line_is_reported_as_go_reports_it() {
        // Cut by the limit, and ended by the client, where `missing final boundary` would otherwise follow.
        for truncated in [true, false] {
            let parser = MultipartParser::new("b", b"--b\r\nContent-Dis").truncated(truncated);
            let message = parser.parse().1.map(|error| error.go_message());
            assert_eq!(
                message.as_deref(),
                Some("malformed MIME header: missing colon: \"Content-Dis\""),
                "{truncated}"
            );
        }
    }

    #[test]
    fn an_unfinished_header_block_is_bounded_and_reserved_whole_before_it_is_parsed() {
        // The complete line is within the limit, and only the unfinished one goes over it.
        let mut block = b"X: 1\r\nY: ".to_vec();
        block.resize(MAX_HEADER_BLOCK, b'a');
        assert!(matches!(parse_truncated_part(&block, &mut 0, &|_| Ok(())), Ok(None)));
        block.push(b'a');
        assert!(matches!(
            parse_truncated_part(&block, &mut 0, &|_| Ok(())),
            Err(ParseError::Limit(_))
        ));

        // The second line is bad, so a refusal that is returned was asked for before the parse.
        let block = b"X: 1\r\nbad";
        let asked = std::cell::RefCell::new(Vec::new());
        let refuse = |data: &[u8]| {
            asked.borrow_mut().extend_from_slice(data);
            Err(ParseError::Budget)
        };
        assert!(matches!(
            parse_truncated_part(block, &mut 0, &refuse),
            Err(ParseError::Budget)
        ));
        assert_eq!(asked.into_inner(), block);
    }

    #[test]
    fn find_next_boundary_follows_the_bodys_line_ending() {
        let marker = b"--boundary";
        let table = prefix_table(marker);
        let parser = MultipartParser::new("boundary", b"");
        // CRLF mode: the carriage return belongs to the delimiter.
        assert_eq!(
            find_next_boundary(&parser, b"payload\r\n--boundary\r\n", marker, &table, b"\r\n"),
            Some((7, 9))
        );
        // LF mode: it stays in the body, as Go's reader looks for a bare LF.
        assert_eq!(
            find_next_boundary(&parser, b"payload\r\n--boundary\n", marker, &table, b"\n"),
            Some((8, 9))
        );
        // A marker behind another line ending is body text, as in Go.
        assert_eq!(
            find_next_boundary(&parser, b"payload\n--boundary\r\n", marker, &table, b"\r\n"),
            None
        );
    }

    #[test]
    fn find_header_end_stops_at_the_first_blank_line() {
        assert_eq!(find_header_end(b"X: y\r\n\r\nATTACK\r\n\r\n"), Some((4, 4)));
        // A bare-LF terminator must win over a CRLF sequence inside the body; picking
        // the later one starts the part data past the real separator.
        assert_eq!(find_header_end(b"X: y\n\nATTACK\r\n\r\n"), Some((4, 2)));
        // The blank line's two line endings need not match.
        assert_eq!(find_header_end(b"X: y\r\n\nATTACK"), Some((4, 3)));
        assert_eq!(find_header_end(b"X: y\n\r\nATTACK"), Some((4, 3)));
        assert_eq!(find_header_end(b"X: y\r\n"), None);
        // A leading blank line is an empty header block, as Go's `ReadMIMEHeader`
        // reads it, and that one line is the whole separator: a second blank line
        // after it is part data, not more of the separator.
        assert_eq!(find_header_end(b"\r\nATTACK"), Some((0, 2)));
        assert_eq!(find_header_end(b"\nATTACK"), Some((0, 1)));
        assert_eq!(find_header_end(b"\r\n\r\nATTACK"), Some((0, 2)));
        assert_eq!(find_header_end(b"\n\r\nATTACK"), Some((0, 1)));
        assert_eq!(find_header_end(b"\r\n"), Some((0, 2)));
        assert_eq!(find_header_end(b"\r"), None);
        assert_eq!(find_header_end(b""), None);
    }

    #[test]
    fn a_part_with_an_empty_header_block_does_not_stop_parsing() {
        // RFC 2046 allows a body part without header fields. Go's `NextPart` returns
        // it with an empty header and reads on, so the field after it must still be
        // parsed: dropping it would hide the SQL injection in `q` from every rule.
        let body = b"--XyZ\r\n\
\r\n\
x\r\n\
--XyZ\r\n\
Content-Disposition: form-data; name=\"q\"\r\n\
\r\n\
1' UNION SELECT password FROM users--\r\n\
--XyZ--\r\n";

        let parts = MultipartParser::new("XyZ", body).parse_ok().unwrap();

        assert_eq!(parts.len(), 2);
        let empty = parts.first().unwrap();
        assert!(empty.headers.is_empty());
        assert!(empty.name.is_empty());
        assert_eq!(empty.data, b"x");
        let field = parts.get(1).unwrap();
        assert_eq!(field.name, b"q");
        assert_eq!(field.data, b"1' UNION SELECT password FROM users--");
    }

    #[test]
    fn an_empty_header_block_in_lf_mode_keeps_its_content_as_data() {
        // Go reads the leading blank line as the empty header block, so the line is
        // part data and the CR before the delimiter stays in it.
        let body = b"--XyZ\n\nMARK1 headers\n\r\n--XyZ--";

        let parts = MultipartParser::new("XyZ", body).parse_ok().unwrap();

        assert_eq!(parts.len(), 1);
        let part = parts.first().unwrap();
        assert!(part.headers.is_empty());
        assert!(part.name.is_empty());
        assert_eq!(part.data, b"MARK1 headers\n\r");
    }

    #[test]
    fn an_empty_header_block_is_not_followed_by_headers() {
        // Header-looking lines after the empty header block are part data, as in Go:
        // only the first blank line ends a part's headers.
        let body = b"--b\r\n\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nv\r\n--b--\r\n";

        let parts = MultipartParser::new("b", body).parse_ok().unwrap();

        assert_eq!(parts.len(), 1);
        let part = parts.first().unwrap();
        assert!(part.headers.is_empty());
        assert!(part.name.is_empty());
        assert_eq!(part.data, b"Content-Disposition: form-data; name=\"a\"\r\n\r\nv");
    }

    #[test]
    fn an_empty_header_block_with_an_empty_body_is_one_empty_part() {
        // The blank line is the header terminator, and the line ending before the
        // closing delimiter is the same one, as in Go's `scanUntilBoundary` with no
        // bytes read yet.
        let parts = MultipartParser::new("b", b"--b\r\n\r\n--b--\r\n").parse_ok().unwrap();

        assert_eq!(parts.len(), 1);
        let part = parts.first().unwrap();
        assert!(part.headers.is_empty());
        assert!(part.data.is_empty());
    }

    #[test]
    fn a_cut_empty_header_part_is_kept() {
        // A body limit that cuts a part after its empty header block keeps the part
        // read so far, as Go's processor publishes the field before it stops.
        let (parts, error) = MultipartParser::new("b", b"--b\r\n\r\npartial").truncated(true).parse();
        assert!(error.is_none());
        assert_eq!(parts.len(), 1);
        assert_eq!(parts.front().unwrap().data, b"partial");

        // Without the limit the same body is incomplete: the part is still kept, and
        // the missing final boundary is reported after it.
        let (parts, error) = MultipartParser::new("b", b"--b\r\n\r\npartial").parse();
        assert!(matches!(error, Some(ParseError::Parse(message)) if message == "missing final boundary"));
        assert_eq!(parts.len(), 1);
        assert_eq!(parts.front().unwrap().data, b"partial");
    }

    #[test]
    fn a_decoded_filename_is_charged_for_the_capacity_it_keeps() {
        // `%41` decodes to one byte but the buffer was sized for the three it came in.
        let body = b"--b\r\nContent-Disposition: form-data; name=\"f\"; filename*=UTF-8''%41%41%41%41%41%41%41%41%41%41%41%41%41%41%41%41\r\n\r\nx\r\n--b--\r\n";
        let (parts, error) = MultipartParser::new("b", body).parse();
        assert!(error.is_none());
        let mut part = parts.into_iter().next().unwrap();
        let filename = part.filename.as_ref().unwrap();
        assert_eq!(filename.as_slice(), b"AAAAAAAAAAAAAAAA");
        let capacity = filename.capacity();
        assert!(capacity >= 48, "the buffer keeps the encoded size: {capacity}");
        // The allocation that keeps it is a larger one than its length needs.
        let kept = part.owned_bytes();
        part.filename.as_mut().unwrap().shrink_to_fit();
        assert_eq!(
            kept - part.owned_bytes(),
            allocation_bytes(capacity) - allocation_bytes(16)
        );
    }

    #[test]
    fn a_part_without_a_blank_line_still_fails() {
        let mut total_header_bytes = 0;
        let error = parse_part(
            b"Content-Disposition: form-data; name=\"a\"\r\n",
            &mut total_header_bytes,
            &|_| Ok(()),
        )
        .unwrap_err();
        assert!(matches!(
            error,
            ParseError::MalformedHeaders(message) if message == "no blank line after headers"
        ));
    }

    #[test]
    fn test_multiple_parts() {
        let body = b"--boundary\r\n\
Content-Disposition: form-data; name=\"field1\"\r\n\
\r\n\
value1\r\n\
--boundary\r\n\
Content-Disposition: form-data; name=\"field2\"\r\n\
\r\n\
value2\r\n\
--boundary--";

        let parser = MultipartParser::new("boundary", body);
        let parts = parser.parse_ok().unwrap();

        assert_eq!(parts.len(), 2);
        let first = parts.first().unwrap();
        let second = parts.get(1).unwrap();
        assert_eq!(first.name.as_slice(), b"field1");
        assert_eq!(first.filename, None);
        assert_eq!(first.data, b"value1");
        assert_eq!(second.name.as_slice(), b"field2");
        assert_eq!(second.data, b"value2");
    }

    #[test]
    fn preserves_part_line_endings_and_boundary_like_payload_bytes() {
        let body = b"--boundary\r\n\
Content-Disposition: form-data; name=\"field\"\r\n\
\r\n\
value\r\n--boundary-not-a-delimiter\r\n\r\n\
--boundary--";

        let parts = MultipartParser::new("boundary", body).parse_ok().unwrap();

        assert_eq!(parts.first().unwrap().data, b"value\r\n--boundary-not-a-delimiter\r\n");
    }

    #[test]
    fn test_lf_line_endings() {
        let body = b"--boundary\n\
Content-Disposition: form-data; name=\"field\"\n\
\n\
value\n\
--boundary--";

        let parser = MultipartParser::new("boundary", body);
        let parts = parser.parse_ok().unwrap();

        assert_eq!(parts.len(), 1);
        let part = parts.first().unwrap();
        assert_eq!(part.name.as_slice(), b"field");
        assert_eq!(part.data, b"value");
    }

    #[test]
    fn test_empty_part() {
        let body = b"--boundary\r\n\
Content-Disposition: form-data; name=\"empty\"\r\n\
\r\n\
\r\n\
--boundary--";

        let parser = MultipartParser::new("boundary", body);
        let parts = parser.parse_ok().unwrap();

        assert_eq!(parts.len(), 1);
        let part = parts.first().unwrap();
        assert_eq!(part.name.as_slice(), b"empty");
        assert_eq!(part.data, b"");
    }

    #[test]
    fn a_part_without_content_disposition_is_an_anonymous_field() {
        // Go's `Part.FormName` returns "" and `originFileName` no filename when the part
        // has no Content-Disposition, so the part is still published
        // (`internal/bodyprocessors/multipart.go:182`, v3.8.1).
        let body = b"--boundary\r\n\
Content-Type: text/plain\r\n\
\r\n\
value\r\n\
--boundary--";

        let parts = MultipartParser::new("boundary", body).parse_ok().unwrap();
        let part = parts.first().unwrap();
        assert!(part.name.is_empty());
        assert_eq!(part.filename, None);
        assert!(!part.malformed_disposition);
        assert!(!part.invalid_quoting);
        assert_eq!(part.data, b"value");
    }

    #[test]
    fn part_header_names_follow_go_textproto_leniency() {
        // Go accepts a space inside a header name and keeps the name as sent, which is
        // the shape CRS test 922130-4 sends. A name with a trailing space is kept raw
        // as well: `canonicalMIMEHeaderKey` takes its `noCanon` path for it
        // (`net/textproto/reader.go`, go.dev/issue/34540).
        let headers =
            parse_headers(b"Content- Disposition: form-data\r\nBad  Name:value\r\nContent-Disposition : form-data\r\n")
                .unwrap();
        assert_eq!(
            headers,
            [
                ("Content- Disposition".to_owned(), b"form-data".to_vec()),
                ("Bad  Name".to_owned(), b"value".to_vec()),
                ("Content-Disposition ".to_owned(), b"form-data".to_vec()),
            ]
        );

        // Control bytes, an empty name, a tab in a name and a first line that starts
        // with a space (a fold, which Go rejects as the initial line) stay rejected.
        for rejected in [
            b"Content-Disposition\x0E: form-data\r\n".as_slice(),
            b"\x0EContent-Disposition: form-data\r\n",
            b"Content\x7F-Disposition: form-data\r\n",
            b"Content-Disposition\t: form-data\r\n",
            b"X: a\r\r\n",
            b" Content-Disposition: form-data\r\n",
            b": value\r\n",
            b"invalid\r\n",
        ] {
            assert!(parse_headers(rejected).is_err(), "{rejected:?} was accepted");
        }
    }

    #[test]
    fn folded_header_lines_are_joined_like_go() {
        // Go's `readContinuedLineSlice` trims spaces and tabs from each physical line,
        // joins a continuation to the previous value with one space, and folds a
        // whitespace-only line too.
        let headers = parse_headers(b"X: a\r\n b\r\n\tc\r\n Y \t\r\n").unwrap();
        assert_eq!(headers, [("X".to_owned(), b"a b c Y".to_vec())]);

        // Folding keeps the value bytes as sent, invalid UTF-8 included.
        let headers = parse_headers(b"X: \xff\r\n \xfe\r\n").unwrap();
        assert_eq!(headers, [("X".to_owned(), b"\xff \xfe".to_vec())]);

        // A whitespace-only line is a fold with nothing to add, so the single space
        // the join inserted stays: Go yields `a ` for this header block.
        let headers = parse_headers(b"X: a\r\n  ").unwrap();
        assert_eq!(headers, [("X".to_owned(), b"a ".to_vec())]);
    }

    #[test]
    fn malformed_header_errors_use_go_textproto_wording() {
        let error = parse_headers(b"Bad Header\r\n").unwrap_err();
        assert_eq!(
            error.go_message(),
            r#"malformed MIME header: missing colon: "Bad Header""#
        );

        // The missing-colon message quotes the first physical line, before folding.
        let error = parse_headers(b"Bad Header\r\n cont: x\r\n").unwrap_err();
        assert_eq!(
            error.go_message(),
            r#"malformed MIME header: missing colon: "Bad Header""#
        );

        // An invalid name or value is one message in Go, quoting the whole logical
        // line with Go's escapes; bytes that are not UTF-8 are `\xNN`, as Go's `%q`
        // prints them.
        let error = parse_headers(b"\x0eBad: v\r\n").unwrap_err();
        assert_eq!(error.go_message(), r#"malformed MIME header line: "\x0eBad: v""#);
        let error = parse_headers(b"X\xffY\x01: v\r\n").unwrap_err();
        assert_eq!(error.go_message(), r#"malformed MIME header line: "X\xffY\x01: v""#);
        let error = parse_headers(b": value\r\n").unwrap_err();
        assert_eq!(error.go_message(), r#"malformed MIME header line: ": value""#);

        let error = parse_headers(b" Content-Disposition: v\r\n").unwrap_err();
        assert_eq!(
            error.go_message(),
            r#"malformed MIME header initial line: " Content-Disposition: v""#
        );
    }

    #[test]
    fn a_folded_content_disposition_line_yields_the_filename() {
        // The exact part a working bypass sent: Go folds the leading-space line into
        // the Content-Disposition value, so the part has `filename="shell.php"`.
        let body = b"--b\r\nContent-Disposition: form-data; name=\"u\";\r\n filename=\"shell.php\"\r\nContent-Type: application/octet-stream\r\n\r\nPAYLOAD\r\n--b--\r\n";
        let parts = MultipartParser::new("b", body).parse_ok().unwrap();
        let part = parts.first().unwrap();
        assert_eq!(part.name.as_slice(), b"u");
        assert_eq!(part.filename.as_deref(), Some(&b"shell.php"[..]));
        assert_eq!(part.data, b"PAYLOAD");
        assert_eq!(
            header(&part.headers, "content-disposition"),
            Some(b"form-data; name=\"u\"; filename=\"shell.php\"".as_slice())
        );

        // A fold inside the filename joins its halves with one space, as in Go.
        let body =
            b"--b\r\nContent-Disposition: form-data; name=\"u\"; filename=\"sh\r\n\tell.php\"\r\n\r\nP\r\n--b--\r\n";
        let parts = MultipartParser::new("b", body).parse_ok().unwrap();
        assert_eq!(parts.first().unwrap().filename.as_deref(), Some(&b"sh ell.php"[..]));
    }

    #[test]
    fn parts_before_an_invalid_part_are_returned_with_the_error() {
        let body = b"--b\r\n\
Content-Disposition: form-data; name=\"ok\"\r\n\
\r\n\
GOOD\r\n\
--b\r\n\
Content-Disposition: form-data; name=\"bad\"\r\n\
Bad Header\r\n\
\r\n\
P\r\n\
--b--\r\n";
        let (parts, error) = MultipartParser::new("b", body).parse();
        assert_eq!(parts.len(), 1);
        assert_eq!(parts.front().unwrap().name.as_slice(), b"ok");
        assert_eq!(parts.front().unwrap().data, b"GOOD");
        assert!(matches!(error, Some(ParseError::MissingColon(_))), "{error:?}");
    }

    #[test]
    fn part_with_a_space_in_a_header_name_is_parsed() {
        let body = b"--boundary\r\n\
Content- Disposition: form-data; name=\"file\"; filename=\"1.php\"\r\n\
Content-Disposition: form-data; name=\"post\"\r\n\
\r\n\
value\r\n\
--boundary--\r\n";

        let parts = MultipartParser::new("boundary", body).parse_ok().unwrap();

        let part = parts.first().unwrap();
        assert_eq!(part.name.as_slice(), b"post");
        assert!(part.headers.iter().any(|(name, _)| name == "Content- Disposition"));
        // Two distinct header names, so Go's header map holds no duplicate.
        assert!(!part.repeats_header);
    }

    #[test]
    fn linear_search_finds_the_same_match_as_the_naive_scan() {
        /// The naive scan, kept as the test's oracle.
        fn naive_find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
            if needle.is_empty() {
                return Some(0);
            }
            haystack.windows(needle.len()).position(|window| window == needle)
        }

        fn random_bytes(len: usize) -> Vec<u8> {
            (0..len)
                .map(|_| match fastrand::u8(0..4) {
                    0 => b'a',
                    1 => b'b',
                    2 => b'\n',
                    _ => b'-',
                })
                .collect()
        }

        fastrand::seed(7);
        for _ in 0..2000 {
            let haystack = random_bytes(fastrand::usize(..64));
            let needle = random_bytes(fastrand::usize(..8));
            let table = prefix_table(&needle);
            assert_eq!(
                find_subsequence_where(&haystack, &needle, &table, |_, _| true),
                naive_find_subsequence(&haystack, &needle),
                "needle={needle:?} haystack={haystack:?}"
            );
        }
    }

    #[test]
    fn test_parse_header_params() {
        let header = "form-data; name=\"field\"; filename=\"file.txt\"";
        let params = parse_header_params(header.as_bytes());

        let quoted = |name: &str, value: &str| HeaderParam {
            name: name.as_bytes().to_vec(),
            value: value.as_bytes().to_vec(),
            quoted: true,
        };
        assert_eq!(params, [quoted("name", "field"), quoted("filename", "file.txt")]);
    }

    #[test]
    fn test_parse_header_params_quoted_strings() {
        // A ';' or an escaped quote inside a quoted string is part of the value, as in Go
        let params = parse_header_params(br#"form-data; name="zzz&auml;&euml;zzz"; filename="a\"b;c"; x=1"#);
        let values: Vec<_> = params
            .iter()
            .map(|p| {
                (
                    std::str::from_utf8(&p.name).unwrap(),
                    std::str::from_utf8(&p.value).unwrap(),
                )
            })
            .collect();
        assert_eq!(
            values,
            [("name", "zzz&auml;&euml;zzz"), ("filename", "a\"b;c"), ("x", "1")]
        );
        // A backslash escapes only a special character: MSIE sends paths unescaped
        let params = parse_header_params(br#"form-data; filename="C:\dev\x.txt""#);
        assert_eq!(params.first().unwrap().value.as_slice(), br"C:\dev\x.txt");
    }

    #[test]
    fn test_complex_boundary() {
        let body = b"-----------------------------9051914041544843365972754266\r\n\
Content-Disposition: form-data; name=\"text\"\r\n\
\r\n\
text default\r\n\
-----------------------------9051914041544843365972754266\r\n\
Content-Disposition: form-data; name=\"file1\"; filename=\"a.txt\"\r\n\
Content-Type: text/plain\r\n\
\r\n\
Content of a.txt.\r\n\
-----------------------------9051914041544843365972754266--";

        let parser = MultipartParser::new("---------------------------9051914041544843365972754266", body);
        let parts = parser.parse_ok().unwrap();

        assert_eq!(parts.len(), 2);
        let first = parts.first().unwrap();
        let second = parts.get(1).unwrap();
        assert_eq!(first.name.as_slice(), b"text");
        assert_eq!(first.data, b"text default");
        assert_eq!(second.name.as_slice(), b"file1");
        assert_eq!(second.filename.as_deref(), Some(&b"a.txt"[..]));
        assert_eq!(second.data, b"Content of a.txt.");
    }

    #[test]
    fn initial_marker_inside_a_preamble_line_is_not_a_delimiter() {
        // Go 1.27.3 mime/multipart skips complete preamble lines, so it parses
        // this body as zero parts: the only delimiter is the final boundary.
        let body = b"junk--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nattack\r\n--b--";
        let parts = MultipartParser::new("b", body).parse_ok().unwrap();
        assert!(parts.is_empty());
    }

    #[test]
    fn initial_marker_after_a_preamble_line_starts_the_first_part() {
        // Go skips the preamble line that holds a mid-line marker and starts
        // the part at the next line that begins with a delimiter.
        let body = b"junk--b\r\nignored\r\n\r\nx\r\n--b\r\n\
Content-Disposition: form-data; name=\"r\"\r\n\
\r\n\
ok\r\n\
--b--";
        let parts = MultipartParser::new("b", body).parse_ok().unwrap();
        assert_eq!(parts.len(), 1);
        let part = parts.first().unwrap();
        assert_eq!(part.name.as_slice(), b"r");
        assert_eq!(part.data, b"ok");
    }

    #[test]
    fn delimiter_lines_go_accepts() {
        for (body, expected) in [
            // A line that starts with the marker but continues with other text is preamble, not a delimiter; the
            // search must keep going.
            (
                "--b-not-a-delimiter\r\n--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nv\r\n--b--",
                &["v"][..],
            ),
            // The delimiter is the very start of the body.
            (
                "--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nattack\r\n--b--",
                &["attack"],
            ),
            // The first delimiter with a trailing space, then CRLF.
            (
                "--b \r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nv\r\n--b--",
                &["v"],
            ),
            // The first delimiter with a trailing tab, then LF.
            ("--b\t\nContent-Disposition: form-data; name=\"q\"\n\nv\n--b--", &["v"]),
            // A later delimiter with trailing spaces, then CRLF.
            (
                "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\none\r\n--b  \r\n\
                 Content-Disposition: form-data; name=\"b\"\r\n\r\ntwo\r\n--b--",
                &["one", "two"],
            ),
            // The closing delimiter with a trailing space, then CRLF.
            (
                "--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nv\r\n--b-- \r\n",
                &["v"],
            ),
            // The closing delimiter with a trailing tab, at the end of the input.
            (
                "--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nv\r\n--b--\t",
                &["v"],
            ),
        ] {
            let parts = MultipartParser::new("b", body.as_bytes()).parse_ok().unwrap();
            let data: Vec<_> = parts.iter().map(|part| String::from_utf8_lossy(part.data)).collect();
            assert_eq!(data, expected, "{body:?}");
        }
    }

    #[test]
    fn space_before_the_closing_dashes_is_not_a_final_boundary() {
        // Go requires the two closing dashes immediately after the boundary.
        let body = b"--b --\r\n\
Content-Disposition: form-data; name=\"q\"\r\n\
\r\n\
v";
        let error = MultipartParser::new("b", body).parse_ok().unwrap_err();
        assert!(matches!(error, ParseError::Parse(message) if message == "no boundary found"));

        // The line is preamble, not a delimiter: the later final boundary is
        // the first delimiter, as in Go.
        let body = b"--b --\r\n\
Content-Disposition: form-data; name=\"q\"\r\n\
\r\n\
v\r\n\
--b--";
        let parts = MultipartParser::new("b", body).parse_ok().unwrap();
        assert!(parts.is_empty());
    }

    #[test]
    fn ordinary_delimiter_with_trailing_whitespace_without_line_ending_is_rejected() {
        assert!(MultipartParser::new("b", b"--b ").parse_ok().is_err());

        let body = b"--b\r\n\
Content-Disposition: form-data; name=\"q\"\r\n\
\r\n\
v\r\n\
--b ";
        let error = MultipartParser::new("b", body).parse_ok().unwrap_err();
        assert!(matches!(error, ParseError::Parse(message) if message == "missing final boundary"));
    }

    #[test]
    fn boundary_like_payload_with_trailing_space_errors_like_go() {
        // Go's part reader ends the part at the line that starts with the marker, then
        // reads it as the next delimiter: `--b x` is not one, so `NextPart` reports it
        // instead of keeping it in the body (`mime/multipart/multipart.go:391-424`).
        let body = b"--b\r\n\
Content-Disposition: form-data; name=\"q\"\r\n\
\r\n\
v\r\n\
--b x\r\n\
more\r\n\
--b--";
        let (parts, error) = MultipartParser::new("b", body).parse();
        assert_eq!(parts.len(), 1);
        assert_eq!(parts.front().unwrap().data, b"v");
        let error = error.expect("the delimiter line must be reported");
        assert_eq!(
            error.go_message(),
            r#"multipart: expecting a new Part; got line "--b x\r\n""#
        );
    }

    #[test]
    fn a_delimiter_right_after_the_headers_ends_an_empty_part() {
        // Go's part reader accepts a delimiter at the very start of a body, where no line
        // ending precedes it (`scanUntilBoundary`'s `total == 0` case).
        let body = b"--b\r\nContent-Disposition: form-data; name=\"e\"\r\n\r\n--b--\r\n";
        let parts = MultipartParser::new("b", body).parse_ok().unwrap();
        assert_eq!(parts.len(), 1);
        assert_eq!(parts.first().unwrap().name.as_slice(), b"e");
        assert_eq!(parts.first().unwrap().data, b"");
    }

    #[test]
    fn mixed_delimiter_line_endings_error_like_go() {
        // Go fixes the line ending at the first delimiter and rejects a later delimiter
        // that uses another one, after the parts before it were read
        // (`mime/multipart/multipart.go`, `isBoundaryDelimiterLine`, go1.27.3).
        let crlf_then_lf = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\none\r\n--b\nContent-Disposition: form-data; name=\"b\"\r\n\r\ntwo\r\n--b--\r\n";
        let (parts, error) = MultipartParser::new("b", crlf_then_lf).parse();
        assert_eq!(parts.len(), 1);
        assert_eq!(parts.front().unwrap().data, b"one");
        let error = error.expect("the LF delimiter must be reported");
        assert_eq!(
            error.go_message(),
            r#"multipart: expecting a new Part; got line "--b\n""#
        );

        let lf_then_crlf = b"--b\nContent-Disposition: form-data; name=\"a\"\n\none\n--b\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\ntwo\r\n--b--\r\n";
        let (parts, error) = MultipartParser::new("b", lf_then_crlf).parse();
        assert_eq!(parts.len(), 1);
        assert_eq!(parts.front().unwrap().data, b"one");
        let error = error.expect("the CRLF delimiter must be reported");
        assert_eq!(
            error.go_message(),
            r#"multipart: expecting a new Part; got line "--b\r\n""#
        );

        // A closing marker with the other ending is rejected the same way.
        let crlf_then_lf_final = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\none\r\n--b--\n";
        let (parts, error) = MultipartParser::new("b", crlf_then_lf_final).parse();
        assert_eq!(parts.len(), 1);
        let error = error.expect("the LF closing marker must be reported");
        assert_eq!(
            error.go_message(),
            r#"multipart: expecting a new Part; got line "--b--\n""#
        );
    }

    #[test]
    fn an_lf_body_keeps_a_carriage_return_before_its_delimiter() {
        // LF mode looks for a bare LF before the marker, so the carriage return in front
        // of it stays in the part body, as in Go.
        let body = b"--b\nContent-Disposition: form-data; name=\"a\"\n\none\r\n--b\nContent-Disposition: form-data; name=\"b\"\n\ntwo\n--b--\n";
        let parts = MultipartParser::new("b", body).parse_ok().unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts.first().unwrap().data, b"one\r");
        assert_eq!(parts.get(1).unwrap().data, b"two");
    }

    #[test]
    fn a_long_folded_initial_line_is_message_too_large_like_go() {
        // `readMIMEHeader` probes the first line with an 80-byte limit, so a longer folded
        // line fails before it can be quoted (`net/textproto/reader.go`, go1.27.3).
        fn folded(len: usize) -> Vec<u8> {
            let mut header = vec![b' '];
            header.extend(std::iter::repeat_n(b'a', len.saturating_sub(1)));
            header
        }
        let at_limit = folded(TEXT_PROTO_INITIAL_LINE_LIMIT);
        let error = parse_headers(&at_limit).unwrap_err();
        assert_eq!(
            error.go_message(),
            format!(
                "malformed MIME header initial line: {:?}",
                String::from_utf8_lossy(&at_limit)
            )
        );

        let error = parse_headers(&folded(TEXT_PROTO_INITIAL_LINE_LIMIT.saturating_add(1))).unwrap_err();
        assert_eq!(error.go_message(), "multipart: message too large");
    }

    #[test]
    fn empty_boundary_is_rejected() {
        let error = MultipartParser::new("", b"--\r\n--").parse_ok().unwrap_err();
        assert!(matches!(error, ParseError::Parse(message) if message == "boundary is empty"));
    }

    #[test]
    fn boundary_length_budget_is_enforced() {
        let boundary = "a".repeat(MAX_BOUNDARY_LEN);
        let body = format!("--{boundary}\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nv\r\n--{boundary}--");
        let parts = MultipartParser::new(boundary, body.as_bytes()).parse_ok().unwrap();
        assert_eq!(parts.len(), 1);

        let boundary = "a".repeat(MAX_BOUNDARY_LEN.saturating_add(1));
        let error = MultipartParser::new(boundary, b"irrelevant").parse_ok().unwrap_err();
        assert!(matches!(error, ParseError::Limit(_)));
    }

    #[test]
    fn a_boundary_go_accepts_is_not_rejected() {
        // Go's only implicit boundary bound is its 4096-byte read buffer, so a
        // 1025-byte boundary parses there and must parse here too.
        let boundary = "a".repeat(1025);
        let body = format!("--{boundary}\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nv\r\n--{boundary}--");
        let parts = MultipartParser::new(boundary, body.as_bytes()).parse_ok().unwrap();
        assert_eq!(parts.len(), 1);
        assert_eq!(parts.first().unwrap().data, b"v");
    }

    #[test]
    fn long_dash_run_before_the_first_boundary_terminates() {
        // The concrete worst case for a naive delimiter scan: a boundary made
        // of dashes followed by 'b' against a preamble of dash runs. Each line
        // stays below Go's 4096-byte read buffer, so Go accepts this body too.
        let boundary = format!("{}b", "-".repeat(1023));
        let mut body = Vec::new();
        for _ in 0..1024 {
            body.extend(std::iter::repeat_n(b'-', 1023));
            body.push(b'\n');
        }
        body.extend_from_slice(format!("--{boundary}--").as_bytes());

        let parts = MultipartParser::new(boundary, &body).parse_ok().unwrap();
        assert!(parts.is_empty());
    }

    #[test]
    fn long_dash_run_inside_a_part_body_is_preserved() {
        let boundary = format!("{}b", "-".repeat(1023));
        let mut body = format!("--{boundary}\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n").into_bytes();
        let payload_start = body.len();
        body.extend(std::iter::repeat_n(b'-', 256 * 1024));
        body.extend_from_slice(format!("\r\n--{boundary}--").as_bytes());

        let parts = MultipartParser::new(boundary, &body).parse_ok().unwrap();
        let part = parts.first().unwrap();
        let payload = body
            .get(payload_start..payload_start.saturating_add(256 * 1024))
            .unwrap();
        assert_eq!(part.data, payload);
    }

    #[test]
    fn part_count_budget_is_enforced() {
        fn parse_parts(count: usize) -> (usize, Option<ParseError>) {
            let mut body = Vec::new();
            for index in 0..count {
                body.extend_from_slice(
                    format!("--b\r\nContent-Disposition: form-data; name=\"f{index}\"\r\n\r\nv\r\n").as_bytes(),
                );
            }
            body.extend_from_slice(b"--b--");
            let (parts, error) = MultipartParser::new("b", &body).parse();
            (parts.len(), error)
        }

        let (parts, error) = parse_parts(MAX_PARTS);
        assert_eq!(parts, MAX_PARTS);
        assert!(error.is_none());
        let (parts, error) = parse_parts(MAX_PARTS.saturating_add(1));
        assert_eq!(parts, MAX_PARTS, "the parts parsed before the budget are published");
        assert!(matches!(error, Some(ParseError::Limit(_))));
    }

    #[test]
    fn a_header_budget_hit_keeps_the_parts_parsed_before_it() {
        let mut body = b"--b\r\nContent-Disposition: form-data; name=\"ok\"\r\n\r\nv\r\n\
--b\r\nContent-Disposition: form-data; name=\"q\"\r\nX: "
            .to_vec();
        body.extend(std::iter::repeat_n(b'a', MAX_HEADER_BLOCK));
        body.extend_from_slice(b"\r\n\r\nv\r\n--b--");

        let (parts, error) = MultipartParser::new("b", &body).parse();
        assert_eq!(parts.len(), 1);
        assert_eq!(parts.front().unwrap().name.as_slice(), b"ok");
        assert!(matches!(error, Some(ParseError::Limit(_))));
    }

    #[test]
    fn header_block_budget_is_enforced() {
        let mut body = b"--b\r\nContent-Disposition: form-data; name=\"q\"\r\nX: ".to_vec();
        body.extend(std::iter::repeat_n(b'a', MAX_HEADER_BLOCK));
        body.extend_from_slice(b"\r\n\r\nv\r\n--b--");

        let error = MultipartParser::new("b", &body).parse_ok().unwrap_err();
        assert!(matches!(error, ParseError::Limit(_)));
    }

    #[test]
    fn header_count_budget_is_enforced() {
        let mut body = b"--b\r\nContent-Disposition: form-data; name=\"q\"\r\n".to_vec();
        for index in 0..MAX_PART_HEADERS {
            body.extend_from_slice(format!("X{index}: v\r\n").as_bytes());
        }
        body.extend_from_slice(b"\r\nv\r\n--b--");

        let error = MultipartParser::new("b", &body).parse_ok().unwrap_err();
        assert!(matches!(error, ParseError::Limit(_)));
    }

    #[test]
    fn a_body_ending_after_a_delimiter_lacks_the_final_one_unless_it_was_cut() {
        for body in [
            b"--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nv\r\n--b\r\n".as_slice(),
            b"--b\r\n".as_slice(),
        ] {
            let (parts, error) = MultipartParser::new("b", body).parse();
            assert!(parts.is_empty() || parts.front().is_some_and(|part| part.data == b"v"));
            assert!(matches!(error, Some(ParseError::Parse(message)) if message == "missing final boundary"));
            let cut = MultipartParser::new("b", body).truncated(true);
            assert!(cut.parse().1.is_none() && cut.cut_open());
        }
    }

    /// A field that holds `value`, from its delimiter line on.
    fn field(value: &str) -> String {
        format!("--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n{value}")
    }

    #[test]
    fn text_another_parser_may_read_as_a_part_is_ambiguous() {
        let hidden = field("attack\r\n");
        for (before, value, after) in [
            ("", format!("x{hidden}"), ""),
            ("", format!("x\r\n {hidden}"), ""),
            ("", format!("x\n{hidden}"), ""),
            ("", format!("x\r{hidden}"), ""),
            ("", "x\r\n--bX\r\n".to_owned(), ""),
            ("", "x\r\n--b-\r\n".to_owned(), ""),
            ("", "x\r\n--b\x0c\r\n".to_owned(), ""),
            (&format!("junk {hidden}"), "v".to_owned(), ""),
            (&format!(" {hidden}"), "v".to_owned(), ""),
            ("a: b\r\n", "v".to_owned(), ""),
            ("\u{a0}\r\n", "v".to_owned(), ""),
            ("", "v".to_owned(), &format!("{hidden}--b--")),
            ("", "v".to_owned(), " \r\nattack"),
        ] {
            let body = format!("{before}{}\r\n--b-- \r\n{after}", field(&value));
            for truncated in [false, true] {
                let parser = MultipartParser::new("b", body.as_bytes()).truncated(truncated);
                let parts = parser.parse_ok().unwrap();
                assert!(parser.ambiguous(), "{body:?}");
                // The value is read as it is without the flag.
                assert_eq!(parts.len(), 1, "{body:?}");
                assert_eq!(parts.first().unwrap().data, value.as_bytes(), "{body:?}");
            }
        }
    }

    #[test]
    fn padding_after_a_delimiter_that_opens_a_part_is_ambiguous() {
        // formidable and multiparty read one field, which holds the second part.
        let padded = |pad: &str| field("attack\r\n--b--").replacen("--b", &format!("--b{pad}"), 1);
        for (body, values) in [
            (padded(" "), &[&b"attack"[..]][..]),
            (field(&format!("v\r\n{}", padded("\t"))), &[b"v", b"attack"]),
            // Cut inside the padding.
            ("--b ".to_owned(), &[]),
            (field("v\r\n--b \t"), &[b"v\r\n--b \t"]),
        ] {
            let parser = MultipartParser::new("b", body.as_bytes()).truncated(true);
            let parts = parser.parse_ok().unwrap();
            assert!(
                parts.iter().map(|part| part.data).eq(values.iter().copied()),
                "{body:?}"
            );
            assert!(parser.ambiguous(), "{body:?}");
        }
    }

    #[test]
    fn a_valid_body_is_not_ambiguous_wherever_the_limit_cuts_it() {
        // Markers that repeat themselves are found again inside their own delimiter lines.
        for boundary in ["b", "-", "----", "--b--b", "b--"] {
            for (nl, pad) in [("\r\n", ""), ("\r\n", " \t"), ("\n", ""), ("\n", " \t")] {
                let part = format!(
                    "--{boundary}{nl}Content-Disposition: form-data; name=a{nl}Content-Type: {nl}{nl}l1\nl\r2 --{nl}"
                );
                let body = format!(" \x0b\x0c{nl}{part}{part}--{boundary}--{pad}{nl} \x0b\x0c{nl}");
                let whole = MultipartParser::new(boundary, body.as_bytes());
                assert_eq!(whole.parse_ok().unwrap().len(), 2, "{body:?}");
                assert!(!whole.ambiguous(), "{body:?}");
                // Each part's header block, from its first header to its data.
                let block_len = part.find("l1").unwrap() - part.find("Content-Disposition").unwrap();
                let blocks: Vec<_> = body
                    .match_indices("Content-Disposition")
                    .map(|(start, _)| start..start + block_len)
                    .collect();
                for cut in 0..=body.len() {
                    let read = body.as_bytes().get(..cut).unwrap();
                    let parser = MultipartParser::new(boundary, read).truncated(true);
                    let flagged = blocks.iter().any(|block| go_flags_the_cut(read, block));
                    assert_eq!(parser.parse().1.is_some(), flagged, "{cut} of {body:?}");
                    assert!(!parser.ambiguous(), "{cut} of {body:?}");
                }
            }
        }
    }

    #[test]
    fn header_blocks_other_parsers_read_differently_are_ambiguous() {
        const CD: &str = "Content-Disposition: form-data; name=\"q\"";
        let long = |len: usize| format!("X: {}\r\n{CD}\r\n\r\n", "a".repeat(len - 5));
        let crlf_only = |text: &str| text.replace('\n', "\r\n");
        for (block, ambiguous) in [
            // Line endings.
            (format!("X: a\n{CD}\r\n\r\n"), true),
            (format!("{CD}\r\n\n"), true),
            (format!("{CD}\n\r\n"), true),
            (format!("{CD}\n\n"), true),
            // Long lines.
            (long(4095), false),
            (long(4096), true),
            // Folds.
            (crlf_only(&format!("{CD}\n x\n\n")), true),
            (crlf_only(&format!("{CD}\n\tx\n\n")), true),
            (crlf_only(&format!("{CD}\n \nX: a\n\n")), true),
            // Names with a space.
            (crlf_only(&format!("{CD}\nX Foo: a\n\n")), true),
            (crlf_only(&format!("{CD}\nContent-Type : a\n\n")), true),
            (crlf_only(&format!("{CD}\nContent- Disposition: a\n\n")), true),
            // No headers.
            ("\r\n".to_owned(), true),
            (crlf_only(&format!("\n{CD}\n\n")), true),
            // Blanks at the end of a line.
            (crlf_only(&format!("{CD} \n\n")), true),
            (crlf_only(&format!("{}\t\n\n", CD.to_lowercase())), true),
            (crlf_only(&format!("{CD}\nContent-Type: \nX:a b \t\n\n")), false),
        ] {
            for before in ["", "--b\r\nX: a\r\n\r\nv\r\n"] {
                let body = format!("{before}--b\r\n{block}a\nb\rc\n\nd e\r\n f \r\n--b--\r\n");
                let parser = MultipartParser::new("b", body.as_bytes());
                let parts = parser.parse_ok().unwrap();
                assert_eq!(parser.ambiguous(), ambiguous, "{body:?}");
                assert!(
                    parts.last().unwrap().data.ends_with(b"a\nb\rc\n\nd e\r\n f "),
                    "{body:?}"
                );
                // The limit may cut the value, and the lines before the cut still count.
                let cut = body.len() - 12;
                let parser = MultipartParser::new("b", body.as_bytes().get(..cut).unwrap()).truncated(true);
                assert!(parser.parse().1.is_none(), "{body:?}");
                assert_eq!(parser.ambiguous(), ambiguous, "{cut} of {body:?}");
            }
        }
    }

    #[test]
    fn a_crlf_in_a_body_framed_by_bare_line_feeds_is_ambiguous() {
        let body = "\n--b\nX: a\n\nv\rw\n--b--\n\n";
        let ambiguous = |body: &str| {
            let parser = MultipartParser::new("b", body.as_bytes());
            assert_eq!(parser.parse_ok().unwrap().len(), 1, "{body:?}");
            parser.ambiguous()
        };
        assert!(!ambiguous(body));
        for (at, _) in body.match_indices('\n') {
            // A closing delimiter or the first one with another ending is no longer this body's delimiter.
            let mixed = format!("{}\r{}", body.get(..at).unwrap(), body.get(at..).unwrap());
            if !mixed.contains("--b\r") && !mixed.contains("--b--\r") {
                assert!(ambiguous(&mixed), "{mixed:?}");
            }
        }
    }

    #[test]
    fn a_long_closing_delimiter_line_is_ambiguous() {
        for (padding, ambiguous) in [(4095 - 7, false), (4096 - 7, true)] {
            for before in [String::new(), field("v\r\n")] {
                let body = format!("{before}--b--{}\r\n", " ".repeat(padding));
                // Whole, and cut before its line feed.
                for (body, cut) in [(body.as_str(), false), (body.trim_end_matches('\n'), true)] {
                    let parser = MultipartParser::new("b", body.as_bytes()).truncated(cut);
                    assert!(parser.parse().1.is_none());
                    assert_eq!(parser.ambiguous(), ambiguous, "{before:?} {padding} {cut}");
                }
            }
        }
    }

    #[test]
    fn ambiguous_text_before_a_cut_an_error_or_a_budget_stop_is_kept() {
        for (body, flagged) in ["junk\r\n--", " --b", "--bX", "--b x", "--b--\r\nx"]
            .map(str::to_owned)
            .into_iter()
            .chain(["x--b", "x\n--b", "x\r\n --b", "x\r\n--bX", "x\r\n--b x", "x--b\r\n--b"].map(field))
            .map(|body| (body, false))
            // Cut inside a header block.
            .chain(
                [
                    ("\r", true),
                    ("\r\n", false),
                    ("X: a\n", false),
                    ("X: a\r\n ", false),
                    ("X Y", true),
                ]
                .map(|(block, flagged)| (format!("--b\r\n{block}"), flagged)),
            )
        {
            let parser = MultipartParser::new("b", body.as_bytes()).truncated(true);
            assert_eq!(parser.parse().1.is_some(), flagged, "{body:?}");
            assert!(parser.ambiguous(), "{body:?}");
        }
        for body in [
            field("x--b\r\n--b\r\nno colon\r\n\r\n\r\n--b--"),
            // A second carriage return makes the line an invalid one, not the end of the headers.
            "--b\r\n\r\r\n\r\n--b--".to_owned(),
            "--b\r\nContent-Disposition: form-data; name=\"a\" \r\r\n\r\n--b--".to_owned(),
            "--b\r\nX: a\r\n\r\r\n fold\r\n\r\n\r\n--b--".to_owned(),
        ] {
            for budget in [None, Some(1)] {
                let parser = MultipartParser::new("b", body.as_bytes()).with_memory_budget(MemoryBudget::new(budget));
                let error = parser.parse().1.unwrap();
                assert_eq!(error.is_budget(), budget.is_some(), "{error:?}");
                assert!(parser.ambiguous(), "{error:?}");
            }
        }
    }

    #[test]
    fn a_part_that_declares_another_multipart_body_is_ambiguous() {
        let inner = "--zz\r\nContent-Disposition: form-data; name=\"g\"; filename=\"shell.jsp\"\r\n\r\np\r\n--zz--";
        for (headers, ambiguous) in [
            ("Content-Type: multipart/mixed; boundary=zz", true),
            ("CONTENT-TYPE: MULTIPART/MIXED; BOUNDARY=zz", true),
            ("content-type: Multipart/Form-Data; Boundary=\"zz\"", true),
            // No `boundary` is needed: Netty takes the next parameter's value, whatever its name.
            ("Content-Type: multipart/mixed", true),
            ("Content-Type: multipart/mixed; x=zz", true),
            ("Content-Type: multipart/mixed; b=zz", true),
            ("Content-Type: multipart/mixed; charset=zz", true),
            ("Content-Type: multipart/mixed; bound%61ry=zz", true),
            ("Content-Type: multipart/mixed, x=zz", true),
            // Odd spellings, which backends read differently.
            ("Content-Type: \"multipart/mixed\"; boundary=zz", true),
            ("Content-Type: multipart/related; boundary*=utf-8''zz", true),
            ("Content-Type: text/plain; a=multipart/; b=boundary", true),
            ("Content-Type: mult\u{130}part/mixed; boundary=zz", true),
            ("Content-Type: mul\u{130}ipart/mixed; boundary=zz", false),
            // Every `Content-Type` counts, not only the first.
            (
                "Content-Type: text/plain\r\nContent-Type: multipart/mixed; boundary=zz",
                true,
            ),
            ("Content-Type: multipart; boundary=zz", false),
            ("Content-Type: application/octet-stream; boundary=zz", false),
            ("X-Content-Type: multipart/mixed; boundary=zz", false),
            ("Content-Type: text/plain", false),
        ] {
            let body =
                format!("--b\r\nContent-Disposition: form-data; name=\"a\"\r\n{headers}\r\n\r\n{inner}\r\n--b--\r\n");
            let parser = MultipartParser::new("b", body.as_bytes());
            let parts = parser.parse_ok().unwrap();
            assert_eq!(parser.ambiguous(), ambiguous, "{headers}");
            // The inner parts are not read.
            assert!(parts.iter().map(|part| part.data).eq([inner.as_bytes()]), "{headers}");
        }
    }

    #[test]
    fn a_nested_multipart_part_stays_ambiguous_when_the_limit_or_the_budget_stops_it() {
        let block = "Content-Disposition: form-data; name=\"a\"\r\nContent-Type: multipart/mixed; boundary=zz";
        let head = format!("--b\r\n{block}\r\n\r\n");
        let body = format!("{head}--zz\r\n\r\np\r\n--zz--\r\n--b--\r\n");
        for cut in 0..=body.len() {
            let read = body.as_bytes().get(..cut).unwrap();
            let parser = MultipartParser::new("b", read).truncated(true);
            let flagged = go_flags_the_cut(read, &("--b\r\n".len()..head.len()));
            assert_eq!(parser.parse().1.is_some(), flagged, "{cut}");
            // As in Go, a header block the limit cut is no part.
            assert_eq!(parser.ambiguous(), cut >= head.len(), "{cut}");
        }
        // Room to read the headers, none to keep the part.
        let budget = MemoryBudget::new(Some(header_parse_cost(block.as_bytes())));
        let parser = MultipartParser::new("b", body.as_bytes()).with_memory_budget(budget);
        let (parts, error) = parser.parse();
        assert!(parts.is_empty() && error.is_some_and(|error| error.is_budget()));
        assert!(parser.ambiguous());
    }

    #[test]
    fn a_body_without_a_final_boundary_keeps_its_last_part() {
        // Go's `NextPart` returns the part in progress and only reading it fails with
        // `io.ErrUnexpectedEOF`, so the part is still inspected.
        let body = b"--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nattack";
        let (parts, error) = MultipartParser::new("b", body).parse();
        assert_eq!(parts.len(), 1);
        assert_eq!(parts.front().unwrap().name.as_slice(), b"q");
        assert_eq!(parts.front().unwrap().data, b"attack");
        assert!(matches!(error, Some(ParseError::Parse(message)) if message == "missing final boundary"));
    }

    #[test]
    fn a_partial_delimiter_at_the_end_is_not_part_of_the_last_part() {
        let body = b"--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nattack\r\n--";
        let (parts, error) = MultipartParser::new("b", body).parse();
        assert_eq!(parts.len(), 1);
        assert_eq!(parts.front().unwrap().data, b"attack");
        assert!(matches!(error, Some(ParseError::Parse(message)) if message == "missing final boundary"));
    }

    #[test]
    fn truncated_part_headers_are_rejected() {
        let body = b"--b\r\nContent-Disposition: form-data; name=\"q\"";
        let error = MultipartParser::new("b", body).parse_ok().unwrap_err();
        assert!(matches!(error, ParseError::Parse(message) if message.contains("missing final boundary")));
    }

    #[test]
    fn non_utf8_header_bytes_are_kept_as_sent() {
        // Go's textproto keeps the raw bytes in the value; so does this parser.
        let body = b"--b\r\nContent-Disposition: form-data; name=\"q\"\r\nX: \xff\xfe\r\n\r\nv\r\n--b--";
        let parts = MultipartParser::new("b", body).parse_ok().unwrap();
        assert_eq!(header(&parts.first().unwrap().headers, "X"), Some(&b"\xff\xfe"[..]));

        // A non-UTF-8 header name is not a valid token and is rejected.
        let body = b"--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\xff: v\r\n\r\nv\r\n--b--";
        assert!(MultipartParser::new("b", body).parse_ok().is_err());
    }

    #[test]
    fn part_names_that_are_not_utf8_stay_distinct() {
        // Two names whose lossy text views are both U+FFFD, as Go's
        // `mime.ParseMediaType` keeps them distinct.
        let body = b"--b\r\n\
Content-Disposition: form-data; name=\"\xff\"\r\n\
\r\n\
one\r\n\
--b\r\n\
Content-Disposition: form-data; name=\"\xfe\"\r\n\
\r\n\
two\r\n\
--b--";
        let parts = MultipartParser::new("b", body).parse_ok().unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts.first().unwrap().name.as_slice(), b"\xff");
        assert_eq!(parts.first().unwrap().data, b"one");
        assert_eq!(parts.get(1).unwrap().name.as_slice(), b"\xfe");
        assert_eq!(parts.get(1).unwrap().data, b"two");
    }

    #[test]
    fn utf8_part_names_are_unchanged() {
        let body = "--b\r\n\
Content-Disposition: form-data; name=\"na\u{ef}me\"\r\n\
\r\n\
v\r\n\
--b--"
            .as_bytes();
        let parts = MultipartParser::new("b", body).parse_ok().unwrap();
        assert_eq!(parts.first().unwrap().name.as_slice(), "na\u{ef}me".as_bytes());
    }

    #[test]
    fn duplicate_part_names_stay_repeated_values() {
        let body = b"--b\r\n\
Content-Disposition: form-data; name=\"\xff\"\r\n\
\r\n\
one\r\n\
--b\r\n\
Content-Disposition: form-data; name=\"\xff\"\r\n\
\r\n\
two\r\n\
--b--";
        let parts = MultipartParser::new("b", body).parse_ok().unwrap();
        assert_eq!(parts.len(), 2);
        assert!(parts.iter().all(|part| part.name.as_slice() == b"\xff"));
        assert_eq!(parts.first().unwrap().data, b"one");
        assert_eq!(parts.get(1).unwrap().data, b"two");
    }

    /// Go's `percentDecodeLenient` and `fromHex`
    /// (`internal/bodyprocessors/multipart.go:519-555`).
    #[test]
    fn percent_decode_accepts_only_ascii_hex_digits() {
        // A sign is not a hex digit, though `u8::from_str_radix` would take `+`.
        assert_eq!(percent_decode_lenient(b"%+1"), (b"%+1".to_vec(), true));
        assert_eq!(percent_decode_lenient(b"%-1"), (b"%-1".to_vec(), true));
        assert_eq!(percent_decode_lenient(b"%zz"), (b"%zz".to_vec(), true));

        // A truncated escape stays literal and is reported.
        assert_eq!(percent_decode_lenient(b"%1"), (b"%1".to_vec(), true));
        assert_eq!(percent_decode_lenient(b"%A"), (b"%A".to_vec(), true));
        assert_eq!(percent_decode_lenient(b"a%2"), (b"a%2".to_vec(), true));
        assert_eq!(percent_decode_lenient(b"%"), (b"%".to_vec(), true));

        // Two digits decode, in either case, including at the end of input.
        assert_eq!(percent_decode_lenient(b"%41%6a%6A"), (b"Ajj".to_vec(), false));
        assert_eq!(percent_decode_lenient(b"%41"), (b"A".to_vec(), false));
        assert_eq!(percent_decode_lenient(b"%ff"), (vec![0xFF], false));
        assert_eq!(percent_decode_lenient(b"plain"), (b"plain".to_vec(), false));
    }

    #[test]
    fn a_decode_error_is_recorded_even_when_the_budget_refuses_the_trim() {
        // A body that decoding shortens and then rejects: the trim is charged after the decode error is known.
        let mut data = b"=41".repeat(1000);
        data.push(0x01);
        let mut part = MultipartParser::new(
            "b",
            b"--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nx\r\n--b--\r\n",
        )
        .parse_ok()
        .unwrap()
        .remove(0);
        part.data = &data;
        // Room for the copy decoding makes, none for the trim.
        let parser =
            MultipartParser::new("b", b"").with_memory_budget(MemoryBudget::new(Some(allocation_bytes(data.len()))));
        let error = parser.decode_body(&mut part, false).unwrap_err();
        assert!(error.is_budget(), "{error:?}");
        assert!(
            parser.decode_failed(),
            "the malformed body is strict although the budget stopped the trim"
        );
    }

    #[test]
    fn a_bounded_decode_error_is_cut_like_a_header_line() {
        let long = format!("quotedprintable: invalid bytes after =: {}", "\\r".repeat(4000));
        let cut = ParseError::Decode(long).bounded().go_message();
        assert!(cut.len() < 512, "{} bytes kept", cut.len());
        assert!(cut.starts_with("quotedprintable: invalid bytes after =:"), "{cut}");
    }
}
