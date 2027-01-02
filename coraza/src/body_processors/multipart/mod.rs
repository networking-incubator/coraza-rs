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

//! Multipart request body parsing.

mod media_type;
mod parser;
mod quoted_printable;

use std::collections::LinkedList;

pub(crate) use parser::Part;

use crate::body_processors::budget::MemoryBudget;

/// `bytes` quoted the way Go's `%q` quotes them, byte-exactly.
fn quoted(bytes: &[u8]) -> String {
    crate::utils::strings::go_quote_bytes(bytes)
}

/// Whether `name` is one MIME token, the shape Go's `textproto` canonicalizes. A name
/// that holds a space is not a token, and Go keeps it as sent (go.dev/issue/34540).
fn is_token_name(name: &str) -> bool {
    name.chars()
        .all(|character| character.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(character))
}

/// A part header as `MULTIPART_PART_HEADERS` holds it, `Name: value`, in a buffer of its length, its name as Go's
/// canonical header key.
///
/// Go's `textproto` canonicalizes a name that is one token (`net/textproto/reader.go`,
/// `canonicalMIMEHeaderKey`, go1.27.3) and keeps the name as sent when it holds a space
/// (go.dev/issue/34540), which is what a part header map is keyed by.
pub(crate) fn header_line(name: &str, value: &[u8]) -> Vec<u8> {
    let mut line = Vec::with_capacity(header_line_len(name, value));
    line.extend_from_slice(name.as_bytes());
    if is_token_name(name) {
        // A token is ASCII, so its case changes byte by byte.
        let mut starts_word = true;
        for byte in &mut line {
            *byte = if starts_word {
                byte.to_ascii_uppercase()
            } else {
                byte.to_ascii_lowercase()
            };
            starts_word = *byte == b'-';
        }
    }
    line.extend_from_slice(b": ");
    line.extend_from_slice(value);
    line
}

/// The length of the [`header_line`] of `name` and `value`, which is what it allocates.
pub(crate) fn header_line_len(name: &str, value: &[u8]) -> usize {
    name.len().saturating_add(2).saturating_add(value.len())
}

/// Why a multipart body could not be parsed.
pub(crate) struct ParseFailure {
    /// The error Go's body processor returns, which reaches
    /// `REQBODY_PROCESSOR_ERROR_MSG` unchanged.
    pub(crate) message: String,
    /// Whether Go also sets `MULTIPART_STRICT_ERROR`. Its processor sets it for a
    /// `mime.ParseMediaType` failure and for every `multipart.Reader` error, but not for
    /// a body that is not multipart at all
    /// (`internal/bodyprocessors/multipart.go:22-34`, v3.8.1).
    pub(crate) strict: bool,
    /// What stopped the parser.
    pub(crate) cause: FailureCause,
}

/// What stopped a multipart parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FailureCause {
    /// The body is not what it should be, or hit one of the parser's own limits.
    Malformed,
    /// The host's memory budget.
    MemoryBudget,
}

/// What [`parse`] read from a body.
#[derive(Default)]
pub(crate) struct Parsed<'a> {
    /// The parts read before parsing stopped: as in Go, a malformed part keeps the parts before it.
    pub(crate) parts: LinkedList<Part<'a>>,
    /// Why parsing stopped, if it did.
    pub(crate) failure: Option<ParseFailure>,
    /// Whether the limit cut the body before its closing delimiter, without an error, so that parts may be missing.
    pub(crate) cut_open: bool,
    /// Whether another parser may read other parts in the body, which is a strict error whatever `failure` says.
    pub(crate) ambiguous: bool,
}

impl From<ParseFailure> for Parsed<'_> {
    fn from(failure: ParseFailure) -> Self {
        Self {
            failure: Some(failure),
            ..Self::default()
        }
    }
}

/// Parse a multipart body using the boundary in its content type.
///
/// `truncated` reports that `body` is only the prefix a `ProcessPartial` body limit
/// retained, which Go's body processor inspects up to the last complete part.
///
/// The parts it returns are charged to `memory`, with the list that holds them, and reading stops, as for any other
/// parse failure, when they would take more than it has left. The caller gives each part's [`Part::owned_bytes`]
/// back as it drops the part.
pub(crate) fn parse<'a>(content_type: &[u8], body: &'a [u8], truncated: bool, memory: &mut MemoryBudget) -> Parsed<'a> {
    // The parsed media type and the parser's boundary markers are held while it reads: charged from the header.
    let setup = if memory.is_limited() {
        parser::setup_cost(content_type)
    } else {
        0
    };
    if !memory.charge(setup) {
        let failure = ParseFailure {
            message: parser::ParseError::Budget.go_message(),
            strict: false,
            cause: FailureCause::MemoryBudget,
        };
        return failure.into();
    }
    let parsed = parse_charged(content_type, body, truncated, memory);
    memory.refund(setup);
    parsed
}

/// [`parse`] once what its setup holds is charged to `memory`.
fn parse_charged<'a>(header: &[u8], body: &'a [u8], truncated: bool, memory: &mut MemoryBudget) -> Parsed<'a> {
    let content_type = match media_type::parse(header) {
        Ok(content_type) => content_type,
        Err(error) => {
            return ParseFailure {
                message: error.to_owned(),
                strict: true,
                cause: FailureCause::Malformed,
            }
            .into();
        },
    };
    // Go checks the parsed media type with `strings.HasPrefix(mediaType, "multipart/")`
    // and reports this exact error otherwise, without the strict flag
    // (`internal/bodyprocessors/multipart.go:31-34`, v3.8.1).
    if !content_type.media_type().starts_with(b"multipart/") {
        return ParseFailure {
            message: "not a multipart body".to_owned(),
            strict: false,
            cause: FailureCause::Malformed,
        }
        .into();
    }
    // A missing boundary reaches `multipart.NewReader` as the empty string in Go, whose
    // first `NextPart` reports `multipart: boundary is empty`.
    let boundary = content_type.param(b"boundary").unwrap_or_default();
    let parser = parser::MultipartParser::new(boundary, body)
        .truncated(truncated)
        .with_memory_budget(*memory);
    let (mut parts, error) = parser.parse();
    // Batch and mail readers read each part of this type as text, whatever its disposition says.
    if content_type.media_type().starts_with(b"multipart/mixed") {
        for part in &mut parts {
            part.also_field = true;
        }
    }
    *memory = parser.memory_left();
    let failure = error.map(|error| ParseFailure {
        // The host's memory budget is not one of Go's reader errors, but a body that could not be decoded before it
        // is: Go's reader returned that error.
        strict: !error.is_budget() || parser.decode_failed(),
        cause: if error.is_budget() {
            FailureCause::MemoryBudget
        } else {
            FailureCause::Malformed
        },
        // The line a failure quotes is cut short under a budget, as the message is kept long after the parse.
        message: if memory.is_limited() { error.bounded() } else { error }.go_message(),
    });
    Parsed {
        parts,
        failure,
        cut_open: parser.cut_open(),
        ambiguous: parser.ambiguous() || boundary_is_ambiguous(header, boundary),
    }
}

/// Whether another parser may find another boundary than `boundary`, the one parsed from `content_type`, and so read
/// other parts.
///
/// They agree when the header is printable ASCII or tabs without a backslash and names `boundary` once outside the
/// value, right before a `=` and a plain token or a quoted string of the characters RFC 2046 allows.
fn boundary_is_ambiguous(content_type: &[u8], boundary: &[u8]) -> bool {
    const NAME: &[u8] = b"boundary";
    let names = |text: &[u8]| {
        text.windows(NAME.len())
            .position(|name| name.eq_ignore_ascii_case(NAME))
    };
    let Some(start) = names(content_type) else {
        return true;
    };
    let named = content_type.get(start..).unwrap_or_default();
    let (name, after) = named.split_at_checked(NAME.len()).unwrap_or_default();
    // Not so for `boundary*=`, `boundary*0=` and `boundary =`.
    let Some(value) = after.strip_prefix(b"=") else {
        return true;
    };
    let (value, end, allowed) = match value.strip_prefix(b"\"") {
        Some(quoted) => (quoted, b'"', b"'()+_,-./:=? ".as_slice()),
        None => (value, b';', b"+_-.".as_slice()),
    };
    let len = value.iter().position(|&byte| byte == end).unwrap_or(value.len());
    let (value, rest) = value.split_at_checked(len).unwrap_or_default();
    // Trimmed inside quotes too, as Python's `email` does, so that a boundary that ends in a blank differs.
    value.trim_ascii_end() != boundary
        || !boundary
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || allowed.contains(byte))
        // Ends an RFC 2047 word, `=?charset?q?text?=`, which `email` decodes.
        || boundary.windows(2).any(|pair| pair == b"?=")
        || names(rest).is_some()
        // Inside the value, a parser may take the last `boundary=`, and PHP prefers a lower-case name.
        || boundary.windows(9).any(|text| text.eq_ignore_ascii_case(b"boundary="))
        || (name != NAME && boundary.windows(NAME.len()).any(|text| text == NAME))
        // Parsers differ in the escapes they read and the bytes they trim or stop at.
        || content_type
            .iter()
            .any(|&byte| byte == b'\\' || (byte != b'\t' && !matches!(byte, b' '..=b'~')))
}

/// Whether Go Coraza 3.9.0 reports an error for `read`, a multipart body that ends inside the header block of
/// well-formed lines at `block`: its unfinished line has no colon yet, or ends in a lone carriage return. A folded
/// line needs no colon, unless it is the block's first. True for lines shorter than 4096 bytes. An oracle for tests,
/// independent of the parser they check.
#[cfg(test)]
pub(crate) fn go_flags_the_cut(read: &[u8], block: &std::ops::Range<usize>) -> bool {
    if read.len() >= block.end {
        return false;
    }
    let mut lines = read
        .get(block.start..)
        .unwrap_or_default()
        .rsplit(|&byte| byte == b'\n');
    let line = lines.next().unwrap_or_default();
    let first = lines.next().is_none();
    match line.first() {
        None => false,
        Some(b' ' | b'\t') => first || line.ends_with(b"\r"),
        Some(_) => line.ends_with(b"\r") || !line.contains(&b':'),
    }
}

#[cfg(test)]
mod tests {
    use super::{MemoryBudget, parse};

    #[test]
    fn a_boundary_other_parsers_may_read_differently_is_ambiguous() {
        for (parameters, boundary, ambiguous) in [
            ("boundary=b", "b", false),
            ("BOUNDARY=b", "b", false),
            ("boundary=xboundary", "xboundary", false),
            ("boundary=\"b\"\t;", "b", false),
            (
                "boundary=\"----WebKitFormBoundaryAb\"",
                "----WebKitFormBoundaryAb",
                false,
            ),
            ("boundary=\"b c'()+_,-./:=?\"", "b c'()+_,-./:=?", false),
            ("boundary=b; charset=utf-8", "b", false),
            ("charset=utf-8; boundary=b", "b", false),
            ("boundary=b ;", "b", false),
            (
                "Boundary=----WebKitFormBoundaryA1+_.",
                "----WebKitFormBoundaryA1+_.",
                false,
            ),
            // Not right after the name, or in RFC 2231 form.
            ("boundary= b", "b", true),
            ("boundary =b", "b", true),
            ("boundary*=utf-8''b", "b", true),
            ("Boundary*0=b", "b", true),
            // Named more than once: some parsers take the first, some the last, some the lower-case one.
            ("xboundary=zz; boundary=b", "b", true),
            ("xBOUNDARY=zz; boundary=b", "b", true),
            ("x=\"boundary=zz\"; boundary=b", "b", true),
            ("boundary=b; x=\"; boundary=zz; \"", "b", true),
            ("BOUNDARY=b; x=boundary; y=zz", "b", true),
            ("boundary=\"boundary=b\"", "boundary=b", true),
            ("boundary=\"BOUNDARY=b\"", "BOUNDARY=b", true),
            ("BOUNDARY=\"xboundary\"; x=zz", "xboundary", true),
            ("boundary=zz; boundary*=utf-8''b", "b", true),
            // Quotes, escapes, blanks and encoded words that some parsers remove, decode or stop at.
            ("boundary=''zz", "''zz", true),
            ("boundary=zz{", "zz{", true),
            ("boundary=\"b%22\"", "b%22", true),
            ("boundary=\"b \"", "b ", true),
            ("boundary=\"=?utf-8?q?b?=\"", "=?utf-8?q?b?=", true),
            ("boundary=\"b\\c\"", "b\\c", true),
            ("x=\"a\\\\\"; boundary=b", "b", true),
            ("boundary=\"b\"\u{a0}", "b", true),
            ("boundary=\"b\"\x0b", "b", true),
            ("boundary=b\x0c", "b", true),
            ("boundary=b\r", "b", true),
            ("x=\"\x7f\"; boundary=b", "b", true),
        ] {
            let content_type = format!("multipart/form-data; {parameters}");
            let body =
                format!("--{boundary}\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nv\r\n--{boundary}--\r\n");
            let parsed = parse(
                content_type.as_bytes(),
                body.as_bytes(),
                false,
                &mut MemoryBudget::new(None),
            );
            assert_eq!(parsed.ambiguous, ambiguous, "{parameters}");
            // The parts are read as they are without the flag.
            assert!(parsed.failure.is_none(), "{parameters}");
            assert!(parsed.parts.iter().map(|part| part.data).eq([b"v"]), "{parameters}");
        }
    }
}
