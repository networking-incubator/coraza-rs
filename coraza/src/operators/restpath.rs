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

//! `@restpath`: match a path template and publish its placeholders as `ARGS_PATH`.

use std::{borrow::Cow, sync::OnceLock};

use regex::bytes::{Regex, RegexBuilder};

use super::{Operator, Outputs};
use crate::{
    transaction::{RequestTarget, Transaction, VariableCollection, origin_form},
    transformations::lowercase,
    types::RuleVariable,
    utils::strings::{percent_decode_lenient, x2c},
};

/// Match a path template such as `/users/{id}` and publish each placeholder in `ARGS_PATH`, as Go Coraza 3.9.0.
///
/// The template is literal text apart from `{name}`, starts at the first byte of the value and leaves its end open; one
/// that looks like a regular expression is a load error. For `!@restpath`, stricter than Go, it also has to reach the
/// end of the value, or the query if the template holds none, and a target with a raw `#` before its query never
/// matches. A rule that can let a request through is refused where the readings disagree; such a `!@restpath` that only
/// skips rules reads as Go does.
/// A placeholder takes one or more bytes up to `/` or `?`, `..` included. An encoded `/`, `?` or `%` stays in it and is
/// decoded in the captured value.
/// `REQUEST_URI` and `REQUEST_FILENAME` are decoded already, so that holds for them only while a rule leaves the value
/// untransformed or only lowercases it; after another change, match `REQUEST_URI_RAW`. For those two variables, while
/// that holds, the value as sent and the decoded one are both read, in a path also with a `?` from `%3F` as part of its
/// segment; `REQUEST_URI_RAW` and other values are read as sent only. After another change, a `!@restpath` that ends a
/// rule that only denies also matches a path that misses the template as written, where Go does too. A name keeps each
/// distinct value.
#[derive(Debug, Clone)]
pub struct RestPath {
    /// The template, optionally after `scheme://host`.
    any: Regex,
    /// The template against a target in origin form.
    target: Regex,
    /// The decoded template against a decoded target.
    decoded_target: Regex,
    /// The decoded template against a decoded path, where `?` does not end a placeholder.
    decoded_path: Regex,
    /// Go's template against a transformed path, where `?` does not end a placeholder.
    path: Regex,
    /// Whether the rule is `!@restpath`, where a match lets the request through.
    negated: bool,
    /// Whether the template holds a query, after which a `?` starts no new one.
    query: bool,
    /// The literal start of the template, which every value that can match starts with.
    prefix: Box<[u8]>,
}

/// A reading of a target, path first.
#[derive(Debug)]
struct PathAndQuery {
    /// The path and, after a `?`, the query.
    full: Vec<u8>,
    /// Where the path ends.
    path_len: usize,
}

impl PathAndQuery {
    /// What `REQUEST_FILENAME` (`filename`) or `REQUEST_URI` holds of it.
    fn get(&self, filename: bool) -> &[u8] {
        let path = filename.then(|| self.full.get(..self.path_len)).flatten();
        path.unwrap_or(&self.full)
    }
}

/// The readings of the target as sent, derived once for all rules of a transaction. They take a few times the length of
/// the target and are not charged to the rule memory budget: only the connector's limit on the target bounds them.
#[derive(Debug)]
pub(crate) struct SentTarget {
    /// Cut as `process_uri` cuts it: encoded separators are still encoded here.
    sent: PathAndQuery,
    /// Decoded as `process_uri` decodes it.
    decoded: PathAndQuery,
    /// With the path as [`canonical_path`] gives it.
    canonical: PathAndQuery,
    /// The two above, lowercased, for a rule with `t:lowercase`.
    lowercased: OnceLock<(PathAndQuery, PathAndQuery)>,
}

impl SentTarget {
    /// Read the target `raw`, of a `CONNECT` request with `connect`.
    pub(crate) fn new(raw: &[u8], connect: bool) -> Self {
        let cut = RequestTarget::split(raw, connect);
        let mut sent = cut.path.to_vec();
        let mut decoded = percent_decode_lenient(cut.path).0;
        let path_len = decoded.len();
        if let Some(query) = cut.query {
            sent.push(b'?');
            sent.extend_from_slice(query);
            decoded.push(b'?');
            decoded.extend_from_slice(&percent_decode_lenient(query).0);
        }
        let canonical = canonical_path(&sent).into_owned();
        Self {
            sent: PathAndQuery {
                path_len: cut.path.len(),
                full: sent,
            },
            decoded: PathAndQuery {
                full: decoded,
                path_len,
            },
            canonical: PathAndQuery {
                path_len: before(&canonical, b'?').len(),
                full: canonical,
            },
            lowercased: OnceLock::new(),
        }
    }

    /// The target ready to match, if `value` is what it decodes to, or that lowercased.
    fn tied(&self, filename: bool, value: &[u8]) -> Option<&[u8]> {
        if value == self.decoded.get(filename) {
            return Some(self.canonical.get(filename));
        }
        let (decoded, canonical) = self.lowercased.get_or_init(|| {
            (
                PathAndQuery {
                    full: lowercase(&self.decoded.full).0,
                    // Lowercasing is ASCII only.
                    path_len: self.decoded.path_len,
                },
                PathAndQuery {
                    full: lowercase_keeping_escapes(self.canonical.full.clone()),
                    path_len: self.canonical.path_len,
                },
            )
        });
        (value == decoded.get(filename)).then(|| canonical.get(filename))
    }
}

impl Operator for RestPath {
    fn evaluate(&self, _tx: &Transaction, input: &[u8], out: &mut Outputs) -> bool {
        self.counts(capture(&self.any, &canonical_path(input), true, out)) && !self.fragment(input)
    }
}

impl RestPath {
    /// The operator of a `!@restpath` rule.
    pub(crate) fn for_negated_rule(self) -> Self {
        Self { negated: true, ..self }
    }

    /// Whether a match that leaves `rest` of the value decides the rule. A match lets a request past `!@restpath`, so
    /// there only a query may follow the template,
    /// and nothing after a template that holds one.
    fn counts(&self, rest: Option<&[u8]>) -> bool {
        rest.is_some_and(|rest| !self.negated || rest.is_empty() || !self.query && rest.starts_with(b"?"))
    }

    /// Whether `target` holds a `#` that lets nothing past `!@restpath`: some servers end the target there, others keep
    /// it. In the query of a target it matters only to a template that holds one.
    fn fragment(&self, target: &[u8]) -> bool {
        self.negated && if self.query { target } else { before(target, b'?') }.contains(&b'#')
    }

    /// [`Operator::evaluate`] for a value read from `variable`, as Go's `EvaluateVariable`. With `as_go` it is read
    /// as Go Coraza 3.9.0 reads it: the template leaves its end open, and `REQUEST_URI` and `REQUEST_FILENAME` are
    /// read as sent only, or as they are once a transformation changed them.
    pub(crate) fn evaluate_variable(
        &self,
        tx: &Transaction,
        (variable, input): (RuleVariable, &[u8]),
        out: &mut Outputs,
        as_go: bool,
    ) -> bool {
        match variable {
            RuleVariable::RequestURIRaw => {
                // The value is a whole target: cut it to origin form as `process_uri` does.
                let head = before(input, b'?');
                let query = input.get(head.len()..).unwrap_or_default();
                let cut = [origin_form(head).0, query].concat();
                let canonical = canonical_path(&cut);
                let rest = capture(&self.target, &canonical, true, out);
                if as_go {
                    rest.is_some()
                } else {
                    self.counts(rest) && !self.fragment(input)
                }
            },
            RuleVariable::RequestURI | RuleVariable::RequestFilename => {
                // No path that does not start as the template does matches it: nothing is derived for it.
                if !input.starts_with(&self.prefix) {
                    return false;
                }
                let filename = variable == RuleVariable::RequestFilename;
                let target = tx.sent_target();
                let as_sent = target.tied(filename, input);
                if as_go {
                    let (regex, value) = match as_sent {
                        Some(as_sent) => (&self.target, as_sent),
                        None if filename => (&self.path, input),
                        None => (&self.target, input),
                    };
                    return capture(regex, value, as_sent.is_some(), out).is_some();
                }
                let raw = single(tx, RuleVariable::RequestURIRaw);
                let matched = as_sent.map(|as_sent| self.counts(capture(&self.target, as_sent, true, out)));
                // Without an escape there is only one reading.
                if matched == Some(true) && !target.sent.get(filename).contains(&b'%') {
                    return !self.fragment(raw);
                }
                // A path holds `?` only from `%3F`: a server takes it as a byte of the segment or as the start of a
                // query, so both are published. Where the path of an otherwise transformed `REQUEST_URI` ends is
                // unknown.
                let path = if filename {
                    Some(input)
                } else if as_sent.is_some() && target.sent.get(true).contains(&b'%') {
                    input.get(..target.decoded.path_len)
                } else {
                    None
                };
                let wide = path
                    .filter(|path| path.contains(&b'?'))
                    .and_then(|path| capture(&self.decoded_path, path, false, out));
                // Decoded already, so not decoded again.
                let decoded = self.counts(capture(&self.decoded_target, input, false, out));
                // Stricter than Go, which looks at the target as sent only: a server that decodes first reads
                // `/users%2F1` as `/users/1`, and `/users/..%2Fadmin` as `/users/../admin`.
                if self.negated {
                    // The wide reading lets nothing through. It is a path, so its match has no query to stop at.
                    !self.fragment(raw) && decoded && matched != Some(false) && wide.is_none_or(<[u8]>::is_empty)
                } else {
                    matched == Some(true) || wide.is_some() || decoded
                }
            },
            _ if as_go => capture(&self.any, &canonical_path(input), true, out).is_some(),
            _ => self.evaluate(tx, input, out),
        }
    }

    /// Whether the request has a reading Go does not make: its path as sent holds an escape, or its query does for a
    /// template that holds one.
    pub(crate) fn has_escape(&self, tx: &Transaction) -> bool {
        tx.sent_target().sent.get(!self.query).contains(&b'%')
    }

    /// Whether the template holds an encoded `/`, `?` or `%`, which the decoded reading takes as the byte.
    pub(crate) fn template_escapes(&self) -> bool {
        self.target.as_str() != self.decoded_target.as_str()
    }

    /// Whether `value` is a path that a transformation changed and that Go Coraza may answer otherwise: we match it
    /// against the decoded template, Go against the template as written. A shortcut that bounds the cost of asking Go,
    /// not a guard: what Go's transformations make of the value decides.
    pub(crate) fn changed_path(&self, tx: &Transaction, variable: RuleVariable, value: &[u8]) -> bool {
        let filename = variable == RuleVariable::RequestFilename;
        (filename || variable == RuleVariable::RequestURI)
            // Without an escape the template reads the same either way.
            && self.template_escapes()
            && tx.sent_target().tied(filename, value).is_none()
    }

    /// Whether a path `value` reads otherwise than Go's `go` in a way our answer does not show: decoded, with the end
    /// left open as Go leaves it, for `!@restpath`; or, for a path with an escape, where a transformation changed what
    /// Go reads in `untransformed`.
    pub(crate) fn disagrees(
        &self,
        tx: &Transaction,
        variable: RuleVariable,
        (value, untransformed): (&[u8], &[u8]),
        go: bool,
    ) -> bool {
        if !matches!(variable, RuleVariable::RequestURI | RuleVariable::RequestFilename) {
            return false;
        }
        let decoded = || {
            let wide = variable == RuleVariable::RequestFilename && self.decoded_path.is_match(value);
            self.decoded_target.is_match(value) || wide
        };
        self.negated && decoded() != go
            || value != untransformed
                && tx.sent_target().sent.get(true).contains(&b'%')
                && self.evaluate_variable(tx, (variable, untransformed), &mut Outputs::default(), true) != go
    }

    /// Whether the rule is `!@restpath`.
    pub(crate) fn negated(&self) -> bool {
        self.negated
    }
}

/// Whether `template` holds syntax that only a regular expression needs. A template reads it as literal text, so a rule
/// written with it does not match the paths it means, and `!@restpath` denies them. Go's templates use `$`, `(`, `[`,
/// `*` and `+` literally, so those count only where a regular expression would put them.
fn written_as_regex(template: &[u8]) -> bool {
    template.iter().any(|&byte| matches!(byte, b'\\' | b'^' | b'|'))
        || template.ends_with(b"$")
        || matches!(template, [.., b'/' | b']' | b')', b'?'])
        || template
            .windows(2)
            .any(|pair| matches!(pair, b"(?" | [b'.' | b']' | b')', b'*' | b'+']))
        || template.windows(4).any(|class| {
            matches!(
                class,
                [b'[', b'0'..=b'9', b'-', b'0'..=b'9']
                    | [b'[', b'a', b'-', b'f' | b'z']
                    | [b'[', b'A', b'-', b'F' | b'Z']
            )
        })
}

/// Create a `restpath` operator from a template.
///
/// # Errors
///
/// Returns an error if the template looks like a regular expression, a placeholder name is invalid or repeated, or the
/// template is too large.
pub(crate) fn rest_path(template: &str) -> Result<RestPath, String> {
    if written_as_regex(template.as_bytes()) {
        return Err(format!(
            "invalid @restpath template {template:?}: a template is literal text and `{{name}}`, not a regular \
             expression. Refused: `\\`, `^`, `|`, `(?`, a final `$`, `*` or `+` after `.`, `]` or `)`, a final `?` \
             after `/`, `]` or `)`, and a class that starts with a digit range, `a-f`, `a-z`, `A-F` or `A-Z`. \
             Drop a final `?`, or percent-encode a byte of the path to match it literally; a template query decodes \
             no escapes"
        ));
    }
    let canonical = canonical_path(template.as_bytes());
    let compile = |prefix: &str, class: &str, decoded: bool| {
        compile_template(&canonical, prefix, class, decoded)
            .map_err(|error| format!("invalid @restpath template {template:?}: {error}"))
    };
    Ok(RestPath {
        any: compile("(?:[A-Za-z][A-Za-z0-9+.-]*://[^/?#]*)?", "[^?/]", false)?,
        target: compile("", "[^?/]", false)?,
        decoded_target: compile("", "[^?/]", true)?,
        decoded_path: compile("", "[^/]", true)?,
        path: compile("", "[^/]", false)?,
        negated: false,
        query: canonical.contains(&b'?'),
        prefix: canonical
            .iter()
            .copied()
            .take_while(|&byte| byte.is_ascii() && !matches!(byte, b'{' | b'?' | b'%'))
            .collect(),
    })
}

/// Compile a canonical template: `{name}` is a group of `class` bytes, every other byte is literal, with
/// the separators [`canonical_path`] kept encoded decoded for `decoded`.
fn compile_template(template: &[u8], prefix: &str, class: &str, decoded: bool) -> Result<Regex, String> {
    let build = |pattern: &str| {
        RegexBuilder::new(pattern)
            .unicode(false)
            .build()
            .map_err(|error| error.to_string())
    };
    let literal = |bytes: &[u8]| {
        let bytes = if decoded {
            restore_separators(bytes)
        } else {
            bytes.into()
        };
        bytes.iter().map(|byte| format!(r"\x{byte:02X}")).collect::<String>()
    };
    let mut pattern = format!("^{prefix}(?:");
    let mut end = 0;
    for found in build(r"\{([^}]+)\}")?.captures_iter(template) {
        let (Some(whole), Some(name)) = (found.get(0), found.get(1)) else {
            continue;
        };
        let name = std::str::from_utf8(name.as_bytes())
            .ok()
            .filter(|name| name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'))
            .ok_or("placeholder names are letters, digits and `_`")?;
        pattern.push_str(&literal(template.get(end..whole.start()).unwrap_or_default()));
        pattern.extend(["(?P<", name, ">", class, "+)"]);
        end = whole.end();
    }
    pattern.push_str(&literal(template.get(end..).unwrap_or_default()));
    pattern.push(')');
    build(&pattern)
}

/// Match `regex`, publish its placeholders and return what follows the match. `canonical` says `value` came from
/// [`canonical_path`], so the separators it kept encoded are decoded in the captures.
///
/// The match returned is the longest one up to a `/` or `?`: a template fixes how many of each it spans, and the last
/// placeholder is greedy.
fn capture<'v>(regex: &Regex, value: &'v [u8], canonical: bool, out: &mut Outputs) -> Option<&'v [u8]> {
    // A miss costs much less to find without the groups, and most rules of a route list miss.
    if !regex.is_match(value) {
        return None;
    }
    let captures = regex.captures(value)?;
    for name in regex.capture_names().flatten() {
        if let Some(segment) = captures.name(name) {
            let segment = segment.as_bytes();
            let value = if canonical {
                restore_separators(segment)
            } else {
                segment.into()
            };
            out.add_path_argument(name, value);
        }
    }
    value.get(captures.get(0)?.end()..)
}

/// The bytes of a single-value variable.
fn single(tx: &Transaction, variable: RuleVariable) -> &[u8] {
    match tx.collection(variable) {
        Some(VariableCollection::Single(value)) => value.get_bytes(),
        _ => b"",
    }
}

/// `value` up to the first `delimiter`.
fn before(value: &[u8], delimiter: u8) -> &[u8] {
    value.split(|&byte| byte == delimiter).next().unwrap_or_default()
}

/// Decode the escapes of the path (before any `?`) as a router does, but keep `%2F`, `%3F` and `%25`, which would
/// change how it splits. A `%` that starts no escape is `%25`.
fn canonical_path(value: &[u8]) -> Cow<'_, [u8]> {
    if !value.contains(&b'%') {
        return Cow::Borrowed(value);
    }
    let mut rest = before(value, b'?');
    let query = value.get(rest.len()..).unwrap_or_default();
    let mut canonical = Vec::with_capacity(value.len());
    while let Some((&byte, tail)) = rest.split_first() {
        rest = tail;
        if byte != b'%' {
            canonical.push(byte);
        } else if let Some((decoded, after)) = tail
            .split_first_chunk::<2>()
            .and_then(|(hex, after)| Some((x2c(hex)?, after)))
        {
            match decoded {
                b'/' => canonical.extend_from_slice(b"%2F"),
                b'?' => canonical.extend_from_slice(b"%3F"),
                b'%' => canonical.extend_from_slice(b"%25"),
                _ => canonical.push(decoded),
            }
            rest = after;
        } else {
            canonical.extend_from_slice(b"%25");
        }
    }
    canonical.extend_from_slice(query);
    Cow::Owned(canonical)
}

/// `t:lowercase` that skips the two bytes after a `%`, so the escapes of [`canonical_path`] stay as written.
///
/// Every `%` starts an escape, also right after another one, so the `/` of `%%2F` in a query is still decoded. Go keeps
/// that one encoded.
fn lowercase_keeping_escapes(mut value: Vec<u8>) -> Vec<u8> {
    let mut escape = 0_u8;
    for byte in &mut value {
        if *byte == b'%' {
            escape = 2;
        } else if escape > 0 {
            escape -= 1;
        } else {
            byte.make_ascii_lowercase();
        }
    }
    value
}

/// Decode the three escapes [`canonical_path`] keeps.
fn restore_separators(value: &[u8]) -> Cow<'_, [u8]> {
    if !value.contains(&b'%') {
        return Cow::Borrowed(value);
    }
    let mut restored = Vec::with_capacity(value.len());
    let mut rest = value;
    while let Some((&byte, tail)) = rest.split_first() {
        let (byte, tail) = match (byte, tail) {
            (b'%', [b'2', b'F', after @ ..]) => (b'/', after),
            (b'%', [b'3', b'F', after @ ..]) => (b'?', after),
            (b'%', [b'2', b'5', after @ ..]) => (b'%', after),
            _ => (byte, tail),
        };
        restored.push(byte);
        rest = tail;
    }
    Cow::Owned(restored)
}

#[cfg(test)]
mod tests {
    use std::{error::Error, sync::Arc};

    use super::{Operator as _, Outputs, rest_path};
    use crate::{
        actions::{ActionType, CustomAction, RuleMetadata, tests::RunResponseHeaders},
        seclang::Parser,
        transaction::{AllowScope, Transaction, VariableCollection},
        types::RuleVariable::{
            self, Args, ArgsPath, RequestBasename, RequestFilename, RequestLine, RequestURI, RequestURIRaw,
        },
    };

    /// The captured values joined with `,`, or `None` for no match.
    fn captured(matched: bool, out: &mut Outputs) -> Option<String> {
        let values: Vec<_> = out
            .take_path_arguments()
            .map(|(_, value)| String::from_utf8_lossy(&value).into_owned())
            .collect();
        matched.then(|| values.join(","))
    }

    /// The `restpath_{anchor,,encoded,literal}_test.go` tables of Go Coraza 3.9.0.
    #[test]
    fn templates_match_as_in_go() -> Result<(), Box<dyn Error>> {
        const URL: &str = "/some-random/url/{id}";
        const TWO: &str = "/some-random/url-{id}/{name}";
        const THREE: &str = "/some-random/url-{id}/{expression}/{name}";
        const FILES: &str = "/files/{name}";
        const USERS: &str = "/api/users/{id}";
        const FHIR: &str = "/fhir/Patient/{id}/$everything";
        let cases = [
            (URL, "/some-random/url/123", Some("123")),
            (URL, "/some-random/url/123?q=test", Some("123")),
            (URL, "/some-random/url/456/test", Some("456")),
            (URL, "http://example.com/some-random/url/123", Some("123")),
            (URL, "https://example.com:8080/some-random/url/1?a", Some("1")),
            (URL, "/other?q=/some-random/url/123", None),
            (URL, "/other/some-random/url/123", None),
            (URL, "/x?u=http://h/some-random/url/123", None),
            (URL, "//some-random/url/123", None),
            (URL, "javascript:/some-random/url/123", None),
            (TWO, "/some-random/url-123/juan", Some("123,juan")),
            (THREE, "/some-random/url-123/foo/juan?q=test", Some("123,foo,juan")),
            ("/some-random/url-{id}/foo", "/some-random/url-123/", None),
            (TWO, "/some-random/url-123/", None),
            ("/some-random/{id}/{name}", "/some-random//test", None),
            (USERS, "/api/%75sers/42", Some("42")),
            (USERS, "/api/%75sers/a%20b", Some("a b")),
            (USERS, "/api/%76sers/42", None),
            (FILES, "/files/a%2Fb", Some("a/b")),
            (FILES, "/files/a%3Fb", Some("a?b")),
            (FILES, "/files/100%25", Some("100%")),
            (FILES, "/files/%3C%3Fphp%20echo", Some("<?php echo")),
            (FILES, "/files/a+b", Some("a+b")),
            (FILES, "/files/a+%3Cb%zz", Some("a+<b%zz")),
            (FILES, "/files/x?q=%41", Some("x")),
            ("/a%20b/{id}", "/a%20b/7", Some("7")),
            ("/a%20b/{id}", "/a b/7", Some("7")),
            (FHIR, "/fhir/Patient/1/$everything", Some("1")),
            (FHIR, "/fhir/Patient/1'OR'1'='1/$everything", Some("1'OR'1'='1")),
            (
                "/odata/Products({id})/$value",
                "/odata/Products(1'or'1)/$value",
                Some("1'or'1"),
            ),
            ("/v1/users/{id}/+1", "/v1/users/7/+1", Some("7")),
            ("/v1/users/{id}/+1", "/v1/users/7//1", None),
            ("/a+b/{id}", "/a+b/5", Some("5")),
            ("/a+b/{id}", "/aab/5", None),
            ("/v1/[x]/{id}", "/v1/[x]/5", Some("5")),
            ("/v1/[x]/{id}", "/v1/x/5", None),
            ("/files/*/{id}", "/files/*/5", Some("5")),
            ("/files/*/{id}", "/files/abc/5", None),
            ("/x.y/{id}", "/xzy/5", None),
            // Not in Go's tables: no second decoding, a kept escape in the template, bytes that are not UTF-8.
            (FILES, "/files/%252F", Some("%2F")),
            ("/a%2Fb/{id}", "/a%2fb/7", Some("7")),
            ("/é/%FF/{}", "/é/%ff/{}", Some("")),
        ];

        let tx = Transaction::new("restpath");
        let mut failures = Vec::new();
        for (template, value, want) in cases {
            let mut out = Outputs::default();
            let matched = rest_path(template)?.evaluate(&tx, value.as_bytes(), &mut out);
            let got = captured(matched, &mut out);
            if got.as_deref() != want {
                failures.push(format!("{template} on {value}: {got:?}"));
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
        Ok(())
    }

    /// Go's `TestRestPathEvaluateVariable`, and a connector that only calls `set_request_uri`.
    #[test]
    fn the_variable_selects_how_a_value_is_read() -> Result<(), Box<dyn Error>> {
        const USERS: &str = "/users/{id}";
        let cases = [
            (USERS, RequestFilename, "/users/1?x", Some("1?x,1")),
            ("/users/{id}/posts", RequestFilename, "/users/1?x/posts", Some("1?x")),
            (USERS, RequestURI, "/users/1?x=2", Some("1")),
            (USERS, RequestURI, "/users/%41", Some("%41")),
            (USERS, RequestURIRaw, "http:/users/1", Some("1")),
            (USERS, RequestBasename, "/users/1?x", Some("1")),
            (USERS, RequestFilename, "/users/1/x", Some("1")),
            (USERS, RequestFilename, "/other/1", None),
            (USERS, RequestURI, "/users/7", Some("7")),
        ];

        let mut tx = Transaction::new("restpath");
        tx.set_request_uri("/users/7");
        let mut failures = Vec::new();
        for (template, variable, value, want) in cases {
            let operator = rest_path(template)?;
            // A rule that can let a request through reads these as Go does.
            for as_go in [false, true] {
                let mut out = Outputs::default();
                let matched = operator.evaluate_variable(&tx, (variable, value.as_bytes()), &mut out, as_go);
                let got = captured(matched, &mut out);
                // Go publishes one reading, the first of these.
                let want = want.map(|want| {
                    if as_go {
                        want.split(',').next().unwrap_or(want)
                    } else {
                        want
                    }
                });
                if got.as_deref() != want {
                    failures.push(format!("{variable:?} {value} as Go {as_go}: {got:?}"));
                }
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
        Ok(())
    }

    #[test]
    fn a_negated_rule_needs_the_target_to_match_as_sent_and_decoded() -> Result<(), Box<dyn Error>> {
        const ID: &str = "/users/{id}";
        const PROFILE: &str = "/users/{id}/profile";
        type Case<'a> = (&'a str, &'a str, &'a str, bool, &'a [&'a str]);
        let cases: &[Case<'_>] = &[
            (ID, "none", "/users/1", false, &["1"]),
            (ID, "none", "/users/1?q=x", false, &["1"]),
            (ID, "none", "/%75sers/a%20b", false, &["a b"]),
            (ID, "none", "/%75sers/a%2Fb", true, &["a/b", "a"]),
            (ID, "none", "/users/1%2Fx", true, &["1/x", "1"]),
            (ID, "none", "/users/1/", true, &["1"]),
            (ID, "none", "/users/1/x", true, &["1"]),
            (ID, "none", "/users/1/../admin", true, &["1"]),
            (ID, "lowercase", "/Users/1/X", true, &["1"]),
            (ID, "normalizePath", "/x/../users/1", false, &["1"]),
            (ID, "normalizePath", "/users/1/x/.", true, &["1"]),
            (ID, "none", "/users/1#/admin", true, &["1"]),
            (ID, "none", "/users/1#x", true, &["1"]),
            (ID, "normalizePath", "/x/../users/1#/admin", true, &["1"]),
            (ID, "none", "/%75sers/1#/admin", true, &["1"]),
            ("/api/{tenant}/public", "normalizePath", "/api/../public", true, &[]),
            ("/api/{tenant}/public", "normalizePath", "/api/%2e%2e/public", true, &[]),
            (ID, "none", "/users/1?q=a#b", false, &["1"]),
            (ID, "none", "/x/users/1", true, &[]),
            (ID, "none", "/users%2F1", true, &["1"]),
            (ID, "none", "/users/%2F../admin", true, &["/.."]),
            (ID, "none", "/users/%3Fx", true, &["?x"]),
            ("/100%/{id}", "none", "/100%25/1", false, &["1"]),
            (PROFILE, "none", "/users/1/profile", false, &["1"]),
            (PROFILE, "none", "/users/..%2Fadmin/profile", true, &["../admin"]),
            (PROFILE, "lowercase", "/Users/..%2Fadmin/profile", true, &["../admin"]),
            (PROFILE, "normalizePath", "/x/../users/a%3Fb/profile", true, &[]),
        ];
        for &(template, transformation, uri, denied, ids) in cases {
            for variable in ["REQUEST_FILENAME", "REQUEST_URI"] {
                let mut parser = Parser::new();
                parser.from_string(&format!(
                    "SecRuleEngine On\nSecRule {variable} \"!@restpath {template}\" \"id:1,phase:1,deny,t:{transformation}\""
                ))?;
                let mut tx = parser.compile()?.new_transaction();
                tx.process_uri(uri, "GET", "HTTP/1.1");
                assert_eq!(
                    tx.process_request_headers().is_some(),
                    denied,
                    "{variable} {template} {uri}"
                );
                let Some(VariableCollection::Map(map)) = tx.collection(ArgsPath) else {
                    return Err("not a map".into());
                };
                // Only in a path is a decoded `?` known to come from `%3F` after another transformation.
                let ids = if variable == "REQUEST_FILENAME" && transformation == "normalizePath" && uri.contains("%3F")
                {
                    &["a?b"]
                } else {
                    ids
                };
                assert_eq!(map.get("id"), ids, "{variable} {template} {uri}");
            }
        }
        Ok(())
    }

    #[test]
    fn a_negated_rule_needs_the_template_to_reach_the_end() -> Result<(), Box<dyn Error>> {
        const ID: &str = "/users/{id}";
        const PROFILE: &str = "/users/{id}/profile";
        const JSON: &str = "/users/{id}.json";
        let cases = [
            (ID, "/users/1", false),
            (ID, "/users/1?q=/x", false),
            (ID, "/users/1/", true),
            (ID, "/users/1/x", true),
            (ID, "/users/1/../admin", true),
            (PROFILE, "/users/1/profile", false),
            (PROFILE, "/users/1/profilex", true),
            (JSON, "/users/a.json.json", false),
            (JSON, "/users/a.json.bak", true),
            (ID, "/users/1?q=a#b", false),
            (ID, "http://host#/users/1", true),
            (PROFILE, "/users/1#/profile", true),
            ("/p?q={id}&role=user", "/p?q=1#&role=user", true),
        ];
        for variable in [
            "REQUEST_FILENAME",
            "REQUEST_URI",
            "REQUEST_URI_RAW",
            "REQUEST_HEADERS:X-Path",
        ] {
            for (template, uri, denied) in cases {
                let mut parser = Parser::new();
                parser.from_string(&format!(
                    "SecRuleEngine On\nSecRule {variable} \"!@restpath {template}\" \"id:1,phase:1,deny\""
                ))?;
                let mut tx = parser.compile()?.new_transaction();
                tx.process_uri(uri, "GET", "HTTP/1.1");
                // `REQUEST_FILENAME` has no query, so every variable gets the same verdict.
                tx.add_request_header("X-Path", uri);
                assert_eq!(
                    tx.process_request_headers().is_some(),
                    denied,
                    "{variable} {template} {uri}"
                );
            }
        }
        Ok(())
    }

    /// A second `?` is a byte of the query, so none may follow a template that holds one.
    #[test]
    fn a_negated_rule_with_a_query_needs_the_template_to_reach_the_very_end() -> Result<(), Box<dyn Error>> {
        let cases = [
            ("/p?q={id}", "/p?q=safe", false),
            ("/p?q={id}", "/p?q=safe?&q=evil", true),
            ("/api?action=view", "/api?action=view?&action=delete", true),
            ("/a%3Fb/{id}", "/a%3Fb/1?q=x", false),
        ];
        for variable in ["REQUEST_URI", "REQUEST_URI_RAW", "REQUEST_HEADERS:X-Path"] {
            for (template, uri, denied) in cases {
                let mut parser = Parser::new();
                parser.from_string(&format!(
                    "SecRuleEngine On\nSecRule {variable} \"!@restpath {template}\" \"id:1,phase:1,deny\""
                ))?;
                let mut tx = parser.compile()?.new_transaction();
                tx.process_uri(uri, "GET", "HTTP/1.1");
                tx.add_request_header("X-Path", uri);
                assert_eq!(
                    tx.process_request_headers().is_some(),
                    denied,
                    "{variable} {template} {uri}"
                );
            }
        }
        Ok(())
    }

    /// A `?` from `%3F` in a path starts no query for a server that keeps it in the segment.
    #[test]
    fn a_negated_rule_reads_past_an_escaped_question_mark() -> Result<(), Box<dyn Error>> {
        for (variable, transformation, uri) in [
            ("REQUEST_FILENAME", "normalizePath", "/x/../users/1%3F/admin"),
            ("REQUEST_FILENAME", "none", "/users/1%3F%2Fadmin"),
            ("REQUEST_URI", "none", "/users/1%3F%2Fadmin"),
        ] {
            let mut parser = Parser::new();
            parser.from_string(&format!(
                "SecRuleEngine On\nSecRule {variable} \"!@restpath /users/{{id}}\" \"id:1,phase:1,deny,t:{transformation}\""
            ))?;
            let mut tx = parser.compile()?.new_transaction();
            tx.process_uri(uri, "GET", "HTTP/1.1");
            assert!(tx.process_request_headers().is_some(), "{variable} {uri}");
        }
        Ok(())
    }

    type Case<'a> = (RuleVariable, &'a str, &'a str, &'a [u8], &'a [&'a [u8]]);

    /// Through a rule and `process_uri`: the values of `ARGS_PATH:id`, which `ARGS:id` holds too.
    fn check_segments(cases: &[Case<'_>]) -> Result<(), Box<dyn Error>> {
        let mut failures = Vec::new();
        for &(variable, transformation, template, uri, want) in cases {
            let mut parser = Parser::new();
            parser.from_string(&format!(
                "SecRule {} \"@restpath {template}\" \"id:1,phase:1,pass,t:{transformation}\"",
                variable.name()
            ))?;
            let mut tx = parser.compile()?.new_transaction();
            let method = if uri.starts_with(b"h:443/") { "CONNECT" } else { "GET" };
            tx.process_uri(uri, method, "HTTP/1.1");
            tx.process_request_headers();
            let values = [ArgsPath, Args].map(|collection| match tx.collection(collection) {
                Some(VariableCollection::Map(map)) => map.values("id").map(<[u8]>::to_vec).collect(),
                _ => Vec::new(),
            });
            let want: Vec<Vec<u8>> = want.iter().map(|value| value.to_vec()).collect();
            if values != [want.clone(), want] {
                let uri = String::from_utf8_lossy(uri);
                failures.push(format!("{variable:?} {transformation} {uri}: {values:?}"));
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
        Ok(())
    }

    #[test]
    fn a_rule_reads_the_segments_of_the_request_target() -> Result<(), Box<dyn Error>> {
        const RAW: &str = "/files/{id}/raw";
        const ID: &str = "/files/{id}";
        let cases: &[Case<'_>] = &[
            // Untransformed or only lowercased: the segments of the target as sent.
            (RequestFilename, "none", RAW, b"/files/a%2Fb/raw", &[b"a/b"]),
            (RequestFilename, "none", RAW, b"/files/a%3Fb/raw?q=1", &[b"a?b"]),
            (
                RequestFilename,
                "none",
                ID,
                b"/files/a%FF%2Fb%zz",
                &[b"a\xff/b%zz", b"a\xff"],
            ),
            (
                RequestFilename,
                "lowercase",
                ID,
                b"/%46iles/payload%zz",
                &[b"payload%zz"],
            ),
            (
                RequestFilename,
                "lowercase",
                ID,
                b"/Files/%FFA%2FB",
                &[b"\xffa/b", b"\xffa"],
            ),
            (RequestURI, "none", RAW, b"http://h/files/a%2Fb/raw#x?q=1", &[b"a/b"]),
            // Sent with CONNECT, which reads it as `http://` plus the target.
            (RequestURI, "none", ID, b"h:443/files/a%2Fb", &[b"a/b", b"a"]),
            (RequestURI, "lowercase", ID, b"/%46iles/payload", &[b"payload"]),
            (RequestURI, "lowercase", ID, b"/API%2FFiles/1", &[]),
            // Not a match as sent, but one for a server that decodes the path first.
            (RequestFilename, "none", ID, b"/files%2Fa%3Fb", &[b"a?b", b"a"]),
            (RequestFilename, "lowercase", ID, b"/Files%2FAb", &[b"ab"]),
            (RequestURI, "none", RAW, b"/files/a%2Fraw?q=1", &[b"a"]),
            (RequestFilename, "none", "/100%/{id}", b"/100%25%2F1", &[b"1"]),
            (RequestURI, "lowercase", "/a%2Fb/{id}", b"/A%2FB/7", &[b"7"]),
            (RequestURI, "lowercase", "/%C3%A9/{id}", b"/%C3%89/a%2Fb", &[]),
            (
                RequestURI,
                "lowercase",
                "/%C3%89/{id}",
                b"/%C3%89/A%2FB",
                &[b"a/b", b"a"],
            ),
            (
                RequestURI,
                "lowercase",
                "/p?q={id}",
                b"/P?q=..%%2FEtc",
                &[b"..%/etc", b"..%"],
            ),
            (
                RequestURI,
                "normalizePath",
                ID,
                b"http://example.com/files/payload",
                &[b"payload"],
            ),
            (RequestURI, "normalizePath", ID, b"http://files/1", &[]),
            // Changed by more than `t:lowercase`: matched as it is, not decoded again.
            (
                RequestFilename,
                "normalizePath",
                ID,
                b"/x/../%66iles/payload%zz",
                &[b"payload%zz"],
            ),
            (
                RequestFilename,
                "normalizePath",
                ID,
                b"http://example.com/files/payload?a=\x01",
                &[b"payload"],
            ),
            (
                RequestFilename,
                "normalizePath",
                ID,
                b"/x/../files/a%3Fb",
                &[b"a?b", b"a"],
            ),
            (RequestFilename, "normalizePath", ID, b"/files/x/../../etc", &[]),
            (RequestURI, "normalizePath", "/a%2Fb/{id}", b"/x/../a%2Fb/7", &[b"7"]),
            (RequestURI, "removeNulls", ID, b"\0http:/files/1", &[]),
            (RequestURIRaw, "none", ID, b"http://h/files/a%2Fb", &[b"a/b"]),
            (RequestURIRaw, "none", ID, b"evil:http://h/files/1", &[]),
            (RequestLine, "none", ID, b"/files/1", &[]),
        ];

        check_segments(cases)
    }

    /// The reading of a server that decodes first is published beside the as-sent one.
    #[test]
    fn a_rule_reads_both_readings_of_an_encoded_separator() -> Result<(), Box<dyn Error>> {
        const USERS: &str = "/users/{id}";
        check_segments(&[
            (
                RequestFilename,
                "none",
                USERS,
                b"/users/admin%2Fx",
                &[b"admin/x", b"admin"],
            ),
            (RequestURI, "none", USERS, b"/users/admin%2Fx", &[b"admin/x", b"admin"]),
            (
                RequestURI,
                "lowercase",
                USERS,
                b"/Users/Admin%2Fx",
                &[b"admin/x", b"admin"],
            ),
            (
                RequestFilename,
                "none",
                USERS,
                b"/users/admin%3Fx",
                &[b"admin?x", b"admin"],
            ),
            (RequestURI, "none", USERS, b"/users/admin%3Fx", &[b"admin?x", b"admin"]),
            (RequestFilename, "none", USERS, b"/users/admin", &[b"admin"]),
            // Changed by more than `t:lowercase`, with a `?` from `%3F`.
            (
                RequestFilename,
                "normalizePath",
                USERS,
                b"/x/../users/admin%3Fx",
                &[b"admin?x", b"admin"],
            ),
            (RequestURI, "none", USERS, b"/users%2F1%3Fevil?q=/x", &[b"1?evil", b"1"]),
            (
                RequestURI,
                "lowercase",
                USERS,
                b"/Users%2F1%3FEvil?q=/x",
                &[b"1?evil", b"1"],
            ),
            (RequestURI, "none", USERS, b"/users%2F1%3Fevil", &[b"1?evil", b"1"]),
            (RequestURI, "none", USERS, b"/users%2F1%3Fevil?a=1", &[b"1?evil", b"1"]),
            (
                RequestURI,
                "none",
                "/users/{id}/profile",
                b"/users%2F1%3Fevil/profile",
                &[b"1?evil"],
            ),
        ])
    }

    #[test]
    fn a_later_placeholder_gets_the_decoded_segment() -> Result<(), Box<dyn Error>> {
        type Case<'a> = (&'a str, &'a [&'a str], &'a [&'a str]);
        let cases: [Case<'_>; 2] = [
            ("/a/1%2Fevil/2", &["1/evil", "1"], &["2", "evil"]),
            ("/a/1%2F2%3Fevil/3", &["1/2?evil", "1"], &["3", "2?evil", "2"]),
        ];
        let mut parser = Parser::new();
        parser.from_string(r#"SecRule REQUEST_URI "@restpath /a/{x}/{y}" "id:1,phase:1,pass""#)?;
        let waf = parser.compile()?;
        for (uri, x, y) in cases {
            let mut tx = waf.new_transaction();
            tx.process_uri(uri, "GET", "HTTP/1.1");
            tx.process_request_headers();
            let Some(VariableCollection::Map(map)) = tx.collection(ArgsPath) else {
                return Err("no ARGS_PATH".into());
            };
            assert_eq!(map.get("x"), x, "{uri}");
            assert_eq!(map.get("y"), y, "{uri}");
        }
        Ok(())
    }

    /// `!@restpath` publishes what `@restpath` does, and only decides differently.
    #[test]
    fn a_negated_rule_reads_a_question_mark_from_an_escape() -> Result<(), Box<dyn Error>> {
        for (variable, transformation, uri) in [
            ("REQUEST_FILENAME", "normalizePath", "/x/../users/1%3Fevil"),
            ("REQUEST_URI", "none", "/users%2F1%3Fevil?a=1"),
        ] {
            let mut parser = Parser::new();
            parser.from_string(&format!(
                "SecRule {variable} \"!@restpath /users/{{id}}\" \"id:1,phase:1,pass,t:{transformation}\""
            ))?;
            let mut tx = parser.compile()?.new_transaction();
            tx.process_uri(uri, "GET", "HTTP/1.1");
            tx.process_request_headers();
            let Some(VariableCollection::Map(map)) = tx.collection(ArgsPath) else {
                return Err("no ARGS_PATH".into());
            };
            assert_eq!(map.get("id"), ["1?evil", "1"], "{variable} {uri}");
        }
        Ok(())
    }

    /// Whichever is read first, a harmless value does not hide the other from `ARGS_PATH` and `ARGS`.
    #[test]
    fn a_later_match_does_not_hide_an_earlier_value() -> Result<(), Box<dyn Error>> {
        const BOTH: &str = r#"SecRule REQUEST_HEADERS:X-Path|REQUEST_URI "@restpath /p/{id}" "id:1,phase:1,pass""#;
        const TWO: &str = r#"SecRule REQUEST_HEADERS:X-Path "@restpath /p/{id}" "id:1,phase:1,pass"
SecRule REQUEST_URI "@restpath /p/{Id}" "id:2,phase:1,pass""#;
        const HEADER: &str = r#"SecRule REQUEST_HEADERS:X-Path "@restpath /p/{id}" "id:1,phase:1,pass""#;
        type Case<'a> = (&'a str, &'a str, &'a [&'a str], Option<&'a str>, &'a [&'a str]);
        let cases: &[Case<'_>] = &[
            (BOTH, "/p/ok", &["/p/evil"], None, &["evil", "ok"]),
            (BOTH, "/p/evil", &["/p/ok"], None, &["ok", "evil"]),
            (TWO, "/p/ok", &["/p/evil"], None, &["evil", "ok"]),
            (HEADER, "/", &["/p/evil", "/p/ok"], None, &["evil", "ok"]),
            (HEADER, "/", &["/p/ok"], Some("evil"), &["evil", "ok"]),
            // An equal value is stored once, also under another case of the name.
            (TWO, "/p/ok", &["/p/ok"], None, &["ok"]),
        ];
        for &(rules, uri, headers, host, want) in cases {
            let mut parser = Parser::new();
            parser.from_string(rules)?;
            let mut tx = parser.compile()?.new_transaction();
            if let Some(value) = host {
                tx.add_path_argument("id", value);
            }
            tx.process_uri(uri, "GET", "HTTP/1.1");
            for header in headers {
                tx.add_request_header("X-Path", header);
            }
            tx.process_request_headers();
            for collection in [ArgsPath, Args] {
                let Some(VariableCollection::Map(map)) = tx.collection(collection) else {
                    return Err("not a map".into());
                };
                assert_eq!(map.get("id"), want, "{collection:?} {rules} {uri} {headers:?}");
            }
        }
        Ok(())
    }

    #[test]
    fn bad_placeholder_names_are_load_errors() {
        for template in ["/users/{user-id}", "/url-{id/{name}", "/{a>b}", "/{id}/{id}", "/{1}"] {
            assert!(rest_path(template).is_err(), "{template}");
        }
    }

    #[test]
    fn a_template_written_as_a_regular_expression_is_a_load_error() {
        let templates = [
            "^/users/{id}",
            "/users/{id}$",
            "/(users|accounts)/{id}",
            r"/v1\.0/users/{id}",
            r"/users/\d",
            "(?i)/users/{id}",
            "/users/.*",
            "/a.+/{id}",
            "/[abc]*",
            "/[abc]+",
            "/(a)*",
            "/(a)+",
            "/users/{id}/?",
            "/item[s]?",
            "/user(s)?",
            "/api/v[0-9]/{id}",
            "/v[7-9]/{id}",
            "/[a-z]/{id}",
            "/[a-f]/{id}",
            "/[A-Z]/{id}",
            "/[A-F]/{id}",
        ];
        let mut failures: Vec<String> = templates
            .into_iter()
            .filter(|template| !rest_path(template).is_err_and(|error| error.contains("not a regular expression")))
            .map(str::to_owned)
            .collect();
        // Positive, negated and allow-list rules alike.
        for (negation, action) in [("", "deny"), ("!", "deny"), ("", "allow")] {
            let rule = format!("SecRule REQUEST_URI \"{negation}@restpath ^/users/{{id}}\" \"id:1,{action}\"");
            if Parser::new().from_string(&rule).is_ok() {
                failures.push(rule);
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    #[test]
    fn a_refused_template_fails_the_whole_load_by_default() {
        let mut parser = Parser::new();
        let result = parser.from_string(
            "SecRule REQUEST_URI \"!@restpath ^/users/{id}\" \"id:1,phase:1,deny\"\nSecAction \"id:2,pass\"",
        );

        assert!(result.is_err_and(|error| error.message.contains("not a regular expression")));
        assert!(parser.skipped().is_empty());
        assert_eq!(parser.rule_count(), 0);
    }

    #[test]
    fn skipping_failed_directives_skips_a_refused_template() -> Result<(), Box<dyn Error>> {
        // Each rule would deny its request if the template loaded as literal text.
        for (operator, uri) in [
            ("!@restpath ^/users/{id}", "/users/5"),
            ("@restpath /q?x=a|b", "/q?x=a|b"),
        ] {
            let mut parser = Parser::new();
            parser.skip_failed_directives();
            parser.from_string(&format!(
                "SecRuleEngine On\n\
                 SecRule REQUEST_URI \"{operator}\" \"id:1,phase:1,deny\""
            ))?;

            let skipped = parser.skipped();
            assert!(
                matches!(skipped, [error] if error.message.contains("not a regular expression")),
                "{operator}: {skipped:?}"
            );
            assert_eq!(parser.rule_count(), 0, "{operator}");
            let mut tx = parser.compile()?.new_transaction();
            tx.process_uri(uri, "GET", "HTTP/1.1");
            assert!(tx.process_request_headers().is_none(), "{operator}");
        }
        Ok(())
    }

    /// Where a regular expression would not put them, or written as escapes, the same bytes are literal.
    #[test]
    fn a_template_that_is_no_regular_expression_loads_and_reads_its_bytes_literally() -> Result<(), Box<dyn Error>> {
        const DENY: &str = r#"SecAction "id:2,phase:1,deny""#;
        let cases = [
            ("/a.b-c_d~e/{id}", "/a.b-c_d~e/5"),
            ("/users/{id}.json", "/users/5.json"),
            ("/compare/{a}+{b}", "/compare/1+2"),
            ("/a(b)/{id}", "/a(b)/5"),
            ("/odata/Products({id})?$expand=all", "/odata/Products(1)?$expand=all"),
            ("/items?filter[date-from]={day}", "/items?filter[date-from]=1"),
            ("/users/{id}%24", "/users/5$"),
            ("/%5Ea%7Cb%5C/{id}", "/%5Ea%7Cb%5C/5"),
            ("/files/.%2A", "/files/.*"),
            ("/v%5B0-9%5D/{id}", "/v[0-9]/5"),
            ("/users?", "/users?"),
            ("/users/{id}?", "/users/5?"),
            ("/search/?q={q}", "/search/?q=1"),
            ("/v1/[g-z]/{id}", "/v1/[g-z]/5"),
            ("/v1/[abc]/{id}", "/v1/[abc]/5"),
            ("/v1/[a-y]/{id}", "/v1/[a-y]/5"),
            ("/v1/[A-f]/{id}", "/v1/[A-f]/5"),
        ];
        for (template, uri) in cases {
            let rule = |operator: &str, action: &str| {
                format!("SecRule REQUEST_URI \"{operator} {template}\" \"id:1,phase:1,{action}\"")
            };
            for (rules, denies) in [
                (rule("@restpath", "deny"), [true, false]),
                (rule("!@restpath", "deny"), [false, true]),
                (format!("{}\n{DENY}", rule("@restpath", "allow")), [false, true]),
            ] {
                for (uri, denied) in [uri, "/other"].into_iter().zip(denies) {
                    let mut parser = Parser::new();
                    parser.from_string(&format!("SecRuleEngine On\n{rules}"))?;
                    let mut tx = parser.compile()?.new_transaction();
                    tx.process_uri(uri, "GET", "HTTP/1.1");
                    assert_eq!(tx.process_request_headers().is_some(), denied, "{rules} {uri}");
                }
            }
        }
        Ok(())
    }

    /// What refuses the request: `-` for nothing, the id of the rule that denied, `R` after it for a refusal.
    fn verdict(rules: &str, engine: &str, multiphase: bool, uri: &str) -> Result<String, Box<dyn Error>> {
        let mut parser = Parser::new();
        parser.config_mut().multiphase_evaluation = multiphase;
        parser.register_action(
            "host",
            Arc::new(|_| {
                let host: Box<dyn CustomAction> = Box::new(Host);
                Ok(host)
            }),
        )?;
        // A host action that lets nothing through by itself.
        parser.register_action(
            "note",
            Arc::new(|_| {
                let note: Box<dyn CustomAction> = Box::new(Note);
                Ok(note)
            }),
        )?;
        for (name, action_type) in [("runphase", ActionType::Nondisruptive), ("runflow", ActionType::Flow)] {
            parser.register_action(
                name,
                Arc::new(move |_| {
                    let run: Box<dyn CustomAction> = Box::new(RunResponseHeaders(action_type));
                    Ok(run)
                }),
            )?;
        }
        parser.from_string(&format!("SecRuleEngine {engine}\nSecRequestBodyAccess On\n{rules}"))?;
        let mut tx = parser.compile()?.new_transaction();
        tx.process_uri(uri, "POST", "HTTP/1.1");
        tx.add_request_header("content-type", "application/x-www-form-urlencoded");
        tx.add_request_header("X-Original-URL", "/users/1");
        tx.process_request_headers();
        if tx.interruption().is_none() {
            tx.process_request_body(b"p=a");
        }
        tx.process_logging()?;
        let refused = match tx.engine_events().len() {
            0 => "",
            1 => "R",
            _ => "RR",
        };
        let stop = tx.interruption().or_else(|| tx.would_be_interruption());
        Ok(stop.map_or_else(|| "-".to_owned(), |stop| format!("{}{refused}", stop.rule_id)))
    }

    struct Note;

    impl CustomAction for Note {
        fn action_type(&self) -> ActionType {
            ActionType::Nondisruptive
        }

        fn evaluate(&self, _rule: &RuleMetadata, _tx: &mut Transaction) {}
    }

    struct Host;

    impl CustomAction for Host {
        fn action_type(&self) -> ActionType {
            ActionType::Disruptive
        }

        fn evaluate(&self, _rule: &RuleMetadata, tx: &mut Transaction) {
            tx.allow(AllowScope::All);
        }
    }

    /// Rules, and for each target what [`verdict`] gives.
    type Decisions<'a> = (String, &'a [(&'a str, &'a str)]);

    fn check_decisions(cases: &[Decisions<'_>]) -> Result<(), Box<dyn Error>> {
        let mut failures = Vec::new();
        for (rules, targets) in cases {
            for &(uri, want) in *targets {
                for multiphase in [false, true] {
                    let got = verdict(rules, "On", multiphase, uri)?;
                    if got != want {
                        failures.push(format!("{rules}\n  {uri} multiphase {multiphase}: {got}, not {want}"));
                    }
                }
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
        Ok(())
    }

    const ID: &str = r#"SecRule REQUEST_FILENAME "@restpath /users/{id}""#;
    const X: &str = r#"SecRule ARGS_GET:x "@streq a" "id:2,phase:1,deny""#;
    const SCORE: &str = r#"SecRule TX:s "@ge 5" "id:2,phase:1,deny""#;
    /// The operator and the start of the actions of a negated rule whose template has an escaped `/`.
    const NOT_ESCAPED: &str = "\"!@restpath /a%2Fb/{id}\" \"id:1,phase:1";
    const PLAIN: (&str, &str) = ("/users/1?x=a", "2");
    const REFUSED: (&str, &str) = ("/users%2F1?x=a", "1R");

    #[test]
    fn a_rule_that_can_let_a_request_through_is_refused_where_only_the_decoded_path_matches()
    -> Result<(), Box<dyn Error>> {
        const API: &str = r#"SecRule REQUEST_URI "@restpath /api/public/{id}""#;
        const BODY: &str = r#"SecRule ARGS "@contains attack" "id:2,phase:2,deny""#;
        let api: &[_] = &[("/api/public/1?q=attack", "-"), ("/api%2Fpublic%2F1?q=attack", "1R")];
        let mut cases: Vec<Decisions<'_>> = [
            "allow",
            "pass,ctl:ruleEngine=Off",
            "pass,ctl:ruleRemoveById=2",
            "pass,host",
            "host",
        ]
        .iter()
        .map(|actions| (format!("{API} \"id:1,phase:1,{actions}\"\n{BODY}"), api))
        .collect();
        cases.push((format!("{API} \"id:1,phase:2,pass,skip:1\"\n{BODY}"), api));
        let users: &[_] = &[PLAIN, REFUSED, ("/x%2F1?x=a", "-")];
        let allowed: &[_] = &[("/users/1?x=a", "-"), REFUSED, ("/x%2F1?x=a", "2")];
        for (actions, rest) in [
            ("pass,setvar:tx.s=+5,ctl:ruleRemoveById=99", SCORE.to_owned()),
            (
                "pass,setvar:tx.s=+5,skip:1",
                format!("SecAction \"id:3,phase:1,pass\"\n{SCORE}"),
            ),
            (
                "pass,ctl:ruleRemoveTargetById=99;ARGS",
                r#"SecRule ARGS_PATH:id "@streq 1" "id:2,phase:1,deny""#.to_owned(),
            ),
            (
                "allow:phase",
                r#"SecRule ARGS_PATH:id "@streq 1" "id:2,phase:2,deny""#.to_owned(),
            ),
            (
                "pass,ctl:ruleRemoveById=99,chain",
                format!("SecRule ARGS_PATH:id \"@rx .\" \"setvar:tx.s=+5\"\n{SCORE}"),
            ),
            (
                "pass,ctl:ruleRemoveById=3",
                format!("SecAction \"id:3,phase:1,allow\"\n{X}"),
            ),
        ] {
            cases.push((format!("{ID} \"id:1,phase:1,{actions}\"\n{rest}"), users));
        }
        // A flag, set in any way that is not adding to a score.
        for (action, flag) in [
            ("setvar:tx.public=1", "TX:public"),
            ("setvar:tx.public", "TX:public"),
            // Past `i64`, the runtime stores the text.
            ("setvar:tx.public=+9223372036854775808", "TX:public"),
            ("setvar:tx.public=+18446744073709551615", "TX:public"),
            // `+-0` sets the name too, and is not counted as a score.
            ("setvar:tx.public=+-0", "TX:public"),
        ] {
            let rules = format!(
                "{ID} \"id:1,phase:1,pass,{action}\"\n\
                 SecRule {flag} \"@rx .\" \"id:3,phase:1,allow\"\n{X}"
            );
            cases.push((rules, allowed));
        }
        cases.push((
            format!(
                "SecAction \"id:10,phase:1,pass,setvar:tx.block=1\"\n{ID} \"id:1,phase:1,pass,setvar:!tx.block\"\n\
                 SecRule TX:block \"@eq 1\" \"id:3,phase:1,deny\""
            ),
            &[("/users%2F1", "1R"), ("/users/1", "-"), ("/x%2F1", "3")],
        ));
        // A skip past the reset of a flag.
        cases.push((
            format!(
                "SecAction \"id:10,phase:1,pass,setvar:tx.block=1\"\n{ID} \"id:1,phase:1,pass,skip:1\"\n\
                 SecAction \"id:4,phase:1,pass,setvar:tx.block=0\"\nSecRule TX:block \"@eq 1\" \"id:3,phase:1,deny\""
            ),
            &[("/users%2F1", "1R"), ("/users/1", "3"), ("/x%2F1", "-")],
        ));
        // What makes a rule decide may come from elsewhere.
        for rules in [
            format!("{ID} \"id:1,phase:1,pass\"\nSecRuleUpdateActionById 1 \"allow\"\n{X}"),
            format!("SecDefaultAction \"phase:1,allow\"\n{ID} \"id:1,phase:1,block\"\n{X}"),
            format!("SecRule REQUEST_URI|REQUEST_FILENAME \"@restpath /users/{{id}}\" \"id:1,phase:1,allow\"\n{X}"),
            format!("{ID} \"id:1,phase:1,allow,multiMatch,t:lowercase,t:normalizePath\"\n{X}"),
        ] {
            cases.push((rules, allowed));
        }
        check_decisions(&cases)
    }

    #[test]
    fn every_link_of_a_chain_that_lets_through_reads_the_path_as_sent() -> Result<(), Box<dyn Error>> {
        let post =
            |first: &str| format!("SecRule REQUEST_METHOD \"@streq POST\" \"id:1,phase:1,{first},chain\"\n{ID}\n{X}");
        check_decisions(&[
            (post("allow"), &[("/users%2F1?x=a", "1R"), ("/x%2F1?x=a", "2")]),
            (
                format!(
                    "{ID} \"id:1,phase:1,pass,chain\"\nSecRule REQUEST_METHOD \"@streq POST\" \"ctl:ruleEngine=Off\"\n{X}"
                ),
                &[("/users%2F1?x=a", "1R"), ("/x%2F1?x=a", "2")],
            ),
            // Refused at the link, before the links after it are read.
            (
                format!(
                    "{ID} \"id:1,phase:1,pass,setvar:tx.a=1,chain\"\nSecRule ARGS_PATH:id \"@streq admin\"\n\
                     SecRule TX:a \"@eq 1\" \"id:2,phase:1,deny\""
                ),
                &[("/users/admin", "2"), ("/users%2Fadmin", "1R")],
            ),
            (
                format!("{ID} \"id:1,phase:1,deny,ctl:ruleRemoveById=99,chain\"\nSecRule ARGS_PATH:id \"@streq 1\""),
                &[("/users/1", "1"), ("/users%2F1", "1R"), ("/x%2F1", "-")],
            ),
        ])
    }

    #[test]
    fn a_rule_that_can_let_a_request_through_reads_a_template_as_go_does() -> Result<(), Box<dyn Error>> {
        const NOT_ID: &str = r#"SecRule REQUEST_FILENAME "!@restpath /users/{id}""#;
        check_decisions(&[
            // The end of the template is open again.
            (
                format!("{NOT_ID} \"id:1,phase:1,allow\"\n{X}"),
                &[PLAIN, ("/users/1/y?x=a", "2")],
            ),
            (
                format!("{NOT_ID} \"id:1,phase:1,pass,skipAfter:E\"\n{X}\nSecMarker E"),
                &[PLAIN, ("/users/1/y?x=a", "2")],
            ),
            (
                format!("{NOT_ID} \"id:1,phase:1,pass,setvar:tx.x=1\"\nSecRule TX:x \"@eq 1\" \"id:2,phase:1,deny\""),
                &[("/users/1", "-"), ("/users/1/y", "1R"), ("/other", "2")],
            ),
            (
                format!("SecRule REQUEST_FILENAME \"!@restpath /users/{{id}}/profile\" \"id:1,phase:1,allow\"\n{X}"),
                &[("/users/1/profile?x=a", "2"), ("/users/a%2Fb/profile?x=a", "1R")],
            ),
            // `!@restpath` is refused where it fires as sent too and the decoded path matches.
            (
                format!("SecRule REQUEST_FILENAME \"!@restpath /admin/{{x}}\" \"id:1,phase:1,allow\"\n{X}"),
                &[
                    ("/admin%2Fusers?x=a", "1R"),
                    ("/other%2Fusers?x=a", "-"),
                    ("/admin/users?x=a", "2"),
                ],
            ),
            // In a deny chain, what a link before the last sets stays when a later one fails.
            // Here that is only a flag, so where our strict end and Go's open one disagree the request is refused.
            (
                "SecRule REQUEST_FILENAME \"!@restpath /users/{id}\" \"id:1,phase:1,deny,chain\"\n\
                 SecRule REQUEST_METHOD \"@streq POST\" \"setvar:tx.x=1\""
                    .to_owned(),
                &[("/users/1", "-"), ("/users/1/y", "1")],
            ),
            (
                "SecRule REQUEST_FILENAME \"!@restpath /users/{id}\" \"id:1,phase:1,deny,setvar:tx.x=1,chain\"\n\
                 SecRule REQUEST_METHOD \"@streq POST\""
                    .to_owned(),
                &[("/users/1/y", "1R"), ("/users/1", "-")],
            ),
            // Go matches a template with `%2F` as sent only, ours also the plain path.
            (
                format!("SecRule REQUEST_URI \"@restpath /projects/group%2F{{name}}\" \"id:1,phase:1,allow\"\n{X}"),
                &[
                    ("/projects/group%2Fname?x=a", "-"),
                    ("/projects/group/name?x=a", "1R"),
                    ("/projects%2Fgroup%2Fname?x=a", "1R"),
                ],
            ),
            (
                format!("SecRule REQUEST_URI \"@restpath /projects/{{id}}\" \"id:1,phase:1,allow\"\n{X}"),
                &[
                    ("/projects/group%2Fname?x=a", "-"),
                    ("/projects%2Fgroup%2Fname?x=a", "1R"),
                ],
            ),
            (
                format!("SecRule REQUEST_URI \"@restpath /projects/{{g}}/{{n}}\" \"id:1,phase:1,allow\"\n{X}"),
                &[("/projects/group/name?x=a", "-"), ("/projects/group%2Fname?x=a", "1R")],
            ),
            // A target that matches as sent lifts no refusal of another, also where the rule fires anyway.
            (
                format!(
                    "SecRule REQUEST_HEADERS:X-Original-URL|REQUEST_URI \"@restpath /users/{{id}}\" \"id:1,phase:1,allow\"\n{X}"
                ),
                &[("/users%2F1?x=a", "1R")],
            ),
            (
                format!(
                    "SecRule REQUEST_HEADERS:X-Original-URL|REQUEST_FILENAME \"!@restpath /admin/{{x}}\" \
                     \"id:1,phase:1,allow\"\n{X}"
                ),
                &[("/admin%2Fusers?x=a", "1R")],
            ),
            // A rule that only denies lets nothing through: `!@restpath` still needs the end.
            (
                "SecRule REQUEST_FILENAME \"!@restpath /users/{id}\" \"id:1,phase:1,deny,setvar:tx.x=1\"".to_owned(),
                &[("/users/1", "-"), ("/users/1/y", "1")],
            ),
            // Nor does a score or an audit setting make a rule decide.
            (
                format!("{ID} \"id:1,phase:1,pass,setvar:tx.s=+5,ctl:auditEngine=Off,ctl:auditLogParts=+E\"\n{SCORE}"),
                &[("/users%2F1", "2")],
            ),
            // The largest `i64` is still added to a score.
            (
                format!("{ID} \"id:1,phase:1,pass,setvar:tx.s=+9223372036854775807\"\n{SCORE}"),
                &[("/users%2F1", "2")],
            ),
            // A removed rule refuses nothing.
            (
                format!("SecAction \"id:3,phase:1,pass,ctl:ruleRemoveById=1\"\n{ID} \"id:1,phase:1,allow\"\n{X}"),
                &[("/users%2F1?x=a", "2")],
            ),
        ])
    }

    /// The head reads what an earlier rule captured, by a target or its operator.
    #[test]
    fn a_head_that_reads_path_arguments_is_refused_where_the_readings_capture_differently() -> Result<(), Box<dyn Error>>
    {
        // Rule 9 captures `/users/admin%2Fx` both ways, so with `x=a` there are 3 arguments of 16 bytes in all. The
        // plain path gives 2 of 8 bytes: there the rows that test for 16 or 3 miss, and rule 2 denies.
        let allowed: &[(&str, &str)] = &[("/users/admin?x=a", "-"), ("/users/admin%2Fx?x=a", "1R")];
        let denied: &[(&str, &str)] = &[("/users/admin?x=a", "2"), ("/users/admin%2Fx?x=a", "1R")];
        let cases: Vec<Decisions<'_>> = [
            ("TX:c \"@streq %{ARGS_COMBINED_SIZE}\"", "", denied),
            ("ARGS_COMBINED_SIZE \"@eq 16\"", "", denied),
            ("&ARGS \"@eq 3\"", "", denied),
            ("ARGS_PATH:a \"@streq admin\"", "", allowed),
            ("ARGS:a \"@streq admin\"", "", allowed),
            ("RULE:msg \"@streq 16\"", ",msg:'%{ARGS_COMBINED_SIZE}'", denied),
        ]
        .into_iter()
        .map(|(head, actions, decisions)| {
            let rules = format!(
                "SecRule REQUEST_URI \"@restpath /users/{{a}}\" \"id:9,phase:1,pass\"\n\
                 SecAction \"id:8,phase:1,pass,setvar:tx.c=16\"\n\
                 SecRule {head} \"id:1,phase:1,allow{actions},chain\"\n\
                 SecRule REQUEST_URI \"@restpath /users/{{a}}\"\n{X}"
            );
            (rules, decisions)
        })
        .collect();
        check_decisions(&cases)
    }

    /// Neither a decoded value nor its absence may decide what a chain does.
    #[test]
    fn a_chain_that_reads_path_arguments_is_refused_where_the_readings_capture_differently()
    -> Result<(), Box<dyn Error>> {
        let chain = |first: &str, link: &str, rest: &str| {
            format!("SecRule REQUEST_URI \"@restpath /users/{{a}}\" \"id:1,{first},chain\"\nSecRule {link}\n{rest}")
        };
        let targets: &[(&str, &str)] = &[("/users/admin?x=a", "-"), ("/users/admin%2Fx?x=a", "1R")];
        let mut cases: Vec<Decisions<'_>> = [
            "ARGS_PATH:a \"@streq admin\"",
            "ARGS:a \"@streq admin\"",
            "&ARGS_PATH:a \"@eq 1\"",
            "&ARGS \"@ge 1\"",
            "ARGS_NAMES \"@streq a\"",
        ]
        .iter()
        .map(|link| (chain("phase:1,allow", link, X), targets))
        .collect();
        // An escape both readings decode alike changes nothing.
        cases.push((
            chain("phase:1,allow", "ARGS_PATH:a \"@streq a b\"", X),
            &[("/users/a%20b?x=a", "-"), ("/users/a%20c?x=a", "2")],
        ));
        // A flag set by the link: the decoded value would raise it for a later rule.
        cases.push((
            chain(
                "phase:1,pass",
                "ARGS_PATH:a \"@streq evil\" \"setvar:tx.block=1\"",
                "SecRule TX:block \"@eq 1\" \"id:2,phase:2,deny\"",
            ),
            &[
                ("/users/evil", "2"),
                ("/users/evil%2Fprofile", "1R"),
                ("/users/good", "-"),
            ],
        ));
        cases.push((
            chain("phase:1,allow", "ARGS_COMBINED_SIZE \"@gt 100\"", X),
            &[("/users/admin?x=a", "2"), ("/users/admin%2Fx?x=a", "1R")],
        ));
        // A macro reads them too, in any case: in a later link's operator, or in any link's actions.
        for (first, link) in [
            ("phase:1,allow", "REQUEST_METHOD \"!@streq %{ARGS_COMBINED_SIZE}\""),
            (
                "phase:1,allow",
                "REQUEST_METHOD \"@streq POST\" \"setvar:tx.f=%{args_path.a}\"",
            ),
            (
                "phase:1,allow",
                "REQUEST_METHOD \"@streq POST\" \"setvar:tx.f=%{Args_Names}\"",
            ),
            ("phase:1,allow,setvar:tx.%{ARGS.a}=1", "REQUEST_METHOD \"@streq POST\""),
            // `msg` and `logdata` name them, and `RULE` reads them back.
            (
                "phase:1,allow",
                "REQUEST_METHOD \"!@streq %{RULE.msg}\" \"msg:'%{ARGS_COMBINED_SIZE}'\"",
            ),
            (
                "phase:1,allow,logdata:'%{args.a}'",
                "REQUEST_METHOD \"!@streq %{rule.LogData}\"",
            ),
            ("phase:1,allow", "RULE:msg \"!@streq x\" \"msg:'%{ARGS_PATH.a}'\""),
            (
                "phase:1,allow",
                "REQUEST_METHOD \"@streq POST\" \"msg:'%{ARGS_PATH.a}',setvar:tx.f=%{RULE.msg}\"",
            ),
            // A text with a broken macro counts as reading them.
            (
                "phase:1,allow",
                "REQUEST_METHOD \"@streq POST\" \"skipAfter:%{=%{ARGS_PATH.a}\"",
            ),
        ] {
            cases.push((chain(first, link, X), targets));
        }
        // An action a default adds is not in the rule's text.
        cases.push((
            format!(
                "SecDefaultAction \"phase:1,allow,setvar:tx.f=%{{ARGS_COMBINED_SIZE}}\"\n\
                 SecRule REQUEST_URI \"@restpath /users/{{a}}\" \"id:1,phase:1,block\"\n{X}"
            ),
            targets,
        ));
        // Without a chain, or with one that reads nothing captured, one `%2F` segment stays usable.
        let allowed: &[(&str, &str)] = &[("/projects/group%2Fname?x=a", "-")];
        let projects = "SecRule REQUEST_FILENAME \"@restpath /projects/{id}\" \"id:1,phase:1,allow";
        cases.push((format!("{projects}\"\n{X}"), allowed));
        cases.push((
            format!("{projects},chain\"\nSecRule REQUEST_METHOD \"@streq POST\"\n{X}"),
            allowed,
        ));
        // So does one that only logs them, or that reads back a `msg` naming none.
        for (first, link) in [
            ("msg:'%{ARGS_COMBINED_SIZE}'", "REQUEST_METHOD \"@streq POST\""),
            (
                "msg:'%{ARGS_COMBINED_SIZE}',logdata:'%{ARGS_PATH.id}'",
                "REQUEST_METHOD \"!@streq %{RULE.id}\"",
            ),
            ("msg:'%{REQUEST_METHOD}'", "REQUEST_METHOD \"@streq %{RULE.msg}\""),
        ] {
            cases.push((format!("{projects},{first},chain\"\nSecRule {link}\n{X}"), allowed));
        }
        check_decisions(&cases)
    }

    /// A host action can turn the engine off on a match, before the `deny` of its rule applies.
    #[test]
    fn a_denying_rule_with_a_host_action_is_refused_where_only_the_decoded_path_matches() -> Result<(), Box<dyn Error>>
    {
        const OFF: &str = r#"SecAction "id:3,phase:3,pass,ctl:ruleEngine=Off""#;
        const OFF_BY_ID: &str = r#"SecRule ARGS_PATH:id "@streq 1" "id:3,phase:3,pass,ctl:ruleEngine=Off""#;
        const LATER: &str = r#"SecRule ARGS_GET:x "@streq a" "id:2,phase:2,deny""#;
        const LINK: &str = r#"SecRule REQUEST_METHOD "@streq POST""#;
        let disarmed: &[_] = &[("/users/1?x=a", "-"), REFUSED, ("/x%2F1?x=a", "2")];
        let denied: &[_] = &[("/users/1?x=a", "1"), ("/users%2F1?x=a", "1"), ("/x%2F1?x=a", "2")];
        let mut cases: Vec<Decisions<'_>> = [
            (format!("{ID} \"id:1,phase:1,deny,runphase\""), disarmed),
            (format!("{ID} \"id:1,phase:1,drop,runphase\""), disarmed),
            (
                format!("{ID} \"id:1,phase:1,redirect:https://example.com/,runphase\""),
                disarmed,
            ),
            (
                format!("{ID} \"id:1,phase:1,deny,chain\"\n{LINK} \"runphase\""),
                disarmed,
            ),
            // On a middle link too.
            (
                format!("{ID} \"id:1,phase:1,deny,chain\"\n{LINK} \"runphase,chain\"\n{LINK}"),
                disarmed,
            ),
            // Whatever its type, before the `deny` applies.
            (format!("{ID} \"id:1,phase:1,runflow,deny\""), disarmed),
            (format!("{ID} \"id:1,phase:2,deny,runphase\""), disarmed),
            (
                format!("{ID} \"id:1,phase:1,deny,runphase,t:lowercase\""),
                &[("/users/1?x=a", "-"), ("/users%2f1?x=a", "1R"), ("/x%2f1?x=a", "2")],
            ),
            (
                "SecRule REQUEST_FILENAME \"@restpath /users%2F{id}\" \"id:1,phase:1,deny,runphase\"".to_owned(),
                &[("/users/1?x=a", "1R"), ("/x/1?x=a", "2")],
            ),
            (
                "SecRule REQUEST_URI \"!@restpath /users/{id}\" \"id:1,phase:1,deny,runphase\"".to_owned(),
                &[
                    PLAIN,
                    REFUSED,
                    ("/users/1/extra?x=a", "1R"),
                    ("/users%2F1/extra?x=a", "1R"),
                ],
            ),
            (
                format!("SecDefaultAction \"phase:1,deny,runphase\"\n{ID} \"id:1,phase:1,block\""),
                disarmed,
            ),
            (
                format!("{ID} \"id:1,phase:1,deny\"\nSecRuleUpdateActionById 1 \"runphase\""),
                disarmed,
            ),
            // Without the host action, as before.
            (format!("{ID} \"id:1,phase:1,deny\""), denied),
            (format!("{ID} \"id:1,phase:1,deny,chain\"\n{LINK}"), denied),
        ]
        .into_iter()
        .map(|(rules, targets)| (format!("{rules}\n{OFF}\n{LATER}"), targets))
        .collect();
        // The phase a host action runs reads the captured path arguments.
        let captured: &[_] = &[
            ("/users/1?x=a", "-"),
            ("/users/1%2Fz?x=a", "1R"),
            ("/users/1%2F..%2Fadmin?x=a", "1R"),
            ("/users/1%3Fz?x=a", "1R"),
        ];
        for rules in [
            format!("{ID} \"id:1,phase:1,deny,runphase\""),
            format!("{ID} \"id:1,phase:1,deny,chain\"\n{LINK} \"runphase\""),
            format!("{ID} \"id:1,phase:1,deny,chain\"\n{LINK} \"runphase,chain\"\n{LINK}"),
        ] {
            cases.push((format!("{rules}\n{OFF_BY_ID}\n{LATER}"), captured));
        }
        // A known limit: an engine turned off before the `@restpath` link is reached leaves nothing to refuse it.
        cases.push((
            format!("{LINK} \"id:1,phase:1,deny,ctl:ruleEngine=Off,chain\"\n{ID}\n{LATER}"),
            &[("/users/1?x=a", "-"), ("/users%2F1?x=a", "-")],
        ));
        check_decisions(&cases)?;
        // With `DetectionOnly` the refusal is only recorded, and the host action still turns the engine off.
        let rules = format!("{ID} \"id:1,phase:1,deny,runphase\"\n{OFF}\n{LATER}");
        for multiphase in [false, true] {
            assert_eq!(verdict(&rules, "DetectionOnly", multiphase, "/users/1?x=a")?, "-");
            assert_eq!(verdict(&rules, "DetectionOnly", multiphase, "/users%2F1?x=a")?, "1R");
        }
        Ok(())
    }

    /// Whatever else a rule does, what it would block without its relaxing action stays blocked.
    #[test]
    fn a_rule_that_can_let_a_request_through_loses_no_block() -> Result<(), Box<dyn Error>> {
        let evil = r#"SecRule ARGS_PATH:id "@streq evil" "id:2,phase:2,deny""#;
        let two = r#"SecRule REQUEST_FILENAME|REQUEST_HEADERS:X-Original-URL "@restpath /users/{id}""#;
        let not_id = r#"SecRule REQUEST_FILENAME "!@restpath /users/{id}""#;
        let reading = |link: &str| {
            format!(
                "SecRule REQUEST_HEADERS:X-Original-URL|REQUEST_FILENAME \"!@restpath /admin/{{id}}\" \
                 \"id:1,phase:1,allow,chain\"\nSecRule {link}\n{X}"
            )
        };
        let longer: &[(&str, &str)] = &[("/admin/evil/x?x=a", "1R")];
        check_decisions(&[
            // The header matches as sent, the path only decoded.
            (
                format!("{two} \"id:1,phase:1,pass,skip:1\"\nSecAction \"id:4,phase:1,pass\"\n{evil}"),
                &[("/users%2Fevil", "1R")],
            ),
            (
                format!("{two} \"id:1,phase:1,pass,setvar:tx.f=1\"\n{evil}"),
                &[("/users%2Fevil", "1R")],
            ),
            // Only our reading takes `%3F` as part of a segment.
            (
                "SecRule REQUEST_URI \"@restpath /users/{id}/profile\" \"id:1,phase:1,pass,setvar:tx.f=1\"\n\
                 SecRule TX:f \"@eq 1\" \"id:2,phase:2,deny\""
                    .to_owned(),
                &[("/users%2F1%3Fx/profile", "1R"), ("/users/1/profile", "2")],
            ),
            // A `ctl` that adds inspection keeps our reading.
            (
                format!(
                    "{not_id} \"id:1,phase:1,pass,ctl:requestBodyProcessor=JSON\"\n\
                     SecRule REQBODY_ERROR \"@eq 1\" \"id:2,phase:2,deny\""
                ),
                &[("/users/1", "-"), ("/users/1/x", "2")],
            ),
            // A rule that denies never takes Go's open end.
            (
                format!(
                    "{not_id} \"id:1,phase:1,deny,ctl:ruleRemoveById=99,chain\"\nSecRule REQUEST_METHOD \"@streq POST\""
                ),
                &[("/users/1", "-"), ("/users/1/x", "1R")],
            ),
            // An escape in the query is none of a template without one.
            (
                format!("SecRule REQUEST_URI \"!@restpath /users%2F{{id}}\" \"id:1,phase:1,allow\"\n{X}"),
                &[("/users/1?x=a&y=%2F", "-")],
            ),
            // The values that matched reach later rules, whatever else did.
            (
                "SecRule REQUEST_HEADERS:X-Original-URL|REQUEST_FILENAME \"@restpath /users/{id}\" \
                 \"id:1,phase:1,pass,ctl:ruleRemoveById=99\"\nSecRule MATCHED_VAR \"@contains evil\" \"id:2,phase:1,deny\""
                    .to_owned(),
                &[("/users%2Fevil", "1R")],
            ),
            (
                format!(
                    "SecRule REQUEST_HEADERS:X-Original-URL|REQUEST_FILENAME \"@restpath /users/{{id}}\" \
                     \"id:1,phase:1,allow,chain\"\nSecRule MATCHED_VAR \"!@contains evil\"\n{X}"
                ),
                &[("/users%2Fevil?x=a", "1R")],
            ),
            // A severity is a score: the strict end of `!@restpath` holds.
            (
                format!(
                    "{not_id} \"id:1,phase:1,pass,severity:CRITICAL,ctl:ruleRemoveById=99\"\n\
                     SecRule HIGHEST_SEVERITY \"@le 2\" \"id:2,phase:2,deny\""
                ),
                &[("/users/1", "-"), ("/users/1/x", "1R")],
            ),
            // A template that holds an escape, read by Go as written and by ours decoded.
            (
                format!("SecRule REQUEST_URI \"@restpath /a%2Fb/{{id}}\" \"id:1,phase:1,allow,t:jsDecode\"\n{X}"),
                &[("/a\\x252Fb/1?x=a", "1R")],
            ),
            (
                format!(
                    "SecRule REQUEST_URI \"@restpath /a%3Fb/{{id}}\" \"id:1,phase:1,pass,skip:1\"\n\
                     SecAction \"id:3,phase:1,allow\"\n{X}"
                ),
                &[("/a?b/1&x=a", "1R")],
            ),
            (
                format!(
                    "SecRule REQUEST_URI \"@restpath /users%2F{{id}}\" \"id:1,phase:1,pass,skip:1\"\n\
                     SecAction \"id:3,phase:1,allow\"\n{X}"
                ),
                &[("/users/1?x=a", "1R")],
            ),
            (
                format!(
                    "SecRule REQUEST_FILENAME \"!@restpath /a%2Fb/{{id}}\" \
                     \"id:1,phase:1,allow,setvar:tx.f=1,t:normalizePath\"\n{X}"
                ),
                &[("/x/../a/b/1?x=a", "1R")],
            ),
            // With a template that holds an escape, Go may match more than our reading does.
            (
                format!("SecRule REQUEST_FILENAME \"!@restpath /users%2F{{id}}\" \"id:1,phase:1,allow,t:normalizePath\"\n{X}"),
                &[("/users/x/../1?x=a", "1R")],
            ),
            // A chain that reads what matched, as a variable or by a macro, sees what Go's reading leaves out.
            (reading("&MATCHED_VARS \"@eq 1\""), longer),
            (reading("MATCHED_VAR \"!@contains evil\""), longer),
            (reading("REQUEST_HEADERS:X-Original-URL \"@streq %{matched_var}\""), longer),
        ])
    }

    #[test]
    fn a_transformed_value_that_the_path_as_sent_does_not_give_is_refused() -> Result<(), Box<dyn Error>> {
        let allow = |transformations: &str| format!("{ID} \"id:1,phase:1,allow,{transformations}\"\n{X}");
        // A transformation can make an escape of a plain URL, which only the reading as written then matches.
        let deny = r#"SecAction "id:2,phase:1,deny""#;
        let encoded = |template: &str, actions: &str| {
            format!(
                "SecRule REQUEST_URI \"@restpath {template}\" \"id:1,phase:1,{actions},t:urlEncode,t:uppercase\"\n{deny}"
            )
        };
        let chained = format!(
            "SecRule REQUEST_URI \"@restpath %2FABC\" \"id:1,phase:1,allow,t:urlEncode,t:uppercase,chain\"\n\
             SecRule REQUEST_METHOD \"@streq POST\"\n{deny}"
        );
        check_decisions(&[
            (encoded("%2FABC", "allow"), &[("/ABC", "1R")]),
            (encoded("{x}%2F{y}", "pass,skip:1"), &[("/ABC/def", "1R")]),
            (encoded("{x}%3F{y}", "pass,ctl:ruleRemoveById=2"), &[("/ABC?x", "1R")]),
            (encoded("%2FABC", "pass,ctl:ruleEngine=Off"), &[("/ABC", "1R")]),
            (chained, &[("/ABC", "1R")]),
            (
                allow("t:normalizePath"),
                &[
                    ("/./users/1?x=a", "-"),
                    ("/./users%2F1?x=a", "1R"),
                    ("/x/../users/1?x=a", "-"),
                    ("/a%252F..%252Fusers/1?x=a", "2"),
                    ("/a%2F%2e%2e%2Fusers/1?x=a", "1R"),
                    ("/x/..%5C..%2Fusers/1?x=a", "2"),
                ],
            ),
            (allow("t:lowercase"), &[("/USERS/1?x=a", "-"), ("/USERS%2F1?x=a", "1R")]),
            // A transformation that decodes does not reach the separators of the path as sent, however they are
            // nested.
            (
                allow("t:urlDecodeUni"),
                &[
                    ("/users%2F1?x=a", "1R"),
                    ("/users%2F1%2541?x=a", "1R"),
                    ("/users%%32%46x%2541?x=a", "1R"),
                    ("/users%u002F1?x=a", "1R"),
                    ("/users/1%2541?x=a", "-"),
                ],
            ),
            (
                format!(
                    "SecRule REQUEST_FILENAME \"!@restpath /api/users/{{id}}\" \"id:1,phase:1,allow,t:normalizePath\"\n{X}"
                ),
                &[("/api/users/1?x=a", "2"), ("/api/users/1%2F..?x=a", "1R")],
            ),
            // A rule that only denies reads a changed value as written too, and is not refused.
            (
                "SecRule REQUEST_FILENAME \"!@restpath /a%2Fb/{id}\" \"id:1,phase:1,deny,t:normalizePath\"".to_owned(),
                &[("/x/../a/b/1", "1"), ("/a%2Fb/1", "-"), ("/a%2Fc/1", "1")],
            ),
        ])
    }

    /// A `!@restpath` that ends a rule that only denies also reads a changed path as written, as Go does.
    #[test]
    fn a_negated_rule_that_only_denies_reads_a_changed_path_as_written_too() -> Result<(), Box<dyn Error>> {
        let denied: &[(&str, &str)] = &[
            ("/a%2Fb/1", "-"),
            ("/a%2Fb/1?q=1", "-"),
            ("/x/../a/b/1", "1"),
            ("/./a/b/1", "1"),
            ("//a%2Fb/1", "1"),
            ("/x/../a%2Fb/1", "1"),
            ("/x/../a/b/1?q=1", "1"),
            ("/other", "1"),
        ];
        let mut cases = Vec::new();
        for variable in ["REQUEST_URI", "REQUEST_FILENAME"] {
            for transformations in [
                "t:normalizePath",
                "t:normalizePathWin",
                "t:urlDecodeUni,t:normalizePath",
                "t:lowercase,t:normalizePath",
                "multiMatch,t:normalizePath",
            ] {
                cases.push((
                    format!("SecRule {variable} {NOT_ESCAPED},deny,{transformations}\""),
                    denied,
                ));
            }
            // A later `multiMatch` step and a changed value with no escape of its own.
            for transformations in ["multiMatch,t:urlDecodeUni", "t:urlDecodeUni"] {
                cases.push((
                    format!("SecRule {variable} {NOT_ESCAPED},deny,{transformations}\""),
                    &[("/a%2Fb/1", "-"), ("/a%2Fb/1+2", "1")],
                ));
            }
        }
        // A `deny` from `SecDefaultAction` counts, and an update that keeps it changes nothing.
        cases.push((
            format!("SecDefaultAction \"phase:1,deny,log\"\nSecRule REQUEST_URI {NOT_ESCAPED},t:normalizePath\""),
            &[("/x/../a/b/1", "1"), ("/a%2Fb/1", "-")],
        ));
        cases.push((
            format!("SecRule REQUEST_URI {NOT_ESCAPED},deny,t:normalizePath\"\nSecRuleUpdateActionById 1 \"nolog\""),
            &[("/x/../a/b/1", "1")],
        ));
        // Later rules read the path arguments of the decoded path.
        for reader in [
            "ARGS_PATH:id \"@streq 1\"",
            "ARGS:id \"@streq 1\"",
            "ARGS_NAMES \"@streq id\"",
            "ARGS_COMBINED_SIZE \"@ge 3\"",
        ] {
            cases.push((
                format!(
                    "SecRule REQUEST_URI {NOT_ESCAPED},pass,t:normalizePath\"\nSecRule {reader} \"id:2,phase:1,deny\""
                ),
                &[("/x/../a/b/1", "2"), ("/a%2Fb/1", "2")],
            ));
        }
        // The negated rule as the last link of a chain.
        cases.push((
            "SecRule REQUEST_METHOD \"@streq POST\" \"id:1,phase:1,deny,chain\"\n\
             SecRule REQUEST_URI \"!@restpath /a%2Fb/{id}\" \"t:normalizePath\""
                .to_owned(),
            &[("/x/../a/b/1", "1"), ("/a%2Fb/1", "-")],
        ));
        // Whatever else the match does, the request ends with it.
        for actions in [
            "deny,severity:CRITICAL",
            "deny,setvar:tx.n=+1",
            "deny,setvar:tx.x=0",
            "deny,skip:1",
        ] {
            cases.push((
                format!("SecRule REQUEST_URI {NOT_ESCAPED},{actions},t:normalizePath\""),
                &[("/x/../a/b/1", "1"), ("/a%2Fb/1", "-")],
            ));
        }
        // A later rule reads the path arguments of a reading that is not the first, as before.
        cases.push((
            format!(
                "SecRule REQUEST_URI {NOT_ESCAPED},pass,t:cmdLine\"\n\
                 SecRule ARGS_PATH:id \"@contains `\" \"id:2,phase:1,deny\""
            ),
            &[("/a/b/1%60", "2")],
        ));
        check_decisions(&cases)
    }

    /// A value that our transformations change and Go Coraza's may not, as `t:cmdLine` drops the backtick Go keeps, is
    /// read as Go gives it.
    #[test]
    fn a_negated_rule_reads_a_changed_path_as_go_transforms_it() -> Result<(), Box<dyn Error>> {
        let mut cases: Vec<Decisions<'_>> = Vec::new();
        for variable in ["REQUEST_URI", "REQUEST_FILENAME"] {
            let head = format!("SecRule {variable} {NOT_ESCAPED},deny");
            cases.push((
                format!("{head},t:cmdLine\""),
                &[("/a%2Fb/1%60", "-"), ("/a%2Fb/1%5C", "1")],
            ));
            cases.push((
                format!("{head},t:utf8toUnicode\""),
                &[("/a%2Fb/%e9", "-"), ("/a%2Fb/%c3%a9", "1")],
            ));
            for transformations in ["t:cmdLine", "t:utf8toUnicode"] {
                cases.push((
                    format!("{head},multiMatch,{transformations}\""),
                    &[("/a%2Fb/1%60", "-"), ("/a%2Fb/%e9", "-")],
                ));
            }
            // Go misses a step that its last one takes back.
            cases.push((
                format!("SecRule {variable} \"!@restpath /1%2F2/{{id}}\" \"id:1,phase:1,deny,multiMatch,t:uppercase,t:lowercase\""),
                &[("/1%2F2/x", "1")],
            ));
            // Without `multiMatch` Go reads no step on the way.
            cases.push((
                format!("SecRule {variable} \"!@restpath /a%25{{id}}\" \"id:1,phase:1,deny,t:uppercase,t:lowercase,t:removeWhitespace\""),
                &[("/a%2525x%20y", "-")],
            ));
        }
        check_decisions(&cases)
    }

    /// A `!@restpath` keeps its answer in a rule that does not deny, and in every link of a chain but its last.
    #[test]
    fn a_negated_rule_whose_match_does_not_end_the_request_keeps_its_answer() -> Result<(), Box<dyn Error>> {
        let rule = |actions: &str| format!("SecRule REQUEST_URI {NOT_ESCAPED},{actions},t:normalizePath");
        let traversal: &[(&str, &str)] = &[("/x/../a/b/1?x=a", "2")];
        let cases: Vec<Decisions<'_>> = vec![
            (
                format!("{}\"\n{SCORE}", rule("pass,setvar:tx.s=+5")),
                &[("/x/../a/b/1", "-")],
            ),
            (
                format!(
                    "{}\"\nSecRule ARGS_POST \"@streq a\" \"id:2,phase:2,deny\"",
                    rule("pass,ctl:requestBodyProcessor=JSON")
                ),
                traversal,
            ),
            (
                format!(
                    "{}\"\nSecRule &TX:s \"@eq 0\" \"id:2,phase:2,deny\"",
                    rule("pass,setvar:tx.s=+1")
                ),
                traversal,
            ),
            (
                format!(
                    "{},chain\"\nSecRule REQUEST_METHOD \"@streq GET\"\n\
                     SecRule &TX:n \"@eq 0\" \"id:2,phase:2,deny\"",
                    rule("deny,setvar:tx.n=+1")
                ),
                traversal,
            ),
            // A chain that fails after a link would leave what the link matched in `MATCHED_VAR`.
            (
                format!(
                    "SecRule ARGS_GET:x \"@streq a\" \"id:3,phase:1,pass\"\n{},chain\"\n\
                     SecRule REQUEST_METHOD \"@streq GET\"\nSecRule MATCHED_VAR \"@streq a\" \"id:2,phase:1,deny\"",
                    rule("deny").replace("id:1", "id:4")
                ),
                traversal,
            ),
            // A link between the head and the last keeps its answer too.
            (
                "SecRule REQUEST_METHOD \"@streq POST\" \"id:1,phase:1,deny,chain\"\n\
                 SecRule REQUEST_URI \"!@restpath /a%2Fb/{id}\" \"t:normalizePath,chain\"\n\
                 SecRule REQUEST_METHOD \"@streq POST\""
                    .to_owned(),
                &[("/x/../a/b/1", "-")],
            ),
            // A rule that does not deny leaves `MATCHED_VAR`.
            (
                format!(
                    "SecRule ARGS_GET:x \"@streq a\" \"id:3,phase:1,pass\"\n{}\"\n\
                     SecRule MATCHED_VAR \"@streq a\" \"id:2,phase:1,deny\"",
                    rule("pass").replace("id:1", "id:4")
                ),
                traversal,
            ),
            (
                format!("SecRuleEngine DetectionOnly\n{}\"", rule("deny")),
                &[("/x/../a/b/1", "-")],
            ),
            // A phase 5 match ends nothing.
            (
                format!("{}\"", rule("deny").replace("phase:1", "phase:5")),
                &[("/x/../a/b/1", "-"), ("/other", "1")],
            ),
            // An update that replaces the `deny`.
            (
                format!("{}\"\nSecRuleUpdateActionById 1 \"pass\"", rule("deny")),
                &[("/x/../a/b/1", "-")],
            ),
        ];
        check_decisions(&cases)
    }

    /// Go Coraza is asked only about a path of `REQUEST_URI` or `REQUEST_FILENAME` that a transformation changed, and
    /// for a template with an escape.
    #[test]
    fn only_a_changed_path_of_an_escaped_template_is_asked_about() -> Result<(), Box<dyn Error>> {
        const ESCAPED: &str = "/a%2Fb/{id}";
        let cases = [
            (ESCAPED, RequestURI, "/a/b/1", true),
            (ESCAPED, RequestFilename, "/a/b/1", true),
            // As sent, or that lowercased.
            (ESCAPED, RequestURI, "/x/../A/b/1", false),
            (ESCAPED, RequestFilename, "/x/../a/b/1", false),
            (ESCAPED, RequestURIRaw, "/a/b/1", false),
            (ESCAPED, Args, "/a/b/1", false),
            ("/a/b/{id}", RequestURI, "/a/b/1", false),
        ];
        let mut tx = Transaction::new("restpath");
        tx.process_uri("/x/../A/b/1", "GET", "HTTP/1.1");
        for (template, variable, value, want) in cases {
            let got = rest_path(template)?.changed_path(&tx, variable, value.as_bytes());
            assert_eq!(got, want, "{template} {variable:?} {value}");
        }
        Ok(())
    }

    /// Rules that let through, values read as sent and templates without an escape keep their answers.
    #[test]
    fn only_a_changed_value_of_a_negated_rule_is_read_as_written() -> Result<(), Box<dyn Error>> {
        const LATER: &str = r#"SecRule ARGS_GET:x "@streq a" "id:2,phase:2,deny""#;
        let mut cases: Vec<Decisions<'_>> = Vec::new();
        // A rule that can let a request through keeps its answer: refused where the readings disagree.
        for actions in [
            "allow",
            "pass,skip:1",
            "pass,ctl:ruleEngine=Off",
            "deny,ctl:ruleEngine=Off",
            "allow,multiMatch,t:lowercase",
        ] {
            cases.push((
                format!(
                    "SecRule REQUEST_URI {NOT_ESCAPED},{actions},t:normalizePath\"\nSecRule ARGS_GET:x \"@streq a\" \
                     \"id:2,phase:1,deny\""
                ),
                &[("/a%2Fb/1?x=a", "2"), ("/x/../a/b/1?x=a", "1R"), ("/other?x=a", "-")],
            ));
        }
        // What a link before the last assigns stays when a later one fails, so such a chain can let a request through.
        cases.push((
            format!(
                "SecRule REQUEST_URI {NOT_ESCAPED},deny,setvar:tx.x=0,t:normalizePath,chain\"\n\
                 SecRule REQUEST_METHOD \"@streq POST\""
            ),
            &[("/a%2Fb/1", "-"), ("/x/../a/b/1", "1R")],
        ));
        // In `DetectionOnly` the refusal is only recorded: the rule must still answer as before, or its `skip` would
        // hide the rule that switches the engine on.
        cases.push((
            format!(
                "SecRuleEngine DetectionOnly\nSecRule REQUEST_URI {NOT_ESCAPED},pass,skip:1,t:normalizePath\"\n\
                 SecAction \"id:7,phase:1,pass,ctl:ruleEngine=On\"\n{LATER}"
            ),
            &[("/x/../a/b/1?x=a", "2R")],
        ));
        // `t:lowercase` alone ties a value to the target, and a raw URI is read as sent: neither is read as written.
        cases.push((
            format!("SecRule REQUEST_URI {NOT_ESCAPED},deny,t:lowercase,t:normalizePath\""),
            &[("/A%2FB/1", "-"), ("/X/../A%2FB/1", "1")],
        ));
        cases.push((
            format!("SecRule REQUEST_URI_RAW {NOT_ESCAPED},deny\""),
            &[("/%61%2Fb/1", "-"), ("/a/b/1", "1")],
        ));
        // Not negated, or without an escape in the template, nothing changes.
        cases.push((
            "SecRule REQUEST_URI \"@restpath /a%2Fb/{id}\" \"id:1,phase:1,deny,t:normalizePath\"".to_owned(),
            &[
                ("/a%2Fb/1", "1"),
                ("/x/../a/b/1", "1"),
                ("/other", "-"),
                ("/x/../other", "-"),
            ],
        ));
        cases.push((
            "SecRule REQUEST_URI \"!@restpath /users/{id}\" \"id:1,phase:1,deny,t:normalizePath\"".to_owned(),
            &[("/users/1", "-"), ("/x/../users/1", "-"), ("/users/1/x", "1")],
        ));
        check_decisions(&cases)
    }

    #[test]
    fn no_transformation_reads_a_separator_that_was_sent_encoded() -> Result<(), Box<dyn Error>> {
        let cases: Vec<Decisions<'_>> = [
            "normalizePath",
            "normalizePathWin",
            "urlDecode",
            "urlDecodeUni",
            "lowercase",
            "removeNulls",
            "replaceNulls",
            "cmdLine",
        ]
        .iter()
        .map(|name| {
            (
                format!("{ID} \"id:1,phase:1,allow,t:urlDecodeUni,t:{name}\"\n{X}"),
                &[("/users%2F1%2541?x=a", "1R"), ("/users/1%2541?x=a", "-")][..],
            )
        })
        .collect();
        check_decisions(&cases)
    }

    #[test]
    fn a_strict_reading_is_kept_where_dropping_it_could_let_a_request_through() -> Result<(), Box<dyn Error>> {
        let atk = r#"SecRule ARGS_GET:x "@streq a" "id:2,phase:2,deny""#;
        let detection = "SecRuleEngine DetectionOnly";
        let score =
            "SecAction \"id:9,phase:1,pass,setvar:tx.crit=5\"\nSecRule REQUEST_FILENAME \"!@restpath /users/{id}\"";
        let admin = r#"SecRule REQUEST_URI "@contains admin" "id:2,phase:1,deny""#;
        check_decisions(&[
            // Switching enforcement on lets nothing through: these read as they would without the `ctl`.
            (
                format!(
                    "{detection}\nSecRule REQUEST_FILENAME \"!@restpath /public/{{x}}\" \
                     \"id:1,phase:1,pass,ctl:ruleEngine=On\"\n{atk}"
                ),
                &[("/public%2F..%2Fadmin?x=a", "2"), ("/admin?x=a", "2")],
            ),
            (
                format!(
                    "{detection}\nSecRule REQUEST_FILENAME \"@restpath /admin/{{x}}\" \
                     \"id:1,phase:1,pass,t:normalizePath,ctl:ruleEngine=on\"\n{atk}"
                ),
                &[("/a%2F..%2Fadmin/x?x=a", "2")],
            ),
            // A macro adds to a score as a number does.
            (
                format!("{score} \"id:1,phase:1,pass,setvar:tx.s=+%{{tx.crit}}\"\n{SCORE}"),
                &[("/users/1", "-"), ("/users/1/admin", "2"), ("/users/1%2Fadmin", "2")],
            ),
            // A flag may mean block or let through, so neither end is safe.
            (
                "SecRule REQUEST_FILENAME \"!@restpath /users/{id}\" \"id:1,phase:1,pass,setvar:tx.block=1\"\n\
                 SecRule TX:block \"@eq 1\" \"id:2,phase:1,deny\""
                    .to_owned(),
                &[("/users/1", "-"), ("/users/1/admin", "1R"), ("/other", "2")],
            ),
            (
                format!(
                    "SecRule REQUEST_FILENAME \"!@restpath /users/{{id}}\" \"id:1,phase:1,pass,setvar:tx.public=1\"\n\
                     SecRule TX:public \"@eq 1\" \"id:3,phase:1,allow\"\n{admin}"
                ),
                &[("/users/1", "-"), ("/users/1/admin", "1R"), ("/other", "-")],
            ),
            // The value splits at the first `=`, as `setvar` does: this writes a flag.
            (
                format!(
                    "{ID} \"id:1,phase:1,pass,setvar:tx.public=yes=+1\"\n\
                     SecRule TX:public \"@streq yes=+1\" \"id:3,phase:1,allow\"\n{X}"
                ),
                &[("/users%2F1?x=a", "1R")],
            ),
        ])
    }

    #[test]
    fn a_negated_rule_that_sets_something_is_refused_where_the_ends_disagree() -> Result<(), Box<dyn Error>> {
        let not_id = r#"SecRule REQUEST_FILENAME "!@restpath /users/{id}""#;
        let flag = r#"SecRule TX:f "@eq 1" "id:2,phase:1,deny""#;
        let mut cases = Vec::new();
        for actions in [
            "setvar:tx.s=+5,note",
            "setvar:tx.s=+5,skip:1",
            "setvar:tx.s=+5,ctl:ruleRemoveById=99",
        ] {
            cases.push((
                format!("{not_id} \"id:1,phase:1,pass,{actions}\"\nSecAction \"id:4,phase:1,pass\"\n{SCORE}"),
                &[("/users/1", "-"), ("/users/1/x", "1R"), ("/other", "2")][..],
            ));
        }
        for actions in [
            "note",
            "setvar:tx.f=1,note",
            "setvar:tx.f=1,skip:1",
            "setvar:tx.f=1,ctl:ruleRemoveById=99",
        ] {
            cases.push((
                format!("{not_id} \"id:1,phase:1,pass,{actions}\"\nSecAction \"id:4,phase:1,pass\"\n{flag}"),
                &[("/users/1", "-"), ("/users/1/x", "1R")][..],
            ));
        }
        check_decisions(&cases)
    }

    #[test]
    fn the_rules_after_one_that_lets_through_read_the_path_arguments_of_both_readings() -> Result<(), Box<dyn Error>> {
        let evil = r#"SecRule ARGS_PATH:id "@streq evil" "id:2,phase:2,deny""#;
        let both = r#"SecRule &ARGS_PATH:id "@eq 2" "id:2,phase:2,deny""#;
        let targets: &[(&str, &str)] = &[("/users/evil%2F1", "2"), ("/users/evil", "2"), ("/users/good%2F1", "-")];
        check_decisions(&[
            (format!("{ID} \"id:1,phase:1,pass,setvar:tx.f=1\"\n{evil}"), targets),
            (format!("{ID} \"id:1,phase:1,allow:phase\"\n{evil}"), targets),
            (format!("{ID} \"id:1,phase:2,pass,setvar:tx.f=1\"\n{evil}"), targets),
            // A chain that matches only in part leaves them too, as one that only blocks does.
            (
                format!("{ID} \"id:1,phase:1,allow,chain\"\nSecRule REQUEST_METHOD \"@streq PUT\"\n{evil}"),
                targets,
            ),
            (
                format!("{ID} \"id:1,phase:1,pass,setvar:tx.f=1\"\n{both}"),
                &[("/users/evil%2F1", "2"), ("/users/evil", "-")],
            ),
        ])
    }

    #[test]
    fn every_value_the_operator_reads_is_checked() -> Result<(), Box<dyn Error>> {
        let allow = |transformations: &str| format!("{ID} \"id:1,phase:1,allow,{transformations}\"\n{X}");
        check_decisions(&[
            // An intermediate `multiMatch` step is neither the value as received nor the last one.
            (
                allow("multiMatch,t:normalizePath,t:hexEncode"),
                &[("/x/..%2Fusers/1?x=a", "1R"), ("/x/../users/1?x=a", "-")],
            ),
            // Another reading of `t:cmdLine`, which keeps the backtick the first one removes.
            (
                format!(
                    "SecRule REQUEST_FILENAME \"@restpath /us%60ers/{{id}}\" \
                     \"id:1,phase:1,allow,t:cmdLine,t:normalizePath\"\n{X}"
                ),
                &[("/x/..%2Fus%60ers/1?x=a", "1R"), ("/users/1?x=a", "2")],
            ),
            (
                format!(
                    "SecRule REQUEST_FILENAME \"@restpath /us%60ers/{{id}}\" \
                     \"id:1,phase:1,allow,multiMatch,t:cmdLine,t:normalizePath\"\n{X}"
                ),
                &[("/x/..%2Fus%60ers/1?x=a", "1R")],
            ),
        ])
    }

    #[test]
    fn a_refusal_is_recorded_once_and_only_recorded_in_detection_only() -> Result<(), Box<dyn Error>> {
        let rules = format!("{ID} \"id:1,phase:1,allow\"");
        for multiphase in [false, true] {
            assert_eq!(verdict(&rules, "On", multiphase, "/users%2F1")?, "1R");
            assert_eq!(verdict(&rules, "DetectionOnly", multiphase, "/users%2F1")?, "1R");
            let mut parser = Parser::new();
            parser.config_mut().multiphase_evaluation = multiphase;
            parser.from_string(&format!("SecRuleEngine DetectionOnly\n{rules}"))?;
            let mut tx = parser.compile()?.new_transaction();
            tx.process_uri("/users%2F1", "GET", "HTTP/1.1");
            assert!(tx.process_request_headers().is_none());
            tx.process_request_body(b"");
            assert_eq!(tx.engine_events().len(), 1);
            assert_eq!(tx.matched_rules().len(), 1, "the rule did what it would");
            let Some(VariableCollection::Map(map)) = tx.collection(ArgsPath) else {
                return Err("not a map".into());
            };
            assert_eq!(map.get("id"), ["1"]);
        }
        Ok(())
    }

    /// What `DetectionOnly` only records must not change what an engine switched on later finds.
    #[test]
    fn a_refused_rule_does_all_it_would_where_nothing_is_stopped() -> Result<(), Box<dyn Error>> {
        let detection = "SecRuleEngine DetectionOnly";
        let on = "SecAction \"id:7,phase:1,pass,ctl:ruleEngine=On\"";
        let atk = r#"SecRule ARGS_GET:x "@streq a" "id:2,phase:2,deny""#;
        let evil = r#"SecRule ARGS_PATH:id "@streq evil" "id:2,phase:2,deny""#;
        let public = r#"SecRule REQUEST_FILENAME "!@restpath /public/{x}""#;
        let not_id = r#"SecRule REQUEST_FILENAME "!@restpath /users/{id}""#;
        let targets: &[(&str, &str)] = &[("/public%2Fadmin?x=a", "2R")];
        check_decisions(&[
            // The rule switches the engine on itself, with another action beside the `ctl`.
            (
                format!("{detection}\n{public} \"id:1,phase:1,pass,ctl:ruleEngine=On,setvar:tx.a=1\"\n{atk}"),
                targets,
            ),
            (
                format!(
                    "{detection}\n{public} \"id:1,phase:1,pass,ctl:ruleEngine=On,skip:1\"\n\
                     SecAction \"id:4,phase:1,pass\"\n{atk}"
                ),
                targets,
            ),
            // A later rule switches it on: the score, the flag and the path arguments are there.
            (
                format!("{detection}\n{public} \"id:1,phase:1,pass,setvar:tx.s=+5,setvar:tx.a=1\"\n{on}\n{SCORE}"),
                targets,
            ),
            (
                format!("{detection}\n{ID} \"id:1,phase:1,allow\"\n{on}\n{evil}"),
                &[("/users%2Fevil", "2R")],
            ),
            (
                format!("{detection}\n{not_id} \"id:1,phase:1,pass,setvar:tx.other=1\"\n{on}\n{evil}"),
                &[("/users/evil/x", "2R")],
            ),
            // One that only skips or removes rules answers as main does too.
            (
                format!(
                    "{detection}\n{not_id} \"id:1,phase:1,pass,ctl:ruleRemoveById=5\"\n\
                     SecAction \"id:5,phase:1,pass,setvar:tx.trusted=1\"\n{on}\n\
                     SecRule TX:trusted \"@eq 1\" \"id:6,phase:1,allow\"\n{atk}"
                ),
                &[("/users/1/x?x=a", "2")],
            ),
        ])
    }

    /// The rule waits for its phase, where the engine is on: the refusal stops the request.
    #[test]
    fn a_refusal_stops_the_request_once_the_engine_is_on() -> Result<(), Box<dyn Error>> {
        let rules = format!(
            "{ID} \"id:1,phase:2,pass,ctl:ruleRemoveById=99,chain\"\nSecRule ARGS \"@streq a\"\n\
             SecAction \"id:7,phase:1,pass,ctl:ruleEngine=On\""
        );
        for multiphase in [false, true] {
            assert_eq!(verdict(&rules, "DetectionOnly", multiphase, "/users%2F1")?, "1R");
        }
        Ok(())
    }

    #[test]
    fn the_readings_of_the_target_follow_the_target_and_the_method() -> Result<(), Box<dyn Error>> {
        let decoded = |tx: &Transaction| tx.sent_target().decoded.full.clone();
        let mut tx = Transaction::new("restpath");
        tx.process_uri("/users/1", "GET", "HTTP/1.1");
        assert_eq!(decoded(&tx), b"/users/1");
        tx.process_uri("host/users%2F1", "GET", "HTTP/1.1");
        assert!(!decoded(&tx).starts_with(b"/users"));
        tx.set_request_method("CONNECT");
        assert_eq!(decoded(&tx), b"/users/1");

        let waf = Parser::new().compile()?;
        let mut pooled = waf.new_transaction();
        pooled.process_uri("/users/1", "GET", "HTTP/1.1");
        assert_eq!(decoded(&pooled), b"/users/1");
        drop(pooled);
        assert_eq!(decoded(&waf.new_transaction()), b"");
        Ok(())
    }
}
