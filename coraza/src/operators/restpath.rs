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

use std::borrow::Cow;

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
/// The template is literal text apart from `{name}`, starts at the first byte of the value and leaves its end open. For
/// `!@restpath`, stricter than Go, it also has to reach the end of the value, or the query if the template holds none,
/// and a target with a raw `#` before its query never matches. A placeholder takes one or more bytes up to `/` or `?`,
/// `..` included. An encoded `/`, `?` or `%` stays in it and is decoded in the captured value.
/// `REQUEST_URI` and `REQUEST_FILENAME` are decoded already, so that holds for them only while a rule leaves the value
/// untransformed or only lowercases it; after another change, match `REQUEST_URI_RAW`. For those two variables, while
/// that holds, the value as sent and the decoded one are both read, in a path also with a `?` from `%3F` as part of its
/// segment; `REQUEST_URI_RAW` and other values are read as sent only. A name keeps each distinct value.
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
    /// Whether the rule is `!@restpath`, where a match lets the request through.
    negated: bool,
    /// Whether the template holds a query, after which a `?` starts no new one.
    query: bool,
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

    /// [`Operator::evaluate`] for a value read from `variable`, as Go's `EvaluateVariable`.
    pub(crate) fn evaluate_variable(
        &self,
        tx: &Transaction,
        variable: RuleVariable,
        input: &[u8],
        out: &mut Outputs,
    ) -> bool {
        match variable {
            RuleVariable::RequestURIRaw => {
                // The value is a whole target: cut it to origin form as `process_uri` does.
                let head = before(input, b'?');
                let query = input.get(head.len()..).unwrap_or_default();
                let cut = [origin_form(head).0, query].concat();
                self.counts(capture(&self.target, &canonical_path(&cut), true, out)) && !self.fragment(input)
            },
            RuleVariable::RequestURI | RuleVariable::RequestFilename => {
                let filename = variable == RuleVariable::RequestFilename;
                // The target as sent, cut as `process_uri` cuts it: encoded separators are still encoded there.
                let connect = single(tx, RuleVariable::RequestMethod) == b"CONNECT";
                let raw = single(tx, RuleVariable::RequestURIRaw);
                let cut = RequestTarget::split(raw, connect);
                let sent = match cut.query {
                    Some(query) if !filename => Cow::Owned([cut.path, b"?", query].concat()),
                    _ => Cow::Borrowed(cut.path),
                };
                let decoded = percent_decode_lenient(&sent).0;
                let as_sent = if input == decoded {
                    Some(canonical_path(&sent))
                } else if input == lowercase(&decoded).0 {
                    Some(Cow::Owned(lowercase_keeping_escapes(
                        canonical_path(&sent).into_owned(),
                    )))
                } else {
                    None
                };
                let matched = as_sent
                    .as_ref()
                    .map(|as_sent| self.counts(capture(&self.target, as_sent, true, out)));
                // Without an escape there is only one reading.
                if matched == Some(true) && !sent.contains(&b'%') {
                    return !self.fragment(raw);
                }
                // A path holds `?` only from `%3F`: a server takes it as a byte of the segment or as the start of a
                // query, so both are published. Where the path of an otherwise transformed `REQUEST_URI` ends is
                // unknown.
                let path = if filename {
                    Some(input)
                } else if as_sent.is_some() && cut.path.contains(&b'%') {
                    input.get(..percent_decode_lenient(cut.path).0.len())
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
            _ => self.evaluate(tx, input, out),
        }
    }
}

/// Create a `restpath` operator from a template.
///
/// # Errors
///
/// Returns an error if a placeholder name is invalid or repeated, or the template is too large.
pub(crate) fn rest_path(template: &str) -> Result<RestPath, String> {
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
        negated: false,
        query: canonical.contains(&b'?'),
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
    use std::error::Error;

    use super::{Operator as _, Outputs, rest_path};
    use crate::{
        seclang::Parser,
        transaction::{Transaction, VariableCollection},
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
            let mut out = Outputs::default();
            let matched = rest_path(template)?.evaluate_variable(&tx, variable, value.as_bytes(), &mut out);
            let got = captured(matched, &mut out);
            if got.as_deref() != want {
                failures.push(format!("{variable:?} {value}: {got:?}"));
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
}
