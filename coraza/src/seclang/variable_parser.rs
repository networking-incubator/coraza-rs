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

//! Parses variable lists used by `SecRule` directives.

use std::{borrow::Cow, str::FromStr as _};

use winnow::{
    combinator::{alt, eof, not, opt, repeat, terminated},
    error::EmptyError,
    prelude::*,
    token::{any, take_till},
};

use crate::{
    rules::{KeyRegex, VariableKey, VariableSpec},
    seclang::CompileError,
    types::RuleVariable,
};

/// The result of parsing a variable expression.
type ParseResult<T> = Result<T, CompileError>;

/// Parse variable expressions such as `ARGS|ARGS:id|&TX:score`.
#[cfg(test)]
pub(crate) fn parse_variables(input: &str) -> ParseResult<Vec<VariableSpec>> {
    parse_variables_in_mode(input, false)
}

/// Parse variable expressions under the selected multiphase compilation mode.
///
/// In multiphase, a negated selector excludes from the parts of the variable it names, as the
/// runtime `ctl:ruleRemoveTarget*` path does: `!ARGS_NAMES:x` leaves the values of `x` inspected.
pub(crate) fn parse_variables_in_mode(input: &str, multiphase: bool) -> ParseResult<Vec<VariableSpec>> {
    let mut variables = Vec::new();
    VariableList::parse(input)?.apply_to(&mut variables, multiphase);
    Ok(variables)
}

/// A variable list, retained so negations can exclude earlier entries.
pub(crate) struct VariableList(Vec<Element>);

impl VariableList {
    /// Parse all expressions in a variable list.
    pub(crate) fn parse(input: &str) -> ParseResult<Self> {
        if input.is_empty() {
            return Err(CompileError::new("empty variable specification".to_owned()));
        }

        let written: Vec<WrittenVariable<'_>> = repeat(0.., written_variable)
            .parse(input.as_bytes())
            .map_err(|_error| CompileError::new("invalid variable syntax".to_owned()))?;
        let parsed = written
            .into_iter()
            .map(WrittenVariable::resolve)
            .collect::<ParseResult<Vec<_>>>()?;
        parsed
            .into_iter()
            .map(|variable| build_element(&variable))
            .collect::<ParseResult<Vec<_>>>()
            .map(Self)
    }

    /// Apply entries in order. A negation modifies matching earlier variables.
    pub(crate) fn apply_to(&self, variables: &mut Vec<VariableSpec>, multiphase: bool) {
        for element in &self.0 {
            match element {
                Element::Inspect(spec) => {
                    if multiphase {
                        match spec.clone().split_args() {
                            Ok(split) => variables.extend(split),
                            Err(spec) => variables.push(spec),
                        }
                    } else {
                        variables.push(spec.clone());
                    }
                },
                Element::Exclude(variable, key) => {
                    for spec in variables.iter_mut().filter(|spec| spec.written() == *variable) {
                        match key {
                            Some(VariableKey::String(key)) => spec.add_exception_string(key),
                            Some(VariableKey::Regex(key)) => spec.add_exception_regex(key.clone()),
                            // Go's keyless negation after a selector of the same variable
                            // appends an empty-key exception, which filters every key
                            // (`internal/corazawaf/transaction.go:684-698`): `ARGS|!ARGS`
                            // selects nothing, in count mode too. Before any selector of
                            // that variable it attaches to nothing, so `!ARGS|ARGS` still
                            // selects.
                            None => spec.add_exception_string(""),
                        }
                    }
                },
            }
        }
    }
}

/// A variable expression before its name is resolved.
struct WrittenVariable<'a> {
    /// The variable name, including any final delimiter character.
    name: Cow<'a, [u8]>,
    /// Count and negation markers found in the name.
    markers: Markers,
    /// Optional key, path, or regex as written.
    key: WrittenKey<'a>,
}

/// Count and negation flags from one variable expression.
struct Markers {
    /// Whether the variable is negated.
    is_negation: bool,
    /// Whether the variable requests a count.
    is_count: bool,
}

/// A parsed variable name and its marker flags.
type ParsedName<'a> = (Cow<'a, [u8]>, Markers);

/// The selector text following a variable name.
enum WrittenKey<'a> {
    /// No selector was written.
    None,
    /// Literal key text.
    Text(Vec<u8>),
    /// `XPath` or JSON path bytes.
    Path(&'a [u8]),
    /// Regex bytes without the surrounding slashes.
    Regex(Vec<u8>),
}

impl WrittenVariable<'_> {
    /// Resolve the variable name and validate its key selector.
    fn resolve(self) -> ParseResult<ParsedVariable> {
        let name = String::from_utf8_lossy(&self.name);
        let variable = RuleVariable::from_str(&name)
            .map_err(|error| CompileError::new(format!("invalid variable name '{name}': {error}")))?;

        let has_selector = !matches!(&self.key, WrittenKey::None);
        if has_selector && !variable.can_be_selected() {
            return Err(CompileError::new(format!(
                "attempting to select a value inside a non-selectable collection: {name}"
            )));
        }

        let (text, key) = match &self.key {
            WrittenKey::None => (&[][..], String::new()),
            WrittenKey::Text(text) => (text.as_slice(), String::from_utf8_lossy(text).into_owned()),
            WrittenKey::Path(path) => (*path, String::from_utf8_lossy(path).into_owned()),
            WrittenKey::Regex(pattern) => (pattern.as_slice(), format!("/{}/", String::from_utf8_lossy(pattern))),
        };

        Ok(ParsedVariable {
            variable,
            key: (!text.is_empty()).then_some(key),
            markers: self.markers,
        })
    }
}

/// A variable expression after its name has been resolved.
struct ParsedVariable {
    /// Resolved variable identifier.
    variable: RuleVariable,
    /// Optional literal, path, or regex selector text.
    key: Option<String>,
    /// Count and negation markers from the written name.
    markers: Markers,
}

/// Parse one variable expression and its terminating `|`.
fn written_variable<'i>(input: &mut &'i [u8]) -> winnow::Result<WrittenVariable<'i>, EmptyError> {
    not(eof).parse_next(input)?;
    let (name, markers) = name(input)?;
    let key = match opt(b':').parse_next(input)? {
        None => {
            opt(b'|').parse_next(input)?;
            WrittenKey::None
        },
        // Variable names are case-insensitive (`impl FromStr for RuleVariable`), so this
        // guard must fold case too: `request_xml:/*` resolves to `RequestXML` and needs the
        // same path parsing as `REQUEST_XML:/*`.
        Some(_)
            if name.eq_ignore_ascii_case(b"XML")
                || name.eq_ignore_ascii_case(b"JSON")
                || name.eq_ignore_ascii_case(b"REQUEST_XML") =>
        {
            // `REQUEST_XML` is the alias of `XML`, so an XPath selector such as `/*` must
            // parse as a path. Go exposes the alias as selectable
            // (`internal/variables/variables.go:594`, `RequestXML // CanBeSelected`) but
            // sends `REQUEST_XML:/*` down its regex parser, where the trailing `*` is
            // dropped and an empty pattern selects every XML entry. Parsing it as a path
            // selects the document root children, exactly as `XML:/*` does.
            //
            // `RESPONSE_XML` stays out: it is never populated, so the path branch would
            // only turn valid selectors such as `RESPONSE_XML:/a\|b/` into compile errors.
            let path = terminated(take_till(0.., b'|'), opt(b'|')).parse_next(input)?;
            WrittenKey::Path(path)
        },
        Some(_) => key(input)?,
    };
    Ok(WrittenVariable { name, markers, key })
}

/// Parse a variable name, removing `!` and `&` markers before resolving it.
fn name<'i>(input: &mut &'i [u8]) -> winnow::Result<ParsedName<'i>, EmptyError> {
    let written = (take_till(0.., (b'|', b':')), opt((b':', eof)))
        .take()
        .parse_next(input)?;
    let (marked, last) = if input.is_empty() {
        written.split_at(written.len().saturating_sub(1))
    } else {
        (written, &b""[..])
    };
    let is_marker = |byte: &u8| matches!(byte, b'!' | b'&');
    let parsed_name = if marked.iter().any(is_marker) {
        Cow::Owned(
            marked
                .iter()
                .filter(|byte| !is_marker(byte))
                .chain(last)
                .copied()
                .collect(),
        )
    } else {
        Cow::Borrowed(written)
    };
    Ok((
        parsed_name,
        Markers {
            is_negation: marked.contains(&b'!'),
            is_count: marked.contains(&b'&'),
        },
    ))
}

/// Parse a collection key, regex, or quoted key.
fn key<'i>(input: &mut &'i [u8]) -> winnow::Result<WrittenKey<'i>, EmptyError> {
    if opt(b'\'').parse_next(input)?.is_some() {
        let text = take_till(0.., b'\'').parse_next(input)?;
        b'\''.parse_next(input)?;
        finish_key(input)?;
        return Ok(WrittenKey::Text(text.to_vec()));
    }

    let mut text = take_till(0.., (b'|', b'/', b'\'')).parse_next(input)?.to_vec();
    if input.first() == Some(&b'/') {
        b'/'.parse_next(input)?;
        text.extend_from_slice(pattern(input)?);
        finish_key(input)?;
        Ok(WrittenKey::Regex(text))
    } else {
        finish_key(input)?;
        Ok(WrittenKey::Text(text))
    }
}

/// Consume the variable separator, or require the selector to end at EOF.
fn finish_key(input: &mut &[u8]) -> winnow::Result<(), EmptyError> {
    if opt(b'|').parse_next(input)?.is_none() {
        eof.parse_next(input)?;
    }
    Ok(())
}

/// Parse the contents of a slash-delimited regex key and require its closing slash.
fn pattern<'i>(input: &mut &'i [u8]) -> winnow::Result<&'i [u8], EmptyError> {
    let parsed = repeat::<_, _, (), _, _>(
        0..,
        alt((
            (b'\\', any).void(),
            take_till(1.., (b'\\', b'/')).void(),
            (b'\\', eof).void(),
        )),
    )
    .take()
    .parse_next(input)?;
    b'/'.parse_next(input)?;
    Ok(parsed)
}

/// One operation in an ordered variable list.
enum Element {
    /// Inspect the selected variable.
    Inspect(VariableSpec),
    /// Exclude a key from matching earlier variables of the same kind, or do nothing if no key was written.
    Exclude(RuleVariable, Option<VariableKey>),
}

/// Build a selector or exclusion from one parsed expression.
fn build_element(variable: &ParsedVariable) -> ParseResult<Element> {
    let key = variable.key.as_deref().map(parse_key).transpose()?;

    if variable.markers.is_negation {
        return Ok(Element::Exclude(variable.variable, key));
    }

    let mut spec = match key {
        Some(VariableKey::Regex(regex)) => VariableSpec::new_regex(variable.variable, regex),
        Some(VariableKey::String(key)) => VariableSpec::new_string(variable.variable, &key),
        None => VariableSpec::new(variable.variable),
    };
    spec.set_count(variable.markers.is_count);
    Ok(Element::Inspect(spec))
}

/// Parse a slash-delimited key as a regex, and any other key as a literal.
///
/// A literal is returned as written: `VariableSpec::new_string` and `VariableException::new_string`
/// lower it.
fn parse_key(key: &str) -> ParseResult<VariableKey> {
    let Some(pattern) = key
        .strip_prefix('/')
        .and_then(|key| key.strip_suffix('/'))
        .filter(|pattern| !pattern.is_empty())
    else {
        return Ok(VariableKey::String(key.to_owned()));
    };

    KeyRegex::new(pattern)
        .map(VariableKey::Regex)
        .map_err(|error| CompileError::new(format!("invalid regex pattern '{pattern}': {error}")))
}

#[cfg(test)]
#[expect(clippy::expect_used, reason = "test variable expressions and regexes are fixed")]
mod tests {
    use super::*;
    use crate::{collection::Map, rules::CollectionView};

    fn parsed(input: &str) -> Vec<VariableSpec> {
        parse_variables(input).expect("test variable expression is valid")
    }

    fn matches(input: &str, variable: RuleVariable, map: &Map) -> Vec<String> {
        parse_variables(input)
            .expect("test variable expression is valid")
            .iter()
            .filter(|spec| spec.variable() == variable)
            .flat_map(|spec| spec.get_matches(Some(CollectionView::Map(map))))
            .map(|matched| String::from_utf8_lossy(&matched.value).into_owned())
            .collect()
    }

    #[test]
    fn parses_all_values_and_literal_keys() {
        let mut map = Map::new(RuleVariable::Args);
        map.add("id", b"123");
        map.add("user", b"alice");

        let mut all_values = matches("ARGS", RuleVariable::Args, &map);
        all_values.sort_unstable();
        assert_eq!(all_values, ["123", "alice"]);
        assert_eq!(matches("ARGS:id", RuleVariable::Args, &map), ["123"]);
    }

    #[test]
    fn parses_regex_keys_and_applies_collection_case_rules() {
        let mut headers = Map::new(RuleVariable::RequestHeaders);
        headers.add("X-Forwarded-For", b"1.2.3.4");
        headers.add("Host", b"localhost");
        let mut args = Map::new(RuleVariable::Args);
        args.add("Foo", b"1");
        args.add("foo", b"2");

        assert_eq!(
            matches("REQUEST_HEADERS:/^x-forwarded/", RuleVariable::RequestHeaders, &headers),
            ["1.2.3.4"]
        );
        assert_eq!(matches("ARGS:/^Foo$/", RuleVariable::Args, &args), ["1", "2"]);
        assert_eq!(matches("ARGS:/^foo$/", RuleVariable::Args, &args), ["1", "2"]);
    }

    #[test]
    fn regex_key_escapes_are_not_lowercased() {
        let mut args = Map::new(RuleVariable::Args);
        args.add("USERID", b"value");

        assert_eq!(matches("ARGS:/^user\\Sd$/", RuleVariable::Args, &args), ["value"]);
    }

    #[test]
    fn non_argument_regex_keys_ignore_case() {
        let mut headers = Map::new(RuleVariable::RequestHeaders);
        headers.add("X-Trace", b"value");

        assert_eq!(
            matches("REQUEST_HEADERS:/^X-TRACE$/", RuleVariable::RequestHeaders, &headers),
            ["value"]
        );
    }

    #[test]
    fn a_regex_key_with_u_0130_matches_no_folded_key_like_go() {
        let mut headers = Map::new(RuleVariable::RequestHeaders);
        headers.add("\u{130}", b"value");

        // The key is stored as `i`, and `İ` has no other case for a regex.
        assert!(matches("REQUEST_HEADERS:/^\u{130}$/", RuleVariable::RequestHeaders, &headers).is_empty());
        assert_eq!(
            matches("REQUEST_HEADERS:/^I$/", RuleVariable::RequestHeaders, &headers),
            ["value"]
        );
    }

    #[test]
    fn escapes_of_insensitive_regex_keys_keep_their_meaning() {
        let mut headers = Map::new(RuleVariable::RequestHeaders);
        headers.add("Host", b"example");
        headers.add("Xa", b"2");
        headers.add("X-A", b"1");

        let sorted = |input: &str| {
            let mut values = matches(input, RuleVariable::RequestHeaders, &headers);
            values.sort_unstable();
            values
        };

        assert_eq!(sorted("REQUEST_HEADERS:/^\\S+$/"), ["1", "2", "example"]);
        assert_eq!(sorted("REQUEST_HEADERS:/^\\D+$/"), ["1", "2", "example"]);
        assert!(sorted("REQUEST_HEADERS:/^\\s+$/").is_empty());
        assert_eq!(sorted("REQUEST_HEADERS:/^[A-Z]+$/"), ["2", "example"]);
        assert_eq!(sorted("REQUEST_HEADERS:/^Host$/"), ["example"]);
        // Literal selectors never consult the regex path.
        assert_eq!(
            matches("REQUEST_HEADERS:Host", RuleVariable::RequestHeaders, &headers),
            ["example"]
        );
        assert_eq!(
            matches("REQUEST_HEADERS:'Host'", RuleVariable::RequestHeaders, &headers),
            ["example"]
        );
    }

    #[test]
    fn regex_exclusions_follow_regex_case_rules() {
        let mut args = Map::new(RuleVariable::Args);
        args.add("Foo", b"1");
        args.add("foo", b"2");
        assert!(matches("ARGS|!ARGS:/^Foo$/", RuleVariable::Args, &args).is_empty());
        assert!(matches("ARGS|!ARGS:/^foo$/", RuleVariable::Args, &args).is_empty());
    }

    #[test]
    fn every_way_to_exclude_a_key_excludes_the_same_keys() {
        let ways = |target: &str| {
            // The rule inspects the collection the target names.
            let collection = target.split_once(':').map_or(target, |(collection, _)| collection);
            let rule = format!("SecRule {collection} \"@rx .\" \"id:1,phase:2,deny,tag:'t',msg:'m'\"\n");
            let ctl =
                |ctl: &str| format!("SecAction \"id:2,phase:1,pass,nolog,ctl:ruleRemoveTarget{ctl};{target}\"\n{rule}");
            [
                format!("SecRule {collection}|!{target} \"@rx .\" \"id:1,phase:2,deny\""),
                format!("{rule}SecRuleUpdateTargetById 1 \"!{target}\""),
                format!("{rule}SecRuleUpdateTargetByTag t \"!{target}\""),
                ctl("ById=1"),
                ctl("ByTag=t"),
                ctl("ByMsg=m"),
            ]
        };
        for (target, name, excluded) in [
            // Argument names ignore case, in literal and regex keys and in the names view.
            ("ARGS:id", "id", true),
            ("ARGS:id", "ID", true),
            ("ARGS:id", "Id", true),
            ("ARGS:id", "idx", false),
            ("ARGS:Id", "id", true),
            ("ARGS:Id", "idx", false),
            ("ARGS:/^id$/", "id", true),
            ("ARGS:/^id$/", "ID", true),
            ("ARGS:/^id$/", "Id", true),
            ("ARGS:/^id$/", "idx", false),
            ("ARGS_NAMES:id", "id", true),
            ("ARGS_NAMES:id", "ID", true),
            ("ARGS_NAMES:id", "Id", true),
            ("ARGS_NAMES:id", "idx", false),
            ("ARGS:/^returnUrl$/", "returnUrl", true),
            ("ARGS:/^returnUrl$/", "RETURNURL", true),
            ("ARGS:/^returnUrl$/", "returnUrl2", false),
            ("ARGS:/^x\\D+$/", "X99", false),
            ("ARGS:/^x\\D+$/", "Xab", true),
            ("ARGS:/^a.b$/", "a%0ab", true),
            ("ARGS:/^\\w$/", "%c3%a9", false),
            ("ARGS:/^s$/", "%c5%bf", false),
            ("ARGS:/^a\\xff$/", "A%ff", true),
            ("ARGS:/^a.$/", "a%e2%82", false),
        ] {
            for rules in ways(target) {
                assert_eq!(
                    interrupting_rule(&rules, false, &format!("/?{name}=attack"), b""),
                    (!excluded).then_some(1),
                    "{name} in {rules}"
                );
            }
        }
    }

    #[test]
    fn names_selectors_follow_the_case_rules_of_their_collection() {
        let names = |input: &str, variable: RuleVariable, map: &Map| -> Vec<String> {
            parse_variables(input)
                .expect("test variable expression is valid")
                .iter()
                .filter(|spec| spec.variable() == variable)
                .flat_map(|spec| spec.get_matches(Some(CollectionView::Names(variable, map))))
                .map(|matched| String::from_utf8_lossy(&matched.value).into_owned())
                .collect()
        };

        let mut folded = Map::new(RuleVariable::ArgsGet);
        folded.add("Id", b"secret");
        assert_eq!(names("ARGS_GET_NAMES:Id", RuleVariable::ArgsGetNames, &folded), ["Id"]);
        // The names view exposes the stored spelling, as Go's `d.key` does.
        assert_eq!(names("ARGS_GET_NAMES:id", RuleVariable::ArgsGetNames, &folded), ["Id"]);

        let mut headers = Map::new(RuleVariable::RequestHeaders);
        headers.add("X-Foo", b"bar");
        assert_eq!(
            names(
                "REQUEST_HEADERS_NAMES:X-Foo",
                RuleVariable::RequestHeadersNames,
                &headers
            ),
            ["X-Foo"]
        );
        assert_eq!(
            names(
                "REQUEST_HEADERS_NAMES:x-foo",
                RuleVariable::RequestHeadersNames,
                &headers
            ),
            ["X-Foo"]
        );
    }

    #[test]
    fn args_path_literals_are_lowered_like_go() {
        // Lowered like every literal, which a count reports as its key.
        let mut folded = Map::new(RuleVariable::ArgsPath);
        folded.add("UserId", b"1");
        assert_eq!(matches("ARGS_PATH:UserId", RuleVariable::ArgsPath, &folded), ["1"]);
        assert_eq!(matches("ARGS_PATH:userid", RuleVariable::ArgsPath, &folded), ["1"]);
        let counted = parsed("&ARGS_PATH:UserId")
            .iter()
            .flat_map(|spec| spec.get_matches(Some(CollectionView::Map(&folded))))
            .map(|matched| matched.key.to_string())
            .collect::<Vec<_>>();
        assert_eq!(counted, ["userid"]);
    }

    #[test]
    fn count_matches_report_go_key_str() {
        let mut headers = Map::new(RuleVariable::RequestHeaders);
        headers.add("X-Foo", b"bar");
        let counted = |input: &str| -> Vec<String> {
            parse_variables(input)
                .expect("test variable expression is valid")
                .iter()
                .flat_map(|spec| spec.get_matches(Some(CollectionView::Map(&headers))))
                .map(|matched| matched.key.to_string())
                .collect()
        };
        // Go reports the compile-time `KeyStr` (`internal/corazawaf/transaction.go:813-822`, v3.9.0):
        // the lowered literal, or the lowered selector with its slashes.
        assert_eq!(counted("&REQUEST_HEADERS:X-Foo"), ["x-foo"]);
        assert_eq!(counted("&REQUEST_HEADERS:/^X-FOO$/"), ["/^x-foo$/"]);

        let mut args = Map::new(RuleVariable::Args);
        args.add("Id", b"one");
        args.add("a b", b"two");
        let counted = parsed("&ARGS:/^\\S+$/")
            .iter()
            .flat_map(|spec| spec.get_matches(Some(CollectionView::Map(&args))))
            .map(|matched| format!("{}={}", matched.key, String::from_utf8_lossy(&matched.value)))
            .collect::<Vec<_>>();
        // Only the reported text is lowered: the pattern is compiled as written, so `\S` still refuses the space.
        assert_eq!(counted, ["/^\\s+$/=1"]);

        // A chain link reads the name a count reports.
        let chain = "SecRule &ARGS:Id \"@eq 1\" \"id:1,phase:1,deny,status:403,chain\"\n\
                     SecRule MATCHED_VAR_NAME \"@streq ARGS:id\" \"\"";
        assert_eq!(interrupting_rule(chain, false, "/?ID=1", b""), Some(1));
    }

    #[test]
    fn count_and_negation_apply_to_prior_specs() {
        let mut map = Map::new(RuleVariable::Args);
        map.add("id", b"123");
        map.add("name", b"alice");

        let counted = parsed("&ARGS");
        let counted = counted
            .first()
            .expect("count expression creates one selector")
            .get_matches(Some(CollectionView::Map(&map)));
        assert_eq!(counted.len(), 1);
        assert_eq!(counted.first().expect("count creates one match").value, b"2");
        assert_eq!(matches("ARGS|!ARGS:id", RuleVariable::Args, &map), ["alice"]);
        assert!(parsed("!ARGS:id").is_empty());
    }

    #[test]
    fn multiphase_variable_list_keeps_a_count_whole() {
        let list = VariableList::parse("&ARGS:/^user/|!ARGS:blocked").expect("test variable list is valid");
        let mut variables = Vec::new();
        list.apply_to(&mut variables, true);

        assert_eq!(variables.len(), 1);
        let spec = variables.first().expect("the count is present");
        assert_eq!(spec.variable(), RuleVariable::Args);
        let mut map = Map::new(RuleVariable::Args);
        map.add("user1", b"one");
        map.add("blocked", b"two");
        let matches = spec.get_matches(Some(CollectionView::Map(&map)));
        assert_eq!(matches.first().map(|matched| matched.value.as_slice()), Some(&b"1"[..]));
        assert_eq!(matches.first().map(|matched| &*matched.key), Some("/^user/"));
    }

    #[test]
    fn args_negation_leaves_the_names_family_alone() {
        let list = VariableList::parse("ARGS_GET_NAMES|!ARGS:foo").expect("test variable list is valid");
        let mut variables = Vec::new();
        list.apply_to(&mut variables, true);

        let spec = variables.first().expect("name variable is present");
        assert_eq!(spec.variable(), RuleVariable::ArgsGetNames);
        let mut get_args = Map::new(RuleVariable::ArgsGet);
        get_args.add("foo", b"bar");
        let names = spec.get_matches(Some(CollectionView::Names(RuleVariable::ArgsGetNames, &get_args)));
        assert_eq!(names.first().map(|matched| matched.value.as_slice()), Some(&b"foo"[..]));
    }

    /// The interrupting rule for one form POST through `rules`, compiled with or without multiphase.
    fn interrupting_rule(rules: &str, multiphase: bool, uri: &str, body: &[u8]) -> Option<i32> {
        let mut parser = crate::seclang::Parser::new();
        parser.config_mut().multiphase_evaluation = multiphase;
        parser.from_string(rules).expect("test rules compile");
        let waf = parser.into_waf().expect("test WAF compiles");
        let mut tx = waf.new_transaction();
        tx.process_uri(uri, "POST", "HTTP/1.1");
        tx.add_request_header("Host", "h");
        tx.add_request_header("Content-Type", "application/x-www-form-urlencoded");
        if tx.process_request_headers().is_none() {
            tx.process_request_body(body);
        }
        tx.interruption().map(|interruption| interruption.rule_id)
    }

    /// The matches of rule 1 for a request with `query` and `body`, each as `NAME:key=value`.
    fn matched(rules: &str, query: &str, content_type: &str, body: &str) -> Vec<String> {
        let mut parser = crate::seclang::Parser::new();
        parser
            .from_string(&format!("SecRequestBodyAccess On\n{rules}"))
            .expect("test rules compile");
        let mut tx = parser.into_waf().expect("test WAF compiles").new_transaction();
        tx.process_uri(format!("/?{query}"), "POST", "HTTP/1.1");
        tx.add_request_header("Host", "h");
        tx.add_request_header("Content-Type", content_type);
        tx.process_request_headers();
        tx.process_request_body(body.as_bytes());
        tx.matched_rules()
            .iter()
            .filter(|rule| rule.rule.id() == 1)
            .flat_map(|rule| &rule.matches)
            .map(|item| {
                let value = String::from_utf8_lossy(&item.value);
                format!("{}:{}={value}", item.variable.name(), item.key)
            })
            .collect()
    }

    const FORM: &str = "application/x-www-form-urlencoded";

    #[test]
    fn a_selector_with_a_key_finds_the_argument_php_files_under_it() {
        // The target, the query, and what Go Coraza 3.9.0 matches, except where a comment says otherwise.
        for (target, query, want) in [
            ("ARGS:user_id", "user.id=1", &["ARGS:user_id=1"][..]),
            ("ARGS_GET:user_id", "user%20id=1", &["ARGS_GET:user_id=1"]),
            ("ARGS:user_id", "%20user_id=1", &["ARGS:user_id=1"]),
            ("ARGS:user_id", "user%5bid=1", &["ARGS:user_id=1"]),
            ("ARGS:user_id", "user_id%00x=1", &["ARGS:user_id=1"]),
            ("ARGS:a[b.c]", "a[b.c]=1&a[b.c=2", &["ARGS:a[b.c]=1"]),
            ("ARGS:a_b_c", "a[b.c]=1&a[b.c=2", &["ARGS:a_b_c=2"]),
            ("ARGS:_id]", "[id]=1", &[]),
            // The arguments sent under the name come first, then the others in the order they were sent in.
            (
                "ARGS:user_id",
                "user.id=1&user_id=2&x=3&user%20id=4&user_id=5&user.id=6",
                &[
                    "ARGS:user_id=2",
                    "ARGS:user_id=5",
                    "ARGS:user_id=1",
                    "ARGS:user_id=4",
                    "ARGS:user_id=6",
                ],
            ),
            ("ARGS:user.id", "user_id=1&user.id=2", &["ARGS:user.id=2"]),
            ("ARGS:user_id", "User.Id=1", &["ARGS:User_Id=1"]),
            ("ARGS:User_Id", "user.id=1", &["ARGS:user_id=1"]),
            (
                "ARGS:User_Id",
                "User.Id=1&user.id=2",
                &["ARGS:User_Id=1", "ARGS:user_id=2"],
            ),
            ("ARGS:password", "Password=1", &["ARGS:Password=1"]),
            ("ARGS:/^user_id$/", "USER.ID=1", &["ARGS:USER_ID=1"]),
            (
                "ARGS:/^user_id$/",
                "USER.ID=1&user.id=2",
                &["ARGS:USER_ID=1", "ARGS:user_id=2"],
            ),
            ("ARGS:/^a_\\xff$/", "a.%ff=1", &["ARGS:a_\u{fffd}=1"]),
            // A regex that matches both names finds the value once; Go finds it under each.
            (
                "ARGS:/^user/",
                "user.id=1&user_id=2",
                &["ARGS:user.id=1", "ARGS:user_id=2"],
            ),
            // Also when only some of the names sent for one PHP name match.
            (
                "ARGS:/^user[._]/",
                "user.id=1&user%20id=2&user.id=3",
                &["ARGS:user.id=1", "ARGS:user.id=3", "ARGS:user_id=2"],
            ),
            ("ARGS", "user.id=1", &["ARGS:user.id=1"]),
            // The names collections list both names.
            (
                "ARGS_NAMES",
                "user.id=1",
                &["ARGS_NAMES:user.id=user.id", "ARGS_NAMES:user_id=user_id"],
            ),
            ("ARGS_NAMES:user_id", "user.id=1", &["ARGS_NAMES:user_id=user_id"]),
            (
                "ARGS_NAMES:/^user/",
                "user.id=1",
                &["ARGS_NAMES:user.id=user.id", "ARGS_NAMES:user_id=user_id"],
            ),
            (
                "ARGS_GET_NAMES:/_id$/",
                "User.Id=1",
                &["ARGS_GET_NAMES:User_Id=User_Id"],
            ),
            ("ARGS_NAMES:Id", "Id=1", &["ARGS_NAMES:Id=Id"]),
            ("ARGS_NAMES:Id", "Id=1&id=2", &["ARGS_NAMES:Id=Id", "ARGS_NAMES:id=id"]),
            // A count reports its selector lowered.
            ("&ARGS:Id", "ID=1", &["ARGS:id=1"]),
            ("&ARGS:/^Id$/", "ID=1", &["ARGS:/^id$/=1"]),
            // A value counts once; Go counts it under each name that matches.
            ("&ARGS", "user.id=1", &["ARGS:=1"]),
            ("&ARGS:user_id", "user.id=1&user_id=2", &["ARGS:user_id=2"]),
            ("&ARGS:/^user/", "user.id=1&user_id=2", &["ARGS:/^user/=2"]),
            ("&ARGS_NAMES", "user.id=1&user_id=2", &["ARGS_NAMES:=2"]),
            ("&ARGS_NAMES:/^user/", "user.id=1", &["ARGS_NAMES:/^user/=1"]),
            // An exclusion covers the name a value is found by.
            ("ARGS|!ARGS:user_id", "user.id=1&user_id=2", &["ARGS:user.id=1"]),
            ("ARGS|!ARGS:/_id$/", "user.id=1", &["ARGS:user.id=1"]),
            ("ARGS:user_id|!ARGS:user.id", "user.id=1", &["ARGS:user_id=1"]),
            ("ARGS:user_id|!ARGS:user_id", "user.id=1", &[]),
            // Go goes on to find it as `user_id`.
            ("ARGS:/^user/|!ARGS:user.id", "user.id=1", &[]),
            (
                "ARGS_NAMES|!ARGS_NAMES:user_id",
                "user.id=1",
                &["ARGS_NAMES:user.id=user.id"],
            ),
        ] {
            let rule = format!("SecRule {target} \"@unconditionalMatch\" \"id:1,phase:2,pass\"");
            assert_eq!(matched(&rule, query, FORM, ""), want, "{target} with {query}");
            // The same pairs in a form, whose collections are named for it.
            let post = |text: &str| text.replace("ARGS_GET", "ARGS_POST");
            let want: Vec<_> = want.iter().map(|item| post(item)).collect();
            assert_eq!(
                matched(&post(&rule), "", FORM, query),
                want,
                "{target} with a form {query}"
            );
        }
    }

    #[test]
    fn every_way_to_exclude_a_php_name_leaves_the_same_values() {
        for (target, excluded, want) in [
            ("ARGS", "user_id", &["ARGS:user.id=1"][..]),
            ("ARGS:/^user/", "user.id", &[]),
            ("ARGS:user_id", "user.id", &["ARGS:user_id=1"]),
            ("ARGS:user_id", "user_id", &[]),
        ] {
            let rule = format!("SecRule {target} \"@unconditionalMatch\" \"id:1,phase:2,pass,tag:'t',msg:'m'\"\n");
            let ctl = |ctl: &str| {
                format!("SecAction \"id:2,phase:1,pass,nolog,ctl:ruleRemoveTarget{ctl};ARGS:{excluded}\"\n{rule}")
            };
            for rules in [
                format!("{rule}SecRuleUpdateTargetById 1 \"!ARGS:{excluded}\""),
                format!("{rule}SecRuleUpdateTargetByTag t \"!ARGS:{excluded}\""),
                ctl("ById=1"),
                ctl("ByTag=t"),
                ctl("ByMsg=m"),
            ] {
                assert_eq!(matched(&rules, "user.id=1", FORM, ""), want, "{rules}");
            }
        }
    }

    /// Selects the JSON body processor for a JSON content type.
    const JSON_PROCESSOR: &str = "SecRule REQUEST_HEADERS:Content-Type \"@contains json\" \
                                  \"id:3,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON\"\n";

    #[test]
    fn a_selector_finds_a_json_member_under_its_name_with_s_and_k_and_a_name_read_as_a_value() {
        let long_s = "{\"pa\u{17f}\u{17f}\":\"v\"}";
        let kelvin = "{\"\u{212a}ey\":\"v\"}";
        let empty = "{\"pa\u{17f}\u{17f}\":{}}";
        // `x` follows a bracket of the other kind, so it may be a value.
        let stray = r#"{"a":[{b:{}},"x","y"]}"#;
        // The target, the body, and what Go Coraza 3.9.0 matches, except where a comment says otherwise.
        for (target, body, want) in [
            ("ARGS:json.pass", long_s, &["ARGS:json.pass=v"][..]),
            ("ARGS_POST:json.pass", long_s, &["ARGS_POST:json.pass=v"]),
            ("ARGS:/^json\\.pass$/", long_s, &["ARGS:json.pass=v"]),
            ("ARGS_NAMES:json.pass", long_s, &["ARGS_NAMES:json.pass=json.pass"]),
            ("ARGS:json.pass", empty, &["ARGS:json.pass="]),
            // A count is what it is without the folded name; Go counts its copy.
            ("&ARGS:json.pass", long_s, &["ARGS:json.pass=0"]),
            ("&ARGS:/^json\\.pass$/", long_s, &["ARGS:/^json\\.pass$/=0"]),
            ("&ARGS_NAMES:json.pass", long_s, &["ARGS_NAMES:json.pass=0"]),
            ("&ARGS", long_s, &["ARGS:=1"]),
            ("&ARGS_NAMES", long_s, &["ARGS_NAMES:=1"]),
            // An exclusion of the folded name leaves the sent one.
            ("ARGS|!ARGS:json.pass", long_s, &["ARGS:json.pa\u{17f}\u{17f}=v"]),
            ("ARGS:json.pass|!ARGS:json.pass", long_s, &[]),
            // Names are not case-sensitive, so `K` is filed as `k` already.
            ("&ARGS:json.key", kelvin, &["ARGS:json.key=1"]),
            ("ARGS:json.pass", "{\"pass\":\"v\"}", &["ARGS:json.pass=v"]),
            // Only `ſ` and `K` are folded: this is a Cyrillic `ѕ`.
            ("ARGS:json.pass", "{\"pa\u{455}\u{455}\":\"v\"}", &[]),
            // Go Coraza reads `x` only as a name. Here the rules for values and names read it as a value too, and
            // the counts and the size are what they are without it.
            ("ARGS", stray, &["ARGS:json.a=1", "ARGS:json.x=y", "ARGS:json.x=x"]),
            ("ARGS:json.x", stray, &["ARGS:json.x=y", "ARGS:json.x=x"]),
            ("ARGS:/x$/", stray, &["ARGS:json.x=y", "ARGS:json.x=x"]),
            ("ARGS|!ARGS:json.x", stray, &["ARGS:json.a=1"]),
            ("&ARGS", stray, &["ARGS:=2"]),
            ("&ARGS:json.x", stray, &["ARGS:json.x=1"]),
            ("&ARGS:/x$/", stray, &["ARGS:/x$/=1"]),
            ("&ARGS_NAMES", stray, &["ARGS_NAMES:=2"]),
            ("ARGS_COMBINED_SIZE", stray, &["ARGS_COMBINED_SIZE:=14"]),
        ] {
            let rules = format!("{JSON_PROCESSOR}SecRule {target} \"@unconditionalMatch\" \"id:1,phase:2,pass\"");
            assert_eq!(
                matched(&rules, "", "application/json", body),
                want,
                "{target} with {body}"
            );
        }
    }

    #[test]
    fn an_exclusion_of_a_folded_name_keeps_the_sent_one() {
        let rule = "SecRule ARGS \"@unconditionalMatch\" \"id:1,phase:2,pass,tag:'t',msg:'m'\"\n";
        let ctl = |ctl: &str| {
            format!("SecAction \"id:2,phase:1,pass,nolog,ctl:ruleRemoveTarget{ctl};ARGS:json.pass\"\n{rule}")
        };
        for rules in [
            format!("{rule}SecRuleUpdateTargetById 1 \"!ARGS:json.pass\""),
            format!("{rule}SecRuleUpdateTargetByTag t \"!ARGS:json.pass\""),
            ctl("ById=1"),
            ctl("ByTag=t"),
            ctl("ByMsg=m"),
        ] {
            let rules = format!("{JSON_PROCESSOR}{rules}");
            for (body, want) in [
                ("{\"pa\u{17f}\u{17f}\":\"v\"}", &["ARGS:json.pa\u{17f}\u{17f}=v"][..]),
                ("{\"pass\":\"v\"}", &[]),
            ] {
                assert_eq!(
                    matched(&rules, "", "application/json", body),
                    want,
                    "{rules} with {body}"
                );
            }
        }
    }

    #[test]
    fn fields_and_files_of_a_multipart_body_have_a_php_name_and_json_members_do_not() {
        let multipart = "--b\r\nContent-Disposition: form-data; name=\"up.f\"; filename=\"a.txt\"\r\n\r\nhey\r\n\
                         --b\r\nContent-Disposition: form-data; name=\"fi.eld\"\r\n\r\nv\r\n--b--\r\n";
        let (parts, json) = ("multipart/form-data; boundary=b", "application/json");
        for (target, content_type, body, want) in [
            ("ARGS_POST:fi_eld", parts, multipart, &["ARGS_POST:fi_eld=v"][..]),
            ("ARGS:fi_eld", parts, multipart, &["ARGS:fi_eld=v"]),
            ("FILES:up_f", parts, multipart, &["FILES:up_f=a.txt"]),
            ("FILES_SIZES:/^up_f$/", parts, multipart, &["FILES_SIZES:up_f=3"]),
            // Its values are the sent names, as in Go.
            ("FILES_NAMES:up_f", parts, multipart, &["FILES_NAMES:up_f=up.f"]),
            ("&FILES", parts, multipart, &["FILES:=1"]),
            ("FILES|!FILES:up_f", parts, multipart, &["FILES:up.f=a.txt"]),
            ("MULTIPART_NAME:up_f", parts, multipart, &[]),
            ("ARGS:json.a.b", json, "{\"a.b\":1}", &["ARGS:json.a.b=1"]),
            ("ARGS:json_a_b", json, "{\"a.b\":1}", &[]),
        ] {
            let rules = format!(
                "SecRule REQUEST_HEADERS:Content-Type \"@contains json\" \
                 \"id:2,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON\"\n\
                 SecRule {target} \"@unconditionalMatch\" \"id:1,phase:2,pass\""
            );
            assert_eq!(matched(&rules, "", content_type, body), want, "{target}");
        }
    }

    #[test]
    fn a_path_argument_has_no_php_name() {
        for multiphase in [false, true] {
            let mut parser = crate::seclang::Parser::new();
            parser.config_mut().multiphase_evaluation = multiphase;
            parser
                .from_string(
                    "SecRule ARGS:user_id|ARGS:/_id$/|ARGS_NAMES:user_id \"@unconditionalMatch\" \"id:1,phase:2,pass\"",
                )
                .expect("test rules compile");
            let mut tx = parser.into_waf().expect("test WAF compiles").new_transaction();
            tx.add_path_argument("user.id", "1");
            tx.process_request_headers();
            tx.process_request_body(b"");
            assert!(tx.matched_rules().is_empty(), "multiphase={multiphase}");
        }
    }

    /// The rule that interrupts the request headers phase of a transaction holding the GET `args` and `headers`.
    fn headers_phase_interrupt(rules: &str, args: &[(&str, &str)], headers: &[(&str, &str)]) -> Option<i32> {
        let mut parser = crate::seclang::Parser::new();
        parser.from_string(rules).expect("test rules compile");
        let waf = parser.into_waf().expect("test WAF compiles");
        let mut tx = waf.new_transaction();
        for (key, value) in args {
            tx.add_get_argument(key, value);
        }
        for (key, value) in headers {
            tx.add_request_header(key, value);
        }
        let interrupted = tx.process_request_headers().map(|item| item.rule_id);
        assert_eq!(
            interrupted.is_none(),
            tx.matched_rules().is_empty(),
            "only an interrupting rule matches in {rules}"
        );
        interrupted
    }

    const NAMES_EXCLUSION: &str = "SecRule ARGS|ARGS_NAMES \"@contains attack\" \"id:1,phase:2,deny\"\n\
                                   SecRuleUpdateTargetById 1 \"!ARGS_NAMES:/^profile/\"\n";

    #[test]
    fn names_exclusion_keeps_the_value_inspected() {
        for multiphase in [false, true] {
            assert_eq!(
                interrupting_rule(NAMES_EXCLUSION, multiphase, "/?profile=attack", b""),
                Some(1),
                "a names-only exclusion must not stop inspection of the value, multiphase={multiphase}"
            );
        }
    }

    #[test]
    fn inline_names_exclusion_keeps_the_value_inspected_under_multiphase() {
        let rules = "SecRule ARGS|ARGS_NAMES|!ARGS_NAMES:/^profile/ \"@contains attack\" \"id:1,phase:2,deny\"\n";
        assert_eq!(interrupting_rule(rules, true, "/?profile=attack", b""), Some(1));
    }

    #[test]
    fn value_exclusion_keeps_the_name_inspected_under_multiphase() {
        let rules = "SecRule ARGS|ARGS_NAMES|!ARGS:/^c/ \"@contains attack\" \"id:1,phase:2,deny\"\n";
        assert_eq!(
            interrupting_rule(rules, true, "/?cattack=1", b""),
            Some(1),
            "a value exclusion must not stop inspection of the name"
        );
    }

    const TAGGED_RULE: &str =
        "SecRequestBodyAccess On\nSecRule ARGS_NAMES|ARGS \"@contains attack\" \"id:7,phase:2,deny,tag:'t'\"\n";

    #[test]
    fn tag_names_exclusion_keeps_get_and_post_values_inspected_under_multiphase() {
        let rules = format!("{TAGGED_RULE}SecRuleUpdateTargetByTag t \"!ARGS_NAMES:/^filter\\[/\"\n");
        for multiphase in [false, true] {
            assert_eq!(
                interrupting_rule(&rules, multiphase, "/?filter[a]=attack", b""),
                Some(7),
                "GET value, multiphase={multiphase}"
            );
            assert_eq!(
                interrupting_rule(&rules, multiphase, "/", b"filter[a]=attack"),
                Some(7),
                "POST value, multiphase={multiphase}"
            );
        }
    }

    #[test]
    fn load_time_and_ctl_names_exclusions_agree_under_multiphase() {
        let ctl = format!(
            "SecAction \"id:1,phase:1,pass,nolog,ctl:ruleRemoveTargetById=7;ARGS_NAMES:/^filter\\[/\"\n{TAGGED_RULE}"
        );
        let update = format!("{TAGGED_RULE}SecRuleUpdateTargetById 7 \"!ARGS_NAMES:/^filter\\[/\"\n");
        let by_ctl = interrupting_rule(&ctl, true, "/", b"filter[a]=attack");
        assert_eq!(by_ctl, Some(7), "the ctl path maps by family");
        assert_eq!(interrupting_rule(&update, true, "/", b"filter[a]=attack"), by_ctl);
    }

    #[test]
    fn regex_negation_and_pipe_inside_regex_are_parsed() {
        let mut map = Map::new(RuleVariable::Args);
        map.add("id_1", b"1");
        map.add("name", b"2");

        assert_eq!(matches("ARGS:/a|e/", RuleVariable::Args, &map), ["2"]);
        assert_eq!(matches("ARGS|!ARGS:/^id_/", RuleVariable::Args, &map), ["2"]);
    }

    #[test]
    fn accepts_xml_and_json_paths() {
        assert_eq!(parsed("XML:/*|JSON:a.b").len(), 2);
        assert_eq!(parsed("REQUEST_XML:/*").len(), 1);

        // Names parse case-insensitively, so every spelling must take the path branch.
        // `/*` only survives it: the generic key parser reads it as an unterminated regex.
        assert_eq!(parsed("xml:/*|json:a.b").len(), 2);
        assert_eq!(parsed("Request_Xml:/*").len(), 1);

        // The guard covers only those three names: another variable, however cased, still
        // reaches the generic key parser, including pipes inside its regex.
        let mut args = Map::new(RuleVariable::Args);
        args.add("id_1", b"1");
        args.add("name", b"2");
        assert_eq!(matches("args:/a|e/", RuleVariable::Args, &args), ["2"]);
    }

    #[test]
    fn response_xml_selectors_keep_the_generic_key_parser() {
        let mut xml = Map::new(RuleVariable::ResponseXML);
        xml.add("a|b", b"regex");
        xml.add("aa", b"literal");

        // `RESPONSE_XML` is never populated (`internal/variables/variables.go:592`, "Not
        // Implemented yet"), so it keeps the generic parser. A regex with an escaped pipe
        // stays intact instead of being cut into a path plus a stray variable name.
        assert_eq!(
            matches("RESPONSE_XML:/a\\|b/", RuleVariable::ResponseXML, &xml),
            ["regex"]
        );
        // A quoted key keeps its literal text, quotes stripped.
        assert_eq!(
            matches("RESPONSE_XML:'aa'", RuleVariable::ResponseXML, &xml),
            ["literal"]
        );
        // `/*` is therefore not a path for this variable; the generic parser rejects it.
        assert!(parse_variables("RESPONSE_XML:/*").is_err());
    }

    #[test]
    fn keyless_negated_variables_match_go_selector_semantics() {
        // Go appends an empty-key exception for a keyless negation, which filters every
        // key of an already-added selector of the same variable
        // (`internal/corazawaf/transaction.go:684-698`), in count mode too. Before any
        // selector of that variable the exception attaches to nothing, so `!ARGS|ARGS`
        // still selects, and a different variable's selector is unaffected.
        for (rule, expected) in [
            ("SecRule !ARGS \"@rx x\" \"id:1,phase:1,deny\"", None),
            // The empty-key exception filters every key: the rule selects nothing.
            ("SecRule ARGS|!ARGS \"@rx x\" \"id:2,phase:1,deny\"", None),
            ("SecRule !ARGS|ARGS \"@rx x\" \"id:3,phase:1,deny\"", Some(3)),
            ("SecRule ARGS_GET|!ARGS \"@rx x\" \"id:4,phase:1,deny\"", Some(4)),
        ] {
            let rules = format!("SecRuleEngine On\n{rule}");
            assert_eq!(headers_phase_interrupt(&rules, &[("q", "x")], &[]), expected, "{rule}");
        }
    }

    #[test]
    fn keyless_negated_variables_filter_count_mode_like_go() {
        // Go's count mode applies the same empty-key exception: `&ARGS|!ARGS` counts 0.
        let rules = "SecRuleEngine On\nSecRule &ARGS|!ARGS \"@eq 0\" \"id:5,phase:1,deny\"";
        assert_eq!(
            headers_phase_interrupt(rules, &[("q", "x"), ("z", "x")], &[]),
            Some(5),
            "{rules}"
        );
    }

    #[test]
    fn request_xml_selector_selects_the_root_children() {
        let mut xml = Map::new(RuleVariable::RequestXML);
        xml.add("/*", b"superuser & guest");
        xml.add("//@*", b"admin");

        // Go marks REQUEST_XML selectable (`internal/variables/variables.go:594`), so the
        // selector compiles, and the name is case-insensitive.
        for selector in ["REQUEST_XML:/*", "request_xml:/*", "Request_Xml:/*"] {
            assert_eq!(parse_variables(selector).map(|variables| variables.len()), Ok(1));
            assert_eq!(matches(selector, RuleVariable::RequestXML, &xml), ["superuser & guest"]);
        }

        // Single-value collections stay unselectable.
        assert!(parse_variables("REQUEST_XML:foo").is_ok());
        assert!(parse_variables("REQUEST_URI:foo").is_err());
    }

    #[test]
    fn chained_rules_select_with_the_written_patterns() {
        for (first_selector, id, expected) in [
            ("/^\\S+$/", 90, Some(90)),
            ("/^\\s+$/", 92, None),
            ("/.*/", 91, Some(91)),
        ] {
            let rules = format!(
                "SecRule REQUEST_HEADERS:{first_selector} \"@unconditionalMatch\" \"id:{id},phase:1,deny,chain\"\n\
                 SecRule REQUEST_HEADERS:/^host$/ \"@unconditionalMatch\" \"\""
            );
            assert_eq!(
                headers_phase_interrupt(&rules, &[], &[("Host", "example")]),
                expected,
                "{rules}"
            );
        }
    }

    #[test]
    fn rejects_invalid_and_non_selectable_variables() {
        assert!(parse_variables("").is_err());
        assert!(parse_variables("INVALID_VAR").is_err());
        assert!(parse_variables("REQUEST_URI:foo").is_err());
        assert!(parse_variables("REQUEST_URI://").is_err());
        assert!(parse_variables("URI_PARSE_ERROR:foo").is_err());
        assert_eq!(
            parse_variables("URI_PARSE_ERROR").map(|variables| variables.len()),
            Ok(1)
        );
        assert_eq!(
            parse_variables("REQUEST_URI:/foo/").err(),
            parse_variables("REQUEST_URI:foo").err()
        );
        // A keyless negation is accepted: the spec stays, with an exception for every key.
        assert_eq!(parsed("ARGS|!ARGS").len(), 1);
        assert!(parse_variables("ARGS:/[/").is_err());
        assert!(parse_variables("ARGS:/^id$").is_err());
        assert!(parse_variables("ARGS:/^id$/!ARGS:secret").is_err());
    }

    #[test]
    fn preserves_upstream_quoting_and_terminal_delimiter_behavior() {
        let mut args = Map::new(RuleVariable::Args);
        args.add("id", b"123");

        assert_eq!(matches("ARGS:'id'", RuleVariable::Args, &args), ["123"]);
        assert_eq!(parsed("ARGS:'id'|TX").len(), 2);
        assert_eq!(matches("ARGS:'id'|TX", RuleVariable::Args, &args), ["123"]);
        assert!(parse_variables("ARGS:'id").is_err());
        assert_eq!(parsed("ARGS:'/a/'|TX").len(), 2);
        assert!(parse_variables("ARGS:'/a/|TX").is_err());
        assert!(parse_variables("ARGS|ARGS:").is_err());
    }
}
