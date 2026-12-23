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

//! Parses operator expressions used by `SecRule` directives.

use winnow::{
    combinator::{alt, opt, preceded},
    error::EmptyError,
    prelude::*,
    token::{rest, take_till},
};

use crate::{
    operators::{OperatorContext, OperatorEnum},
    rules::RuleOperator,
    seclang::CompileError,
};

/// The result of parsing an operator expression.
type ParseResult<T> = Result<T, CompileError>;

/// Operators other than `@rx` that compare their argument as text, trailing blanks included.
const TEXT_OPERATORS: [&str; 6] = ["within", "contains", "strmatch", "streq", "beginswith", "endswith"];

/// Parse an operator expression with default file and dataset settings.
#[cfg(test)]
fn parse_operator(input: &str) -> ParseResult<RuleOperator> {
    parse_operator_in(input, &OperatorContext::default(), &mut Vec::new())
}

/// Parse an operator expression using the provided file and dataset settings.
///
/// A trailing blank of the argument is kept for `@rx` and the [`TEXT_OPERATORS`], and
/// dropped for the others. It is easy to overlook, so it adds a message to `warnings`,
/// except for `@rx`, where rule sets use it on purpose.
pub(crate) fn parse_operator_in(
    input: &str,
    context: &OperatorContext<'_>,
    warnings: &mut Vec<String>,
) -> ParseResult<RuleOperator> {
    let OperatorSpec {
        function,
        name,
        argument,
    } = operator_spec
        .parse(input.trim_start())
        .map_err(|_error| CompileError::new("failed to parse operator syntax".to_owned()))?;

    let argument = if TEXT_OPERATORS.iter().any(|text| name.eq_ignore_ascii_case(text)) {
        if argument.ends_with(char::is_whitespace) {
            warnings.push(format!(
                "{function} argument ends in a blank, which is part of the text to compare; remove it if it is not \
                 intended: {argument:?}"
            ));
        }
        argument
    } else if name.eq_ignore_ascii_case("rx") {
        argument
    } else {
        argument.trim_end()
    };

    let negated = function.starts_with('!');
    let operator = OperatorEnum::with_context(name, argument, context)
        .and_then(|operator| {
            if negated {
                operator.for_negated_rule(argument)
            } else {
                Ok(operator)
            }
        })
        .map_err(|error| CompileError::new(format!("failed to create @{name} operator: {error}")))?;

    Ok(RuleOperator::new(operator, negated))
}

/// Operator syntax after splitting its function name from its argument.
#[derive(Debug, PartialEq, Eq)]
struct OperatorSpec<'a> {
    /// `@NAME` or `!@NAME`, or the implicit `@rx` form.
    function: &'a str,
    /// Operator name without `@`.
    name: &'a str,
    /// Operator argument without leading blanks.
    argument: &'a str,
}

/// Parse `[!]@NAME[ ARGUMENT]`, or `[!]ARGUMENT` as an implicit `@rx`.
///
/// The operator name ends at the first ASCII space, matching Go Coraza.
fn operator_spec<'i>(input: &mut &'i str) -> winnow::Result<OperatorSpec<'i>, EmptyError> {
    let explicit = (
        preceded((opt('!'), '@'), take_till(0.., ' ')).with_taken(),
        opt(preceded(' ', rest)),
    )
        .map(
            |((name, function), argument): ((&str, &str), Option<&str>)| OperatorSpec {
                function: function.trim_end(),
                name: name.trim_end(),
                argument: argument.unwrap_or_default().trim_start(),
            },
        );
    let implicit = (opt('!'), rest).map(|(negation, argument): (Option<_>, &str)| OperatorSpec {
        function: if negation.is_some() { "!@rx" } else { "@rx" },
        name: "rx",
        argument: argument.trim_start(),
    });
    alt((explicit, implicit)).parse_next(input)
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "operator parser tests use fixed valid inputs")]
mod tests {
    use winnow::Parser as _;

    use super::{operator_spec, parse_operator};
    use crate::{operators::Outputs, transaction::Transaction};

    fn matches(input: &str, value: &str) -> bool {
        parse_operator(input)
            .unwrap()
            .evaluate(&Transaction::new("test"), value.as_bytes(), &mut Outputs::default())
    }

    fn spec(input: &str) -> (&str, &str, &str) {
        let spec = operator_spec.parse(input).unwrap();
        (spec.function, spec.name, spec.argument)
    }

    #[test]
    fn parses_implicit_rx_and_negation() {
        assert_eq!(spec(""), ("@rx", "rx", ""));
        assert_eq!(spec("attack"), ("@rx", "rx", "attack"));
        assert_eq!(spec("!"), ("!@rx", "rx", ""));
        assert_eq!(spec("! attack"), ("!@rx", "rx", "attack"));
        assert!(matches("attack", "an attack"));
        assert!(matches("!attack", "benign"));
        assert!(!matches("!attack", "an attack"));
    }

    #[test]
    fn parses_explicit_operator_and_preserves_argument_spaces() {
        assert_eq!(spec("@rx attack"), ("@rx", "rx", "attack"));
        assert_eq!(spec("!@rx attack"), ("!@rx", "rx", "attack"));
        assert_eq!(spec("@pm"), ("@pm", "pm", ""));
        assert!(matches("@rx   attack   pattern", "attack   pattern"));
        assert!(!matches("@rx   attack   pattern", "attack pattern"));
    }

    #[test]
    fn a_trailing_blank_belongs_to_a_compared_argument_only() {
        for (expression, value, expected) in [
            ("@streq a ", "a ", true),
            ("@streq a ", "a", false),
            ("  @streq   a\t", "a\t", true),
            ("@streq  ", "", true),
            ("@within .bak .config ", ".config ", true),
            ("@contains or ", "for", false),
            ("@strmatch or ", "for", false),
            ("!@beginsWith Bearer ", "Bearerx", true),
            ("!@BEGINSWITH Bearer ", "Bearer x", false),
            ("@endsWith .exe ", "x.exe ", true),
            ("@rx ^a ", "ab", false),
            ("!@RX ^a ", "ab", true),
            ("^a ", "ab", false),
            ("!^a ", "ab", true),
            // A kept blank would add an empty phrase, which matches every value.
            ("@pm foo bar ", "x", false),
            ("@restpath /a/{id} ", "/a/1", true),
            ("@eq 5 ", "5", true),
        ] {
            assert_eq!(matches(expression, value), expected, "{expression:?} on {value:?}");
        }
    }

    #[test]
    fn a_trailing_blank_that_is_easy_to_overlook_warns() {
        for (expression, warns) in [
            ("@streq a ", true),
            ("!@within a b ", true),
            ("@Contains a\t", true),
            ("@strmatch a ", true),
            ("@beginsWith a ", true),
            ("@endsWith a ", true),
            ("@streq  a", false),
            ("@streq  ", false),
            ("@rx a ", false),
            ("a ", false),
            ("@pm a ", false),
        ] {
            let mut parser = crate::seclang::Parser::new();
            parser
                .from_string(&format!("SecRule ARGS \"{expression}\" \"id:1,phase:1,pass\""))
                .unwrap();
            let warned = parser
                .warnings()
                .iter()
                .any(|warning| warning.contains("ends in a blank"));
            assert_eq!(warned, warns, "{expression:?}: {:?}", parser.warnings());
        }
    }

    #[test]
    fn operator_name_ends_at_ascii_space() {
        assert_eq!(spec("@rx\tattack"), ("@rx\tattack", "rx\tattack", ""));
        assert_eq!(spec("@rx\t attack"), ("@rx", "rx", "attack"));
    }

    #[test]
    fn unknown_explicit_operator_returns_compile_error() {
        let error = parse_operator("@unknownop test").unwrap_err();
        assert!(error.message.contains("unknown operator"));
    }

    #[test]
    fn operator_lookup_is_case_insensitive() {
        for expression in ["@RX attack", "@rx attack", "@Rx attack"] {
            assert!(matches(expression, "an attack"), "{expression}");
        }
    }

    #[test]
    fn negated_rx_anchors_the_whole_value() {
        assert!(matches("@rx ^b$", "a\nb\nc"), "a positive rule keeps per-line anchors");
        for expression in ["!@rx ^b$", "!@RX ^b$", "!^b$"] {
            assert!(
                matches(expression, "a\nb\nc"),
                "{expression}: one matching line is not the value"
            );
            assert!(!matches(expression, "b"), "{expression}");
        }
    }

    /// `!@rx ^[0-9]+$` is an allow-list: it must fire unless the whole value is digits.
    #[test]
    fn negated_anchored_rx_must_see_the_whole_value() {
        let interrupting_rule = |value: &str| {
            let mut parser = crate::seclang::Parser::new();
            parser
                .from_string("SecRuleEngine On\nSecRule ARGS:id \"!@rx ^[0-9]+$\" \"id:1,phase:1,deny\"")
                .unwrap();
            let waf = parser.compile().unwrap();
            let mut tx = waf.new_transaction_with_id("negated-rx");
            tx.add_get_argument("id", value);
            tx.process_request_headers().map(|interruption| interruption.rule_id)
        };
        assert_eq!(interrupting_rule("123"), None, "digits pass");
        assert_eq!(interrupting_rule("abc"), Some(1), "a non-number is refused");
        assert_eq!(
            interrupting_rule("123\n' OR 1=1--"),
            Some(1),
            "a harmless first line must not satisfy the allow-list"
        );
        assert_eq!(interrupting_rule("<script>\n1"), Some(1), "nor a harmless last line");
    }
}
