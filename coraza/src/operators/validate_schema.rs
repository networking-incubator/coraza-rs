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
// Copyright 2024 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//! The `@validateSchema` operator: validate a JSON document against a schema.
//!
//! Ported from `internal/operators/validate_schema.go` in Coraza v3.8.1. A
//! match means the document violates the schema. The document comes from
//! `TX.json_response_body` from phase 4 on, otherwise from
//! `TX.json_request_body` from phase 2 on, and otherwise from the inspected
//! value; an empty document is never a violation.
//!
//! Divergences from Go:
//!
//! - The schema path must be relative, contain no `..` component, and end in `.json`, and the schema is read through
//!   the rule-data source, which rejects names that leave its root. Go reads it through `fs.ReadFile` with whatever
//!   root filesystem the embedder passed, which is permissive by default. A multi-tenant deployment cannot rely on
//!   that.
//! - A schema larger than [`SCHEMA_CAP`] is rejected instead of compiled.
//! - Errors name the failing step but never quote the schema, so a rejected schema cannot echo its contents into a log.
//! - Every schema is compiled as 2020-12, as Go's pinned `kaptinlin/jsonschema` compiler does: it parses `$schema` but
//!   never consults it. An unknown `$schema` still loads, and a draft-07-only keyword shape such as tuple `items` or a
//!   boolean `exclusiveMinimum` is a compile error.
//! - `format` is not asserted in either engine: Go's compiler keeps `AssertFormat` off (`compiler.go:65`), and 2020-12
//!   makes `format` an annotation here, so `"format": "email"` accepts `not-an-email`. A schema that declares
//!   draft-04/6/7 changes nothing, because `$schema` cannot select a dialect.
//! - The engine is this crate's `jsonschema`, not Go's `kaptinlin/jsonschema`, and external `$ref` targets are not
//!   resolved: the `resolve-file` and `resolve-http` features stay off, so a reference to another document fails at
//!   compile time instead of reading an arbitrary path or URL.
//! - `pattern` uses `fancy-regex`, whose backtracking and size limits turn a match that cannot complete into a
//!   violation rather than a pass, so a pathological pattern fails closed.
//!
//! `shortcut:` each operator compiles its own schema, where Go shares one
//! compilation per schema content through its memoizer; upgrade if rules
//! reference large schemas many times.

use std::{
    ffi::OsStr,
    path::{Component, Path},
};

use jsonschema::{Draft, Validator};
use serde_json::Value;

use crate::{
    operators::{Operator, Outputs},
    rule_data::RuleData,
    transaction::Transaction,
    types::{RulePhase, RuleVariable},
};

/// Largest schema accepted, in bytes read from the rule-data source.
pub const SCHEMA_CAP: u64 = 1024 * 1024;

/// Validates JSON documents against a compiled JSON Schema.
#[derive(Debug, Clone)]
pub struct ValidateSchema {
    /// The schema compiled once, as Go does when it creates the operator.
    validator: Validator,
}

impl ValidateSchema {
    /// Load and compile the JSON Schema `base_dir/argument` through `rule_data`.
    ///
    /// # Errors
    ///
    /// Returns an error when `argument` is empty, escapes `base_dir`, names a
    /// file whose extension is not `.json`, is larger than [`SCHEMA_CAP`],
    /// cannot be read, or does not contain a valid JSON Schema.
    pub fn new(base_dir: &Path, argument: &str, rule_data: &dyn RuleData) -> Result<Self, String> {
        let relative = schema_path(argument)?;
        let bytes = rule_data
            .read(&base_dir.join(relative))
            .map_err(|error| format!("reading schema: {error}"))?;
        if bytes.len() as u64 > SCHEMA_CAP {
            return Err(format!("schema file is larger than {SCHEMA_CAP} bytes"));
        }
        Self::from_bytes(&bytes)
    }

    /// Compile a schema from its raw bytes.
    fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let schema: Value =
            serde_json::from_slice(bytes).map_err(|error| format!("validating schema as JSON: {error}"))?;
        // Go's compiler never reads `$schema`: every schema is 2020-12, so pin the
        // draft instead of letting this engine auto-detect one.
        // The compiler's own message quotes the offending schema fragment.
        let Ok(validator) = jsonschema::options().with_draft(Draft::Draft202012).build(&schema) else {
            return Err("compiling JSON schema failed".to_owned());
        };
        Ok(Self { validator })
    }
}

impl Operator for ValidateSchema {
    fn evaluate(&self, tx: &Transaction, input: &[u8], _out: &mut Outputs) -> bool {
        if let Some(body) = current_json_body(tx) {
            return !is_valid(&self.validator, body.as_bytes());
        }
        !input.is_empty() && !is_valid(&self.validator, input)
    }
}

/// Validate a schema argument and return it as a path relative to the root.
fn schema_path(argument: &str) -> Result<&Path, String> {
    if argument.is_empty() {
        return Err("missing schema file path".to_owned());
    }

    let relative = Path::new(argument);
    if relative
        .components()
        .any(|component| !matches!(component, Component::Normal(_) | Component::CurDir))
    {
        return Err("schema path must stay inside the configured root".to_owned());
    }

    let extension = relative
        .extension()
        .and_then(OsStr::to_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    if extension != "json" {
        return Err(format!("unsupported schema type: {extension}, only JSON is supported"));
    }
    Ok(relative)
}

/// The JSON document stored on the transaction for the current phase.
///
/// Mirrors Go's phase checks: the response body is read from phase 4 on, and
/// the request body from phase 2 on when no response body is stored.
fn current_json_body(tx: &Transaction) -> Option<String> {
    let phase = tx.last_phase()?;
    if phase >= RulePhase::ResponseBody
        && let Some(body) = tx.get_variable(RuleVariable::TX, Some("json_response_body"))
        && !body.is_empty()
    {
        return Some(body);
    }
    if phase >= RulePhase::RequestBody
        && let Some(body) = tx.get_variable(RuleVariable::TX, Some("json_request_body"))
        && !body.is_empty()
    {
        return Some(body);
    }
    None
}

/// Whether `data` is JSON that satisfies `validator`.
///
/// A matcher that cannot complete, such as a `pattern` that trips the regex
/// engine's backtrack or size limit, counts as a violation, so a pathological
/// schema fails closed.
fn is_valid(validator: &Validator, data: &[u8]) -> bool {
    serde_json::from_slice::<Value>(data).is_ok_and(|instance| validator.is_valid(&instance))
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "validateSchema tests use fixed schemas")]
mod tests {
    use std::path::Path;

    use super::{SCHEMA_CAP, ValidateSchema};
    use crate::{
        operators::{Operator as _, OperatorContext, OperatorEnum, Outputs},
        rule_data::Memory,
        transaction::Transaction,
        types::RulePhase,
    };

    const SCHEMA: &str = r#"{
        "type": "object",
        "properties": {"name": {"type": "string"}, "age": {"type": "number"}},
        "required": ["name", "age"]
    }"#;
    const VALID: &[u8] = br#"{"name": "John", "age": 30}"#;
    const MISSING_AGE: &[u8] = br#"{"name": "John"}"#;

    /// Load `contents` as `schema.json` from a memory source.
    fn load(contents: &str) -> Result<ValidateSchema, String> {
        let data = Memory::new([("schema.json".to_owned(), contents.as_bytes().to_vec())]);
        ValidateSchema::new(Path::new(""), "schema.json", &data)
    }

    fn evaluate(operator: &ValidateSchema, input: &[u8]) -> bool {
        evaluate_on(operator, &Transaction::new("validate-schema"), input)
    }

    fn evaluate_on(operator: &ValidateSchema, tx: &Transaction, input: &[u8]) -> bool {
        operator.evaluate(tx, input, &mut Outputs::default())
    }

    #[test]
    fn only_a_malformed_or_non_conforming_document_is_a_violation() {
        let operator = load(SCHEMA).unwrap();
        for (case, document, violation) in [
            ("valid document", VALID, false),
            ("missing age", MISSING_AGE, true),
            ("malformed JSON", b"{oops", true),
            ("empty document", b"", false),
        ] {
            assert_eq!(evaluate(&operator, document), violation, "{case}");
        }
    }

    #[test]
    fn a_missing_schema_file_is_an_error() {
        let error = ValidateSchema::new(Path::new(""), "missing.json", &Memory::default()).unwrap_err();
        assert!(error.starts_with("reading schema:"), "{error}");
    }

    #[test]
    fn an_empty_schema_path_is_an_error() {
        assert_eq!(
            ValidateSchema::new(Path::new(""), "", &Memory::default()).unwrap_err(),
            "missing schema file path"
        );
    }

    #[test]
    fn a_non_json_schema_is_an_error() {
        let data = Memory::new([("schema.xml".to_owned(), Vec::new())]);
        assert_eq!(
            ValidateSchema::new(Path::new(""), "schema.xml", &data).unwrap_err(),
            "unsupported schema type: xml, only JSON is supported"
        );
    }

    #[test]
    fn a_malformed_schema_is_an_error() {
        let error = load(r#"{"type": "#).unwrap_err();
        assert!(error.starts_with("validating schema as JSON:"), "{error}");
    }

    #[test]
    fn a_schema_that_does_not_compile_is_an_error_without_echoing_it() {
        let error = load(r#"{"type": "secret-marker"}"#).unwrap_err();
        assert_eq!(error, "compiling JSON schema failed");
        assert!(!error.contains("secret-marker"), "the error must not quote the schema");
    }

    #[test]
    fn an_absolute_schema_path_is_rejected() {
        for argument in ["/etc/passwd", "/etc/coraza-schema.json", "/schema.json"] {
            assert_eq!(
                ValidateSchema::new(Path::new(""), argument, &Memory::default()).unwrap_err(),
                "schema path must stay inside the configured root",
                "{argument} must not leave the root"
            );
        }
    }

    #[test]
    fn a_parent_directory_schema_path_is_rejected() {
        for argument in ["../schema.json", "schemas/../../schema.json", "./../schema.json"] {
            assert_eq!(
                ValidateSchema::new(Path::new(""), argument, &Memory::default()).unwrap_err(),
                "schema path must stay inside the configured root",
                "{argument} must not leave the root"
            );
        }
    }

    #[test]
    fn a_schema_larger_than_the_cap_is_rejected() {
        let contents = " ".repeat(usize::try_from(SCHEMA_CAP).unwrap() + 1);
        let data = Memory::new([("schema.json".to_owned(), contents.into_bytes())]);
        assert_eq!(
            ValidateSchema::new(Path::new(""), "schema.json", &data).unwrap_err(),
            format!("schema file is larger than {SCHEMA_CAP} bytes")
        );
    }

    #[test]
    fn a_schema_without_a_dialect_is_2020_12() {
        // `dependentRequired` is a 2020-12 keyword: a document without a
        // `$schema` is compiled as 2020-12, so it is enforced.
        let operator = load(r#"{"dependentRequired": {"name": ["age"]}}"#).unwrap();
        assert!(
            evaluate(&operator, br#"{"name": "John"}"#),
            "2020-12 keywords must be enforced"
        );
        assert!(
            !evaluate(&operator, VALID),
            "a document that satisfies the dependency must not match"
        );
    }

    #[test]
    fn an_unknown_schema_still_loads_as_2020_12() {
        // Go's compiler parses `$schema` but never consults it, so an unknown
        // dialect changes nothing: the 2020-12 keywords are still enforced.
        let operator = load(
            r#"{
                "$schema": "https://example.invalid/nonexistent-dialect",
                "dependentRequired": {"name": ["age"]}
            }"#,
        )
        .unwrap();
        assert!(
            evaluate(&operator, br#"{"name": "John"}"#),
            "an unknown $schema must not disable 2020-12 keywords"
        );
        assert!(!evaluate(&operator, VALID), "a satisfied dependency must not match");
    }

    #[test]
    fn a_draft_07_only_keyword_shape_is_a_compile_error() {
        // Go's compiler is hard-wired to 2020-12: tuple `items` and a boolean
        // `exclusiveMinimum` cannot be decoded and fail the compile step.
        for schema in [
            r#"{
                "$schema": "http://json-schema.org/draft-07/schema#",
                "type": "array",
                "items": [{"type": "string"}, {"type": "number"}]
            }"#,
            r#"{
                "$schema": "http://json-schema.org/draft-04/schema#",
                "minimum": 5,
                "exclusiveMinimum": true
            }"#,
        ] {
            assert_eq!(
                load(schema).unwrap_err(),
                "compiling JSON schema failed",
                "{schema} must not load"
            );
        }
    }

    #[test]
    fn format_is_an_annotation_in_every_dialect() {
        // Go's compiler keeps `AssertFormat` off and 2020-12 makes `format` an
        // annotation, so an invalid address is no violation whatever `$schema`
        // declares.
        for dialect in [
            "",
            r#""$schema": "http://json-schema.org/draft-07/schema#","#,
            r#""$schema": "https://json-schema.org/draft/2020-12/schema","#,
        ] {
            let schema = format!(r#"{{{dialect}"type": "string", "format": "email"}}"#);
            let operator = load(&schema).unwrap();
            let matched = evaluate(&operator, br#""not-an-email""#);
            assert!(!matched, "format must not be asserted ({dialect:?}): {schema}");
        }
    }

    #[test]
    fn the_operator_is_registered_under_its_name() {
        let data = Memory::new([("schema.json".to_owned(), SCHEMA.as_bytes().to_vec())]);
        let datasets = crate::operators::Datasets::new();
        let context = OperatorContext {
            base_dir: Path::new(""),
            datasets: &datasets,
            custom: None,
            rule_data: &data,
        };
        assert!(matches!(
            OperatorEnum::with_context("validateSchema", "schema.json", &context),
            Ok(OperatorEnum::ValidateSchema(_))
        ));
    }

    #[test]
    fn the_phase_selects_the_stored_json_body() {
        let operator = load(SCHEMA).unwrap();
        let mut tx = Transaction::new("validate-schema");
        tx.set_tx_variable("json_request_body", MISSING_AGE);
        tx.process_request_headers();

        // Phase 1 does not read the stored request body.
        assert_eq!(tx.last_phase(), Some(RulePhase::RequestHeaders));
        assert!(
            !evaluate_on(&operator, &tx, b""),
            "phase 1 must ignore TX.json_request_body"
        );

        tx.process_request_body(b"");
        assert_eq!(tx.last_phase(), Some(RulePhase::RequestBody));
        assert!(
            evaluate_on(&operator, &tx, b""),
            "phase 2 must read the stored request body"
        );
    }

    #[test]
    fn the_response_body_wins_from_phase_four() {
        let operator = load(SCHEMA).unwrap();
        let mut tx = Transaction::new("validate-schema");
        tx.set_tx_variable("json_request_body", VALID);
        tx.set_tx_variable("json_response_body", MISSING_AGE);
        tx.process_request_headers();
        tx.process_request_body(b"");

        // Phase 2 reads only the request body, which is valid.
        assert!(!evaluate_on(&operator, &tx, b""), "phase 2 must read the request body");

        tx.process_response_headers(200, "HTTP/1.1");
        assert_eq!(tx.last_phase(), Some(RulePhase::ResponseHeaders));
        assert!(
            !evaluate_on(&operator, &tx, b""),
            "phase 3 must not read the response body"
        );

        tx.process_response_body(b"");
        assert_eq!(tx.last_phase(), Some(RulePhase::ResponseBody));
        assert!(
            evaluate_on(&operator, &tx, b""),
            "phase 4 must prefer the stored response body"
        );
    }

    #[test]
    fn the_inspected_value_is_used_when_no_body_is_stored() {
        let operator = load(SCHEMA).unwrap();
        let mut tx = Transaction::new("validate-schema");
        tx.process_request_headers();
        tx.process_request_body(b"");
        assert_eq!(tx.last_phase(), Some(RulePhase::RequestBody));
        assert!(!evaluate_on(&operator, &tx, VALID), "valid value must not match");
        assert!(evaluate_on(&operator, &tx, MISSING_AGE), "invalid value must match");
    }

    #[test]
    fn the_schema_path_is_relative_to_the_base_dir() {
        let data = Memory::new([("schemas/api.json".to_owned(), SCHEMA.as_bytes().to_vec())]);
        let operator = ValidateSchema::new(Path::new(""), "schemas/api.json", &data).unwrap();
        assert!(!evaluate(&operator, VALID), "nested schema must load");
    }

    #[test]
    fn a_missing_file_and_an_escaping_name_report_their_step() {
        let data = Memory::new([("schema.json".to_owned(), SCHEMA.as_bytes().to_vec())]);
        assert_eq!(
            ValidateSchema::new(Path::new(""), "missing.json", &data).unwrap_err(),
            "reading schema: rule data has no file 'missing.json'"
        );
        assert_eq!(
            ValidateSchema::new(Path::new(""), "../schema.json", &data).unwrap_err(),
            "schema path must stay inside the configured root"
        );
    }
}
