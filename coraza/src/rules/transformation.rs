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

//! Transformation pipeline for rule evaluation.
//!
//! This module implements transformation chains that apply multiple transformations
//! sequentially to input values before operator matching. Transformations can be
//! chained together (e.g., `t:lowercase,urlDecode`) and are applied in order.
//!
//! Values pass from one transformation to the next as bytes, so that one can produce
//! bytes that aren't UTF-8 (`t:sha1`, `t:urlDecode` of `%ff`) for the next
//! (`t:hexEncode`). The chain returns bytes to the operator; lossy UTF-8 conversion
//! applies only when a text view is needed, not before matching.
//!
//! # Modes
//!
//! - **Simple Mode**: Apply transformations in sequence, returning the final value
//! - **Multi-Match Mode**: Collect all intermediate transformed values for matching

use std::{borrow::Cow, sync::Arc};

use crate::{
    collection::allocation_bytes,
    transformations::{
        CustomTransformation, Transformation, TransformationError, TransformationResult, cmd_line, cmd_line_go,
        cmd_line_powershell, cmd_line_primary,
    },
};

/// Built-in function pointers stay direct; dynamic dispatch is limited to custom entries.
#[derive(Clone)]
pub(crate) enum TransformationFunction {
    /// A built-in function pointer, with no dynamic dispatch.
    Builtin(Transformation),
    /// The built-in `t:cmdLine`, which a rule reads again where a backtick makes its output ambiguous. An embedder
    /// that registers its own `cmdline` gets [`Self::Custom`] and no second reading.
    CmdLine,
    /// An embedder-supplied transformation.
    Custom(Arc<dyn CustomTransformation>),
}

/// A reading of `t:cmdLine` besides [`cmd_line`], which a rule evaluates when its first reading missed on a value
/// with a backtick, in this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CmdLineReading {
    /// Go Coraza's: every backtick is kept.
    Go,
    /// `PowerShell`'s: an escape that is whitespace or ends a statement is a space.
    PowerShell,
}

impl CmdLineReading {
    /// The readings, in the order a rule tries them: the order of a slot's alternates.
    pub(crate) const ALL: [Self; 2] = [Self::Go, Self::PowerShell];
}

impl TransformationFunction {
    /// Apply the selected implementation to one value.
    #[inline]
    fn apply(&self, input: &[u8]) -> TransformationResult {
        match self {
            Self::Builtin(function) => function(input),
            Self::CmdLine => cmd_line(input),
            Self::Custom(transformation) => transformation.transform(input),
        }
    }

    /// [`Self::apply`], and whether `t:cmdLine` found a backtick in the value.
    #[inline]
    fn apply_primary(&self, input: &[u8]) -> (TransformationResult, bool) {
        match self {
            Self::CmdLine => {
                let (transformed, changed, saw_backtick) = cmd_line_primary(input);
                ((transformed, changed, None), saw_backtick)
            },
            Self::Builtin(_) | Self::Custom(_) => (self.apply(input), false),
        }
    }

    /// [`Self::apply`] with `t:cmdLine` read as `reading`. `None` when this is the `PowerShell` reading, which has
    /// nothing to say about the value: it reads as the first one does.
    fn apply_reading(&self, input: &[u8], reading: CmdLineReading) -> Option<TransformationResult> {
        match (self, reading) {
            (Self::CmdLine, CmdLineReading::Go) => Some(cmd_line_go(input)),
            (Self::CmdLine, CmdLineReading::PowerShell) => cmd_line_powershell(input),
            _ => Some(self.apply(input)),
        }
    }
}

/// A transformed input that can borrow the request or own its transformed bytes.
pub(crate) enum TransformationValue<'a> {
    /// The original collection bytes.
    Borrowed(&'a [u8]),
    /// A newly transformed value.
    Owned(Vec<u8>),
}

impl<'a> From<Cow<'a, [u8]>> for TransformationValue<'a> {
    fn from(value: Cow<'a, [u8]>) -> Self {
        match value {
            Cow::Borrowed(bytes) => Self::Borrowed(bytes),
            Cow::Owned(bytes) => Self::Owned(bytes),
        }
    }
}

impl TransformationValue<'_> {
    /// The bytes presented to the operator.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Borrowed(bytes) => bytes,
            Self::Owned(bytes) => bytes,
        }
    }

    /// Materialize only when the operator reports a match.
    pub(crate) fn into_owned(self) -> Vec<u8> {
        match self {
            Self::Borrowed(bytes) => bytes.to_vec(),
            Self::Owned(bytes) => bytes,
        }
    }
}

/// One value of a `multiMatch` rule: what the chain gave at one step, and the other readings of `t:cmdLine` at that
/// step, in the order of [`CmdLineReading::ALL`], that differ from it.
pub(crate) struct MultiMatchSlot<'a> {
    /// The value the first reading gives, or the first other reading when only that one changed at this step.
    pub(crate) primary: TransformationValue<'a>,
    /// What the rule evaluates when `primary` does not match, each only if it differs from the ones before it.
    pub(crate) alternates: [Option<Vec<u8>>; 2],
}

/// A transformation in the chain with its name for identification.
#[derive(Clone)]
struct NamedTransformation {
    /// Name used by SecLang and log output.
    name: String,
    /// Function that performs the transformation.
    function: TransformationFunction,
}

/// The transformation's name, as `t:` gives it, rather than a function address.
impl std::fmt::Debug for NamedTransformation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.name)
    }
}

/// A chain of transformations to apply sequentially.
///
/// Transformations are applied in the order they were added. The output of one
/// transformation becomes the input to the next. Errors are collected but don't
/// stop the chain from executing.
#[derive(Debug, Clone)]
pub struct TransformationChain {
    /// Transformations in application order.
    transformations: Vec<NamedTransformation>,
    /// Whether one of them is the built-in `t:cmdLine`.
    has_cmd_line: bool,
}

impl TransformationChain {
    /// Create a new empty transformation chain.
    pub fn new() -> Self {
        Self {
            transformations: Vec::new(),
            has_cmd_line: false,
        }
    }

    /// Add a transformation to the chain.
    ///
    /// Transformations are applied in the order they are added. A chain built with `add` reads a value once, whatever
    /// the function: the other readings of `t:cmdLine` belong to a rule's SecLang `t:cmdLine` (`add_cmd_line`).
    ///
    /// # Arguments
    ///
    /// * `name` - Name of the transformation (for logging/debugging)
    /// * `function` - The transformation function to apply
    ///
    /// # Returns
    ///
    /// Result indicating success or error if name is empty.
    ///
    /// # Errors
    ///
    /// Returns an error when `name` is empty.
    pub fn add(&mut self, name: impl Into<String>, function: Transformation) -> Result<(), String> {
        let name = name.into();
        if name.is_empty() {
            return Err("transformation name cannot be empty".to_owned());
        }

        self.transformations.push(NamedTransformation {
            name,
            function: TransformationFunction::Builtin(function),
        });
        Ok(())
    }

    /// Add the built-in `t:cmdLine`, which a rule reads again on Go's and `PowerShell`'s readings when the first misses
    /// on a value with a backtick (see `coraza/conformance/difference-ledger.md`). Only a SecLang `t:cmdLine` is added
    /// this way: a chain that [`Self::add`]s [`cmd_line`] by its function gets the first reading only, and so does an
    /// embedder's own `cmdline`.
    ///
    /// # Errors
    ///
    /// Returns an error when `name` is empty.
    pub(crate) fn add_cmd_line(&mut self, name: impl Into<String>) -> Result<(), String> {
        let name = name.into();
        if name.is_empty() {
            return Err("transformation name cannot be empty".to_owned());
        }

        self.has_cmd_line = true;
        self.transformations.push(NamedTransformation {
            name,
            function: TransformationFunction::CmdLine,
        });
        Ok(())
    }

    /// Add a custom transformation to the chain.
    ///
    /// # Errors
    ///
    /// Returns an error when `name` is empty.
    pub fn add_custom(
        &mut self,
        name: impl Into<String>,
        transformation: Arc<dyn CustomTransformation>,
    ) -> Result<(), String> {
        let name = name.into();
        if name.is_empty() {
            return Err("transformation name cannot be empty".to_owned());
        }

        self.transformations.push(NamedTransformation {
            name,
            function: TransformationFunction::Custom(transformation),
        });
        Ok(())
    }

    /// Bytes a copy of this chain allocates: its list and the name of each transformation. A custom transformation is
    /// shared with the original, not copied.
    pub(crate) fn allocated_bytes(&self) -> usize {
        self.transformations.iter().fold(
            allocation_bytes(
                self.transformations
                    .capacity()
                    .saturating_mul(size_of::<NamedTransformation>()),
            ),
            |total, transformation| total.saturating_add(allocation_bytes(transformation.name.capacity())),
        )
    }

    /// Clear all transformations from the chain.
    pub fn clear(&mut self) {
        self.transformations.clear();
        self.has_cmd_line = false;
    }

    /// Get the number of transformations in the chain.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.transformations.len()
    }

    /// Check if the chain is empty.
    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.transformations.is_empty()
    }

    /// Get the names of all transformations in the chain.
    #[cfg(test)]
    pub fn names(&self) -> Vec<&str> {
        self.transformations.iter().map(|t| t.name.as_str()).collect()
    }

    /// Apply all transformations in the chain sequentially.
    ///
    /// Each transformation's output becomes the next transformation's input.
    /// Errors are collected but don't stop execution.
    ///
    /// # Arguments
    ///
    /// * `input` - The input string to transform
    ///
    /// # Returns
    ///
    /// A tuple containing:
    /// - The final transformed string
    /// - A vector of transformation errors encountered (if any)
    pub fn apply(&self, input: &[u8]) -> (Vec<u8>, Vec<TransformationError>) {
        let (value, errors) = self.apply_cow(input);
        (value.into_owned(), errors)
    }

    /// Apply the chain while borrowing the input until a step produces output.
    pub(crate) fn apply_cow<'a>(&self, input: &'a [u8]) -> (Cow<'a, [u8]>, Vec<TransformationError>) {
        let (value, _saw_backtick, errors) = self.apply_primary_cow(input);
        (value, errors)
    }

    /// [`Self::apply_cow`], and whether a `t:cmdLine` step found a backtick in the value it was given, which can be one
    /// an earlier step made (`t:urlDecodeUni` of `%60`). That is when a rule that missed reads the value again with
    /// [`Self::apply_cmd_line_fallback`].
    pub(crate) fn apply_primary_cow<'a>(&self, input: &'a [u8]) -> (Cow<'a, [u8]>, bool, Vec<TransformationError>) {
        if self.transformations.is_empty() {
            return (Cow::Borrowed(input), false, Vec::new());
        }

        let mut value = Cow::Borrowed(input);
        let mut saw_backtick = false;
        let mut errors = Vec::new();

        for t in &self.transformations {
            let ((transformed, _changed, err), saw) = t.function.apply_primary(value.as_ref());
            saw_backtick |= saw;
            if let Some(e) = err {
                errors.push(e);
                continue;
            }
            value = Cow::Owned(transformed);
        }

        (value, saw_backtick, errors)
    }

    /// Apply the chain to `input` with `t:cmdLine` read as `reading`, which a rule does only after the first reading
    /// ([`Self::apply_primary_cow`]) of a value with a backtick did not match. The rest of the chain runs on that
    /// output, as `t:normalizePath` after `t:cmdLine` does.
    ///
    /// Returns `None` when this reading is the first one's: nothing to evaluate again. Errors are those of the steps
    /// after the first `t:cmdLine`, since the steps before it gave theirs on the first reading.
    pub(crate) fn apply_cmd_line_fallback(
        &self,
        input: &[u8],
        primary: &[u8],
        reading: CmdLineReading,
    ) -> (Option<Vec<u8>>, Vec<TransformationError>) {
        let mut errors = Vec::new();
        if !self.has_cmd_line {
            return (None, errors);
        }

        let mut value = Cow::Borrowed(input);
        let mut seen_cmd_line = false;
        // Whether the value has become one the first reading does not give: Go's does at once, and `PowerShell`'s with
        // the first escape it writes as a space.
        let mut diverged = reading == CmdLineReading::Go;
        for t in &self.transformations {
            let is_cmd_line = matches!(t.function, TransformationFunction::CmdLine);
            seen_cmd_line |= is_cmd_line;
            let result = match t.function.apply_reading(value.as_ref(), reading) {
                Some(result) => {
                    diverged |= is_cmd_line;
                    result
                },
                None if diverged => t.function.apply(value.as_ref()),
                None => return (None, errors),
            };
            let (transformed, _changed, err) = result;
            if let Some(e) = err {
                if seen_cmd_line {
                    errors.push(e);
                }
                continue;
            }
            value = Cow::Owned(transformed);
        }

        let value = value.into_owned();
        ((value != primary).then_some(value), errors)
    }

    /// Apply all transformations in multi-match mode.
    ///
    /// In multi-match mode, the chain collects all intermediate values that
    /// were changed by transformations. This allows operators to match against
    /// both the original value and all transformed values.
    ///
    /// # Arguments
    ///
    /// * `input` - The input string to transform
    ///
    /// # Returns
    ///
    /// A tuple containing:
    /// - A vector of all values (original + all changed intermediate values)
    /// - A vector of transformation errors encountered (if any)
    pub fn apply_multimatch(&self, input: &[u8]) -> (Vec<Vec<u8>>, Vec<TransformationError>) {
        let (values, errors) = self.apply_multimatch_cow(input);
        (values.into_iter().map(Cow::into_owned).collect(), errors)
    }

    /// Apply multi-match transformations without copying the original input.
    pub(crate) fn apply_multimatch_cow<'a>(&self, input: &'a [u8]) -> (Vec<Cow<'a, [u8]>>, Vec<TransformationError>) {
        let (slots, errors) = self.multimatch(input, false);
        let values = slots
            .into_iter()
            .map(|slot| match slot.primary {
                TransformationValue::Borrowed(value) => Cow::Borrowed(value),
                TransformationValue::Owned(value) => Cow::Owned(value),
            })
            .collect();
        (values, errors)
    }

    /// [`Self::apply_multimatch_cow`] with the other readings of `t:cmdLine` kept beside the first, step by step: from
    /// the step where a `t:cmdLine` finds a backtick, each reading goes on through the rest of the chain, and a step
    /// that changes any of them makes a slot. A rule evaluates a slot's other readings only when the first misses, so
    /// a step matches at most once.
    ///
    /// Unlike a single value's, these readings are built whether or not the first one matches, since each step is
    /// evaluated in order and the rule cannot come back for one. They are built only for a `multiMatch` rule, on a
    /// value with a backtick: of CRS, 930110.
    pub(crate) fn apply_multimatch_slots<'a>(
        &self,
        input: &'a [u8],
    ) -> (Vec<MultiMatchSlot<'a>>, Vec<TransformationError>) {
        self.multimatch(input, true)
    }

    /// The slots of [`Self::apply_multimatch_slots`], or with `readings` false, those of
    /// [`Self::apply_multimatch_cow`].
    fn multimatch<'a>(&self, input: &'a [u8], readings: bool) -> (Vec<MultiMatchSlot<'a>>, Vec<TransformationError>) {
        let mut slots = vec![MultiMatchSlot {
            primary: TransformationValue::Borrowed(input),
            alternates: [None, None],
        }];
        let mut errors = Vec::new();

        if self.transformations.is_empty() {
            return (slots, errors);
        }

        let readings = readings && self.has_cmd_line;
        // The slot with the value the first reading has now. It is not always the last: a slot can hold another
        // reading.
        let mut current = 0;
        // The value each other reading has now, or `None` while it is the first reading's.
        let mut streams: [Option<Vec<u8>>; 2] = [None, None];
        for t in &self.transformations {
            let value = slots.get(current).map_or(input, |slot| slot.primary.as_bytes());
            let ((transformed, mut changed, err), saw_backtick) = t.function.apply_primary(value);
            // A step that fails leaves the first reading where it was, as it does for a single value, and the other
            // readings take the step on their own.
            if let Some(e) = err {
                errors.push(e);
                changed = false;
            }

            // What each other reading has after this step, and whether the step changed it.
            let mut reads: [Option<(Vec<u8>, bool)>; 2] = [None, None];
            if readings {
                for (reading, (stream, read)) in CmdLineReading::ALL
                    .into_iter()
                    .zip(streams.iter().zip(reads.iter_mut()))
                {
                    // A reading starts at the step where `t:cmdLine` finds a backtick, from the value that step is
                    // given.
                    let from = match stream.as_deref() {
                        Some(from) => from,
                        None if saw_backtick => value,
                        None => continue,
                    };
                    let result = match t.function.apply_reading(from, reading) {
                        Some(result) => result,
                        // `PowerShell` reads as the first reading does, so it has no stream of its own to start.
                        None if stream.is_none() => continue,
                        None => t.function.apply(from),
                    };
                    match result {
                        (reading_value, reading_changed, None) => *read = Some((reading_value, reading_changed)),
                        // The reading stays where it was.
                        (_, _, Some(e)) => errors.push(e),
                    }
                }
            }

            let first = if changed { transformed.as_slice() } else { value };
            let mut candidates: [Option<Vec<u8>>; 2] = [None, None];
            for (index, read) in reads.into_iter().enumerate() {
                let (Some((reading_value, reading_changed)), Some(stream)) = (read, streams.get_mut(index)) else {
                    continue;
                };
                // A reading that has become the first reading's is not carried on.
                if reading_value == first {
                    *stream = None;
                    continue;
                }
                let repeats = candidates.iter().flatten().any(|earlier| *earlier == reading_value);
                if reading_changed
                    && !repeats
                    && let Some(candidate) = candidates.get_mut(index)
                {
                    *candidate = Some(reading_value.clone());
                }
                *stream = Some(reading_value);
            }

            if changed {
                slots.push(MultiMatchSlot {
                    primary: TransformationValue::Owned(transformed),
                    alternates: candidates,
                });
                current = slots.len().saturating_sub(1);
            } else {
                // The first reading did not change, so one that did is the value of the slot, and the other follows it.
                let mut rest = candidates.into_iter().flatten();
                if let Some(primary) = rest.next() {
                    slots.push(MultiMatchSlot {
                        primary: TransformationValue::Owned(primary),
                        alternates: [rest.next(), None],
                    });
                }
            }
        }

        (slots, errors)
    }
}

impl Default for TransformationChain {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::transformations::{
        CustomTransformation, TransformationResult, cmd_line, hex_encode, lowercase, normalise_path, sha1_hash,
        uppercase, url_decode, url_decode_uni,
    };

    // Helper transformations for testing
    fn append_a(input: &[u8]) -> TransformationResult {
        ([input, b"A"].concat(), true, None)
    }

    fn append_b(input: &[u8]) -> TransformationResult {
        ([input, b"B"].concat(), true, None)
    }

    fn error_a(_input: &[u8]) -> TransformationResult {
        (Vec::new(), false, Some(TransformationError::new("errorA")))
    }

    fn error_b(_input: &[u8]) -> TransformationResult {
        (Vec::new(), false, Some(TransformationError::new("errorB")))
    }

    struct ErrorWithOutput;

    impl CustomTransformation for ErrorWithOutput {
        fn transform(&self, _input: &[u8]) -> TransformationResult {
            (
                b"discarded".to_vec(),
                true,
                Some(TransformationError::new("custom error")),
            )
        }
    }

    fn add(chain: &mut TransformationChain, name: &str, function: fn(&[u8]) -> TransformationResult) {
        assert!(
            chain.add(name, function).is_ok(),
            "valid test transformation was rejected"
        );
    }

    // Ported from: coraza/internal/corazawaf/rule_test.go::TestAddTransformation
    #[test]
    fn test_add_transformation() {
        let mut chain = TransformationChain::new();
        let result = chain.add("transformation", append_a);

        assert!(result.is_ok());
        assert_eq!(chain.len(), 1);
    }

    // Ported from: coraza/internal/corazawaf/rule_test.go::TestAddTransformationEmpty
    #[test]
    fn test_add_transformation_empty_name() {
        let mut chain = TransformationChain::new();
        let result = chain.add("", append_a);

        assert!(result.is_err());
        assert_eq!(result.err().as_deref(), Some("transformation name cannot be empty"));
    }

    // Ported from: coraza/internal/corazawaf/rule_test.go::TestClearTransformation
    #[test]
    fn test_clear_transformation() {
        let mut chain = TransformationChain::new();
        add(&mut chain, "trans", append_a);

        assert_eq!(chain.len(), 1);

        chain.clear();

        assert_eq!(chain.len(), 0);
        assert!(chain.is_empty());
    }

    // Ported from: coraza/internal/corazawaf/rule_test.go::TestExecuteTransformations
    #[test]
    fn test_execute_transformations() {
        let mut chain = TransformationChain::new();
        add(&mut chain, "AppendA", append_a);
        add(&mut chain, "AppendB", append_b);

        let (result, errors) = chain.apply(b"input");

        assert_eq!(result, b"inputAB");
        assert!(errors.is_empty());
    }

    // Ported from: coraza/internal/corazawaf/rule_test.go::TestExecuteTransformationsReturnsMultipleErrors
    #[test]
    fn test_execute_transformations_returns_multiple_errors() {
        let mut chain = TransformationChain::new();
        add(&mut chain, "AppendA", error_a);
        add(&mut chain, "AppendB", error_b);

        let (_result, errors) = chain.apply(b"arg");

        assert_eq!(errors.len(), 2);
        assert_eq!(
            errors.iter().map(TransformationError::message).collect::<Vec<_>>(),
            ["errorA", "errorB"]
        );
    }

    #[test]
    fn custom_transform_error_keeps_previous_value_in_both_modes() {
        let mut chain = TransformationChain::new();
        assert!(chain.add_custom("custom", Arc::new(ErrorWithOutput)).is_ok());
        add(&mut chain, "AppendA", append_a);

        let (result, errors) = chain.apply(b"input");
        assert_eq!(result, b"inputA");
        assert_eq!(
            errors.iter().map(TransformationError::message).collect::<Vec<_>>(),
            ["custom error"]
        );

        let (values, errors) = chain.apply_multimatch(b"input");
        assert_eq!(values, [b"input".to_vec(), b"inputA".to_vec()]);
        assert_eq!(
            errors.iter().map(TransformationError::message).collect::<Vec<_>>(),
            ["custom error"]
        );
    }

    // Ported from: coraza/internal/corazawaf/rule_test.go::TestExecuteTransformationsMultiMatch
    #[test]
    fn test_execute_transformations_multimatch() {
        let mut chain = TransformationChain::new();
        add(&mut chain, "AppendA", append_a);
        add(&mut chain, "AppendB", append_b);

        let (values, errors) = chain.apply_multimatch(b"input");

        assert!(errors.is_empty());
        assert_eq!(values.len(), 3);
        assert_eq!(values, vec![b"input".to_vec(), b"inputA".to_vec(), b"inputAB".to_vec()]);
    }

    #[test]
    fn test_empty_chain_apply() {
        let chain = TransformationChain::new();
        let (result, errors) = chain.apply(b"test");

        assert_eq!(result, b"test");
        assert!(errors.is_empty());
    }

    #[test]
    fn empty_chain_borrows_its_input() {
        let chain = TransformationChain::new();
        let (result, errors) = chain.apply_cow(b"test");

        assert!(matches!(result, Cow::Borrowed(b"test")));
        assert!(errors.is_empty());
    }

    #[test]
    fn test_empty_chain_multimatch() {
        let chain = TransformationChain::new();
        let (values, errors) = chain.apply_multimatch(b"test");

        assert_eq!(values, vec![b"test".to_vec()]);
        assert!(errors.is_empty());
    }

    #[test]
    fn test_real_transformations() {
        let mut chain = TransformationChain::new();
        add(&mut chain, "uppercase", uppercase);
        add(&mut chain, "lowercase", lowercase);

        let (result, errors) = chain.apply(b"HeLLo");

        assert_eq!(result, b"hello");
        assert!(errors.is_empty());
    }

    #[test]
    fn test_multimatch_no_change() {
        // If a transformation doesn't change the value, it shouldn't be included
        fn no_change(input: &[u8]) -> TransformationResult {
            (input.to_vec(), false, None)
        }

        let mut chain = TransformationChain::new();
        add(&mut chain, "append", append_a);
        add(&mut chain, "nochange", no_change);
        add(&mut chain, "append2", append_b);

        let (values, errors) = chain.apply_multimatch(b"input");

        assert!(errors.is_empty());
        // Should have: original "input", changed "inputA", changed "inputAB"
        // The no_change transformation doesn't add a value since changed=false
        assert_eq!(values.len(), 3);
        assert_eq!(values, vec![b"input".to_vec(), b"inputA".to_vec(), b"inputAB".to_vec()]);
    }

    #[test]
    fn test_error_doesnt_stop_chain() {
        let mut chain = TransformationChain::new();
        add(&mut chain, "AppendA", append_a);
        add(&mut chain, "Error", error_a);
        add(&mut chain, "AppendB", append_b);

        let (result, errors) = chain.apply(b"input");

        // Chain should continue despite error
        assert_eq!(result, b"inputAB");
        assert_eq!(errors.len(), 1);
        assert_eq!(
            errors.iter().map(TransformationError::message).collect::<Vec<_>>(),
            ["errorA"]
        );
    }

    #[test]
    fn test_names() {
        let mut chain = TransformationChain::new();
        add(&mut chain, "lowercase", lowercase);
        add(&mut chain, "uppercase", uppercase);
        add(&mut chain, "custom", append_a);

        let names = chain.names();
        assert_eq!(names, vec!["lowercase", "uppercase", "custom"]);
    }

    #[test]
    fn test_empty_names() {
        let chain = TransformationChain::new();
        let names = chain.names();
        assert!(names.is_empty());
    }

    #[test]
    fn test_bytes_pass_between_transformations() {
        let mut chain = TransformationChain::new();
        add(&mut chain, "sha1", sha1_hash);
        add(&mut chain, "hexEncode", hex_encode);
        let (result, errors) = chain.apply(b"hello");

        #[cfg(all(feature = "hash-transformations", not(feature = "fips")))]
        {
            assert_eq!(result, b"aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d");
            assert!(errors.is_empty());
        }
        #[cfg(feature = "fips")]
        {
            assert_eq!(result, b"68656c6c6f");
            assert_eq!(
                errors.iter().map(TransformationError::message).collect::<Vec<_>>(),
                ["sha1 transformation is unavailable in FIPS 140-3 mode"]
            );
        }
        #[cfg(not(any(feature = "fips", feature = "hash-transformations")))]
        {
            assert_eq!(result, b"68656c6c6f");
            assert_eq!(
                errors.iter().map(TransformationError::message).collect::<Vec<_>>(),
                ["sha1 transformation requires the hash-transformations feature"]
            );
        }

        #[cfg(feature = "fips")]
        {
            let mut chain = TransformationChain::new();
            add(&mut chain, "md5", crate::transformations::md5_hash);
            add(&mut chain, "hexEncode", hex_encode);
            let (result, errors) = chain.apply(b"hello");
            assert_eq!(result, b"68656c6c6f");
            assert_eq!(
                errors.iter().map(TransformationError::message).collect::<Vec<_>>(),
                ["md5 transformation is unavailable in FIPS 140-3 mode"]
            );
        }

        let mut chain = TransformationChain::new();
        add(&mut chain, "urlDecode", url_decode);
        add(&mut chain, "hexEncode", hex_encode);
        assert_eq!(chain.apply(b"%ff").0, b"ff");
        // The operator gets each value's bytes, UTF-8 or not, as in Go Coraza
        assert_eq!(
            chain.apply_multimatch(b"%ff").0,
            vec![b"%ff".to_vec(), vec![0xFF], b"ff".to_vec()]
        );
    }

    /// The doc example of `rules::transformation`, before it became internal.
    #[test]
    fn doc_module() {
        use crate::{
            rules::TransformationChain,
            transformations::{lowercase, url_decode},
        };

        let mut chain = TransformationChain::new();
        add(&mut chain, "lowercase", lowercase);
        add(&mut chain, "urlDecode", url_decode);

        let (result, _errors) = chain.apply(b"HELLO%20WORLD");
        assert_eq!(result, b"hello world");
    }

    /// The doc example of `rules::transformation::TransformationChain`, before it became internal.
    #[test]
    fn doc_transformation_chain_type() {
        use crate::{rules::TransformationChain, transformations::lowercase};

        let mut chain = TransformationChain::new();
        add(&mut chain, "lowercase", lowercase);

        let (result, errors) = chain.apply(b"HELLO");
        assert_eq!(result, b"hello");
        assert!(errors.is_empty());
    }

    /// An embedder's own `cmdline`, which only lowercases.
    struct OwnCmdLine;

    impl CustomTransformation for OwnCmdLine {
        fn transform(&self, input: &[u8]) -> TransformationResult {
            (input.to_ascii_lowercase(), true, None)
        }
    }

    /// A transformation of a chain under test, with its name; `None` is the built-in `t:cmdLine`.
    type Step<'a> = (&'a str, Option<fn(&[u8]) -> TransformationResult>);

    /// The built-in `t:cmdLine` as a SecLang rule adds it.
    const CMD_LINE: Step<'static> = ("cmdLine", None);

    /// What a slot holds: its first value and its other readings.
    type SlotValue = (Vec<u8>, [Option<Vec<u8>>; 2]);

    /// Changes the text of a value that holds a backtick, and nothing else.
    fn hash_for_backtick(input: &[u8]) -> TransformationResult {
        let transformed: Vec<u8> = input
            .iter()
            .map(|&byte| if byte == b'`' { b'#' } else { byte })
            .collect();
        let changed = transformed != input;
        (transformed, changed, None)
    }

    /// A chain of `steps`.
    fn chain_of(steps: &[Step<'_>]) -> TransformationChain {
        let mut chain = TransformationChain::new();
        for &(name, function) in steps {
            match function {
                Some(function) => add(&mut chain, name, function),
                None => assert!(
                    chain.add_cmd_line(name).is_ok(),
                    "valid test transformation was rejected"
                ),
            }
        }
        chain
    }

    /// Fails on a value without a backtick, and keeps one with.
    fn fail_without_backtick(input: &[u8]) -> TransformationResult {
        if input.contains(&b'`') {
            (input.to_vec(), false, None)
        } else {
            (Vec::new(), false, Some(TransformationError::new("no backtick")))
        }
    }

    fn fallback(chain: &TransformationChain, input: &[u8], reading: CmdLineReading) -> Option<Vec<u8>> {
        let (primary, _saw_backtick, _errors) = chain.apply_primary_cow(input);
        chain.apply_cmd_line_fallback(input, &primary, reading).0
    }

    #[test]
    fn t_cmd_line_reports_a_backtick_it_is_given_including_one_an_earlier_step_made() {
        let chain = chain_of(&[("urlDecodeUni", Some(url_decode_uni)), CMD_LINE]);
        for (input, saw_backtick) in [
            (b"a`b".as_slice(), true),
            // `%60` and `%u0060` are no backtick until `t:urlDecodeUni` decodes them.
            (b"a%60b", true),
            (b"a%u0060b", true),
            (b"ab", false),
            (b"a%61b", false),
            (b"", false),
        ] {
            let (value, saw, errors) = chain.apply_primary_cow(input);
            assert_eq!(saw, saw_backtick, "input: {input:?}");
            assert!(errors.is_empty());
            // The first reading is what `apply` gives.
            assert_eq!(value.as_ref(), chain.apply(input).0, "input: {input:?}");
        }

        // A chain without `t:cmdLine`, or whose step comes before the backtick is made, reports none.
        let chain = chain_of(&[("lowercase", Some(lowercase))]);
        assert!(!chain.apply_primary_cow(b"A`B").1);
        let chain = chain_of(&[CMD_LINE, ("urlDecodeUni", Some(url_decode_uni))]);
        assert!(!chain.apply_primary_cow(b"a%60b").1);
        assert!(!TransformationChain::new().apply_primary_cow(b"a`b").1);
    }

    #[test]
    fn only_the_built_in_t_cmd_line_has_other_readings() {
        // The step a SecLang `t:cmdLine` adds, whatever the name it is given.
        let chain = chain_of(&[("anything", None)]);
        assert!(chain.has_cmd_line);
        assert!(chain.apply_primary_cow(b"a`b").1);
        assert_eq!(fallback(&chain, b"A`b", CmdLineReading::Go), Some(b"a`b".to_vec()));

        // A caller of the public `add` that passes the function gets the first reading only, as does any other function
        // under the name `cmdLine`.
        for function in [cmd_line, lowercase] {
            let chain = chain_of(&[("cmdLine", Some(function))]);
            assert!(!chain.has_cmd_line);
            assert!(!chain.apply_primary_cow(b"A`b").1);
            assert_eq!(fallback(&chain, b"A`b", CmdLineReading::Go), None);
        }

        // An embedder that registers its own `cmdline` is read by it and nothing else.
        let mut chain = TransformationChain::new();
        assert!(chain.add_custom("cmdLine", Arc::new(OwnCmdLine)).is_ok());
        assert!(!chain.has_cmd_line);
        let (value, saw_backtick, _) = chain.apply_primary_cow(b"A`B");
        assert_eq!((value.as_ref(), saw_backtick), (b"a`b".as_slice(), false));
        for reading in CmdLineReading::ALL {
            assert_eq!(fallback(&chain, b"A`B\nc", reading), None);
        }
        assert!(
            chain
                .apply_multimatch_slots(b"A`B")
                .0
                .iter()
                .all(|slot| slot.alternates == [None, None])
        );
    }

    #[test]
    fn t_none_clears_the_chain_and_with_it_the_other_readings() {
        let mut chain = chain_of(&[CMD_LINE]);
        assert!(chain.has_cmd_line);
        chain.clear();
        assert!(!chain.has_cmd_line);
        assert_eq!(fallback(&chain, b"A`b", CmdLineReading::Go), None);
        assert!(!chain.apply_primary_cow(b"A`b").1);

        // A step added after it is another chain: `t:none,t:lowercase` reads no second output.
        add(&mut chain, "lowercase", lowercase);
        assert!(!chain.apply_primary_cow(b"A`b").1);
        assert_eq!(fallback(&chain, b"A`b", CmdLineReading::PowerShell), None);
    }

    #[test]
    fn the_go_reading_keeps_the_backticks_and_runs_the_rest_of_the_chain() {
        let chain = chain_of(&[CMD_LINE, ("normalizePath", Some(normalise_path))]);
        // The first reading removes the backtick: the path is `/whoami`; Go's keeps it.
        assert_eq!(chain.apply(b"/a/../`WhoAmI").0, b"/whoami");
        assert_eq!(
            fallback(&chain, b"/a/../`WhoAmI", CmdLineReading::Go),
            Some(b"/`whoami".to_vec())
        );
        // A chain that reads the value first: `t:normalizePath,t:cmdLine`, as 932190 does.
        let chain = chain_of(&[("normalizePath", Some(normalise_path)), CMD_LINE]);
        assert_eq!(
            fallback(&chain, b"/a/../`WhoAmI", CmdLineReading::Go),
            Some(b"/`whoami".to_vec())
        );

        // A reading that is the first one's is not returned: the rule has already evaluated it.
        let chain = chain_of(&[CMD_LINE]);
        for input in [b"`~".as_slice(), b"a`~+", b"$(`)", b"for %` in (x)", b"a b"] {
            let (primary, ..) = chain.apply_primary_cow(input);
            let (go, _) = chain.apply_cmd_line_fallback(input, &primary, CmdLineReading::Go);
            assert_eq!(go.is_some(), go_differs(input), "input: {input:?}");
        }
    }

    /// Whether Go's `t:cmdLine` of `input` is not what `cmd_line` gives.
    fn go_differs(input: &[u8]) -> bool {
        cmd_line_go(input).0 != cmd_line(input).0
    }

    #[test]
    fn the_powershell_reading_exists_only_where_an_escape_is_whitespace_or_ends_a_statement() {
        let chain = chain_of(&[CMD_LINE, ("normalizePath", Some(normalise_path))]);
        assert_eq!(
            fallback(&chain, b"1`nWrite-Output RAN", CmdLineReading::PowerShell),
            Some(b"1 write-output ran".to_vec())
        );
        // The chain after `t:cmdLine` runs on it.
        assert_eq!(
            fallback(&chain, b"/a/..`n/b", CmdLineReading::PowerShell),
            Some(b"/b".to_vec())
        );
        for input in [b"Wr`ite-Out`put".as_slice(), b"a`eb", b"a``nb", b"plain", b""] {
            assert_eq!(
                fallback(&chain, input, CmdLineReading::PowerShell),
                None,
                "input: {input:?}"
            );
        }
        // A second `t:cmdLine` carries on from the first one's reading, and with none of its own to make
        // there is no reading either.
        let chain = chain_of(&[CMD_LINE, ("lowercase", Some(lowercase)), CMD_LINE]);
        assert_eq!(
            fallback(&chain, b"A`nB`xC", CmdLineReading::PowerShell),
            Some(b"a bxc".to_vec())
        );
        assert_eq!(fallback(&chain, b"A`xB", CmdLineReading::PowerShell), None);
    }

    #[test]
    fn a_reading_gives_the_errors_of_the_steps_after_t_cmd_line_only() {
        let chain = chain_of(&[("errorA", Some(error_a)), CMD_LINE, ("errorB", Some(error_b))]);
        let (value, saw_backtick, errors) = chain.apply_primary_cow(b"A`b");
        assert!(saw_backtick);
        assert_eq!(value.as_ref(), b"ab");
        let messages = |errors: &[TransformationError]| {
            errors
                .iter()
                .map(|error| error.message().to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(messages(&errors), ["errorA", "errorB"]);

        // The step before `t:cmdLine` gave its error when the first reading ran; it is not given twice.
        let (go, errors) = chain.apply_cmd_line_fallback(b"A`b", &value, CmdLineReading::Go);
        assert_eq!(go, Some(b"a`b".to_vec()));
        assert_eq!(messages(&errors), ["errorB"]);
        let (powershell, errors) = chain.apply_cmd_line_fallback(b"A`nb", &value, CmdLineReading::PowerShell);
        assert_eq!(powershell, Some(b"a b".to_vec()));
        assert_eq!(messages(&errors), ["errorB"]);
    }

    // Every reading takes each step on its own: one that fails on the first reading's value can go through on
    // another's.
    #[test]
    fn a_step_that_fails_on_one_reading_is_taken_by_the_other_readings_on_their_own() {
        let chain = chain_of(&[
            CMD_LINE,
            ("fails", Some(fail_without_backtick)),
            ("hash", Some(hash_for_backtick)),
        ]);
        let (value, saw_backtick, errors) = chain.apply_primary_cow(b"a`B");
        assert_eq!(
            (value.as_ref(), saw_backtick, errors.len()),
            (b"ab".as_slice(), true, 1)
        );
        // Go's reading keeps its backtick, so the step does not fail on it, and the next one changes it.
        let (go, errors) = chain.apply_cmd_line_fallback(b"a`B", &value, CmdLineReading::Go);
        assert_eq!((go, errors.len()), (Some(b"a#b".to_vec()), 0));
        // The same through `multiMatch`: the step fails once, on the first reading.
        let (slots, errors) = chain.apply_multimatch_slots(b"a`B");
        assert_eq!(errors.len(), 1);
        assert_eq!(
            slot_values(&slots),
            [
                (b"a`B".to_vec(), [None, None]),
                (b"ab".to_vec(), [Some(b"a`b".to_vec()), None]),
                (b"a#b".to_vec(), [None, None]),
            ]
        );
    }

    #[test]
    fn the_public_multimatch_reads_the_first_reading_only() {
        let chain = chain_of(&[CMD_LINE, ("hash", Some(hash_for_backtick))]);
        let (values, errors) = chain.apply_multimatch(b"A`B");
        assert_eq!(values, [b"A`B".to_vec(), b"ab".to_vec()]);
        assert!(errors.is_empty());
    }

    fn slot_values(slots: &[MultiMatchSlot<'_>]) -> Vec<SlotValue> {
        slots
            .iter()
            .map(|slot| (slot.primary.as_bytes().to_vec(), slot.alternates.clone()))
            .collect()
    }

    #[test]
    fn a_multimatch_slot_holds_the_other_readings_of_its_step_that_differ_from_its_first() {
        let chain = chain_of(&[
            ("urlDecodeUni", Some(url_decode_uni)),
            CMD_LINE,
            ("normalizePath", Some(normalise_path)),
        ]);
        // The decoded backtick is read where `t:cmdLine` finds it: that step has Go's reading beside the first.
        let (slots, errors) = chain.apply_multimatch_slots(b"A%60B");
        assert!(errors.is_empty());
        assert_eq!(
            slot_values(&slots),
            [
                (b"A%60B".to_vec(), [None, None]),
                (b"A`B".to_vec(), [None, None]),
                (b"ab".to_vec(), [Some(b"a`b".to_vec()), None]),
            ]
        );

        // The two readings that are one value are a slot of one, and a value without a backtick has no other.
        let (slots, _) = chain.apply_multimatch_slots(b"A%60");
        assert_eq!(
            slot_values(&slots),
            [
                (b"A%60".to_vec(), [None, None]),
                (b"A`".to_vec(), [None, None]),
                (b"a".to_vec(), [Some(b"a`".to_vec()), None]),
            ]
        );
        let (slots, _) = chain.apply_multimatch_slots(b"AB");
        assert_eq!(
            slot_values(&slots),
            [(b"AB".to_vec(), [None, None]), (b"ab".to_vec(), [None, None])]
        );
        // The Go reading that is the value `t:cmdLine` was given, unchanged, was a slot before.
        let (slots, _) = chain.apply_multimatch_slots(b"a%60b");
        assert_eq!(
            slot_values(&slots),
            [
                (b"a%60b".to_vec(), [None, None]),
                (b"a`b".to_vec(), [None, None]),
                (b"ab".to_vec(), [None, None]),
            ]
        );
    }

    #[test]
    fn a_multimatch_slot_holds_the_powershell_reading_after_go_s_and_only_when_it_differs() {
        let chain = chain_of(&[CMD_LINE]);
        let (slots, _) = chain.apply_multimatch_slots(b"A`nB");
        assert_eq!(
            slot_values(&slots),
            [
                (b"A`nB".to_vec(), [None, None]),
                (b"anb".to_vec(), [Some(b"a`nb".to_vec()), Some(b"a b".to_vec())]),
            ]
        );
        // With no escape of its own, `PowerShell` reads as the first reading does.
        let (slots, _) = chain.apply_multimatch_slots(b"A`xB");
        assert_eq!(
            slot_values(&slots),
            [
                (b"A`xB".to_vec(), [None, None]),
                (b"axb".to_vec(), [Some(b"a`xb".to_vec()), None]),
            ]
        );
    }

    #[test]
    fn a_multimatch_step_that_only_another_reading_changes_is_a_slot_of_that_reading() {
        // After `t:cmdLine`, the step changes a value with a backtick: only Go's reading has one.
        let chain = chain_of(&[CMD_LINE, ("hash", Some(hash_for_backtick))]);
        let (slots, _) = chain.apply_multimatch_slots(b"a`B");
        assert_eq!(
            slot_values(&slots),
            [
                (b"a`B".to_vec(), [None, None]),
                (b"ab".to_vec(), [Some(b"a`b".to_vec()), None]),
                (b"a#b".to_vec(), [None, None]),
            ]
        );
    }

    #[test]
    fn a_multimatch_step_that_fails_leaves_every_reading_where_it_was() {
        let chain = chain_of(&[CMD_LINE, ("errorB", Some(error_b)), ("hash", Some(hash_for_backtick))]);
        let (slots, errors) = chain.apply_multimatch_slots(b"a`B");
        // The step failed on the first reading and on Go's.
        assert_eq!(errors.len(), 2);
        assert_eq!(
            slot_values(&slots),
            [
                (b"a`B".to_vec(), [None, None]),
                (b"ab".to_vec(), [Some(b"a`b".to_vec()), None]),
                (b"a#b".to_vec(), [None, None]),
            ]
        );
    }

    /// The doc example of `rules::transformation::TransformationChain::clear`, before it became internal.
    #[test]
    fn doc_transformation_chain_clear() {
        use crate::{rules::TransformationChain, transformations::lowercase};

        let mut chain = TransformationChain::new();
        add(&mut chain, "lowercase", lowercase);
        chain.clear();
        assert_eq!(chain.len(), 0);
    }

    /// The doc example of `rules::transformation::TransformationChain::names`, before it became internal.
    #[test]
    fn doc_transformation_chain_names() {
        use crate::{rules::TransformationChain, transformations::lowercase};

        let mut chain = TransformationChain::new();
        add(&mut chain, "lowercase", lowercase);
        add(&mut chain, "urlDecode", lowercase);

        assert_eq!(chain.names(), vec!["lowercase", "urlDecode"]);
    }

    /// The doc example of `rules::transformation::TransformationChain::apply`, before it became internal.
    #[test]
    fn doc_transformation_chain_apply() {
        use crate::{rules::TransformationChain, transformations::lowercase};

        let mut chain = TransformationChain::new();
        add(&mut chain, "lowercase", lowercase);

        let (result, errors) = chain.apply(b"HELLO");
        assert_eq!(result, b"hello");
        assert!(errors.is_empty());
    }

    /// The doc example of `rules::transformation::TransformationChain::apply_multimatch`, before it became internal.
    #[test]
    fn doc_transformation_chain_apply_multimatch() {
        use crate::{rules::TransformationChain, transformations::lowercase};

        let mut chain = TransformationChain::new();
        add(&mut chain, "lowercase", lowercase);

        let (values, errors) = chain.apply_multimatch(b"HELLO");
        assert_eq!(values, vec![b"HELLO".to_vec(), b"hello".to_vec()]);
        assert!(errors.is_empty());
    }
}
