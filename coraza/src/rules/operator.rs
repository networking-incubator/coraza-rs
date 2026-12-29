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

//! Operator evaluation and SecLang negation.

use crate::{
    operators::{OperatorEnum, OperatorOutcome, Outputs, RestPath},
    transaction::Transaction,
    types::{RuleEngineStatus, RuleVariable},
};

/// An operator and whether SecLang negates its result.
#[derive(Debug, Clone)]
pub(crate) struct RuleOperator {
    /// The selected operator implementation.
    operator: OperatorEnum,
    /// Whether to invert the operator result.
    negated: bool,
    /// For the `@restpath` of a rule that can let a request through, whether it answers as Go does. Such a rule is
    /// refused where Go Coraza reads the request differently.
    deciding: Option<bool>,
    /// Whether a target or a macro of the rule reads path arguments.
    reads_path_arguments: bool,
}

impl RuleOperator {
    /// Create an operator, optionally negated by a leading `!`.
    pub(crate) fn new(operator: OperatorEnum, negated: bool) -> Self {
        Self {
            operator,
            negated,
            deciding: None,
            reads_path_arguments: false,
        }
    }

    /// Whether it is `@gt` or `@ge`, not negated.
    pub(crate) fn matches_more_when_larger(&self) -> bool {
        !self.negated && matches!(self.operator, OperatorEnum::Gt(_) | OperatorEnum::Ge(_))
    }

    /// Whether the operator matched, applying SecLang negation.
    #[cfg(test)]
    pub(crate) fn evaluate(&self, tx: &Transaction, input: &[u8], out: &mut Outputs) -> bool {
        self.evaluate_outcome(tx, RuleVariable::Args, input, out) == OperatorOutcome::Matched
    }

    /// Evaluate one value, applying SecLang negation after the operator runs.
    ///
    /// Negation flips [`OperatorOutcome::Matched`] and
    /// [`OperatorOutcome::NotMatched`]. An operator that reports
    /// [`OperatorOutcome::NotInspected`] keeps that outcome, because it has no
    /// verdict for the input either.
    pub(crate) fn evaluate_outcome(
        &self,
        tx: &Transaction,
        variable: RuleVariable,
        input: &[u8],
        out: &mut Outputs,
    ) -> OperatorOutcome {
        let outcome = match &self.operator {
            // The one operator whose match depends on the variable the value came from.
            OperatorEnum::RestPath(operator) => {
                // The path arguments are those of both readings, whoever answers.
                let mut matched = operator.evaluate_variable(tx, (variable, input), out, false);
                // With `DetectionOnly` nothing is stopped, so no rule takes Go's answer.
                if self.deciding == Some(true) && tx.rule_engine() == RuleEngineStatus::On {
                    matched = operator.evaluate_variable(tx, (variable, input), &mut Outputs::default(), true);
                }
                if matched {
                    OperatorOutcome::Matched
                } else {
                    OperatorOutcome::NotMatched
                }
            },
            operator => operator.evaluate_outcome(tx, input, out),
        };
        match outcome {
            OperatorOutcome::Matched if self.negated => OperatorOutcome::NotMatched,
            OperatorOutcome::NotMatched if self.negated => OperatorOutcome::Matched,
            outcome => outcome,
        }
    }

    /// Whether a miss on several lines of plain names is a miss on each of them, without captures.
    pub(crate) fn miss_covers_lines(&self) -> bool {
        !self.negated && self.operator.miss_covers_lines()
    }

    /// Whether an uninspected result from this operator must interrupt the transaction.
    pub(crate) fn fails_closed_on_not_inspected(&self) -> bool {
        self.operator.fails_closed_on_not_inspected()
    }

    /// The macros of what the operator reads that its rule does not name.
    pub(crate) fn unnamed_reads(&self) -> &'static str {
        self.operator.unnamed_reads()
    }

    /// Mark the `@restpath` of a rule that can let a request through. `only_skips` says that it does so by ending or
    /// skipping rules alone, and `reads_path_arguments` that a target or a macro reads them.
    pub(crate) fn set_deciding(&mut self, only_skips: bool, reads_path_arguments: bool) {
        let escapes = matches!(&self.operator, OperatorEnum::RestPath(operator) if operator.template_escapes());
        // Only `!@restpath` answers as Go does: without negation there is one answer, and with an escape in the
        // template Go can match where we do not. Those are refused where Go's answer differs.
        self.deciding = Some(only_skips && self.negated && !escapes);
        self.reads_path_arguments = reads_path_arguments;
    }

    /// The `@restpath` of a rule that can let a request through, whether it answers as Go does, and whether a target
    /// or a macro reads its path arguments.
    pub(crate) fn deciding_rest_path(&self) -> Option<(&RestPath, bool, bool)> {
        match (&self.operator, self.deciding) {
            (OperatorEnum::RestPath(operator), Some(as_go)) => Some((operator, as_go, self.reads_path_arguments)),
            _ => None,
        }
    }

    /// Whether this operator can mutate the transaction's selected argument maps.
    pub(crate) fn may_write_path_arguments(&self) -> bool {
        self.operator.may_write_path_arguments()
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "operator tests use fixed valid parameters")]
mod tests {
    use super::RuleOperator;
    use crate::{
        operators::{OperatorEnum, OperatorOutcome, Outputs},
        transaction::Transaction,
        types::RuleVariable,
    };

    #[test]
    fn negation_inverts_operator_result() {
        let operator = OperatorEnum::new("streq", "admin").unwrap();
        let operator = RuleOperator::new(operator, true);
        let tx = Transaction::new("test");

        assert_eq!(
            operator.evaluate_outcome(&tx, RuleVariable::Args, b"admin", &mut Outputs::default()),
            OperatorOutcome::NotMatched
        );
        assert_eq!(
            operator.evaluate_outcome(&tx, RuleVariable::Args, b"user", &mut Outputs::default()),
            OperatorOutcome::Matched
        );
    }

    #[test]
    fn negation_inverts_a_scanned_detector() {
        let operator = OperatorEnum::new("detectSQLi", "").unwrap();
        let operator = RuleOperator::new(operator, true);
        let tx = Transaction::new("test");
        let input = vec![b' '; libperfusion::MAX_INPUT_LEN + 1];

        assert_eq!(
            operator.evaluate_outcome(&tx, RuleVariable::Args, &input, &mut Outputs::default()),
            OperatorOutcome::Matched
        );
    }
}
