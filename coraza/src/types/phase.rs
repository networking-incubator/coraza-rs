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

//! Processing phases for WAF rules.

use std::{fmt, str::FromStr};

/// Represents the phase of rule execution.
///
/// Phase 0 (`Unknown`) is the phase of a `SecMarker`, which is evaluated in every phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum RulePhase {
    /// Matches every phase: the phase of a `SecMarker`
    Unknown = 0,
    /// Request Headers phase - processes after request headers are received
    RequestHeaders = 1,
    /// Request Body phase - processes after request body is received
    RequestBody = 2,
    /// Response Headers phase - processes after response headers are received
    ResponseHeaders = 3,
    /// Response Body phase - processes after response body is received
    ResponseBody = 4,
    /// Logging phase - processes after the request is sent (always runs)
    Logging = 5,
}

impl RulePhase {
    /// Returns the string representation of the phase.
    ///
    /// # Examples
    ///
    /// ```
    /// use coraza::types::RulePhase;
    ///
    /// assert_eq!(RulePhase::RequestHeaders.as_str(), "request_headers");
    /// assert_eq!(RulePhase::Logging.as_str(), "logging");
    /// ```
    pub const fn as_str(self) -> &'static str {
        match self {
            RulePhase::Unknown => "unknown",
            RulePhase::RequestHeaders => "request_headers",
            RulePhase::RequestBody => "request_body",
            RulePhase::ResponseHeaders => "response_headers",
            RulePhase::ResponseBody => "response_body",
            RulePhase::Logging => "logging",
        }
    }

    /// Returns the numeric value of the phase (0-5).
    ///
    /// # Examples
    ///
    /// ```
    /// use coraza::types::RulePhase;
    ///
    /// assert_eq!(RulePhase::Unknown.as_int(), 0);
    /// assert_eq!(RulePhase::RequestHeaders.as_int(), 1);
    /// assert_eq!(RulePhase::Logging.as_int(), 5);
    /// ```
    pub const fn as_int(self) -> u8 {
        self as u8
    }
}

impl fmt::Display for RulePhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error type for invalid phase parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsePhaseError {
    /// Original value that failed to parse.
    input: String,
}

impl fmt::Display for ParsePhaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid phase {}", self.input)
    }
}

impl std::error::Error for ParsePhaseError {}

impl FromStr for RulePhase {
    type Err = ParsePhaseError;

    /// Parses a string into a `RulePhase`.
    ///
    /// Accepts:
    /// - Numeric values 1-5 (as strings)
    /// - "request" maps to Phase 2 (`RequestBody`)
    /// - "response" maps to Phase 4 (`ResponseBody`)
    /// - "logging" maps to Phase 5 (Logging)
    ///
    /// Note: Phase 0 (Unknown) cannot be parsed and values outside 1-5 return an error.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::str::FromStr;
    ///
    /// use coraza::types::RulePhase;
    ///
    /// assert_eq!(RulePhase::from_str("1").unwrap(), RulePhase::RequestHeaders);
    /// assert_eq!(RulePhase::from_str("2").unwrap(), RulePhase::RequestBody);
    /// assert_eq!(
    ///     RulePhase::from_str("request").unwrap(),
    ///     RulePhase::RequestBody
    /// );
    /// assert_eq!(
    ///     RulePhase::from_str("response").unwrap(),
    ///     RulePhase::ResponseBody
    /// );
    /// assert_eq!(RulePhase::from_str("logging").unwrap(), RulePhase::Logging);
    /// assert!(RulePhase::from_str("0").is_err());
    /// assert!(RulePhase::from_str("6").is_err());
    /// assert!(RulePhase::from_str("invalid").is_err());
    /// ```
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let phase = match s {
            "request" => Some(RulePhase::RequestBody),
            "response" => Some(RulePhase::ResponseBody),
            "logging" => Some(RulePhase::Logging),
            _ => match s.parse::<u8>() {
                Ok(1) => Some(RulePhase::RequestHeaders),
                Ok(2) => Some(RulePhase::RequestBody),
                Ok(3) => Some(RulePhase::ResponseHeaders),
                Ok(4) => Some(RulePhase::ResponseBody),
                Ok(5) => Some(RulePhase::Logging),
                _ => None,
            },
        };

        phase.ok_or_else(|| ParsePhaseError { input: s.to_owned() })
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests assert successful parsing")]
mod tests {
    use super::*;

    #[test]
    fn each_phase_prints_its_name_and_has_its_number() {
        for (phase, name, number) in [
            (RulePhase::Unknown, "unknown", 0),
            (RulePhase::RequestHeaders, "request_headers", 1),
            (RulePhase::RequestBody, "request_body", 2),
            (RulePhase::ResponseHeaders, "response_headers", 3),
            (RulePhase::ResponseBody, "response_body", 4),
            (RulePhase::Logging, "logging", 5),
        ] {
            assert_eq!(phase.as_str(), name, "as_str of {phase:?}");
            assert_eq!(phase.to_string(), name, "Display of {phase:?}");
            assert_eq!(phase.as_int(), number, "as_int of {phase:?}");
        }
    }

    #[test]
    fn test_parse_from_number() {
        assert_eq!("1".parse::<RulePhase>().unwrap(), RulePhase::RequestHeaders);
        assert_eq!("2".parse::<RulePhase>().unwrap(), RulePhase::RequestBody);
        assert_eq!("3".parse::<RulePhase>().unwrap(), RulePhase::ResponseHeaders);
        assert_eq!("4".parse::<RulePhase>().unwrap(), RulePhase::ResponseBody);
        assert_eq!("5".parse::<RulePhase>().unwrap(), RulePhase::Logging);
    }

    #[test]
    fn test_parse_from_name() {
        assert_eq!("request".parse::<RulePhase>().unwrap(), RulePhase::RequestBody);
        assert_eq!("response".parse::<RulePhase>().unwrap(), RulePhase::ResponseBody);
        assert_eq!("logging".parse::<RulePhase>().unwrap(), RulePhase::Logging);
    }

    #[test]
    fn test_parse_invalid() {
        assert!("0".parse::<RulePhase>().is_err());

        assert!("6".parse::<RulePhase>().is_err());
        assert!("7".parse::<RulePhase>().is_err());
        assert!("-1".parse::<RulePhase>().is_err());

        assert!("invalid".parse::<RulePhase>().is_err());
        assert!("unknown".parse::<RulePhase>().is_err());
        assert!("".parse::<RulePhase>().is_err());

        assert!("request_headers".parse::<RulePhase>().is_err());
        assert!("request_body".parse::<RulePhase>().is_err());
    }
}
