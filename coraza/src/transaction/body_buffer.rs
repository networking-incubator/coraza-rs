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

//! Bounded retention of request and response body bytes.
//!
//! Bytes stay in memory, truncated to the body limit. The engine keeps no
//! second copy of a body anywhere else: a body that does not fit the limit is
//! cut, never written to a file.

/// Counters describing the bytes offered to a transaction and what the engine did with them.
///
/// The counters do not overlap: `supplied` counts what the connector offered, `retained`
/// counts what the body limit allowed into the buffer, and `inspected` counts what the
/// selected body processor consumed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BodyIngestionStats {
    /// Bytes the connector supplied, including bytes the body limit discarded.
    pub supplied: u64,
    /// Bytes kept in memory; never more than the body limit.
    pub retained: u64,
    /// Bytes handed to the selected body processor, or zero when none ran.
    pub inspected: u64,
    /// Whether supplied bytes were discarded because the body limit was reached.
    pub truncated: bool,
}

/// A bounded body store that keeps bytes in memory.
pub(super) struct BodyBuffer {
    /// Maximum number of bytes the buffer retains.
    limit: usize,
    /// Retained bytes, truncated to `limit`.
    memory: Vec<u8>,
    /// Bytes supplied by the connector, including discarded bytes.
    supplied: u64,
    /// Bytes handed to a body processor.
    inspected: u64,
    /// Whether the body limit discarded supplied bytes.
    truncated: bool,
}

impl Default for BodyBuffer {
    fn default() -> Self {
        Self::new(0)
    }
}

impl BodyBuffer {
    /// Create a buffer limited to `limit` retained bytes.
    pub(super) fn new(limit: usize) -> Self {
        Self {
            limit,
            memory: Vec::new(),
            supplied: 0,
            inspected: 0,
            truncated: false,
        }
    }

    /// Return the number of retained bytes.
    pub(super) fn len(&self) -> usize {
        self.memory.len()
    }

    /// Return whether no bytes are retained.
    pub(super) fn is_empty(&self) -> bool {
        self.memory.is_empty()
    }

    /// Count `bytes` supplied bytes that the limit action refused to retain.
    pub(super) fn refuse(&mut self, bytes: usize) {
        self.supplied = self.supplied.saturating_add(u64::try_from(bytes).unwrap_or(u64::MAX));
        self.truncated = self.truncated || bytes > 0;
    }

    /// Retain `data`, truncated to the remaining body limit, and count it as supplied.
    ///
    /// Returns the number of bytes retained.
    pub(super) fn accept(&mut self, data: &[u8]) -> usize {
        self.supplied = self
            .supplied
            .saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
        let room = self.limit.saturating_sub(self.memory.len());
        let retained = data.get(..data.len().min(room)).unwrap_or_default();
        if retained.len() < data.len() {
            self.truncated = true;
        }
        self.memory.extend_from_slice(retained);
        retained.len()
    }

    /// Drop retained bytes, keeping the supplied and inspected counts.
    pub(super) fn reset(&mut self) {
        self.memory.clear();
        self.memory.shrink_to_fit();
    }

    /// Return all retained bytes as one contiguous slice.
    ///
    /// Repeated calls return the same retained bytes.
    pub(super) fn contiguous(&self) -> &[u8] {
        &self.memory
    }

    /// Return all retained bytes, for a caller that only has `&self`.
    ///
    /// Audit logging reads the body this way after the body phase, so a later
    /// `ctl:auditLogParts` still sees it. Same bytes as [`Self::contiguous`].
    pub(super) fn retained(&self) -> &[u8] {
        &self.memory
    }

    /// Record how many retained bytes the body processor consumed.
    pub(super) fn set_inspected(&mut self, bytes: usize) {
        self.inspected = u64::try_from(bytes).unwrap_or(u64::MAX);
    }

    /// Return the counters for this buffer.
    pub(super) fn stats(&self) -> BodyIngestionStats {
        BodyIngestionStats {
            supplied: self.supplied,
            retained: u64::try_from(self.memory.len()).unwrap_or(u64::MAX),
            inspected: self.inspected,
            truncated: self.truncated,
        }
    }

    /// Bytes held by the in-memory body allocation.
    pub(super) fn allocated_bytes(&self) -> usize {
        self.memory.capacity()
    }
}

#[cfg(test)]
mod tests {
    use super::BodyBuffer;

    #[test]
    fn keeps_bytes_in_memory_up_to_the_body_limit() {
        let mut buffer = BodyBuffer::new(8);
        assert_eq!(buffer.accept(b"abcd"), 4);
        assert_eq!(buffer.contiguous(), b"abcd");
        assert_eq!(buffer.stats().retained, 4);
    }

    #[test]
    fn truncates_at_the_body_limit_and_counts_supplied_bytes() {
        let mut buffer = BodyBuffer::new(4);
        assert_eq!(buffer.accept(b"abcdef"), 4);
        assert_eq!(buffer.contiguous(), b"abcd");
        assert_eq!(
            buffer.stats(),
            super::BodyIngestionStats {
                supplied: 6,
                retained: 4,
                inspected: 0,
                truncated: true,
            }
        );
    }

    #[test]
    fn records_refused_bytes_without_retaining_them() {
        let mut buffer = BodyBuffer::new(4);
        buffer.refuse(6);
        assert_eq!(
            buffer.stats(),
            super::BodyIngestionStats {
                supplied: 6,
                retained: 0,
                inspected: 0,
                truncated: true,
            }
        );
        assert!(buffer.contiguous().is_empty());
    }

    #[test]
    fn zero_limit_retains_nothing() {
        let mut buffer = BodyBuffer::new(0);
        assert_eq!(buffer.accept(b"abc"), 0);
        assert_eq!(buffer.stats().supplied, 3);
        assert_eq!(buffer.stats().retained, 0);
        assert!(buffer.stats().truncated);
        assert_eq!(buffer.accept(b""), 0);
    }

    #[test]
    fn reset_releases_the_retained_bytes() {
        let mut buffer = BodyBuffer::new(8);
        buffer.accept(b"abcd");
        assert!(buffer.allocated_bytes() > 0, "a retained body holds an allocation");
        buffer.reset();
        assert!(buffer.contiguous().is_empty());
        assert_eq!(buffer.stats().retained, 0);
        assert_eq!(buffer.stats().supplied, 4, "supplied survives the reset");
    }
}
