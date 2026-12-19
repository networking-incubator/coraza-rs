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

//! Statistics shared by the microbenchmarks and their regression tests.

/// Median of sorted nanosecond timings, rounding half nanoseconds down.
pub(super) fn median_ns(sorted: &[u64]) -> u64 {
    let lower = sorted.len().saturating_sub(1) / 2;
    sorted
        .get(lower)
        .zip(sorted.get(sorted.len() / 2))
        .map_or(0, |(&a, &b)| a.midpoint(b))
}
