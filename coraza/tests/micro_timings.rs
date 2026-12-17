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

//! Rounding and overflow checks for the microbenchmark report.

#[path = "../benches/micro/timing.rs"]
mod timing;

#[cfg(test)]
mod tests {
    #[test]
    fn sorted_medians_round_half_nanoseconds_down_without_overflow() {
        for (samples, expected) in [
            ([].as_slice(), 0),
            (&[8], 8),
            (&[10, 30], 20),
            (&[2, 3, 9], 3),
            (&[1, 4, 7, 10], 5),
            (&[u64::MAX - 2, u64::MAX], u64::MAX - 1),
        ] {
            assert_eq!(super::timing::median_ns(samples), expected, "{samples:?}");
        }
    }
}
