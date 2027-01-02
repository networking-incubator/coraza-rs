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

#![no_main]

use std::sync::OnceLock;

use coraza::{seclang::Parser, waf::Waf};
use libfuzzer_sys::fuzz_target;

/// Select the multipart processor with a phase 1 `ctl`, as a connector rule does, so the
/// parser also sees content types the automatic selection rejects.
const MULTIPART_RULES: &str = "SecRequestBodyAccess On\n\
                               SecAction \"id:1,phase:1,ctl:requestBodyProcessor=MULTIPART,pass\"";

/// Body limits under `ProcessPartial` that cut most inputs: in the first part's headers, its body or a later part.
const PARTIAL_LIMITS: [usize; 4] = [16, 40, 64, 256];

/// Boundary for inputs that carry no newline, so their bytes still reach the parser.
///
/// Delimiters are only recognised at the start of a line, so in a newline-free body this
/// boundary can only match at offset 0, where `--coraza-fuzz-fallback` is a real delimiter
/// rather than an accidental split. It is absent from the seed corpus and fits RFC 2046.
const FALLBACK_BOUNDARY: &[u8] = b"coraza-fuzz-fallback";

/// The compiled WAFs are immutable, so build them once instead of compiling rules per input: the one with no body
/// limit of its own, then one for each of [`PARTIAL_LIMITS`].
fn multipart_wafs() -> &'static [Waf] {
    static WAFS: OnceLock<Vec<Waf>> = OnceLock::new();
    WAFS.get_or_init(|| {
        let partial = PARTIAL_LIMITS.map(|limit| {
            format!("\nSecRequestBodyLimit {limit}\nSecRequestBodyLimitAction ProcessPartial")
        });
        std::iter::once(String::new())
            .chain(partial)
            .map(|limit| {
                let mut parser = Parser::new();
                parser
                    .from_string(&format!("{MULTIPART_RULES}{limit}"))
                    .expect("fuzz multipart rules compile");
                parser.into_waf().expect("fuzz multipart WAF is valid")
            })
            .collect()
    })
}

fuzz_target!(|data: &[u8]| {
    let (mode, rest) = data.split_first().map_or((0, data), |(mode, rest)| (*mode, rest));
    // Split the boundary from the body at the first newline so the seed corpus can pair
    // a boundary with a body that uses it. Malformed pairs stay interesting. Without a
    // newline the whole input is the body, so it is not dropped as an empty body.
    let (boundary, body) = rest
        .iter()
        .position(|byte| *byte == b'\n')
        .map_or((FALLBACK_BOUNDARY, rest), |newline| {
            (
                rest.get(..newline).unwrap_or_default(),
                rest.get(newline.saturating_add(1)..).unwrap_or_default(),
            )
        });
    let boundary = String::from_utf8_lossy(boundary);

    // Vary the content type so the parser sees quoted boundaries, non-form-data
    // multipart types, and types it must reject.
    let content_type = match mode % 4 {
        0 => format!("multipart/form-data; boundary={boundary}"),
        1 => format!("multipart/form-data; boundary=\"{boundary}\""),
        2 => format!("multipart/mixed; boundary={boundary}"),
        _ => format!("text/plain; boundary={boundary}"),
    };

    // The high bit, which no seed of plain text sets, puts the body under one of the limits, chosen by the next two.
    let limit = if mode & 0x80 == 0 {
        0
    } else {
        1 + usize::from((mode >> 5) & 3)
    };
    let mut tx = multipart_wafs()[limit].new_transaction();
    tx.add_request_header("Content-Type", content_type);
    tx.process_request_headers();
    let _ = tx.process_request_body(body);
});
