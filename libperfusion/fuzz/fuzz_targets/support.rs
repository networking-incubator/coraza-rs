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

#[path = "../../tests/common/safety.rs"]
mod safety;

const SQL_FRAGMENTS: [&[u8]; 18] = [
    b"SELECT",
    b"UNION SELECT",
    b"' OR '1'='1",
    b"-- ",
    b"/* comment */",
    b"# comment",
    b"WAITFOR DELAY",
    b"xp_cmdshell",
    b"1e+",
    b"\\\"",
    b"%75%6e%69%6f%6e",
    b"un\0ion",
    b"`identifier`",
    b"; DROP TABLE users",
    b"=",
    b"<",
    b"\xff",
    b"\0",
];
const HTML_FRAGMENTS: [&[u8]; 18] = [
    b"<script>",
    b"</script>",
    b"<img src=x onerror=alert(1)>",
    b"<a href=javascript:",
    b" onload=alert(1)>",
    b"<!--",
    b"-->",
    b"<![CDATA[",
    b"]]>",
    b"&#x3c;script&#x3e;",
    b"<svg/onload=alert(1)>",
    b"<iframe srcdoc=",
    b"<x ",
    b"=\"javascript:alert(1)\"",
    b"`",
    b"%3cscript%3e",
    b"\xff",
    b"\0",
];

pub(crate) fn exercise_raw(input: &[u8]) {
    safety::exercise(input, "raw_bytes");
}

pub(crate) fn exercise_sql(input: &[u8]) {
    safety::exercise_sql(input, "sql_grammar");
}

pub(crate) fn exercise_html(input: &[u8]) {
    safety::exercise_html(input, "html_grammar");
}

pub(crate) fn compose_grammar(input: &[u8], fragments: &[&[u8]]) -> Vec<u8> {
    let mut output = Vec::with_capacity(input.len().min(4096).saturating_mul(4));
    for controls in input.chunks(2).take(256) {
        let Some(selector) = controls.first().copied() else {
            continue;
        };
        let fragment_index = usize::from(selector) % fragments.len();
        if let Some(fragment) = fragments.get(fragment_index) {
            output.extend_from_slice(fragment);
        }
        if controls.get(1).is_some_and(|separator| *separator & 1 == 1) {
            output.push(match (controls.get(1).copied().unwrap_or_default() >> 1) & 0b111 {
                0 => b' ',
                1 => b'\0',
                2 => b'/',
                3 => b';',
                4 => b'\'',
                5 => b'`',
                6 => b'\xff',
                _ => b'=',
            });
        }
    }
    output
}

pub(crate) fn sql_grammar(input: &[u8]) -> Vec<u8> {
    compose_grammar(input, &SQL_FRAGMENTS)
}

pub(crate) fn html_grammar(input: &[u8]) -> Vec<u8> {
    compose_grammar(input, &HTML_FRAGMENTS)
}
