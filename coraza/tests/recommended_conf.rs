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

#![expect(
    clippy::unwrap_used,
    clippy::tests_outside_test_module,
    reason = "recommended configuration tests use fixed rules and bounded fixtures"
)]

//! The shipped `coraza.conf-recommended` fails closed on the engine's error flags.

use std::collections::BTreeSet;

use coraza::{
    Waf,
    seclang::{Parser, RECOMMENDED_CONF},
};

/// The rules the recommended configuration ships, in file order.
const RECOMMENDED_RULE_IDS: [i32; 8] = [200_000, 200_001, 200_006, 200_009, 200_002, 200_003, 200_004, 200_005];

/// A complete multipart body with one benign field.
const BENIGN_MULTIPART: &[u8] = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nvalue\r\n--b--\r\n";

/// A part with an empty header block, then a SQL injection in the next field.
const EMPTY_HEADER_PART_THEN_SQLI: &[u8] = b"--b\r\n\r\nx\r\n--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n1' UNION SELECT password FROM users--\r\n--b--\r\n";

/// An XML body Go's decoder refuses to read.
const BAD_XML: &[u8] = b"<?xml version=\"1.1\"?><a/>";

/// The recommended configuration, with `extra` directives after it.
fn waf(extra: &str) -> Waf {
    let mut parser = Parser::new();
    parser.from_string(RECOMMENDED_CONF).unwrap();
    parser.from_string(extra).unwrap();
    assert!(parser.skipped().is_empty(), "skipped: {:?}", parser.skipped());
    parser.into_waf().unwrap()
}

/// The recommended configuration with blocking enabled, as a deployment loads it.
fn enforcing() -> Waf {
    waf("SecRuleEngine On")
}

/// The rule and status that interrupt one request, if any.
fn interruption(waf: &Waf, uri: &str, content_type: Option<&str>, body: &[u8]) -> Option<(i32, u16)> {
    let mut tx = waf.new_transaction();
    tx.process_uri(uri, "POST", "HTTP/1.1");
    tx.add_request_header("Host", "example.com");
    if let Some(content_type) = content_type {
        tx.add_request_header("Content-Type", content_type);
    }
    if let Some(interruption) = tx.process_request_headers() {
        return Some((interruption.rule_id, interruption.status));
    }
    tx.process_request_body(body)
        .map(|interruption| (interruption.rule_id, interruption.status))
}

/// `count` `name=value` pairs joined by `&`.
fn arguments(count: usize) -> String {
    (0..count)
        .map(|index| format!("a{index}=1"))
        .collect::<Vec<_>>()
        .join("&")
}

#[test]
fn the_recommended_configuration_ships_the_upstream_rules() {
    let ids: BTreeSet<i32> = RECOMMENDED_CONF
        .match_indices("\"id:'")
        .filter_map(|(start, marker)| {
            let digits = RECOMMENDED_CONF.get(start + marker.len()..)?;
            digits.get(..6)?.parse().ok()
        })
        .collect();
    assert_eq!(ids, RECOMMENDED_RULE_IDS.into_iter().collect::<BTreeSet<_>>());
    assert_eq!(enforcing().rule_count(), RECOMMENDED_RULE_IDS.len());
}

#[test]
fn body_processor_rules_select_json_and_xml() {
    let waf = enforcing();
    // Each malformed body only fails when 200000, 200001 or 200006 selected a
    // structured processor for its content type; 200002 then blocks it.
    for (content_type, body, expected) in [
        ("application/json", &b"{\"a\":"[..], Some((200_002, 400))),
        ("Application/JSON; charset=utf-8", b"{\"a\":", Some((200_002, 400))),
        ("application/problem+json", b"[1,", Some((200_002, 400))),
        ("application/xml", b"<a><b>1</b>", Some((200_002, 400))),
        ("application/xml", b"hello", Some((200_002, 400))),
        ("application/xml", BAD_XML, Some((200_002, 400))),
        ("text/xml", BAD_XML, Some((200_002, 400))),
        ("application/soap+xml", BAD_XML, Some((200_002, 400))),
        ("application/json", b"{\"a\":1}", None),
        ("application/vnd.api+json", b"{\"a\":[1,2]}", None),
        ("text/xml", b"<a>1</a>", None),
        // RAW bodies are not parsed, so they cannot fail to parse.
        ("text/plain", b"{\"a\":", None),
    ] {
        assert_eq!(
            interruption(&waf, "/", Some(content_type), body),
            expected,
            "{content_type} {}",
            String::from_utf8_lossy(body)
        );
    }
}

#[test]
fn multipart_parse_and_strict_errors_fail_closed() {
    let waf = enforcing();
    let multipart = Some("multipart/form-data; boundary=b");
    // No final delimiter: the body processor fails and 200002 blocks before 200003.
    assert_eq!(
        interruption(
            &waf,
            "/",
            multipart,
            b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nvalue"
        ),
        Some((200_002, 400))
    );
    // A repeated part header parses, but fails strict validation: only 200003 sees it.
    assert_eq!(
        interruption(
            &waf,
            "/",
            multipart,
            b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\nvalue\r\n--b--\r\n"
        ),
        Some((200_003, 400))
    );
    // So does a disposition that other parsers read differently: this file is a field to PHP.
    assert_eq!(
        interruption(
            &waf,
            "/",
            multipart,
            b"--b\r\nContent-Disposition: form-data; name=q; x='; filename=a.txt; y='\r\n\r\nvalue\r\n--b--\r\n"
        ),
        Some((200_003, 400))
    );
    assert_eq!(
        interruption(
            &waf,
            "/",
            multipart,
            b"--b\r\nContent-Disposition: form-data; name=\"q\";filename=\"a.txt\"\r\n\r\nvalue\r\n--b--\r\n"
        ),
        Some((200_003, 400))
    );
    // This filename is only a byte order mark, so the part is a field to Django.
    assert_eq!(
        interruption(
            &waf,
            "/",
            multipart,
            b"--b\r\nContent-Disposition: form-data; name=q; filename=x; filename*=utf-16''%FF%FE\r\n\r\nvalue\r\n--b--\r\n"
        ),
        Some((200_003, 400))
    );
    // Only `filename*` names this file, so the part is a field to PHP.
    assert_eq!(
        interruption(
            &waf,
            "/",
            multipart,
            b"--b\r\nContent-Disposition: form-data; name=q; filename*=utf-8''a.txt\r\n\r\nvalue\r\n--b--\r\n"
        ),
        Some((200_003, 400))
    );
    assert_eq!(interruption(&waf, "/", multipart, BENIGN_MULTIPART), None);
    assert_eq!(
        interruption(&waf, "/", Some("application/x-www-form-urlencoded"), b"a=1&b=2"),
        None
    );
}

#[test]
fn multipart_text_another_parser_may_read_as_a_part_is_denied() {
    let field = "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nv";
    let long_line = format!("\r\nX: {}\r\n", "a".repeat(4091));
    for (body, rule) in [
        (format!("{field}{field}\r\n--b--\r\n"), 200_003),
        (format!("junk {field}\r\n{field}\r\n--b--\r\n"), 200_003),
        (format!("{field}\r\n--b--\r\n{field}\r\n--b--\r\n"), 200_003),
        (
            format!("{field}\r\n{}\r\n--b--\r\n", field.replacen("--b", "--b ", 1)),
            200_003,
        ),
        // Incomplete, which is an error of the body as well.
        (format!("{field}\r\n--b\r\n"), 200_002),
    ]
    .into_iter()
    .chain(
        // Header blocks: line endings, a long line, a fold, a space in a name, no headers, a blank at the end.
        [
            ("\r\n\r\n", "\n\n"),
            ("\r\n", long_line.as_str()),
            ("\r\n\r\n", "\r\n x\r\n\r\n"),
            ("\r\n", "\r\nX Foo: a\r\n"),
            ("\r\n", "\r\n\r\n"),
            ("\r\n\r\n", " \r\n\r\n"),
        ]
        .map(|(from, to)| (format!("{}\r\n--b--\r\n", field.replacen(from, to, 1)), 200_003)),
    ) {
        let denied = interruption(
            &enforcing(),
            "/",
            Some("multipart/form-data; boundary=b"),
            body.as_bytes(),
        );
        assert_eq!(denied, Some((rule, 400)), "{body:?}");
    }
}

#[test]
fn a_multipart_boundary_another_parser_may_read_differently_is_denied() {
    let body = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nv\r\n--b--\r\n";
    let waf = enforcing();
    for (parameters, denied) in [
        ("boundary=\"b\"; charset=utf-8", None),
        ("boundary= b", Some((200_003, 400))),
        ("boundary*=utf-8''b", Some((200_003, 400))),
        ("x=\"boundary=zz\"; boundary=b", Some((200_003, 400))),
    ] {
        let content_type = format!("multipart/form-data; {parameters}");
        assert_eq!(
            interruption(&waf, "/", Some(&content_type), body),
            denied,
            "{parameters}"
        );
    }
}

#[test]
fn multipart_bodies_of_ordinary_clients_are_allowed() {
    // Captured from each client; `@` stands for the boundary.
    for (client, boundary, body) in [
        (
            "requests",
            "2133d070e62cd3faa5c1af8f4b87db23",
            "--@\r\nContent-Disposition: form-data; name=\"na me\"\r\n\r\n\u{e9}\r\n--@\r\nContent-Disposition: form-data; \
             name=\"f\"; filename=\"it's {odd};name.txt\"\r\n\r\nhello\r\nworld\n\r\n--@--\r\n",
        ),
        (
            "curl with two files in one field",
            "------------------------YEfvAXrn9HBjv3XCnELdbY",
            "--@\r\nContent-Disposition: form-data; name=\"f\"\r\nContent-Type: multipart/mixed; \
             boundary=------------------------PuBao6BMLoIUzojRcGlVid\r\n\r\n\
             --------------------------PuBao6BMLoIUzojRcGlVid\r\nContent-Disposition: attachment; filename=\"a.txt\"\r\n\
             Content-Type: text/plain\r\n\r\nx\r\n--------------------------PuBao6BMLoIUzojRcGlVid--\r\n\r\n--@--\r\n",
        ),
        (
            "Go with a transfer encoding",
            "ff29701ad8b84b401c145897625bfe3b309fdec95d92981287b341818f77",
            "--@\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\
             Content-Transfer-Encoding: binary\r\n\r\nx\r\n--@--\r\n",
        ),
    ] {
        let content_type = format!("multipart/form-data; boundary={boundary}");
        let body = body.replace('@', boundary);
        let denied = interruption(&enforcing(), "/", Some(&content_type), body.as_bytes());
        assert_eq!(denied, None, "{client}");
    }
}

#[test]
fn an_empty_header_part_is_inspected_rather_than_failing() {
    // Werkzeug skips the blank line and reads the lines after it as headers, so the baseline denies the part. It is
    // no body error: without that rule, the field after it reaches the rules that follow the baseline.
    let multipart = Some("multipart/form-data; boundary=b");
    assert_eq!(
        interruption(&enforcing(), "/", multipart, EMPTY_HEADER_PART_THEN_SQLI),
        Some((200_003, 400))
    );
    let waf = waf("SecRuleEngine On\n\
         SecRuleRemoveById 200003\n\
         SecRule ARGS_POST \"@detectSQLi\" \"id:1,phase:2,deny,status:403\"");
    assert_eq!(
        interruption(&waf, "/", multipart, EMPTY_HEADER_PART_THEN_SQLI),
        Some((1, 403))
    );
}

#[test]
fn uri_parse_errors_and_argument_limits_fail_closed() {
    let waf = enforcing();
    assert_eq!(
        interruption(&waf, "http://example.com:bad/path?q=attack", None, b""),
        Some((200_009, 400))
    );
    assert_eq!(
        interruption(&waf, &format!("/?{}", arguments(1001)), None, b""),
        Some((200_004, 400))
    );
    assert_eq!(interruption(&waf, &format!("/?{}", arguments(1000)), None, b""), None);
    let form = Some("application/x-www-form-urlencoded");
    assert_eq!(
        interruption(&waf, "/", form, arguments(1001).as_bytes()),
        Some((200_005, 400))
    );
    assert_eq!(interruption(&waf, "/", form, arguments(1000).as_bytes()), None);
}

#[test]
fn the_recommended_configuration_starts_in_detection_only() {
    // Upstream ships `SecRuleEngine DetectionOnly`: the rules match and log, but a
    // deployment must turn blocking on after loading the file.
    let waf = waf("");
    let mut tx = waf.new_transaction();
    tx.process_uri("/", "POST", "HTTP/1.1");
    tx.add_request_header("Content-Type", "application/json");
    assert!(tx.process_request_headers().is_none());
    assert!(tx.process_request_body(b"{\"a\":").is_none());
    assert!(
        tx.matched_rules().iter().any(|matched| matched.rule_id() == 200_002),
        "200002 still matches in DetectionOnly"
    );
}
