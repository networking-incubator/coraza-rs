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

use coraza::{
    Waf,
    seclang::{Parser, RECOMMENDED_CONF},
};

/// The rules the recommended configuration ships, in file order: Go's, then 200100, which Go does not have, as this
/// engine also denies a `Content-Type` holding a control or non-ASCII byte.
const RECOMMENDED_RULE_IDS: [i32; 15] = [
    200_013, 200_000, 200_001, 200_006, 200_009, 200_004, 200_005, 200_002, 200_010, 200_011, 200_003, 200_007,
    200_016, 200_012, 200_100,
];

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
    assert!(parser.warnings().is_empty(), "warnings: {:?}", parser.warnings());
    parser.into_waf().unwrap()
}

/// The recommended configuration with blocking enabled, as a deployment loads it.
fn enforcing() -> Waf {
    waf("SecRuleEngine On")
}

/// The rule and status that interrupt one request, if any.
fn interruption(waf: &Waf, uri: &str, content_type: Option<&str>, body: &[u8]) -> Option<(i32, u16)> {
    interruption_of(waf, uri, content_type.map(str::as_bytes).as_slice(), body)
}

/// [`interruption`] of a request with several `Content-Type` headers.
fn interruption_of(waf: &Waf, uri: &str, content_types: &[&[u8]], body: &[u8]) -> Option<(i32, u16)> {
    let mut tx = waf.new_transaction();
    tx.process_uri(uri, "POST", "HTTP/1.1");
    tx.add_request_header("Host", "example.com");
    for content_type in content_types {
        tx.add_request_header("Content-Type", content_type);
    }
    if let Some(interruption) = tx.process_request_headers() {
        return Some((interruption.rule_id, interruption.status));
    }
    tx.process_request_body(body)
        .map(|interruption| (interruption.rule_id, interruption.status))
}

#[test]
fn json_names_left_out_at_their_own_cap_are_no_dropped_arguments() {
    // The names read as values after the stray `}` pass their cap, `SecArgumentsLimit`; no argument passes its own.
    let left_out = &br#"{"a":[},"x",1,"y"[{}],"w"[{}],"z",2}"#[..];
    let flag_is_0 = "SecRuleRemoveById 200002
                     SecRule ARGUMENTS_LIMIT_REACHED \"@eq 0\" \"id:1,phase:2,deny,status:403\"";
    for (extra, body, want) in [
        // The body error denies it, as before, and not the argument limit.
        ("", left_out, Some((200_002, 400))),
        ("SecRuleRemoveById 200002", left_out, None),
        (flag_is_0, left_out, Some((1, 403))),
        // A dropped argument still sets the flag.
        ("", br#"{"a":1,"b":2,"c":3,"d":4}"#, Some((200_005, 400))),
    ] {
        let waf = waf(&format!("SecRuleEngine On\nSecArgumentsLimit 3\n{extra}"));
        let body_text = String::from_utf8_lossy(body);
        assert_eq!(
            interruption(&waf, "/", Some("application/json"), body),
            want,
            "{extra}: {body_text}"
        );
    }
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
    let ids: Vec<i32> = RECOMMENDED_CONF
        .match_indices("\"id:'")
        .filter_map(|(start, marker)| {
            let digits = RECOMMENDED_CONF.get(start + marker.len()..)?;
            digits.get(..6)?.parse().ok()
        })
        .collect();
    assert_eq!(ids, RECOMMENDED_RULE_IDS);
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
fn a_content_type_with_a_control_or_non_ascii_byte_is_denied() {
    let baseline = enforcing();
    let denied = Some((200_100, 400));
    let (json, form) = (&b"{\"a\":1}"[..], &b"a=1"[..]);
    let multipart = &b"------x\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nv\r\n------x--\r\n"[..];
    for (content_types, body, expected) in [
        // A backend that lower-cases the media type reads U+0130 as `i`, which the body processor rules do not.
        (&["appl\u{130}cation/json".as_bytes()][..], json, denied),
        (
            &["mult\u{130}part/form-data; boundary=----x".as_bytes()],
            multipart,
            denied,
        ),
        (&["\u{a0}application/json".as_bytes()], json, denied),
        (&[b"application/json\xa0"], json, denied),
        (&[b"text/plain; a\xff=1"], form, denied),
        (&[b"text/plain; name=r\xc3\xa9sum\xc3\xa9"], form, denied),
        // Only a parameter value is quoted, so not in the media type, after the string or without its end.
        (&["appl=\"\u{130}\"cation/json".as_bytes()], json, denied),
        (&[b"text/plain; a=\"b\"\xc3\xa9"], form, denied),
        (&[b"text/plain; a=\"\xc3\xa9"], form, denied),
        // Every quote pairs, so a stray one cannot make a later byte look quoted.
        (&["text/plain; a=\";b=\"\u{130}\"".as_bytes()], form, denied),
        (
            &["text/plain; a=\";b=\"; char\u{130}set=x; c=\"x\"".as_bytes()],
            form,
            denied,
        ),
        (&["\";a=\"appl\u{130}cation/json\"".as_bytes()], json, denied),
        (
            &["a=\";b=\"mult\u{130}part/form-data; boundary=----x;c=\"".as_bytes()],
            multipart,
            denied,
        ),
        (&[b"text/plain; a=\";b=\"\xe9=1;c=\""], form, denied),
        (&[b"text/plain; a=\"abc"], form, denied),
        // Only the quoted value of a `;name=` may hold non-ASCII, and a quoted-pair's backslash escapes its quote.
        (&[b"text/plain;=\"\xe9\""], form, denied),
        (&[b"text/plain;a/b=\"\xe9\""], form, denied),
        (&["text/plain;char\u{130}set=\"x\"".as_bytes()], form, denied),
        (&[b"text/plain; a = \"\xe9\""], form, denied),
        (&[b"\"\\\xe9\""], form, denied),
        (&[b"text/plain;a=\"\xe9\\\""], form, denied),
        (&[b"text/plain;a b=\"\xe9\""], form, denied),
        (&[b"text/plain;a==\"\xe9\""], form, denied),
        (&[b"text/plain; a\"\xe9\""], form, denied),
        (&[b"text/plain; a =\"\xe9\""], form, denied),
        (&[b"text/plain; a= \"\xe9\""], form, denied),
        (&[b"text/plain; a=\"x\\\""], form, denied),
        // Control bytes, which no part of a field value allows.
        (&[b"text/plain\x08"], form, denied),
        (&[b"text/plain\x1f"], form, denied),
        (&[b"text/plain;\x0ba=\"\xe9\""], form, denied),
        (&[b"text/plain; a=\"\0\""], form, denied),
        (&[b"text/plain; a=\"\x0b\""], form, denied),
        (&[b"text/plain; a=\"\x0c\""], form, denied),
        (&[b"text/plain; a=\"\x1f\""], form, denied),
        (&[b"text/plain; a=\"\x7f\""], form, denied),
        (&[b"text/plain; a=\"\\\0\""], form, denied),
        (&[b"text/plain; a=\"\\\n\""], form, denied),
        (&[b"text/plain; a=\"\\\r\""], form, denied),
        (&[b"text/plain; a=\"\\\x7f\""], form, denied),
        (&[b"text/plain; a=\"\\\x0b\""], form, denied),
        (&[b"text/plain; a=\"\\\x0c\""], form, denied),
        (&[b"text/plain; a=\"\\\x1f\""], form, denied),
        (&[b"application/json\0"], json, denied),
        (&[b"application/json\n"], json, denied),
        (&[b"application/json\x0b"], json, denied),
        (&[b"application/json\x0c"], json, denied),
        (&[b"application/json\r"], json, denied),
        (&[b"application/json\x7f"], json, denied),
        (&["\nappl\u{130}cation/json".as_bytes()], json, denied),
        (&[b"text/plain; a=\"\n\""], form, denied),
        (&[b"text/plain; a=\"\r\""], form, denied),
        (&[b"text/plain; a=\"\n\xe9\""], form, denied),
        (&[b"text/plain; a=\"\r\xe9\""], form, denied),
        (&[b"text/plain; a=\"\x01\""], form, denied),
        (&[b"text/plain; a=\"\\\x01\""], form, denied),
        (&[b"application/json; charset=utf-8"], json, None),
        (&[b"application/json\t;\tcharset=utf-8"], json, None),
        (&[b"multipart/form-data; boundary=----x"], multipart, None),
        (&[b"text/plain; charset=\"us-ascii\""], form, None),
        (&[b"text/plain; a = \"x\""], form, None),
        (&[b"text/plain; \"x\""], form, None),
        (&[b"text/plain; name=\"r\xc3\xa9sum\xc3\xa9\xff.txt\""], form, None),
        (&[b"text/plain;\ta=\"\t\\\"\\\xff\xff\""], form, None),
        (&[], b"", None),
    ] {
        let types: Vec<_> = content_types
            .iter()
            .map(|value| String::from_utf8_lossy(value))
            .collect();
        assert_eq!(
            interruption_of(&baseline, "/", content_types, body),
            expected,
            "{types:?}"
        );
    }
    // Every header is checked, not only the first.
    let without_single = waf("SecRuleEngine On\nSecRuleRemoveById 200013");
    let two = [b"text/plain".as_slice(), "appl\u{130}cation/json".as_bytes()];
    assert_eq!(interruption_of(&without_single, "/", &two, json), denied);
}

#[test]
fn a_content_type_a_backend_may_read_differently_is_parsed_or_denied() {
    // Without 200100, which denies the non-ASCII rows first: the other rules must still handle them.
    let waf = waf("SecRuleEngine On\nSecRuleRemoveById 200100");
    let (bad_json, bad_xml, form) = (&b"{\"a\":"[..], &b"<a>"[..], &b"a=1"[..]);
    let (parsed, charset, two_charsets) = (Some((200_002, 400)), Some((200_010, 400)), Some((200_011, 400)));
    for (content_types, body, expected) in [
        // A backend trims what is before the media type. As above, the body only fails if it was parsed.
        (&["\u{a0}application/json".as_bytes()][..], bad_json, parsed),
        (&["\u{3000}text/xml".as_bytes()], bad_xml, parsed),
        (&[b"\xa0application/vnd.a+json"], bad_json, parsed),
        (&[b"\0\xff;application/soap+xml"], bad_xml, parsed),
        (&[b"application/vnd.a_b!\xff+json; x=1"], bad_json, parsed),
        (&[b"xapplication/json"], bad_json, None),
        (&[b"application/a; x=b+json"], bad_json, None),
        (&[b"text/plain; charset=\"UTF-8\"; x=1"], form, None),
        (&[b"text/plain;charset = windows-1252"], form, None),
        (&[b"text/plain; charset=ibm037"], form, charset),
        (&[b"text/plain; charset=utf-8\xa0"], form, charset),
        (&[b"text/plain; charset=utf-8, x"], form, charset),
        (&[b"text/plain; charset=utf-8; Charset=utf-8"], form, two_charsets),
        (&[b"text/plain", b"text/plain"], form, Some((200_013, 400))),
    ] {
        let types: Vec<_> = content_types
            .iter()
            .map(|value| String::from_utf8_lossy(value))
            .collect();
        assert_eq!(interruption_of(&waf, "/", content_types, body), expected, "{types:?}");
    }
}

#[test]
fn a_multipart_part_whose_filename_a_backend_may_read_differently_is_denied() {
    let baseline = enforcing();
    let without_strict = waf("SecRuleEngine On\nSecRuleRemoveById 200003");
    let strict = Some((200_003, 400));
    let charset = Some((200_007, 400));
    let in_name = Some((200_016, 400));
    for (disposition, denied, denied_without_strict) in [
        (
            "name=\"q\"; filename=\"a.txt\"; filename*=ISO-8859-1''caf%E9.txt",
            None,
            None,
        ),
        (
            "name=\"q\"; filename=\"a.txt\"; filename*=iso-8859-1''shell.ph%85p",
            strict,
            None,
        ),
        (
            "name=\"q\"; filename=\"a.txt\"; filename*=ibm037''a.txt",
            strict,
            charset,
        ),
        ("name=\"q; filename=shell.php; x\"", in_name, in_name),
        ("name=\"q; FileName* =x\"", in_name, in_name),
        ("name=\"q; xfilename=x\"", None, None),
        ("name=\"q\"; filename=\"a; filename=b.txt\"", None, None),
    ] {
        let body = format!("--b\r\nContent-Disposition: form-data; {disposition}\r\n\r\nv\r\n--b--\r\n");
        for (waf, expected) in [(&baseline, denied), (&without_strict, denied_without_strict)] {
            let multipart = Some("multipart/form-data; boundary=b");
            assert_eq!(
                interruption(waf, "/", multipart, body.as_bytes()),
                expected,
                "{disposition}"
            );
        }
    }
}

#[test]
fn a_multipart_mixed_body_is_checked_and_inspected_as_a_form() {
    let waf = waf("SecRuleEngine On\nSecRule ARGS_POST \"@detectSQLi\" \"id:1,phase:2,deny,status:403\"");
    let mixed = Some("multipart/mixed; boundary=b");
    let sqli = b"--b\r\nContent-Type: text/plain\r\n\r\n1' UNION SELECT password FROM users--\r\n--b--\r\n";
    assert_eq!(interruption(&waf, "/", mixed, BENIGN_MULTIPART), None);
    assert_eq!(interruption(&waf, "/", mixed, sqli), Some((1, 403)));
    assert_eq!(interruption(&waf, "/", mixed, b"text"), Some((200_002, 400)));
}

#[test]
fn a_response_with_dropped_arguments_is_denied() {
    let waf = waf("SecRuleEngine On\nSecResponseBodyMimeType application/json\n\
         SecAction \"id:1,phase:3,pass,nolog,ctl:responseBodyProcessor=JSON\"");
    for (values, denied) in [(1000, None), (1001, Some((200_012, 500)))] {
        let mut tx = waf.new_transaction();
        tx.process_uri("/", "GET", "HTTP/1.1");
        assert!(tx.process_request_headers().is_none());
        assert!(tx.process_request_body(b"").is_none());
        tx.add_response_header("Content-Type", "application/json");
        assert!(tx.process_response_headers(200, "HTTP/1.1").is_none());
        let body = format!("[{}]", vec!["1"; values].join(","));
        let interruption = tx.process_response_body(body.as_bytes());
        assert_eq!(interruption.map(|stop| (stop.rule_id, stop.status)), denied, "{values}");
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
fn a_multipart_part_that_holds_another_multipart_body_is_denied() {
    let waf = enforcing();
    for (what, body) in [
        (
            "an upload a backend may save",
            "--b\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Type: multipart/mixed; boundary=zz\r\n\r\n\
             --zz\r\nContent-Disposition: form-data; name=\"g\"; filename=\"shell.jsp\"\r\n\r\np\r\n--zz--\r\n--b--\r\n",
        ),
        (
            "an upload under another parameter, which Netty takes as the boundary",
            "--b\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Type: multipart/mixed; x=zz\r\n\r\n\
             --zz\r\nContent-Disposition: form-data; name=\"g\"; filename=\"shell.jsp\"\r\n\r\np\r\n--zz--\r\n--b--\r\n",
        ),
        // As the client sends it, with the outer boundary replaced. Go Coraza 3.9.0 denies it too.
        (
            "curl -F 'f=@a.txt,b.txt'",
            "--b\r\nContent-Disposition: form-data; name=\"f\"\r\nContent-Type: multipart/mixed; \
             boundary=------------------------PuBao6BMLoIUzojRcGlVid\r\n\r\n\
             --------------------------PuBao6BMLoIUzojRcGlVid\r\nContent-Disposition: attachment; filename=\"a.txt\"\r\n\
             Content-Type: text/plain\r\n\r\nx\n\r\n\
             --------------------------PuBao6BMLoIUzojRcGlVid\r\nContent-Disposition: attachment; filename=\"b.txt\"\r\n\
             Content-Type: text/plain\r\n\r\ny\n\r\n--------------------------PuBao6BMLoIUzojRcGlVid--\r\n\r\n--b--\r\n",
        ),
    ] {
        let denied = interruption(&waf, "/", Some("multipart/form-data; boundary=b"), body.as_bytes());
        assert_eq!(denied, Some((200_003, 400)), "{what}");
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
    // An XML body over the limit is a body error too, but is reported as the overflow it is.
    let xml = format!("<a>{}</a>", "<b>1</b>".repeat(1001));
    assert_eq!(
        interruption(&waf, "/", Some("text/xml"), xml.as_bytes()),
        Some((200_005, 400))
    );
}

#[test]
fn a_malformed_host_is_denied_before_a_host_exemption_reads_it() {
    let waf = waf(
        "SecRuleEngine On\nSecRule SERVER_NAME \"@streq static.example.com\" \"id:1,phase:1,allow\"\n\
         SecRule REQUEST_URI \"@contains attack\" \"id:2,phase:1,deny,status:403\"",
    );
    for (host, expected) in [
        ("static.example.com:80", None),
        ("admin.example.com", Some((2, 403))),
        ("static.example.com:@admin.example.com", Some((200_009, 400))),
        ("static.example.com:80@admin.example.com", Some((200_009, 400))),
    ] {
        for server_name_only in [false, true] {
            let mut tx = waf.new_transaction();
            tx.process_uri("/attack", "GET", "HTTP/1.1");
            tx.set_server_name(host);
            if !server_name_only {
                tx.add_request_header("Host", host);
            }
            let interruption = tx.process_request_headers().map(|stop| (stop.rule_id, stop.status));
            assert_eq!(interruption, expected, "{host} {server_name_only}");
        }
    }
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
