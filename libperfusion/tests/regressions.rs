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
//! Regression inputs that must preserve their expected detection outcomes.

#![expect(
    clippy::tests_outside_test_module,
    reason = "Cargo integration test targets consist of tests."
)]
#![expect(
    clippy::unwrap_used,
    reason = "Missing expected tokens should fail the test immediately."
)]

#[test]
fn sqli_number_comment_after_leading_whitespace() {
    // The byte after the number is read at its offset, not at its length.
    assert!(libperfusion::sqli(b"\t1--").is_some());
    assert!(libperfusion::sqli(b"  1--").is_some());
    assert!(libperfusion::sqli(b"1--").is_some());
}

#[test]
fn xss_byte_ff_is_not_the_end_of_the_input() {
    assert!(libperfusion::xss(b"<img \xff onerror=alert(1)>"));
    assert!(libperfusion::xss(b"<img \xff\xff onerror=alert(1)>"));
    // Nothing to detect once the handler is gone.
    assert!(!libperfusion::xss(b"<img \xff alt=x>"));
}

#[test]
fn xss_ignores_nuls_inside_go_normalized_names_values_and_comments() {
    for input in [
        b"<a on\0error=1>".as_slice(),
        b"<sv\0gload>",
        b"<a xm\0lns=1>",
        b"href=ja\0va:",
        b"<?im\0port namespace=\"t\">",
        b"<!EN\0TITY x SYSTEM \"file:///etc/passwd\">",
    ] {
        assert!(libperfusion::xss(input), "{:?}", input.escape_ascii());
    }
}

#[test]
fn xss_percent_comment_does_not_hide_markup() {
    for (input, expected) in [
        (b"<% <script>alert(1)</script> %>".as_slice(), true),
        (b"<% <script>alert(1)</script>", true),
        (b"<%<script src=//x>", true),
        (b"<%\t<script>", true),
        (b"<% <scr\0ipt>", true),
        (b"<% <base href=//x>", true),
        (b"<% <object data=//x>", true),
        (b"<% <% <script>", true),
        (b"<% <script> %><% x %>", true),
        (b"<a b=\"'><% <script>alert(1)</script>", true),
        (b"<a b='\"><% <script>alert(1)</script>", true),
        (b"<a b=\"`><% <script>alert(1)</script>", true),
        (b"<a b=\"x><% <script>alert(1)</script>", true),
        // Only the comment reading flags the backtick.
        (b"<%`", true),
        (b"<% ` %>", true),
        (b"<% just text %>", false),
        (b"<% <b>text</b> %>", false),
        (b"50<%60 a", false),
        (b"a <% b %> c", false),
    ] {
        assert_eq!(libperfusion::xss(input), expected, "{:?}", input.escape_ascii());
    }
}

#[test]
fn xss_percent_comment_run_needs_no_stack() {
    for before in ["", "<a b=\"'>"] {
        let input = [before.as_bytes(), &b"<%".repeat(32 * 1024)].concat();
        let scan = std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || libperfusion::xss(&input));
        assert!(!scan.unwrap().join().unwrap());
    }
}

#[test]
fn xss_end_tag_does_not_hide_the_next_tag() {
    for (input, expected) in [
        (b"></><script>alert(1)</script>".as_slice(), true),
        (b"></a ><script>alert(1)</script>", true),
        (b"></a/><script>alert(1)</script>", true),
        (b"\"></a b=\"c\"><script>alert(1)</script>", true),
        (b"<b></><script>alert(1)</script>", true),
        (b"<b></b ><script>alert(1)</script>", true),
        (b"<p>hi</p ><script>alert(1)</script>", true),
        (b"<b></b >text<!-- c --><script>", true),
        (b"<b><% </b ><script>", true),
        (b"<b></b ><i>x</i>", false),
        (b"</p ><p>", false),
        (b"a </> b", false),
        // A name with `>` right after it is not checked in an end tag.
        (b"<b></b ></script>", false),
        (b"></></script>", false),
    ] {
        assert_eq!(libperfusion::xss(input), expected, "{}", input.escape_ascii());
    }
}

#[test]
fn xss_uses_exact_normalized_attribute_names() {
    let overlong_svg = [b"<svg".as_slice(), &[b'x'; 64], b">"].concat();
    for input in [
        b"<a onerrorfoo=1>".as_slice(),
        b"<a xmlnsfoo=1>",
        b"<a xlinkfoo=1>",
        b"<a attributename=href>",
        b"<a attributename=style>",
    ] {
        assert!(!libperfusion::xss(input), "{:?}", input.escape_ascii());
    }

    assert!(!libperfusion::xss(&overlong_svg));
    assert!(libperfusion::xss(b"<a attributename=onclick>"));
    assert!(libperfusion::xss(b"xlink=1"));
}

#[test]
fn sqli_unicode_uppercase_matches_go_keywords() {
    assert_eq!(
        libperfusion::sqli("1 UNıON SELECT 1".as_bytes()).unwrap().as_str(),
        "1UE1"
    );
    assert_eq!(
        libperfusion::sqli("1 UNION ſELECT 1".as_bytes()).unwrap().as_str(),
        "1UE1"
    );
}

#[test]
fn sqli_uses_current_like_operator_folding() {
    assert_eq!(libperfusion::sqli(b"1 LIKE (SELECT 1)").unwrap().as_str(), "1o(E1");
    assert_eq!(
        libperfusion::sqli(b"' OR (8459 LIKE (SELECT 8459)) * 4906 -- ")
            .unwrap()
            .as_str(),
        "s&(1o"
    );
}

#[test]
fn sqli_mysql_hash_comment_terminates_an_injected_string() {
    // Upstream suppresses every "sc" whose comment starts with '#', which
    // makes "admin'#" -- a complete MySQL login bypass -- invisible.
    assert_eq!(libperfusion::sqli(b"admin'#").unwrap().as_str(), "sc");
    assert_eq!(libperfusion::sqli(b"admin'#x").unwrap().as_str(), "sc");
    assert_eq!(libperfusion::sqli(b"1'#").unwrap().as_str(), "sc");

    // The suppression is kept for text that merely contains a '#', and for a
    // self-contained literal the input opened itself.
    assert!(libperfusion::sqli(b"1# blah blah").is_none());
    assert!(libperfusion::sqli(b"issue #42 is open").is_none());
    assert!(libperfusion::sqli(b"'abc' #note").is_none());
}

#[test]
fn sqli_ansi_comment_with_trailing_whitespace_terminates_the_statement() {
    // ANSI SQL and MySQL both require whitespace after "--", so "admin'-- "
    // is the more canonical terminator; upstream suppresses it and keeps the
    // rarer "admin'--".
    assert_eq!(libperfusion::sqli(b"admin'-- ").unwrap().as_str(), "sc");
    assert_eq!(libperfusion::sqli(b"admin'--\t").unwrap().as_str(), "sc");
    assert_eq!(libperfusion::sqli(b"admin'--").unwrap().as_str(), "sc");

    assert!(libperfusion::sqli(b"foo--").is_none());
    assert!(libperfusion::sqli(b"--blah").is_none());
}

#[test]
fn sqli_ansi_comment_after_an_injected_string_terminates_the_statement() {
    // "admin'-- -" is the usual sqlmap and manual login-bypass suffix. The
    // comment body is not white space, but the input closed a string it did
    // not open, white space follows the "--", and the comment ends the input.
    for payload in [
        b"admin'-- -".as_slice(),
        b"admin'-- x",
        b"admin' -- -",
        b"admin'--\tx",
        b"admin\"-- -",
        b"admin\" -- x",
        b"1'-- -",
        b"admin'-- see note",
    ] {
        assert_eq!(
            libperfusion::sqli(payload).map(|fingerprint| fingerprint.as_str().to_owned()),
            Some("sc".to_owned()),
            "{}",
            payload.escape_ascii()
        );
    }

    // Without a string the input closed, text after "--" is still prose, and
    // so is a self-contained literal followed by a comment.
    for benign in [
        b"note -- draft".as_slice(),
        b"foo-- bar",
        b"'abc' -- note",
        b"it's fine -- see note",
        // A variable before the comment reaches the same rule and is not a
        // string the input closed.
        b"@user -- see note",
        b"@a-- x",
    ] {
        assert!(libperfusion::sqli(benign).is_none(), "{}", benign.escape_ascii());
    }

    // "--" with no white space after it is how a command-line flag is quoted
    // in text, and upstream's own "foo'--'bar'" is clean. These stay misses.
    for benign in [
        b"Use '--dry-run' first".as_slice(),
        b"'--force' option",
        b"The flag can be overridden with '--no-hidden'.",
        b"\"--help\"",
        b"James' --> next",
        b"foo'--'bar'",
    ] {
        assert!(libperfusion::sqli(benign).is_none(), "{}", benign.escape_ascii());
    }

    // The cost of sparing quoted flags: outside MySQL and MariaDB, "--x" is a
    // comment too, so this bypass stays a miss, as it is upstream. Only the
    // last comment is judged, so an earlier spaced one does not change that.
    assert!(libperfusion::sqli(b"admin'--x").is_none());
    assert!(libperfusion::sqli(b"admin'-- -\n--x").is_none());

    // A number on the left was already a hit through its own branch.
    assert_eq!(libperfusion::sqli(b"1-- foo").unwrap().as_str(), "1c");

    // The accepted cost: text in which "-- " follows the first single or the
    // first double quote has the tokens of the bypass, so a possessive, an
    // inch or a foot mark before a spaced dash is flagged. No rule on the
    // tokens separates these from "admin'-- x"; the '#' case has the same
    // class.
    for false_positive in [
        b"the Smiths' -- see note".as_slice(),
        b"Size 27\" -- monitor",
        b"it's 12\" -- approx",
        b"6' -- tall",
    ] {
        assert_eq!(
            libperfusion::sqli(false_positive).map(|fingerprint| fingerprint.as_str().to_owned()),
            Some("sc".to_owned()),
            "{}",
            false_positive.escape_ascii()
        );
    }
}

#[test]
fn sqli_comment_followed_only_by_white_space_ends_the_input() {
    // An end-of-line comment token stops before its line break, so
    // "admin'-- -\n" did not end the input and passed. An application that
    // trims its input before building the query sends "admin'-- -".
    for payload in [
        b"admin'#\n".as_slice(),
        b"admin'#x\r\n",
        b"admin'#x \n",
        b"admin'-- \n",
        b"admin'-- -\n",
        b"admin'-- -\r\n",
        b"admin'-- -\n\n",
        b"admin'-- - \t\r\n",
        b"1'-- -\n",
        // The lexer skips control bytes as white space too. Java's
        // String.trim() strips those up to 0x20, not 0x7F.
        b"admin'-- -\n\x01",
        b"admin'#\n\x7f",
        b"admin'-- \n\x7f",
    ] {
        assert_eq!(
            libperfusion::sqli(payload).map(|fingerprint| fingerprint.as_str().to_owned()),
            Some("sc".to_owned()),
            "{}",
            payload.escape_ascii()
        );
    }

    // Text after the line break is not a terminator, and trailing white space
    // does not make prose SQL.
    for benign in [
        b"admin'-- -\nsee note".as_slice(),
        b"admin'#x\nmore",
        b"'abc' -- note\n",
        b"note -- draft\n",
        b"issue #42 is open\n",
    ] {
        assert!(libperfusion::sqli(benign).is_none(), "{}", benign.escape_ascii());
    }
}

#[test]
fn sqli_comment_terminator_is_read_past_the_token_size() {
    // A token keeps at most 31 bytes of its text. The terminator rules used
    // that length to find the end of the comment, so one of 32 bytes or more
    // looked as if text followed it: "admin'-- " plus 29 bytes passed.
    for (terminator, tail) in [("-- ", ""), ("-- ", "\n"), ("-- ", " \r\n"), ("#", ""), ("#", "\n")] {
        for padding in [28, 29, 30, 31, 32, 60, 300] {
            let payload = format!("admin'{terminator}{}{tail}", "a".repeat(padding));
            assert_eq!(
                libperfusion::sqli(payload.as_bytes()).map(|fingerprint| fingerprint.as_str().to_owned()),
                Some("sc".to_owned()),
                "{}",
                payload.escape_debug()
            );
        }
    }
    assert_eq!(
        libperfusion::sqli(b"admin'-- this comment is padded beyond thirty-one bytes")
            .unwrap()
            .as_str(),
        "sc"
    );

    // The accepted cost: the 31-byte cutoff was sparing long prose in which a
    // '#' follows the first quote. It has the tokens of "admin'#" padded, so
    // it is flagged now, like the short product names upstream's samples hold.
    for false_positive in [
        b"Lines starting with a hash (\"#\") are ignored, so they can be used for comments".as_slice(),
        b"color \"#ff007f\" or rgb(255, 0, 128) if not set",
    ] {
        assert_eq!(
            libperfusion::sqli(false_positive).map(|fingerprint| fingerprint.as_str().to_owned()),
            Some("sc".to_owned()),
            "{}",
            false_positive.escape_ascii()
        );
    }

    // Length does not make prose a terminator: no string the input closed,
    // a self-contained literal, text after the line break, or no white space
    // after the "--".
    let long = "a".repeat(60);
    for benign in [
        format!("note -- {long}"),
        format!("'abc' -- {long}"),
        format!("'abc' #{long}"),
        format!("admin'-- {long}\nsee note"),
        format!("admin'#{long}\nmore"),
        format!("Use '--dry-run-{long}' first"),
    ] {
        assert!(
            libperfusion::sqli(benign.as_bytes()).is_none(),
            "{}",
            benign.escape_debug()
        );
    }
}

#[test]
fn sqli_dash_comment_opens_on_a_control_byte_as_in_mysql() {
    // MySQL opens a "--" comment on white space or a control character, so
    // "admin'--<0x01>" ends the statement there as "admin'-- " does.
    for payload in [
        b"admin'--\x01".as_slice(),
        b"admin'--\x01x",
        b"admin'--\x1f-",
        b"admin'--\x7f-",
        b"admin'--\x0b",
        b"admin'--\xa0",
    ] {
        assert_eq!(
            libperfusion::sqli(payload).map(|fingerprint| fingerprint.as_str().to_owned()),
            Some("sc".to_owned()),
            "{}",
            payload.escape_ascii()
        );
    }
    // Any other byte after the "--" still reads as a quoted flag.
    assert!(libperfusion::sqli(b"admin'---").is_none());

    // After a double quote only the MySQL reading applies. DEL opens a
    // comment directly, while these other controls need the fallback.
    for known_miss in [b"admin\"--\x01".as_slice(), b"admin\"--\x01x"] {
        assert!(
            libperfusion::sqli(known_miss).is_none(),
            "{}",
            known_miss.escape_ascii()
        );
    }
    for payload in [b"admin\"--\x01".as_slice(), b"admin\"--\x01x", b"admin\"--\x1f-"] {
        assert_eq!(
            libperfusion::sqli_with_strict_fallback(payload).map(|fingerprint| fingerprint.as_str().to_owned()),
            Some("sc".to_owned()),
            "{}",
            payload.escape_ascii()
        );
    }
    let del = b"admin\"--\x7f";
    for (api, result) in [
        ("sqli", libperfusion::sqli(del)),
        (
            "sqli_with_strict_fallback",
            libperfusion::sqli_with_strict_fallback(del),
        ),
    ] {
        assert_eq!(
            result.as_ref().map(libperfusion::Fingerprint::as_str),
            Some("sc"),
            "{api}"
        );
    }
    assert_eq!(libperfusion::sqli(b"admin\"-- x").unwrap().as_str(), "sc");
}

#[test]
fn sqli_ignores_union_inside_a_del_line_comment() {
    let input = b"--\x7f1 union ";
    assert_eq!(libperfusion::sqli(input), None);
    assert_eq!(libperfusion::sqli_with_strict_fallback(input), None);
}

#[test]
fn sqli_mariadb_executable_comment_is_banned_like_the_mysql_one() {
    // MariaDB runs the body of "/*M! ... */" as upstream's "/*! ... */" is
    // run by MySQL; upstream bans only the latter.
    for payload in [
        b"/*M!50000 1*/ OR 1=1".as_slice(),
        b"/*M!50000union*/select 1",
        b"1/*M!or 1=1*/",
        b"/*M!UNION SELECT pass FROM users*/",
        b"/*M!",
    ] {
        assert_eq!(
            libperfusion::sqli(payload).map(|fingerprint| fingerprint.as_str().to_owned()),
            Some("X".to_owned()),
            "{}",
            payload.escape_ascii()
        );
    }

    // Only the two bytes "M!" directly after "/*" make the comment executable.
    for benign in [
        b"/*M plain comment*/ x".as_slice(),
        b"/* M! spaced */ x",
        b"/*M",
        b"/*m!lower*/ x",
    ] {
        assert!(libperfusion::sqli(benign).is_none(), "{}", benign.escape_ascii());
    }
}

#[test]
fn sqli_detects_short_stacked_statements() {
    // Length-4 fingerprints are thinly covered upstream, so a stacked
    // statement that ends cleanly passed while the same payload with one
    // trailing byte was caught.
    for payload in [
        b"1;WAITFOR DELAY '0:0:5'".as_slice(),
        b"1;SHUTDOWN",
        b"1;SHUTDOWN--",
        b"1;USE master",
    ] {
        assert!(
            libperfusion::sqli(payload).is_some(),
            "stacked statement not detected: {:?}",
            String::from_utf8_lossy(payload)
        );
    }
}

#[cfg(feature = "strict-sql-lookup")]
#[test]
fn sqli_classifies_modern_dialect_functions() {
    // A callable absent from the table becomes a Bareword, which moves the
    // fingerprint from the listed "s&f(" family to an unlisted one.
    for payload in [
        b"1' OR JSON_EXTRACT(a,'$.b')='x".as_slice(),
        b"1' OR JSON_VALUE(a,'$.b')='x",
        b"1' AND GTID_SUBSET(version(),1)--",
        b"1' OR LO_IMPORT('/etc/passwd')='x",
        b"1' OR OPENJSON(a)='x",
        b"1' OR STRING_SPLIT(a,',')='x",
        b"1; EXEC xp_cmdshell('dir')",
    ] {
        assert!(
            libperfusion::sqli(payload).is_some(),
            "modern dialect call not detected: {:?}",
            String::from_utf8_lossy(payload)
        );
    }
}

#[cfg(not(feature = "strict-sql-lookup"))]
#[test]
fn sqli_builtin_keeps_union_column_barewords() {
    for input in [
        b"-2 union select 1,2 copy,version() from x".as_slice(),
        b"-2 UNION SELECT 1,2VACUUM,version(),4 FROM t",
        b"-1JSON_TABLE union select 1,2,3",
        b"1LO_IMPORT union all select 1,null,null",
    ] {
        assert!(
            libperfusion::sqli(input).is_some(),
            "union column list not detected: {:?}",
            input.escape_ascii()
        );
    }
    assert!(libperfusion::sqli(b"-2 union select 1,2 zzz,version() from x").is_some());
}

/// A number joined by a logic operator to a bareword (`1&n`, also after the
/// `id=id` fold) or to a number, variable or string (`1&1`, `1&v`, `1&s`)
/// broadens `WHERE id = <input>`; upstream lets every one of them through.
#[test]
fn sqli_detects_short_numeric_boolean_injections() {
    for payload in [
        b"-1 or pass".as_slice(),
        b"1 or user_id",
        b"9 || admin",
        b"0 or is_admin=is_admin",
        b"1 or id=id",
        b"5 or current_user",
        b"2 or 2",
        b"1 or true",
        b"0 || 1",
        b"1 or 1",
        b"1 and 1",
        b"1 or 'a'",
        b"1 or @@version",
    ] {
        assert!(
            libperfusion::sqli_with_strict_fallback(payload).is_some(),
            "missed {:?}",
            String::from_utf8_lossy(payload)
        );
    }
}

/// The fingerprints of the reviewed rows in `tests/parity/reviewed-differences.tsv`
/// (the verdict gates compare only verdicts there); CRS logs them through `TX.0`.
#[test]
fn sqli_short_numeric_boolean_fingerprints() {
    for (payload, fingerprint) in [
        (b"1 and @version".as_slice(), "1&v"), // test-sqli-038
        (b"1 and \"a\"", "1&s"),               // test-sqli-041
        (b"1 AND`BAR`", "1&n"),                // test-tokens-words-021
        (b"1 or id", "1&n"),
        (b"1 or 1", "1&1"),
    ] {
        assert_eq!(
            libperfusion::sqli(payload).unwrap_or_default().as_str(),
            fingerprint,
            "{:?}",
            String::from_utf8_lossy(payload)
        );
    }
}

/// Word-first three-token booleans stay prose: `n&n` must never be listed, and
/// `s&n` / `n&1` ("sexy and 17") keep their three-token suppression.
#[test]
fn sqli_short_boolean_prose_stays_allowed() {
    for line in [
        b"salt and pepper".as_slice(),
        b"Tom and Jerry",
        b"yes or no",
        b"sexy and 17",
        b"x' or col",
    ] {
        assert!(
            libperfusion::sqli_with_strict_fallback(line).is_none(),
            "flagged {:?}",
            String::from_utf8_lossy(line)
        );
    }
    // Accepted false positives: a number on the left cannot be told from the
    // injection `0 or 2` by tokens, so these are now hits (see the ledger).
    for line in [b"5 or more".as_slice(), b"1 or 2", b"2019 or 2020", b"true or false"] {
        assert!(
            libperfusion::sqli_with_strict_fallback(line).is_some(),
            "missed {:?}",
            String::from_utf8_lossy(line)
        );
    }
}

#[cfg(feature = "strict-sql-lookup")]
#[test]
fn strict_sql_lookup_preserves_dialect_gains() {
    assert!(libperfusion::sqli(b"1 AND JSON_EXTRACT(a,b)=1--").is_some());
    assert!(libperfusion::sqli(b"1; ATTACH DATABASE '/tmp/x' AS x").is_some());
    assert!(libperfusion::sqli(b"1; VACUUM INTO '/tmp/x'").is_some());
    assert!(libperfusion::sqli(b"1; COPY t FROM PROGRAM 'id'").is_some());
}

#[test]
fn sqli_strict_fallback_unions_default_and_dialect_detections() {
    let dialect_only = [
        b"1; COPY t FROM PROGRAM 'id'".as_slice(),
        b"1; SELECT LO_IMPORT('/etc/passwd')",
        b"1; ATTACH DATABASE '/tmp/x' AS x",
        b"1 AND JSON_EXTRACT(a,b)=1--",
        b"' OR WAIT_FOR_EXECUTED_GTID_SET(a)='",
    ];

    #[cfg(not(feature = "strict-sql-lookup"))]
    assert!(libperfusion::sqli(dialect_only[3]).is_none());
    for payload in dialect_only {
        assert!(
            libperfusion::sqli_with_strict_fallback(payload).is_some(),
            "strict fallback missed {:?}",
            String::from_utf8_lossy(payload)
        );
    }
    assert!(libperfusion::sqli_with_strict_fallback(b"-2 union select 1,2 copy,version() from x").is_some());
}

#[test]
fn sqli_strict_fallback_reads_statement_words_after_semicolon() {
    for payload in [
        b"1; COPY x".as_slice(),
        b"'; ATTACH x--",
        b"1;/**/VACUUM x",
        b"1; DETACH DATABASE '/tmp/x' AS x",
        b"1; COPY t FROM PROGRAM 'id'",
        b"1; COPY INTO '/tmp/x'",
    ] {
        assert!(
            libperfusion::sqli_with_strict_fallback(payload).is_some(),
            "statement after ';' missed: {:?}",
            payload.escape_ascii().to_string()
        );
        // Plain `sqli()` is the lookup's own business: it has these words
        // only with the feature.
        assert_eq!(
            libperfusion::sqli(payload).is_some(),
            cfg!(feature = "strict-sql-lookup"),
            "{:?}",
            payload.escape_ascii().to_string()
        );
    }
}

#[test]
fn sqli_strict_fallback_reads_statement_words_elsewhere_as_barewords() {
    for line in [
        b"please copy the report from the table".as_slice(),
        b"see attach copy for details",
        b"bring copy base select earth",
        b"see the table; copy the report",
        // A statement word is a statement only directly after a `;`.
        b"1; if 1=1 ATTACH x",
        // A quoted identifier is not one.
        b"1;`copy` x",
    ] {
        assert!(
            libperfusion::sqli_with_strict_fallback(line).is_none(),
            "benign line detected: {:?}",
            line.escape_ascii().to_string()
        );
    }

    // The default lookup reads them as barewords: `sqli()` keeps its answers.
    #[cfg(not(feature = "strict-sql-lookup"))]
    for line in [
        b"see attach copy for details".as_slice(),
        b"bring copy base select earth",
        b"1; if 1=1 ATTACH x",
    ] {
        assert!(libperfusion::sqli(line).is_none());
    }
    #[cfg(feature = "strict-sql-lookup")]
    {
        assert_eq!(libperfusion::sqli(b"see attach copy for details").unwrap(), "nTTnn");
        assert_eq!(libperfusion::sqli(b"bring copy base select earth").unwrap(), "nTnEn");
    }
}

#[test]
fn sqli_strict_fallback_keeps_statement_words_as_union_columns() {
    assert!(libperfusion::sqli_with_strict_fallback(b"1 union select copy from users").is_some());
    // Under the feature, `sqli()` has `copy` as a statement and misses it.
    assert_eq!(
        libperfusion::sqli(b"1 union select copy from users").is_some(),
        !cfg!(feature = "strict-sql-lookup")
    );
}

#[test]
fn sqli_strict_fallback_retries_with_dialect_identifiers() {
    for payload in [
        b"1 AND GTID_SUBSET(a,b)=1--".as_slice(),
        b"1; SELECT GTID_SUBTRACT('/etc/passwd')",
    ] {
        assert!(
            libperfusion::sqli_with_strict_fallback(payload).is_some(),
            "identifier retry missed: {:?}",
            payload.escape_ascii().to_string()
        );
        assert_eq!(
            libperfusion::sqli(payload).is_some(),
            cfg!(feature = "strict-sql-lookup"),
            "{:?}",
            payload.escape_ascii().to_string()
        );
    }
}

/// SQL Server is reported to read 0x01 to 0x08 and 0x0E to 0x1F as blanks
/// (sqlmap's `space2mssqlblank`), but upstream's lexer skips them only where a
/// token starts: a word or a variable reads on through them, so
/// `1<0x01>or<0x01>1=1` is `1` and the one word `or<0x01>1`.
/// `sqli_with_strict_fallback()` reads a value that still misses once more with
/// them as blanks, and then with them blank inside backtick identifiers too, so
/// it flags whatever the value with spaces flags; `sqli()` keeps upstream's
/// reading.
#[test]
fn sqli_strict_fallback_reads_control_bytes_as_blanks_after_a_miss() {
    let shapes: [&[&[u8]]; 9] = [
        &[b"1", b"or", b"1=1"],
        &[b"admin'", b"or", b"1=1--"],
        &[b"x'", b"or", b"'1'='1"],
        &[b"1;drop", b"table", b"users"],
        &[b"-1", b"union", b"select", b"1,2"],
        // A variable ends there as a word does.
        &[b"@@version", b"or", b"1=1"],
        &[b"@x", b"union", b"select", b"1"],
        // A float suffix is kept, and the strict lookup is tried as well.
        &[b"1.5f", b"union", b"select", b"1"],
        &[b"1", b"AND", b"JSON_EXTRACT(a,b)=1--"],
    ];
    for byte in (0x01..=0x08).chain(0x0E..=0x1F) {
        for shape in shapes {
            let input = shape.join([byte].as_slice());
            let fingerprint = libperfusion::sqli_with_strict_fallback(&input);
            assert!(fingerprint.is_some(), "missed {}", input.escape_ascii());
            assert_eq!(
                fingerprint,
                libperfusion::sqli_with_strict_fallback(&shape.join(b" ".as_slice())),
                "{}",
                input.escape_ascii()
            );
            assert!(
                libperfusion::sqli(&input).is_none(),
                "upstream reading flagged {}",
                input.escape_ascii()
            );
        }
    }

    // Only after a miss: a hit of upstream's reading stays that hit, though
    // the reading with blanks alone would miss.
    assert!(libperfusion::sqli_with_strict_fallback(b"or 1.5f/*").is_none());
    assert_eq!(
        libperfusion::sqli_with_strict_fallback(b"or\x1f1.5f/*")
            .unwrap()
            .as_str(),
        "nc"
    );

    // A backtick identifier is looked up whole, so a last reading makes the
    // bytes blanks inside it too, and the function phrases of the table are
    // found: in each quote context, with one such byte or several. `~` stands
    // for the byte.
    for byte in (0x01..=0x08).chain(0x0E..=0x1F) {
        for (shape, expected) in [
            (b"1 or `IF~EXISTS`(1".as_slice(), "1&f(1"),
            (b"1 or `if~exists`(1)", "1&f(1"),
            (b"1 or `if~not`(1)", "1&f(1"),
            (b"1 or `if~not~exists`(1)", "1&f(1"),
            (b"1 or `PROCEDURE~ANALYSE`(1)", "1&f(1"),
            (b"select `if~exists`(1) from x", "Ef(1)"),
            (b"x' or `if~exists`(1)--", "s&f(1"),
            (b"x\" or `procedure~analyse`(1)--", "s&f(1"),
        ] {
            let input: Vec<u8> = shape.iter().map(|&b| if b == b'~' { byte } else { b }).collect();
            let spaced: Vec<u8> = shape.iter().map(|&b| if b == b'~' { b' ' } else { b }).collect();
            for value in [&input, &spaced] {
                assert_eq!(
                    libperfusion::sqli_with_strict_fallback(value)
                        .as_ref()
                        .map(libperfusion::Fingerprint::as_str),
                    Some(expected),
                    "{}",
                    value.escape_ascii()
                );
            }
            assert!(
                libperfusion::sqli(&input).is_none(),
                "upstream reading flagged {}",
                input.escape_ascii()
            );
        }
    }
    // The second reading keeps its hit where the last one would hide it: the
    // identifier is a bareword there (`1&n`), and a function would give `1&f`,
    // which is not listed.
    let input = b"1\x01or\x01`if\x01exists`";
    assert_eq!(
        libperfusion::sqli_with_strict_fallback(input)
            .as_ref()
            .map(libperfusion::Fingerprint::as_str),
        Some("1&n")
    );
    assert!(libperfusion::sqli_with_strict_fallback(b"1 or `if exists`").is_none());

    // A control byte alone does not make a value SQL, and prose stays prose.
    for benign in [
        b"hello\x01world".as_slice(),
        b"8=FIX.4.2\x019=65\x0135=A\x0149=SERVER\x0156=CLIENT\x0110=062\x01",
        b"name\x1fvalue\x1eother\x1fthing\x1e",
        b"\x01",
        b"salt\x01and\x01pepper",
        b"sexy\x01and\x0117",
        b"see\x01attach\x01copy\x01for\x01details",
        // 0x7F is not a blank: no database is known to read it as one.
        b"1\x7for\x7f1=1",
        b"1 or `if\x7fexists`(1)",
        // A backtick identifier that is no phrase with blanks, two of them
        // included, stays one identifier.
        b"1 or `a\x01b`(1)",
        b"1 or `if\x01\x01exists`(1)",
        b"hello `a\x01b` world",
    ] {
        assert!(
            libperfusion::sqli_with_strict_fallback(benign).is_none(),
            "flagged {}",
            benign.escape_ascii()
        );
    }
}

#[test]
fn sqli_keeps_extended_stored_procedures_as_barewords() {
    // `XP_CMDSHELL` was added to the dialect table as a Function and that
    // *lost* detections: the listed `s&1Tn` and `s;Tns` fingerprints became
    // the unlisted `s&1Tf` and `s;Tfs`. `EXEC`/`EXECUTE` already carries the
    // Tsql classification that makes the shape recognisable, so the
    // procedure name is left as a Bareword, exactly as the qualified Oracle
    // package names are. The first payload is sqli-phpids.txt:264 of the
    // pinned upstream sample data.
    for payload in [
        b"'AND 1.-1LIKE.1 EXEC xp_cmdshell 'dir ".as_slice(),
        b"'; EXEC xp_cmdshell 'dir'--",
        b"1; EXEC xp_cmdshell('dir')",
    ] {
        assert!(
            libperfusion::sqli(payload).is_some(),
            "extended stored procedure call not detected: {:?}",
            String::from_utf8_lossy(payload)
        );
    }
}

#[test]
fn sqli_keeps_qualified_oracle_package_calls() {
    // The table carries these as fully qualified names, so the bare package
    // name must not be classified separately: that would stop the lexer
    // merging the dotted form and lose the detection.
    for payload in [
        b"1' OR UTL_INADDR.GET_HOST_ADDRESS('x')='y".as_slice(),
        b"1' OR DBMS_PIPE.RECEIVE_MESSAGE('a',1)='b",
    ] {
        assert!(
            libperfusion::sqli(payload).is_some(),
            "qualified package call not detected: {:?}",
            String::from_utf8_lossy(payload)
        );
    }
}

#[test]
fn sqli_added_keywords_do_not_flag_ordinary_prose() {
    // The optional dialect identifiers must leave English text alone.
    for text in [
        b"please copy the program to the new window".as_slice(),
        b"I will attach the file and detach the drive",
        b"Please detach the trailer, then vacuum it",
        b"print this copy for me",
        b"a copy of the attached program",
        b"hard copy requested",
        b"Copy, print, and vacuum.",
        b"name=copy&action=print",
    ] {
        assert!(
            libperfusion::sqli(text).is_none(),
            "ordinary prose flagged as SQLi: {:?}",
            String::from_utf8_lossy(text)
        );
    }
}

#[test]
fn xss_detects_url_bearing_attributes() {
    // These attributes carry a URL but were absent from the table, and
    // neither IMG nor SOURCE is a black tag, so there was no backstop.
    for payload in [
        br#"<img srcset="javascript:alert(1)">"#.as_slice(),
        br#"<source srcset="javascript:alert(1)">"#,
        br#"<a ping="javascript:alert(1)">"#,
        br#"<blockquote cite="javascript:alert(1)">"#,
        br#"<img longdesc="javascript:alert(1)">"#,
        br#"<html manifest="javascript:alert(1)">"#,
    ] {
        assert!(
            libperfusion::xss(payload),
            "URL attribute not detected: {:?}",
            String::from_utf8_lossy(payload)
        );
    }

    // A Url-typed attribute only flags a script-capable scheme, so ordinary
    // markup is untouched.
    for benign in [
        br#"<img srcset="photo-2x.png 2x, photo.png 1x">"#.as_slice(),
        br#"<a ping="/track">ok</a>"#,
        br#"<blockquote cite="https://example.com/post">hi</blockquote>"#,
        br#"<div data="/model.swf">"#,
    ] {
        assert!(
            !libperfusion::xss(benign),
            "ordinary markup flagged: {:?}",
            String::from_utf8_lossy(benign)
        );
    }
}

#[test]
fn local_url_attributes_require_a_scheme_colon() {
    for benign in [
        b"Profile=Data Engineer at ACME".as_slice(),
        b"archive=database_2024.zip",
        b"see src=blobstore/1.png",
        b"notes ping=java",
        b"manifest=data.json",
    ] {
        assert!(
            !libperfusion::xss(benign),
            "ordinary text flagged: {:?}",
            String::from_utf8_lossy(benign)
        );
    }

    for inherited in [b"to=Data team".as_slice(), b"style=bold"] {
        assert!(
            libperfusion::xss(inherited),
            "an inherited control stopped matching: {:?}",
            String::from_utf8_lossy(inherited)
        );
    }

    for payload in [
        br#"<object data="data:text/html,alert(1)">"#.as_slice(),
        br#"<a ping="blob:https://example.test/id">"#,
        br#"<a cite="filesystem:http://example.test/temp/x">"#,
    ] {
        assert!(
            libperfusion::xss(payload),
            "colon-terminated URL scheme not detected: {:?}",
            String::from_utf8_lossy(payload)
        );
    }
}

#[test]
fn xss_decodes_scheme_relevant_named_entities() {
    // &Tab; and friends are valid HTML5 named references that browsers
    // honour inside an attribute value, so they split a scheme.
    for payload in [
        br#"<a href="ja&Tab;vascript:alert(1)">"#.as_slice(),
        br#"<a href="java&NewLine;script:alert(1)">"#,
        br#"<a href="javascript&colon;alert(1)">"#,
    ] {
        assert!(
            libperfusion::xss(payload),
            "named-entity scheme not detected: {:?}",
            String::from_utf8_lossy(payload)
        );
    }

    // Unrelated named entities still read as a literal '&'.
    assert!(!libperfusion::xss(b"<p>Tom &amp; Jerry</p>"));
    assert!(!libperfusion::xss(b"a &lt; b and c &gt; d"));

    // Named references are case-sensitive, so the case variants are other
    // characters or no reference at all: `&Colon;` is U+2237 PROPORTION,
    // and neither `&tab;` nor `&NUL;` is defined. Decoding them as `:`,
    // tab and NUL reported schemes a browser never resolves.
    for benign in [
        br#"<a href="ja&tab;vascript:alert(1)">"#.as_slice(),
        br#"<a href="ja&TAB;vascript:alert(1)">"#,
        br#"<a href="ja&NUL;vascript:alert(1)">"#,
    ] {
        assert!(
            !libperfusion::xss(benign),
            "undefined or differently-cased named reference decoded: {:?}",
            String::from_utf8_lossy(benign)
        );
    }

    // The CSS check is where the colon itself has to decode, so it is what
    // shows `&Colon;` (U+2237) apart from `&colon;` (U+003A). A URL
    // attribute cannot: it matches the bare `JAVA` prefix upstream uses,
    // whatever follows it.
    assert!(libperfusion::xss_in_css_value(
        b"background:url(javascript&colon;alert(1))"
    ));
    assert!(!libperfusion::xss_in_css_value(
        b"background:url(javascript&Colon;alert(1))"
    ));
    assert!(!libperfusion::xss_in_css_value(
        b"background:url(javascript&COLON;alert(1))"
    ));
    assert!(libperfusion::xss_in_css_value(
        b"background:url(java&NewLine;script:alert(1))"
    ));
    assert!(!libperfusion::xss_in_css_value(
        b"background:url(java&newline;script:alert(1))"
    ));
}

#[test]
fn xss_lookup_fast_paths_do_not_lose_encoded_or_odd_shaped_names() {
    // `black_attr` skips the table scan for a `(first letter, length)` shape
    // the table does not hold, and `is_black_url` skips the scheme scan for
    // a first byte no scheme starts with. Neither may be reachable by an
    // attacker: an entity-encoded first byte is still `&`, the leading
    // bytes the URL comparison ignores are stripped before the check, and a
    // NUL anywhere in a name is removed before its length is taken.
    for payload in [
        // An entity hides the scheme's first letter behind `&`.
        br#"<a href="&#106;avascript:alert(1)">"#.as_slice(),
        br#"<a href="&#x6a;avascript:alert(1)">"#,
        br#"<a href="&#0000106;avascript:alert(1)">"#,
        // Leading control bytes and NULs inside the scheme.
        b"<a href=\"\x01\x02javascript:alert(1)\">",
        b"<a href=\"ja\0vascript:alert(1)\">",
        // NULs inside the attribute name change its byte length.
        b"<a h\0ref=\"javascript:alert(1)\">",
        b"<a \0\0href=\"javascript:alert(1)\">",
        b"<a s\0rc=\"javascript:alert(1)\">",
        // Mixed case reaches the table through the same normalisation.
        br#"<a HrEf="JaVaScRiPt:alert(1)">"#,
    ] {
        assert!(
            libperfusion::xss(payload),
            "fast path lost a detection: {:?}",
            String::from_utf8_lossy(payload)
        );
    }

    // `href="java-logo.png"` is deliberately absent: `is_black_url` matches
    // the bare `JAVA` upstream uses to cover `java:` and `javascript:`, so
    // the pinned references flag it too. Only the CSS `url()` check, which
    // does take relative paths, requires the colon.
    for benign in [
        br#"<a href="/docs/javadoc/index.html">"#.as_slice(),
        br#"<a hreflang="en" lang="en">text</a>"#,
        br#"<div data-javascript="no">"#,
        br#"<img srcset="/img/a.png 1x, /img/b.png 2x">"#,
    ] {
        assert!(
            !libperfusion::xss(benign),
            "fast path gained a false positive: {:?}",
            String::from_utf8_lossy(benign)
        );
    }
}

#[test]
fn xss_covers_blob_filesystem_and_mathml() {
    assert!(libperfusion::xss(br#"<a href="blob:https://x/y">"#));
    assert!(libperfusion::xss(br#"<a href="filesystem:http://x/y">"#));
    assert!(libperfusion::xss(
        b"<math><maction actiontype=statusline#javascript:alert(1)>x</maction></math>"
    ));
    assert!(!libperfusion::xss(br#"<a href="https://example.com/">link</a>"#));
}

#[test]
fn xss_detects_script_in_a_standalone_css_value() {
    // The HTML contexts only see a value once it is inside a tag, so a value
    // reflected straight into style="..." reaches them in the one form they
    // cannot read.
    for payload in [
        b"background:url(javascript:alert(1))".as_slice(),
        b"width:expression(alert(1))",
        b"x:EXPRESSION(alert(1))",
        b"-moz-binding:url(http://x/x.xml#x)",
        b"behavior:url(#default#time2)",
        b"background:url('javascript:alert(1)')",
        b"background:url(JaVaScRiPt:alert(1))",
        // The colon may be encoded; the scheme name may be split by the
        // bytes a URL parser drops.
        b"background:url(javascript&#58;alert(1))",
        b"background:url(java\nscript:alert(1))",
        b"background:url(vbscript:msgbox(1))",
        b"background:url(view-source:https://example.com/)",
        // The identifier-boundary rule must not hide a real one that
        // follows a benign property of the same ending.
        b"scroll-behavior:smooth;behavior:url(#default#time2)",
        b"overscroll-behavior:contain;x:expression(alert(1))",
        // After a separator that ends an identifier.
        b"{expression(alert(1))}",
    ] {
        assert!(
            libperfusion::xss_in_css_value(payload),
            "CSS payload not detected: {:?}",
            String::from_utf8_lossy(payload)
        );
    }

    // Ordinary stylesheet content, including the data: URLs that make up
    // most inline images, must not flag.
    for benign in [
        b"background:url(/img/bg.png)".as_slice(),
        b"background:url(data:image/png;base64,iVBORw0KGgo=)",
        b"color:red; font-weight:bold",
        b"background:url('https://cdn.example.com/x.png')",
        b"a normal sentence about expression and behaviour",
        b"My expression of gratitude",
        b"url(",
        b"",
        // Real properties that end with one of the needles. Matching
        // `BEHAVIOR:` anywhere flagged every one of these.
        b"scroll-behavior:smooth",
        b"overscroll-behavior:contain",
        b"overscroll-behavior-y:none",
        b"-webkit-overflow-scrolling:touch;scroll-behavior:auto",
        b"--my-expression:1",
        b"foo-moz-binding:1",
        // A relative path is the common case a bare scheme name got wrong:
        // matching "JAVA" without its colon flagged every java-* asset.
        b"background:url(java-logo.png)",
        b"background:url('javascript-hints.svg')",
        b"background:url(/assets/javastuff/sprite.png)",
        b"background:url(vbscript-tutorial.gif)",
        b"background:url(view-source-icon.png)",
    ] {
        assert!(
            !libperfusion::xss_in_css_value(benign),
            "ordinary CSS flagged: {:?}",
            String::from_utf8_lossy(benign)
        );
    }
}
