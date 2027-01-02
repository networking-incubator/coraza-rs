# Coraza engine difference ledger

This ledger records reviewed differences between the pinned native Go Coraza
reference and this Rust engine for the same exact byte fixture. It is the
companion to `capability-manifest.json`; the manifest says whether a capability
exists, and this file records cases where two existing or reviewed behaviors
diverge.

Reference profiles:

- Go Coraza: `d9cc9befc2721fd217ce1660a0e91aca1157221d`
  (`https://github.com/corazawaf/coraza`), native default build.
- Rust: `45f8785f8b17fb1f4df56f87bf87155cc986b916`
  (`https://github.com/networking-incubator/coraza-rs`).

Keys are `case_id` plus `fixture_sha256`. The hash is SHA-256 over the exact
input bytes, lower-case hexadecimal. A case may appear only once per key.
Detector rows below are carried over from the reviewed detector differences in
`libperfusion/tests/parity/mismatch-ledger.md`; they are documented outcomes,
not results executed by the Coraza engine. Engine rows come from a direct
Go Coraza/Rust comparison of the fixture bytes named in the reason. New rows
must state which side was observed.

## Reviewed engine and detector differences

| Case ID | Fixture SHA-256 | Expected Go | Expected Rust | Reason |
| --- | --- | --- | --- | --- |
| `sql-nul-after-hex-prefix` | `ada05d3c4ccbcb21de99ab1609081812dbe7a37e76a516595d44af97cb6ed02e` | SQLi miss | SQLi hit, fingerprint `1&1c` | Retains the C parser's bounded numeric-span behavior. |
| `sql-nul-after-hex-prefix-hash` | `74c8cdb374f247b42999a58680292f04fab7bd6e0da6c2d2bf88de41fc2b8f4b` | SQLi miss | SQLi hit, fingerprint `so1c` | Retains the C parser's NUL-containing hexadecimal-number behavior. |
| `xss-soaj1664ashar-pastebin-u6FY1xDA.txt:78` | `86ec68034c98e8a26e01f68db4c2051938b1b38131344c4876d0ad805cd92227` | XSS miss | XSS hit | Local `MATH` tag row; the pinned C reference also flags it. |
| `xss-soaj1664ashar-pastebin-u6FY1xDA.txt:102` | `9624e59812bd58fedf68d5e0639fc2a966224641bd3b54bed91700ecaeb7dce5` | XSS miss | XSS hit | As above. |
| `xss-xenotix.txt:693` | `779a6aca1d223eb0a63f0362a44841e48b43bbf505679119dcd3cb07b5c2c8f3` | XSS miss | XSS hit | As above. |
| `xss-xenotix.txt:694` | `55841cd4d4f4ad2d2a678fcc29a7a78534eb3ae4a0a9916a8fa22a30673b5194` | XSS miss | XSS hit | As above. |
| `xss-nul-unquoted-value-boundary` | `705b7a0091fb18e44c6683300e022e8b9c5da00e7617875046b4d7d7da04a771` | XSS miss | XSS hit | Rust adds a NUL-as-space second pass, so `<a href=x\0onerror=alert(1)>` exposes the event attribute. The pinned C reference also flags it; Go misses it. |
| `raw-0265` | `8ceda65b55dbd3d4557ea3eef1d140660fb28d983b86b9ce8aa3111aecb3205a` | SQLi miss | SQLi hit, fingerprint `son1o` | Narrowed `#` comment whitelist; `#` is followed by additional bytes and the input ends with `a*`, not a trailing comment. |
| `raw-0043` | `1cdd835eb77c2bd1acb9003388a4c91e9b294fd01a2fed1b7701b1381f84701a` | SQLi miss | SQLi hit, fingerprint `sc` | Narrowed `#` comment whitelist; minimizes to a `#` shape. |
| `raw-0060` | `f39efb68b9bee584cd30dcf85698b40f92cd709d48dec013d0ab919ca7f412c6` | SQLi miss | SQLi hit, fingerprint `sc` | As above. |
| `raw-0075` | `35d086a03bd3f4508cb19796b772c6faadd39d3aa1e1969ddf130f9ab7a2e06d` | SQLi miss | SQLi hit, fingerprint `sc` | As above. |
| `raw-0185` | `6604812e380cd8d60ac1ba1aa625a046a5bef04607db400cbf0b309c339d0659` | SQLi miss | SQLi hit, fingerprint `sc` | As above. |
| `raw-0197` | `149a459ddfe6a630af91d971882e832a8c67552820cb82b3dc92a57ba9bd3e9c` | SQLi miss | SQLi hit, fingerprint `sc` | As above. |
| `raw-0227` | `dc7bb8a43bc5b39a14663709e677b83f978ba3c54c1425552de5e83e207cbf81` | SQLi miss | SQLi hit, fingerprint `sc` | As above. |
| `raw-0292` | `245ac590dddc9898908c6d974085e33488a08219c48957278145049618d69b38` | SQLi miss | SQLi hit, fingerprint `sc` | As above. |
| `raw-0365` | `58c14b7bcbc569d32c0a70b54939c2c97aa53d4cfd68e17f7e933d515bf87527` | SQLi miss | SQLi hit, fingerprint `sc` | As above. |
| `raw-0373` | `e27f2dcab16bfa5874e2ef0fc3d7702d363446029fdcab9a6d2c64bc8526d373` | SQLi miss | SQLi hit, fingerprint `sc` | As above. |
| `request-xml-root-selector` | `f707b8592127823f559f353e1bed7900ec284294e55b9a1e56d47d6eececcad5` | matches every XML entry, attributes included (empty regex) | matches all text segments stored under `/*`, exactly as XML:/* | Observed on both sides for the fixture `<a id="1">x</a>`: Go's regex path drops the trailing byte of a selector with no closing slash, so `REQUEST_XML:/*` parses as the empty regex and selects both XML entries (`//@*` and `/*`); this engine parses it as the XPath `/*` and selects only the text segments stored under that literal key. Every XML/JSON selector Go's regex path leaves empty collapses the same way, such as `/*`, `/x` and `//`. |
| `xml-lowercase-selector` | `f707b8592127823f559f353e1bed7900ec284294e55b9a1e56d47d6eececcad5` | matches every XML entry, attributes included (empty regex) | matches all text segments stored under `/*`, exactly as XML:/* | Observed on both sides for the fixture `<a id="1">x</a>` with `xml:/*` and `request_xml:/*`: Go matched `REQUEST_XML://@*` (`1`) and `REQUEST_XML:/*` (`x`), because its rule parser enters the path branch only for the exact spellings `XML` and `JSON` (`internal/seclang/rule_parser.go:124`) and sends every other spelling down its regex path, where a selector with no closing slash loses its last byte and `/*` becomes the empty regex; this engine folds the name case before the same guard (the `eq_ignore_ascii_case` checks in `written_variable`, `coraza/src/seclang/variable_parser.rs`), so only the text segments stored under `/*` match. The folded guard also admits lower-case `json:` selectors, which Go's exact check does not. |

## PHP names of arguments

A query, form or multipart argument or a file is also found under the name PHP gives it, as in
Go Coraza 3.9.0 (GHSA-wfgm-rqhm-7g2r), with these exceptions. In each, `user.id=v` is sent,
which PHP reads as `user_id`:

- A value is found once by a selector: `ARGS:/^user/` gives `ARGS:user.id`. 3.9.0 gives
  `ARGS:user_id` too, with the same value.
- A value counts once: `&ARGS_NAMES` and `&ARGS:/^user/` are 1. 3.9.0 gives 2.
- An exclusion of the sent name removes a value that a regex selects by that name:
  `ARGS:/^user/|!ARGS:user.id` inspects nothing. 3.9.0 still inspects `ARGS:user_id`.
  `ctl:ruleRemoveTargetBy*` and `SecRuleUpdateTargetBy*` do the same.
  `ARGS:user_id|!ARGS:user.id` inspects the value, as in 3.9.0.
- A regex gives the values it finds only by their PHP name last, name by name in the order the
  names first came. In 3.9.0 the order of those names changes from run to run.
- A custom body processor's arguments and files have a PHP name too.
- A JSON value whose name has U+017F or U+212A is read with `s` and `k` for them by the rules for
  values and names: `ARGS:json.pass` finds `{"pa\u017f\u017f":"v"}`. No count, `ARGS_COMBINED_SIZE`,
  `SecArgumentsLimit` or macro reads that name: `&ARGS:json.pass` is 0 and `&ARGS` is 1. 3.9.0 adds
  a second argument under it and counts it (1 and 2), and an exclusion of the sent name leaves that
  argument inspected. Here an exclusion of the sent name removes the value from a keyless target
  (`ARGS|!ARGS:json.pa\u017f\u017f` does not see it), while a keyed target still selects it by its
  folded name (`ARGS:json.pass|!ARGS:json.pa\u017f\u017f` sees it, as in 3.9.0).

## Rule files that end inside a directive

A file, an included file or a configuration string that ends while a directive is still
continued with `\` is a load error that names the file and the continued line, also under
`Parser::skip_failed_directives`. Go Coraza 3.9.0 evaluates what was read
(GHSA-wxqm-h544-5x9f), so a file cut inside a rule can load there with that rule changed.
A comment after the `\` does not end the directive, and neither does blank space that the
input ends in without a newline, such as a cut indentation, which does in 3.9.0. A blank line
that ends with a newline does, as in 3.9.0, and the directive is then evaluated.

## Resolved differences

These rows were reviewed differences and have been removed from this engine. The
case ID and fixture hash are kept so the case stays traceable.

| Case ID | Fixture SHA-256 | Resolution |
| --- | --- | --- |
| `args-get-invalid-utf8-names` | `3c9133937f99186e0ef69373aef20e1a5382ce02ece6b94936da02a4c07cb95f` | Resolved end to end. URL-decoded query and form argument names are decoded to bytes in the transaction and stored byte-exactly, so `/?%ff=a&%fe=b` yields two `ARGS_GET` keys, the single bytes `0xff` and `0xfe`, with values `a` and `b`, and the same names in a URL-encoded body yield two `ARGS_POST` keys. Go Coraza v3.8.1 reports the same keys. Argument collections match Go's default key case behavior: keyed lookups fold case, while stored keys keep their original bytes and spelling, so case folding never merges two distinct byte keys. Go Coraza has a `coraza.rule.case_sensitive_args_keys` build tag that makes the argument collections keep case; this engine has no equivalent, so argument names always ignore case. Text interfaces use a lossy view but do not decide which entries exist. |
| `json-invalid-utf8-keys` | `5475fd660355bbc435ec9208d8cb01b6cb2206e28a7ad500af8ff4b4782d9a05` | Resolved end to end. Flattened JSON argument keys are published to `ARGS_POST`, `ARGS` and `RESPONSE_ARGS` as the exact key bytes instead of a lossy `String`, so `{"k\xff":1,"k\xfe":2}` yields two distinct keys, `json.k\xff` and `json.k\xfe`, with values `1` and `2`. Go Coraza v3.8.1 reports the same keys. JSON parsing, flattening order, budgets and error semantics are unchanged, and values and `TX.json_request_body`/`TX.json_response_body` stay byte-exact. |
| `transform-base64decodeext-forgiving` | `d0db3a9154efe2f64b3fdad2f2cb8be26f6561e1679b0be302ab805adfe1109f` | Resolved. `t:base64DecodeExt` skips bytes outside the Base64 alphabet, `=` included, and maps the base64url `-` and `_` characters to `+` and `/`, matching Go Coraza v3.9.0. `\xc2\xa9dzBzV==` decodes to `w0s` on both sides; URL-safe tokens and invalid bytes between valid groups decode identically. `t:base64Decode` skips the same bytes, and `-` and `_` too, also as in v3.9.0; v3.8.1 stopped at the first one, which let a stray byte hide the value. It does not read base64url: PHP, Python, Perl and Java's MIME decoder skip a stray `-` or `_`, so reading them as digits would let one hide the value again. |
| `transform-jsdecode-braced-escape` | `00ba0dfd13fd6810393903d8cf8459be76bab3b0adaf13e7331c38e4bfaec3f8` | Resolved. `t:jsDecode` decodes ES2015 `\u{H...H}` escapes of one to six hex digits, after any number of leading zeros as in Go Coraza v3.9.0, in addition to the four-digit `\uHHHH` form, so `\u{41}` becomes `A` on both sides. Go's lower-byte truncation and full-width ASCII fold, checked against the resolved value, apply: supplementary values such as `\u{1F600}` and out-of-range scalars such as `\u{110000}` both collapse to `0x00`, and empty, over-long or unterminated bodies fall back to the simple escape. |
| `transform-compresswhitespace-latin1` | `a2ad3a1ec45ebe0d391a75c57add9aec844e37d912f04c64dc6f5950f90bc458` | Resolved. `t:compressWhitespace` collapses only ASCII whitespace, U+0085, U+00A0 and a stray `0xA0` byte, matching Go Coraza v3.8.1, and not full Unicode whitespace. U+3000 and the other Unicode spaces are preserved, malformed bytes are copied unchanged, and `SELECT\xa01` becomes `SELECT 1` on both sides. `t:removeWhitespace` uses full Unicode whitespace, as in Go. |
| `multipart-invalid-utf8-names` | `198682754b8b93bd8c634406ae9ecab9b3648501a8124adac6729219e88170a8` | Resolved end to end. Multipart part names are stored as bytes through parsing and published with `Map::add_bytes`, so two names that differ only in invalid UTF-8 bytes (`\xff` and `\xfe`) stay two distinct `ARGS_POST` keys and two distinct `MULTIPART_NAME` keys, and the lossy U+FFFD text is not a key. Go Coraza v3.8.1's `p.FormName()` returns the same raw bytes. Lossy text remains only as a view (text getters, MIME type, audit filename) and does not decide which entries exist. Pinned by `field_names_that_are_not_utf8_are_distinct_keys` in `coraza/src/transaction/request_body.rs`, whose body bytes are the fixture. |
| `multipart-invalid-utf8-file-names` | `fae6fadf266f0431b5c290e9223eb9793389b2ad5001ea1f04fd8ca778a51966` | Resolved end to end. File part names that differ only in invalid UTF-8 bytes are kept as bytes too: the `FILES*` collections, `MULTIPART_NAME` and `MULTIPART_FILENAME` keep the two names as distinct byte keys. (Go Coraza v3.8.1 keys `FILES_SIZES` by filename and the others by an empty key, v3.9.0 all by the field name as here.) This fixture's filenames are ASCII (`a.txt`, `b.txt`), so invalid-UTF-8 `filename*` decoding is not covered here. Pinned by `file_part_names_that_are_not_utf8_are_distinct_keys` in `coraza/src/transaction/request_body.rs`, whose body bytes are the fixture. |
| `multipart-empty-header-part` | `2533e650bf3459e0419a0749ce9882e2bc4b99c4c36c9b6c094b3866a9a6cbc1` | Resolved end to end. A part with an empty header block, its delimiter line followed directly by a blank line as RFC 2046 allows, is published as the nameless field `ARGS_POST[""]` and the parts after it are parsed, so the SQL injection in the later `q` field is inspected. Stricter than Go, it also sets `MULTIPART_STRICT_ERROR` (see "Multipart header blocks"). Go Coraza v3.8.1 publishes the same: `textproto.ReadMIMEHeader` returns an empty header and `NextPart` reads on. Observed on both sides with Go Coraza's unchanged v3.8.1 multipart processor. Pinned by `an_empty_header_part_does_not_hide_the_fields_after_it` in `coraza/src/transaction/request_body.rs`, whose body bytes are the fixture. |
| `multipart-empty-header-part-lf` | `b4e4de505591552e9cefb83977eb47a54e63f48531d64a8af0aedf151e3417a2` | Resolved end to end. The same shape with bare LF line endings. Go reads the leading blank line as the empty header block, and so does this engine, so `MARK1 headerless` is the nameless field's value and `q` is inspected; `MULTIPART_STRICT_ERROR` is set here only. Pinned by `an_empty_header_part_in_lf_mode_does_not_hide_the_fields_after_it` in `coraza/src/transaction/request_body.rs`, whose body bytes are the fixture. |

## Deliberate deviation classes without engine case IDs yet

The detector ledger also records ten deliberate classes. They have no Coraza
engine case ID or fixture hash yet, so they are not rows in the table above;
adding them requires a shared-corpus fixture first.

- `#` comment whitelist narrowed. Cases: `raw-0043`, `raw-0060`, `raw-0075`,
  `raw-0185`, `raw-0197`, `raw-0227`, `raw-0292`, `raw-0365`, `raw-0373`. The
  comment may be any length, so `@detectSQLi` flags prose in which a `#` follows
  the first quote, such as `color "#ff007f" or rgb(255, 0, 128) if not set`.
- `--` comment whitelist narrowed: a `--` comment that ends the value is flagged when
  its body is white space, or when white space or a control byte follows the `--`
  and it follows a string the value closed, so `@detectSQLi` flags `admin'-- ` and
  `admin'-- -`, however long the comment is (after a double quote only the
  control-byte reading below sees a control byte after `--`, and never `0x7F`),
  including the false positives `the Smiths' -- see note`, `Size 27" -- monitor` and
  `6' -- tall`. `admin'--x` and a quoted flag such as `'--force' option` are not
  flagged. Cases are pinned in `libperfusion/tests/regressions.rs`.
- MariaDB `/*M!` executable comments banned like MySQL's `/*!`. Cases are pinned in
  `libperfusion/tests/regressions.rs`.
- Eight stacked-statement fingerprints added. Cases are pinned in
  `libperfusion/tests/regressions.rs`.
- Dialect identifiers added to the `@detectSQLi` fallback: sixteen on a retry after a
  default-table miss, and `ATTACH`, `COPY`, `DETACH` and `VACUUM` only as a statement
  directly after `;`. Default `sqli()` is unchanged. Cases are pinned in
  `libperfusion/tests/regressions.rs`.
- Twelve URL-bearing attributes and the `MATH` tag added. Cases are pinned in
  `libperfusion/tests/regressions.rs` and the two XSS corpus rows above.
- `<%` read as text, as the HTML standard does, when reading it as a comment finds
  nothing, so `@detectXSS` flags `<% <script>alert(1)</script>`; Go Coraza and
  libinjection only read the comment. Template code with a flagged tag inside
  `<% ... %>` is flagged too. Cases are pinned in `libperfusion/tests/regressions.rs`.
- End-tag mode lasts for one tag, as in the HTML standard, so `@detectXSS` flags
  `<b></b ><script>alert(1)</script>`; in Go Coraza and libinjection an end tag such as
  `</b >`, `</b/>` or `</>` can hide the name of the tag after it. Cases are pinned in
  `libperfusion/tests/regressions.rs`.
- `1&n` fingerprint added; three-token suppression kept only for `s&n` and `n&1`.
  `@detectSQLi` flags short numeric booleans such as `1 or id`, `1 or 1` and
  `1 or 2`, including the false positives `5 or more` and `2019 or 2020`. Cases are
  pinned in `libperfusion/tests/regressions.rs`.
- Control bytes read as blanks after a miss. A value the detector still misses
  that holds `0x01` to `0x08` or `0x0E` to `0x1F` is read once more by its lexer
  with those bytes ending words and variables and opening a MySQL `--` comment,
  as spaces would, so `@detectSQLi` matches `1<0x01>or<0x01>1=1` and
  `admin"--<0x01>`; Go Coraza and libinjection read the first as one word. This
  was an engine retry on a copy of the value; it is now part of
  `sqli_with_strict_fallback()`, so a direct `libperfusion` caller of it gives
  the same verdict, and nothing is copied. A value with a backtick that still
  misses is read a third time with these bytes as blanks inside backtick
  identifiers too, so `` 1 or `if<0x01>exists`(1) `` is read as the function
  `IF EXISTS` and matched, as the copy was; Go Coraza passes it. No database is
  known to read a control byte inside a quoted identifier as a blank, so this
  errs towards a false positive. Default `sqli()` is unchanged. That SQL Server
  reads these bytes as blanks was not confirmed on a database: sqlmap's
  `space2mssqlblank` tamper script uses `0x01` to `0x0F`, and `0x10` to `0x1F`
  rest on secondary sources.
  Cases are pinned in `libperfusion/tests/regressions.rs` and
  `coraza/src/operators/detection.rs`.
- Body-limit `Reject` under `SecRuleEngine DetectionOnly`. Go Coraza sets a blocking
  interruption even in detection-only mode; this port records
  `would_be_interruption` and inspects the bytes retained up to the limit.
- Engine-originated stops. Go Coraza's `Transaction.Interrupt` only records the interruption: no rule match,
  error-log callback or audit message. This port also records an ID-0 engine event for each stop (at most 16 kept,
  the rest counted), sends it to the error-log callback and audit parts `H` and `K`, and, when
  `SecAuditLogRelevantStatus` is unset, lets it make a `RelevantOnly` audit relevant (a configured status filter
  alone decides otherwise).
- Empty types in `SecResponseBodyMimeType`. A directive that names no type, such as `" "`
  or `''`, is a load error, and an empty part next to a type is ignored. Go Coraza 3.9.0
  loads both and reads quotes alone as an empty type, so `text/html ""` also selects a
  response without a `Content-Type`.
- `SecRequestBodyNoFilesLimit` is accepted, validated and documented as not enforced,
  matching Go Coraza v3.8.1 (`internal/corazawaf/waf.go:120`, corazawaf/coraza#896).
  No admission decision depends on it on either side.
- Capture reset before each rule. `TX:0` through `TX:10` are seeded empty on every
  transaction, as Go Coraza does (`internal/corazawaf/waf.go:264-268`), but this
  engine clears `TX:0` through `TX:9` before every rule, so `TX:10` persists just
  as it does under Go's reset of `TX:0` through `TX:9`. Go's `resetCaptures`
  (`internal/corazawaf/transaction.go:477`) is only called by its tests, so a Go
  rule can read the previous rule's captures while a Rust rule cannot. This is a
  deliberate deviation with no engine case ID or fixture hash yet.
- Empty-regex `KeyStr` collapse. Go's rule parser drops the last byte of a
  regex selector that has no closing slash, so `ARGS://` compiles to the empty
  regex `//` and selects every argument through `FindRegex`, while `ARGS:/`
  becomes an empty `KeyStr` and selects every argument through Go's `FindAll`
  arm; `!ARGS://` excludes every argument. This engine treats `//` and `/` as
  literal keys, so they select nothing. This is a pre-existing selector-parser
  deviation (`coraza/src/seclang/variable_parser.rs::parse_key`) with no engine
  case ID or fixture hash yet.
- `@restpath` on `REQUEST_URI` and `REQUEST_FILENAME` matches the path as sent
  or decoded, and `!@restpath` needs the template to reach the end; Go Coraza
  3.9.0 reads the path as sent and leaves the end open. A value that a
  transformation changed, other than by lowercasing alone, is matched against
  the decoded template. Where the template holds `%2F`, `%3F` or `%25`, a
  `!@restpath` also matches where Go, reading the template as written, does, but
  keeps the path arguments of the decoded match where Go sets none. It does so
  only on the last link of a rule that denies, drops or redirects and cannot let
  a request through, and only while that ends the request: any other link or rule
  keeps the decoded match, so a chain head or a scoring `!@restpath /a%2Fb/{id}`
  with `t:normalizePath` lets `/x/../a/b/1` pass, which Go denies, and a phase 5
  one does not match it. A rule that can let a request through refuses the
  request (403, `coraza-rs/engine/RestPathAmbiguous`) where the readings
  disagree, such as a path that goes on after a `!@restpath` template; a
  `!@restpath` that only allows, skips, removes rules or their targets, or turns
  the engine off, without `severity`, reads as Go does there, unless its
  template holds an encoded `/`, `?` or `%` or its chain reads `MATCHED_VAR` (see
  the README; `coraza/src/operators/restpath.rs`). A rule with a host action,
  even one that denies, is one that can let a request through, as the action can
  do anything on a match. With the engine already off, as after
  `ctl:ruleEngine=Off` or a host action in an earlier link of the chain, the
  refusal is not enforced and the request passes, as in Go Coraza 3.9.0.
- A `@restpath` template that looks like a regular expression, such as
  `^/users/{id}`, is a load error. Go Coraza 3.9.0 loads it and reads it
  literally, so `!@restpath` denies the paths it means to let through. Templates
  that use `$`, `(`, `[`, `*` or `+` where a regular expression would not, as
  Go's own tests do, still load (see the README;
  `coraza/src/operators/restpath.rs`).
- Under multiphase an exclusion, by negation, `SecRuleUpdateTarget*` or
  `ctl:ruleRemoveTarget*`, is compared with the variable the rule was written
  with, so what a rule matches equals multiphase off: `!ARGS_NAMES:x` keeps the
  value of `x` inspected, `!ARGS:x` leaves a target written as `ARGS_GET` alone,
  and `!ARGS_GET:x` one written as `ARGS`. That also holds for a rule that lets
  a request through (`allow`, `skip`, a `ctl`, a count of zero): an exclusion of
  `ARGS` does not switch it off on `ARGS_GET`. Go Coraza 3.9.0 does the same
  (`writtenVariable` in `internal/corazawaf/rule.go`); v3.8.1 applied a negation
  to every part of both families. CRS's
  `SecRuleUpdateTargetById 930120 "!ARGS_NAMES:/^json\.profile[.\w\-]*$/"` keeps
  the value of `json.profile` inspected.
- Multiphase late values differ from Go Coraza v3.8.1. `ARGS` and `ARGS_NAMES`
  also read path arguments, under their own names, so `!ARGS_PATH:x` does not
  exclude them. `&ARGS` and `&ARGS_NAMES` are one count, taken with the body
  and, by a rule of another phase, also in that phase, so its actions can run
  twice.
  `ARGS_PATH`, `ARGS_COMBINED_SIZE`, `GEO` and `TIME*` have no inferred
  phase, and a rule without a chain reads one only in its own phase. Changed: it
  also no longer reads `TX` or another variable without an inferred phase before
  its own phase; it still reads those in each later phase it runs in. A rule of
  a later phase on `ARGS_PATH`, `ARGS_COMBINED_SIZE`, `GEO` or `TIME*` no longer
  acts with the headers.
- Under multiphase a phase 1 rule reads `ARGS` whole in its phase; one without a
  chain reads only the body part again with the body. A rule on `ARGS` or
  `ARGS_NAMES` that uses its own matches or captures, other than by a later link
  that tests all of `MATCHED_VARS`, waits for its phase and reads `ARGS` whole
  too. Go Coraza 3.9.0 reads it in parts (`internal/corazawaf/rule.go`), so
  names (`ARGS_GET:x`) and the last match can differ. A phase 5 rule that reads
  `MATCHED_VAR` may see another match than with multiphase off.
- Under multiphase with request body access on, a phase 1 rule without a chain
  that reads what the request body fills and has a `setvar` is a load error, also
  when it denies, drops, redirects or blocks, as under `DetectionOnly` that stops
  nothing. Go Coraza 3.9.0 loads it and, running it with the body, keeps what its
  `setvar` writes, so a score it adds can block in phase 2; release v0.0.3 kept
  the score too. Here the `setvar` of a rule read after its phase does nothing,
  so the score would be lost without notice
  (`coraza/src/rules/multiphase.rs`). With access off such a rule loads,
  and where a phase 1 `ctl:requestBodyAccess=On` then turns access on, the score
  is still lost.
- Multiphase chains differ from Go Coraza v3.9.0 where a link before the last
  has a `setvar` or custom non-disruptive action: the chain runs only in its
  rule's phase, so that these run once and in rule order. Go runs it in
  earlier phases too and skips the actions of values it matched before. Here it
  denies later, and an exclusion, `allow` or `skip` of its own phase that comes
  before it applies. A chain with a `SecAction` link, or whose rule has no id,
  also runs only in its own phase, as in Go. A `ctl` for the logs alone does not
  hold a chain back, so it can run again in a later phase and undo what a later
  link's `ctl` set; in a chain held for another action it runs late too. Go's
  multiphase profiles
  `chains_multiphase_2`, `chains_multiphase_crs_931130` and
  `chains_multiphase_crs_933120` expect the earlier run;
  `tests/go_profiles_replay.rs` lists their mismatches.
- Multiphase order differs from Go Coraza v3.9.0, which keeps only `allow`,
  `skip` and `skipAfter` in their phase and waits for the variables of macros,
  not for `TX` in actions. Here every rule that can do more than interrupt, log
  and add to a number waits for its own phase, and so does a rule that would
  pass a rule it depends on (see the README): such a rule denies later than in
  Go. That includes every `ctl` about a body, which Go runs as early as its
  rule: here it does not act on the body of its own phase, as with multiphase
  off. Where Go reads a rule with `allow`, `skip` or `skipAfter` only in its own
  phase, here it still reads what is filled later, but only to interrupt and
  log. Like Go, a rule passed over in an earlier phase reads in its own phase
  what it missed, and a chain is ready in the phase of its rule at the latest.
  A `skip` on `TX`, or on data that is not ready before its own phase (the body
  in phase 2), holds no rule back. A rule that adds to a name whose larger
  number can let a request through waits for its phase anyway (see the README).
- `!@rx` compiles without the multi-line flag, so `^` and `$` anchor the whole
  value and one matching line does not satisfy a negated allow-list. Go prepends
  `(?sm)` to every text pattern unless built with `coraza.rule.no_regex_multiline`
  (`internal/operators/rx.go:65-78`). A positive `@rx` keeps `(?sm)`. Dropping the
  flag only makes a pattern match less, so a negated rule only fires more: CRS
  920120 fires on a file name with a literal `%0a`, 942200 and 942440 on
  multi-line text.
- Byte-path `@rx` (a pattern with a `\xHH` escape that is not valid UTF-8) is
  dot-all and takes the same multi-line choice. Go's `newBinaryRX` compiles the
  raw pattern without flags (`internal/operators/rx.go:186-194`). CRS 933180
  sees `$f(` and `)` split by a newline.
- `@rx` with `(?i)` folds case the Unicode way, so U+212A (Kelvin sign) matches
  `k` and U+017F (long s) matches `s`; Go Coraza 3.9.0 matches neither. A positive
  rule fires more: `@rx (?i)like` catches `li<U+212A>e`, `@rx (?i)select` catches
  `<U+017F>elect`, and CRS 932235 and 942260 fire on such spellings. A negated rule
  fires less: `!@rx (?i)k` takes U+212A for `k`, so a `(?i)` allow-list accepts the
  two letters where Go denies them. Kept for the detections; a backend reads either
  letter as an ASCII one only after Unicode case folding, which then also gives the
  letter the allow-list allows.
- `t:normalizePath` and `t:normalizePathWin` end a relative path in a slash when it ends in `/.` or `/..`, as they do a
  rooted one: `x/.git/.` becomes `x/.git/`. Go Coraza v3.9.0 gives `x/.git`, which CRS 930120 does not match.
  A value such as `perl/.` is then blocked as `perl/` is.
- `t:normalizePathWin` sets a leading drive aside before it cleans the path, so
  a path after `C:/` is rooted: `C:\u\.ssh\.` becomes `C:/u/.ssh/` and `C:\..\x`
  becomes `C:/x`. Go Coraza v3.9.0 does so only for a drive-relative path
  (`C:..\x`) and gives `C:/u/.ssh` and `x`, which CRS 930120 does not match for
  the first.
- `t:normalizePathWin` reads a drive followed by `./` as rooted, unless a leading `..` element is left:
  `C:./.history` becomes `C:/.history`. Go Coraza v3.9.0 gives `C:.history`, which CRS 930120 does not match.
- `t:normalizePathWin` drops an element that is `.` or empty without its index stream suffix, and keeps a slash after
  a last element that names a directory index stream: `/etc/.::$INDEX_ALLOCATION/passwd` becomes `/etc/passwd` and
  `/.git::$INDEX_ALLOCATION` becomes `/.git/`. Go Coraza v3.9.0 gives `/etc/./passwd` and `/.git`, which CRS 930120
  and 930130 do not match.
- A rule that denies, drops or redirects (a `block` that the phase default makes a `deny` too) also reads
  `t:normalizePath` and `t:normalizePathWin` as Go Coraza v3.9.0 does, when its own output missed and only where Go's
  can differ: `admin` for `admin/.`, `../windows` for `C:\..\..\windows`, the outputs the four cases above give for Go.
  With `t:cmdLine`, that reading is Go's whole chain. A negated operator matches when either output is outside its
  pattern. Such a rule reads Go's output only where its match ends the request: with the engine `On` when it evaluates
  and not in phase 5, only if no `ctl:ruleEngine` of its own turns blocking off and no link before its last can let a
  request through, in a chain only in its last link, and only if no link has a host action, which could run code that
  disarms the `deny`. Everything else reads ours only, log-only, scoring, flag and
  body processor rules and any rule in `DetectionOnly` included: what a match leaves behind, as `TX`, `MATCHED_VAR` or
  a severity, can let a later rule let the request through. So a `pass,setvar` rule whose flag a later rule denies on
  misses `admin/.` against `^admin$`, which Go Coraza v3.9.0 matches.
- `t:utf8toUnicode` escapes a byte that is not UTF-8 as `%uffHH`; Go Coraza v3.9.0 keeps the byte. Both decode an
  overlong form to the character it stands for: `\xc0\xaf` gives `%u002f`. `t:urlDecodeUni`, which follows in every CRS
  rule, gives the same bytes in both. With `multiMatch` the escaped form is inspected too, so CRS 942100 (PL1) still
  matches `1'\xff OR 1=1-- `, which a backend that drops such bytes reads as SQL.
- `@pm` searches a phrase with U+0130 or a final U+03A3 also as the full lower-case mapping spells it; Go only uses the
  simple mapping.
- `@pmFromFile` and `@pmFromDataset` also search the lower-case form of a phrase that has bytes that are not UTF-8; Go
  searches such a phrase only as written.
- `t:cmdLine` removes the backtick as it removes `"`, `'`, `\` and `^`; Go's
  `cmdLine` keeps it (`internal/transformations/cmd_line.go:45`). One backtick
  of a run stays, as in Go, in three cases only: when the next byte after it
  that `t:cmdLine` neither removes nor treats as a backtick is `~`
  (``a ` ~+`` becomes `a ~+`); when the run is all that is between a `(` already
  written and the next written `)`, or between a `[` already written and the
  next written `]`; and when the last byte written before the run is `%`.
  Second case:
  ```$(``)``` becomes ``$(`)`` and ```/e[^``^]c``` becomes ``/e[`]c``, so 932130
  (PL1), and 932131 (PL2) in `User-Agent` and `Referer`, still match
  ```;c$(``)at /e$(``)tc/pa$(``)sswd```, ```who$(``)ami``` and
  ```cat /e[^``^]c/passwd``` as in Go, because their `[^\)]+` needs a byte inside
  `$(...)` and their glob branch, `[^\]]+`, a byte inside `/e[...]`. Bash runs
  the empty substitution as nothing, so ```/e[^``^]c``` is the glob `/e[^^]c`,
  which matches `/etc`. A byte written between them, a space too, ends that case
  (```$( `` )``` becomes `$( )`, which `[^\)]+` matches). ```${``}``` keeps no
  backtick: bash rejects it (`bad substitution`). Third case, whatever follows
  the run: ``for %` in (x) do calc``
  becomes ``for %` in(x) do calc`` and the batch form ``for %%` in (x) do calc``
  keeps its backtick too, so 932140 (PL1) matches `%+[^ ]+ in\(`. Windows takes
  any character that is not a digit as a FOR loop variable, a backtick
  included, so the shape is a real command. A removed byte between the `%` and
  the run does not end the case (``%^` in`` keeps it); a written byte, a space
  too, does.
  PowerShell's in-word escape (``Invoke`-`Expression``) and bash's empty pair
  (```c``at```) normalize like the plain command, and so does a backtick before
  a Windows keyword: CRS 932140 (PL1) needs the space or `)` directly before
  `in(`, `do`, `defined` and `exist`, and catches
  ``cmd /c "if `defined x calc"`` and
  ``cmd /c "for /f %i `in ('whoami') `do calc"`` (Go misses both). Only rules
  with `t:cmdLine` benefit: ```who``ami``` and `who$()ami` still pass CRS at
  PL1. CRS 932270 reads the backtick before `~` as a command start, so
  `` `~+` ``, ``a`~+` ``, ``a`"~+`` and ``cd`~-`` match it at PL1 (keeping every
  backtick, as Go does, misses the first two). No single output serves every
  rule. A backtick between two word bytes must go for ``Proc`ess`` (932120). It
  must stay, as the boundary of a word or as a command start, for a Windows
  keyword (`if`, `for`, `exist`, `defined`) that a backtick separates from the
  word before it (932140, PL1: its keywords need a space or `)` before them, so
  removing the backtick glues the keyword to that word), for ``x`whoami` `` and
  ``foo`uname -a`` (932237, PL3, in the path, `User-Agent` and `Referer`) and for
  `` echo `whoami` ``, ``x;`whoami` `` and
  ``@{[`whoami`]}`` (932238, PL3). So a rule with the built-in `t:cmdLine` reads
  up to three outputs, each only when the one before missed (a miss, not an
  uninspected value), and only for a value whose input to `t:cmdLine` held a
  backtick, which an earlier transformation can make (`t:urlDecodeUni` of
  `%60`):
  - the output above, which is the only one for a value without a backtick;
  - Go's output, which keeps every backtick, run through the rest of the rule's
    transformations (`t:normalizePath` after `t:cmdLine` too);
  - PowerShell's, in which each escape that ends the word before it is one
    space and the other backticks go as above, so ``iex "1`nWrite-Output RAN"``
    reads `iex 1 write-output ran`, where the output above glues `1nwrite-output`
    and Go's has `n` before the cmdlet, and ``Start-Pro`cess`0calc`` reads
    `start-process calc`, where Go's keeps the backtick inside the name. Measured
    on PowerShell 7.4.2 (its tokenizer, and `iex` of a double-quoted string).
    The escapes that end the word before them are `` `n `` and `` `r ``, which
    end a statement, `` `t ``, `` `f `` and `` `v ``, which are whitespace, `` `0 ``
    (NUL), and the `` `u{...} `` (one to six hex digits, either case) of U+0000,
    U+0009 to U+000D, U+0020, `&`, `(`, `)`, `,`, `;`, `{`, `|`, `}`, U+0085,
    U+00A0, U+1680, U+2000 to U+200A, U+2028, U+2029, U+202F, U+205F and
    U+3000. `` `a ``, `` `b ``, `` `e `` (an ESC byte in PowerShell 7; only the
    letter in Windows PowerShell 5.1, where ``Proc`ess`` is `Process`), an
    uppercase letter, the other control characters, quotes, `<`, `>`, U+180E,
    U+200B, U+FEFF and every other `` `u{...} `` stick to the next word, so they
    are not read as a space. A pair of backticks is a literal backtick: only the
    last of an odd run starts an escape. Not tested: Windows PowerShell 5.1,
    which has no `` `e `` and no `` `u{...} ``.

  A rule that denies and also has a path transformation reads Go's whole chain
  too (see `t:normalizePath` above). The rule matches when any output does, so what it matches is the union of the
  matches of this engine's output above and Go's, and PowerShell's besides.
  A value counts once (`setvar` runs once, and a step of a `multiMatch` rule
  matches once), and a reading equal to an earlier one is not evaluated
  again. `MATCHED_VAR`, `logdata`, `TX:0` and the captures are those of the
  first output that matched, so a value that matched before reports what it
  did, and one that is newly caught reports Go's or PowerShell's bytes, in
  the debug log too. A value that an operator of an embedder that returns
  `NotInspected` has no verdict for is not read again, and does not match; an
  operator that gives a verdict is called once for each output it is given. A
  negated operator (`!@rx`, `!@pm`, `!@within`) matches when any output is
  outside the pattern, with or without `capture`. None of the 13 CRS rules that
  have `t:cmdLine` is negated; a custom rule with `!@op` and `t:cmdLine`
  matches a value with a backtick when Go's output is outside the pattern, as in
  Go (``abc`def`` is outside `!@rx ^[a-z]+$` in Go's output, `abcdef` is not, so
  `deny` fires). With `capture`, the output inside the pattern is a miss that
  holds the captures of the pattern that matched: it is read again too, and when
  no output matches the captures are those of the first. Only a rule's SecLang
  `t:cmdLine` has other outputs: a `cmdline` that an embedder registers with
  `Parser::register_transformation` has one output, its own, and so does a
  `TransformationChain` that a Rust caller builds with `add`, even of
  `transformations::cmd_line`. A value without a backtick pays a flag check;
  one with a backtick that no output matches pays a second run of the rule's
  transformations for each output that differs (the first is the one a rule
  always ran), and a `multiMatch` rule builds them for every step at once,
  since each step is evaluated in turn. Not closed, here or in Go: a value that needs a backtick
  kept in one place and removed in another in the same output, such as a
  keyword glued to the word before it by one backtick and followed by another
  that 932140 needs removed; the pattern of the rule would have to change.
  With this 932238 sees what it did in Go, and a request that is
  blocked at PL1 through 932235, 932260 and 932380 keeps the 5 points of 932238
  at PL3. A backtick right after a `%` is kept in the first output, so 932238
  sees ``echo %`whoami`` there too. Still open: only the empty pair ``` `` ```
  is normalized. A substitution that prints nothing (`` `~` ``, `` `:` ``,
  `` `true` ``, `$()`) still hides the word from the `t:cmdLine` rules:
  ``;c`~`at /e`~`tc/pa`~`sswd``, ``;c`:`at /e`:`tc/pa`:`sswd`` and
  `;c$()at /e$()tc/pa$()sswd` pass CRS at PL1 here and in Go, and block from
  PL2. Closing that needs a rule change.
- XML nesting. Go Coraza v3.8.1 has no depth limit. This engine refuses elements
  nested deeper than `SecRequestBodyJsonDepthLimit`, as Go v3.9.0 does, but keeps
  the values up to the start tag that is too deep, where v3.9.0 drops them all,
  and its message starts with `XML syntax error on line N: `. A limit of 0, which
  the directive refuses, allows no element, where v3.9.0 reads it as no limit.
- XML entities, DOCTYPEs, directives, comments and instructions. Go Coraza v3.8.1's
  XML processor reads with `Strict` off: it publishes a reference to an
  undeclared entity such as `&p;` as written and skips directives, comments and
  processing instructions whole, so `<!DOCTYPE a [<!ENTITY p "...">]><a>&p;</a>`
  is accepted with `&p;` in `XML:/*` (observed with the Go oracle) while an
  entity-expanding backend reads the payload. This engine refuses the document
  with `REQBODY_ERROR`: an `&` that does not start a complete reference to a
  predefined entity or a character (`invalid character entity &p;`, Go's
  `Strict` wording), as Go v3.9.0 does, and one to a surrogate (`&#xD800;`),
  which v3.9.0 reads as U+FFFD, or past U+10FFFF, which v3.9.0 keeps as written.
  Such an `&`, also one the body ends in, is read as written and the document's
  values are kept for the rules, where v3.9.0 drops them for each reference it
  refuses. It also refuses a DOCTYPE with an internal subset, an external
  identifier, a literal or a markup declaration, its root name glued to the
  keyword or not, a word or another character before or after its root name but
  blanks, comments and the closing `>`, or a root name that is not an XML name,
  by the check an element's name gets (`<!DOCTYPE 1abc>`, `<!DOCTYPE -r>`, invalid UTF-8, a character Go's name tables lack); any other directive, and any directive
  after the first element; and a control character, U+FFFE or U+FFFF in a
  comment or instruction, and a `--` inside a comment in a DOCTYPE (Go skips a
  comment in a directive without that check, and refuses one between tags
  too). It also refuses an XML declaration that is malformed or names an
  encoding other than UTF-8 with blanks around the `=`, which Go v3.8.1 does not
  see and v3.9.0 refuses.
  libxml2 in recover mode reads the subset of
  `<!DOCTYPEa [...]>`, before 2.15 skips just the quote of a DOCTYPE literal
  and reads what follows as a subset or the root element, and reads what such a
  directive or comment holds as markup
  (`coraza/src/body_processors/xml/decoder.rs`). Under a body memory budget an
  error that quotes the document (an undeclared entity, an invalid name, the
  version or encoding of a declaration) is a stop for the budget, not this
  error, where the budget has no room for its message: the values read stay,
  and a host that refuses a budget stop refuses it, whatever its rules.
- XML bodies that end inside a token. Go Coraza accepts `unexpected EOF`
  anywhere (for `ProcessPartial`) and drops the token the input ends in: the
  attributes of a start tag, the text before a reference, or a comment,
  instruction or directive, so `<r a="..." b="...` or `<r>... &amp` publishes
  nothing while libxml2 in recover mode keeps the attribute or the text. This
  engine keeps the text before a reference, an error as above, and refuses any other such body with `REQBODY_ERROR` (`unexpected EOF`, Go's
  wording) unless a body limit discarded the rest of it. One that ends between
  tags with elements open, or has no root element or text outside it, is an
  error too, as in Go v3.9.0 and unlike v3.8.1, but keeps its values, where
  v3.9.0 drops those of a document with elements open. So is a second root
  element, or a blank outside the root that XML does not count as one (U+00A0),
  which v3.9.0 accepts. Where a body limit cut
  the body, it publishes what the token had read and Go drops: the complete
  attributes of a start tag, the part of an attribute value up to the cut,
  quoted or not, and the text before a reference, the reference as written.
  Where the cut is in a CDATA section (`unexpected EOF in CDATA section`) or in
  a UTF-8 character of text or of a quoted value (`invalid UTF-8`), it is Go's
  syntax error. Where it is in a reference and the text it ends, the reference as
  written included, holds a forbidden character or broken UTF-8 (`&\xc3`,
  `\0 &am`, `&\xef\xbf\xbe`, a name holding U+FFFE), it is refused for that,
  a deliberate deviation: Go accepts the body there (`unexpected EOF`) and
  drops the text, and this engine fails closed. A cut inside a comment, instruction, DOCTYPE, element name or
  attribute name is accepted, as in Go, when the unexpected EOF is the only error in the bytes before it: a
  forbidden character, a `--` inside a comment, a word after a DOCTYPE's root name (`<!DOCTYPE r extra`, with no
  delimiter after it yet; the root name itself, or a blank after it, is accepted), a root name that is no XML name once a blank, `>` or
  comment ends it (`<!DOCTYPE 1abc `; cut inside it, `<!DOCTYPE 1ab`, it is accepted), a character before it that is no blank, comment or
  name (`<!DOCTYPE @`), a directive whose first word, cut at its end, is not the start of `DOCTYPE` in any case
  (`<!ELE`, `<!ENTI`; `<!DOC` and `<!doct` are accepted, as is `DOCTYPE` with a root name glued to it), an invalid name
  that ends before the cut (a name is checked once it is complete, so a cut inside one is accepted) or any other syntax error there refuses the body, as it refuses the
  whole document. A comment, instruction or directive
  publishes nothing, cut or whole, and neither does a bare attribute name or an
  element name the cut ended in (`coraza/src/body_processors/xml/mod.rs`).
- Joined XML text. Text cut by markup is published in its pieces and joined
  (`coraza/src/body_processors/xml/joined.rs`). Go v3.8.1 publishes only the
  pieces, trimmed; v3.9.0 also publishes an element's own text and its parts joined, and text
  with its leading line break. This engine also publishes all the text of the
  outermost element that has text of its own, where its children's text or blanks
  change it (`<a>/etc/<b>pass</b>wd</a>`, `<a>union<b> </b>select</a>`), joins own
  text cut where a blank is (`union <x/>select`), and shortens the blanks where
  markup cuts a text to a line break with a tab and a space at most on each side
  of it, or to a tab and a space at most. A line feed and then a carriage return
  become CR LF, and any other Unicode blank there a space.
- Normalized XML attribute values. A value with a tab, CR or LF in it is
  published as written and, after all other values, with each of these, CR LF
  as one, as a space (XML 1.0, section 3.3.3); a reference such as `&#10;` keeps
  its character. Go v3.8.1 publishes it only as written. v3.9.0 publishes both,
  but none of the second ones for a document that a limit or any error stopped.
  This engine still adds them, as far as they fit, where it keeps the values
  before the stop (`coraza/src/body_processors/xml/decoder.rs`).
- XML value count. Go Coraza publishes every XML attribute and text value; this
  engine stops at `SecArgumentsLimit` values, keeps those, and sets
  `ARGUMENTS_LIMIT_REACHED` and `REQBODY_ERROR`. The values committed before the
  stop stay, but the attributes of a start tag the limit interrupts are not
  kept, the ones that fit the limit included, so the collection can end below
  the limit: at a limit of two, a text value and then a start tag with two
  attributes leave just the text value (`coraza/src/body_processors/xml/mod.rs`).
- Cookie limit. Go stores every cookie. This engine stores `SecArgumentsLimit`
  cookies. It stores the other readings Go 3.9.0 has (GHSA-3vxq-gfx4-w82x) while
  they and the cookies are fewer than that, and those of quoted values while all
  values are, so there are fewer than three times the limit of values. A cookie or
  a reading that is dropped sets `ARGUMENTS_LIMIT_REACHED`
  (`coraza/src/transaction.rs`).
- Quoted cookie values. Go Coraza 3.9.0 stores a value in double quotes as sent.
  Django, Python's `http.cookies` and Werkzeug read it without the quotes and with
  `\ooo` and `\x` decoded, so `a="\145vil"` reaches the application as `evil`.
  This engine stores that reading too, and also what Python and Werkzeug read with
  a `;` inside the quotes, and Python after a blank (`coraza/src/transaction.rs`).
- JSON members with an empty container. A member whose value is `{}` or `[]` is
  published with an empty value, so rules on argument names see its name, and it
  counts against `SecArgumentsLimit`. Go v3.8.1 publishes nothing for it; Go
  v3.9.0 does the same as this engine (`coraza/src/transaction/request_body.rs`).
- Malformed JSON walk. A body is read in one forward pass, as in Go v3.9.0, while
  v3.8.1 scans the rest of the body again at every nesting level and skips a byte
  after each value. A token that takes a bracket out of step can turn the values
  after it into member names. A name that then has no value is published as its
  own value (`x` in `{"a":[{b:{}},"x"]}`), where Go drops it; it counts towards
  `SecArgumentsLimit`. After a `}` closes an array or a `]` closes an object, as
  the second `}` of `{"a":[{b:{}},"x","y"]}` does, a name with a value but no `:`
  after it is read as its own value too by the rules for values and names (`ARGS`,
  `ARGS:json.x`), where Go reads it only as a name. No count or size reads it:
  `&ARGS`, `&ARGS:json.x`, `&ARGS_NAMES` and `ARGS_COMBINED_SIZE` are what they
  are without it, as in Go. These names are capped apart, at the count of
  `SecArgumentsLimit` and the bytes of the flatten budget below. One left out
  there, or for the body memory budget, is no dropped argument and does not set
  `ARGUMENTS_LIMIT_REACHED`; neither does a folded name the budget leaves out.
  Elsewhere such a name is only a name, as in Go. An extra quote, also one in a
  comment or in a literal, hides the text it leaves outside the strings, here and
  in Go. A string in an object or a list that the body ends in is not published,
  only the name it belongs to, as its own value; Go publishes a string whose last
  quote is escaped (`{"a":"x\"`) (`coraza/src/transaction/request_body.rs`).
- Audit request length. This engine reports the byte length of the retained
  request body (0 without part `C` or if the body cannot be read). Go parses
  `fullRequestLength` as a 32-bit decimal integer and reports 0
  (`internal/corazawaf/transaction.go`; initialized to `"0"` in `internal/corazawaf/waf.go`).
- Audit response protocol. This engine reports the connector-supplied protocol in the JSON
  record and the native status line. Go leaves the audit response protocol empty, so its
  native formatter writes `HTTP/1.1` (`internal/corazawaf/transaction.go`, `internal/auditlog/formats.go`).
- JSON flatten budget. The flattened keys and values of a JSON body may take
  eight times its size, or 64 KiB if that is more, but never more than its size
  plus 1024 bytes for each argument `SecArgumentsLimit` allows. Past that the
  body is an error, and what follows is not inspected: rule 200002 denies such a
  request, and no baseline rule acts on such a response. Go v3.9.0 has the same
  bounds, and also counts the copy it makes of a name with U+017F or U+212A; v3.8.1 has a floor of 4 KiB, which refuses ordinary lists of
  short values, and no absolute cap (`coraza/src/transaction/request_body.rs`).
- Audit file sizes (part `J`). This engine lists the files as `FILES` is read,
  field by field, each with its own decoded size. Go v3.9.0 has the same order,
  but gives the size as sent and cuts long names. Go v3.8.1 keeps upload order
  and looks up the latest size by filename for every occurrence
  (`auditLogCollectFiles` in `internal/corazawaf/transaction.go`).
- Matched rule `disruptive` flag for `pass`. With the rule engine on, Go sets
  `Disruptive_` to true for every rule that has a disruptive action, the
  built-in `pass` included (`MatchRule` in `internal/corazawaf/transaction.go`).
  This engine sets `MatchedRule::disruptive` to false for the built-in `pass`,
  because `pass` never interrupts (`record_match` in
  `coraza/src/transaction.rs`). Both log `pass` as a warning. The full error
  line differs when a rule has more than eight extra matches with a message or
  data; see the error line match pairs entry below.
- Request target. The pinned Go Coraza publishes `REQUEST_URI` as `url.URL`
  renders the target, keeps a target it cannot parse as sent in
  `REQUEST_FILENAME`, and cuts the whole target at a raw `#`. This engine follows
  `ProcessURI` of Go Coraza 3.9.0 instead: `REQUEST_URI` is the path and query
  percent-decoded once, the path of an unparsed target is decoded too, a raw `#`
  leaves the query whole and sets `URI_PARSE_ERROR`, as a `scheme:rest` target
  does, and the audit log records `REQUEST_URI_RAW` (`Transaction::process_uri`
  in `coraza/src/transaction.rs`; pinned by
  `process_uri_matches_go_on_connect_opaque_and_rejected_targets`). This is a
  deliberate change of reference with no engine case ID or fixture hash yet.
- CONNECT target. Stricter than Go Coraza 3.9.0, a CONNECT target without path
  or query that is not `host:port` (`host`, `host:`, `user@host:443`, `[::1]`,
  `[::1]:`, `*`) sets `URI_PARSE_ERROR`. The host of a `host:port` target keeps Go's
  grammar (`*:80`, `a,b:80` and a host outside ASCII are not flagged); the `Host` header is
  stricter (`RequestTarget::split` in
  `coraza/src/transaction.rs`; pinned by
  `process_uri_matches_go_on_connect_opaque_and_rejected_targets`).
- Host. Stricter than Go Coraza 3.9.0, a `Host` header or a `set_server_name` value
  sets `URI_PARSE_ERROR` unless it is empty, or a name of ASCII letters, digits, `-`,
  `.` and `_` or a bracketed IPv6 address without zone, with an optional `:` and
  digits. A `set_server_name` value is read as given, so one with a space or tab at
  an end is flagged. `SERVER_NAME` is unchanged: it holds `a.example` for `a.example:@b.example`,
  `a@b` for `a@b:80` and the whole of `a%3a%40b`, which a URL parser may read as `b`,
  so a host exemption (`!@streq`, `!@beginsWith`, `@endsWith` with `allow`) matches
  the wrong host. Rule 200009 of the recommended configuration denies these when it
  runs before the exemption. Also flagged: an unbracketed IPv6 address, an IPv6 zone,
  a port without a name (`:443`), a name that is only dots or ends in two (`.`,
  `a.example..`), brackets around what is not an IPv6 address (`[192.0.2.1]:80`) and
  a name outside ASCII. A custom rule that reads the flag changes with this: a
  `URI_PARSE_ERROR "@eq 0"` or `"!@eq 1"` rule denies fewer requests, and a
  `skipAfter`, `allow` or `ctl:ruleEngine=Off` on `"@eq 1"` skips or turns off the
  later rules for more requests, than on Go, which never sets the flag for a host (`well_formed_host` in `coraza/src/transaction.rs`; pinned by
  `a_host_that_is_not_host_and_port_sets_uri_parse_error` and
  `a_malformed_host_is_denied_before_a_host_exemption_reads_it`).

- Error line match pairs and URI. Go Coraza's `MatchedRule.ErrorLog` appends a
  `[msg_match_N ...] [data_match_N ...]` pair for every match after the first
  that has a message or data (`internal/corazarules/rule_match.go`,
  `writeExtraRuleDetails`) and copies the whole request URI, and under audit
  part `H` each message carries that line, so with part `K` the entry is
  quadratic in the matches of one rule (the Go oracle writes 242 MB at 2000
  matches) and proportional to the URI length times the matches. This engine
  lists the first eight pairs of matches that have a message or data and ends
  the line with ` [+N more matches]` for the others, and cuts `[uri]` at 1 KiB
  with a ` [+N uri bytes]` marker after it; the first match's `msg` and `data`
  stay cut at 280 bytes as in Go, and part `B` has the whole request line
  (`MatchedRule::error_log` in `coraza/src/audit_log.rs`). A rule with at most
  nine matches and a URI of at most 1 KiB is unchanged, and part `K` still
  lists every match. This is a deliberate deviation with no engine case ID or
  fixture hash yet.

- Match text cap. Go Coraza keeps the whole expansion of a rule's `msg` and
  `logdata` in every match, so CRS's `logdata`, which expands `%{MATCHED_VAR}`,
  keeps a second copy of the matched value in each of them; this engine cuts
  each to 4096 bytes at a character boundary in `MatchData`, and in `RULE:msg`
  and `RULE:logdata`, and keeps `MatchData::value` and what `setvar` and
  `capture` store whole (`coraza/src/rules/rule.rs`). What the audit log's part
  `K` and `matched_rules()` report of a match whose text is longer is shorter
  here. The cut applies without a memory budget too, and a rule that compares
  with or copies `%{RULE.msg}` or `%{RULE.logdata}` reads the cut text, so its
  verdict can differ from Go's for a longer one (CRS has no such rule).
- Rule evaluation memory budget. Go Coraza has no memory budget. With
  `Transaction::set_body_memory_budget` set, the rules of the body phase are
  charged what they keep, before they allocate it, and a charge that does not
  fit interrupts the transaction with status 503 and ends rule evaluation for
  the transaction, including phase 5 logging rules, where Go evaluates every
  rule (`coraza/src/transaction.rs`, `coraza/src/rules/rule.rs`). The actions
  of the rule that was running that come after the charge do not run, and the
  audit entry is written if the audit configuration selects it, judged without
  the phase 5 rules. A host reads `rule_evaluation_stopped_by_memory_budget()`,
  the signal in every engine mode: the returned interruption follows the engine
  mode, so the return value of the body phase is `None` in `DetectionOnly`,
  where the stop is the would-be interruption, and when a rule switched the
  engine `Off` before the refused charge (`ctl:ruleEngine=Off`), where no
  further rule runs either. The Envoy connector refuses from the flag in every
  mode. What a custom body processor publishes is
  taken from the budget the rules have left. Without a budget, the crate's
  default, nothing differs.

## Regex keys

A `/regex/` key of a selector, an exclusion or a `ctl` target is compiled and matched as in
Go Coraza 3.9.0 (GHSA-m45q-9cg6-r8j8), with these exceptions:

- A key excluded from a count is not counted: `&ARGS|!ARGS:/^id$/` is 1 for `?id=1&a=2`.
  3.9.0 ignores the exclusion and gives 2. A literal exclusion does the same.
- In a character class, `--` is Rust's set difference, as in `@rx`: `[\w--]` is `\w` with
  the letters above ASCII and without `-`. Go reads a literal `-`.
- A name that is not UTF-8 is stored with its letters above ASCII in lower case too. 3.9.0
  lowers only its ASCII letters. So a selector can miss a name that 3.9.0 selects: the bytes
  `C3 89 FF` (U+00C9 and a bad byte) are stored as `C3 A9 FF`, which
  `ARGS:/^\xc3\x89\xff$/` and `ARGS:/^[^\x{e9}\x{100}]+$/` do not select. The reverse also
  happens: `ARGS:/\xc3\xa9/` selects them only here. Exclusions match as in 3.9.0.
- A pattern that Rust's syntax or its compiled size limit refuses is a load error, such as
  `\Qa.b\E`, `\141`, `a{` or 200,000 capital letters. Go loads these. Go refuses
  `a++`, `\u00ff` and `(?x)ab`, which load here.

## Quotes in action lists

Action lists split as in Go Coraza 3.9.0 (GHSA-92h4-p5g8-m828) and not as in 3.8.1: an
escaped backslash, an apostrophe inside a value or a missing comma after a closing quote
no longer hides the actions that follow. Text after a closing quote is a load warning, as
in 3.9.0. Stricter than 3.9.0, which only warns, a quote that never closes is a load
error, and so is one that takes in a later action: in `msg:'C:\',deny,tag:'x'` the quote
that opens the value of `tag` closes that of `msg`, and the rule would load without `deny`.
So is any quoted value with text after its closing quote in which an action name is the
first word after a comma, or the last word before a final colon (`msg:'C:\' deny tag:'x'`)
unless a blank and an action that is split off follow the quote (`msg:'Bad id:' deny` loads).
This refuses `msg:'Attack, pass' deny`, which misses a comma, and `msg:'block, log, and
don't care',deny`, which loads with the apostrophe escaped (`don\'t`). A comma missing after
a closing quote is a load error too when the text up to the next comma holds an action name
and is not split off as an action: 3.9.0 loads `msg:'a' log deny` and `msg:'a';deny` without
`deny`. This also refuses `msg:'don't log it',deny`, until its apostrophe is escaped. In an
unquoted value, an action name after a blank (`tag:foo deny`) is a load warning, because it
may be prose (`msg:Please log in,deny`); 3.9.0 says nothing. With
`Parser::skip_failed_directives` a `SecRule` refused for its quotes is skipped, not
loaded without its actions; `msg:'don't log it',deny`, which 3.9.0 keeps, then no longer
denies. An escaped quote keeps its backslash in the value, which 3.9.0 removes.

## Rust-only multipart parser hardening budgets

The multipart parser fails closed with `ParseError::Limit` when a body exceeds
a budget the pinned Go reference does not enforce. Go Coraza v3.8.1's
`internal/bodyprocessors/multipart.go` reads parts with Go's
`mime/multipart.Reader.NextPart` loop. The caller reports a limit as
`malformed multipart: limit exceeded: ...` and sets `MULTIPART_STRICT_ERROR`,
so rule 200003 interrupts a body Go would process. As in Go's loop, the parts
read before the limit are still published to `ARGS_POST`, `FILES` and the
multipart metadata before the error is reported. These are hardening limits,
not parity claims; no shared-corpus case IDs exist yet.

- Boundary length: 1024 bytes. Go has no boundary-length check in
  `mime.ParseMediaType` or `mime/multipart`; its 4096-byte read buffer makes a
  delimiter line longer than about 4090 bytes fail instead. Rust rejects a
  longer boundary before parsing. RFC 2046 limits boundaries to 70 characters.
- Part count: 1000. Go Coraza calls `mime/multipart.Reader.NextPart`
  (`internal/bodyprocessors/multipart.go`), which has no part limit; the Go
  standard library's `Reader.ReadForm` caps a form at 1000 parts
  (`mime/multipart/formdata.go`), and Rust adopts that constant.
- Per-part header block: 10 MiB of raw header bytes and 10000 header lines.
  The constants come from Go's `maxMIMEHeaderSize` and the default
  `multipartmaxheaders` value (`mime/multipart/multipart.go`, Go 1.27.3). Go
  charges the 10 MiB as key bytes plus value bytes plus 200 bytes per distinct
  header; Rust caps raw header bytes with the same constant.
- Total header metadata: 10 MiB of raw header bytes summed across every part.
  Rust-only: Go Coraza accumulates all parts' headers in
  `MULTIPART_PART_HEADERS` without a whole-body budget.

## Text after an action list

The action list of a `SecRule` ends at its closing quote and only blanks may follow it,
as in Go Coraza 3.9.0 and not in 3.8.1. Stricter than 3.9.0, this also holds for a
`SecAction` list in double quotes: after a stray `\` Go loads the `SecAction` and loses
the rule on the next line. When a refused `SecRule` is skipped, Go looks for its
`chain` only in its last quoted text; here (`Parser::skip_failed_directives`) all text from the
opening quote of the list to the last quote counts, a joined rule included. So the links
of `"id:1,chain,msg:'a "b" c'"` are dropped with it, where Go loads them as rules of
their own. One exception: a `SecAction` link with a blank between its double and single quotes
(`" 'chain'"`) is not seen to continue the chain, so the link after it loads on its own.

## Multipart text that is not a delimiter

Boundary text that is no delimiter, and text before the first or after the closing
delimiter, sets `MULTIPART_STRICT_ERROR`, as in Go Coraza 3.9.0
(GHSA-cg77-q7qh-7w58) and not in 3.8.1; the parts read stay the same. It does so
also in a body that an error, a budget or the body limit ends early. Stricter than
3.9.0, a space or tab after a delimiter that opens a part sets it too: formidable
and multiparty do not take `--b ` for a delimiter, and read a part after the first
as text of the field before it. A host that refuses file uploads refuses such
bodies. A body that ends right after a delimiter line (GHSA-3pmc-j95f-gx8g) is a
body error too, where 3.9.0 sets only the strict error.

## Multipart boundary parameter

A `Content-Type` in which other parsers may find another boundary sets
`MULTIPART_STRICT_ERROR`, as in Go Coraza 3.9.0 (GHSA-f4pr-472q-gvj5,
GHSA-j4wj-cxgv-hhv8) and not in 3.8.1; the body is still split at the boundary Go
reads. Stricter than 3.9.0, so do a blank before the `=`, a second `boundary` outside
the value or `boundary=` inside it, a backslash, a control character other than tab or
a non-ASCII byte anywhere, and a quoted boundary that ends in a blank, holds `?=` (the
end of an RFC 2047 encoded word) or holds a character RFC 2046 does not allow:
multiparty takes the last `boundary=`, Werkzeug decodes `%22`, and Python's `email`
drops the blank and decodes the word. 3.9.0 also sets `MULTIPART_INVALID_QUOTING` for
an RFC 2231 form, an unquoted special character and a backslash before a closing
quote; this engine sets only the strict error.

## Ambiguous multipart Content-Disposition

A `Content-Disposition` in a form checked here, which other parsers read differently, sets
`MULTIPART_STRICT_ERROR`, and for its quoting `MULTIPART_INVALID_QUOTING`. The part is still
published, and a file also as a field where another parser may find no filename (below).
A backslash inside a quoted `filename` sets neither, as in 3.9.0: Werkzeug 3.1.9 reads
`shell.p\hp` as `shell.php`, and both names are published. In a quoted `filename*` 3.9.0
publishes only the name that keeps the backslash. The checks on how the header is
written, on a `filename*` that decodes to nothing, and on `filename*` bytes its
`us-ascii` or `iso-8859-1` label does not allow, are those of Go Coraza v3.9.0
(`originFileName`), which is newer than the version the fixtures pin. A `filename*` charset other than `utf-8`, `us-ascii` or `iso-8859-1` is a strict
error here; Go leaves it to rule 200007 of its recommended configuration. This engine
flags more:

- a type not written exactly `form-data` (`Form-Data`, a blank before the `;`);
- white space around any value, not only after the `=` of `name`;
- loose separators next to a `filename*` alone, not only next to a `filename`;
- a single quote, brace or asterisk in any unquoted value, `filename*` keeping its two quotes.

A part is published both as a file and as a field, with the strict error, when another parser
may find no filename (GHSA-q5vr-wvcf-w8cg, GHSA-gvqj-wf68-gqjj):

- a plain `filename` spelled so that parsers miss it, where 3.9.0 publishes only the file:
  Werkzeug, formidable 1 and multiparty read a field from `filename ="a.txt"`, Django from
  `x="\\"; filename="a.txt"`. This holds for every spelling and quoting flagged here but those
  that leave a filename, which clients send: an encoded-word, a quoted `filename*`, in
  `filename` a backslash or a single quote after its start, and in a quoted `name` a backslash
  that is not right before a `"`, as in `name="a\b"`. A file beside `name="a\\"` or
  `name="a\"b"` is a field too.
- a repeated `Content-Disposition`, whose first header names a file: Django, python-multipart,
  multiparty and formidable 1 read the last one. 3.9.0 publishes only the file.
- a malformed `filename*`, as in `filename="a.txt"; filename*=x`; 3.9.0 publishes only the file.
- no plain `filename`, or an empty one, beside a `filename*`: PHP, python-multipart and formidable 1
  read a field. 3.9.0 publishes only the field; this engine keeps the file, so that rules on
  `FILES` and a host that refuses uploads still see it.
- a `filename*` that is empty, decodes to nothing or has a charset not listed above, whose
  bytes may stand for nothing, beside a plain `filename`: Django reads a field, and so does
  Go's `net/http` for an empty `utf-8` or `us-ascii` one, the only case where 3.9.0 publishes
  the field.
- any file of a `multipart/mixed` body, whose readers may take every part as text. 3.9.0
  publishes only the file.
- any continuation, as parsers join its segments differently. 3.9.0 publishes the field only
  where Go resolves it to nothing or there is no plain `filename`.

If no filename can be read at all, as in `filename*=x.txt`, only the field is published.
The field counts against `SecArgumentsLimit` and the body memory budget as any other does.

## Multipart header blocks

A part header block that other parsers read differently sets `MULTIPART_STRICT_ERROR`,
as in Go Coraza 3.9.0 and not in 3.8.1; the headers and parts read stay the same:

- a delimiter or header line, or the blank line after the headers, that ends in a bare
  LF in a body framed by CRLF, and a CRLF anywhere in a body framed by bare LFs, file
  contents included (GHSA-6mcm-5v9h-vh74);
- a header or closing delimiter line of 4096 bytes or more with its line ending
  (GHSA-j6rf-42cg-5962);
- a header line that starts with a space or tab (GHSA-6qr9-75qr-2cxg), which also
  denies clients that build the form with a mail library that folds long file names,
  such as Python's `email`;
- a space in a header name (GHSA-6qxq-vj9m-fwjv), where 3.9.0 also stops with an
  error and this engine reads the rest of the body.

Two forms are flagged here only:

- A blank line right after the delimiter, an empty header block. Werkzeug skips the
  blank line and reads the lines after it as headers, so a file there is one nameless
  value here. RFC 2046 allows such a part, but a `form-data` part needs a name.
- A space or tab at the end of a `Content-Disposition` line. formidable 1 reads
  `filename=f0 ` as a field, whose value `ARGS_POST` does not hold as it is a file here.

With `ProcessPartial`, a cut inside a part header line is checked as Go 3.9.0 checks it: in a
name, after a lone CR or in a line that is already bad it sets `MULTIPART_STRICT_ERROR` and
`REQBODY_ERROR`, while after the colon of a good line or after a complete line the cut sets
neither; a body that ends mid-header exactly at the limit counts as cut. These rules are for
the cut by itself: a folded line, a name with a space or a line of 4096 bytes or more still
sets `MULTIPART_STRICT_ERROR` as described above. Two differences, both in `REQBODY_ERROR`
only, as both engines set the strict error:

- an unfinished line with no colon or otherwise bad, other than a leading fold or one that ends
  in a CR, cut at exactly 4096 x k bytes of that line, sets it here and not in Go (its read
  buffer);
- an unfinished block a few hundred bytes or less under 10 MiB, with a good line, sets it in
  Go, whose header size limit is reached first, and not here.

## Nested multipart parts

A part whose `Content-Type` holds `multipart/`, in any case, sets `MULTIPART_STRICT_ERROR`:
a backend may read parts and files in what this engine reads as one value, and neither engine
reads the inner parts. Go Coraza 3.9.0 sets it only when the value also holds `boundary`.
Netty's multipart decoder takes the value of the next parameter as the inner boundary, whatever
its name, so `multipart/mixed; x=zz`, and `multipart/mixed` with no parameter, are flagged here
only.

## Multipart quoted-printable parts

A part that declares `Content-Transfer-Encoding: quoted-printable` is decoded as
Go's `mime/multipart.Reader.NextPart` does it (`mime/multipart/multipart.go`,
go1.27.4): the first value of the header, in any case, selects it, and the body is
read through `mime/quotedprintable.Reader` behind a 4096-byte line buffer. The
decoder is `coraza/src/body_processors/multipart/quoted_printable.rs`; the Go
results it is checked against are `coraza/tests/go_multipart/cases.json` (see its
README). A differential run of Go's processor against this engine on 12,000
generated bodies (one to three parts, quoted-printable text with escapes, soft
breaks and lines near 4096 bytes, header spellings and repeats, a fifth of them cut by
the limit), judged by the rules of that replay, found in what a quoted-printable
part publishes only the deviations below. It found 345 other differences, each the
same for the body with the encoding header renamed, so none is about decoding (a body
without its closing delimiter and no limit is a body error here and a strict error
alone in Go).

The deviations are all toward inspecting more than Go does, because decoding a
part must never make this engine inspect less than the part as it was sent.
Under a body memory budget, a part that decoding changes is charged both of its
values, so a part that fits the budget as sent can be refused once both values
are charged, and a refused part publishes neither value; the refusal stops the
parse as a budget error (`REQBODY_ERROR`, and the stop the host reads), so the
recommended configuration's rule 200002 denies the request and the Envoy
connector refuses it with 503 rather than letting it through uninspected.

- Go removes the encoding header, every copy, from the part's headers when it
  decodes the part, so `MULTIPART_PART_HEADERS` does not hold it and a repeated
  copy is not flagged. This engine keeps every copy there: CRS rule 922120
  (`Content-Transfer-Encoding` in `MULTIPART_PART_HEADERS`, paranoia level 1,
  critical) blocks every quoted-printable part, and a payload in a second copy
  of the header is a part header. A repeated encoding header sets
  `MULTIPART_DUPLICATE_PART_HEADER` and `MULTIPART_STRICT_ERROR` as any repeated
  header does, where Go sets neither for a part it decodes. The cost against Go
  is that a benign quoted-printable form part scores 922120 at paranoia level 1;
  RFC 7578 section 4.7 deprecates the header for `multipart/form-data`, and
  browsers, curl, Go's `multipart.Writer`, Python `requests` and Node `FormData`
  do not send it.
- Go publishes the decoded body only. A backend that takes the body as it was sent
  (busboy, Starlette's low-level `MultipartParser`, PHP) acts on text decoding
  changes: `onfocus=fetch(` is not in the decoded text of ` onfocus=fetch(1) x=`,
  because `=fe` is the byte 0xFE. This engine publishes the body as it was sent
  after the decoded one, whenever decoding changed it:
  - a field's second value is a value of its name in `ARGS_POST` and `ARGS`, so
    every rule that reads them, and every rule that reads one name, sees both. The
    first value is Go's, so `ARGS:name` first is what Go publishes. The second value
    does not count against `SecArgumentsLimit` (counting it drops fields after the
    first 500 that the engine read before: with 500 or more such fields and the
    payload in the field after them, it passed where 922120 is removed), is counted by
    `ARGS_COMBINED_SIZE`, and is charged to the body memory budget with the first: a
    part that does not fit adds neither. A name that holds two values is also what CRS
    921180 (HTTP parameter pollution, paranoia level 3, critical) matches; it
    blocks on its own, so a benign body of such fields (measured with 499 and 999) blocks at
    paranoia level 3 and above where 922120 is removed. A rule that counts `&ARGS` (920380,
    with `tx.max_num_args`) sees the second values too.
  - a file part is a size for each of its readings in `FILES_SIZES`, and
    `FILES_TMPNAMES` does not exist (see [Removed upload storage](#removed-upload-storage));
    both readings of a quoted-printable file still count as one slot against
    `SecUploadFileLimit`, as do files added later by a custom body processor.
  - `FILES_COMBINED_SIZE` counts the part as it was sent, the larger of the two
    sizes, so a limit on it sees the larger size.
  A part that decoding does not change is published once, as Go publishes it.
- Go's processor returns a quoted-printable error before it adds the part's data
  to `ARGS_POST`, or the file to `FILES`, `FILES_SIZES` and `FILES_NAMES`; only
  the temporary file keeps what was decoded. It then reads no further part. This
  engine publishes the part as far as it was decoded, then as it was sent, reports
  the same error for the first such part (`REQBODY_PROCESSOR_ERROR_MSG` and
  `MULTIPART_STRICT_ERROR`, as in Go), and reads the parts after it, which a
  backend that does not stop at that byte (busboy and python-multipart read them)
  acts on. A payload before the byte Go rejects, or in a later part, is visible
  to every rule. A payload after that byte in the same part is visible only as
  it was sent, encoded: `ok\x01=3Bcat=20/etc/passwd` matches no rule for
  `cat /etc/passwd`. python-multipart's `FormParser` (what
  `python_multipart.parse_form` and `create_form_parser` build) decodes the whole
  part with `binascii.a2b_qp`, which does not stop at the byte, so its
  application receives `ok\x01;cat /etc/passwd`, which no rule saw decoded. The
  engine refuses such a body under the recommended configuration (rule 200002 on
  the body error, or 200003 on the strict error) and under CRS 922120 at
  paranoia level 1 (the encoding header is a part header); a policy with
  neither, such as custom rules or CRS with 922120 removed and no recommended
  configuration, does not catch it.
- A `==` before a line end makes Go's reader report `io.ErrUnexpectedEOF` and
  drop the rest of the part; its processor flags `MULTIPART_STRICT_ERROR`
  (unless `INBOUND_DATA_ERROR` is set), publishes what was decoded and reads no
  further part. This engine flags and publishes the same, publishes the part as
  it was sent as well, and reads the parts after it. The rest of the part is
  visible only as sent, as after a byte Go rejects (above).
- A last line without a line feed of exactly 4096 bytes is `bufio: buffer full`
  in Go when the part ends the body and the buffer fills before the end shows,
  and decodes in Go when the delimiter shows with the last bytes, which depends
  on how the body is framed in reads. This engine decodes it for a part that
  ends at its delimiter, and fails it for a body that was cut.

`coraza/tests/go_multipart.rs` replays Go's results with exactly these
differences: a rule of the replay is that the collections hold every row Go
publishes and every row Go publishes for the same body with the encoding headers
renamed (no part decoded), and nothing else.

`FILES_COMBINED_SIZE` is the sum of every part's data, fields included, as in Go
(`internal/bodyprocessors/multipart.go`, go-coraza 1cfa4f955a19); a part decoded
from quoted-printable counts as it was sent, which is Go's number for the body
with the header renamed. It is `0` when no part was read, where Go leaves it empty.

## Escapes in the error log line

The message and the quoted fields of an error log line have the escapes of Go's
`strconv.Quote`, but only for quotes, backslashes, control characters and the line and
paragraph separators U+2028 and U+2029. Go also escapes the other characters
`strconv.IsPrint` refuses, such as U+00A0 and U+202E; this engine writes them as they are
(`push_go_quoted` in `coraza/src/utils/strings.rs`).

## XML elements with the names of empty HTML ones

Go's XML processor sets `AutoClose` to `HTMLAutoClose`, so v3.8.1 and v3.9.0 close
`basefont`, `br`, `area`, `link`, `img`, `param`, `hr`, `input`, `col`, `frame`,
`isindex`, `base` and `meta`, in any case and with any prefix, where they open. An end
tag after their content is then unexpected, and valid XML such as the RSS
`<link>https://e/</link>` or the XML-RPC `<params><param>...</param></params>` is a
body error. This engine reads them as any other element, with these effects, all but the
last two on a body that is not valid XML:

- `<a>un<br>ion</a>` is accepted and gives the values it gives with `AutoClose`: the
  text after the element is also joined to that of the element around it.
- Without its end tag the element stays open until an outer one, so it counts towards
  the depth limit: `SecRequestBodyJsonDepthLimit` of them in one element, which counts
  too, are a body error, and nothing past the limit is published. It also takes from the
  body memory budget until then.
- Where one with content has its end tag, a missing end tag of any element in the body
  is a body error (`<r><q><link>x</link></r>`), which keeps the values, as parsers
  disagree on whose text the content is. Go refuses it too.
- As the root without its end tag it is an incomplete document (`<br>` and a line feed),
  an error where Go accepts it.
- The content of one with its end tag is not also read as text of the element around it,
  as for any other name, although an HTML parser does: two in a row are not joined.
- A body limit's cut inside a root with one of these names (`<link>x`) is accepted, as in
  any other root.

The code is `joined.rs` and `mod.rs` in `coraza/src/body_processors/xml/`.

## Removed upload storage

The engine stores no uploaded file: it reads multipart parts in memory and publishes
the file names and sizes to rules, so no request makes it write to or read from the
process filesystem. This is intentional (design `coraza-rs/002-engine-scope`,
waf-planning#88): a slow disk can hold a request while it waits, and both Envoy
connectors already refuse or lack the storage.

- `SecUploadDir` and `SecUploadKeepFiles` do not exist, as before; `SecUploadFileMode`
  and `WafConfig::upload_file_mode` are gone with the storage they configured.
- `FILES_TMPNAMES` does not exist: a rule that names it fails to load, in a target and
  in a macro, because without files on disk the variable is always empty and nobody
  would notice. `FILES`, `FILES_NAMES`, `FILES_SIZES` and `FILES_COMBINED_SIZE` keep
  working, and a custom body processor populates the same collections for the files it
  reports without storing their content.
- `SecRequestBodyInMemoryLimit` and `WafConfig::request_body_in_memory_limit` are gone:
  request and response bodies stay in memory up to the body limit, and a `ctl` can no
  longer reintroduce spill. `SecRequestBodyInMemoryLimit` is an unknown directive.
- `FILES_SIZES` keeps one size for each reading of a quoted-printable file, as before.
- A WASI host without the upload ban no longer sets `MULTIPART_STRICT_ERROR` for a
  multipart file part: the engine stores no file on any host, so the old
  no-directory strict error is gone. Envoy is unaffected, because it sets the ban.

## Removed host operators

`@inspectFile` and `@rbl` do not exist in this engine, feature or not: the engine
starts no program and resolves no name while a request waits, so a rule that names
either fails to load (`unknown operator`), and the `inspect-file`, `rbl` and
`host-operators` crate features are gone. A connector that needs a virus scan or a
DNS blocklist runs it before it calls the engine. The fail-closed interruption
(`OperatorNotInspected`, status 500) that a saturated in-flight cap produced is gone
with the operators; an embedder operator that returns `NotInspected` is a plain miss,
on every reading, as before.

`SecRemoteRules` stays refused (`not supported`), as in Go Coraza: a control plane
delivers the rules.

## Removed national ID operator

`@validateNid` does not exist here: a rule that names it fails to load (`unknown
operator`). Go Coraza 3.9.0 keeps it. This engine's operator, ported from Go Coraza
before 3.9.0, stopped after ten candidates and numbered each capture by its candidate
(GHSA-3mv2-px53-9pfm). Go 3.9.0 fixed that. It is removed here rather than fixed,
because it checks only Chilean and US numbers. CRS does not use it. An embedder that
needs it registers its own operator with `Parser::register_operator`.

## Removed MD5 transformation

`t:md5` does not exist: a rule that names it fails to load (`unknown transformation:
md5`), where Go Coraza keeps it. MD5 is old, and in a `fips` build, or without
`hash-transformations`, this engine returned the input unchanged, so a rule checked the
wrong value. CRS does not use it. `t:sha1` stays, and an embedder can register its own
`md5` with `Parser::register_transformation`.

## Removed rule compilation error directive

Go Coraza has `SecIgnoreRuleCompilationErrors`; this engine does not, so a policy naming it
fails to load. With it `On`, Go 3.9.0 skips a `SecRule` that fails to compile, so a rule that
only this engine refuses would be gone and its requests would pass. An embedder that wants
rules skipped calls `Parser::skip_failed_directives`.

A `from_string` or `from_file` call that fails, with skipping or without, poisons the parser:
every later parse or `compile` returns an error, so nothing is built on a partly read
configuration. Go 3.9.0's parser stays usable after an error.

## Removed `setenv` and `ENV`

The `setenv` action and the `ENV` variable do not exist here. Only `setenv` wrote `ENV`: nothing filled it beforehand
and the engine never read the process environment, so it was a second `TX`. `setenv` also kept its name as literal
text (`setenv:seen_%{MATCHED_VAR}=1` stored `seen_%{MATCHED_VAR}`). Use `setvar:tx.*`. CRS uses neither.

- A rule with `setenv` fails to load (`unknown action: setenv`), in every directive that gives a rule its actions. A
  `SecRuleUpdateActionById` with only ranges that hold no rule compiles no action, so it loads and does nothing, as
  with any unknown action. An embedder can still register its own action under that name.
- A rule that names `ENV` fails to load: in a target, a macro or a rule update (`unknown variable`), and in a `ctl`
  target removal (`invalid ctl command`). `RuleVariable::Env` is gone.
- With `Parser::skip_failed_directives` such a rule is skipped whole, its `deny` too, also when only its `msg` names
  `ENV`.
- Where no macro is read, such as in `tag` or `skipAfter`, `%{ENV.x}` stays text, as for any name; a `redirect` to a
  target with it sends it as written.
- A `setenv` that follows another action without its comma is part of that action's value, as for any unknown name:
  `msg:'x' setenv:a=1` loads with a warning, `msg:x setenv:a=1` without one.
- Go's `direcenvstives.yaml` and `variables.yaml` profiles use both; `tests/go_profiles_replay.rs` runs them with
  `setvar` and `TX`.

## Refused target updates

An update that changes nothing leaves a rule wrongly thought to read a target.

- `SecRuleUpdateTargetByMsg` is not implemented (`unknown directive`), where Go 3.9.0 applies it. It loaded and changed
  nothing. Matching on message text is fragile: use `SecRuleUpdateTargetById` or `SecRuleUpdateTargetByTag`. No CRS
  rule uses it.
- `SecRuleUpdateTargetByTag` takes TAG and TARGETS, each bare or in double or single quotes. Anything else is a syntax
  error, such as a third argument, which loaded and changed nothing when the last argument was a variable list. A quoted
  TAG that starts with a blank and quoted TARGETS that start or end with one are errors too. An unquoted tag with a
  space used to apply: quote it.
- Go 3.9.0 applies, and this refuses: one pair of quotes around both (`"t ARGS_GET"`, `'t ARGS_GET'`), an unclosed
  double quote, `""t"" ARGS_GET` and a stray double quote after a bare tag (`t" ARGS_GET`). The same holds for a blank
  at the start of the tag (`" t" "ARGS_GET"`, which Go reads as `t`) or at the end of TARGETS (`"t" "ARGS_GET:q "`),
  but only with TAG and TARGETS both in double quotes. In other quotings Go refuses the line or changes nothing. It
  also refuses a blank at the start of TARGETS. Update a rule whose tag starts with a blank by id. The Kubernetes
  operator's validation accepts `"t ARGS_GET"` and `'t ARGS_GET'` at its revision `6cea472b`, so a rule set can pass
  there and fail to load here (networking-incubator/waf-planning#114).
- A quoted tag with a space works here, where Go 3.9.0 refuses it. `'t' 'ARGS_GET'` updates the tag `t` here. Go 3.9.0
  reads the tag as `t'` and changes nothing, or fails with `unknown variable` when a rule is tagged `t'`.
- TAG and TARGETS in double quotes keep their escapes. `"a\""` names the tag `a\"` and `"ARGS_GET:q\""` the key `q\"`,
  where Go 3.9.0 (and this engine before) read `a\` and `q\`.

Still open: an update can change nothing, as in Go, with a blank at the end of a key in `SecRuleUpdateTargetById`
(`1 "!ARGS:q "`) or a stray single quote after a bare tag (`t' ARGS_GET`). It is tracked in
networking-incubator/waf-planning#114.

## Recommended configuration

`coraza/coraza.conf-recommended` has the rules, ids and order of the file Go Coraza
v3.9.0 ships, which is newer than the version the fixtures pin. The pinned version does
not select the multipart processor for `multipart/mixed` either; this engine does, as 3.9.0
(GHSA-jw4w-cm73-8xmp). The file differs from Go's in:

- Rule 200100, after Go's rules, denies with 400 a request `Content-Type` that holds a
  control byte other than a tab, a non-ASCII byte outside a quoted parameter value (the
  only place RFC 9110 allows one in a media type), or a quote that is not closed. Go 3.9.0
  has no such rule: it does not select the JSON processor for `appl<U+0130>cation/json`,
  which a backend that lower-cases the media type as Go's `mime.ParseMediaType` does reads
  as `application/json` (under CRS, rule 920420 scores it and rule 949110 denies it with
  403 at paranoia level 1). An internal tab, as in `appl<U+0009>ication/json`, still
  selects no processor and passes these rules: a tab stays allowed, as RFC 9110 allows it
  in a field value. An unquoted `name=r<U+00E9>sum<U+00E9>.pdf` is refused too. A request
  with such a `Content-Type` that a later rule denied (such as 200002, 200003, 200010, or
  949110 with 403 under CRS) now reports 200100 with 400, and a deployment with its own rule
  id 200100 must renumber it, or the configuration does not load. That is plain evaluation:
  with multiphase evaluation such a rule can still report first, as 200010 does for
  `charset=<U+0130>bm037`, with 400. The rule filters bytes and does not parse the
  media type, so a backend that ignores backslashes or splits on a comma can still read an
  allowed value differently: `text/plain; a="\"; char<U+0130>set=x; c="` passes here, as
  in Go 3.9.0.
- Rule 200003 does not log `MULTIPART_FILE_LIMIT_EXCEEDED`, which this engine never sets.
  Past `SecUploadFileLimit` it sets `MULTIPART_STRICT_ERROR`, so the rule denies as in Go.
- The upload-handling block: `SecUploadDir`, `SecUploadKeepFiles` and
  `SecUploadFileMode` do not exist here, and the comments say the engine stores no
  uploaded file. `SecRequestBodyInMemoryLimit` is absent too: bodies stay in memory
  up to `SecRequestBodyLimit`, so no in-memory limit applies (see
  [Removed upload storage](#removed-upload-storage)).
- The audit block: `SecAuditLogType Serial` is absent, as this engine has no built-in
  audit writers and `SecAuditLogType` accepts only `serial` or a registered custom
  writer name; the `SecAuditLog` comment says a target is refused unless a custom
  writer is selected, and the selected writer decides how it uses the target; the
  `SecAuditLogStorageDir` comment is gone with the directive.
- Comments: a limit of 0 there allows no file, where Go has no limit; an XML body
  over `SecArgumentsLimit` and a multipart body of more than 1000 parts, whatever the
  limits, set `REQBODY_ERROR`, where Go sets it for every body over `SecArgumentsLimit`
  and has no limit of 1000 parts; cookies count against `SecArgumentsLimit`; a part named
  by `filename*` alone is a file and a field, where Go has the field; outside phase 2, a
  rule without `log` or `auditlog` is not logged.

Rule 200003 answers for a `filename*` charset before rule 200007 can, as that is a strict
error here. In the patterns, `\s` does not match a vertical tab (0x0B), which it does in Go:
rule 200010 denies `charset=utf-8` with one after it, and Go does not.

## Row format

Every row has exactly five columns:

1. `Case ID`: stable corpus case identifier.
2. `Fixture SHA-256`: 64 lower-case hexadecimal characters over the exact input
   bytes.
3. `Expected Go`: observed or documented Go outcome.
4. `Expected Rust`: observed or documented Rust outcome.
5. `Reason`: why the difference is retained or what it records.

Allowed outcome vocabulary is deliberately loose because a case may compare
whole-transaction results rather than only a detector verdict. Use `hit` or
`miss` for detector outcomes; for engine cases include the interruption,
capture, score, flag or audit effect that differs. Do not leave an outcome
blank and do not write "unknown": an unreviewed case belongs in a test output,
not in this ledger.
