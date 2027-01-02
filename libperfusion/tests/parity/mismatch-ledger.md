# Differential behavior and mismatch ledger

The machine-readable rows of every reviewed difference below -- oracle,
suite, exact input bytes and both verdicts -- are in
[`reviewed-differences.tsv`](reviewed-differences.tsv), keyed by the same
ids. The direct and generated differential tests, the SQL corpus baselines
and the `speed` benchmark read them from there; a test checks that every id
there appears here.

The selected oracle is `libinjection-go` v0.3.7 (tag commit
`0ff89f043bb56e7b117c5563e17dd8dfc5723676`), pinned as `v0.3.7` in
`xtask/tools/go.mod` with checksum
`h1:gkHsTmd9vRP4xdUGe9gL//1ETQ0rU2DclU3l0it0muc=`. v0.3.7 carries the
GHSA-3xx6-w25q-cx8h fix (TAB and CR ignored in URL scheme checks, `&Tab;` and
`&NewLine;` decoded); the corpus results are unchanged by it, see the
deliberate deviations below. The direct suite covers
877 corpus and binary cases across SQL/XSS public results, SQL token and fold
streams, and five HTML contexts. The generated suite covers 770 deterministic
byte and grammar inputs.

The direct suite compares 17,540 defined fields. All 877 cases complete
without oracle errors; 870 match all three public fields. Seven exact cases
carry reviewed public-result differences. Parser stream differences are
reported as diagnostics and do not relax the public-result gate.

The pinned Go module carries upstream libinjection-go #140 (C-strchr NUL
semantics in the SQLi span helpers), which closed the two former
`sql-nul-*` public-result deviations and the fifteen former SQL token-stream
diagnostics. It also carries #141 (MySQL charset introducers), matching the
pinned C revision's keyword table.

## Reviewed direct differences

| Case | Input | Pinned Go main | libperfusion | Reason |
| --- | --- | --- | --- | --- |
| `xss-soaj1664ashar-pastebin-u6FY1xDA.txt:78` | `74) <math><a xlink:href="//jsfiddle.net/t846h/">click` | XSS miss | XSS hit | Local `MATH` tag row; the pinned C reference also flags it. |
| `xss-soaj1664ashar-pastebin-u6FY1xDA.txt:102` | `97) <math><a xlink:href="//jsfiddle.net/t846h/">click` | XSS miss | XSS hit | As above. |
| `xss-xenotix.txt:693` | `<math><a xlink:href="//XXXxenotixXXX:3555/xss_serve_payloads/bmpz.bmp">KCF` | XSS miss | XSS hit | As above. |
| `xss-xenotix.txt:694` | `<math><a xlink:href="//XXXxenotixXXX:3555/xss_serve_payloads/kcf.js">KCF` | XSS miss | XSS hit | As above. |
| `test-sqli-038` | `1 and @version` | SQLi miss | SQLi hit, `1&v` | Short numeric boolean, no longer spared at three tokens; the pinned C reference also misses it. |
| `test-sqli-041` | `1 and "a"` | SQLi miss | SQLi hit, `1&s` | As above. |
| `test-tokens-words-021` | `` 1 AND`BAR` `` | SQLi miss | SQLi hit, `1&n` | Local `01&N` row; the pinned C reference also misses it. |

Each exception is keyed by both case ID and exact bytes. The test requires
every reviewed `go`/`direct` row to be observed and no other difference, so
unrelated differences fail.

The generated suite has nine reviewed SQLi verdict differences:
`raw-0043`, `raw-0060`, `raw-0075`, `raw-0185`, `raw-0197`, `raw-0227`,
`raw-0292`, `raw-0365` and `raw-0373` -- the narrowed `#` comment whitelist
described below: each minimizes to `"#` or `'#` and yields the `sc`
fingerprint Go suppresses. In `raw-0185` and `raw-0197` the comment is longer
than a token keeps (31 bytes). All
nine are pinned by case ID and exact bytes as the `go`/`generated` rows;
other verdict differences fail.

## Parser diagnostics

- For `<%a%b%><script>alert(1)</script>`, public XSS results match while the
  HTML token streams differ.

This accounts for one diagnostic stream field. The former fifteen SQL
token/fold diagnostics around NUL-containing numeric spans were closed by the
pinned Go module's #140 fix. The direct inventory also covers SQL
fold-collapse cases, namespace lookalikes, SVG/XSL name boundaries, and
`xlink=1`; none are additional exceptions.

## Pinned C reference

The C check uses commit `1b9f5f077fc10754e7e4b6498cdaa8fbee53d707`, pinned in
`tests/parity/differential.json`. Across 877 inputs, SQLi verdicts and fingerprints
match exactly except `test-sqli-038`, `test-sqli-041` and
`test-tokens-words-021`, the three short numeric booleans in the Go table
above, which C misses too. Twenty XSS verdict differences are reviewed:

- **C misses; libperfusion detects:** `xss-event-name-nul`,
  `xss-tag-name-nul`, `xss-xmlns-name-nul`, `xss-url-nul`,
  `xss-nul-import-1`, `xss-nul-import-2`, `xss-nul-entity-1`, and
  `xss-nul-entity-2`. These follow the selected Go main behavior for NULs
  inside names and comments.
- **C detects; libperfusion allows:** `xss-event-suffix-control`,
  `xss-namespace-xmlns-prefix`, `xss-namespace-xlink-prefix`,
  `xss-indirect-url-control`, `xss-indirect-style-control`,
  `xss-svg-prefix-overlong-control`, and `xss-xsl-prefix-overlong-control`.
  These cases avoid C's suffix/prefix overmatches and agree with Go main.
- **C detects; libperfusion and Go main allow:** `xss-html5secorg.txt:232`,
  `xss-html5secorg.txt:234`, `xss-html5secorg.txt:236`, and
  `xss-html5secorg.txt:468`; and `xss-xenotix.txt:1196`. The cases contain
  prefixed XML/SVG elements. Their exact bytes are reviewed rows and are
  checked against both references.
- **C and libperfusion detect; Go main allows:**
  `xss-soaj1664ashar-pastebin-u6FY1xDA.txt:78` and `:102`, and
  `xss-xenotix.txt:693` and `:694`. All four are
  `<math><a xlink:href="//host/path">`. They were C-only detections until
  the local `MATH` tag row was added; the row closed them, so these four
  moved from the C difference list to the Go one. They are still pinned by
  case ID and exact bytes as `go`/`direct` rows, and the C gate allows no
  difference on them, so losing the detection again fails both gates.

On all 81,420 XSS samples in the pinned C data (the revision carries the
0xFF `h5_skip_white` fix and its three `data/xss-github-92.txt` samples),
libperfusion flags 81,395 and allows 25; Go main flags 81,391 and allows 29;
C flags 81,400 and allows 20. The four samples above are the whole difference
between libperfusion and Go main, and five C-only detections remain.

The optional C gate compares exact case IDs and bytes and requires exactly
these twenty XSS and three SQLi differences; new SQL or XSS differences fail.
The Go gate also checks all nine added sample inputs, including their XSS
verdicts, and requires exactly seven reviewed public-result exceptions.

## Corpus formatter regression

The mismatch in `test-tokens-words-020.txt` was in corpus output formatting,
not token bytes:

- Input: `43555252454e545f555345526060424152`
- Expected output: `v CURRENT_USER\nn \nn BAR`
- The formatter preserves the empty bareword's trailing space and trims only
  the complete output.

Oracle errors and panics fail the comparison. The pinned Go main oracle
completes every result field in the checked-in baseline.

## Deliberate detection deviations from upstream

The following changes make this port detect inputs upstream misses. They are
deviations from the pinned upstream revision `1b9f5f0` by design, so the
pinned oracle will disagree on
these shapes; each is covered by a test in `tests/regressions.rs`.

| Change | Upstream | libperfusion | Reason |
| --- | --- | --- | --- |
| `#` comment whitelist narrowed | suppresses every `sc` whose comment starts with `#` | suppressed unless the comment closes a string the input did not open. As the last of two tokens it ends the input: only bytes the lexer skips as white space can follow its line break, so `admin'#\n` counts, and so does a comment longer than the 31 bytes a token keeps | `admin'#` is a complete MySQL authentication bypass; the blanket suppression dates from a corpus in which a bare `#` in prose was common |
| `--` comment whitelist narrowed | suppresses any comment token longer than two bytes | allowed through when either its body is entirely whitespace, or white space or a control byte follows the `--` and the comment follows a string the input closed without opening. As the last of two tokens it ends the input: only bytes the lexer skips as white space can follow its line break. The body is read from the input, not from the 31 bytes a token keeps | [MySQL 8.4](https://dev.mysql.com/doc/refman/8.4/en/comments.html) requires whitespace or a control character after `--` to open a line comment. This rule does not define SQL word boundaries. Under that rule, `admin'-- ` is the more canonical terminator and the whitelist was inverted relative to exploitability. `admin'-- -` and `admin'-- x`, the usual sqlmap and manual suffix, passed CRS at PL1; they have the token shape of `admin'#x`. False-positive class: a value in which `--`, white space and more text follow its first single or its first double quote: a possessive (`the Smiths' -- see note`) or an inch or foot mark (`Size 27" -- monitor`, `6' -- tall`). Rule 942100 is critical, so each is a 403 at PL1; no rule on the tokens separates them from `admin'-- x`. None is in the 423 pinned `false_positives.txt` lines. Without that byte the comment stays suppressed, because that is how a flag is quoted in text (`'--force' option`). The cost is that `admin'--x`, a comment on SQL Server, PostgreSQL and SQLite but not on MySQL, stays a miss, as it is upstream; only the last comment is judged, so `admin'-- -\n--x` is a miss too. After a double quote only the MySQL reading applies. With DEL immediately after `--` in `admin"--<0x7f>`, both `sqli` and `sqli_with_strict_fallback` yield fingerprint `sc`. Coraza’s `@detectSQLi` reports `Matched` and stores `sc` in capture 0 when capture is enabled. The [MySQL 8.4.0 lexer](https://github.com/mysql/mysql-server/blob/mysql-8.4.0/sql/sql_lex.cc#L1465-L1470) checks `my_isspace` or `my_iscntrl` there. The [`utf8mb4` table](https://github.com/mysql/mysql-server/blob/mysql-8.4.0/strings/ctype-utf8.cc#L7099-L7108) and the [`utf8mb4_0900_ai_ci` table](https://github.com/mysql/mysql-server/blob/mysql-8.4.0/strings/ctype-uca.cc#L6108-L6117) give DEL only the [`_MY_CTR` bit](https://github.com/mysql/mysql-server/blob/mysql-8.4.0/include/mysql/strings/m_ctype.h#L544-L546), so it stays outside the word separators. Compared with the PR base on 1,579,921 inputs from a 24-fragment grammar, `sqli()` gained 56,481 hits and lost 18,234. `sqli_with_strict_fallback()` lost 18,240. The grammar gives lower bounds on both gains and losses. Almost all gains are one false-positive class: a value in which `--<0x7f>` follows its first double quote, such as `")--<0x7f>` (`s)c`) or `" union --<0x7f>` (`sUc`); DEL is rare in real traffic. We accept the losses because in `' or --\x7f1`, `--\x7f1 union ` and `1 or --\x7f'`, the tail is comment text under the MySQL rule above and under ANSI SQL, PostgreSQL, SQLite, SQL Server and Oracle, which open `--` comments unconditionally. The first case now matches the existing miss for `' or -- 1`. For `admin"--<0x01>`, only the strict fallback detects the comment through the control-byte reading below |
| MariaDB `/*M!` comments banned like `/*!` | only `/*!` is `Evil` | `/*M!` is `Evil` too | MariaDB runs the body of `/*M! ... */`, so `/*M!50000 1*/ OR 1=1` passed CRS at PL1 while `/*!50000 1*/ OR 1=1` was blocked. Only the two bytes `M!` directly after `/*` count; `/*M ...*/` stays a comment |
| 8 stacked-statement fingerprints added | `01;ES`, `01;T`, `0S;ES`, `0S;T`, `01;TN`, `0S;TN`, `01;TC`, `0S;TC` absent | present | Length-4 coverage is thin upstream, so `1;WAITFOR DELAY '0:0:5'` passed while `1;WAITFOR DELAY '0:0:5',` was caught |
| 20 opt-in dialect identifiers (`strict-sql-lookup`) | absent | present when enabled | These improve some function-call detections but can reclassify UNION columns; the default lookup omits them. `sqli_with_strict_fallback()` adds 16 of them on a retry and `ATTACH`, `COPY`, `DETACH` and `VACUUM` only directly after a `;`. See `data/sqli_keywords_strict.txt` |
| 12 URL-bearing attributes and the `MATH` tag added | absent | present | Local attributes inspect colon-terminated schemes to avoid prose false positives; upstream does not inspect these URL-bearing attributes. See `data/xss_tables_local.txt` |
| `1&n` fingerprint added; three-token suppression kept only for `s&n` and `n&1` | `1&n` absent; `s&n`, `n&1`, `1&1`, `1&v` and `1&s` suppressed at exactly three raw tokens | `01&N` in `data/sqli_keywords_local.txt`; `1&1`, `1&v` and `1&s` flagged at three tokens | `1 or id=id`, `-1 or pass`, `1 or 1`, `0 or 1` and `1 or 'a'` broaden `WHERE id = <input>` and passed CRS at PL1. A number on the left is not prose; `s&n` and `n&1` ("sexy and 17") stay suppressed, and `n&n` is never listed. False-positive classes: every short `N and\|or word` phrase and every numeric pair |
| Control bytes read as blanks after a miss (`sqli_with_strict_fallback()` only) | `0x01`-`0x08` and `0x0E`-`0x1F` are skipped as white space where a token starts, but `WORD_END` and `VARIABLE_END` read on through them and a MySQL `--` comment opens on white space alone, so `1<0x01>or<0x01>1=1` is `1` and the one word `or<0x01>1` | when the default and strict passes miss and the input holds one of these bytes, both passes run once more with the lexer's `control_bytes_end_words` set: the bytes end words and variables (`WORD_END_WITH_CONTROL`, `VARIABLE_END_WITH_CONTROL`) and count as white space where a `--` comment opens, before a float suffix and in a blank comment body, so outside backtick identifiers the verdict and fingerprint are those of the input with spaces. When that misses too and the input holds a backtick, both passes run a third time with `control_bytes_blank_in_backticks` set as well, so inside a backtick identifier, which is looked up whole, the bytes are spaces too: `` 1 or `if<0x01>exists`(1) `` reads as the function `IF EXISTS` (`1&f(1`). That reading comes third so that no hit of the second is lost: the second flags `` 1<0x01>or<0x01>`if<0x01>exists` `` as `1&n`, and the function would give `1&f`. `sqli()` and the other entry points keep upstream's reading | SQL Server is reported to read these bytes as blanks: sqlmap's `space2mssqlblank` uses `0x01`-`0x0F`, and `0x10`-`0x1F` rest on secondary sources; neither was confirmed on a database. `1<0x01>or<0x01>1=1` and `1;drop<0x1f>table<0x1f>users` passed CRS at PL1. Adding the bytes to the upstream tables would change fingerprints in both directions; this reading runs only after a miss and re-scans the same bytes without a copy, so it only turns misses into hits. It replaces the retry `@detectSQLi` ran on a copy of the value, so direct callers get it too. NUL already ends a word; `0x7F` is left out, as no database is known to read it as a blank. False-positive class: a value whose control bytes, read as spaces, give a flagged value, such as the unit-separated record `5<0x1f>or<0x1f>more`; a control byte alone does not make a value SQL (`hello<0x01>world` and FIX messages stay misses). The differential gates compare `sqli()`, so they report no difference for this row; their `sql-control-byte-*` inputs check that it stays so |
| `<%` also read as text (XSS) | a comment up to `%>` or the end of the input | when a context misses and met such a comment, it is scanned once more from the first `<%`, with every `<%` as text | Only old Internet Explorer and Safari read the comment. Browsers that follow the HTML standard read `<%` as text and run what follows, so `<% <script>alert(1)</script>` passed. The comment reading stays first and `HtmlTokenizer` keeps it, so nothing upstream flags through it (`` <%` ``) is lost. False-positive class: ASP, JSP and ERB code with a flagged tag inside `<% ... %>`, such as `<% out.println("<script>go()</script>"); %>` or `<% List<Object> rows; %>`; outside it those were flagged before. No corpus case or pinned XSS sample changes verdict |
| End-tag mode lasts for one tag (XSS) | `</` sets `is_close`, which stays set after `</>`, `</a >`, `</a/>` and `</a b="c">`, so the name of the next tag, when `>` follows it immediately, is a `TAG_CLOSE` token and is not checked | only the name after `</` can be a `TagClose` token; the next tag gives `TagNameOpen` and `TagNameClose` | Browsers end the end tag at its `>` and run the next one, so `<b></b ><script>alert(1)</script>` passed. It only adds hits: every other token is the same. False-positive class: harmless markup with such an end tag before a tag that is flagged after a plain end tag too, such as `<p>x</p ><style>` or `<></><svg>`. The `HtmlTokenizer` stream differs from both oracles on such inputs. No corpus case, generated case or pinned XSS sample changes verdict, and the direct suite reports no new stream difference |

### Stricter than the pinned oracle on URL schemes

v0.3.7 stopped narrowing a numeric reference above `0xFF` to 8 bits, so
`<a href="&#330;avascript:alert(1)">` is clean there. libperfusion keeps the
C-style truncation (`&#330;` reads as `J`, the same as `&#x144;` reads as `D`),
so it reports XSS. A browser does not read `&#330;` as `J`, so this is a false
positive, not a missed attack. It is kept deliberately: a false positive is
preferred to a false negative. The input is pinned by the unit test
`url_schemes` in `libperfusion/src/xss.rs`. It is not in the corpus, so it is
not a row in `reviewed-differences.tsv`.

### Measured effect on the pinned upstream sample data

Each row was measured by running every sample of the pinned C checkout
through both this revision and the pre-change revision; the counts are
asserted in `tests/upstream.rs`.

| Sample set | Upstream C | libperfusion | Difference |
| --- | --- | --- | --- |
| `sqli-*.txt` (85,802) | 85,785 flagged | 85,785 flagged | none |
| `false_positives.txt` (423) | 21 flagged | 32 flagged | eleven more: four from the `#` whitelist, seven from short numeric booleans; none from the `--` whitelist or `/*M!` |
| `xss*.txt` (81,420) | 81,400 flagged | 81,395 flagged | four more than Go main, all from the `MATH` tag |

The four added false positives are the cost of the `#` change and are
recorded here rather than argued away: `7" #2 CIRCULAR NEEDLE`
(`false_positives.txt:222`), `"#2 MOM"` (`false_positives.txt:226`),
`BAMBOO CHARCOAL SOAP 1 '#` (`false_positives.txt:232`) and `FOO BAR'# BLAH`
(`false_positives.txt:302`). Each has the
same token shape as `admin'#` -- a string the input did not open, closed by
a `#` comment that ends the input -- so no rule separates them from the
authentication bypass. Four product-catalog strings in 423 is the price of
catching the bypass, and a deployment that cannot pay it should revert the
`#` whitelist to the upstream form rather than add ad-hoc exemptions. The
same shape accounts for the nine reviewed `raw-*` deviations in the
generated suite.

Those four are short. The rule used the 31 bytes a token keeps to find the
end of the comment, so longer text was spared by accident, and padding the
comment was a bypass. Since the comment is read from the input, prose of any
length in which a `#` follows the first quote is flagged too:
`Lines starting with a hash ("#") are ignored, so they can be used for comments`
and `color "#ff007f" or rgb(255, 0, 128) if not set` are 403s at PL1 and are
pinned in `tests/regressions.rs`. None is in `false_positives.txt`, so the
table above does not show this class; on system man pages, one value per
line, it accounts for nearly all of the lines this change adds.

The seven short numeric boolean false positives are the cost of the `1&n`
row and of no longer sparing `1&1` at three tokens. The row flags
`40 AND FAB` (`false_positives.txt:40`), `7 AND HALF`
(`false_positives.txt:171`), `10.00 AND UNDER` (`false_positives.txt:175`),
`10 OR LESS` (`false_positives.txt:177`) and `9/PLUGS AND TUNNELS`
(`false_positives.txt:223`); the arm flags `00 AND 3`
(`false_positives.txt:174`) and `1950 or 1960` (`false_positives.txt:375`).
`1 or 2` cannot be told from the injection `0 or 2` by tokens, so no narrower
rule exists. Measured on the review's sets, the row alone adds 5 of 423
decoded `false_positives.txt` lines, 5 of 60 short form values and 4 of 20,995
licence-prose windows; the arm alone adds 2 of 423, 10 of 60 and 9 of 20,995
(0 of 2,000 random `<word> and|or <word>` pairs for either). Rule 942100 is
critical, so each is a 403 at PL1; numeric fields that legitimately carry such
values need a rule exclusion. Adding `0N&N` instead would flag 76.7 % of short
`X and Y` values and catch nothing more.

The `MATH` tag can also fire on benign MathML; `data/xss_tables_local.txt`
documents the trade-off and how to drop the row.

The `speed` benchmark checks the port against libinjection C input by input
before it reports any timing, against the `speed:*` rows: these eleven false
positives and the five C-only XSS samples above.

`XP_CMDSHELL` was in the dialect list and has been removed: classifying it
as a `Function` *lost* detections, because
`'AND 1.-1LIKE.1 EXEC xp_cmdshell 'dir<SP>` (sqli-phpids.txt:264, where
`<SP>` stands for the trailing space the payload ends with) and
`'; EXEC xp_cmdshell 'dir'--` moved from the listed `s&1Tn`/`s;Tns`
fingerprints to the unlisted `s&1Tf`/`s;Tfs`.
`EXEC` already carries the Tsql classification that makes the shape
recognisable. This is the same hazard as the bare Oracle package names
below, and `tests/regressions.rs` now pins all three payloads.

Identifiers were chosen to have no plausible reading as ordinary prose; the
exceptions are `ATTACH`, `COPY`, `DETACH` and `VACUUM`, which
`sqli_with_strict_fallback()` accepts only as a statement directly after a `;`.
Other common English words that appear in the dialect references -- `WINDOW`,
`FILTER`, `GROUPS`, `WITHIN`, `LATERAL`, `RETURNING`, `PIVOT`, `UPSERT`,
`PROGRAM` -- were deliberately **not** added: adding them produced a false
positive on the sentence "please copy the program to the new window"
(`nTnkn`). `tests/regressions.rs` asserts the retained set leaves prose alone.

Bare Oracle package names (`UTL_HTTP`, `UTL_INADDR`, `DBMS_PIPE`,
`DBMS_LOCK`) were likewise **not** added. The table already carries them as
fully qualified names such as `UTL_INADDR.GET_HOST_ADDRESS`, and classifying
the bare package stops the lexer merging the dotted form, which *loses* a
detection the table already had.

The added rows live in `data/sqli_keywords_local.txt` and
`data/xss_tables_local.txt`, not in the upstream-generated
`data/sqli_keywords.txt` and `data/xss_tables.txt`. `build.rs` merges each
supplement into the matching upstream table at compile time, so
`cargo xtask tables-refresh --upstream <checkout>` can rewrite the upstream
files from a newer C revision without dropping the local rows. The
upstream-generated files therefore stay byte-identical to what the pinned
revision produces, and `source_sha256` in
`tests/parity/differential.json` and `sql`/`xss` in `data/tables.json` continue to
describe upstream alone; the supplements are pinned by `local` in
`data/tables.json` and verified by `cargo xtask tables-check`. The pinned Go
and C oracles still describe upstream, so the optional
`make parity-differential` gate reports these shapes as differences.

## Provenance

Compatibility is selected against the pinned Go main commit using
go1.27.4-X:nodwarf5/linux/amd64. The shipped tables were extracted from C
revision `1b9f5f077fc10754e7e4b6498cdaa8fbee53d707`, recorded in
`data/tables.json`. The checked-in differential workflow runs both the pinned
Go module and the C checkout at `1b9f5f077fc10754e7e4b6498cdaa8fbee53d707`,
recorded in `tests/parity/differential.json`, as CI oracles.
