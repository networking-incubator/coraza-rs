# libperfusion

A Rust port of [libinjection] for SQL injection and cross-site scripting
detection. It uses `std` for accelerated byte searches and does not allocate
while detecting.
Inputs are bytes: decode them the way the consuming application does before
checking them.

```rust
let fingerprint = libperfusion::sqli(b"1' OR '1'='1").unwrap();
assert_eq!(fingerprint.as_str(), "s&sos");
assert!(libperfusion::xss(b"<script>alert(1)</script>"));
```

## API

The detection helpers cover the common path. SQLi returns an optional
fingerprint and can report the matching dialect. XSS can report its matching
HTML context or check one caller-selected context. The `_with_limit` helpers
scan only the first `max_bytes` bytes; a miss says nothing about the omitted
suffix.

`SqlTokenizer` exposes bounded, read-only token values. `SqlState` can fold
tokens, return fingerprints for a selected quote and dialect (including for
benign input), classify fingerprints, and accept a custom `SqlLookup`.
`HtmlTokenizer` exposes HTML tokens for a caller-selected starting context.

Allocation avoidance is a development goal, not a public allocation-budget
promise.

## Compatibility and development

The default CI gate checks the corpus and generated inputs against the pinned
`libinjection-go` main commit. The exact reviewed differences are recorded in the
[mismatch ledger](tests/parity/mismatch-ledger.md). The vendored C-derived
tables retain their source revision in their headers and are checked with
`cargo xtask tables-check`.

`data/sqli_keywords.txt` and `data/xss_tables.txt` are generated from the
pinned C revision and are rewritten wholesale by `cargo xtask tables-refresh`.
Local fingerprint additions and XSS rows live in
`data/sqli_keywords_local.txt` and `data/xss_tables_local.txt`. Unlike
upstream, `sqli()` flags short numeric boolean expressions such as `1 or id`
and `1 or 2`, so numeric fields that legitimately carry such values need a
rule exclusion. When a starting context of `xss()` finds nothing but read a
`<%` as upstream's comment, that context is scanned once more with `<%` as
text, as current browsers read it. An end tag such as `</p >` or `</>` ends at
its own `>`; upstream then also reads the next tag as an end tag and can leave
its name unchecked. Optional
dialect identifiers live in `data/sqli_keywords_strict.txt` and are included
only when the `strict-sql-lookup` Cargo feature is enabled. Those identifiers
can improve function-call detection but can reclassify UNION column names, so
the default builtin lookup preserves upstream denylist coverage.
`sqli_with_strict_fallback()` uses the default lookup first and retries with
the dialect identifiers only after a miss that saw a strict-only identifier.
Of those identifiers, `ATTACH`, `COPY`, `DETACH` and `VACUUM` are ordinary
English words: they count (as a `Tsql` statement) only directly after a `;`,
in every pass, and never cause a retry on their own. An input that still
misses and holds `0x01` to `0x08` or `0x0E` to `0x1F`, control bytes SQL
Server is reported to read as blanks, is read the same two ways once more with
those bytes ending words, so `1<0x01>or<0x01>1=1` is caught; upstream reads it
as one word. If that misses and the input holds a backtick, it is read once
more with the bytes as blanks in backtick identifiers too, so
`` 1 or `if<0x01>exists`(1) `` is caught. It scans the input at most six times
(four without a backtick, twice without such a byte) and has no bounded
variant, so callers that need a work limit must pre-slice.
Coraza's `@detectSQLi` uses this function.

Run the usual checks from the repository root. The parity target needs Go
1.27.1 and `LIBINJECTION_DIR` set to the C revision pinned in
`tests/parity/differential.json`.

```sh
make lint
make test
make parity-differential
```

The Go oracle version is pinned in `xtask/tools/go.mod`. To bump it or the C
revision, and to refresh the corpus, manifest, and tables, follow the pin table
in [docs/ci.md](../docs/ci.md).

The optional upstream C corpus and table checks use `LIBINJECTION_DIR`:

```sh
LIBINJECTION_DIR=/path/to/libinjection cargo test -p libperfusion --test upstream -- --ignored
LIBINJECTION_DIR=/path/to/libinjection cargo test -p libperfusion --test tables -- --ignored
```

The `compare` and `scaling` benchmarks run on the retained implementation
without an upstream checkout. The `speed` benchmark also times the C library
and needs an upstream checkout and C compiler. The
[performance records](../docs/performance.md) keep dated measurements of
detector and Coraza engine changes.

See the [CI guide](../docs/ci.md) and [fuzzing guide](docs/FUZZING.md) for
workflow and local campaign details.

## License

BSD 3-Clause; see [LICENSE](LICENSE) and
[third-party notices](THIRD_PARTY_NOTICES.md).

[libinjection]: https://github.com/libinjection/libinjection
