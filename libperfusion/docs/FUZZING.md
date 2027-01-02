# Fuzzing

The workspace has ten libFuzzer targets across two isolated `fuzz/` packages:
three detector targets in `libperfusion/fuzz` and seven Coraza parser and SecLang
targets in `coraza/fuzz`.

`libperfusion/fuzz`:

- `raw_bytes` exercises full-input detection, SQL visitors, and HTML
  token contexts with arbitrary bytes.
- `sql_grammar` generates SQL keywords, quoting, comments, operators, and
  encoded fragments.
- `html_grammar` generates tags, attributes, URLs, comments, CDATA, and
  entities.

`coraza/fuzz`:

- `coraza_variable_list` exercises SecLang variable-list parsing with UTF-8
  text derived from arbitrary bytes; invalid sequences are replaced by U+FFFD.
- `seclang_operator` exercises explicit, implicit, and negated operator
  expressions. It only constructs `@rx` operators, so fuzz input cannot access
  files or datasets.
- `seclang_rule_compilation` exercises rule and configuration parsing. Its
  first byte selects `SecRuleEngine <value>` or `SecRule <value>` with a fixed
  operator and actions; the value is the rest of the input without whitespace
  or quotes, cut at 4,096 characters, so it cannot start another directive.
- `coraza_uri_parser` feeds each input as a raw request target to the URI
  parser, its first byte choosing the method and protocol.
- `coraza_json_body` feeds each input as a JSON request body.
- `coraza_multipart_body` feeds each input as a multipart request body. Its
  first byte selects one of four content types, including ones the parser must
  reject, and the bytes before the first newline are the boundary. The high bit
  of that byte runs the body under `SecRequestBodyLimitAction ProcessPartial`
  with a limit of 16, 40, 64 or 256 bytes.
- `coraza_xml_body` feeds each input as an XML request body, with no memory
  budget and under a small one, and again under
  `SecRequestBodyLimitAction ProcessPartial` with body limits of 16, 64 and 256
  bytes, which cut the input inside a token. It checks that `REQUEST_XML` holds
  no more values than the default argument limit; that a body no longer than a
  limit parses exactly as with no limit; that a cut body parses as its kept
  bytes do without a limit when those parse cleanly, or gives the same values
  when they are only an incomplete document; and that a cut body is not
  refused where those bytes fail only with `unexpected EOF`, but for the
  documented refusals (a CDATA section, UTF-8 of text or a value, and a cut
  reference when the text it ends, the reference as written included, holds a
  forbidden character or broken UTF-8). Such a refusal must repeat the message
  the unlimited WAF gives the kept bytes with a space for the last `&`.

The libperfusion detector targets check parser progress and token/span bounds.
Fuzz dependencies stay separate from the published library dependencies.

## Run a campaign

Install nightly Rust, `cargo-fuzz`, and the libFuzzer build prerequisites. The
CI workflow pins `nightly-2026-10-06`; use the same toolchain so a finding is
reproducible. From `libperfusion/`, run:

```sh
export RUSTUP_TOOLCHAIN=nightly-2026-10-06
cargo fuzz run raw_bytes -- \
  -seed=20261007 -max_total_time=60 -timeout=5 -max_len=262144
cargo fuzz run sql_grammar -- \
  -seed=20261007 -max_total_time=60 -timeout=5 -max_len=4096
cargo fuzz run html_grammar -- \
  -seed=20261007 -max_total_time=60 -timeout=5 -max_len=4096
```

From `coraza/`, run the seven Coraza targets with the same flags:

```sh
export RUSTUP_TOOLCHAIN=nightly-2026-10-06
cargo fuzz run coraza_variable_list -- \
  -seed=20261007 -max_total_time=60 -timeout=5 -max_len=4096
cargo fuzz run seclang_operator -- \
  -seed=20261007 -max_total_time=60 -timeout=5 -max_len=4096
cargo fuzz run seclang_rule_compilation -- \
  -seed=20261007 -max_total_time=60 -timeout=5 -max_len=4096
cargo fuzz run coraza_uri_parser -- \
  -seed=20261007 -max_total_time=60 -timeout=5 -max_len=65536
cargo fuzz run coraza_json_body -- \
  -seed=20261007 -max_total_time=60 -timeout=5 -max_len=65536
cargo fuzz run coraza_multipart_body -- \
  -seed=20261007 -max_total_time=60 -timeout=5 -max_len=65536
cargo fuzz run coraza_xml_body -- \
  -seed=20261007 -max_total_time=60 -timeout=5 -max_len=65536
```

Each target writes its evolving corpus under `fuzz/corpus/<target>/` and crash
artifacts under `fuzz/artifacts/<target>/`.

## Keep a finding as a regression

Promote a crash artifact into the byte fixture manifest. The ID defaults to a
stable digest; expected compatibility verdicts are optional:

```sh
python3 tools/fuzz/promote_crash.py \
  fuzz/artifacts/raw_bytes/CRASH --sqli 1 --xss 0
cargo test -p libperfusion --test fuzz_regressions
```

For a minimized Go/Rust token-stream mismatch, add the bytes to
`tests/oracle_differential.rs` with a stable case ID.
