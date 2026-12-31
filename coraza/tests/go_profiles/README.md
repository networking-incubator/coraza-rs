# Go engine profile fixture

`profiles.json` is a generated, read-only snapshot of the test profiles registered by
Go Coraza's `testing/engine` package. It exists so the Rust replay harness in
`coraza/tests/go_profiles_replay.rs` can run the same scenarios against this crate
without a Go toolchain at test time.

Do not edit `profiles.json` by hand. `data/` is a byte-for-byte copy of the upstream
fixtures that some profiles load through file-backed operators.

## Origin and attribution

- Source: `github.com/corazawaf/coraza/v3`, module version
  `v3.8.2-0.20261114225743-1cfa4f955a19` (Go `main`),
  commit `1cfa4f955a19f86c687d93c0e7c3a9c97a71e547`, package `testing/engine`
  (profiles are registered through `profile.RegisterProfile` from `init` functions;
  upstream has no JSON/YAML loader or exporter).
- The profiles and `testdata/*.dat` fixtures are Copyright 2022 Juan Pablo Tosso and
  the OWASP Coraza contributors, licensed under the Apache License 2.0
  (`SPDX-License-Identifier: Apache-2.0`). See the upstream `LICENSE`.
- The exporter and this fixture keep that attribution and license; the JSON is a
  derived work of those test fixtures, not of this repository's engine.

## Regenerating

`cargo xtask go-fixtures-refresh` re-vendors `data/` and regenerates the default
`profiles.json` and tagged `profiles-multiphase.json` from the module version
pinned in `exporter/go.mod`. To bump the fixture, update that `require` version,
run the command, and review the diff, including both replay inventories in
`../go_profiles_replay.rs`. `cargo xtask go-fixtures-check` compares the checked-in
data files with the pinned module and verifies both profile inventories; add
`--provenance` to re-export both documents and byte-compare them (it needs the
higher of both modules' Go requirements, currently Go 1.27.4 for multipart), and `--require-go` to fail instead of skipping
when the Go toolchain is unavailable.

The exporter is a standalone Go module pinned to the source version (no `replace`
directive), so the JSON can also be regenerated on its own:

```sh
cd coraza/tests/go_profiles/exporter
GOWORK=off GOTOOLCHAIN=local go run . -o ../profiles.json
GOWORK=off GOTOOLCHAIN=local go run -tags coraza.rule.multiphase_evaluation . -o ../profiles-multiphase.json
```

Upstream gates a second set of profiles behind the
`coraza.rule.multiphase_evaluation` build tag. They are checked in as
`profiles-multiphase.json` and emitted by the same exporter command above.

`source.build_tags` records which set each file holds (`default` and
`coraza.rule.multiphase_evaluation`, respectively).

The exporter refuses to emit a stage that uses `input.version`, `input.port`,
`input.stop_magic`, `input.raw_request` or `input.encoded_request`: the Rust
replay would ignore them, so the export panics instead of silently dropping a
Go expectation. `output.no_log_contains` is exported and asserted as the
inverse of `log_contains`.

## Build profiles and inventories

The default build and the `coraza.rule.multiphase_evaluation` build register
different sets of profiles, so `profiles.json` and `profiles-multiphase.json`
are replayed by separate tests. The `FIXTURE_*` constants in
`../go_profiles_replay.rs` record the profile, test and stage counts of each
file, and `cargo xtask go-fixtures-check` verifies the same inventories.

## Shape

```jsonc
{
  "source": { "module", "version", "commit", "build_tags", "exporter" },
  "profiles": [
    {
      "name", "author", "description",
      "rules": "<SecLang text>",
      "tests": [
        {
          "title", "description",
          "stages": [
            {
              "input":  { "uri", "method", "headers", "data", "dest_addr" },
              "output": {
                "headers", "data",
                "triggered_rules", "non_triggered_rules", "log_contains",
                "no_log_contains",
                "interruption": { "rule_id", "action", "status", "data" }
              }
            }
          ]
        }
      ]
    }
  ]
}
```

Empty or absent fields are omitted. `data` is the request body under `input` and the
response body under `output`, flattened the same way the Go runner's `bodyToString`
does. `output.headers` replaces the runner's default `Content-Type: text/html` rather
than adding to it.

## Running the replay

```sh
cargo test -p coraza --test go_profiles_replay -- --nocapture
```

The replay runs both build profiles by default. Each of the two tests asserts
the profile, test and stage counts of its fixture (the `FIXTURE_*` constants in
`../go_profiles_replay.rs`). Each profile must compile, and every stage
compares rule IDs, interruption details, and log text. The replay closes the quote
that `multipart_error.yaml` leaves open in its last rule: Go only warns about it, and
this crate refuses the rule. `chains_ignore_compilation_errors.yaml` uses
`SecIgnoreRuleCompilationErrors`, which is not a directive of this crate: the replay
checks that the profile is refused, then drops that line and loads the rest with
`Parser::skip_failed_directives` (`REFUSED_PROFILES`). `transformations.yaml` uses
`t:md5`, which is not a transformation of this crate: the replay checks that the
profile is refused, then runs it with `t:sha1`, rule 777 expecting the SHA-1
digest and rule 778 its length (`MD5_AS_SHA1`). `direcenvstives.yaml` and
`variables.yaml` use `setenv`, which is not an action of this crate: the replay checks
that each profile is refused, then runs it with `setvar:tx.env_`, `TX:env_` and
`%{tx.env_` in place of `setenv:`, `ENV:` and `%{env.` (`SETENV_PROFILES`).
