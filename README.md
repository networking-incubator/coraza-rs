# coraza-rs

`coraza-rs` is a Rust workspace containing a pure-Rust, libinjection-compatible
detector for SQL injection (SQLi) and cross-site scripting (XSS), plus an
optional Envoy Proxy-Wasm adapter. The detector tokenizes input bytes and
matches known patterns; it does not use regular expressions or allocate while
detecting.

## Workspace

| Path | Purpose |
| --- | --- |
| `coraza/` | Separate Rust Coraza implementation with SecLang rule compilation, request and response phases, transaction storage, operators, transformations, custom host extension seams, and audit logging. Optional features gate host operators, schema validation, HTTPS audit, and FIPS hash behavior; multiphase evaluation is selected per WAF at runtime. Request bodies support RAW, URLENCODED, JSON, XML, and multipart processing; response bodies support raw storage and JSON arguments. The `exec`, `initcol`, and `expirevar` effects remain unimplemented. |
| `ftw-runner/` | Optional Go FTW integration harness for the Coraza crate. |
| `libperfusion/` | Reusable SQLi/XSS library, parser APIs, tests, reference corpora, and benchmarks. |
| `envoy-libperfusion/` | Envoy Proxy-Wasm HTTP filter backed by `libperfusion`; this adapter is not published as a crate. |
| [`envoy-coraza/`](envoy-coraza/README.md) | Envoy Proxy-Wasm HTTP filter backed by the `coraza` crate. Every build embeds Go Coraza's recommended fail-closed baseline as `@recommended-conf`; an optional build also embeds a pinned OWASP CRS release. |
| `examples/envoy-libperfusion/` | Local Envoy and Istio examples for the filter. |
| `examples/envoy-coraza/` | Standalone Envoy lifecycle harness for the Coraza filter, including an embedded-CRS run. |
| `e2e/` | Runs the upstream Coraza e2e suite against the `envoy-coraza` filter in Envoy and httpbin through `docker compose`; run it with `make coraza-e2e`. |
| `xtask/` | Internal commands for checking and refreshing pinned corpora and generated tables. |
| `docs/` | CI, performance, and design documentation. |
| `.github/workflows/` | Build, test, parity, fuzz, coverage, and supply-chain workflows. |

The Rust crate is a separate implementation based on Coraza, created by Juan
Pablo Tosso and the OWASP Coraza contributors. It is not the upstream Go
project. See the
[Coraza import history](docs/coraza-import-history.md) for provenance.

## Use the library

Add `libperfusion` from this repository to an application. For example, a
consumer can use a Git dependency:

```toml
[dependencies]
libperfusion = { git = "https://github.com/networking-incubator/coraza-rs", package = "libperfusion" }
```

When developing in a workspace that has this checkout, use a path dependency
instead:

```toml
[dependencies]
libperfusion = { path = "../coraza-rs/libperfusion" }
```

The workspace requires Rust 1.99 or newer (`rust-version` in the root
`Cargo.toml`). Commit the application lockfile so it retains the resolved Git
revision for reproducible builds.

Basic detection uses byte slices:

```rust
if let Some(fingerprint) = libperfusion::sqli(b"1' OR '1'='1") {
    println!("SQLi fingerprint: {fingerprint}");
}

assert!(libperfusion::xss(b"<script>alert(1)</script>"));
```

The consuming application should decode input the same way its own parser
does before passing bytes to the detector. Detection is heuristic: use the
result as a security signal, not as a replacement for parameterized SQL,
contextual output encoding, or application-specific policy.

## Library API

The [library README](libperfusion/README.md) describes the detection
functions, the tokenizer and parser types, and the strict-fallback contract.
Generate complete local API documentation with:

```sh
cargo doc -p libperfusion --no-deps --open
```

## Development

From the repository root, run the standard checks:

```sh
make lint
make test
```

`make` with no target also runs `make lint-extra`, which calls four binaries
this repository does not install: `typos`, `taplo`, `actionlint` and
`shellcheck`. The usual set is:

```sh
cargo install typos-cli --locked --version 1.42.1
cargo install taplo-cli --locked --version 0.10.0
go install github.com/rhysd/actionlint/cmd/actionlint@v1.7.10
# shellcheck comes from the distribution package, for example:
sudo dnf install ShellCheck
```

`make audit` and `make coverage-check`, which the no-target run also reaches,
need four cargo subcommands that are likewise not part of the workspace:

```sh
cargo install cargo-audit --locked --version 0.22.2
cargo install cargo-deny --locked --version 0.20.2
cargo install cargo-llvm-cov --locked --version 0.9.1
cargo install cargo-nextest --locked --version 0.9.145
```

Those versions match CI; see [Lint tool trust](docs/ci.md#lint-tool-trust) for
how the `meta-lint` job pins and verifies the downloaded binaries, and how the
cargo subcommands are pinned.

`make parity-differential` additionally compares against the pinned C and Go
references. It needs the C checkout selected by
`libperfusion/tests/parity/differential.json` and the pinned Go toolchain. See the
[CI guide](docs/ci.md) for all checks and prerequisites, the
[performance records](docs/performance.md) for dated benchmark results,
and the [fuzzing guide](libperfusion/docs/FUZZING.md) for local fuzzing.
The [Envoy Wasm coverage contract](examples/envoy-libperfusion/README.md#coverage-and-limits)
records adapter limitations and supported inspection paths.

The [library README](libperfusion/README.md) has crate-specific compatibility,
corpus, and development details. The
[Envoy example guide](examples/envoy-libperfusion/README.md) explains how to
build and run the optional filter.

The [Coraza crate guide](coraza/README.md) describes SecLang processing and
audit logging. Its [extension-seam index](coraza/README.md#extension-seams)
lists the host hooks, including the
[custom actions](coraza/README.md#custom-actions) contract and the reserved
action names.

The [FTW runner guide](ftw-runner/README.md) explains how to build the Coraza
test server and run go-ftw tests against a CRS checkout.
