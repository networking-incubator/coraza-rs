# libperfusion as the single detector for ModSecurity v3 and Coraza: viability and plan

Reviewed 2026-12-04. Workspace source is `main` @ `85dd60b`. ModSecurity is `v3/master` as read from GitHub on that date; it pins libinjection `v4.0.3` (`40946c5`). libperfusion pins libinjection C `1b9f5f0` and `libinjection-go` `v0.3.7`. Nothing in the repository was changed. Measurements came from a scratch probe outside the repository (section 5). Every name marked **proposed** does not exist in the code.

**Summary:** Replacing libinjection in ModSecurity v3 with libperfusion is viable. ModSecurity calls two functions through one adapter file, so the binding is a small C ABI crate and an opt-in build option. The open issues are not in the binding code: one ModSecurity regression test fails with the hardened verdicts and will keep failing by decision, the pinned C reference is two releases behind ModSecurity's, the connectors are unchecked, and upstream must accept an optional Rust dependency. I estimate 4.5 to 6 person-weeks before an upstream pull request.

**This covers:** decisions taken, what ModSecurity v3 needs, the binding design, verdict impact, measurements, risks, open questions, the plan, and the deferred Go binding.

## 1/9 — Decisions already taken

These were decided on 2026-12-04 and the rest of the document assumes them.

| Topic | Decision |
| --- | --- |
| `unsafe` code | Allowed only in a separate binding crate. `libperfusion` keeps `#![forbid(unsafe_code)]`. |
| First consumer | ModSecurity v3. ModSecurity v2 and Go Coraza come later. |
| Go binding | cgo is acceptable for Coraza, so no Wasm backend is planned. |
| Verdicts | Consumers get the hardened verdicts. No upstream-compatible profile will be built. |
| `&#330;` truncation | The deviation stays, so ModSecurity regression test `1125` fails by design (section 4). |
| Rust version | The core and binding crates declare `rust-version = "1.97"`, if nothing blocks it. |

## 2/9 — ModSecurity v3 needs two functions, in one file

The whole dependency passes through `src/operators/libinjection_adapter.cc`, so the change inside ModSecurity is small.

- **Calls:** `libinjection_sqli(input, len, fingerprint)` and `libinjection_xss(input, len)`. The tokenizer, the `libinjection_sqli_state` struct and the lookup callbacks are not used.
- **Result type:** `injection_result_t` with the values `0` (false), `1` (true) and `-1` (error), from `libinjection_error.h`.
- **Error handling:** `isMaliciousLibinjectionResult()` in `libinjection_utils.h` treats `-1` as a match. A failure on the Rust side can therefore map to a fail-closed block.
- **Capture:** on a SQLi match, the fingerprint goes to `TX.0`. On an XSS match or an error, the input goes to `TX.0`.

The build system compiles the library from a git submodule, in three places:

| File | What it does today |
| --- | --- |
| `configure.ac` (lines 65–83) | Fails if `others/libinjection/src/libinjection_html5.c` is missing; reads the version with `git describe` |
| `others/Makefile.am` and `src/Makefile.am` (line 342) | Build `libinjection.la` from three `.c` files and link it into `libmodsecurity` |
| `build/win32/CMakeLists.txt` (lines 29–47, 163) | Builds a static `libinjection` target and links it on Windows |

ModSecurity's CI builds on Linux x86-64, Linux i386, macOS and Windows (MSVC). libperfusion's CI builds only x86-64 Linux and `wasm32-wasip1`, so three of those targets are untested today.

## 3/9 — The binding design

The binding is one new workspace crate, **proposed** name `libperfusion-capi`, built as `staticlib` and `cdylib`.

**Proposed** header, `libperfusion.h`:

```c
#include <stddef.h>

#define LIBPERFUSION_FINGERPRINT_SIZE 8

/* 0 = benign, 1 = detected, -1 = internal error (treat as detected). */
int libperfusion_sqli(const char *input, size_t len,
                      char fingerprint[LIBPERFUSION_FINGERPRINT_SIZE]);
int libperfusion_xss(const char *input, size_t len);
const char *libperfusion_version(void);
```

Design rules, each with its reason:

- **Own symbol prefix.** The crate exports `libperfusion_*`, not `libinjection_*`, because two libraries exporting the same names clash when both load into one process. The three result values equal those of `injection_result_t`, so the adapter can cast.
- **Same detector as Coraza.** `libperfusion_sqli` calls `sqli_with_strict_fallback()` and `libperfusion_xss` calls `xss()`. These are the functions behind `@detectSQLi` and `@detectXSS` in `coraza/src/operators/detection.rs`, so both engines give the same verdict.
- **Fingerprint contract.** A fingerprint is at most five bytes plus a NUL, so it fits the 8-byte buffer ModSecurity already passes. On a miss the first byte is set to NUL, as libinjection does.
- **Hostile pointers.** `input == NULL` with `len == 0` is benign. `input == NULL` with `len > 0`, a NULL `fingerprint`, or `len > isize::MAX` returns `-1`.
- **No panic crosses the boundary.** A panic that escapes an `extern "C"` function aborts the process, and the release profile keeps `overflow-checks = true`. Each call is wrapped in `catch_unwind` and returns `-1`. Without this, one detector bug would crash an nginx or Apache worker.
- **Scoped `unsafe`.** The crate keeps `[lints] workspace = true` and puts `#[expect(unsafe_code, reason = "…")]` on the two exported functions only. `envoy-coraza/src/test_hostcalls.rs` already uses this pattern. `AGENTS.md` says "do not weaken those guards", so it needs one sentence that names this crate as the exception.
- **Handwritten header.** Three declarations do not justify a generator. A C test compiles against the header, so drift fails the build.

Inside ModSecurity, the **proposed** change is an opt-in `--with-libperfusion` configure option:

1. `configure.ac` finds the library with pkg-config and defines `WITH_LIBPERFUSION`.
2. `others/Makefile.am`, `src/Makefile.am` and the Windows `CMakeLists.txt` link it in place of `libinjection.la`.
3. `libinjection_adapter.cc` calls `libperfusion_sqli` and `libperfusion_xss` under `#ifdef WITH_LIBPERFUSION`.

The default build is unchanged, which keeps the patch acceptable as an option. The connectors (nginx, Apache) link `libmodsecurity` and should need no change. I did not check them, so this is an open question (section 7).

**Recap:** one crate, three exported functions, about five files touched in ModSecurity.

## 4/9 — Verdict impact on ModSecurity

ModSecurity users will see changed detections, because the hardened verdicts differ from the C library by design. The differences are recorded in `libperfusion/tests/parity/mismatch-ledger.md`.

| Sample set | libinjection C `1b9f5f0` | libperfusion |
| --- | --- | --- |
| 869 parity cases | reference | 3 SQLi and 20 XSS reviewed differences |
| `sqli-*.txt` (85,802 attacks) | 85,785 flagged | 85,785 flagged |
| `false_positives.txt` (423 benign) | 21 flagged | 32 flagged |
| `xss*.txt` (81,420 attacks) | 81,400 flagged | 81,395 flagged |

- **More detections:** `admin'#`, `admin'-- `, short numeric booleans such as `1 or 2`, stacked statements such as `1;WAITFOR DELAY '0:0:5'`, and the `MATH` tag.
- **More false positives:** eleven extra benign samples, for example `10 OR LESS` and `"#2 MOM"`. Rule 942100 is critical, so each one is a block at paranoia level 1.
- **Fewer XSS detections:** five upstream samples that C flags are allowed. They contain prefixed XML or SVG elements, and `libinjection-go` allows them too.

I ran the 42 inputs of ModSecurity's own operator tests through libperfusion. The tests are `test/test-cases/regression/operator-detectsqli.json`, `operator-detectxss.json`, `test/test-cases/unit/operator-libinjection-error.json` and the two files in `secrules-language-tests/operators/`.

- **41 of 42 agree**, including the `f(f(f` fingerprint and all thirteen TAB and CR scheme cases from the recent upstream security fix.
- **One fails:** regression test `1125`, "numeric entity above 255 is not truncated". The input is `<a href="&#330;avascript:alert(1)">x</a>` and ModSecurity expects no match. libperfusion keeps the C-style truncation on purpose and reports XSS. The ledger itself calls this a false positive, because a browser does not read `&#330;` as `J`.

The deviation stays by decision: a false positive is preferred to a false negative. As a result, a ModSecurity build with `--with-libperfusion` cannot pass its regression suite unchanged. The opt-in patch must make the expectation of test `1125` depend on the detector (403 with libperfusion, 200 with libinjection), and the upstream pull request must state this difference openly.

The pinned C reference is also behind. libperfusion pins `1b9f5f0`; ModSecurity pins `v4.0.3`. The gap is two fix commits that change `libinjection_xss.c` (57 lines added) and one line of `libinjection_sqli.c`. The reference must be bumped before the binding is compared with what ModSecurity ships.

## 5/9 — Measurements

libperfusion is faster than both libraries it would replace, and the binding adds little.

Against C, earlier benchmark runs recorded port/C time ratios of 0.54–0.59 for SQLi and 0.29–0.39 for XSS; `cargo bench -p libperfusion --bench speed` repeats the comparison. Those runs used older C revisions (`d88a8f8`, `533a165`). The binding itself is a direct call, so its cost should be a pointer check and the `catch_unwind` frame. That cost has not been measured.

Against Go, I ran the payload sets of `libinjection-go`'s `bench_crs_test.go` on both implementations, pinned to one CPU of an AMD Ryzen 7 PRO 7840HS.

| Workload | `libinjection-go` v0.3.7 | libperfusion | libperfusion + cgo (predicted) |
| --- | ---: | ---: | ---: |
| SQLi, 31 payloads | about 500 ns/input | about 235 ns/input | about 255 ns/input |
| XSS, 28 payloads | about 270 ns/input | about 56 ns/input | about 77 ns/input |

- A no-op cgo call with the binding's signature costs 20.5 ns on Go 1.27.4.
- The Go port allocates on every call (1 to 19 allocations per input). libperfusion does not allocate.
- This is a rough probe. The Go figure is a mean, the Rust figure is the best of seven runs, CPU frequency was not locked, and verdicts were not compared on these payloads.

The probe was a scratch program outside the repository and is not committed.

## 6/9 — Risks, ranked

1. **Upstream acceptance.** OWASP ModSecurity must accept an optional Rust dependency and different verdicts. This cannot be scheduled. Until then the patch lives in a fork.
2. **Test `1125` fails by design.** The truncation deviation stays, so the ModSecurity patch carries a detector-dependent expectation for that test. This is a visible behavior difference in the first upstream review and may be contested there.
3. **Declared Rust version.** The workspace declares `rust-version = "1.99"`, and the probe failed to build with rustc 1.98.1 for that reason alone. With `--ignore-rust-version`, `cargo check -p libperfusion --lib --tests` passes on 1.97.1, and the library alone passes on 1.89, 1.90, 1.96.1 and 1.98. The floor is therefore policy, not a language need. The decided target is 1.97 for the core and binding crates, with a CI job that enforces it. Distributions that ship an older compiler cannot build the library from source at that floor.
4. **Untested targets.** i386, macOS and Windows are in ModSecurity's CI and not in this repository's. Distributions also build on big-endian targets.
5. **Linking details.** A Rust static library carries the standard library. The pkg-config file must list its native dependencies, and `libmodsecurity.so` should hide the Rust symbols so a second Rust library in the same process cannot collide. I have not tested this.
6. **Loss of the oracles.** Two independent implementations gate libperfusion today. Once it is the source of truth, they stop evolving and only serve as regression checks.

## 7/9 — Open questions

None of these is answered yet. Each one names the phase that must answer it.

| Question | Why it matters | Answered in |
| --- | --- | --- |
| Do the nginx connector (`ModSecurity-nginx`) and the Apache connector (`ModSecurity-apache`) build and run unchanged against a `libmodsecurity` that links libperfusion? | They link `libmodsecurity`, so they should not see the detector, but I did not read or build either one. A static `libmodsecurity.a` would push the Rust library and its native dependencies onto their link line. | Phase 3 |
| Do other embedders behave the same? Examples are the Python binding (`bindings/python` submodule) and any product that links `libmodsecurity` statically. | The same link-line concern applies, and I did not list or check them. | Phase 3 |
| Can `libmodsecurity.so` hide the Rust standard library symbols, on Linux, macOS and Windows? | A second Rust static library in the same process could collide with them. | Phase 2 |
| What does the `catch_unwind` boundary cost per call? | Section 5 assumes it is negligible and has no measurement. | Phase 1 |
| Is libperfusion correct on i386, macOS, Windows MSVC and big-endian targets? | ModSecurity's CI covers the first three; this repository's CI covers none of them. | Phase 2 |
| Does anything in the dependency graph block `rust-version = "1.97"`? | Only `cargo check` on 1.97.1 was run; the tests, benches and `memchr` floor were not exercised under that toolchain. | Phase 0 |
| How should ModSecurity express a detector-dependent expectation for test `1125`? | Its test format has a `libinjection_override` field but no per-detector expectation that I know of. | Phase 3 |
| Will OWASP ModSecurity accept an optional Rust dependency and the changed verdicts? | Without it the patch lives in a fork. | After phase 3 |

## 8/9 — Plan

| Phase | Work | Estimate |
| --- | --- | --- |
| 0 | Bump the C reference to `v4.0.3` and review the ledger; record the test `1125` consequence in the ledger; set `rust-version = "1.97"` on the two crates with a CI job; amend `AGENTS.md` for the `unsafe` exception | 3–4 days |
| 1 | `libperfusion-capi`: shim, header, C test, differential test, fuzz target, performance gate | 1.5–2 weeks |
| 2 | Packaging and targets: pkg-config file, native link flags, symbol visibility, CI for i686, aarch64, macOS and Windows MSVC | 1 week |
| 3 | ModSecurity v3 opt-in patch (autotools and CMake), including the detector-dependent expectation for test `1125`; run its unit and regression suites and the CRS tests; build and smoke-test the nginx and Apache connectors | 1–2 weeks, plus upstream review |

Phase 1 can reuse existing code, which keeps it small:

- `libperfusion/tests/c_oracle_driver.c` and `libperfusion/benches/speed.c` call only `libinjection_sqli` and `libinjection_xss`. Compiled against the binding, the same driver gives a full-corpus differential test: the C ABI result must equal the Rust API result on every input.
- The same `speed` benchmark, linked to the binding, measures the boundary cost that section 5 leaves open.
- The fuzz target feeds arbitrary bytes and lengths through the exported functions and asserts they agree with the safe API.

Required checks per `AGENTS.md`: `make lint`, `make test`, `make parity-differential`, a focused fuzz campaign, and the paired performance gate.

## 9/9 — Deferred: Go Coraza and ModSecurity v2

Both reuse the phase 1 artifact, so neither needs new Rust code.

- **Go Coraza.** A Go module with the `libinjection-go` API (`IsSQLi(string) (bool, string)`, `IsXSS(string) bool`) links the static library through cgo. It registers with `plugins.RegisterOperator`, as `coraza-wasilibs` does, so Coraza's core needs no change. The cost is a release pipeline for prebuilt libraries per target (glibc, musl, macOS, Windows). Estimate: 2–3 weeks.
- **Not covered by cgo:** TinyGo and proxy-wasm builds of Go Coraza. `envoy-coraza` in this repository serves that deployment.
- **ModSecurity v2.** `apache2/re_operators.c` makes the same two calls and treats `-1` the same way, so the patch is the v3 patch on a different build system.
- **Out of scope.** The public `libinjection_sqli_state` struct ABI. No target consumer uses it, and emulating it needs much more `unsafe` code.

## Next steps

1. Start phase 0 with the C reference bump to `v4.0.3`. If the refreshed tables or parity results change, then review the ledger before anything else.
2. Set `rust-version = "1.97"` on `libperfusion` and run its full test suite under 1.97. If a dependency or test blocks it, then report the blocker and the lowest version that works.
3. Add the `unsafe` exception sentence to `AGENTS.md` in the same pull request that adds the binding crate.
4. After phase 0, the binding crate is one pull request with disjoint files, so it can run in parallel with the cross-target CI work.
5. Before the upstream pull request, close the connector questions of section 7 with a real nginx and a real Apache build.

## Sources

- ModSecurity `v3/master`: `src/operators/libinjection_adapter.cc`, `detect_sqli.cc`, `detect_xss.cc`, `libinjection_utils.h`, `configure.ac`, `others/Makefile.am`, `src/Makefile.am`, `build/win32/CMakeLists.txt`, `.github/workflows/ci_new.yml`
- ModSecurity `v2/master`: `apache2/re_operators.c`
- libinjection C checkout at `1b9f5f0` and `40946c5`; `libinjection-go` v0.3.7
- [`coraza-wasilibs`](https://github.com/corazawaf/coraza-wasilibs), for the operator registration pattern
- This repository: `libperfusion/tests/parity/mismatch-ledger.md`, `Cargo.toml`, `AGENTS.md`
