# Performance records

Dated records of benchmark runs: the libperfusion HTML scanner follow-up and the
measurements taken for Coraza engine work (debug logging, transformation and
action dispatch, map insertion order, the Go-versus-Rust coordinator baseline
and the Batch D comparison). Each is a snapshot from the date in its heading,
not a current number. New runs follow the
[performance gate](../AGENTS.md#performance-gate).

## Native HTML scanner follow-up (2026-10-15)

The long attribute-name scan now keeps the scalar path for spans up to 128
bytes and uses memchr on the tail of longer spans. This targets the confirmed
native scalar-loop cliff without changing SQL's shared delimiter search. In
three paired runs across five code layouts, 4 KiB plain XSS misses measured
0.270× the same-source control median (about 3.7× faster); 16 KiB measured
0.210×. The 64-byte plain XSS miss median was 1.026×, with each run median
below 1.05×. Across all 130 cases, the median of each case's three run-level
medians stayed at or below 1.05. Run 1 alone had nine run-level medians above
1.05 (seven SQL plain misses and two 64-byte XSS misses); runs 2 and 3 had none.

These ratios compare the candidate with a same-source control and expose the
remaining layout spread; they are not absolute latency values or measurements
inside Envoy/WASM. The per-case results and raw samples are not kept in the
repository.

## Coraza debug logging, disabled path (2026-10-27)

The debug logger is compiled in and enabled per configuration. Each emission
point calls a single predicate that compares the effective numeric level first
and only calls the logger's `enabled()` when the number passes. With the
default configuration (`SecDebugLog` unset, `SecDebugLogLevel` 0) the compare
fails, so neither the sink nor the logger is touched. A nonzero
`SecDebugLogLevel` with no configured sink still calls the no-op logger's
`enabled()` for each event. The cost carried unconditionally is the compare,
the transaction-level override lookup, and the logger reference held by each
transaction (two pointers).

**Performance gate: incomplete for this change.** Three campaigns against the
six `make coraza-bench` workloads with logging off did not resolve the effect.
The first recorded a dirty candidate identity and is void. The second, pinned
to one CPU, reported four workloads overlapping baseline and two (GET attack,
form benign) about 1.3-1.4% above it. The third, five alternating pairs on the
same host, produced per-pair ratios from 0.47 to 2.41 as background load rose
from 2.7 to 5.7 on a 16-core developer machine, so it carries no information
about a 1% effect.

The prerequisite for closing this gate is an isolated machine: rerun the paired
comparison there with exact revision identities and record per-workload medians
and ranges. Until then no regression and no absence of regression is claimed.
If such a run shows the effect matters, remove the per-transaction logger
reference (resolve it through the shared configuration instead) so the disabled
path keeps only the numeric compare.

## Coraza transformation dispatch (2026-10-27)

The custom-transformation seam stores each chain entry as a built-in function
pointer or a host-supplied implementation behind a shared pointer. Built-in-only
chains therefore pay one enum-tag branch per entry, while the call itself still
goes through the built-in function pointer.

A paired release measurement of a five-entry built-in chain
(`urlDecode`, `lowercase`, `removeNulls`, `compressWhitespace`, `trim`, single
match, 1,000,000 applies per side, seven samples per run, three alternating
runs pinned to one CPU) reported baseline medians of 415.3, 415.9 and 417.3
ns/op against candidate medians of 416.5, 420.5 and 420.7 ns/op. The candidate
median is 1.11% higher with overlapping ranges, and the pinned CPU carried
background activity, so the workload measures whole-chain cost and cannot
isolate dispatch overhead.

That roughly 1% median difference is accepted for this seam rather than adding
a second built-in-only code path. Upgrade only if a real workload shows it
matters: split the chain into a built-in slice and a custom slice, so the
built-in path drops the tag entirely.

## Coraza custom-action dispatch (2026-10-27)

The custom-action implementation adds an implementation-enum check to built-in
action evaluation and grows each compiled action. A focused release test
precompiled a rule matching `ARGS:q` against `hit`, then called `Rule::evaluate`
one million times per sample with `setvar`, `skip`, and `setenv` runtime actions
and `log,capture` metadata actions. The rule ID was cleared in the harness to
avoid accumulating match records. It compares whole matched-rule evaluation,
not the dispatch branch in isolation.

Seven alternating pairs ran pinned to logical CPU 3 against clean worktrees at
`2b4ef751` (base) and `c0888bc1` (candidate plus this lane's code changes),
five samples per side per pair, Rust 1.99.1, AMD Ryzen 7 PRO 7840HS, CPU
frequency not locked. The measured process CPU was 99% in every sample.

| Base median (ns/evaluation) | Candidate median (ns/evaluation) | Candidate/base |
| ---: | ---: | ---: |
| 904.2 | 916.8 | +1.4% |
| 929.3 | 892.4 | -4.0% |
| 920.3 | 898.5 | -2.4% |
| 920.3 | 915.0 | -0.6% |
| 904.0 | 897.4 | -0.7% |
| 932.7 | 910.7 | -2.4% |
| 950.3 | 1,045.0 | +10.0% |

The median of the per-pair ratios is 0.9927, i.e. the candidate was 0.7% faster
at the median, and the same-tree spread within a pair had a median range of
about 8% (81.3 ns/evaluation base, 71.2 candidate). A single noisy pairing
(+10.0%) shows how easily this host produces spurious differences; an earlier
three-sample run reported +40%, which did not reproduce here.

This workload carries matching and transaction work, so it cannot isolate
dispatch cost, and this host cannot resolve effects around 1% (the same
limitation recorded in the
[debug-logging measurement](#coraza-debug-logging-disabled-path-2026-10-27)).
No regression is claimed and none is established; the change is accepted
without a built-in-only fast path. If an isolated or production profile later
shows material dispatch cost, split built-in actions from custom actions so
built-in evaluation avoids both the enum branch and the larger custom-action
representation. The raw per-pair samples were not retained; the per-pair
medians above are the record of that run.

CPU-3-pinned release pairs measured one million `CompiledAction::evaluate`
calls per sample (`ctl:requestBodyAccess=On`): the base was 6.8 ns/eval
(6.5–7.4), and the candidate (custom body processors plus that review fix) 6.2
(6.1–6.5).
Alternating base/candidate pairs were 6.8/6.1, 7.4/6.2, and 6.5/6.5 ns/eval.
Rust 1.99.1 ran on the AMD Ryzen 7 PRO 7840HS under Linux 7.2.12 with CPU
frequency unlocked. The 0.91 candidate/base median ratio is within the base's
same-tree spread; body-processor dispatch shares the single-match cost measured
for custom actions.

## Coraza Go-versus-Rust coordinator baseline (2026-10-30)

First recorded run through the `benchmarks/coraza` coordinator ([#101](https://github.com/networking-incubator/coraza-rs/issues/101)): identity gate, correctness parity, then paired alternating timing repetitions. This section is the retained summary record; the raw `run.json` and per-round logs are not committed (see `BENCH_OUT/bench-<id>/` locally).

### Identity

- Repository revision `fa24e79d1ca46e0a4b0bede7ca24216d7b2bd166` (tracked files unmodified, `dirty: false`), including the argument-limit fix (#134).
- Go engine: **upstream profile**, `github.com/corazawaf/coraza/v3 v3.8.1` resolved from the module cache (no local checkout, no replace).
- Workload `coraza-common-subset-v1`, 6 cases, manifest SHA-256 `b899cf424c2aa81b3291b807d578b65114a98fc84bd600fb26f78c72fd1094a3`.
- Tools: `rustc 1.99.1 (58cf8f9c3 2026-10-13)`, `cargo 1.99.1 (5f94df478 2026-08-27)`, `go version go1.27.3-X:nodwarf5 linux/amd64`.
- Host: AMD Ryzen 7 PRO 7840HS (8 cores / 16 threads), laptop, CPU governor not forced. Both timing drivers were pinned to one core.

### Commands (reproducible)

```sh
RUN_BIN=/path/to/this/run        # writable directory for this run's prebuilt drivers
mkdir -p "$RUN_BIN" && export RUN_BIN
unset GOFLAGS                    # an inherited -modfile would select the local Go profile

make coraza-parity CORAZA_GO_PROFILE=upstream

cargo build --locked --release -p coraza --bench coraza_workload --message-format=json \
  >"$RUN_BIN/rust-build.json"
RUST_DRIVER="$(jq -r 'select(.reason=="compiler-artifact" and .executable!=null and .target.name=="coraza_workload") | .executable' \
  "$RUN_BIN/rust-build.json" | head -n 1)"
(cd benchmarks/coraza/go && GOWORK=off GOTOOLCHAIN=local GOFLAGS= \
  go build -o "$RUN_BIN/coraza-go-driver" ./cmd/bench)

make coraza-bench CORAZA_GO_PROFILE=upstream \
  CORAZA_RUST_DRIVER_CMD="taskset -c 3 $RUST_DRIVER" \
  CORAZA_GO_DRIVER_CMD="taskset -c 3 $RUN_BIN/coraza-go-driver"
```

The drivers are prebuilt with the coordinator's default build commands and pinned with `taskset` through the documented `CORAZA_*_DRIVER_CMD` overrides; the coordinator records the exact commands it ran in `run.json`. `CORAZA_GO_PROFILE=upstream` makes the identity gate require the published module — the recorded run used the default `auto`, which resolved to upstream — and clearing `GOFLAGS` prevents an inherited `-modfile` from silently selecting the local profile. Resolving the Rust driver path needs `jq`. Defaults otherwise: 3 repetitions, 1000 iterations.

### Correctness

The parity gate passed all 6 cases before any timing (a ratio is published only for cases that passed).

### Timing

Per-transaction medians over 3,000 samples per engine (3 repetitions × 1000 iterations, alternating engine order, both pinned to one core). `ratio` is the Rust median divided by the Go median; below 1 means Rust was faster.

| case | Rust median (ns) | Go median (ns) | ratio | Rust min–max (ns) | Go min–max (ns) |
|---|---:|---:|---:|---|---|
| get-benign | 5,199 | 5,866 | 0.886 | 4,880–86,072 | 4,108–467,399 |
| get-attack | 5,641 | 7,213 | 0.782 | 5,290–15,599 | 5,350–273,384 |
| form-benign | 5,411 | 7,414 | 0.730 | 5,060–51,386 | 5,300–225,995 |
| form-attack | 6,001 | 9,087 | 0.660 | 5,571–27,121 | 6,452–300,175 |
| json-benign | 6,693 | 7,785 | 0.860 | 6,282–21,290 | 5,661–150,834 |
| json-attack | 7,113 | 9,397.5 | 0.757 | 6,712–17,653 | 6,763–124,685 |

Rust is faster on every case (ratio 0.660–0.886). The Rust maximum is also lower on every case (for example `get-benign`: 86,072 ns against 467,399 ns). The recorded maxima do not establish the cause of the Go tail; it may include garbage-collection pauses, which the medians do not reflect.

### Memory

- Driver peak RSS over the same workload (1000 iterations, pinned, `/usr/bin/time %M`): **Rust 6,056 KB against Go 19,608 KB** (about 3.2× less resident memory).
- Per-transaction heap allocations under CRS v4.30.0 PL1 (supplementary, external instrumentation — a counting global allocator for Rust and `runtime.MemStats` for Go, because the in-repo allocation seam on the collection types does not exist yet; that seam remains deferred as #101 allowed):

| request family | Rust allocs | Rust bytes | Go allocs | Go bytes |
|---|---:|---:|---:|---:|
| benign GET | 8,469 | 522,302 | 2,860 | 186,200 |
| GET, 50 arguments | 81,244 | 3,817,750 | 5,525 | 3,282,416 |
| urlencoded POST, 30 fields | 51,494 | 2,261,439 | 5,975 | 955,336 |
| JSON POST | 43,990 | 2,284,605 | 4,891 | 746,104 |

Rust allocates more often per transaction (about 3–15×) yet is faster on every measured latency and throughput workload; the allocation counts do not gate performance here. Context and further measurements: [#123](https://github.com/networking-incubator/coraza-rs/issues/123).

### Qualifications

- The workload is the 6-case common subset with small policies, not CRS; the supplementary allocation numbers above are the CRS-context measurements. The audit's wider CRS PL1/PL4 latency, throughput and scaling measurements used a separate external harness and are recorded in [#123](https://github.com/networking-incubator/coraza-rs/issues/123); they agree in direction with this run.
- Laptop host with frequency scaling; medians over 3,000 pinned samples per engine, but treat small percentage differences as noise.
- The libperfusion `speed`/`compare`/`scaling` benches are a separate gate for detector changes and are tracked in [#137](https://github.com/networking-incubator/coraza-rs/issues/137).

On this workload and host, coraza-rs at `fa24e79` is faster than Go Coraza v3.8.1 on every case and uses less resident memory. That is the extent of the claim this record supports.

## Map insertion-order change (2026-10-30)

Before/after gate for the `Map` collection switching from `HashMap` to `IndexMap` storage so iteration follows insertion order ([#136](https://github.com/networking-incubator/coraza-rs/issues/136); keyless variable selections had hash-random order, which could flip verdicts for identical requests). The libperfusion `speed`/`compare`/`scaling` benches do not exercise `coraza`'s collections, so the applicable gate is the coordinator protocol above.

### Identity

- Base: `d2db26b` plus a bench-only commit applying the candidate's workload-driver boxing (`gate/base-plus-driverbox`, `6a4fb45`), so both trees pay the same per-transaction harness allocation and the comparison isolates the engine change. Candidate: `42cf930` (the two-commit insertion-order change).
- Same workload (`coraza-common-subset-v1`, 6 cases), tools (`rustc 1.99.1`, `go1.27.3-X:nodwarf5`), host (AMD Ryzen 7 PRO 7840HS, Linux 7.2.12, frequency unlocked) and pinned drivers (CPU 3) as the coordinator baseline record above. `GOFLAGS` cleared; Go profile `upstream`.
- Four `make coraza-bench` rounds per tree (3 repetitions × 1,000 iterations each, alternating engine order inside every round), alternating which tree ran first across rounds (base-first twice, candidate-first twice). The coordinator's correctness parity gate passed on every round for both trees.

### Timing

Per-transaction Rust medians over 4 rounds (each itself the median of 3,000 samples); `ratio` is candidate over base:

| case | base median (ns) | base range | candidate median (ns) | candidate range | ratio |
|---|---:|---|---:|---|---:|
| get-benign | 5,155 | 5,089–5,240 | 5,160 | 5,090–5,190 | 1.001 |
| get-attack | 5,568 | 5,511–5,651 | 5,550 | 5,430–5,571 | 0.997 |
| form-benign | 5,485 | 5,381–5,581 | 5,520 | 5,430–5,541 | 1.006 |
| form-attack | 5,921 | 5,861–5,971 | 5,946 | 5,851–5,991 | 1.004 |
| json-benign | 6,612 | 6,492–6,652 | 6,748 | 6,703–6,783 | 1.020 |
| json-attack | 6,943 | 6,863–7,074 | 7,084 | 7,003–7,203 | 1.020 |

The GET and form cases are within repeated-run spread. The JSON cases show a consistent ~2% regression (non-overlapping round ranges on `json-benign`; ~135–140 ns per transaction), attributed to `IndexMap` maintenance on the JSON argument ingestion path (each distinct key now appends to the entry vector and the hash index, and both allocations grow together). This host cannot resolve effects near 1%, so the ~2% JSON figure is an upper bound on the real cost.

### Verdict

Accepted. The change removes non-deterministic verdicts (a correctness defect) for a cost within spread on four of six cases and ~2% on the JSON cases. Rust remains faster than Go on every case in the paired rounds. Per-transaction allocation counts were not re-measured for this change; the JSON ingestion path performs more bookkeeping allocations per distinct key by construction.

## Batch D Coraza and detector performance comparison (2026-11-18)

### Identity and method

- Base revision: `198651c57c9b1ee4c6cf45e7c421fe64b2a85fb9`; the candidate is the Batch D change set.
- C oracle: libinjection `1b9f5f077fc10754e7e4b6498cdaa8fbee53d707` (set `LIBINJECTION_DIR` to that checkout). CRS: `v4.30.0`, SHA-256 `3d678a41fd5aade34760127fef5dd64fd7a77848913fc0f70dde0cf467c94427`.
- Toolchain: `rustc 1.99.1 (58cf8f9c3 2026-10-13)`, Cargo `1.99.1 (5f94df478 2026-08-27)`, GCC `16.2.1`; C speed driver used `cc -O3`.
- Host: AMD Ryzen 7 PRO 7840HS, x86_64 Linux `7.3.3-300.fc45`. Runs were pinned to logical CPU 3. The governor was `performance`, but frequency scaling remained active (419 MHz–5.138 GHz; one CPU-3 snapshot was 3.393 GHz), so small timing differences remain noisy.
- Each suite ran three alternating pairs: base→candidate, candidate→base, base→candidate. The Coraza micro driver used 5,000 iterations and five repetitions; selected one-call rows and configure rows use one iteration by design. `compare` validated 503 corpus inputs and `scaling` validated all 130 generated workloads per run.

The timing commands, run from each base/candidate worktree, were:

```sh
export CARGO_TARGET_DIR="$PWD/target"
export TMPDIR="$CARGO_TARGET_DIR/tmp"
mkdir -p "$TMPDIR"
export LIBINJECTION_DIR=/path/to/pinned/libinjection

taskset -c 3 cargo bench --locked --quiet -p coraza --bench micro -- \
  --iterations 5000 --repetitions 5 \
  --crs /path/to/crs-v4.30.0
taskset -c 3 cargo bench --locked --quiet -p libperfusion --bench speed
taskset -c 3 cargo bench --locked --quiet -p libperfusion --bench compare
taskset -c 3 cargo bench --locked --quiet -p libperfusion --bench scaling
```

Only the selected workload medians and ranges below are recorded; the full per-workload TSV and raw run logs are not kept.

### Selected hot-path results

Values are medians of the three run medians; bracketed values are the low/high run medians.

| Workload | Base ns | Candidate ns | Candidate/base |
|---|---:|---:|---:|
| `contains/args_macro_near_miss_128k` | 257,995 [254,879–260,681] | 251,103 [248,618–251,112] | 0.973 |
| `rx/invalid_utf8_miss_4k` | 17,769 [17,696–17,817] | 17,786 [17,767–19,427] | 1.001 |
| `select/txn_early_match_1000_args_8k` | 2,698,643 [2,672,428–2,806,394] | 1,394,521 [1,354,128–1,527,972] | 0.517 |
| `configure/update_id_action_668_rules_800_directives` | 62,126,763 [61,730,460–62,216,335] | 1,054,564 [1,051,326–1,077,135] | 0.017 |
| `configure/update_target_30000_rules_800_ranges` | 361,404,650 [351,353,834–362,438,980] | 50,425,258 [49,640,669–50,630,172] | 0.140 |
| `configure/30000_rules` | 296,297,262 [293,436,415–302,849,691] | 25,366,422 [24,887,603–25,820,569] | 0.086 |
| `select/txn_message_macro_miss_20args` | 19,920 [19,861–20,255] | 13,838 [13,783–13,885] | 0.695 |
| `crs/phase12_10args` | 1,149,289 [1,144,421–1,149,849] | 857,656 [853,044–870,853] | 0.746 |

The earlier 15-repetition `@contains` diagnostic showed a 6.3% candidate slowdown before the final operator-macro borrow: base 252,854 ns [251,462–256,191], candidate 268,805 ns [264,507–276,429]. The cause was an intermediate owned string for an exact single-variable macro. After borrowing valid UTF-8 values for read-only operator expansion, a focused 15-repetition pair measured base 252,846 ns [251,413–259,809] and candidate 251,102 ns [249,660–254,409] (0.993×; sample ranges overlap). The final three-pair micro row is also slightly faster, not a claimed speedup.

The earlier invalid-UTF-8 `@rx` estimate of about +6% did not reproduce: the focused post-fix pair was 17,809 ns [17,755–18,655] base vs 17,789 ns [17,669–18,649] candidate. The full paired row remains within sample spread. The regex UTF-8 validation path is unchanged.

`speed` candidate/base ratios have a 1.003 median across seven workloads (0.989–1.006). `compare` ratios have medians of 1.011 for the full-input API and 1.014 for the explicit-limit API using the full input length; their timed sample ranges overlap. The `scaling` ratio median is 0.999 (10th–90th percentile 0.971–1.014; full range 0.846–1.072). The 4 KiB SQLi `attack_after_whitespace` hit is 0.995× with overlapping samples, so the prior outlier is inconclusive, not a demonstrated regression. One small `sqli/statement_word_prose_miss` micro median is 1.017× with overlapping samples; treat it as inconclusive. No detector implementation change was made in Batch D.

A same-source ablation of the cache prototype measured cached 157.5 µs against uncached 116.1 µs for shared-prefix matching and 1.92 ms against 0.845 ms for CRS execution; the prototype stays removed.

### Verification

- `make lint`, `make test`, and `make audit` passed.
- `make parity-differential` passed: 869 pinned C results, 17,380 Go-oracle comparisons with zero oracle errors, and 770 generated differential cases. The one token-stream difference is diagnostic-only; 20 XSS differences are reviewed. The default-plus-strict SQLi union regression test passed.
- Focused fuzz: `seclang_rule_compilation` completed 441,807 runs and `seclang_operator` 173,300 runs (60 seconds each; seed `20261007`, max length 4,096, timeout 5 seconds); no crashes were found.
- `make build-envoy-wasm` passed using the candidate worktree's target directory.

## Memory-only rule loading (2026-12-29)

Before/after gate for removing the `FileSystem` rule-data source, so `Include` and the file-based operators read only from the connector-supplied `Memory` ([#342](https://github.com/networking-incubator/coraza-rs/pull/342); waf-planning#87). The `libperfusion` benches do not exercise rule loading, so the applicable gate is the `micro` bench's one-shot CRS load rows (`crs/load_compile_memory`, `crs/load_read_files`) beside the request rows.

### Identity and method

- Base: the branch state that still reads rules from the process filesystem; candidate: the same branch with `FileSystem` removed. Measured on the pre-rebase revisions of #342 (`a23eb5f` → `68e84a2`, superseded by later rebases), then re-confirmed on the candidate rebased onto `main` (`fc4977b` at review time).
- Same tools (`rustc 1.99.1`), host (AMD Ryzen 7 PRO 7840HS), pinned CPU 3 and CRS checkout (4.31.0, `70e8c32e`) for every run. Command per tree: `cargo bench -p coraza --bench micro -- --repetitions 7`, three paired rounds alternating which tree ran first; each row is the median of 7 timed one-shot loads.

### Timing

| row | from disk | from memory |
|---|---|---|
| Compile CRS 4.31 | 192.0 ms [177.8 · 202.9 · 192.0] | 189.8 ms [189.8 · 170.2 · 202.4] |
| Read the checkout into `Memory` | — | 0.49 ms [0.49 · 0.44 · 0.64] |

Memory plus the read is not slower than the disk compile, and both sit inside this host's ±12% round-to-round spread on the load rows themselves. No request-path row moved beyond that spread in either direction. On the rebased tree the memory compile measured 165.1 ms and every `crs/phase12_*` row stayed within −7.1% to +2.0% of the pre-rebase run.

### Verdict

Accepted. The removal costs no load time; the difference between the sources is smaller than the host's run-to-run spread. `make lint`, `make test` (62 suites), `make build-envoy-wasm` and `examples/envoy-coraza/test-envoy.sh` passed on the candidate tree. The `FileSystem` removal itself touches no input path. The multipart fix in the same change alters the multipart error path, so a focused fuzz campaign ran on the `coraza_multipart_body` target: 861,115 runs in 91 seconds (nightly rustc 1.102.0), no crashes. `make parity-differential` was not run: it covers the libinjection detector, which this change does not touch, and its pinned C and Go oracle checkouts were not at hand.
