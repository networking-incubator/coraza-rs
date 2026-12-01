# CRS run

This directory reproduces the OWASP Core Rule Set regression suite against the
Rust FTW server. It is a manual reference run, not part of the smoke gate:
`run-crs.sh` needs a CRS checkout and the pinned Go Coraza module.

## Prerequisites

- CRS v4.31.0 at commit `af4996c059bb1bdfc269f685b5c816d33027f242`.
- Go Coraza v3.8.1 (`github.com/corazawaf/coraza/v3@v3.8.1`), normally in the Go
  module cache at `$(go env GOMODCACHE)/github.com/corazawaf/coraza/v3@v3.8.1`.
- The repository's Rust and Go toolchains.

```sh
CORAZA_REF=~/go/pkg/mod/github.com/corazawaf/coraza/v3@v3.8.1 \
CRS_DIR=/path/to/coreruleset \
  ./run-crs.sh
```

`FTW_CRS_OUT` overrides the artifact directory (default `target/ftw-crs`). The
script writes `crs-test.conf`, `result.json` and `failed.txt` there, builds the
release FTW server, and runs the runner in conformance mode.

## Configuration

The generated configuration starts like Go Coraza's CRS harness and then loads
the CRS test plugins in the order CRS documents:

1. `<CORAZA_REF>/coraza.conf-recommended` — the pinned engine's recommended
   configuration.
2. `SecResponseBodyMimeType text/plain` — as the Go harness sets it.
3. Rule `900005` from the CRS `tests/regression/README.md` test settings
   (detection-only engine, paranoia level 4, argument limits), verbatim.
4. Rule `999999` — writes the `X-CRS-Test` marker and excludes the marker
   request from every rule.
5. `<CRS_DIR>/crs-setup.conf.example`.
6. `<CRS_DIR>/tests/regression/plugins/*-config.conf`.
7. `<CRS_DIR>/tests/regression/plugins/*-before.conf`.
8. `<CRS_DIR>/rules/*.conf`.
9. `<CRS_DIR>/tests/regression/plugins/*-after.conf`.

Steps 5 to 9 are the order of CRS's `INSTALL.md` and of the `coraza-crs`
container image. The plugins are loaded because CRS's own test setup
(`tests/docker-compose.yml`) mounts `tests/regression/plugins` as the plugins
directory for every engine, and `crs-test-plugin-before.conf` is the only
coverage of the plugin collect rules 901600 to 901660.

The runner is invoked with the inventory of this CRS revision:
`--expected-files 336 --expected-tests 5328 --expected-stages 5334
--expected-rules 681`.

## Result

The suite loads 681 rules from 336 files and runs 5328 test cases in 5334
stages. It is not expected to pass completely: the raw CRS expectations are
written for Apache.

| CRS revision | Test cases | Passed | Failed |
| --- | --- | --- | --- |
| v4.30.0 (previous pin) | 5231 | 5215 | 16 |
| v4.31.0 (current pin) | 5328 | 5312 | 16 |

The v4.31.0 run fails the same 16 tests as v4.30.0. The v4.30.0 row was
reproduced on this revision with the script as it was before the bump (CRS
v4.30.0 has no `tests/regression/plugins` directory, so the current script
rejects it), so the difference comes from the CRS bump. The v4.31.0 failure set
is:

```
920100-5 920100-8 920270-4 920274-1 920280-3 920290-1 920290-4 920430-3
920430-5 920430-8 920430-9 920610-2 920620-1 922130-1 922130-2 922130-7
```

Run `run-crs.sh` and compare `failed.txt` to reproduce that set; the script
exits non-zero on these known failures.

## Why these failures are expected

The raw suite asserts Apache's behavior. Go Coraza's CRS harness rewrites part
of it with `testing/coreruleset/.ftw-overrides.yml`, and CRS ships a similar
`tests/regression/coraza-overrides.yaml` for its Caddy-based Coraza image;
`ftw-runner` applies neither, so it sees the Apache expectations unchanged. In
particular:

- `920280-3`, `920430-3`, `920430-8` and `920430-9` send `HTTP/0.8`, `HTTP/0.9`
  or `HTTP/4.0`. Go's `net/http` answers 505 before Coraza runs; Apache answers
  400 and still runs the rules. This server follows Go. `920430-5` omits the
  version and expects go-ftw to see a premature EOF; this server answers 400.
- `920290-1` sends an empty `Host:`. Go's `net/http` accepts the empty value,
  but its middleware does not re-add an empty `Host` to the WAF header map;
  Apache answers 400 instead. This server follows Go, so `920290-1` returns
  200.
- `920290-4` sends its own raw request, `GET / HTTP/1.0` with an empty `Host:`
  line. Go's middleware adds `Host` only when it is non-empty, so the WAF sees
  no `Host` header at all and rule 920290 never matches.
- `920100-5`, `920100-8` (CONNECT without a port, colon in the path), `920270-4`,
  `920274-1` (invalid Host bytes), `920610-2` (fragment in the request target),
  `920620-1` (multiple `Content-Type` headers) and `922130-1`, `-2`, `-7`
  (multipart header bytes) are the remaining Apache-vs-Go differences. Apache
  rejects or normalizes these before or during CRS; the Go-parity server does
  not, so the raw status or log expectations do not hold. Go's override file on
  its main branch records all 16 of these tests; the one at the `v3.8.1` tag
  records 10 of them, and CRS v4.31.0's own file records 15 (not `920290-1`).

A green run requires either applying Go's override file or changing the server
away from Go parity; neither is part of this harness.
