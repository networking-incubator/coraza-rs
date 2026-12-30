# Envoy Coraza connector harness

Run the actual `envoy-coraza.wasm` filter in the repository's pinned standalone
Envoy 1.40 image with a small instrumented Go backend:

```sh
bash examples/envoy-coraza/test-envoy.sh
```

The host needs Docker Compose, curl, and Python 3. The runner uses Python's
standard library to send request trailers, so curl does not need optional
`--trailer` support.

The runner builds the Envoy Wasm artifact, validates the HCM configuration,
starts Envoy and the backend, then removes its containers, image, and temporary
files. Both configurations have a `recommended.local` policy that loads the
built-in `@recommended-conf` baseline before a `@detectSQLi` rule; the runner
checks that a multipart part with an empty header block is denied by baseline
rule 200003, that a multipart body without its final delimiter is denied by
baseline rule 200002 before it reaches the backend, and that a non-ASCII
`Content-Type` is denied by baseline rule 200100.
Set `ENVOY_CORAZA_MAKE_TARGET=build-envoy-wasm-crs` to build the
embedded-CRS artifact; that run uses `envoy-crs.yaml` — the same fixture
configuration plus a `crs.local` policy that includes `@recommended-conf`,
`crs/crs-setup.conf` and `crs/rules/*.conf`, usable as a CRS demo config — then
checks that SQL injection requests are denied by CRS rule 949110, the
empty-header multipart case by rule 200003 and the unterminated multipart body
by rule 200002. The filter config sets
`allow_on_headers_stop_iteration: true`; this HCM profile also requires
`proxy_100_continue: false` because request headers stay paused while phase 1
runs. Both configurations set every Envoy setting marked "set" in the
[Required Envoy configuration](../../envoy-coraza/README.md#required-envoy-configuration)
table, such as `use_remote_address`, `strip_any_host_port` and `normalize_path`;
that table lists every setting the filter depends on and what each one
prevents. The runner fails when one of the
settings that table says the example sets is missing, and checks that a
client-supplied `X-Forwarded-For` does not reach
`REMOTE_ADDR`, that respelled hosts (`reject.local.`, `reject.local:1`) keep
their policy, that an invalid authority (`reject%2elocal`, two `Host` headers)
is refused with 400, that dot segments and doubled slashes are resolved before
the rules see the path, and that a header name with an underscore is refused.

A policy that includes the built-in `@recommended-conf` enforces unless it sets
`SecRuleEngine DetectionOnly` itself; the example policies that include it set
`SecRuleEngine On` explicitly. The `crs` policy's embedded CRS tree carries no
rules 905100 and 905110. The CRS run checks that with the request rule 905110
exempts, an "internal dummy connection" `GET /` carrying a SQL injection, sent
from inside the Envoy container so that its TCP peer, and `REMOTE_ADDR`, is
127.0.0.1: it is denied, and the `crs` policy's rule 107 logs that the rules saw
the loopback address. With upstream's file the request would reach the backend.
A second request claims 127.0.0.1 in `X-Forwarded-For` from outside and is
denied too.

A policy without a `SecRequestBodyAccess` line, such as `response-off` here,
buffers and inspects request bodies; see
[Request body access](../../envoy-coraza/README.md#request-body-access) before
reusing these files with other policies.

The backend counts requests by path and supports deterministic body, header,
status, compressed, chunked, limit, empty-response, and trailer cases. The
runner checks byte-exact request and large MIME-excluded response forwarding;
phase-1 and phase-2 denial before backend receipt; response refusal without
upstream body/header leaks;
request and response body-limit behavior at `N-1`, `N`, and `N+1`; an actual
`Expect: 100-continue` upload; empty and trailer-terminated messages; and
phase-4 response-header denials for both MIME-excluded and body-access-off
responses.

The filter answers every response it refuses with a local reply when it
decides (see
[Refused responses](../../envoy-coraza/README.md#refused-responses)). The
runner checks that each kind of refusal reaches the client within two seconds
with its documented status, no body, no `content-type` (a gRPC reply has Envoy's
`application/grpc`) and not a byte of the upstream response: a
`HEAD` response, a 204, a 304 and an empty 200 that rule 104 denies at their
headers; a gzip-encoded `text/plain` response (502); a phase-4 rule of the
`p4.local` policy that denies on a `TX` variable a phase-3 rule set, for a body
that policy does not inspect (502); an
inspected body of 1 MiB + 1 byte sent in 64 KiB writes (502), beside one of
exactly 1 MiB that passes; a response that rule 104 denies at its headers,
which is 502 over plain HTTP and, for an HTTP/2 request with
`content-type: application/grpc`, HTTP 200 with `grpc-status: 14` and no
`grpc-message`; and, in the CRS run, a `HEAD`
request for a 500 page on `crs2.local`, a CRS policy at paranoia level 2 where
rule 959100 denies in phase 4 (403). The `redir.local` policy redirects with a
target built from a query argument on the request side (rule 120) and on the
response side (rule 121); the runner sends CR LF in that argument and checks
that the 302 carries one `location` header, percent-encoded, and no injected
`Set-Cookie`. Last, it holds a request body that rule 102 would deny until
Envoy's 60-second timeout answers 408, checks that the client gets that 408,
then sends the rest of the body and checks that the backend never receives the
request; this case takes about a minute.

The runner checks that a request with a trailer is refused with 400 over
HTTP/1.1 and HTTP/2, and with 403 over HTTP/1.1 when phase 2 denies its body,
and never reaches the backend. At the end it restarts Envoy with `"request_trailers": "allow"` and
checks that HTTP/1.1 trailers pass and that phase 2 still denies; see
[Request trailers](../../envoy-coraza/README.md#request-trailers). Response
trailer callbacks complete the body phase and leave the trailer map untouched.
The locally pinned Go Coraza v3.8.1 public transaction API has no request or
response trailer ingestion method and exports no `REQUEST_TRAILERS` or
`RESPONSE_TRAILERS` variables, so trailer values are not Coraza rule inputs.

## Compressed configuration

The plugin configuration may be carried gzip-compressed and base64-encoded.
Compress the same JSON document and wrap the output in a one-key document:

```sh
gzip -c config.json | base64 -w0
```

```json
{"config_gzip_b64": "H4sIA..."}
```

`-w0` is required: the value must be standard padded base64 on one line, so
GNU base64's default 76-column wrapping is rejected. Plain JSON stays the
default. `config_gzip_b64` must be the only key in the wrapper, the
decompressed document is capped at 8 MiB, and it must not itself contain
`config_gzip_b64`. Exactly one gzip member is accepted, with nothing after it
(a concatenated second member is rejected). The decompressed document follows
the same schema as the plain form.

## Observability

The harness explicitly enables `enable_filter_state_logs`, without which the
filter publishes no filter state. Its access logger reads the interruption and
the health properties through the exact one-element paths
`wasm.io.coraza.waf.v1.<field>`. The connector's
[Observability](../../envoy-coraza/README.md#observability) section describes
what the filter publishes and logs.

Health values are bounded strings: `inspection_complete`, `inspection_reason`,
decimal `policy_generation`, `request_body_truncated`,
`response_body_truncated`, `terminal_outcome`, and
`telemetry_publish_failed`. `inspection_reason` uses the closed set
`complete`, `denied`, `unmatched_authority`, `engine_off`, `unsupported`,
`incomplete`, `body_too_large`, `body_partially_inspected`,
`body_memory_budget_stopped`, `request_body_not_inspected`,
`retained_body_budget_exhausted`, `invalid_lifecycle`, `invalid_authority`,
`upstream_failure_or_cancellation`, and `finalization_error`. The closed
`terminal_outcome` set is `completed`, `denied`, `uninspected`, `unsupported`,
`incomplete`, `upstream_failure_or_cancellation`, and `error`. The pinned
Proxy-Wasm SDK does not distinguish an upstream reset from other early
failure/cancellation endings, so they share the stable value
`upstream_failure_or_cancellation`.

This build does not publish Envoy/Prometheus counters or gauges. It publishes
only the optional interruption and bounded health filter-state properties, and
bounded error/audit/decision log lines. The
standalone harness checks the formatted health state and audit/error logs;
there is no `stats_tags` configuration or Prometheus metric assertion.
`test-envoy.sh` checks that an engine-off pass has
`reason=engine_off outcome=uninspected complete=false generation=1
request_truncated=false response_truncated=false telemetry_failed=false` in its
access-log line.

The harness asserts an access-log line for two allowed streams only: a
pass-through with a partially inspected body, and the engine-off pass. Nothing
shows that a log formatter sees the interruption properties of a denied
stream, or that denied and allowed streams keep those properties apart. The
harness runs the standalone Envoy 1.40 image, so it does not prove the Istio
1.30.5 or 1.30.7 proxy configuration.

The harness opts into `RelevantOnly` audit logging and checks its audit log
callback. JSON, JSONLegacy, and OCSF use bounded formatters that keep reduced
output valid JSON within the connector's 16 KiB output cap. They mark
reductions with `"truncated": true` for JSON and JSONLegacy, or
`"unmapped": {"truncated": true}` for OCSF; request details are reduced before
matched-rule messages. If a record needs truncation but the limit cannot fit the
marker (18 bytes for JSON/JSONLegacy, 31 for OCSF), the formatter returns an
empty result. The cap is above both limits.
