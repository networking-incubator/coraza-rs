# envoy-coraza

Envoy Proxy-Wasm HTTP filter backed by the `coraza` engine. The filter compiles
policy generations and enforces them on request and response phases; the
standalone Envoy harness in [`examples/envoy-coraza`](../examples/envoy-coraza)
exercises the lifecycle checks.

## Empty or missing configuration

A blank, whitespace-only or missing plugin configuration is rejected on every
load, so Envoy NACKs the update and keeps the previous configuration. Envoy
creates a fresh root context for each configuration update (LDS or ECDS), so the
filter cannot tell a first load from a reload, and accepting blank input would
let a cleared configuration disable inspection. The one deliberate way to run
an uninspected filter is an explicit `{"directives_map": {}}`, which the filter
accepts and logs as a warning. A document whose recognised keys are all settings
(`unmatched_authority`, `missing_client_address`, `request_trailers`,
`enable_filter_state_logs`, `rule_data`, `metric_labels`) is rejected too: it
needs one of `directives_map`, `default_directives` or
`per_authority_directives`, so a misspelled policy key beside a setting cannot
load as a filter that inspects nothing.

A configuration with policies but neither `default_directives` nor
`per_authority_directives` is rejected: nothing could select its policies. Add
`"unmatched_authority": "allow"` to load it anyway and pass every request
uninspected.

## Policy selection

The filter selects a request's policy by its authority (`:authority`, or Envoy's
`request.host`): the `per_authority_directives` entry for the authority, then,
when the authority carries a port, the entry for the bare host, then
`default_directives`. The authority is normalized first: lowercase, one trailing
dot of a host name dropped, the scheme's default port dropped, an IPv6 literal
in its compressed form and a port without leading zeros, so `Host.example.`,
`host.example:443` over plain HTTP and `host.example:8080` all select the
`host.example` entry when they have none of their own. An IPv4-mapped IPv6
literal, such as `[::ffff:10.0.0.1]` or `[::ffff:a00:1]`, names the IPv4
address it holds, so it selects the `10.0.0.1` entry. A host name may hold only
letters, digits, `-`, `.` and `_`: an authority with a percent-escape, a `,`
(what Envoy makes of two `Host` headers), another sub-delimiter or an empty
label (`a..b`) is refused with 400. So is a host of numbers only, decimal,
octal or `0x` hex, that is not an IPv4 address in dotted-decimal form:
resolvers and backends read `010.0.0.1`, `10.1`, `167772161` and `0xa000001` as
addresses, so each is refused rather than looked up as a host name, where it
would miss an address key and get the default policy or a 421. Every
`per_authority_directives` key must already be in that normal form, so an
IPv4-mapped IPv6 literal is not accepted as a key, and with Envoy's
`strip_any_host_port` (see
[Required Envoy configuration](#required-envoy-configuration)) it must be a bare
host, as the filter never sees the port.

A request that selects no policy is refused with 421 when the configuration has
policies, and its telemetry reads `inspection_reason=unmatched_authority`,
`terminal_outcome=error`. **A deployment that relies on unlisted hosts passing
uninspected must add `"unmatched_authority": "allow"`** (the other accepted
value is `"reject"`, the default); with it and no default policy the filter logs
a configure-time warning. corazawaf/coraza-proxy-wasm passes such a request and
the networking-incubator fork answers 500.

A default policy is what every unlisted or respelled host gets, so it must be at
least as strict as every per-authority policy, or be absent so that unlisted
hosts are refused.

## Required Envoy configuration

The filter inspects the request Envoy hands it, so it depends on these Envoy
settings. [`examples/envoy-coraza/envoy.yaml`](../examples/envoy-coraza/envoy.yaml)
sets every row marked "set", and its harness fails when one of them is missing.

| Setting | Where | Required value | Without it |
| --- | --- | --- | --- |
| `failure_policy` | Wasm filter `config` | `FAIL_CLOSED` (or `FAIL_RELOAD`); never `FAIL_OPEN` or `fail_open: true` (set) | under `FAIL_OPEN` a trap disables the filter for the worker |
| `allow_on_headers_stop_iteration` | Wasm filter `config` | `true` (set) | every inspected body hangs until the idle timeout |
| `proxy_100_continue` | connection manager | `false` (set) | the harness's deployment invariant: request headers stay paused while phase 1 runs |
| `use_remote_address` | connection manager | `true` at the edge (set) | `REMOTE_ADDR` is the last `X-Forwarded-For` entry, which the client chooses |
| `xff_num_trusted_hops` | connection manager | the number of trusted proxies in front of Envoy, `0` at the edge (set) | a trusted proxy's address, or a forged one, becomes the client |
| `strip_trailing_host_dot` | connection manager | `true` (set) | `host.` reaches the filter as another spelling of `host` |
| `strip_any_host_port` | connection manager | `true` (set) | `host:1`, `host:080` and `host:443` reach the filter as other spellings of `host` |
| virtual host `domains` | route configuration | the protected hosts, not `"*"`, whenever per-authority policies differ | a respelled or unlisted host is routed to the protected backend (the harness keeps `"*"` to address several hosts through one listener) |
| `normalize_path` | connection manager | `true` (set) | dot segments with parameters, such as `/a/..;/admin`, reach the rules and the backend unresolved |
| `merge_slashes` | connection manager | `true` (set) | a network-path form such as `//admin` defeats anchored path rules |
| `path_with_escaped_slashes_action` | connection manager | `REJECT_REQUEST` (set) | `%2F` and `%5C` reach a backend that decodes them |
| `headers_with_underscores_action` | connection manager `common_http_protocol_options` | `REJECT_REQUEST` (set) | `User_Agent` is a different header to the rules and the same one to a CGI-style backend |
| `request_headers_to_remove` | route configuration | `x-original-url`, `x-rewrite-url` (set) | a legacy rewrite header selects a path no path rule saw |
| `envoy.reloadable_features.http_reject_path_with_fragment` | runtime | its default, `true` | a raw `#` in the path reaches the engine, which cuts the target there |
| `stream_idle_timeout`, `request_timeout` | connection manager | finite, sized to the largest upload (`60s` each, set) | a stalled upload holds up to 16 MiB of the root's 64 MiB without limit |
| `per_connection_buffer_limit_bytes`, route `request_body_buffer_limit` | listener, cluster, route | at least the largest `SecRequestBodyLimit` in use, at most 16 MiB (16 MiB, set) | Envoy answers 413 or 500 itself at its 1 MiB default |
| `max_request_headers_kb` | connection manager | its default, 60 | a 1 MiB cookie header costs seconds of CPU |
| `accept_http_10` | connection manager `http_protocol_options` | off, its default | with an unmodified CRS tree, HTTP/1.0 request lines also match CRS rule 905110 |
| Wasm log level | Envoy `--component-log-level` | `wasm` at `warn` or more verbose | rule and engine-stop lines, configure-time warnings, rate-limited connector-decision lines and each policy's `enforces` line with its count of rules that switch the rule engine or request body access off, all logged at `warn`, are dropped; the lines naming those rules are logged at `info`; audit lines are logged at `critical`, so only `off` drops them |

Envoy applies `failure_policy` when the VM fails fatally, as on a trap. On a
dispatch error such as a callback for an unknown context id, the pinned
Proxy-Wasm SDK fork's dispatcher does not fail the VM: it logs the error and
returns `Action::Continue` for HTTP headers, bodies and trailers, so
`FAIL_CLOSED` does not cover that case.

`REMOTE_ADDR` is only as trustworthy as `use_remote_address` and
`xff_num_trusted_hops`: without them, every rule keyed on the client address,
an allowlist or a blocklist alike, and any client address a rule or audit log
records are whatever the client writes in `X-Forwarded-For`. Connector-decision
lines deliberately contain no client address or other request data. The rules
see the request after Envoy's normalization, so a path or host rule matches the
normalized form, which is the one the backend routes on. `REJECT_REQUEST` for
header names with an underscore refuses clients that send them on purpose;
`DROP_HEADER` keeps them working but drops the header without a trace.

For a request that selects a policy, a missing or malformed `source.address`
receives 503 before that policy's rules run, with
`inspection_reason=incomplete` and `terminal_outcome=incomplete`. This gate
applies regardless of `SecRuleEngine`, including `DetectionOnly` and `Off`.
`source.address` itself comes from `X-Forwarded-For` when Envoy's
`use_remote_address` is `false`; the filter never falls back to that header, or
to any other, when the address is missing. A Unix-domain or
internal listener without an IP address can set the top-level
`"missing_client_address": "allow"` to pass such requests with an empty
`REMOTE_ADDR`. This is a per-plugin-configuration option, so it applies to all
listeners sharing that configuration. It emits a configure-time warning because
`REMOTE_ADDR` is then empty. An unnegated `@ipMatch` blocklist rule will not
match an empty `REMOTE_ADDR` (the IP operator rejects empty input), though
arbitrary rules can still match that empty value. Rules therefore cannot
reliably identify or match the client's actual IP. A failure of the `source.address` property hostcall
still fails closed with 503 in either mode. The first such rejection in each
generation is logged even when its decision count is not a power of two;
subsequent connector decisions use the shared sample. These warnings identify a
missing or malformed address by phase and status and carry the fixed hint
`set_missing_client_address_allow`; they never include request data.
Filter-state v1 still reports only the generic `inspection_reason=incomplete`,
which does not distinguish a missing address from a malformed one.

## Observability

With `enable_filter_state_logs` on (it is off by default), the filter publishes
two sets of filter-state properties, both under `io.coraza.waf.v1`: the health
properties, for every stream pinned to a configured generation, and the
interruption properties, when a rule interrupts the stream. With it off, the
filter publishes no filter state and makes no filter-state hostcalls; the
connector-decision log lines below are written either way. A context without a
generation cannot publish terminal health or emit generation-scoped
connector-decision warnings. The harness's
[observability notes](../examples/envoy-coraza/README.md#observability) list
the health fields and the closed sets of their values. The filter finalizes and
publishes the allowed `SecRuleEngine Off` and `unmatched_authority=allow` bypasses before
their request-header callbacks return, so their state is available to Envoy's
access logger. A context finalized before request headers reach this filter is
reported as `inspection_complete=false`, `inspection_reason=incomplete`,
`terminal_outcome=incomplete`; this classification sends no local reply and
infers no reply status. A reset or other stream ending that reaches `on_done`
still publishes terminal state there, after Envoy has written its access-log
line; those late properties cannot appear in that line. No `on_log` hook is
used.

The filter publishes no Envoy or Prometheus counters or gauges, by design: a
counter costs a hostcall on every request, and per-rule stat names give the
proxy's stats one series per rule. Time series come from access-log records
instead: point an Envoy access logger at the `wasm.io.coraza.waf.v1.<field>`
filter state and count the records outside the proxy, as the Coraza Kubernetes
Operator does with an OpenTelemetry collector. Every health value except
`policy_generation` comes from a closed set and can be a metric label;
`inspection_reason` tells apart the cases of an incomplete inspection. The
upstream connector's `metric_labels` key is accepted and ignored.

Connector decisions are written at `Warn` using fixed values only:
`envoy-coraza: <passed|refused> (outcome=<reason> phase=<phase> status=<status> count=<n> [hint=<fixed-hint>])`.
The square brackets mark an optional template suffix; emitted lines contain no
brackets, and omit `hint=` when there is no fixed hint.
The hints are mnemonics, not JSON keys: `set_missing_client_address_allow`
means the top-level setting `"missing_client_address": "allow"`,
`set_unmatched_authority_allow` means `"unmatched_authority": "allow"`, and
`set_request_trailers_allow` means `"request_trailers": "allow"`.
The counter is shared by streams pinned to one compiled generation in its root
context; separate root contexts count independently, so this is not a
cluster-wide limit. It emits at counts 1, 2, 4, 8, and so on; the first
missing-client-address rejection, unmatched-authority decision and
request-trailers refusal in each generation are also logged when their counts
fall between those samples. A local refusal uses its reply status; `status=0`
means a pass had no local-reply status. Unmatched-authority, engine-off and
partially inspected passes are logged too, as are passed request bodies that
were not inspected. A `passed`
warning records the connector's local decision to allow traffic past this
filter, with the shown inspection outcome; it does not confirm end-to-end
delivery or successful transaction finalization. A stream can still end with
`terminal_outcome=upstream_failure_or_cancellation` after a reset/cancellation,
or report `inspection_reason=finalization_error` and `terminal_outcome=error` if
finalization fails. Policy-rule denials remain governed by Coraza's
`log`/`nolog` actions; they do not produce connector-decision lines or consume
this counter, and neither do the interruptions the engine generates itself, such
as the upload ban and the `SecRequestBodyLimit` refusal. Connector lines contain
no authority, path, header, body or other request data. A failing telemetry
hostcall does not change enforcement; its diagnostic names a fixed operation and
is logged at failure counts 1, 2, 4, 8, and so on.

The interruption properties are published before the local reply: `event`, `rule_id`, `phase`, `action`,
`status` and, when the matched rule is available, `severity`, `category` and
`client_ip`. Their values come from the Coraza interruption and the matched
rule; no request body or matched variable is exported. The `category` is the
lowercased suffix of the first tag that starts with `attack-` (case-sensitive)
and whose suffix is 1 to 63 letters, digits or `-` beginning with a letter, or
`other`. `io.coraza.waf.v1.status` reports the validated status passed to Envoy
for the local reply, not the raw configured interruption status: a status
outside 200 to 599 (for example 100), or a redirect whose target cannot form a
`Location` value, falls back to 403 and reports 403, and 204 is accepted. A rule
using `deny,status:200` still keeps the request from the upstream but returns a
2xx reply that can look successful to clients or success-based monitoring.

Audit records are opt-in through `SecAuditEngine`. The engine has no built-in
audit writers, so a policy naming a `SecAuditLog` sink fails to compile; all
audit output reaches the host through the Proxy-Wasm log callback. All
serialized audit formats pass through the
control-character sanitizer before Proxy-Wasm logging; literal line feeds are
escaped as the two characters `\n`, so one audit entry stays on one log line.
Native-format text appends ` [truncated]` when cut. The 16 KiB output bound and
the configured audit parts apply.

## Recommended baseline (`@recommended-conf`)

Every build, with or without the CRS, embeds Go Coraza's recommended engine
configuration as the built-in file `@recommended-conf`, under the name
coraza-proxy-wasm uses. Load it first in every policy:

```json
{
  "directives_map": {
    "main": [
      "Include @recommended-conf",
      "SecRuleEngine On",
      "SecRule ARGS \"@detectSQLi\" \"id:1000,phase:2,deny,status:403\""
    ]
  },
  "default_directives": "main"
}
```

Its rules turn the engine's error flags into blocks. A rule set alone does not:
the CRS reads none of these flags, so without the baseline a body the engine
could not parse is neither inspected nor blocked.

| Rule | Effect |
| --- | --- |
| 200000, 200001, 200006 | Select the XML and JSON body processors for XML, `application/json` and `+json` content types; without them those bodies are not parsed into `ARGS_POST`. |
| 200002 | Denies with 400 when the request body processor fails (`REQBODY_ERROR`). |
| 200003 | Denies with 400 when a multipart body fails strict validation (`MULTIPART_STRICT_ERROR`). |
| 200004, 200005 | Deny with 400 when arguments or cookies were dropped at `SecArgumentsLimit` (`ARGUMENTS_LIMIT_REACHED`); cookies are dropped in phase 1, so rule 200004 answers for them. |
| 200007, 200016 | Deny with 400 a multipart `filename*` in a charset other than `utf-8`, `iso-8859-1` and `us-ascii`, and a quoted part name that holds a `filename` parameter. |
| 200010, 200011 | Deny with 400 a `Content-Type` with a charset other than `utf-8`, `us-ascii`, `iso-8859-1`, `iso-8859-15` and `windows-1252`, or with two. |
| 200012 | Denies with 500 when values of a parsed JSON response were dropped at `SecArgumentsLimit`. |
| 200013 | Denies with 400 a request with several `Content-Type` headers. |
| 200009 | Denies with 400 when the request target does not parse, holds a raw `#` or is `scheme:rest` (`URI_PARSE_ERROR`). The filter itself answers 400 to an `:authority` that is not a valid authority (for example `a.example:`, `a@b:80`, `[10.0.0.1]:80`) before it selects a policy, so no rule runs for it, and 503 to a plain `CONNECT`, which carries no path (see below). |
| 200100 | Denies with 400 a `Content-Type` with a control byte other than a tab, a non-ASCII byte outside a quoted parameter value, or a quote that is not closed. |

The file has a single source, the engine copy
[`coraza/coraza.conf-recommended`](../coraza/coraza.conf-recommended), which has
the rules of Go Coraza v3.9.0 and rule 200100.
[`build.rs`](build.rs) derives the built-in file from it on every build:
it adds a header and comments out `SecDataDir`,
because this filter has no filesystem. The engine keeps every body in memory,
so no in-memory limit applies.
It also comments out upstream's `SecRuleEngine DetectionOnly` under its own note,
so the engine default `On` applies: **a policy that includes `@recommended-conf`
without `SecRuleEngine On` blocks.** A policy that wants detection only writes
`SecRuleEngine DetectionOnly` itself, before or after the `Include`; the filter
logs a configure-time warning for a policy in `DetectionOnly` or `Off`, and a
line at the same `warn` level for each policy that enforces (`envoy-coraza:
policy "<name>" enforces; rules that switch the rule engine or request body
access off: <N>`). Every
other line is the engine copy's, and a test checks that. The file also enables
request and response body access with upstream's limits and `RelevantOnly`
audit logging. Override any of those with directives after the `Include`.
`SecResponseBodyMimeType` after it adds to the file's types; write
`SecResponseBodyMimeTypesClear` first to replace them.

The `Include` must name the file exactly: no wildcard pattern selects it, not
even a bare `Include *`, so a wildcard cannot silently replace a policy's own
body and audit settings with the file's. A configured `rule_data` entry named
`@recommended-conf` replaces the built-in file, and wildcards match that entry
like any other configured file. The file uses one of the 1024 `rule_data` file
slots and about 18 KiB of the 8 MiB total budget.

## Request body access

Unlike Go Coraza and coraza-proxy-wasm, the filter inspects request bodies by
default: every policy starts with `SecRequestBodyAccess On` and a
`SecRequestBodyLimit` of 16 MiB, the host ceiling, before its own directives. A
policy loses bodies only by writing `SecRequestBodyAccess Off`, and the filter
then logs a configure-time warning. The rules that switch the rule engine or
request body access off at run time (`ctl:ruleEngine=Off`,
`ctl:ruleEngine=DetectionOnly` or `ctl:requestBodyAccess=Off`) are counted in
the policy's `enforces` line, at `warn`, and each is named in a line of its own
at `info`, with every such action it runs. Other `ctl` actions that narrow
inspection, such as `ctl:ruleRemoveByTag` or `ctl:ruleRemoveById`, are not
counted. A request whose body
bytes the filter released unread (a later Envoy filter could still hold them,
so they may not have reached the backend) is reported as
`inspection_complete=false`,
`inspection_reason=request_body_not_inspected`, whatever ended the stream: when
a response-phase rule then denies, `terminal_outcome=denied` shows the denial,
as it does beside the `body_partially_inspected` of a truncated body. So is a
request whose body had not ended when its response completed, since the rest
may still follow, and one whose body a processor failed on part way, an XML or
JSON syntax error or a malformed multipart part, when no rule denied it (see
[Body memory budget](#body-memory-budget)), since the part it did not read was
not inspected. A refusal is different: the filter's local reply, in the
request or the response phase, ends the stream, so the rest of the body never
reaches the backend. Over HTTP/1.1 Envoy sends the reply and closes the
connection, over HTTP/2 it resets the stream, and in both Envoy resets the
upstream request; the filter also holds whatever of the request still arrives,
so a reply that could not be sent lets nothing through either. A rule can
refuse at the response headers, before the request body: a phase-3 rule
always, and a phase-4 rule that the engine runs early, because the response
has no body or its body is not inspected, or because the rule reads only
response-header variables. A request refused before the filter released any of
its body bytes is reported as the refusal alone,
such as `inspection_reason=denied`, `inspection_complete=true` for a rule's
denial, except by a [trailer refusal](#request-trailers). A request that ends
without body bytes, with an empty last DATA frame or with trailers alone, is not
reported unread either.

The filter runs
[multiphase evaluation](../coraza/README.md#multiphase-evaluation-profile), so
with request body access on, a policy with a phase 1 rule without a chain that
has a `setvar` and reads what the body fills, such as `ARGS`, fails to load,
also when the rule denies, drops, redirects or blocks: write it in `phase:2`, or
read `ARGS_GET` for the query only.

With request body access on, as it is for a policy without a
`SecRequestBodyAccess` line, a CRS-only one included, the filter holds each
request body until it ends and inspects it before Envoy forwards any of it. A
streaming request body, such as a gRPC client or bidirectional stream, a long
chunked upload or another long-lived request stream, reaches the backend only
when the client finishes it, bounded by Envoy's `request_timeout` and
`stream_idle_timeout`, so a bidirectional stream stalls. The filter refuses,
with the `inspection_reason` shown:

* 413 for a body of `SecRequestBodyLimit` bytes or more under
  `SecRequestBodyLimitAction Reject`, the engine default, when the policy is in
  `SecRuleEngine On` (`inspection_reason=denied`, `inspection_complete=false`),
  and for every body over 16 MiB in any engine mode but `Off`
  (`inspection_reason=body_too_large`). Envoy answers 413 or 500 itself first
  when the body is over its `per_connection_buffer_limit_bytes` or the route's
  `request_body_buffer_limit` (1 MiB by default);
* 413 for every `multipart/form-data` or `multipart/mixed` request with a file part, a part with a
  non-empty `filename` or `filename*`, when the policy is in `SecRuleEngine On`:
  the engine stores no file content, so it refuses
  file parts outright (`inspection_reason=denied`; the interruption properties carry
  `rule_id=0` and `status=413`). A multipart body the parser stopped in before
  its end, because a part is malformed or because it holds more than
  `SecArgumentsLimit` fields, or that `SecRequestBodyLimitAction ProcessPartial`
  cut before its closing delimiter, is refused the same way, since what was not
  read could be a file;
* 413 for a URL-encoded body, a JSON body that a rule parses as JSON (CRS does
  for `application/*+json` and AWS JSON types, with rules 901360 and 901370), or
  an XML body that a rule parses as XML (`@recommended-conf` rule 200000 does
  for XML content types), with more than `SecArgumentsLimit` fields, or XML
  attribute and text values (1000 by default), in any engine mode but `Off`
  (`inspection_reason=incomplete`, `inspection_complete=false`). With
  `@recommended-conf`, its rule 200005 answers 400 first;
* 413 for a request with more than `SecArgumentsLimit` cookies (1000 by
  default), counted across all its `Cookie` headers, or with another reading of
  a cookie that finds no room, such as 501 cookies in double quotes (see
  [`REQUEST_COOKIES`](../coraza/README.md#behavior-changes)), in any engine mode
  but `Off`, `DetectionOnly` included, also when the request ends at its headers
  (`inspection_reason=incomplete`, `inspection_complete=false`), whatever
  `SecRequestBodyAccess` says. With `@recommended-conf` and `SecRuleEngine On`,
  its rule 200004 answers 400 first;
* 415 for every request whose `Content-Encoding` names anything but
  `identity`, such as `gzip` or `br`, with or without a body, in any engine mode
  but `Off` (`inspection_reason=unsupported`): the engine cannot read a
  compressed body.

To read larger forms, raise `SecArgumentsLimit`; a multipart body of more than
1000 parts fails the request body processor whatever its value. To accept larger bodies, raise
`SecRequestBodyLimit`, up to its maximum of 16777216, together with Envoy's
buffer limits (see
[Required Envoy configuration](#required-envoy-configuration)), or set
`SecRequestBodyLimitAction ProcessPartial` to inspect only the first
`SecRequestBodyLimit` bytes of a body of up to 16 MiB
(`inspection_reason=body_partially_inspected`). A policy that leaves request
body access on, as it is by default, cannot set `SecRequestBodyLimit` above
16777216: Envoy rejects the configuration and the filter logs, for example:

```text
envoy-coraza: rejected plugin configuration: policy "main" cannot run on this host: SecRequestBodyLimit is 20000000 bytes, over the 16777216-byte WASM ceiling
```

Lower the limit, or add `SecRequestBodyAccess Off` if the policy is not meant to
read bodies.

To let a host's bodies through uninspected, write `SecRequestBodyAccess Off` in
its policy, or serve the endpoints that need it from a host of their own with
such a policy. To do so only for some requests, add a phase-1 rule with
`ctl:requestBodyAccess=Off` scoped to the paths that need it, here multipart
uploads to `/upload` and bodies sent to `/import` with a `Content-Encoding`
header, whatever its value:

```text
SecRule REQUEST_FILENAME "@streq /upload" "id:1,phase:1,pass,nolog,chain"
  SecRule REQUEST_HEADERS:Content-Type "@beginsWith multipart/form-data" "ctl:requestBodyAccess=Off"
SecRule REQUEST_FILENAME "@streq /import" "id:2,phase:1,pass,nolog,chain"
  SecRule &REQUEST_HEADERS:Content-Encoding "@gt 0" "ctl:requestBodyAccess=Off"
```

**Do not key such a rule only on request headers**, such as the content type or
the presence of a `Content-Encoding`: the client chooses them, so any client
could switch body inspection off for any request, attacks included, by sending
its fields as `multipart/form-data` or adding `Content-Encoding: identity`. The
path decides which backend endpoint gets the unread body, so scope the rule by
path, and by method if that narrows it.

`SecRuleEngine Off` passes the request before the filter refuses upgrade
requests with 501, so turning the engine off for a host is the way to let
WebSockets through. A plain `CONNECT` carries no path, so the filter refuses it
with 503 (`inspection_reason=incomplete`) in every engine mode; one whose
authority selects no policy is handled as any such request (421 by default).

## Request trailers

No rule sees a request trailer: the engine has no variable for one, and phase 1
has run before it arrives. The filter therefore refuses a request with at least
one trailer field with 400, `inspection_reason=unsupported` and
`terminal_outcome=unsupported`. This covers HTTP/2 trailers and HTTP/1.1 chunked
trailers, which Envoy passes on only with `enable_trailers`. The refusal applies
in `DetectionOnly` too; a request the filter does not inspect, under
`SecRuleEngine Off` or `"unmatched_authority": "allow"`, keeps its trailers. **A
client that must send trailers needs the top-level setting
`"request_trailers": "allow"`** (the other accepted value is `"reject"`, the
default): it forwards them uninspected and logs a configure-time warning.
Standard gRPC clients send no request trailers.

A body the filter still holds goes through phase 2 first, so its rules match and
log as without trailers, and a denial or another refusal of the body keeps its
own status and outcome instead of the 400. If the body was cut by its limit or
its processor failed and no rule denied it, the 400 keeps that
`inspection_reason`: `body_partially_inspected` or `request_body_not_inspected`.

With `SecRequestBodyAccess Off` the headers and body are already released when
the trailers arrive. The refusal then resets the upstream request, so the
trailers are not forwarded, but it cannot undo what a streaming backend has
already processed, and `inspection_reason` is `request_body_not_inspected` when
body bytes went through. If the client already has response headers, Envoy ends
the stream instead of answering 400. If the inspection of the response was
already complete, the health properties keep that outcome, and only the decision
warning, sampled after the first in each generation, reports the refusal.

This setting does not change response trailers. No rule sees them either, but they
pass, because gRPC carries its status in them.

## Refused responses

The filter holds the headers of every response whose body it inspects until
the body's verdict, so nothing of a response it refuses has reached the client.
With `SecResponseBodyAccess On` it inspects the types that `SecResponseBodyMimeType`
names, `text/plain` and `text/html` without one.
It refuses a response with a local reply at the moment it decides, at the
response headers, in a body chunk, at the end of the body or at its trailers:

* a rule that interrupts in phase 3 or 4, with the rule's status;
* a response of an inspected type with a `Content-Encoding` other than
  `identity`, even one with no body such as a `HEAD` response, a body over
  1 MiB, or a body the memory budget stopped its parser in (see
  [Body memory budget](#body-memory-budget)), with 502;
* a response whose rules the memory budget stopped (see
  [Body memory budget](#body-memory-budget)), with 502;
* a body that the root's 64 MiB of retained body memory has no room for, with
  503;
* a `101` upgrade response, with 501;
* a response the filter cannot read, with 502 or 503.

Every reply carries `cache-control: no-store`, has no body, and the filter sets
no `content-type` on it, whatever refused the response, so a client sees the
status, and a redirect's `location`, and nothing of the reason. Envoy adds
`content-type: application/grpc` to the reply to a gRPC request, and a
`local_reply_config` with a `body_format` on the HTTP connection manager can add
a body. A client never sees the reason: the outcome is in the connector's
decision warnings and its filter state (see [Observability](#observability)).
Envoy sends a local reply issued on the response path straight to the client,
without running the encoder filters, so headers that other filters add on the
response path, such as security headers, are absent on a refused response. The reply
ends the stream, so a request body still arriving never reaches the backend
(see [Request body access](#request-body-access)). After the reply the filter
releases nothing more of the upstream response or of the request, even when
the reply could not be sent. A phase-3 rule, and a phase-4 rule that the
engine runs at the response headers (because the response has no body, its
body is not inspected, or the rule reads only response-header variables),
refuses the response there.

For a gRPC request, one whose `content-type` is `application/grpc` or starts
with `application/grpc+` (the match is case-sensitive, and
`application/grpc;charset=utf-8` does not match, so its refusal keeps the HTTP
status), Envoy turns every local reply into a trailers-only gRPC response:
HTTP 200 with `grpc-status` set from the reply's status, so a rule's 403
becomes `grpc-status: 7` (`PERMISSION_DENIED`) and the 502 of a body the filter
could not read becomes `grpc-status: 14` (`UNAVAILABLE`). The reply has no
body, so it carries no `grpc-message`. A client sees the
refusal as a gRPC error, but monitoring that counts HTTP statuses sees 200, not
the status the rule chose.

A `redirect` reply carries the rule's target as `location` only when the
target is not empty and holds no control byte; otherwise the filter answers 403
without `location`. The engine already percent-encodes control bytes that a
macro brings into a target (see
[Behavior changes](../coraza/README.md#behavior-changes)), so a target such as
`/login?next=%{ARGS_GET.next}` cannot split the reply's headers, and an empty
target is what a macro that expands to nothing leaves. For such a target the
client gets 403 while the interruption properties keep the engine's
`action=redirect` and report the actual reply `status=403`.

Envoy's own reply to a request the filter still holds, such as the 408 of
`request_timeout` or `stream_idle_timeout`, reaches the client as Envoy wrote
it. The filter reports that stream as `inspection_complete=false`,
`inspection_reason=incomplete`, `terminal_outcome=incomplete`, and keeps the
request held, so the rest of its body never reaches the backend.

## Body memory budget

Each Proxy-Wasm root context allows its streams 64 MiB of retained body memory (the constant
`MAX_ROOT_RETAINED_BODY_BYTES` in `envoy-coraza/src/stream.rs`, not a setting), and Wasm linear memory never shrinks, so
what a body makes the engine allocate while it is parsed sticks to the VM. Before it parses a request or response body
the filter therefore gives the engine what the root has left (`Transaction::set_body_memory_budget`), less what this
stream already holds: the host's buffer and the guest's copy of the body, the engine's buffer (the prefix of the body
that `SecRequestBodyLimit`/`SecResponseBodyLimit` retains, not all of what the host holds) with whatever the transaction
held before the body (`ARGS`, `TX`, matched rules), and the copy of that prefix the processor keeps beside its parse:
the raw body of a URL-encoded or raw body, the JSON text of a JSON body. XML and multipart bodies keep no such copy. A
copy that is made before the parse and does not fit the root is refused with 503, as any retained-body overshoot is.

The XML, JSON, URL-encoded and multipart processors stop at the budget keeping what they accepted. What follows
differs by direction:

* **Request.** `REQBODY_ERROR` is set and the body-phase rules run on what was parsed, so a rule that denies on the
  error still answers first: `@recommended-conf` rule 200002 answers 400. Where the host refuses file uploads, a
  multipart body that the parser stopped in, for the budget or because a part was malformed, or that
  `SecRequestBodyLimitAction ProcessPartial` cut before its closing delimiter, is refused with 413 after the body-phase
  rules ran if none of them denied it, since the part it did not read, or the bytes the limit discarded, could be an
  upload. Otherwise the connector itself refuses a body the budget stopped with 503 (`inspection_complete=false`,
  `inspection_reason=body_memory_budget_stopped`), in every engine mode, `DetectionOnly` included: the part the parser
  did not reach was not inspected. A URL-encoded or JSON body of roughly 9 to 12 MiB reaches the budget on an idle
  root, and a smaller one of any kind, XML included, beside other streams that hold bodies.
  `SecRequestBodyLimitAction ProcessPartial` does not avoid it: the host still holds the whole body, so a 16 MiB XML or
  URL-encoded body whose 8 MiB prefix the engine keeps is refused on an idle root.
* **Response.** `RES_BODY_ERROR` is set, but `@recommended-conf` has no rule for it: rule 200002 reads only
  `REQBODY_ERROR`. The budget is a limit the connector imposes and not one of the policy's, so the connector itself
  answers a response whose parser stopped at it with a 502 local reply, unless a rule denied it first. A response body
  that merely does not parse (`RES_BODY_ERROR` for another reason) is left to the policy's rules.

The rules of the body phase draw on what the parse left of the budget, and the engine charges what they keep before it
allocates it: see the engine's [Body memory budget](../coraza/README.md#body-memory-budget) for what is charged and what
is not. The budget does not limit a custom body processor, and this connector registers none. A charge that does not fit
ends rule evaluation for the transaction, the phase 5 logging rules included, and the connector refuses the request with
503, or replaces the response with 502, in every engine mode, `DetectionOnly` included (`inspection_complete=false`,
`inspection_reason=body_memory_budget_stopped`, `terminal_outcome=incomplete`; a request whose retained body the root
cannot also hold is refused with the same 503 and reported `inspection_reason=retained_body_budget_exhausted`). A
`DetectionOnly` transaction is not marked as interrupted, so this telemetry is how the stop is seen there. The
`inspection_reason` is chosen in this order: `finalization_error`, `request_body_not_inspected` (a request body released
unread, or one a processor failed on), the first outcome the stream recorded, such as the `body_partially_inspected` of
a body `ProcessPartial` cut, and last the outcome that ended the stream. A stop in the request phase is reported
`body_memory_budget_stopped`, since it is refused before the cut is recorded; a stop in the response phase after any
earlier reason keeps that reason, and `terminal_outcome=incomplete` with `inspection_complete=false` shows the stop, as
`terminal_outcome=denied` shows a denial there.

CRS's `multiMatch` rules copy every `ARGS` value up front, and the engine charges that copy. A benign URL-encoded body
of more than about 10.7 MiB (a sixth of the root's 64 MiB: the copies of the body that the host and the connector hold,
what the parse keeps and that copy do not fit the root together) is therefore refused with 503 at CRS paranoia level 1.
The recommended `SecRequestBodyLimit` is 12.5 MiB, so the bodies from 10.7 to 12.5 MiB are the ones affected. This is
deliberate: a body that size is where the root's memory runs out, and a false positive is preferred to the engine
allocating past it. A deployment that must pass such bodies raises `MAX_ROOT_RETAINED_BODY_BYTES` and rebuilds
(`make build-envoy-wasm`), and pays for it in linear memory, which a worker never gives back.

The budget is not all that bounds an XML body: its values count against `SecArgumentsLimit`, and a document with
more stops at the limit as it stops at the budget, keeping the values before it, but with `ARGUMENTS_LIMIT_REACHED`
and `REQBODY_ERROR` set instead of the budget's telemetry. Rule 200005 of `@recommended-conf` answers 400; where no
rule denies, as in detection-only mode, the filter answers 413 as for any dropped argument, in every engine mode but
`Off`. The values after the stop were not inspected, so that refusal is reported as incomplete
(`inspection_reason=incomplete`, `inspection_complete=false`), and the body never reaches the backend; a rule that
denies first is reported as any denial is (`inspection_reason=denied`, `inspection_complete=true`), and the request
is refused as well.

A body processor that fails for another reason, an XML or JSON syntax error or a malformed multipart part, is different:
it sets `REQBODY_ERROR`, and the filter does not refuse the request itself: a rule of the policy has to deny it, on the
error, such as rule 200002 of `@recommended-conf` (400), or on the values the processor retained before it, which a JSON
or multipart body keeps (an XML document is dropped whole, with none). A request that a rule denies in the request body
phase is reported by its denial (`inspection_reason=denied`, `inspection_complete=true`), whatever the parser had read,
as for the stops above; a denial in the response phase, with the request body unread, is reported
`request_body_not_inspected`, as for any body released unread. Where no rule denies, the request passes: in
`SecRuleEngine DetectionOnly`, where rule 200002 cannot interrupt either, and in a policy that selects a processor and
has no rule on `REQBODY_ERROR`, such as one with its own `ctl:requestBodyProcessor=XML` rule and none of the baseline's.
A policy that includes only the CRS selects the JSON processor (never XML) and has no rule on `REQBODY_ERROR`, so a JSON
body error is let through there, reported `request_body_not_inspected`. A malformed multipart part is refused with 413
by the host's ban on uploads where the engine enforces, so that error passes in `DetectionOnly`. A URL-encoded body has
no error but the budget's. What the processor did not read was not inspected, an XML document being dropped whole with
none of its values kept and a JSON or multipart body keeping those it read before the error, so a request that passes is
reported as for a body released unread (`inspection_reason=request_body_not_inspected`, `inspection_complete=false`,
`terminal_outcome` and the status as for any request; see [Request body access](#request-body-access) and [Recommended
baseline](#recommended-baseline-recommended-conf)).

When a response processor drops fields at `SecArgumentsLimit`, rule 200012 of `@recommended-conf` denies the response
with 500. Without that rule, a permitted response still completes.
Filter state reports `inspection_complete=false`. The reason follows the precedence above. A finalization error
or an unread or failed request body takes priority over `body_partially_inspected`. For example, a request body
released unread keeps `inspection_reason=request_body_not_inspected` even if the response processor drops fields.
The `response_body_truncated` flag describes a byte limit only.

A body that `SecRequestBodyLimitAction ProcessPartial` cut is reported `inspection_reason=body_partially_inspected`,
also when its parse error comes from the cut, as a JSON body's does, since what the processor read before the error
stays inspected. An XML document that the parser refuses is dropped whole, so one that fails in the retained prefix, or
in a CDATA section the cut ends, is reported `request_body_not_inspected` as an uncut one is (`inspection_complete=false`
either way); a cut XML prefix that parses stays `body_partially_inspected`. A rule's denial and the connector's own
refusals answer first, as for any body.

An XML error that quotes the document (an undeclared entity, an invalid name, a declaration's version or encoding)
needs room in the budget for its message. Where the budget has none the parse stops for the budget instead, and the
connector refuses that with 503 as it does any budget stop, in every engine mode, `DetectionOnly` included, so a tight
budget does not turn such a refusal into a pass. The 503 is the connector's answer where no rule denies first: with
`@recommended-conf` enforcing, rule 200002 reads `REQBODY_ERROR`, which the stop sets, and can answer 400 first.

The check after the parse is the authority on what was retained and answers 503; a response whose rules the budget
stopped is replaced with 502 when that check fails first. Without a budget, which is the engine's default, the
processors refuse only what Go Coraza refuses, and the XML that the
[crate's behavior changes](../coraza/README.md#behavior-changes) list.

## Embedding the OWASP Core Rule Set

`make build-envoy-wasm-crs` downloads the CRS release pinned in the tracked
`envoy-coraza/crs.pin`, verifies its SHA-256, and builds `envoy_coraza.wasm`
with the tree embedded behind the non-default `embed-crs` feature. The fetched
tree stays in the gitignored `envoy-coraza/crs/` (`make crs-clean` removes it);
`make test-envoy-wasm-crs` fetches it and runs the embedded-CRS tests, and
`make run-envoy-crs` brings up the example Envoy with the CRS loaded and leaves
it running for manual requests. A build
with the feature on fails when the tree is missing, stale, or partial, so plain
`make build-envoy-wasm` is unchanged.

### Embedding a custom CRS tree

The build verifies the tree against the pin by release, tarball digest, and file
count — not per-file contents — so a locally modified tree embeds too:

```sh
make crs-fetch                                  # start from the pinned release
# ...edit or delete files under envoy-coraza/crs/rules/...
make crs-restamp                                # rewrites the marker's file count
cargo build --locked --release --target wasm32-wasip1 -p envoy-coraza \
    --features envoy-coraza/embed-crs
```

The marker keeps the pinned release and digest, so the artifact still reports
which release the custom tree is based on. `make crs-restamp` is only needed
when the edits add or remove files: `crs-fetch` replaces the tree when the
marker or the file count no longer matches, so content-only edits that keep
the count survive it — including the `crs-fetch` prerequisite of
`make build-envoy-wasm-crs`, which then embeds the edited tree. `make
crs-clean` is the way back to the pinned tree. The restamp keeps the release
provenance but not a record of the local edits; treat a custom artifact as
unreviewed content.

The embedded files live in their own `crs/` namespace, so a policy that already
includes `rules/*.conf` cannot pick up the CRS by accident. A wildcard-first
pattern such as `Include **/*.conf` intentionally does match the embedded `crs/`
namespace. The policy includes the recommended baseline first, as the CRS
setup file requires, and then the CRS files by name:

```json
{
  "directives_map": {
    "crs": [
      "Include @recommended-conf",
      "SecRuleEngine On",
      "Include crs/crs-setup.conf",
      "Include crs/rules/*.conf"
    ]
  },
  "default_directives": "crs"
}
```

The baseline already sets `SecRequestBodyAccess On` and
`SecRequestBodyLimit 13107200`. Without it, the filter's own defaults still
inspect request bodies (see [Request body access](#request-body-access)), but
no rule refuses a body the engine cannot parse.

From CRS 4.31.0, a policy that sets `tx.allowed_methods` or
`tx.allowed_http_versions` must wrap each entry in pipes, with a space between
entries. The old space-separated form makes rules 911100 and 920430 match every
request. The embedded defaults already use the new form. For example, to allow
`PUT` and only HTTP/1.0, HTTP/1.1 and HTTP/2, set both between
`Include crs/crs-setup.conf` and `Include crs/rules/*.conf`:

```
SecAction "id:100001,phase:1,pass,nolog,\
    setvar:'tx.allowed_methods=|GET| |HEAD| |POST| |OPTIONS| |PUT|',\
    setvar:'tx.allowed_http_versions=|HTTP/1.0| |HTTP/1.1| |HTTP/2|'"
```

A `directives_map` entry is one JSON string, so write the line break after the
backslash as `\\\n` there, or write the directive on one line without the backslashes.

The embedded tree differs from upstream CRS in one file:
`crs/rules/REQUEST-905-COMMON-EXCEPTIONS.conf` is a comment-only stub. Upstream
rules 905100 and 905110 are Apache exceptions that only ever remove inspection:
for a loopback `REMOTE_ADDR` and the request line `GET /` (905100) or, with a
`User-Agent` ending in `(internal dummy connection)`, `GET /` or `OPTIONS *`
(905110), they remove every CRS rule from the transaction and turn its audit
record off. Envoy never sends such requests, and
behind a proxy the client can choose `REMOTE_ADDR`. **The embedded CRS does not
honour rules 905100 and 905110.** A configured `rule_data` entry named
`crs/rules/REQUEST-905-COMMON-EXCEPTIONS.conf` replaces the stub, as for any
embedded file. The build fails when a CRS release no longer has that file, so an
upgrade that renames it is noticed.

A configured `rule_data` entry whose normalized name matches an embedded file
overrides that file. Without the `embed-crs` feature the same directives work,
but the deployment must supply `crs/crs-setup.conf` (the release's
`crs-setup.conf.example`, which the feature-on build maps automatically) and
the complete `crs/rules/*.conf` **and** `crs/rules/*.data` set through the
`rule_data` config key; a partial set either fails to compile (missing `.data`
files) or cannot block (missing the blocking evaluation rules). Such a set
keeps upstream rules 905100 and 905110: neutralise them, with a comment-only
`crs/rules/REQUEST-905-COMMON-EXCEPTIONS.conf` entry, as the embedded stub is,
or with `SecRuleRemoveById 905100 905110` after the `Include` of the rules (see
[CRS rules 905100 and 905110](../coraza/README.md#crs-rules-905100-and-905110)),
or at least keep `use_remote_address: true`, so that no client chooses a
loopback `REMOTE_ADDR`.

The fetched tree carries the upstream CRS Apache-2.0 `LICENSE`, and a
feature-on build embeds it with the rules as `crs/LICENSE`.

The embedded tree uses about 50 of the 1024 `rule_data` file slots and about
0.9 MiB of the 8 MiB total budget in a feature-on build. The configured
generation logs the embedded CRS version once at configure time.
