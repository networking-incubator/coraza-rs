# Coraza Rust crate

`coraza` is a separate Rust implementation based on the original Coraza. It
provides SecLang parsing, request and response phase processing, and audit
logging. It is not the upstream Go implementation. The `exec`, `initcol`, and
`expirevar` action effects are not implemented.

## Recommended configuration

[`coraza.conf-recommended`](coraza.conf-recommended) is the recommended engine
configuration of Go Coraza v3.9.0 (Copyright 2022 Juan Pablo Tosso and the OWASP
Coraza contributors, Apache-2.0), with the same rules and the differences the
[ledger](conformance/difference-ledger.md#recommended-configuration) lists. The
text is also available as `coraza::seclang::RECOMMENDED_CONF`:

```rust
use coraza::{
    Waf,
    seclang::{Parser, RECOMMENDED_CONF},
};

fn waf() -> Result<Waf, Box<dyn std::error::Error>> {
    let mut parser = Parser::new();
    parser.from_string(RECOMMENDED_CONF)?;
    parser.from_string("SecRuleEngine On")?;
    Ok(parser.into_waf()?)
}
```

Load it before any rule set, the OWASP CRS included, then turn blocking on: like
upstream, it starts in `DetectionOnly`. Its rules are the fail-closed baseline for
the engine's error flags. The CRS reads none of these flags, so without the
baseline a body the engine could not parse is neither inspected nor blocked:

- 200002 denies a request whose body processor failed (`REQBODY_ERROR`).
- 200003 denies a multipart body that failed strict validation
  (`MULTIPART_STRICT_ERROR`).
- 200007 denies a multipart `filename*` in a charset other than `utf-8`,
  `iso-8859-1` and `us-ascii`, and 200016 a quoted part name that holds a
  `filename` parameter.
- 200010 and 200011 deny a `Content-Type` with a charset outside a short list, or
  with two. **Forms sent as `shift_jis`, `gb2312` or `windows-1251`, say, need
  their charset added to rule 200010.**
- 200013 denies several `Content-Type` headers.
- 200012 denies with 500 a response whose JSON values were dropped at
  `SecArgumentsLimit`.
- 200004 and 200005 deny a request whose arguments or cookies were dropped at
  `SecArgumentsLimit` (`ARGUMENTS_LIMIT_REACHED`).
- 200009 denies a request target that does not parse (`URI_PARSE_ERROR`), one
  with a raw `#` and a `scheme:rest` one included.
- 200000, 200001 and 200006 select the XML and JSON body processors, which the
  engine does not pick from the content type on its own.

The file sets `SecRequestBodyInMemoryLimit` and `SecDataDir`, which need a
filesystem. The envoy-coraza filter embeds a copy without those two directives,
and without its `SecRuleEngine DetectionOnly`, as `@recommended-conf`.

### CRS rules 905100 and 905110

CRS rules 905100 and 905110 are Apache exceptions that remove every CRS rule,
and the audit record, for a loopback `REMOTE_ADDR` and the request line `GET /`
(905100) or, with a `User-Agent` ending in `(internal dummy connection)`,
`GET /` or `OPTIONS *` (905110). Behind a proxy the client may choose that
address, and no proxy sends such requests itself. An embedder that loads the
CRS reads its files into a `Memory` first — every file below the CRS root,
named relative to it — installs it with `Parser::with_rule_data`, and the
include names below resolve there:

```text
Include crs-setup.conf
Include rules/*.conf
SecRuleRemoveById 905100 905110
```

The removal must come **after** `Include rules/*.conf`: placed before it,
for example in `crs-setup.conf`, it removes nothing, because the rules do not
exist yet. The envoy-coraza build with the embedded CRS already replaces the
file that holds them with a comment-only stub; a deployment that supplies the
CRS through `rule_data` adds the removal itself.

### Full URL as request target

For a target such as `http://admin.example/x`, a server must use the host in the
URL and ignore `Host` (RFC 9112, section 3.2.2). The engine keeps the `Host`
that the integration passes. If that is the client's header, a rule on
`REQUEST_HEADERS:Host` does not see `admin.example`, and neither the recommended
configuration nor the CRS compares the two hosts. If full URLs can reach the
engine, add a rule that denies a request when they differ:

```text
SecRule REQUEST_URI_RAW "@rx ^[A-Za-z][A-Za-z0-9+.-]*://(?:[^/?#]*@)?([^/?#]*)" \
    "id:1000,phase:1,deny,status:400,capture,chain,msg:'Host differs from the request target'"
    SecRule TX:1 "!@streq %{REQUEST_HEADERS.Host}"
```

The rule needs `Host` as the client sent it. An integration that replaces it
with the host in the URL, as Go's `net/http` does, has nothing to compare: the
rule never denies a mismatch, but rules on `Host` see the host in the URL.

It also denies a full URL without a `Host` header. The comparison is exact, so
`example.com:80` and `Example.com` both differ from `example.com`. With several
`Host` headers it reads the first one.

## Extension seams

| Seam | Registration/API | Contract |
| --- | --- | --- |
| Operators | `Parser::register_operator` | [Operators](#operators) |
| Transformations | `CustomTransformation`, `Parser::register_transformation` | [Custom transformations](#custom-transformations) |
| Actions | `CustomAction`, `Parser::register_action` | [Custom actions](#custom-actions) |
| Audit writers and formatters | `Parser::register_audit_log_writer` / `register_audit_log_formatter` | [Audit logging](#audit-logging) |
| Body processors | `BodyProcessor`, `Parser::register_body_processor` | [Custom body processors](#custom-body-processors) |
| Rule observer | `Parser::on_rule` | [Rule observer](#rule-observer) |

These host implementations run synchronously in the engine. Review each
section's execution, lifetime, and trust-boundary constraints before registering
custom code.

## FIPS build profile

The `hash-transformations` feature (enabled by default) provides the `t:md5`
and `t:sha1` transformations. The `fips` Cargo feature makes both return their
input unchanged, with `changed == false` and an error (`md5 transformation is
unavailable in FIPS 140-3 mode` or `sha1 transformation is unavailable in FIPS
140-3 mode`) that is reported at the debug logger's warning level for each
argument evaluation. It is a build profile, not runtime `GODEBUG=fips140`
detection. Use `--no-default-features --features fips` for a digest-free FIPS
build (for example,
`cargo test -p coraza --no-default-features --features fips`). Cargo features
are additive, so plain `--features fips` keeps the default hash dependencies
but still selects FIPS behavior. Disabling default features without `fips` also
omits the hashes, which then return a build-feature error.

## Multiphase evaluation profile

Set `WafConfig::multiphase_evaluation` before compiling rules to let a rule run
in an earlier processing phase when its variables are already available. This
runtime, per-WAF setting is the equivalent of Go Coraza's
`coraza.rule.multiphase_evaluation` build tag; it is not a Cargo feature or a
per-transaction switch. The default is `false`, preserving the ordinary
phase-matched evaluation behavior. A compiled rule set cannot be paired with a
WAF config that changes this setting.

Only a rule that can do no more than interrupt, log and add a number that is not
negative to a `TX` name (`capture` and `severity` also act early, which no rule
can see: captures are cleared before each rule, and a reader of
`HIGHEST_SEVERITY` keeps its place) runs before its own phase. It can then see
only part of its targets, so it can block a request that passes with multiphase
off, or add more than once. Any other rule waits for its phase: one
with `allow`, `skip`, `skipAfter`, `setenv`, a host action, a `ctl` that
removes rules or targets, sets the rule engine or is about a request or response
body, or any other `setvar` (a text, a subtraction, a value from the request, a
name with a macro, the sum of a `TX` name that can hold a text). So does a rule
with a target that reads its own `MATCHED_VARS`, `MATCHED_VARS_NAMES` or
captures (`TX:0` to `TX:9`).

A rule that could run early still waits for its own phase when a rule that
runs before it as written would then run after it, and that rule:

- has an `allow`, a `ctl:ruleEngine`, or a `skip` or `skipAfter` on request
  data that is ready before its phase;
- has a `ctl` that removes rules or targets by the id, a tag or the message of
  the rule, or by a range of ids;
- writes a `TX` name that the rule reads, or sets one that it adds to;
- reads a `TX` name that the rule adds to, other than as the whole operand of a
  sum (`setvar:tx.a=+%{tx.b}`).

Nor does a rule run early that adds to a `TX` name whose larger number can let a
request through. That is a name that a rule of phases 1 to 4 tests with another
operator than `@gt` or `@ge` (a negated one included), after a transformation
other than `lowercase`, `uppercase` or a trim, or in a chain with a later link
that reads `MATCHED_VAR` or `MATCHED_VARS`, reads with a key regex or without a
key, expands in an operator argument, or reads while it can also do more than
block, log and add; what such a name is summed from, or what decides an addition
to it, counts too. In a rule set with over a million pairs of a `TX` key regex
target and a use of a name, such a target counts as reading every name, so that
loading stays fast.

Rules share more than `TX`: no rule runs early past one with `@restpath`, a
custom operator, `setenv` or a host action, nor past or before one of phases 1
to 4 that reads `HIGHEST_SEVERITY`, or `MATCHED_VAR` or `MATCHED_VAR_NAME` in its
first link, so with such a rule in phase 2 the rules after it block in their own
phase instead of early.

A phase 5 rule that reads `MATCHED_VAR` or `MATCHED_VAR_NAME` may see another
match than without multiphase evaluation; phase 5 cannot stop a request.

A rule also waits for the variables that `%{...}` reads in its operator argument
and actions, at most until its own phase, where it reads what is filled later as
empty, as without multiphase evaluation. `@validateSchema` waits in the same way
for the body documents it reads. A rule that waits for its phase, and every
phase 1 rule, reads `ARGS` whole, in the order of the collection: the values of
one name together. With the body, a phase 1 rule without a chain reads only what
the body added to it, as `ARGS_POST`. A rule with an `ARGS` or `ARGS_NAMES`
target that uses its own matches (`MATCHED_VAR`, `MATCHED_VARS` or their names)
or captures, in a later link or in an action other than `msg` and `logdata`,
waits too, so that the names and the last match are those it has without
multiphase evaluation. A later link that tests all of `MATCHED_VARS`, without a
key, count or exclusion, is not such a use: it asks whether any matched value
passes, so what passes on a part of the values passes on all of them. What is
filled after its own phase it reads again in that later phase. There it
interrupts and logs, and its `setvar`, `setenv`, `allow`, `skip` and `ctl`s
about rules or bodies do nothing and its `@restpath` adds no path arguments;
captures and the `ctl`s for the audit and debug logs still apply and a host
action runs in full. Later rules do not see its `MATCHED_VAR` or severity in
`HIGHEST_SEVERITY`, which the audit entry still has. What a `skipAfter`, an
`allow` or an interruption passes over in an earlier phase, a rule reads in its
own, and `skip` counts the rules of its own phase, including those excluded at
runtime. `skipAfter` resumes after the named marker or rule ID. An exact
marker label takes precedence over a rule ID with the same name. A rule removed
at load time retains its position as a `skipAfter` target in directive order
without counting toward `skip`. An unresolved skip ends with the phase.

A phase 1 rule on body data, or a phase 2 rule on response data, reads it late
and still blocks before an `allow`, a rule removal, a body `ctl` or its own
`ctl:ruleEngine=Off` that waits or is inert then. Multiphase off passes such a
request, so blocking is the safe side. A chain is not read again after its phase,
so write one on body data in phase 2. The `msg` and `logdata` macros of a rule
that runs early show what is set at that moment; no rule waits for log text.

A `ctl` for the logs holds no rule back. Neither does a `skip` or `skipAfter`
unless it reads request data that is ready before its own phase, so one on `TX`
or on the body in phase 2 holds nothing, and a rule after it can still interrupt
early.

A `ctl` about a body has no effect once that body is past, with or without
multiphase evaluation, and the parser warns of it: write one about the request
body in `phase:1` (the default is phase 2), and one about the response body
before phase 4. Score body data in phase 2: a phase 1 rule reads the body only
after its own phase, where its `setvar` does nothing.

A chain runs only in its own phase when a link before the last has a `setvar`,
`setenv` or custom non-disruptive action, when it has a `SecAction` link, when a
link fills after the phase of the rule, or when its rule has no id. Any other
chain can run in more than one phase, and add in each. Write such a chain in
phase 1 or 2 when it must stop a request before the backend. A known limit: a
chain that uses its own last match or a count, and whose head mixes early data
other than `ARGS` with data that fills later
(`REQUEST_HEADERS:a|REQBODY_PROCESSOR`), can run early on the early part and
block a request that passes without multiphase evaluation.

## Debug logging

`SecDebugLog` selects an append-only path; `/dev/stdout` and `/dev/stderr` select
the standard streams. `SecDebugLogLevel` accepts levels 0 through 9: 0 disables
logging, 1-3 enable error/warn/info, 4-8 enable debug, and 9 enables trace.
The default is 0. Parsing and compiling a policy do not open the debug sink;
`Waf::activate` opens it explicitly, or the first enabled event opens it lazily.
An open failure is returned by `Waf::activate` and is also available through
`Waf::debug_log_error`.

`ctl:debugLogLevel=N` changes the threshold only for the current transaction.
Hosts can supply a `DebugLogger` with `Parser::with_debug_logger` or
`Waf::with_debug_logger`; the configured level still filters its events. Debug
events do not include request values by default. Trace logging can include
matched/argument values, body processor error details, and interruption details,
so enable it only when that data may be written to the selected sink.

Debug logger calls are synchronous on the request thread. The built-in `Writer`
holds its shared sink lock while opening and writing, so a slow or blocked sink
(including a full stdout/stderr pipe) blocks that transaction and serializes
other transactions sharing the writer. `Writer` is intended for development and
diagnostics, not high-throughput production logging. Hosts that cannot tolerate
this must provide their own buffered or asynchronous `DebugLogger`.

## Audit logging

Configure audit logging through SecLang:

```text
SecAuditEngine RelevantOnly
SecAuditLog /var/log/coraza/audit.log
SecAuditLogFormat JSON
SecAuditLogParts ABFHKZ
```

For `SecAuditLogType HTTPS`, `SecAuditLog` is the endpoint URL instead of a
path, for example `SecAuditLog https://collector.example/audit`.

Parsing and compiling a policy does not activate its audit resources:
`Parser::compile` validates the configuration and returns a `Waf` without
creating or connecting audit files or sockets, so a candidate policy can be
discarded safely. `SecUploadDir` and `SecUploadKeepFiles` do not exist in this
engine: a policy cannot confine or check an upload directory. With the default
`WafConfig`, a native build writes uploads to the process' temporary directory
at request time; a WASI build with an empty `upload_dir` stores no files and
flags every file part as a strict error, and an embedder can set
`WafConfig::upload_dir` to use another directory. The built-in multipart
processor makes a write failure there a strict error that the recommended
configuration blocks; a custom body processor sets the body error, which rule
200002 blocks on requests.
`Waf::activate` opens the writer explicitly, retries a failed activation
immediately, and is idempotent. The first `Transaction::finish` that writes an
entry also activates it. A failed activation is memoised: `finish` reports it,
later transactions keep reporting it while the retry window is open, and the
next attempt after the window retries. The window starts at 30 seconds and
doubles after every failure up to five minutes, so a sink that stays down costs
at most one attempt per window. `Waf::new_transaction` never opens a sink, so a
connector's request path does not pay for a dial. `Waf::activation_error()`
returns the last failure with its `io::ErrorKind`, and `Waf::activate` returns
the dial error itself with its kind: a writer that cannot be opened is not a
configuration error. `Parser::into_waf` is an alias for `Parser::compile`.

The supported formats are `Native`, `JSON`, `JSONLegacy`, and `OCSF`. The
supported writers are serial files or standard output/error, concurrent
files, syslog, and HTTP(S) endpoints. The formatted audit timestamps, the
concurrent audit file names and the `TIME`, `TIME_DAY`, `TIME_HOUR`,
`TIME_MIN`, `TIME_MON`, `TIME_SEC`, `TIME_WDAY` and `TIME_YEAR` variables use
the process local time zone, as in Go Coraza: the zone named by `TZ` at
startup, or the one `/etc/localtime` records. The JSON `unix_timestamp`, the
OCSF `time`, `start_time` and `metadata.logged_time`, and `TIME_EPOCH` remain
absolute epoch values.

Embedders can register parser-scoped `AuditLogFormatter` and `AuditLogWriter`
implementations with `Parser::register_audit_log_formatter` and
`Parser::register_audit_log_writer`. Names are case-insensitive, and a custom
registration wins over a built-in name. Register each name **before** calling
`Parser::from_string` on directives that select it: `SecAuditLogType` and
`SecAuditLogFormat` are resolved during parsing. If parsing fails because a name
is unknown, register it and re-parse the selecting directives; later registration
does not revise a failed or already-parsed selection. These registrations are
parser state, not `WafConfig` fields: `WafConfig` equality compares configuration
only, so two WAFs with equal configs can use different custom implementations.

**Security:** `SecAuditLogParts` controls what built-in formatters serialize; it
is **not a confidentiality boundary** for custom formatters or writers. Custom
code receives the full `AuditLog` entry, including `ARGS` even when those parts
are not selected. The host is trusted code and must redact sensitive data itself.
The writer factory receives the resolved `WafConfig` and is called only on
`Waf::activate` or the first audit write; it must not open a file or socket
before then. Writers receive the `AuditLog`, its already-formatted bytes, and the
MIME type declared by the formatter that produced those bytes.
That MIME type must remain stable for the formatter's lifetime: built-in sinks
capture it at activation and pair it with later bytes. A formatter that varies
its MIME type violates the contract; debug builds check this for custom writers.
The engine drops a writer with its audit logger and does not call fallible
teardown; a host that needs fallible teardown must own the sink outside the
`AuditLogWriter` trait. This crate supplies no custom writer for WASI; an embedder
must provide one that avoids filesystem and socket calls.

`SecAuditLogType HTTPS` requires the `https-audit` crate feature; without it the
WAF is built with that writer rejected, never silently replaced by another one.
With the feature, each entry is POSTed to `SecAuditLog` with a one-second
timeout, as in Go Coraza. The target must be an absolute `http://` or
`https://` URL with a host; anything else is rejected when the WAF is built.
This is stricter than Go Coraza, which accepts such a target at init and only
fails when the first entry is written. Entries sent to a plaintext `http://`
target are not encrypted.

The feature uses `rustls` with the compiled-in Mozilla root bundle
(`webpki-roots`), not the host trust store. Certificates issued by a private CA
that is installed only in the host trust store are therefore not trusted; use
an endpoint with a public-CA certificate or terminate TLS at a local proxy.
Redirects are followed as in Go Coraza, except that a 307 or 308 response fails
the write instead of re-POSTing the entry.

Call `Transaction::finish` after response processing when the caller needs to
observe the terminal outcome. It writes the audit entry at most once: a
successful write makes later calls return `Ok(())` without writing again, and a
failed write is stored and returned by this and every later call; the
transaction layer never retries it. The syslog writer below that layer still
reconnects and re-sends one frame after a write failure, so such a sink may
receive an entry twice. `Transaction::process_logging` remains as an alias, so
it also removes temporary upload files and returns their cleanup errors.
Dropping a transaction calls `finish` and ignores its error.
`Parser::on_error_log` provides a synchronous callback for matched rules with
the `log` action and for engine stops (see [Engine events](#engine-events)); use
`MatchedRule::error_log` to format the Coraza-compatible line.

`finish` also removes temporary upload files unless `WafConfig::upload_keep_files`
keeps them: `On` keeps all files and `RelevantOnly` keeps them only when a matched
rule has the `log` action enabled, excluding `nolog`. An embedder keeping files must
also set `WafConfig::upload_dir`, as validation refuses retention without a
directory. A removal failure is
returned from `finish`, as Go Coraza's `Close` does, and cleanup is not retried
on a later call. The default, `Off`, deletes every temporary file.

`WafConfig::audit_log_connect_timeout` and `audit_log_write_timeout` are opt-in
deadlines for the syslog writer, with no SecLang directive. The connect
deadline covers TCP targets and their reconnect; the write deadline covers TCP,
UDP, and Unix sockets where the platform supports a write deadline. DNS
resolution is bounded by neither deadline: a resolver that never answers keeps
the writer call blocked. File writes have no deadline, because a regular file
write cannot time out, and neither Go nor this crate adds one. HTTPS keeps its
one-second whole-request timeout regardless of these settings.

An unset connect deadline means two different things. `Waf::activate` is the
explicit path and keeps Go's unbounded dial. Activation triggered by
`Transaction::finish` is on a request thread, so it applies five seconds when
no deadline is configured: a blackholed syslog peer would otherwise park that
thread for the kernel's SYN timeout, about two minutes. This is a deliberate
safety deviation from Go Coraza, whose dial is unbounded.

Body capture is bounded by the configured request and response body limits.
Review the selected parts and storage permissions before enabling audit logging
for sensitive traffic.

The error line of a rule (`MatchedRule::error_log`, and part `H`'s per-message
error line) cuts the first match's `msg` and `data` at 280 bytes, as Go does,
and the request `[uri]` at 1 KiB, followed by `[+N uri bytes]` when it was cut
(the whole request line stays in part `B`). For the other matches that have a
message or data it lists the first eight `[msg_match_N ...] [data_match_N ...]`
pairs and, when more remain, ends with `[+N more matches]`. Go lists every pair
and the whole URI. These limits do not shorten the line of a rule with at most
nine matches and a URI of at most 1 KiB. Part `K` lists every match with its own
`msg` and `logdata`. A parser that needs every match's expanded `msg` and
`logdata` must read the JSON format: native part `K` writes only the rule text,
and JSONLegacy omits `logdata`. Every message of a rule carries this line, so
with these limits each line has a bounded size and the entry grows linearly with
the matches of one rule, where Go's entry is quadratic in them and, with a long
URI, proportional to the URI length times the matches. The message before the
fields has the escapes of a quoted field (`\"`, `\\`, `\n`, `\x01`), without the
quotes around it.

### Engine events

When the engine interrupts on its own, it records a synthetic `MatchedRule` with
rule ID 0, severity CRITICAL and the tag `coraza-rs/engine/<state>`. `<state>`
is one of `RequestBodyLimit`, `RequestBodyBuffer`, `RequestBodyBufferRead`,
`MultipartUploadBan`, `ResponseBodyLimit`, `ResponseBodyBuffer`,
`ResponseBodyBufferRead`, `RuleEvaluationMemoryBudget`, `OperatorNotInspected`
or `EventsOmitted` (the audit-only summary described below). Events are recorded
in `On` and `DetectionOnly` (not `Off`), read through
`Transaction::engine_events()`, and never added to `matched_rules()`. Each kept
event goes to the `Parser::on_error_log` callback and to audit parts `H` and
`K`. When `SecAuditLogRelevantStatus` is unset, `RelevantOnly` audits a
transaction that has one; when it is set, only the status decides. A transaction
keeps at most 16; later stops are only counted
(`Transaction::engine_events_omitted()`) and appear as that one extra audit
message, with no callback. Events carry empty client, server and URI fields on
purpose: their transaction ID is the key to correlate them with the request.
Consumers that filter on `rule_id > 0` drop these lines and must also accept ID
0 to receive them. Engine events do not raise `HIGHEST_SEVERITY` or the audit
entry's severity, so a transaction stopped only by the engine can report a lower
severity, or none. An `OperatorNotInspected` event names the rule whose operator
refused in its data (`rule <id>`).

## Custom transformations

Implement `coraza::transformations::CustomTransformation` and register it with
`Parser::register_transformation`. Names are case-insensitive; a custom
registration overrides a built-in and a later registration replaces an earlier
one. Each `t:` action resolves when its rule is compiled, so later registrations
do not change existing rules or compiled WAFs. Implementations receive
untrusted input bytes. If a transformation returns an error, its output is
discarded, the previous value is kept, and the chain continues. Custom
transformations run synchronously on the request path. The engine enforces
neither a timeout nor an output-size bound, and a transformation can panic or
block its caller. Registrations must be trusted host code; the host must bound
its own work and output and avoid panics.

## Custom actions

Implement `coraza::actions::CustomAction` and register a factory with
`Parser::register_action`. Names are case-insensitive; a custom action overrides
a built-in name except for the metadata-only names, which are reserved and for
which registration returns an error: `accuracy`, `auditlog`, `capture`,
`chain`, `id`, `log`, `logdata`, `maturity`, `msg`, `multimatch`, `noauditlog`,
`nolog`, `phase`, `rev`, `severity`, `status`, `t`, `tag`, and `ver`. The
factory resolves while each action is compiled, so later registrations do not
rewrite compiled rules.

`ActionType` chooses when the action runs (`Nondisruptive`, `Flow`, or
`Disruptive`); it does not restrict what the implementation can do. A custom
action receives read-only `RuleMetadata` and a mutable `Transaction`, and can
use `interrupt`, `allow`, `set_skip`, and `set_skip_after` for rule-flow effects.
Keep effects consistent with the declared type. Actions execute synchronously
on the request thread; the engine provides neither panic catching nor a
timeout, so register only trusted implementations that do not panic or block.

## Custom body processors

Implement `coraza::BodyProcessor` and register a factory with
`Parser::register_body_processor`. Names are case-insensitive, custom names
override built-ins when selected by `ctl:requestBodyProcessor` or
`ctl:responseBodyProcessor`, and each selecting rule captures the factory when
compiled. A later registration does not rewrite an existing rule or WAF.
Content-Type selection remains built-in (URLENCODED and MULTIPART); it never
selects a custom processor. `BodyProcessorOptions` supplies the transaction's
resolved MIME, argument and upload limits, upload directory/mode/retention policy,
and request/response truncation and data-error state. Recursion limits are
advisory for custom processors and enforced only by built-ins; a truncated body
passed to a processor is the prefix retained by the engine.
`truncated` means bytes were actually discarded; reaching a body limit at the
`>=` boundary can still set the direction's data-error flag. Processor errors
and reported names are capped at 256 UTF-8 bytes to retain useful diagnostic
context while bounding transaction and log storage.

Processors can publish arguments, files, XML paths, a processor name, and an
error through `BodyProcessorOutput`; they do not receive `Transaction` access.
Request arguments enter `ARGS_POST` and `ARGS`, response arguments enter
`RESPONSE_ARGS`, and XML values enter `REQUEST_XML` or `RESPONSE_XML` by
direction. File bytes are written by the engine to its private temporary-file
path and populate `FILES_COMBINED_SIZE` and, under the field name as for a
multipart body, `FILES`, `FILES_NAMES`, `FILES_SIZES`, `FILES_TMPNAMES`,
`MULTIPART_NAME`, `MULTIPART_FILENAME`, and `MULTIPART_PART_HEADERS`; the
processor cannot supply a path. Argument/file
limit drops follow the transaction's existing flags. A
processor error (returned or set with `set_error`) sets the corresponding
`REQBODY_*` or response body error variables while retaining output already
published. The engine caps cumulative output bytes at the applicable request or response
body limit; exceeding it stops further output, keeps output already accepted,
and sets the direction's data-error and body-processor error variables.
`set_processor` is host-reported and not authoritative: it may differ
from the name selected by `ctl`, and the reported name is also used in body-error
message prefixes.

Custom files cannot reproduce a built-in multipart file's wire part headers:
the deliberately narrow `add_file(name, filename, content_type, bytes)` API has
no raw-part-header input, so `MULTIPART_PART_HEADERS` contains only
`Content-Type: <content_type>`. Rules that depend on wire part headers, including
`Content-Disposition`, must use the built-in multipart processor.

**Security and host hazard:** factories and processors run synchronously on the
transaction path, with no timeout and no panic catching. The zero-argument
factory receives no body; the processor receives attacker-controlled body bytes.
Both must not panic or block indefinitely, and processors must bound their own
work and honor the supplied limits. File output is rejected on WASI until a
connector supplies a memory-backed sink.

## Rule observer

`Parser::on_rule` registers a parser-scoped host callback for rule metadata. It is
called synchronously after each top-level rule is inserted during parsing. A
chain starter is observed once; its member links are not. This reports insertion
events, not the final surviving set: with `skip_failed_directives`, a starter may
already have been reported before a later failed link discards the whole chain.
Rejected rules are not observed. Calling `on_rule` again replaces the previous
callback. The compiled `Waf` retains only its compiled rules; the observer does
not run after compilation.

The callback must not panic or attempt to mutate the rule set. The engine does
not catch a panic; partial parser state may remain, and unwinding from
`Parser::from_string` skips file/line restoration. Do not reuse a parser after an
observer panic.

## Operators

The default build compiles the built-in operators. Three upstream operators
live behind the `inspect-file`, `rbl` and `validate-schema` crate features,
with `host-operators` as the umbrella for the first two. Without its feature
the name is rejected when the `SecRule` is compiled, never silently mapped to
another operator:

- `inspect-file` adds `@inspectFile`, which runs a local program with the
  inspected value as its only argument. A first output byte other than `1`
  matches; for a run that stays within the 1 MiB output cap, a non-zero exit
  status does not. On Unix both streams share one socket, so the combined output
  keeps the program's write order like Go's `CombinedOutput`; other platforms
  use separate pipes and read stdout before stderr, so an over-cap verdict can
  be decided from stderr there. The 10-second deadline bounds the program and
  its exit wait: a killed program is reaped within a short grace, and one stuck
  in uninterruptible sleep is left to be reaped when the process exits rather
  than parking the caller. On Unix an abandoned reader is stopped and joined
  before the call returns; on other platforms a reader a surviving descendant
  keeps blocked is detached instead and holds one descriptor and at most the cap
  until the last write end closes. The retained output is capped at 1 MiB: an
  over-cap run keeps the collected prefix, and since Go's verdict is only the
  first output byte, that byte still decides it before the run is abandoned. The
  exit status is not consulted for an over-cap run, so a program that writes
  more than the cap and then exits non-zero matches here, where Go reads the
  whole output and returns false. A spawn failure, a read error, or a missed
  deadline reports `OperatorOutcome::NotMatched`, because Go returns `false` for
  every error, so a negated `!@inspectFile` matches on failure exactly as it does
  in Go. At most 64 runs execute at once in a process; a run above that cap
  reports `OperatorOutcome::NotInspected`, and with `SecRuleEngine On` the rule
  engine interrupts with status 500 rather than treating the value as clean;
  `DetectionOnly` records that as a would-be interruption. The value is raw bytes on
  Unix and converted lossily elsewhere. An empty or whitespace-only program is
  rejected when the rule loads, where Go accepts it and fails on every value.
- `rbl` adds `@rbl`, which resolves a DNS blocklist. It queries A/AAAA records
  only: it does not read the TXT record, set `TX.httpbl_msg`, or copy the
  message into capture 0, so an address with a record but no TXT entry matches
  here where Go reports no match. The configured service is trimmed and must be
  non-empty at load, where Go appends it verbatim; the value is decoded lossily
  before it is appended, so invalid UTF-8 reaches the resolver as U+FFFD. A
  resolver failure is a plain miss, as in Go. A lookup past the 500 ms budget
  or a failed lookup-thread spawn reports `NotMatched` too, because Go returns
  `false` on its timeout; a negated `!@rbl` therefore matches on those failures
  exactly as it does in Go. A lookup above the 64-lookups-in-flight cap reports
  `OperatorOutcome::NotInspected` instead, and with `SecRuleEngine On` the rule
  engine interrupts with status 500, so a negated `!@rbl` cannot pass the value
  through; `DetectionOnly` records a would-be interruption and does not block.
- `host-operators` is the umbrella feature that enables `inspect-file` and
  `rbl`.
- `validate-schema` adds `@validateSchema`, which validates JSON documents.
  Go's pinned `kaptinlin/jsonschema` compiler parses `$schema` but never
  consults it and compiles every schema as 2020-12; this port does the same, so
  an unknown `$schema` still loads and a draft-07-only keyword shape such as
  tuple `items` or a boolean `exclusiveMinimum` is a compile error. `format` is
  not asserted in either engine: Go leaves the compiler's `AssertFormat` off
  (`compiler.go:65`) and 2020-12 makes `format` an annotation, so
  `"format": "email"` accepts `not-an-email` whatever `$schema` declares, a
  draft-04/6/7 schema included. A rule that needs `format` as a validator must
  check the value with another operator. The schema path must be relative,
  contain no `..` component and name a `.json` file, and the schema is read
  through the rule-data source, which refuses a name that leaves its root. A
  schema over 1 MiB is rejected, a compile error never quotes the schema,
  external `$ref` targets are disabled,
  and each operator compiles its own schema instead of sharing Go's
  content-keyed memoizer. A `pattern` that cannot complete counts as a
  violation.

`@rx` is dot-all: `.` matches a newline. A positive `@rx` is also multi-line,
as in Go, so an anchored pattern matches when one line of the value does. A
negated `!@rx` is not: `^` and `$` anchor the whole value, so
`!@rx ^[0-9]+$` fires on `123` followed by a newline and `' OR 1=1--`, where Go
stays silent. A negated rule that needs per-line anchors writes `(?m)`. A
pattern with a `\xHH` escape that is not valid UTF-8 runs on raw bytes with the
same flags; Go compiles that one without any flag.

`Parser::register_operator` registers an embedder factory under a name, matched
case-insensitively and consulted before the built-in names, so an embedder can
add or override an operator. Registering the same name again replaces the
earlier factory. A registered operator must be `Send` and `Sync`.

## Behavior changes

The rules below describe observable behavior of selectors, variables,
interruptions, limits and body processors, including where it differs from Go
Coraza.

- Relative `setvar` clamps an expanded decimal operand to the signed 64-bit
  range. For subtraction, it negates the operand before adding it to the
  counter. Both steps saturate, as in Go Coraza 3.9.0 on 64-bit systems.
  Subtracting the minimum value from -5 gives the maximum value minus five.
  Rust retains its existing handling of nonnumeric operands and current values.
- The request target is published as Go Coraza 3.9.0 publishes it.
  `REQUEST_URI` is the path and query, without scheme and authority,
  percent-decoded once with `+` kept: `/a%2Fb?x=%2541` reads `/a/b?x=%41`.
  `REQUEST_FILENAME` and `REQUEST_BASENAME` are decoded the same way, also for
  a target that does not parse. `REQUEST_URI_RAW`, `REQUEST_LINE` and the audit
  log keep the target as sent. A CONNECT `host:port` has an empty
  `REQUEST_FILENAME`, and `host:port/path` reads `/path`. A raw `#` ends the
  path, and the whole query, `#` included, reaches `QUERY_STRING` and
  `ARGS_GET`. `URI_PARSE_ERROR` is set for a raw `#`, a `scheme:rest` target, a
  CONNECT target that names no host and a target Go's `net/url` rejects,
  several colons in an `http` or `https` host included. A rule that matches
  text as sent (`%2e%2e`, a scheme or a host) has to read `REQUEST_URI_RAW`;
  `t:urlDecode` and `t:urlDecodeUni` on `REQUEST_URI` decode a second time; and
  a rule that allows requests by their `REQUEST_URI` also matches the encoded
  spelling and the absolute form of that target. A `redirect:` that expands
  `%{REQUEST_URI}` gets the decoded text too, so `/%2Fhost` becomes `//host`:
  expand `%{REQUEST_URI_RAW}` there. The raw target can hold a scheme and host
  the client chose (`GET http://other.example/`) or start with `//`, so
  redirect to it only after a rule has checked that it is a local path.
- A `/regex/` key ignores case, and its dot matches a line feed, as in Go Coraza
  3.9.0: `ARGS:/^userId$/` matches `userId`, `UserId` and `USERID`. This holds for
  selectors, exclusions such as `!ARGS:/^userId$/`, `SecRuleUpdateTargetBy*` and
  `ctl:ruleRemoveTargetBy*`. Under `case_sensitive_args_keys` the argument
  variables match it as written. A byte escape such as `\xff` matches that byte.
- A selector with a key, and `ARGS_NAMES`, `ARGS_GET_NAMES` and
  `ARGS_POST_NAMES` without one, also see a query, form or multipart
  argument or a file under the name PHP gives it, as in Go Coraza 3.9.0:
  `ARGS:user_id` finds `user.id=1`, `user id=1` and `user[id=1`, and `ARGS_NAMES`
  lists `user.id` and `user_id`. PHP turns spaces, dots and an unclosed `[` into
  `_`, drops leading spaces and ends a name at a NUL. This is not a second
  argument: `&ARGS`, `SecArgumentsLimit`, `ARGS_COMBINED_SIZE`, `%{ARGS.user_id}`,
  `ARGS` without a key and the audit log use the sent name only.
  With a key a count does see it: `&ARGS:user_id` is 1 for `user.id=1`, as in Go.
  The body memory budget is charged for both forms of a name that PHP changes.
  `ARGS|!ARGS:user_id` still inspects `user.id`. JSON members, cookies and
  `ARGS_PATH` have no PHP name.
- A literal `*_NAMES` selector ignores case as the other selectors do:
  `ARGS_GET_NAMES:Id` finds `Id` and `id`. `ARGS_PATH` literals are
  lowered like Go, so `ARGS_PATH:UserId` becomes `userid` and, under
  `case_sensitive_args_keys`, does not select a stored `UserId`.
- In `MATCHED_VAR_NAME` and `MATCHED_VARS_NAMES`, an element with an empty name has
  a colon after its collection, such as `ARGS:` or `REQUEST_COOKIES:`, as in Go
  Coraza 3.9.0. A count of the whole collection (`&ARGS`) is `ARGS`.
- Count-mode `MATCHED_VAR_NAME` reports Go's compile-time key, qualified by the
  variable as Go's `matchVariable` does: `&ARGS:/re/` reports `ARGS:/re/` and
  `&REQUEST_HEADERS:X-Foo` reports `REQUEST_HEADERS:x-foo`, because the key is
  lowered for variables outside the case-sensitive selector set.
- A `@restpath` template is literal text with `{name}` placeholders, not a
  regular expression, and matches from the start of the value, as in Go Coraza
  3.9.0. Stricter than Go, `REQUEST_URI` and `REQUEST_FILENAME` match as sent or
  decoded, so `/users%2F1` matches `/users/{id}`, and, for a rule that blocks or
  scores, `!@restpath` lets a request through only when both match and the
  template reaches the end of the path. So `/users/1/x` does not pass
  `!@restpath /users/{id}`: a rule that relied on the open end needs a template
  for each longer path. A query may follow a template without one; a template
  that holds a query has to match to the very end. For such a rule, a target
  with a raw `#` before its query never passes. A transformed value is matched
  against the decoded template only: with `t:normalizePath`,
  `!@restpath /a%2Fb/{id}` lets `/x/../a/b/1` pass, which Go Coraza does not. A
  placeholder also takes `..`, so add `t:normalizePath` to a `!@restpath` rule
  on `REQUEST_FILENAME`. `ARGS_PATH` gets the values of both readings while the
  variable is untransformed or only lowercased, so `/users/admin%2Fx` gives
  `admin/x` and `admin`. One value of a name is enough for a rule to match: to
  let a request through by an `ARGS_PATH` value, do not use `allow` on a match,
  but deny unless every value passes, as in
  `SecRule ARGS_PATH:name "!@rx ^[a-z.]+$" "id:1,phase:1,deny"`.
- Those `@restpath` rules only block, log or add to a score. A rule that can let
  a request through (`allow`, `skip`, `skipAfter`, `setenv`, a `setvar` other
  than adding a number or one macro, a host action, or a `ctl` other than
  logging, a body processor, or switching the engine, body access or a forced
  body variable on) is also checked against Go's reading, the path as sent with
  an open end. A rule that denies is not one, unless it switches the engine to
  `Off` or `DetectionOnly`, as `deny,ctl:ruleEngine=Off` does, or a link before
  the last of its chain has an action listed above. An addition such as
  `setvar:tx.trusted=+1` makes none either, also where a later `allow` reads it.

  A `!@restpath` whose actions only allow, skip, remove rules or their targets,
  or turn the engine off, answers as Go does, unless the rule denies, uses
  `block` in phase 1 without a `SecDefaultAction`, or has `severity`, its
  template holds `%2F`, `%3F` or `%25`, or a later link reads `MATCHED_VAR`,
  `MATCHED_VARS` or their names, as a variable or a macro. Any other answers as
  above, and gets 403 (`coraza-rs/engine/RestPathAmbiguous`) where Go would
  answer otherwise for a value of any target. All are refused where the path as
  sent and the decoded one disagree, a transformation changes Go's answer for a
  path with an escape, or a later link reads `ARGS`, `ARGS_NAMES`, `ARGS_PATH`
  or `ARGS_COMBINED_SIZE` and the two readings capture different values. A
  refused rule runs none of its actions, though earlier links of a chain have.
  With `DetectionOnly` the refusal is only recorded, and no rule takes Go's
  answer. A template that holds `%2F`, `%3F` or `%25` can refuse a URL without
  escapes: `@restpath /users%2F{id}` with `skip` refuses `/users/1`.

  The check covers a rule and its chain, not later rules: what a rule leaves in
  `MATCHED_VAR` and `MATCHED_VARS` is not compared between the readings, so read
  them in a link of the same chain. Where a rule takes Go's answer, a later rule
  also misses the `ARGS_PATH` values of a chain link that did not run.

  So `/projects/{group}/{name}` refuses `/projects/a%2Fb`, and a chain on
  `/users/{id}` that reads `ARGS_PATH:id` refuses `/users/admin%2Fx`. With
  `setvar:tx.x=1`, a chain that reads `MATCHED_VAR`, or a `severity` on a rule
  that skips, `!@restpath /admin/{id}` refuses `/admin/1/settings`, and so an
  `ARGS` or `REQUEST_URI_RAW` value that goes on after the template, as what is
  set can mean to block or to trust: let the rule deny, or only add to a score.
  A path that matches as sent is otherwise not refused by `@restpath`: `allow`
  on `/api/{tenant}/status` takes `/api/admin%2Fjobs/status`, so check
  `ARGS_PATH:tenant` in a chain. A `!@restpath` rule that can let a request
  through is refused there. `t:normalizePath` on `REQUEST_URI` also folds the
  query (`/admin?/../users/1`): use `REQUEST_FILENAME`. `REQUEST_URI_RAW` is
  read as sent only, so `allow` on `!@restpath /admin/{id}` there takes
  `/admin%2F1`.
- `RESPONSE_CONTENT_TYPE` keeps the last `Content-Type` header, as Go does, and
  stores the bytes before the first `;` in the case sent and with any blank
  before that `;`. Response-body MIME selection, as in Go Coraza 3.9.0, ignores
  case and the whitespace around the media type, so `Text/HTML` and
  `text/html ; charset=utf-8` both select `text/html`.
- As in Go Coraza 3.9.0, fresh and reused transactions start without `TX:0` through `TX:10`.
  A capture publishes only the slots it writes. An empty capture counts as one
  value, while an absent slot counts as zero. Chain links can read those values.
  Before each new rule or captured match, Rust removes `TX:0` through `TX:9`
  and leaves `TX:10` alone. Go only calls `resetCaptures` in tests, so a Go
  rule can see the previous rule's captures.
- `percent_decode_lenient` accepts only ASCII hexadecimal digits after a `%`, as
  Go's `fromHex` does, so `%+1` is not decoded.
- The first interruption is kept in every engine mode. A later disruptive
  rule, such as a phase 5 `deny` after a phase 1 `deny`, does not replace it
  under `SecRuleEngine On`, matching `DetectionOnly`. This is a deliberate
  deviation: Go's `Transaction.Interrupt` overwrites the interruption in `On`
  mode. A later rule cannot replace an earlier interruption, so
  `Transaction::interruption()` and the audit log's interruption report the
  first one recorded.
- Disruptive actions in the logging phase (phase 5) are not reported as
  enforced. The logging phase runs after the response is released, so a phase 5
  `deny` can never take effect. As in Go, it is still stored by
  `Transaction::interruption()` when it is the first interruption. However, the
  audit log's `is_interrupted` and interruption rule do not report it. Its
  error log text and `MatchedRule::disruptive` do not claim it was enforced,
  just like a disruptive rule that matches after an earlier interruption. This
  is a deliberate deviation in what is logged: Go's audit entry reports it as an
  interruption.
- `REQUEST_COOKIES` counts against `SecArgumentsLimit` (1000 by default) across
  every `Cookie` header and `Transaction::add_request_cookie`. The first cookie
  past the limit is dropped with the rest of its header and sets
  `ARGUMENTS_LIMIT_REACHED`. This is a deliberate deviation: Go stores every
  cookie, so a `Cookie: a;a;a;...` header multiplies the work of every rule that
  reads `REQUEST_COOKIES`. The recommended baseline's rule 200004 denies such a
  request in phase 1. A policy without rules 200004 and 200005 must deny on
  `ARGUMENTS_LIMIT_REACHED` itself; otherwise the dropped cookies are never
  inspected.
- `REQUEST_COOKIES` also holds what other servers read in a `Cookie` header, as in
  Go Coraza 3.9.0: the value with its leading spaces (`a= x`), a pair without `=`
  as a value without a name, and the name and value without the Unicode white
  space around them. Stricter than Go, it also holds a value in double quotes as
  Python backends read it, without the quotes and with `\ooo` (three octal digits)
  and `\x` decoded, so `a="\145vil"` is also `evil`, and it finds such a value
  with a `;` inside the quotes, or after a blank (`a=1 b="x"`).
  `&REQUEST_COOKIES` counts these readings. Go's are stored while they and the
  cookies are fewer than `SecArgumentsLimit`, the unquoted ones while all values
  are, so these never take the place of another value; there are fewer than three
  times the limit of values. A reading that is dropped sets
  `ARGUMENTS_LIMIT_REACHED` too. These readings come after the cookie, and
  `MATCHED_VAR` holds the last match only, so a chained rule must read
  `MATCHED_VARS` to see every reading that matched.
  `Transaction::add_request_cookie` stores the cookie as given only.
- A `redirect` target has every ASCII control byte, below 0x20 and 0x7f,
  percent-encoded in upper case in `Interruption::data`, so a target that a
  macro expanded from request data, such as `redirect:/login?next=%{ARGS_GET.next}`
  with `next=a%0d%0aSet-Cookie:%20x=1`, reads `/login?next=a%0D%0ASet-Cookie: x=1`
  and cannot split the `Location` header an embedder puts it in. A target
  without such bytes is stored as written. This is a deliberate deviation: Go
  Coraza stores the raw bytes, and its HTTP middleware never sends a `Location`
  header.
- The XML request body processor refuses what a backend's parser would read as
  text this engine never inspects. These are a syntax error: an `&` that does
  not start a complete reference to one of XML's five entities or to a character
  (`&p;`, HTML's `&nbsp;`, `&foo` without its `;`, `&#xZZ;`, `&#xD800;`), except
  in a CDATA section, comment or instruction, which is read as written; a DOCTYPE with an internal
  subset (`[`), an external identifier (`SYSTEM` or `PUBLIC`, in any case), a
  quoted literal or a markup declaration, whether or not its root name is glued
  to the keyword, or with a word or any other character before or after its
  root name but blanks, comments and the closing `>` (`<!DOCTYPE r extra>`,
  `<!DOCTYPE @r>`), or a root name that is not an XML name, by the same check
  as an element's (`<!DOCTYPE 1abc>`, `<!DOCTYPE -r>`, invalid UTF-8, or a
  character outside Go's name tables that XML 1.0's fifth edition allows, which
  an element name is refused for too; a bare `<!DOCTYPE name>` with a name such
  as `a:b-c.1` or `é` is accepted); any other
  directive, such as `<!ENTITY ...>` outside a DOCTYPE, and any directive
  after the first element; a control character other than tab and line ends,
  U+FFFE or U+FFFF in a comment or processing instruction, and a `--` inside a
  comment in a DOCTYPE (Go refuses one between tags too); an XML declaration
  with an encoding other than UTF-8, blanks around its `=` or not, or with
  anything but a quoted `version`, `encoding` or `standalone`; and a body that ends
  inside a tag, a comment, an instruction or a directive
  (`unexpected EOF`) when no body limit cut it there. libxml2 in recover mode reads
  the subset of `<!DOCTYPEa [...]>`; before 2.15 it skips just the quote of
  `<!DOCTYPE a "...` and reads what follows as a subset or the root element; it
  ends a comment or instruction at such a character, and within an element
  skips just the `<!` of a directive, and reads on from there as markup; and it
  keeps the attributes of a tag, or the text before a reference, that the input
  ends in. `REQBODY_ERROR` and `REQBODY_PROCESSOR_ERROR` are set and the
  baseline's rule 200002 denies with 400. No value of the document is kept,
  unless its only syntax error is such an `&`, also one the body ends in: the
  rules then still inspect all of it, the reference as written, so the no-break
  space that a lenient backend reads for `&nbsp;` is not one to them. Under a
  [body memory budget](#body-memory-budget)
  (`Transaction::set_body_memory_budget`) an error that quotes the document, an
  undeclared entity, an invalid name or the version or encoding of a
  declaration, needs room in the budget for its message: where the budget has
  none, the parse stops for the budget instead, keeping the values it read and
  setting `REQBODY_ERROR` with the budget's message, and a host that refuses a
  stop for the budget, as the Envoy connector does with 503, refuses it where no
  rule denies first: with the enforcing `@recommended-conf`, rule 200002 can
  answer 400 first. Go Coraza v3.8.1 publishes `&p;` as written, skips directives,
  comments and instructions whole, and drops a token the input ends in, so an
  entity's payload, or the markup or values they hold, reaches such a backend
  unseen. A bare `<!DOCTYPE name>` before the first element is accepted. A body
  that is not one complete document, its root element missing or not closed or
  with text or a second element outside it, sets the same variables but keeps
  its values, so the rules still inspect them; a body limit's cut explains what
  is missing, but not what is outside the root element. An element left open
  within the root is closed with it, as in Go, and is no error. A body of only
  blanks has no root element, so it is an error too. Elements nested deeper than
  `SecRequestBodyJsonDepthLimit` (1024 by default) are an error too, as in Go
  Coraza v3.9.0, and nothing is read past the start tag that is too deep. The
  values up to there, its attributes too, are kept, where Go drops them. The
  directive refuses a limit of 0; set through the Rust API, it refuses every
  element. A body that
  `SecRequestBodyLimitAction ProcessPartial` cut inside a token is not
  refused, and publishes what the token had read, where Go drops it with the
  token: the complete attributes of a start tag, the part of an attribute value
  up to the cut, quoted or not, and the text before a reference, which ends at
  the cut, the reference as written (`&am`). Only what the cut left unread goes
  uninspected, as past any `ProcessPartial` cut. A comment, instruction or
  directive publishes nothing, cut or whole, and neither does a bare attribute
  name or an element name that the cut ended in. Three cuts are refused, with
  `REQBODY_ERROR` set and a 400 from rule 200002: inside a CDATA section, and
  inside a UTF-8 character of text or of a quoted value, which are Go's syntax
  errors, and inside a reference when the text it ends, the reference as
  written included, holds a forbidden character or broken UTF-8 (`&\xc3`,
  `\0 &am`, `&\xef\xbf\xbe`, a name holding U+FFFE). Go accepts the body at
  such a reference and drops the text, so this is stricter than Go on purpose,
  to fail closed. A cut inside the start tag of a second root element is refused
  too, for that element. A cut inside a comment, instruction, DOCTYPE,
  element name or attribute name is accepted like any other cut, when the
  unexpected EOF is the only error in the bytes before it: a forbidden
  character, a `--` inside a comment, a word after a DOCTYPE's root name
  (`<!DOCTYPE r extra`, with no delimiter after it yet; the root name itself, or a
  blank after it, is accepted), a root name that is no XML name once a blank,
  `>` or comment ends it (`<!DOCTYPE 1abc `; cut inside it, `<!DOCTYPE 1ab`, it
  is accepted), a character before it that is no blank, comment
  or name (`<!DOCTYPE @`), a directive whose first word, cut at its end, is
  not the start of `DOCTYPE` in any case (`<!ELE`, `<!ENTI`; `<!DOC` and
  `<!doct` are accepted, and so is `DOCTYPE` with a root name glued to it),
  an invalid name that ends before the cut (a name is checked once it is
  complete, so a cut inside one is accepted) or any other syntax error there
  refuses the body, as it refuses the whole document. The cost is a false
  positive on XML that declares its own
  entities, on XML with HTML entities or a bare `&`, which is not well formed
  but which lenient parsers take, and on documents whose DOCTYPE names an external DTD (`PUBLIC` or
  `SYSTEM`), such as XHTML 1.0, SVG 1.1, property lists and
  `<!DOCTYPE html SYSTEM "about:legacy-compat">`; the other refusals concern
  only documents that are not well-formed XML. To accept such documents on a
  path, select another body processor for it with a later phase 1
  `ctl:requestBodyProcessor`.
- XML text that markup cuts is published in its pieces and joined, as an
  application reads it: an element's own text cut by comments, CDATA sections,
  instructions or child elements (`scr<!---->ipt`), each part of that text
  between two child elements, and all the text in an
  outermost element that has text of its own, where its children's text or
  blanks change it (`<a>/etc/<b>pass</b>wd</a>`, `<a>union<b> </b>select</a>`).
  Text that starts with a line break, which separates shell commands, is also
  published with it. Of the blanks where markup cuts it, joined text keeps a
  line break, with one tab and one space at most for those before the first and
  for those after the last, or for all if there is none. A line
  feed and then a carriage return become CR LF, and any other Unicode blank there
  counts as a space. Each byte of text is
  therefore in at most five values, however deep the document nests. An element that holds only elements is
  not joined, as its children are separate fields. Go Coraza v3.9.0 joins an
  element's own text and its parts, but not its children's.
- An XML attribute value with a tab, CR or LF in it is published as written,
  with CR and CR LF as a line feed, and once more as an XML parser gives it to
  an application, each of these a space and CR LF one (XML 1.0, section 3.3.3).
  A reference such as `&#10;` keeps its character. The second ones come after
  all other values, as in Go Coraza v3.9.0, so they take no room from these. The
  first that the value limit has no room for, or the memory budget beside 64 KiB
  that it keeps for the rules, ends them, and the document is an error as for
  any other value; an error found before keeps its message. Rules that need more
  than those 64 KiB can stop there, which `rule_evaluation_stopped_by_memory_budget`
  reports: a host with a budget should refuse such a request. Both have the key
  `//@*`, so the same rules and exclusions select them, `&XML://@*` counts two,
  and a rule that matches both adds to an anomaly score twice, as in Go.
- XML values, the joined and the normalized ones included, count against
  `SecArgumentsLimit`. Joined text not published yet when that limit or the
  memory budget stops the document is missing, also that of an element closed
  before the stop.
  `REQUEST_XML` keeps at most as
  many attribute and text values together as the limit (1000 by default); a
  document with more stops there, keeps the values before it, and sets
  `ARGUMENTS_LIMIT_REACHED` and `REQBODY_ERROR`, so the baseline's rules 200002
  and 200005 deny it. The values committed before the stop stay, but the
  attributes of a start tag the limit stops in are not kept, as when the memory
  budget stops in one, the ones that fit the limit included, so the collection
  can end below the limit (at a limit of two, a text value and then a start tag
  with two attributes leave just the text value). A custom body processor's XML
  output is cut at the same limit, in both directions, with the same flag and
  the direction's body error. Go Coraza v3.8.1 has no limit on XML values, and each is
  one more evaluation of every rule that reads XML. Deployments with large SOAP
  or feed uploads raise `SecArgumentsLimit`.
- The `message` and `data` of a `MatchData` are cut to 4096 bytes each, at a
  character boundary: the expanded `msg` and `logdata` of a match, as the audit
  log's part `K` and `matched_rules()` report them. CRS's `logdata` expands
  `%{MATCHED_VAR}`, so without the cut every match of a large value would keep a
  second copy of it, and one more where `msg` expands it too (a 400 KB value,
  800 KB of text per match). Go keeps both whole. `RULE:msg` and `RULE:logdata`,
  which hold the expansion that is made before the rule's variables are
  selected, are cut alike. The value of a match, `MatchData::value`, is kept
  whole, because the multiphase duplicate check compares it by equality, and so
  is what `setvar` and `capture` store, which rules read. The cut applies with
  or without a memory budget, and it can change a verdict: a rule that compares
  with or copies `%{RULE.msg}` or `%{RULE.logdata}` (an operator argument, a
  `setvar` value) reads the cut text, so a rule such as `@streq %{RULE.logdata}`
  matches a 4,096-byte value and misses a 4,097-byte one, where Go matches both.
  CRS has no rule that reads `RULE:msg` or `RULE:logdata`, so the cut does not
  change its verdicts.
- A multipart part whose `Content-Type` holds `multipart/`, in any case, sets
  `MULTIPART_STRICT_ERROR`, so rule 200003 of the recommended configuration denies
  the request. A backend may read such a part as a body of its own and save a file
  from it, while here the inner body is one value: its parts are not read into
  `FILES`, `ARGS_POST` or the other collections. A host that refuses file uploads
  refuses such a request too. Go Coraza 3.9.0 flags the part only when the value
  also holds `boundary`, but Netty takes the value of the next parameter as the
  inner boundary, whatever its name, as in `multipart/mixed; x=zz`. Legitimate
  nested bodies are denied as well, such as OData `$batch` change sets, and so is a
  part that only declares `multipart/...`. So is `curl -F "f=@a.txt,b.txt"`, which
  sends one nested `multipart/mixed` part: send `-F "f=@a.txt" -F "f=@b.txt"`
  instead.
- A multipart part with `Content-Transfer-Encoding: quoted-printable` is
  decoded as Go's `mime/multipart` does, and published twice when decoding
  changes it: the decoded body first, as Go publishes it, then the body as it
  was sent. A field's two values are both values of its name in `ARGS_POST` and
  `ARGS`; a file is two temporary uploads in `FILES_TMPNAMES` and two values for
  each of its filenames in `FILES_SIZES`. A backend that decodes the part, as Go's does, and
  one that takes it as sent (busboy, Starlette's `MultipartParser`, PHP) act on
  different text, so a rule reads both. The second value does not count against
  `SecArgumentsLimit`, is charged to the body memory budget, and counts in
  `ARGS_COMBINED_SIZE`; `FILES_COMBINED_SIZE` counts the part as it was sent. A
  part that decoding does not change is published once. Without the decoded
  value, a payload such as `cmd=3Bcat=20/etc/passwd` would match nothing that
  reads the decoded text. The encoding header is kept in
  `MULTIPART_PART_HEADERS`, where Go removes it, so CRS rule 922120 matches
  every part that names an encoding, at paranoia level 1. A part Go's
  quoted-printable reader rejects (a control byte, a `=` before a bare CR,
  a line over 4096 bytes) is a body error with Go's message, published up to the
  failure and then as sent, and the parts after it are read, where Go stops.
  What follows the failing byte in that part is visible only as sent, encoded: a
  backend that decodes the whole part (python-multipart's `FormParser`) acts on
  text that no rule sees decoded. The recommended configuration's rules 200002
  and 200003 and CRS rule 922120 refuse such a body; a policy with none of them
  does not. The [ledger](conformance/difference-ledger.md) lists where this
  deviates from Go.
- `FILES_COMBINED_SIZE` is the size of every multipart part's data, form fields
  included, as in Go Coraza, so a size rule such as CRS 920410 (limit set by
  900350) sees the whole size of a body made mostly of fields.

## Body memory budget

A body memory budget (`Transaction::set_body_memory_budget`) bounds what the
built-in body processors hold while they parse a body and what the rules of the
body phase keep. A body the budget admits would otherwise make the rules
allocate many times its size (a match keeps the value it matched, and a rule
that matches every value of a list keeps them all).

With a budget set, the rules of that call of `process_request_body` or
`process_response_body` draw on what the parse left of it, and charge, before
they allocate it, each match (value, message, data, its slot, and its key unless
the match before has the same one, which the two then share), the entry
it adds to `MATCHED_VARS` (held until the next rule clears it), the buffers
`MATCHED_VAR` and `MATCHED_VAR_NAME` grow to, the `TX` entries `setvar` and
`capture` write and the `ENV` entries `setenv` writes (each net of the value it
replaces, or of the entry a reset or `setvar:!tx.key` removes, with each
recreated key charged again),
the path arguments an operator adds to
`ARGS_PATH` and `ARGS`, the matched rule's record (the rule's
metadata the record copies, meaning its text, `msg` and `logdata` templates,
tags, version and file, and the addresses, URI and id), and, until the rule is
done, the list of the values it selects, the list that holds them pending, the
snapshots it makes of what its own actions may change, the copy `multiMatch`
makes of each of them, and the copies the multiphase duplicate check keeps (a
duplicate it drops gives its copy back). A rule that matches and is not
recorded, such as a chain whose second link fails, gives its matches back.

The list of selected values is charged before each growth of the list, so that a
collection of any number of values (`MULTIPART_PART_HEADERS`, which no argument
limit bounds, is one) cannot make a list larger than the budget has left; the
list holds references to the collection's own values and names, so a name that
is not UTF-8 costs it no more than any other.

A charge that does not fit ends rule evaluation for the transaction, including
the phase 5 logging rules: the transaction is interrupted with status 503
(`rule evaluation memory budget exhausted`; in `DetectionOnly`, the would-be
interruption, unless an earlier rule recorded one), no rule of any later phase
runs (the request is already refused, and a rule that ran would allocate with
the budget spent), nothing is charged or evaluated after it (the actions of the
rule that was running that come after the charge, a `ctl` among them, do not
run), and the rule that was running records nothing and denies nothing: a stop
at the rule's own record is the 503, never the rule's status, so the
interruption never names a rule that `matched_rules()` does not show.

The audit entry is written when the transaction finishes if the audit
configuration selects it (`SecAuditEngine`, and for `RelevantOnly` the relevance
of the status of the interruption or would-be interruption the transaction
holds: the 503, unless an earlier rule recorded one, as a would-be 403 in
`DetectionOnly` stays 403, or the response status when none was recorded,
because the engine was switched `Off`), judged without the phase 5 rules, which
did not run; it carries the rules recorded before the stop, the
`RuleEvaluationMemoryBudget` engine event and, in the default mode, the
interruption with rule id 0.

A parse that the budget stopped leaves the rules 64 KiB at least, so that the
rule that denies on the body error, the baseline's 200002, can still record its
match and answer.

`Transaction::rule_evaluation_stopped_by_memory_budget` reports that rule
evaluation stopped, in every engine mode, for a host that lets a `DetectionOnly`
transaction through. The flag is the signal; the returned interruption follows
the engine mode, so under `DetectionOnly`, or when a rule switched the engine
`Off` before the refused charge, none is returned (and no further rule runs
either). The Envoy connector refuses from the flag in every mode. Below the
budget the matches, the scores and the verdict are those of a transaction with
none; without a budget, the crate's default, nothing is charged.

What a rule needs for one value while it evaluates it is not charged: it is gone
when the value is, and bounded by the policy and the largest value, never by the
number of values or of rules. A rule on names first evaluates the short ones
together, in a copy made only if the budget has room for it. A `capture` rule
takes up to `G + min(G, 10)`
copies of the value (one per group of its pattern, `G` counting the whole match,
and the first ten again in the operator's outputs; nine nested groups that each
hold the whole value measure 19, and CRS 4.31.0's own `capture` rules have at
most three groups), a `multiMatch` rule one per transformation that changes the
value (4.3 for six). `setvar` expands its key and value and `setenv` expands its
value before the write is checked against the budget, even if the write is
refused. Each field's temporary size depends on its expanded length: repeated
references append the same value once per reference. `msg` and `logdata` are cut
before they are copied (a value that is not UTF-8 is converted only as far as
the cut, three source bytes past it at most; the temporary text can be up to
three times that prefix before it is cut and freed).

Custom body processors are not limited by the budget, and have no parse stop or
64 KiB reserve, but what they publish (`ARGS_POST`, `ARGS`, `FILES`) is taken
from the budget before the rules draw on it, as what a built-in processor
publishes is: output near or above the budget leaves the rules nothing, and the
first charge of a rule stops rule evaluation with the 503.

## FTW integration

The [FTW runner guide](../ftw-runner/README.md) covers the optional go-ftw
server and a checked-in smoke test. The harness exercises the Coraza crate
through a test HTTP adapter; its results do not establish complete Go Coraza
compatibility.
