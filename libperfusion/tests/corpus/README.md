# Vendored libinjection-go corpus

This directory contains the pinned `libinjection-go` test fixtures. The exact
module version, checksum, inventory, and file hashes are recorded in
[`../parity/manifest.json`](../parity/manifest.json). `make test` verifies those
records before running the Rust tests.

To refresh after updating the pinned Go module version in
[`../../../xtask/tools/go.mod`](../../../xtask/tools/go.mod), follow the pin
table in [docs/ci.md](../../../docs/ci.md); the refresh requires Go 1.24.6 or
later. Dependabot monitors this Go module: run the refresh on its pull request
before merging.

Fixture section parsing follows the upstream driver's right-trim behavior. The
complete attribution and license are in
[`../../THIRD_PARTY_NOTICES.md`](../../THIRD_PARTY_NOTICES.md).
