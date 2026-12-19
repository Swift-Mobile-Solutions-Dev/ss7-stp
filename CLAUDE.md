# CLAUDE.md — Repository Engineering Rules

## Overview
`ss7-stp` is an open-source (Apache 2.0) carrier-grade **SS7 SIGTRAN (`M3UA`/`SCCP`/`TCAP`/`MAP`) Signaling Transfer Point & MAP Router** written in Go, importing [`roaming-core`](https://github.com/Swift-Mobile-Solutions-Dev/roaming-core) for configuration, Web GUI, and observability.

## Language & Build Standards
- **Go version:** Go 1.23+.
- **Module path:** `github.com/Swift-Mobile-Solutions-Dev/ss7-stp`
- **Required checks before opening or updating any PR:**
  - `go vet ./...`
  - `go test -race -count=1 ./...`
- Keep packages clean, idiomatic, and modular (`cmd/`, `internal/`, `pkg/`).
- Keep individual source files concise and focused (target **under ~500 lines** per file; split cohesive helpers when a file grows beyond that).
- Prefer standard library (`log/slog`, `net/netip`, `encoding/asn1`, `sync`, `context`) and minimal, well-maintained dependencies.

## Concurrency & Protocol Hygiene
- All shared state (ASP/AS state machines, point-code routing tables, GTT tables, TCAP dialogue trackers, hot-reloaded configs) must be race-free under `go test -race`.
- Use `atomic.Pointer` for lock-free config snapshots on the hot path.
- Enforce fail-closed peer/point-code/Global Title allowlists and GSMA FS.11/FS.19 signaling screening hooks.
- Never panic on malformed SCTP, M3UA, SCCP, TCAP, or ASN.1 BER MAP payloads; reject cleanly and increment drop telemetry.

## Open-Source Hygiene
- This repository is **100% public under Apache 2.0**.
- Never commit private IPs, customer/operator names, credentials, internal URLs, or proprietary schemas. Use RFC 5737 documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), documentation point codes, and test IMSIs (`00101...`, `99999...`) in examples and tests.

## Workflow & Merge Rules
- **NEVER edit `.github/workflows/*`** unless an issue explicitly instructs you to do so.
- Open all pull requests against `main`.
- If a PR is closed, stop immediately — do not reopen or create a duplicate PR.
