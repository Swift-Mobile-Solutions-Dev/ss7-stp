# ss7-stp

Open-source, carrier-grade **SS7 SIGTRAN (`M3UA`/`SCCP`/`TCAP`/`MAP`) Signaling Transfer Point (STP) & MAP Router** written in Go.

`ss7-stp` provides Global Title Translation (GTT) and IMSI/E.164/E.214 routing for 2G/3G roaming and MAP SMS across multiple backend HLRs and SMSCs.

## Key Capabilities (v0.1 Roadmap)

- **SIGTRAN Transport (RFC 4666):** Multi-homed SCTP and M3UA transport with ASP/AS state machines (`ASPUP`/`ASPAC`/`BEAT`/`NTFY`/`DUNA`/`DAVA`) and point-code routing.
- **SCCP & Global Title Translation (ITU-T Q.713):** E.164, E.214, and IMSI-prefix Global Title Translation and routing with load-sharing and failover.
- **TCAP & MAP Roaming/SMS (3GPP TS 29.002):** Routing and inspection for `UpdateLocation`, `SendAuthenticationInfo`, `CancelLocation`, `InsertSubscriberData`, `SRI-SM`, `MT-FSM`, and `MO-FSM`.
- **Carrier Security:** Fail-closed peer/GT allowlists, GSMA FS.11/FS.19 signaling screening hooks, fuzz/malformed-PDU tests, and Prometheus link/GTT metrics.
- **Shared Control Plane:** Imports [`roaming-core`](https://github.com/Swift-Mobile-Solutions-Dev/roaming-core) for YAML/SQL/HTTP config hot-reload, embeddable Web Config GUI, IMSI-masked JSON logs, and Prometheus/Grafana monitoring.
- **Packaging & E2E Interop:** Distroless Docker image, hardened systemd unit, Helm chart, and containerized multi-HLR/SMSC SIGTRAN E2E interop tests in CI.

## Carrier-Grade SIGTRAN Options

All options below are optional `stp:` keys in the YAML configuration (see [`configs/example.yaml`](configs/example.yaml)); omitting them keeps the previous behaviour.

| Key | Purpose |
| --- | --- |
| `listen_addresses`, `listen_port` | Bind several local IPs on one SCTP endpoint (`sctp_bindx`), in addition to `listen`. |
| `peer_addresses` | Extra IPs of a multi-homed peer (`peer name -> [ip, ...]`); every address matches that peer, and all remote addresses of an association must belong to the same peer and be allowlisted. |
| `outbound` | Dial peers in the ASP role over all of a peer's addresses (`sctp_connectx`), with `local_addresses` and exponential `reconnect_min`/`reconnect_max` backoff. |
| `traffic_modes` | Fix the RFC 4666 traffic mode per peer AS: `loadshare` (SLS distribution with failover to another active ASP), `override` (one active ASP; a newly activated ASP demotes the previous one and sends it `NTFY` *Alternate ASP Active*), `broadcast` (fan-out to all active ASPs). Unlisted peers follow the mode in `ASPAC` (default loadshare). |
| `recovery_timer`, `pending_queue_size` | AS-Pending timer T(r) (default `2s`, negative disables) and the bounded queue (default `1024`). Messages are queued when the last active ASP drops, flushed if an ASP recovers, and returned as `UDTS` (MTP failure) on expiry. |
| `drain_timeout` | Graceful shutdown bound on SIGTERM (default `10s`). |

State changes are announced with `NTFY` (*AS-Inactive*, *AS-Active*, *AS-Pending*). When the AS behind a destination point code (`destination_peers`) is lost or returns, `DUNA`/`DAVA` are generated, and inbound `DUNA`/`DAVA`/`DUPU`/`SCON` that change the destination table are propagated to the active ASPs of the other peers. GTT prefers uncongested destinations within a priority group and falls back to congested ones only when nothing else is available (`ss7stp_dest_congested`, `ss7stp_gtt_congested_*`, `ss7stp_sccp_to_congested_total`).

### Graceful drain

On SIGTERM/SIGINT the STP: marks `/readyz` unready, stops accepting associations, sends `NTFY(AS-Inactive)` (SG role) or `ASPIA` (ASP role), refuses new TCAP Begin dialogues (`UDTS`, network congestion) while in-flight dialogues complete for up to `drain_timeout`, then sends `ASPDN` (ASP role) and closes the associations. Metrics: `ss7stp_draining`, `ss7stp_map_drained_total`.

### Zero-GT MO-SMS hairpin (source-OPC MAP routing)

MAP rules accept an optional `source_opcs` list: the rule applies only to messages received from one of those originating point codes (empty = any). Independently, a rule never applies to a message that already arrives from the rule's own `dpc` (loop guard); such a message falls through to plain GTT. Rules sharing the same `(ops, key, prefix)` are allowed only when their `source_opcs` are disjoint; true duplicates are rejected.

This lets the STP intercept `MO-ForwardSM` addressed to a sponsor's SMSC Global Title and hairpin it through a local SMSC without a loop (documentation values only):

```yaml
stp:
  map:
    rules:
      # Sponsor OPC 2001 -> local SMSC DPC 2002 (key: SMSC address in the MAP argument).
      - {name: mo-sms-intercept, ops: [46], key: sca, prefix: "9999940", dpc: 2002, ssn: 8, source_opcs: [2001]}
  gtt:
    rules:
      # Hairpinned leg (from OPC 2002, same sponsor SMSC GT) -> sponsor SMSC DPC 2004.
      - {name: sponsor-smsc, np: e164, prefix: "9999940", dests: [{dpc: 2004, ssn: 7}]}
```

Flow: sponsor (OPC 2001) → STP intercepts → local SMSC (DPC 2002) → local SMSC re-sends `MO-ForwardSM` with the same sponsor SMSC GT → the loop guard skips the intercept rule and GTT forwards it to the sponsor SMSC (DPC 2004).

## Suite Repositories

- [`gtp-proxy`](https://github.com/Swift-Mobile-Solutions-Dev/gtp-proxy) — S8 GTPv2-C & GTPv1-U Roaming Proxy
- [`roaming-core`](https://github.com/Swift-Mobile-Solutions-Dev/roaming-core) — Shared Control-Plane, Web GUI & Monitoring Module
- [`diameter-dra`](https://github.com/Swift-Mobile-Solutions-Dev/diameter-dra) — S6a/S6d Diameter Routing Agent
- [`ss7-stp`](https://github.com/Swift-Mobile-Solutions-Dev/ss7-stp) *(this repository)* — SS7 SIGTRAN (`M3UA`/`SCCP`/`TCAP`/`MAP`) STP & MAP Router

## Roadmap & Architecture

See the suite roadmap in [`gtp-proxy/docs/PLAN.md`](https://github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/blob/main/docs/PLAN.md) and this repository's [Issues](https://github.com/Swift-Mobile-Solutions-Dev/ss7-stp/issues).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
