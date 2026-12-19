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

## Suite Repositories

- [`gtp-proxy`](https://github.com/Swift-Mobile-Solutions-Dev/gtp-proxy) — S8 GTPv2-C & GTPv1-U Roaming Proxy
- [`roaming-core`](https://github.com/Swift-Mobile-Solutions-Dev/roaming-core) — Shared Control-Plane, Web GUI & Monitoring Module
- [`diameter-dra`](https://github.com/Swift-Mobile-Solutions-Dev/diameter-dra) — S6a/S6d Diameter Routing Agent
- [`ss7-stp`](https://github.com/Swift-Mobile-Solutions-Dev/ss7-stp) *(this repository)* — SS7 SIGTRAN (`M3UA`/`SCCP`/`TCAP`/`MAP`) STP & MAP Router

## Roadmap & Architecture

See the suite roadmap in [`gtp-proxy/docs/PLAN.md`](https://github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/blob/main/docs/PLAN.md) and this repository's [Issues](https://github.com/Swift-Mobile-Solutions-Dev/ss7-stp/issues).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
