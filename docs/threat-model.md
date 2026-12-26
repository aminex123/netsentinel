# Threat Model

## Assets
- Integrity and availability of the passive sensor process and SQLite database
- Confidentiality of observed LAN metadata (MAC/IP inventory, optional hostnames/DNS names)
- Operator trust in alerts (avoiding fabricated certainty or false assurances)

## Trust Boundaries
1. **Untrusted Network Wire → Parser:** All incoming frames are attacker-controlled. Mitigations: strict length/bounds checks, capped VLAN nesting (4), capped DHCP options (128), capped DNS pointer depth (8), fuzz testing (`FuzzParseFrame`).
2. **Untrusted Metadata → UI / Export:** DHCP hostnames and DNS names are untrusted strings. Mitigations: control-character stripping, React auto-escaping, strict CSP (`default-src 'self'`), CSV formula injection neutralization (`=`, `+`, `-`, `@`, tab, CR).
3. **Local/Remote Browser → HTTP API:** Mitigations: default bind `127.0.0.1` only, startup refusal if non-loopback bind sets `require_auth: false`, Origin validation for mutating requests, no wildcard CORS, HttpOnly SameSite=Strict session cookie, no tokens in URLs or logs.
4. **Resource Exhaustion:** Mitigations: bounded packet queue (`8192`), bounded persistence queue (`4096`), capped state maps (`16384`), capped evidence samples (`20`), bounded SSE per-client buffers (`64`) with disconnect-and-resync on overflow, configurable DB retention.

## Residual Risks
- In the one-day release candidate, live capture and the HTTP server share one binary process. Use `setcap cap_net_raw,cap_net_admin=eip` instead of running as root, or run offline analysis separately.
- SQLite DB files are stored unencrypted on disk; restrict directory permissions (`0700`) and protect backups.
