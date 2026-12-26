# Architecture

## Pipeline

1. **Capture (`internal/capture`)** — `Source` interface implemented by pure-Go `PCAPSource` (PCAP/PCAPNG via `gopacket/pcapgo`) and build-tagged CGO `LiveSource` (`gopacket/pcap` + libpcap). Live capture uses non-blocking sends into a bounded queue so capture never stalls waiting on downstream processing or a browser.
2. **Protocol Parsers (`internal/protocol`)** — Bounds-checked pure-Go decoders for Ethernet II, 802.1Q/QinQ (max nesting depth 4), ARP Ethernet/IPv4, IPv4/IPv6 (bounded extension header skip), TCP/UDP metadata, ICMP/ICMPv6, DHCPv4 (optional hostname), and DNS metadata (names disabled by default). Never stores raw packets or application payloads.
3. **Normalized Model (`internal/model`)** — `Observation` records UTC timestamp, `sensor_id`, `interface`, `vlan_stack` (`nil` = unknown, `[]` = untagged), canonical lowercase MACs, and canonical IPs. Identity is scoped by `sensor|interface|vlan:<stack>`.
4. **Inventory (`internal/inventory`)** — Bounded single-writer tracker maintaining many-to-many IP-to-MAC bindings and optional local OUI longest-prefix lookup. Requested ARP target fields are never treated as verified identity.
5. **Detection (`internal/detection`)** — 13 configurable evidence-based rules with bounded rolling windows, deduplication, suppression windows, probe (`0.0.0.0`) filtering, and HA pair exceptions.
6. **Correlation (`internal/correlation`)** — Groups related L2 identity anomalies (`GATEWAY_MAC_CHANGE`, `ARP_BINDING_CHANGE`, `ARP_MAC_MISMATCH`), DHCP anomalies, and repeated ARP retries into incidents.
7. **Storage (`internal/store`)** — Pure-Go SQLite (`modernc.org/sqlite`) with WAL mode, `busy_timeout=5000`, foreign keys, parameterized SQL, transactional versioned migrations, retention cleanup, and audit log.
8. **API & SSE (`internal/api`)** — Versioned `/api/v1` REST API, `/healthz`, `/readyz`, bounded per-client SSE `/api/v1/stream`, security headers (CSP, `X-Frame-Options`, `nosniff`), Origin checking, and embedded Vite frontend (`internal/webembed`).
