# NetSentinel

**NetSentinel** (authored by **Amine Ait Bella**) is a Linux-first, local-first, **passive** LAN security monitoring product built in Go and React. It collects payload-free normalized observations (ARP, DHCPv4, IPv4/IPv6, TCP/UDP metadata, ICMP, and optional DNS metadata), tracks scoped device inventory over SQLite, runs evidence-based anomaly detection and correlation, and serves a single-binary embedded web dashboard over REST + SSE.

> **Authorized & Defensive Use Only:** NetSentinel never performs active counterattacks, spoofing, ARP poisoning, deauthentication, or traffic interception. Only monitor networks you are explicitly authorized to observe.

## Architecture

```
capture source (live libpcap / offline PCAP & PCAPNG)
  -> bounded packet queue (default 8192)
  -> bounds-checked pure-Go parser (payload-free Observations)
  -> single ordered state processor (inventory + 13 detection rules + correlation)
  -> bounded persistence queue (4096)
  -> SQLite (WAL, busy timeout, transactional migrations)
  -> Go HTTP API (/api/v1) + SSE stream (/api/v1/stream)
  -> Embedded React + TypeScript + Tailwind dashboard (go:embed)
```

## Quick Start (Offline Demo — No Root Required)

```sh
make build
make demo
```

Open `http://127.0.0.1:8080`. The demo generates anonymized synthetic PCAP fixtures in `testdata/pcap/`, replays `demo_scenario.pcap` into a separate `./data/netsentinel-demo.db` database, and clearly displays the **OFFLINE/DEMO MODE** banner.

## CLI Commands

- `netsentinel interfaces` — list local network interfaces via Go stdlib
- `netsentinel monitor --interface eth0 --config configs/example.yaml` — passive live capture + dashboard (`--no-ui` to disable UI)
- `netsentinel analyze --pcap file.pcap --config configs/example.yaml` — deterministic offline replay into a separate DB
- `netsentinel serve --db ./data/netsentinel.db --bind 127.0.0.1:8080` — serve dashboard/API over an existing DB
- `netsentinel demo --bind 127.0.0.1:8080` — generate synthetic fixtures, replay, and serve UI
- `netsentinel report --format json|csv --db ./data/netsentinel-demo.db` — export payload-free metadata
- `netsentinel gen-fixtures --dir ./testdata/pcap` — generate synthetic test fixtures
- `netsentinel version` — print version

## Live Capture & Privileges (Linux / Kali)

1. Install `libpcap-dev` and build with `CGO_ENABLED=1 go build -o bin/netsentinel ./cmd/netsentinel`.
2. Prefer granting narrowly scoped capabilities rather than running the web server as root:
   ```sh
   sudo setcap cap_net_raw,cap_net_admin=eip ./bin/netsentinel
   ./bin/netsentinel monitor --interface eth0 --config ./my-config.yaml
   ```
3. Never bind the UI to a non-loopback address without authentication and TLS termination via a reverse proxy.

## Measured Offline Replay Benchmarks

Measured on `darwin/arm64` without `-race`, synthetic ARP PCAP, SQLite WAL with bounded transaction batching (256 records / 50 ms flush):

| Packets | Before Batching | After Batching | Peak Live Heap | Drops / Parser Errors |
|---|---|---|---|---|
| 10,000 | `3.142s` (`3,183 pkt/s`) | `1.585s` (**`6,308 pkt/s`**, `1.98x`) | `8.87 MiB` | `0` / `0` |
| 100,000 | `32.666s` (`3,061 pkt/s`) | `17.792s` (**`5,620 pkt/s`**, `1.84x`) | `7.88 MiB` | `0` / `0` |
| 1,000,000 | *(not run unbatched)* | `2m40.804s` (**`6,219 pkt/s`**) | `13.24 MiB` | `0` / `0` |

## Documentation

- [Architecture](docs/architecture.md)
- [Threat Model](docs/threat-model.md)
- [Detection Rules](docs/detection-rules.md)
- [Operations](docs/operations.md)
- [Limitations](docs/limitations.md)
- [Security Policy](SECURITY.md)

## License

Apache License 2.0 — see [LICENSE](LICENSE).
