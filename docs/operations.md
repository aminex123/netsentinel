# Operations Guide

## Installation & Build
- Prerequisites: Go `1.27+`, Node.js `20+`, npm, and `libpcap-dev` (on Linux for live capture).
- Build single binary with embedded UI: `make build`.
- Offline analysis requires no root privileges or libpcap.

## Running Offline Analysis
```sh
./bin/netsentinel analyze --pcap ./capture.pcap --config ./configs/example.yaml --db ./data/offline.db
./bin/netsentinel serve --db ./data/offline.db --bind 127.0.0.1:8080
```
Offline replay writes to a separate DB by default (`storage.offline_path`) so live baselines are not contaminated.

## Running Live Capture (Linux / Kali)
1. Copy `configs/example.yaml` and update `expected_cidrs`, `trusted_gateways`, `trusted_dhcp_servers`, and `capture.interface`.
2. Grant minimal capabilities: `sudo setcap cap_net_raw,cap_net_admin=eip ./bin/netsentinel`.
3. Start monitoring: `./bin/netsentinel monitor --interface eth0 --config ./my-config.yaml`.

## VLAN BPF Filter Note
On many libpcap builds, the default BPF filter (`arp or (udp and ...)`) only matches untagged Ethernet II frames. If your sensor monitors 802.1Q trunk links, set `capture.bpf_filter` explicitly to include `vlan and (...)` for your environment.

## Retention & Backup
- Default retention: 7 days for events, 30 days for devices.
- SQLite runs in WAL mode; back up consistently using SQLite `.backup` or while stopped.
