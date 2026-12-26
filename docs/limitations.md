# Known Limitations

1. **Switched LAN Visibility:** Passive capture on a normal host port only sees broadcast, multicast, and traffic directed to/from that host unless connected to a mirror/SPAN port or TAP.
2. **Missing Replies Cannot Be Proven:** Repeated ARP requests (`ARP_RETRY`) prove only that requests were observed, not that the target host failed to reply.
3. **MAC Spoofing Ambiguity:** Legitimate DHCP reassignment, NIC replacement, virtualization, and HA failover can produce the same ARP changes as spoofing.
4. **No Physical Switch Port Inference:** Ordinary passive capture cannot infer physical switch ports.
5. **IPv6 NDP Coverage:** IPv6 headers and ICMPv6 type/code metadata are parsed, but IPv6 Neighbor Discovery spoofing detection is not implemented in this release.
6. **Single-Process Live Capture + UI:** Privilege separation between a capture helper and the HTTP dashboard is deferred; use `CAP_NET_RAW`/`CAP_NET_ADMIN` carefully and keep the UI bound to `127.0.0.1`.
7. **Deferred Features:** Distributed sensors, ML anomaly scoring, eBPF capture acceleration, active ARP discovery, and full IDS signature coverage.
