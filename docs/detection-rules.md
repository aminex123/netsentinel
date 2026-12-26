# Detection Rules

All rules emit structured evidence, explanation, recommended investigation steps, and a deduplication key. **No rule labels an anomaly a confirmed attack.**

| Rule ID | Default | Guardrails / False Positives |
|---|---|---|
| `ARP_BINDING_CHANGE` | Enabled (Medium, 600s) | DHCP reassignment, VM migration, and HA failover look similar. |
| `GATEWAY_MAC_CHANGE` | Enabled (High) | Requires explicit `network.trusted_gateways`. Never auto-trusts first observed MAC. |
| `IP_CONFLICT` | Enabled (Medium, 60s, ≥2 claims) | Excludes `0.0.0.0` probes and configured `ha_pairs`. |
| `ARP_RATE` | Enabled (Medium, >100/10s) | Suppress `authorized_scanners` to reduce noise. |
| `ARP_RETRY` | Enabled (Low, ≥5/30s) | Reports repeated requests only; capture cannot prove target sent no reply. |
| `UNEXPECTED_SUBNET` | Enabled (Low) | Ignores `0.0.0.0` probes; legitimate secondary subnets may exist. |
| `ARP_MAC_MISMATCH` | Enabled (Medium) | Proxy ARP, relays, and virtual bridges can cause mismatches. |
| `DHCP_UNTRUSTED_SERVER` | Enabled (High) | Informational when `trusted_dhcp_servers` is empty. |
| `DHCP_MULTIPLE_SERVERS` | Enabled (Medium, 30s) | Redundant DHCP deployments trigger this legitimately. |
| `NEW_DEVICE` | Enabled (Info) | Private/randomized MAC rotation is normal. |
| `LOCAL_MAC` | Enabled (Info) | Informational only; not proof of spoofing. |
| `PORT_PATTERN` | Disabled (Medium, ≥20/60s) | Optional; sees only traffic visible to the sensor. |
| `DNS_CONFLICT` | Disabled (Low, 60s) | Optional; requires `privacy.collect_dns_names: true`; CDN rotation is common. |
