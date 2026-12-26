# Security Policy

## Scope and Responsible Use

NetSentinel is a passive LAN security monitoring tool intended strictly for authorized networks. It must never be used to perform active spoofing, ARP poisoning, deauthentication, interception, or unauthorized scanning.

## Reporting a Vulnerability

If you discover a security vulnerability in NetSentinel (for example, a parser panic/crash on malformed packets, authentication/CSRF bypass, SQL injection, CSV injection, or privilege escalation):

1. **Do not** open a public issue with exploit details, real packet captures, or credentials.
2. Report the issue privately to the repository maintainers using your organization's private security advisory channel (for GitHub repositories, use **Security Advisories → Report a vulnerability** if enabled).
3. Include:
   - Affected component and version/commit
   - Minimal reproduction steps (use anonymized synthetic inputs only)
   - Expected vs. actual behavior
   - Impact assessment

## Security Design Assumptions

- The web dashboard binds to `127.0.0.1` by default and requires authentication for non-loopback bindings.
- Never run the web dashboard server as `root`; prefer narrowly scoped `CAP_NET_RAW` capture privileges where supported.
- Raw packets and application payloads are not persisted by default.
- DNS names and DHCP hostnames are disabled by default to minimize sensitive metadata exposure.
- All packet parsers are bounded and fuzz-tested to resist malformed or truncated network inputs.
