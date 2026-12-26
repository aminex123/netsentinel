# Contributing to NetSentinel

Thank you for contributing to NetSentinel.

## Ground Rules

- Keep the product strictly **passive, local-first, and defensive**. Pull requests that add spoofing, poisoning, deauthentication, active counterattacks, or external cloud/AI dependencies will be rejected.
- Do **not** commit real packet captures, real MAC/IP inventories from private networks, tokens, or SQLite databases. Use synthetic anonymized fixtures under `testdata/pcap/`.
- Maintain bounded memory and queues across capture, parsing, detection, correlation, persistence, and SSE broadcasting.

## Development Workflow

1. Install prerequisites (Go, Node.js, npm, and `libpcap-dev` on Linux for live capture).
2. Run checks before opening a PR:
   ```sh
   make build
   make test
   make lint
   go test -race ./...
   ```
3. For parser changes, add regression tests and run bounded fuzzing:
   ```sh
   go test -fuzz=FuzzParseFrame -fuzztime=30s ./internal/protocol
   ```
4. For detection rule changes, include both **normal** (no false positive) and **anomalous** synthetic PCAP fixtures, and document thresholds, limitations, and benign causes in `docs/detection-rules.md`.

## Code Style

- Use `gofmt` and structured `log/slog` logging.
- Prefer Go standard library packages and minimal, pinned dependencies.
- Keep API errors formatted as `{error: {code, message, request_id}}`.
- Validate all inputs and use parameterized SQL queries only.
