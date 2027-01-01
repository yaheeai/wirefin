# Security Policy / 安全政策

## Supported Versions

Only the latest release on the `main` branch receives security fixes.

## Reporting a Vulnerability

Wirefin parses untrusted network packets and handles capture privileges. If you discover a security vulnerability — such as a parser panic/DoS on crafted packets, secret redaction bypass, MCP loopback binding bypass, or capture privilege issue — **please do not open a public GitHub Issue**.

Instead, report it privately via one of the following channels:

1. **GitHub Security Advisories (Preferred)**: Open a private report at <https://github.com/yaheeai/wirefin/security/advisories/new>
2. **Email**: Send details (reproduction steps, minimal anonymized `.pcapng` sample if applicable, and affected version) to `liushujie@yaheeai.com`

We aim to acknowledge reports within **3 business days** and coordinate a fix before public disclosure.

## Security Design Highlights

- **Memory Safety**: `#![forbid(unsafe_code)]` is enforced workspace-wide (only `wirefin-capture` uses targeted FFI for `libpcap`).
- **Loopback-Only HTTP MCP**: The HTTP MCP transport rejects non-loopback bind addresses (`0.0.0.0`), validates `Host`/`Origin` headers against DNS rebinding, and requires a Bearer token for MCP requests.
- **Secret Redaction**: Built-in AI prompts and MCP outputs redact common tokens, `Authorization` headers, cookies, JWTs, and database credentials by default.

## Release and dependency checks

Run `bash scripts/audit-dependencies.sh` to check Cargo.lock against RustSec.
CI fails on reported vulnerabilities and audit errors. Maintenance warnings
remain visible. For releases built with provenance attestations, verify the
downloaded artifact with `gh attestation verify <file> --repo yaheeai/wirefin`.
