# Contributing to Wirefin / 参与贡献指南

Thank you for your interest in contributing to **Wirefin**!

## Development Prerequisites

- **Rust `1.100+`** (Edition 2024, `unsafe_code = "forbid"` across the workspace except `wirefin-capture`).
- **Linux**: Install system libraries before building `wirefin-desktop`:
  ```bash
  sudo apt-get install -y pkg-config cmake libpcap-dev \
    libxkbcommon-dev libxkbcommon-x11-dev libxcb1-dev libxcb-shape0-dev libxcb-xfixes0-dev \
    libwayland-dev libvulkan-dev libfontconfig1-dev libfreetype6-dev libdbus-1-dev libssl-dev
  ```

## Building & Testing Locally

```bash
cargo fmt --all -- --check
cargo test --workspace
cargo build --release -p wirefin-desktop -p wirefin-cli
```

If you have both Homebrew Rust and `rustup` on macOS, invoke the `rustup` stable toolchain explicitly (`rustup which --toolchain stable cargo`).

## Guidelines

1. **Adding L7 Protocol Dissectors**: Read [CONTRIBUTING_PROTOCOLS.md](CONTRIBUTING_PROTOCOLS.md) for the `ProtocolDissector` architecture and test requirements.
2. **Desktop UI Changes**: Follow [docs/UI_DESIGN_SPEC.md](docs/UI_DESIGN_SPEC.md) — reuse tokens in `apps/wirefin-desktop/src/ui_tokens.rs` and components in `apps/wirefin-desktop/src/ui_kit/`. Keep `ui_tokens::tests::desktop_views_comply_with_ui_design_spec` passing.
3. **i18n Parity**: Keep `apps/wirefin-desktop/locales/zh-CN.json`, `en-US.json`, and `zh-to-en.json` in sync so all `i18n::tests::*` guardrails pass.
4. **Anonymized Fixtures**: Never commit real production captures containing credentials, tokens, or PII; use synthetic or thoroughly scrubbed `.pcapng` test cases.

## Pull Request Workflow

1. Fork `https://github.com/yaheeai/wirefin` and create a feature branch from `main`.
2. Ensure `cargo fmt --all -- --check` and `cargo test --workspace` pass cleanly with zero warnings.
3. Open a Pull Request describing the motivation, changes, and verification steps.

By contributing, you agree that your contributions will be licensed under the **Apache License 2.0** ([LICENSE](LICENSE)).
