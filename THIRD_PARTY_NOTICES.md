# Third-Party Notices / 第三方开源组件声明

Wirefin is licensed under the **Apache License, Version 2.0** (see [LICENSE](LICENSE) and [NOTICE](NOTICE)).  
Wirefin incorporates open-source Rust crates and icon assets under permissive and weak-copyleft licenses summarized below. No GPL, AGPL, or LGPL libraries are linked into Wirefin binaries.

---

## Core UI, Framework & Icon Assets

| Component | License | Upstream Source |
| :--- | :--- | :--- |
| **GPUI** (`gpui`, `gpui_platform`, `gpui_http_client`, etc.) | Apache-2.0 | <https://github.com/zed-industries/gpui> |
| **gpui-kit** (`gpui-kit`, `gpui-component`, `gpui-kit-assets`, `gpui-fast`) | Apache-2.0 | <https://github.com/longbridge/gpui-kit> |
| **Lucide Icons** (embedded via `gpui-kit-assets`) | ISC | <https://lucide.dev/> |

## Cryptography & Compression Crates

| Component | License | Upstream Source |
| :--- | :--- | :--- |
| **RustCrypto** (`sm3`, `sm4`, `sha2`, `hmac`, `aes`, `aes-gcm`, `hkdf`, etc.) | MIT OR Apache-2.0 | <https://github.com/RustCrypto> |
| **flate2** / **miniz_oxide** | MIT OR Apache-2.0 | <https://github.com/rust-lang/flate2-rs> |

## Weak-Copyleft (MPL-2.0) Dependencies

In accordance with the **Mozilla Public License 2.0 (MPL-2.0)**, Wirefin uses the following unmodified upstream crates:

| Component | Version | Usage | License | Upstream Source |
| :--- | :--- | :--- | :--- | :--- |
| **option-ext** | 0.2.0 | Transitive runtime dependency (via `dirs`) | MPL-2.0 | <https://github.com/soc/option-ext> |
| **cbindgen** | 0.28 / 0.29 | Build-time only (not distributed in binaries) | MPL-2.0 | <https://github.com/mozilla/cbindgen> |

No modifications have been made to any MPL-2.0 covered source files; original source code is publicly available at the upstream repositories listed above.

## Runtime System Libraries (Not Bundled)

Wirefin dynamically loads platform packet-capture libraries at runtime and **does not bundle or redistribute** their binaries:

- **macOS**: System `libpcap` (BSD-3-Clause, provided by macOS).
- **Linux**: System `libpcap` (BSD-3-Clause, installed via the distribution package manager).
- **Windows**: **[Npcap](https://npcap.com/)** (`wpcap.dll`, subject to the Npcap License, downloaded and installed independently by the user).

---

## Complete Dependency Manifest

All remaining transitive Rust crates are licensed under permissive licenses (`MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `Unicode-3.0`, `BSL-1.0`, `0BSD`, `Unlicense`, `CC0-1.0`). The complete, exact license inventory for any release build can be inspected from `Cargo.lock` using:

```bash
cargo metadata --format-version 1
```
