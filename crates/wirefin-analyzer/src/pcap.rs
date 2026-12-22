//! Pure-Rust `.pcap` and `.pcapng` reader/writer with optional Wirefin ProcessInfo extension.

use std::sync::Arc;

use wirefin_core::{CoreError, LinkType, PacketId, ProcessInfo, RawPacket};

const PCAPNG_BLOCK_SHB: u32 = 0x0A0D_0D0A;
const PCAPNG_BLOCK_IDB: u32 = 0x0000_0001;
const PCAPNG_BLOCK_EPB: u32 = 0x0000_0006;
/// Standard PCAPNG Decryption Secrets Block (DSB).
const PCAPNG_BLOCK_DSB: u32 = 0x0000_000A;
/// Standard PCAPNG DSB Secrets Type: TLS Key Log (`"TLSK"`).
const DSB_SECRETS_TYPE_TLS_KEYLOG: u32 = 0x544C_534B;
/// Custom Block (do not copy) used by Wirefin to preserve ProcessInfo while staying Wireshark-compatible.
const PCAPNG_BLOCK_WIREFIN_PROC: u32 = 0x4000_0BAD;
/// Private Enterprise Number placeholder used to tag Wirefin's custom block payload.
const WIREFIN_PEN_MAGIC: u32 = 0x5746_494E; // "WFIN"

/// Parsed capture payload containing raw packets plus any embedded TLS/TLCP KeyLog secrets
/// extracted from PCAPNG Decryption Secrets Blocks (`0x0000000A`).
#[derive(Debug, Clone, Default)]
pub struct CaptureData {
    pub packets: Vec<RawPacket>,
    pub tls_keylog_secrets: Vec<String>,
}

/// Reads either `.pcap` or `.pcapng` bytes automatically based on the leading magic number,
/// also extracting any PCAPNG Decryption Secrets Blocks (`TLSK`).
pub fn read_capture_with_secrets(bytes: &[u8]) -> Result<CaptureData, CoreError> {
    if bytes.len() < 4 {
        return Err(CoreError::TruncatedFrame {
            expected: 4,
            actual: bytes.len(),
        });
    }
    let magic_be = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    match magic_be {
        0x0A0D_0D0A => read_pcapng(bytes),
        0xA1B2_C3D4 | 0xA1B2_3C4D => Ok(CaptureData {
            packets: read_pcap(bytes, false, magic_be == 0xA1B2_3C4D)?,
            tls_keylog_secrets: Vec::new(),
        }),
        0xD4C3_B2A1 | 0x4D3C_B2A1 => Ok(CaptureData {
            packets: read_pcap(bytes, true, magic_be == 0x4D3C_B2A1)?,
            tls_keylog_secrets: Vec::new(),
        }),
        _ => Err(CoreError::InvalidPacket(format!(
            "unrecognized capture magic 0x{magic_be:08x}"
        ))),
    }
}

/// Reads either `.pcap` or `.pcapng` bytes automatically based on the leading magic number.
pub fn read_capture(bytes: &[u8]) -> Result<Vec<RawPacket>, CoreError> {
    read_capture_with_secrets(bytes).map(|data| data.packets)
}

fn read_u16(b: &[u8], off: usize, le: bool) -> Result<u16, CoreError> {
    let end = off + 2;
    if end > b.len() {
        return Err(CoreError::TruncatedFrame {
            expected: end,
            actual: b.len(),
        });
    }
    let arr = [b[off], b[off + 1]];
    Ok(if le {
        u16::from_le_bytes(arr)
    } else {
        u16::from_be_bytes(arr)
    })
}

fn read_u32(b: &[u8], off: usize, le: bool) -> Result<u32, CoreError> {
    let end = off + 4;
    if end > b.len() {
        return Err(CoreError::TruncatedFrame {
            expected: end,
            actual: b.len(),
        });
    }
    let arr = [b[off], b[off + 1], b[off + 2], b[off + 3]];
    Ok(if le {
        u32::from_le_bytes(arr)
    } else {
        u32::from_be_bytes(arr)
    })
}

fn read_pcap(bytes: &[u8], le: bool, nanos: bool) -> Result<Vec<RawPacket>, CoreError> {
    if bytes.len() < 24 {
        return Err(CoreError::TruncatedFrame {
            expected: 24,
            actual: bytes.len(),
        });
    }
    let network = read_u32(bytes, 20, le)?;
    let link_type = LinkType::from_dlt(network);

    let mut out = Vec::new();
    let mut pos = 24usize;
    let mut next_id = 1u64;

    while pos + 16 <= bytes.len() {
        let ts_sec = read_u32(bytes, pos, le)? as u64;
        let ts_sub = read_u32(bytes, pos + 4, le)? as u64;
        let incl_len = read_u32(bytes, pos + 8, le)? as usize;
        let orig_len = read_u32(bytes, pos + 12, le)?;
        pos += 16;

        if pos + incl_len > bytes.len() {
            return Err(CoreError::TruncatedFrame {
                expected: pos + incl_len,
                actual: bytes.len(),
            });
        }

        let timestamp_ns = if nanos {
            ts_sec.saturating_mul(1_000_000_000).saturating_add(ts_sub)
        } else {
            ts_sec
                .saturating_mul(1_000_000_000)
                .saturating_add(ts_sub.saturating_mul(1_000))
        };

        out.push(RawPacket {
            id: PacketId(next_id),
            timestamp_ns,
            link_type,
            wire_len: orig_len,
            data: Arc::from(&bytes[pos..pos + incl_len]),
            process: None,
            iface: None,
        });
        next_id += 1;
        pos += incl_len;
    }

    Ok(out)
}

fn read_pcapng(bytes: &[u8]) -> Result<CaptureData, CoreError> {
    let mut pos = 0usize;
    let mut le = true;
    let mut interfaces: Vec<(LinkType, u64)> = Vec::new(); // (link_type, ts_scale_ns)
    let mut pending_proc: Option<ProcessInfo> = None;
    let mut out = Vec::new();
    let mut tls_keylog_secrets = Vec::new();
    let mut next_id = 1u64;

    while pos + 12 <= bytes.len() {
        let btype = read_u32(bytes, pos, le)?;
        if btype == PCAPNG_BLOCK_SHB {
            if pos + 12 > bytes.len() {
                break;
            }
            let bom = u32::from_le_bytes([
                bytes[pos + 8],
                bytes[pos + 9],
                bytes[pos + 10],
                bytes[pos + 11],
            ]);
            le = bom == 0x1A2B_3C4D;
            let blen = read_u32(bytes, pos + 4, le)? as usize;
            if blen < 28 || pos + blen > bytes.len() {
                return Err(CoreError::InvalidPacket(
                    "invalid pcapng SHB length".to_string(),
                ));
            }
            interfaces.clear();
            pos += blen;
            continue;
        }

        let blen = read_u32(bytes, pos + 4, le)? as usize;
        if blen < 12 || pos + blen > bytes.len() {
            return Err(CoreError::InvalidPacket(format!(
                "invalid pcapng block length {blen} at offset {pos}"
            )));
        }
        let body = &bytes[pos + 8..pos + blen - 4];

        match btype {
            PCAPNG_BLOCK_IDB => {
                if body.len() >= 8 {
                    let link_code = read_u16(body, 0, le)? as u32;
                    let ts_scale_ns = parse_idb_ts_scale(&body[8..], le);
                    interfaces.push((LinkType::from_dlt(link_code), ts_scale_ns));
                }
            }
            PCAPNG_BLOCK_WIREFIN_PROC => {
                pending_proc = parse_wirefin_proc_block(body);
            }
            PCAPNG_BLOCK_DSB => {
                if body.len() >= 8 {
                    let secrets_type = read_u32(body, 0, le)?;
                    let secrets_len = read_u32(body, 4, le)? as usize;
                    if secrets_type == DSB_SECRETS_TYPE_TLS_KEYLOG && 8 + secrets_len <= body.len()
                    {
                        let text = String::from_utf8_lossy(&body[8..8 + secrets_len]).into_owned();
                        if !text.trim().is_empty() {
                            tls_keylog_secrets.push(text);
                        }
                    }
                }
            }
            PCAPNG_BLOCK_EPB => {
                if body.len() < 20 {
                    return Err(CoreError::InvalidPacket("truncated pcapng EPB".to_string()));
                }
                let iface_id = read_u32(body, 0, le)? as usize;
                let ts_high = read_u32(body, 4, le)? as u64;
                let ts_low = read_u32(body, 8, le)? as u64;
                let cap_len = read_u32(body, 12, le)? as usize;
                let orig_len = read_u32(body, 16, le)?;
                if 20 + cap_len > body.len() {
                    return Err(CoreError::TruncatedFrame {
                        expected: 20 + cap_len,
                        actual: body.len(),
                    });
                }
                let (link_type, ts_scale_ns) = interfaces
                    .get(iface_id)
                    .copied()
                    .unwrap_or((LinkType::Ethernet, 1_000));
                let raw_ts = (ts_high << 32) | ts_low;
                let timestamp_ns = raw_ts.saturating_mul(ts_scale_ns);

                out.push(RawPacket {
                    id: PacketId(next_id),
                    timestamp_ns,
                    link_type,
                    wire_len: orig_len,
                    data: Arc::from(&body[20..20 + cap_len]),
                    process: pending_proc.take(),
                    iface: None,
                });
                next_id += 1;
            }
            _ => {}
        }

        pos += blen;
    }

    Ok(CaptureData {
        packets: out,
        tls_keylog_secrets,
    })
}

fn parse_idb_ts_scale(opts: &[u8], le: bool) -> u64 {
    let mut pos = 0usize;
    while pos + 4 <= opts.len() {
        let Ok(code) = read_u16(opts, pos, le) else {
            break;
        };
        let Ok(len) = read_u16(opts, pos + 2, le) else {
            break;
        };
        pos += 4;
        if code == 0 {
            break;
        }
        if code == 9 && len == 1 && pos < opts.len() {
            let val = opts[pos];
            // Only power-of-10 resolution supported here (default microsecond = 6).
            if val & 0x80 == 0 && val <= 9 {
                let exp = 9u32.saturating_sub(val as u32);
                return 10u64.pow(exp);
            }
        }
        let padded = (len as usize + 3) & !3;
        pos = pos.saturating_add(padded);
    }
    1_000 // default: microseconds
}

fn parse_wirefin_proc_block(body: &[u8]) -> Option<ProcessInfo> {
    // Layout: [PEN magic u32 LE][pid u32 LE][name_len u16 LE][name UTF-8 bytes]
    if body.len() < 10 {
        return None;
    }
    let pen = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
    if pen != WIREFIN_PEN_MAGIC {
        return None;
    }
    let pid = u32::from_le_bytes([body[4], body[5], body[6], body[7]]);
    let name_len = u16::from_le_bytes([body[8], body[9]]) as usize;
    if 10 + name_len > body.len() {
        return None;
    }
    let name = String::from_utf8_lossy(&body[10..10 + name_len]).into_owned();
    Some(ProcessInfo {
        pid,
        name,
        exe_path: None,
    })
}

/// Writes packets into standard `.pcapng` (nanosecond resolution) while embedding
/// Wirefin `ProcessInfo` custom blocks so Wireshark remains compatible and Wirefin
/// preserves process attribution on reload.
pub fn write_pcapng(packets: &[RawPacket]) -> Vec<u8> {
    let mut buf = Vec::new();

    // 1. SHB
    let mut shb_body = Vec::new();
    shb_body.extend_from_slice(&0x1A2B_3C4Du32.to_le_bytes()); // Byte-Order Magic
    shb_body.extend_from_slice(&1u16.to_le_bytes()); // Major
    shb_body.extend_from_slice(&0u16.to_le_bytes()); // Minor
    shb_body.extend_from_slice(&(-1i64).to_le_bytes()); // Unspecified section length
    push_block(&mut buf, PCAPNG_BLOCK_SHB, &shb_body);

    // 2. IDB (single interface with nanosecond resolution option 9 = 9)
    let link = packets
        .first()
        .map(|p| p.link_type)
        .unwrap_or(LinkType::Ethernet);
    let mut idb_body = Vec::new();
    idb_body.extend_from_slice(&(link.to_dlt() as u16).to_le_bytes());
    idb_body.extend_from_slice(&0u16.to_le_bytes()); // reserved
    idb_body.extend_from_slice(&65535u32.to_le_bytes()); // snaplen
    // option if_tsresol (9): length 1, value 9 (10^-9 s), padded to 4 bytes
    idb_body.extend_from_slice(&9u16.to_le_bytes());
    idb_body.extend_from_slice(&1u16.to_le_bytes());
    idb_body.extend_from_slice(&[9u8, 0, 0, 0]);
    // option endofopt (0)
    idb_body.extend_from_slice(&[0, 0, 0, 0]);
    push_block(&mut buf, PCAPNG_BLOCK_IDB, &idb_body);

    // 3. Packets (+ optional ProcessInfo custom block)
    for pkt in packets {
        if let Some(ref proc) = pkt.process {
            let name_bytes = proc.name.as_bytes();
            let name_len = name_bytes.len().min(u16::MAX as usize);
            let mut pbody = Vec::with_capacity(10 + name_len);
            pbody.extend_from_slice(&WIREFIN_PEN_MAGIC.to_le_bytes());
            pbody.extend_from_slice(&proc.pid.to_le_bytes());
            pbody.extend_from_slice(&(name_len as u16).to_le_bytes());
            pbody.extend_from_slice(&name_bytes[..name_len]);
            pad_to_4(&mut pbody);
            push_block(&mut buf, PCAPNG_BLOCK_WIREFIN_PROC, &pbody);
        }

        let mut epb_body = Vec::with_capacity(20 + pkt.data.len() + 4);
        epb_body.extend_from_slice(&0u32.to_le_bytes()); // interface ID 0
        epb_body.extend_from_slice(&((pkt.timestamp_ns >> 32) as u32).to_le_bytes());
        epb_body.extend_from_slice(&(pkt.timestamp_ns as u32).to_le_bytes());
        epb_body.extend_from_slice(&(pkt.data.len() as u32).to_le_bytes());
        epb_body.extend_from_slice(&pkt.wire_len.to_le_bytes());
        epb_body.extend_from_slice(&pkt.data);
        pad_to_4(&mut epb_body);
        push_block(&mut buf, PCAPNG_BLOCK_EPB, &epb_body);
    }

    buf
}

/// Writes packets into standard `.pcapng` (nanosecond resolution), optionally embedding a
/// standard Decryption Secrets Block (`TLSK`) for TLS/TLCP keylog material.
pub fn write_pcapng_with_dsb(packets: &[RawPacket], tls_keylog: Option<&str>) -> Vec<u8> {
    let mut out = write_pcapng(packets);
    if let Some(keylog) = tls_keylog
        && !keylog.trim().is_empty()
    {
        let raw = keylog.as_bytes();
        let mut body = Vec::with_capacity(8 + raw.len() + 4);
        body.extend_from_slice(&DSB_SECRETS_TYPE_TLS_KEYLOG.to_le_bytes());
        body.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        body.extend_from_slice(raw);
        let pad = (4 - (raw.len() % 4)) % 4;
        body.resize(body.len() + pad, 0);
        push_block(&mut out, PCAPNG_BLOCK_DSB, &body);
    }
    out
}

fn push_block(out: &mut Vec<u8>, block_type: u32, body: &[u8]) {
    let total_len = (12 + body.len()) as u32;
    out.extend_from_slice(&block_type.to_le_bytes());
    out.extend_from_slice(&total_len.to_le_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(&total_len.to_le_bytes());
}

fn pad_to_4(buf: &mut Vec<u8>) {
    let rem = buf.len() % 4;
    if rem != 0 {
        buf.resize(buf.len() + (4 - rem), 0);
    }
}
