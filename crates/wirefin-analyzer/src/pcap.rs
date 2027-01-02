//! Pure-Rust `.pcap` and `.pcapng` reader/writer with optional Wirefin ProcessInfo extension.

use std::sync::Arc;

use wirefin_core::{CoreError, LinkType, PacketId, ProcessInfo, RawPacket};

const PCAPNG_BLOCK_SHB: u32 = 0x0A0D_0D0A;
const PCAPNG_BLOCK_IDB: u32 = 0x0000_0001;
const PCAPNG_BLOCK_SPB: u32 = 0x0000_0003;
const PCAPNG_BLOCK_EPB: u32 = 0x0000_0006;
/// Standard PCAPNG Decryption Secrets Block (DSB).
const PCAPNG_BLOCK_DSB: u32 = 0x0000_000A;
/// Standard PCAPNG DSB Secrets Type: TLS Key Log (`"TLSK"`).
const DSB_SECRETS_TYPE_TLS_KEYLOG: u32 = 0x544C_534B;
/// Custom Block (do not copy) used by Wirefin to preserve ProcessInfo while staying Wireshark-compatible.
const PCAPNG_BLOCK_WIREFIN_PROC: u32 = 0x4000_0BAD;
/// Private Enterprise Number placeholder used to tag Wirefin's custom block payload.
const WIREFIN_PEN_MAGIC: u32 = 0x5746_494E; // "WFIN"
/// Private Enterprise Number tag for Wirefin capture node attribution custom block.
const WIREFIN_NODE_PEN_MAGIC: u32 = 0x5746_4E44; // "WFND"

/// Stamps every packet in `packets` with `capture_node = Some(node)` (useful when merging
/// multiple offline `.pcap` / `.pcapng` files as distinct capture nodes).
pub fn tag_packets_with_node(packets: &mut [RawPacket], node: impl Into<String>) {
    let label = node.into();
    if label.trim().is_empty() {
        return;
    }
    for pkt in packets {
        pkt.capture_node = Some(label.clone());
    }
}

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
            capture_node: None,
        });
        next_id += 1;
        pos += incl_len;
    }

    Ok(out)
}

fn read_pcapng(bytes: &[u8]) -> Result<CaptureData, CoreError> {
    let mut pos = 0usize;
    let mut le = true;
    let mut interfaces: Vec<(LinkType, u64, u64, i64, Option<String>)> = Vec::new(); // (link_type, ts_num_ns, ts_den, ts_offset_s)
    let mut pending_proc: Option<ProcessInfo> = None;
    let mut pending_node: Option<String> = None;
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
            pending_proc = None;
            pending_node = None;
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
                    let (ts_num, ts_den, ts_offset_s, iface) = parse_idb_ts_meta(&body[8..], le);
                    interfaces.push((
                        LinkType::from_dlt(link_code),
                        ts_num,
                        ts_den,
                        ts_offset_s,
                        iface,
                    ));
                }
            }
            PCAPNG_BLOCK_WIREFIN_PROC => {
                if let Some(proc) = parse_wirefin_proc_block(body) {
                    pending_proc = Some(proc);
                } else if let Some(node) = parse_wirefin_node_block(body) {
                    pending_node = Some(node);
                }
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
            PCAPNG_BLOCK_SPB => {
                if body.len() < 4 {
                    return Err(CoreError::InvalidPacket("truncated pcapng SPB".to_string()));
                }
                let orig_len = read_u32(body, 0, le)?;
                let cap_len = (orig_len as usize).min(body.len() - 4);
                let (link_type, _, _, _, iface) =
                    interfaces
                        .first()
                        .cloned()
                        .unwrap_or((LinkType::Ethernet, 1_000, 1, 0, None));
                out.push(RawPacket {
                    id: PacketId(next_id),
                    timestamp_ns: 0,
                    link_type,
                    wire_len: orig_len,
                    data: Arc::from(&body[4..4 + cap_len]),
                    process: pending_proc.take(),
                    iface,
                    capture_node: pending_node.take(),
                });
                next_id += 1;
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
                let (link_type, ts_num, ts_den, ts_offset_s, iface) = interfaces
                    .get(iface_id)
                    .cloned()
                    .unwrap_or((LinkType::Ethernet, 1_000, 1, 0, None));
                let raw_ts = (ts_high << 32) | ts_low;
                let scaled_ns = if ts_den == 1 {
                    raw_ts.saturating_mul(ts_num)
                } else {
                    (((raw_ts as u128) * (ts_num as u128)) / (ts_den as u128)).min(u64::MAX as u128)
                        as u64
                };
                let offset_ns = (ts_offset_s as i128).saturating_mul(1_000_000_000);
                let timestamp_ns = (scaled_ns as i128)
                    .saturating_add(offset_ns)
                    .clamp(0, u64::MAX as i128) as u64;

                out.push(RawPacket {
                    id: PacketId(next_id),
                    timestamp_ns,
                    link_type,
                    wire_len: orig_len,
                    data: Arc::from(&body[20..20 + cap_len]),
                    process: pending_proc.take(),
                    iface,
                    capture_node: pending_node.take(),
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

/// Parses IDB timestamp options: `(num_ns, den, offset_seconds)` so that
/// `timestamp_ns = raw_ts * num_ns / den + offset_seconds * 1e9`.
fn parse_idb_ts_meta(opts: &[u8], le: bool) -> (u64, u64, i64, Option<String>) {
    let mut iface = None;
    let mut num_ns = 1_000u64; // default: microseconds (10^-6 s)
    let mut den = 1u64;
    let mut offset_s = 0i64;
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
        if code == 2 && len > 0 && len <= 256 && pos + len as usize <= opts.len() {
            iface = std::str::from_utf8(&opts[pos..pos + len as usize])
                .ok()
                .filter(|s| !s.contains(char::is_control))
                .map(str::to_owned);
        } else if code == 9 && len == 1 && pos < opts.len() {
            let val = opts[pos];
            if val & 0x80 == 0 {
                // Decimal power: 10^-val seconds
                if val <= 9 {
                    num_ns = 10u64.pow(9u32 - val as u32);
                    den = 1;
                } else {
                    num_ns = 1;
                    den = 10u64.saturating_pow((val as u32).saturating_sub(9));
                }
            } else {
                // Binary power: 2^-(val & 0x7f) seconds
                let shift = (val & 0x7f) as u32;
                num_ns = 1_000_000_000u64;
                den = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
            }
        } else if code == 14 && len == 8 && pos + 8 <= opts.len() {
            // Option 14: if_tsoffset (signed 64-bit seconds)
            let b = &opts[pos..pos + 8];
            offset_s = if le {
                i64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
            } else {
                i64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
            };
        }
        let padded = (len as usize + 3) & !3;
        pos = pos.saturating_add(padded);
    }
    (num_ns, den, offset_s, iface)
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

fn parse_wirefin_node_block(body: &[u8]) -> Option<String> {
    // Layout: [PEN magic "WFND" u32 LE][name_len u16 LE][name UTF-8 bytes]
    if body.len() < 6 {
        return None;
    }
    let pen = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
    if pen != WIREFIN_NODE_PEN_MAGIC {
        return None;
    }
    let name_len = u16::from_le_bytes([body[4], body[5]]) as usize;
    if 6 + name_len > body.len() || name_len == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&body[6..6 + name_len]).into_owned())
}

/// Writes packets into standard `.pcapng` (nanosecond resolution) while embedding
/// Wirefin `ProcessInfo` custom blocks so Wireshark remains compatible and Wirefin
/// preserves process attribution on reload.
pub fn write_pcapng(packets: &[RawPacket]) -> Vec<u8> {
    write_pcapng_with_dsb(packets, None)
}

/// Writes packets into standard `.pcapng` (nanosecond resolution), emitting one IDB per distinct
/// `LinkType` and optionally embedding a Decryption Secrets Block (`TLSK`) immediately after
/// the IDB(s) and before the EPB blocks so single-pass readers (`tshark -r`) decrypt all frames.
pub fn write_pcapng_with_dsb(packets: &[RawPacket], tls_keylog: Option<&str>) -> Vec<u8> {
    let mut buf = Vec::new();

    // 1. SHB
    let mut shb_body = Vec::new();
    shb_body.extend_from_slice(&0x1A2B_3C4Du32.to_le_bytes()); // Byte-Order Magic
    shb_body.extend_from_slice(&1u16.to_le_bytes()); // Major
    shb_body.extend_from_slice(&0u16.to_le_bytes()); // Minor
    shb_body.extend_from_slice(&(-1i64).to_le_bytes()); // Unspecified section length
    push_block(&mut buf, PCAPNG_BLOCK_SHB, &shb_body);

    // 2. IDBs (one per distinct LinkType in order; default Ethernet if empty)
    let mut link_types: Vec<(LinkType, Option<&str>)> = Vec::new();
    for pkt in packets {
        if !link_types.contains(&(pkt.link_type, pkt.iface.as_deref())) {
            link_types.push((pkt.link_type, pkt.iface.as_deref()));
        }
    }
    if link_types.is_empty() {
        link_types.push((LinkType::Ethernet, None));
    }
    for (link, name) in &link_types {
        let mut idb_body = Vec::new();
        idb_body.extend_from_slice(&(link.to_dlt() as u16).to_le_bytes());
        idb_body.extend_from_slice(&0u16.to_le_bytes()); // reserved
        idb_body.extend_from_slice(&65535u32.to_le_bytes()); // snaplen
        // option if_tsresol (9): length 1, value 9 (10^-9 s), padded to 4 bytes
        if let Some(name) = name.filter(|n| n.len() <= 256) {
            idb_body.extend_from_slice(&2u16.to_le_bytes());
            idb_body.extend_from_slice(&(name.len() as u16).to_le_bytes());
            idb_body.extend_from_slice(name.as_bytes());
            pad_to_4(&mut idb_body);
        }
        idb_body.extend_from_slice(&9u16.to_le_bytes());
        idb_body.extend_from_slice(&1u16.to_le_bytes());
        idb_body.extend_from_slice(&[9u8, 0, 0, 0]);
        // option endofopt (0)
        idb_body.extend_from_slice(&[0, 0, 0, 0]);
        push_block(&mut buf, PCAPNG_BLOCK_IDB, &idb_body);
    }

    // 3. Optional DSB placed BEFORE EPB blocks for single-pass readers (e.g. tshark -r).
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
        push_block(&mut buf, PCAPNG_BLOCK_DSB, &body);
    }

    // 4. Packets (+ optional ProcessInfo custom block)
    for pkt in packets {
        let iface_id = link_types
            .iter()
            .position(|lt| *lt == (pkt.link_type, pkt.iface.as_deref()))
            .unwrap_or(0) as u32;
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

        if let Some(ref node) = pkt.capture_node
            && !node.is_empty()
        {
            let name_bytes = node.as_bytes();
            let name_len = name_bytes.len().min(u16::MAX as usize);
            let mut nbody = Vec::with_capacity(6 + name_len);
            nbody.extend_from_slice(&WIREFIN_NODE_PEN_MAGIC.to_le_bytes());
            nbody.extend_from_slice(&(name_len as u16).to_le_bytes());
            nbody.extend_from_slice(&name_bytes[..name_len]);
            pad_to_4(&mut nbody);
            push_block(&mut buf, PCAPNG_BLOCK_WIREFIN_PROC, &nbody);
        }

        let mut epb_body = Vec::with_capacity(20 + pkt.data.len() + 4);
        epb_body.extend_from_slice(&iface_id.to_le_bytes());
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
