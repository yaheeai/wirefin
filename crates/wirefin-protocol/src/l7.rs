//! L7 protocol dissectors (DNS, TLS, HTTP/1.1) and modular extension trait.

use std::net::{Ipv4Addr, Ipv6Addr};

use wirefin_core::{
    AppProto, ByteRange, ByteSource, FieldSpan, LayerLevel, LayerNode, TransportProto,
};

/// Context passed into every L7 dissector.
pub struct DissectContext<'a> {
    pub frame: &'a [u8],
    pub payload_range: ByteRange,
    pub transport: TransportProto,
    pub src_port: u16,
    pub dst_port: u16,
}

impl<'a> DissectContext<'a> {
    pub fn payload(&self) -> &'a [u8] {
        &self.frame[self.payload_range.start..self.payload_range.end]
    }
}

/// Extracted L7 metadata used for flow grouping, pairing, timeline summaries, and break detection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct L7Meta {
    pub dns_txid: Option<u16>,
    pub dns_is_response: bool,
    pub dns_domain: Option<String>,
    pub dns_rcode: Option<u8>,
    pub dns_answers: Vec<String>,
    pub tls_sni: Option<String>,
    pub tls_alpn: Vec<String>,
    pub tls_alert_fatal: Option<(u8, String)>,
    pub http_method: Option<String>,
    pub http_path: Option<String>,
    pub http_host: Option<String>,
    pub http_status: Option<u16>,
}

/// Output produced by an L7 dissector.
#[derive(Debug, Clone)]
pub struct L7Output {
    pub proto: AppProto,
    pub summary: String,
    pub layer: LayerNode,
    pub payload_preview: Option<String>,
    pub curl: Option<String>,
    pub meta: L7Meta,
}

/// Modular trait allowing community contributors to add new L7 dissectors cleanly.
pub trait ProtocolDissector {
    fn name(&self) -> &'static str;
    fn dissect(&self, ctx: &DissectContext<'_>) -> Option<L7Output>;
}

/// Runs built-in L7 dissectors in deterministic order (`DNS -> TLS -> HTTP/1.1 -> Enterprise TCP L7`).
pub fn dissect_builtin_l7(ctx: &DissectContext<'_>) -> Option<L7Output> {
    if ctx.payload_range.is_empty() {
        return None;
    }
    let dissectors: [&dyn ProtocolDissector; 4] = [
        &DnsDissector,
        &TlsDissector,
        &Http1Dissector,
        &EnterpriseTcpL7Dissector,
    ];
    for dissector in dissectors {
        if let Some(out) = dissector.dissect(ctx) {
            return Some(out);
        }
    }
    None
}

// ---------- DNS ----------

pub struct DnsDissector;

impl ProtocolDissector for DnsDissector {
    fn name(&self) -> &'static str {
        "dns"
    }

    fn dissect(&self, ctx: &DissectContext<'_>) -> Option<L7Output> {
        if ctx.src_port != 53 && ctx.dst_port != 53 {
            return None;
        }
        let (dns, base) = match ctx.transport {
            TransportProto::Udp => (ctx.payload(), ctx.payload_range.start),
            TransportProto::Tcp => {
                let p = ctx.payload();
                if p.len() < 14 {
                    return None;
                }
                (&p[2..], ctx.payload_range.start + 2)
            }
            _ => return None,
        };
        if dns.len() < 12 {
            return None;
        }

        let txid = u16::from_be_bytes([dns[0], dns[1]]);
        let flags = u16::from_be_bytes([dns[2], dns[3]]);
        let is_resp = (flags & 0x8000) != 0;
        let rcode = (flags & 0x000f) as u8;
        let qdcount = u16::from_be_bytes([dns[4], dns[5]]);
        let ancount = u16::from_be_bytes([dns[6], dns[7]]);

        let mut fields = vec![
            FieldSpan {
                name: "Transaction ID".to_string(),
                value: format!("0x{txid:04x}"),
                byte_range: ByteRange::new(base, base + 2),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "Flags".to_string(),
                value: format!(
                    "0x{flags:04x} ({}, RCODE={rcode})",
                    if is_resp { "Response" } else { "Query" }
                ),
                byte_range: ByteRange::new(base + 2, base + 4),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "Questions".to_string(),
                value: qdcount.to_string(),
                byte_range: ByteRange::new(base + 4, base + 6),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "Answers".to_string(),
                value: ancount.to_string(),
                byte_range: ByteRange::new(base + 6, base + 8),
                source: ByteSource::Frame,
            },
        ];

        let mut cursor = 12usize;
        let mut qname = None;
        if qdcount > 0
            && let Some((name, next)) = read_dns_name(dns, cursor)
        {
            fields.push(FieldSpan {
                name: "Query Name".to_string(),
                value: name.clone(),
                byte_range: ByteRange::new(base + cursor, base + next.min(dns.len())),
                source: ByteSource::Frame,
            });
            qname = Some(name);
            cursor = (next + 4).min(dns.len());
        }

        let mut answers = Vec::new();
        for _ in 0..ancount {
            let Some((_aname, after_name)) = read_dns_name(dns, cursor) else {
                break;
            };
            if after_name + 10 > dns.len() {
                break;
            }
            let rtype = u16::from_be_bytes([dns[after_name], dns[after_name + 1]]);
            let ttl = u32::from_be_bytes([
                dns[after_name + 4],
                dns[after_name + 5],
                dns[after_name + 6],
                dns[after_name + 7],
            ]);
            let rdlen = u16::from_be_bytes([dns[after_name + 8], dns[after_name + 9]]) as usize;
            let rdata_start = after_name + 10;
            let rdata_end = rdata_start + rdlen;
            if rdata_end > dns.len() {
                break;
            }
            let answer_str = match (rtype, rdlen) {
                (1, 4) => Some(
                    Ipv4Addr::new(
                        dns[rdata_start],
                        dns[rdata_start + 1],
                        dns[rdata_start + 2],
                        dns[rdata_start + 3],
                    )
                    .to_string(),
                ),
                (28, 16) => {
                    let mut b = [0u8; 16];
                    b.copy_from_slice(&dns[rdata_start..rdata_end]);
                    Some(Ipv6Addr::from(b).to_string())
                }
                _ => None,
            };
            if let Some(ip) = answer_str {
                fields.push(FieldSpan {
                    name: format!("Answer (TTL {ttl}s)"),
                    value: ip.clone(),
                    byte_range: ByteRange::new(base + rdata_start, base + rdata_end),
                    source: ByteSource::Frame,
                });
                answers.push(ip);
            }
            cursor = rdata_end;
        }

        let domain_label = qname.clone().unwrap_or_else(|| "?".to_string());
        let summary = if is_resp {
            if !answers.is_empty() {
                format!("DNS Response {domain_label} -> {}", answers.join(", "))
            } else {
                format!("DNS Response {domain_label} (RCODE={rcode})")
            }
        } else {
            format!("DNS Query {domain_label}")
        };

        Some(L7Output {
            proto: AppProto::Dns,
            summary: summary.clone(),
            layer: LayerNode {
                level: LayerLevel::L7,
                title: if is_resp {
                    "DNS (Response)".to_string()
                } else {
                    "DNS (Query)".to_string()
                },
                byte_range: ctx.payload_range,
                source: ByteSource::Frame,
                fields,
            },
            payload_preview: Some(summary),
            curl: None,
            meta: L7Meta {
                dns_txid: Some(txid),
                dns_is_response: is_resp,
                dns_domain: qname,
                dns_rcode: Some(rcode),
                dns_answers: answers,
                ..L7Meta::default()
            },
        })
    }
}

/// Decodes an RFC 1035 domain name with bounded jump protection against compression loops.
fn read_dns_name(buf: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut end_pos = None;
    let mut jumps = 0u8;

    loop {
        if pos >= buf.len() || jumps > 16 {
            return None;
        }
        let len = buf[pos];
        if len == 0 {
            if end_pos.is_none() {
                end_pos = Some(pos + 1);
            }
            break;
        }
        if (len & 0xc0) == 0xc0 {
            if pos + 1 >= buf.len() {
                return None;
            }
            let ptr = (((len & 0x3f) as usize) << 8) | (buf[pos + 1] as usize);
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            pos = ptr;
            jumps += 1;
            continue;
        }
        let label_len = len as usize;
        let next = pos + 1 + label_len;
        if next > buf.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&buf[pos + 1..next]).into_owned());
        pos = next;
    }

    Some((labels.join("."), end_pos.unwrap_or(pos)))
}

// ---------- TLS 1.2 / 1.3 ----------

pub struct TlsDissector;

impl ProtocolDissector for TlsDissector {
    fn name(&self) -> &'static str {
        "tls"
    }

    fn dissect(&self, ctx: &DissectContext<'_>) -> Option<L7Output> {
        if ctx.transport != TransportProto::Tcp {
            return None;
        }
        let p = ctx.payload();
        if p.len() < 5 {
            return None;
        }
        let content_type = p[0];
        if !matches!(content_type, 0x15 | 0x16 | 0x17) {
            return None;
        }
        let is_tlcp = (p[1], p[2]) == (0x01, 0x01);
        if !is_tlcp && (p[1] != 0x03 || p[2] > 0x04) {
            return None;
        }
        let base = ctx.payload_range.start;
        let rec_len = u16::from_be_bytes([p[3], p[4]]) as usize;
        let version = match (p[1], p[2]) {
            (1, 1) => "TLCP 1.1",
            (3, 1) => "TLS 1.0",
            (3, 2) => "TLS 1.1",
            (3, 3) => "TLS 1.2",
            (3, 4) => "TLS 1.3",
            _ => "TLS",
        };
        let proto_label = if is_tlcp { "TLCP" } else { "TLS" };

        let mut fields = vec![
            FieldSpan {
                name: "Content Type".to_string(),
                value: format!(
                    "0x{content_type:02x} ({})",
                    match content_type {
                        0x15 => "Alert",
                        0x16 => "Handshake",
                        0x17 => "Application Data",
                        _ => "Other",
                    }
                ),
                byte_range: ByteRange::new(base, base + 1),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "Record Version".to_string(),
                value: version.to_string(),
                byte_range: ByteRange::new(base + 1, base + 3),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "Length".to_string(),
                value: format!("{rec_len} bytes"),
                byte_range: ByteRange::new(base + 3, base + 5),
                source: ByteSource::Frame,
            },
        ];

        let mut meta = L7Meta::default();
        let (title, summary) = match content_type {
            0x15 => {
                let alert_body = &p[5..p.len().min(5 + rec_len)];
                if alert_body.len() >= 2 {
                    let level = alert_body[0];
                    let desc = alert_body[1];
                    let desc_name = tls_alert_description(desc);
                    let level_name = if level == 2 { "Fatal" } else { "Warning" };
                    fields.push(FieldSpan {
                        name: "Alert Level".to_string(),
                        value: format!("{level} ({level_name})"),
                        byte_range: ByteRange::new(base + 5, base + 6),
                        source: ByteSource::Frame,
                    });
                    fields.push(FieldSpan {
                        name: "Alert Description".to_string(),
                        value: format!("{desc}: {desc_name}"),
                        byte_range: ByteRange::new(base + 6, base + 7),
                        source: ByteSource::Frame,
                    });
                    if level == 2 {
                        meta.tls_alert_fatal = Some((desc, desc_name.to_string()));
                    }
                    (
                        format!("{version} Alert ({level_name})"),
                        format!("{proto_label} Alert ({level_name}): {desc} {desc_name}"),
                    )
                } else {
                    (format!("{version} Alert"), format!("{proto_label} Alert"))
                }
            }
            0x16 => {
                let hs = &p[5..p.len().min(5 + rec_len)];
                let hs_type = hs.first().copied();
                match hs_type {
                    Some(1) => {
                        let (sni, alpn) = parse_client_hello(hs, base + 5, &mut fields);
                        let summary = match &sni {
                            Some(host) => format!("{proto_label} ClientHello (SNI={host})"),
                            None => format!("{proto_label} ClientHello"),
                        };
                        meta.tls_sni = sni;
                        meta.tls_alpn = alpn;
                        (format!("{version} ClientHello"), summary)
                    }
                    Some(2) => {
                        let cipher_summary = parse_server_hello_cipher(hs, base + 5, &mut fields);
                        (
                            format!("{version} ServerHello"),
                            cipher_summary
                                .map(|c| format!("{proto_label} ServerHello ({c})"))
                                .unwrap_or_else(|| format!("{proto_label} ServerHello")),
                        )
                    }
                    _ => (
                        format!("{version} Handshake"),
                        format!("{proto_label} Handshake Message"),
                    ),
                }
            }
            0x17 => (
                format!("{version} Application Data"),
                format!("{proto_label} Application Data ({rec_len}B)"),
            ),
            _ => unreachable!(),
        };

        Some(L7Output {
            proto: AppProto::Tls,
            summary: summary.clone(),
            layer: LayerNode {
                level: LayerLevel::L7,
                title,
                byte_range: ctx.payload_range,
                source: ByteSource::Frame,
                fields,
            },
            payload_preview: Some(summary),
            curl: None,
            meta,
        })
    }
}

fn parse_client_hello(
    hs: &[u8],
    hs_base: usize,
    fields: &mut Vec<FieldSpan>,
) -> (Option<String>, Vec<String>) {
    // Handshake(4) + Version(2) + Random(32) = 38 bytes
    if hs.len() < 39 {
        return (None, Vec::new());
    }
    let mut pos = 38usize;
    let sid_len = hs[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > hs.len() {
        return (None, Vec::new());
    }
    let cs_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos + 1 > hs.len() {
        return (None, Vec::new());
    }
    let comp_len = hs[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > hs.len() {
        return (None, Vec::new());
    }
    let ext_total = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(hs.len());

    let mut sni = None;
    let mut alpn = Vec::new();
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let ext_len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        let data_start = pos + 4;
        let data_end = (data_start + ext_len).min(ext_end);
        let ext = &hs[data_start..data_end];

        if ext_type == 0x0000 && ext.len() >= 5 {
            // server_name list
            let name_type = ext[2];
            let name_len = u16::from_be_bytes([ext[3], ext[4]]) as usize;
            if name_type == 0 && 5 + name_len <= ext.len() {
                let host = String::from_utf8_lossy(&ext[5..5 + name_len]).into_owned();
                fields.push(FieldSpan {
                    name: "SNI".to_string(),
                    value: host.clone(),
                    byte_range: ByteRange::new(
                        hs_base + data_start + 5,
                        hs_base + data_start + 5 + name_len,
                    ),
                    source: ByteSource::Frame,
                });
                sni = Some(host);
            }
        } else if ext_type == 0x0010 && ext.len() >= 2 {
            // ALPN protocol list
            let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
            let mut ap = 2usize;
            let list_end = (2 + list_len).min(ext.len());
            while ap < list_end {
                let plen = ext[ap] as usize;
                ap += 1;
                if ap + plen <= list_end {
                    alpn.push(String::from_utf8_lossy(&ext[ap..ap + plen]).into_owned());
                }
                ap += plen;
            }
            if !alpn.is_empty() {
                fields.push(FieldSpan {
                    name: "ALPN".to_string(),
                    value: alpn.join(", "),
                    byte_range: ByteRange::new(hs_base + data_start, hs_base + data_end),
                    source: ByteSource::Frame,
                });
            }
        }

        pos = data_end;
    }

    (sni, alpn)
}

fn parse_server_hello_cipher(
    hs: &[u8],
    hs_base: usize,
    fields: &mut Vec<FieldSpan>,
) -> Option<String> {
    if hs.len() < 39 {
        return None;
    }
    let mut pos = 38usize;
    let sid_len = hs[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > hs.len() {
        return None;
    }
    let cs = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
    let text = format!("0x{cs:04x}");
    fields.push(FieldSpan {
        name: "Cipher Suite".to_string(),
        value: text.clone(),
        byte_range: ByteRange::new(hs_base + pos, hs_base + pos + 2),
        source: ByteSource::Frame,
    });
    Some(text)
}

fn tls_alert_description(code: u8) -> &'static str {
    match code {
        0 => "close_notify",
        10 => "unexpected_message",
        20 => "bad_record_mac",
        40 => "handshake_failure",
        42 => "bad_certificate",
        46 => "certificate_unknown",
        47 => "illegal_parameter",
        48 => "unknown_ca",
        50 => "decode_error",
        70 => "protocol_version",
        80 => "internal_error",
        112 => "unrecognized_name",
        _ => "unknown_alert",
    }
}

// ---------- HTTP/1.1 ----------

pub struct Http1Dissector;

impl ProtocolDissector for Http1Dissector {
    fn name(&self) -> &'static str {
        "http1"
    }

    fn dissect(&self, ctx: &DissectContext<'_>) -> Option<L7Output> {
        if ctx.transport != TransportProto::Tcp {
            return None;
        }
        let payload = ctx.payload();
        let base = ctx.payload_range.start;

        // Split header block and body on raw bytes so binary/gzip bodies don't reject HTTP/1.x packets.
        let (header_block_end, body_offset) =
            if let Some(pos) = find_bytes(payload, b"\r\n\r\n") {
                (pos, Some(pos + 4))
            } else if let Some(pos) = find_bytes(payload, b"\n\n") {
                (pos, Some(pos + 2))
            } else {
                (payload.len(), None)
            };

        let header_bytes = &payload[..header_block_end];
        let header_text = String::from_utf8_lossy(header_bytes);
        let first_line_end = header_text
            .find("\r\n")
            .or_else(|| header_text.find('\n'))
            .unwrap_or(header_text.len());
        let first_line = &header_text[..first_line_end];

        let is_request = matches!(
            first_line.split_whitespace().next(),
            Some("GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS" | "CONNECT" | "TRACE")
        ) && first_line.contains("HTTP/1.");
        let is_response = first_line.starts_with("HTTP/1.");

        if !is_request && !is_response {
            return None;
        }

        let mut fields = Vec::new();
        let mut meta = L7Meta::default();

        let (title, summary) = if is_request {
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap_or("");
            let path = parts.next().unwrap_or("/");
            meta.http_method = Some(method.to_string());
            meta.http_path = Some(path.to_string());
            fields.push(FieldSpan {
                name: "Method".to_string(),
                value: method.to_string(),
                byte_range: ByteRange::new(base, base + method.len()),
                source: ByteSource::Frame,
            });
            fields.push(FieldSpan {
                name: "Request Line".to_string(),
                value: first_line.to_string(),
                byte_range: ByteRange::new(base, base + first_line_end),
                source: ByteSource::Frame,
            });
            for (qk, qv) in crate::payload::decode_query_params(path) {
                fields.push(FieldSpan {
                    name: format!("Query Param ({qk})"),
                    value: qv,
                    byte_range: ByteRange::new(base, base + first_line_end),
                    source: ByteSource::Frame,
                });
            }
            ("HTTP/1.1 (Request)".to_string(), format!("{method} {path}"))
        } else {
            let mut parts = first_line.split_whitespace();
            let _ver = parts.next();
            let status = parts.next().and_then(|s| s.parse::<u16>().ok());
            meta.http_status = status;
            fields.push(FieldSpan {
                name: "Status Line".to_string(),
                value: first_line.to_string(),
                byte_range: ByteRange::new(base, base + first_line_end),
                source: ByteSource::Frame,
            });
            ("HTTP/1.1 (Response)".to_string(), first_line.to_string())
        };

        let mut headers = Vec::new();
        let mut content_type: Option<String> = None;
        let mut content_encoding: Option<String> = None;
        if first_line_end < header_text.len() {
            let mut line_start = first_line_end
                + if header_text[first_line_end..].starts_with("\r\n") {
                    2
                } else {
                    1
                };
            while line_start < header_text.len() {
                let slice = &header_text[line_start..];
                let (rel_end, sep_len) = if let Some(pos) = slice.find("\r\n") {
                    (pos, 2)
                } else if let Some(pos) = slice.find('\n') {
                    (pos, 1)
                } else {
                    (slice.len(), 0)
                };
                let line = &slice[..rel_end];
                if let Some((k, v)) = line.split_once(':') {
                    let key = k.trim();
                    let val = v.trim();
                    if key.eq_ignore_ascii_case("host") {
                        meta.http_host = Some(val.to_string());
                    } else if key.eq_ignore_ascii_case("content-type") {
                        content_type = Some(val.to_string());
                    } else if key.eq_ignore_ascii_case("content-encoding") {
                        content_encoding = Some(val.to_string());
                    }
                    fields.push(FieldSpan {
                        name: key.to_string(),
                        value: val.to_string(),
                        byte_range: ByteRange::new(base + line_start, base + line_start + rel_end),
                        source: ByteSource::Frame,
                    });
                    headers.push((key.to_string(), val.to_string()));
                }
                if sep_len == 0 {
                    break;
                }
                line_start += rel_end + sep_len;
            }
        }

        let (body_slice, body_start_offset) = match body_offset {
            Some(off) if off < payload.len() => (&payload[off..], Some(off)),
            _ => (&[][..], None),
        };

        let mut decoded_body_text: Option<String> = None;
        if let Some(off) = body_start_offset {
            let mut body_meta = Vec::new();
            if let Some(ct) = content_type.as_deref() {
                let mime = ct.split(';').next().unwrap_or(ct).trim();
                if !mime.is_empty() {
                    body_meta.push(mime.to_string());
                }
            }
            if let Some(ce) = content_encoding.as_deref() {
                let enc = ce.trim();
                if !enc.is_empty() {
                    body_meta.push(enc.to_string());
                }
            }
            let body_label = if body_meta.is_empty() {
                format!("{} bytes", body_slice.len())
            } else {
                format!("{} bytes ({})", body_slice.len(), body_meta.join(", "))
            };
            fields.push(FieldSpan {
                name: "Body".to_string(),
                value: body_label,
                byte_range: ByteRange::new(base + off, base + payload.len()),
                source: ByteSource::Frame,
            });

            let (decompressed, err) =
                crate::payload::decompress_body(body_slice, content_encoding.as_deref());
            if err.is_none()
                && let Ok(text) = std::str::from_utf8(&decompressed)
            {
                let ctrl = text
                    .chars()
                    .filter(|c| c.is_control() && !matches!(c, '\r' | '\n' | '\t'))
                    .count();
                if ctrl == 0 {
                    decoded_body_text = Some(text.to_string());
                }
            }
        }

        let curl = if is_request {
            let host = meta.http_host.as_deref().unwrap_or("localhost");
            let method = meta.http_method.as_deref().unwrap_or("GET");
            let path = meta.http_path.as_deref().unwrap_or("/");
            let mut cmd = format!("curl -X {method} 'http://{host}{path}'");
            for (k, v) in &headers {
                if !k.eq_ignore_ascii_case("host") && !k.eq_ignore_ascii_case("content-length") {
                    cmd.push_str(&format!(" -H '{k}: {v}'"));
                }
            }
            if let Some(body_str) = decoded_body_text.as_deref()
                && !body_str.is_empty()
                && body_str.len() <= 2048
            {
                let escaped = body_str.replace('\'', "'\\''");
                cmd.push_str(&format!(" -d '{escaped}'"));
            }
            Some(cmd)
        } else {
            None
        };

        let full_preview = match decoded_body_text.as_deref() {
            Some(body_str) if !body_str.is_empty() => format!("{header_text}\r\n\r\n{body_str}"),
            _ if !body_slice.is_empty() => {
                format!("{header_text}\r\n\r\n[{} bytes binary/encoded body]", body_slice.len())
            }
            _ => header_text.into_owned(),
        };
        let preview = if full_preview.chars().count() > 240 {
            let truncated: String = full_preview.chars().take(240).collect();
            format!("{truncated}…")
        } else {
            full_preview
        };

        let is_ws_upgrade = meta.http_status == Some(101)
            || headers.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case("upgrade") && v.to_ascii_lowercase().contains("websocket")
            });
        let proto = if is_ws_upgrade {
            AppProto::WebSocket
        } else {
            AppProto::Http1
        };

        Some(L7Output {
            proto,
            summary,
            layer: LayerNode {
                level: LayerLevel::L7,
                title,
                byte_range: ctx.payload_range,
                source: ByteSource::Frame,
                fields,
            },
            payload_preview: Some(preview),
            curl,
            meta,
        })
    }
}

// ---------- Enterprise TCP L7 (MySQL / PostgreSQL / Redis / Oracle TNS / Kafka / HTTP/2-gRPC) ----------

pub struct EnterpriseTcpL7Dissector;

impl ProtocolDissector for EnterpriseTcpL7Dissector {
    fn name(&self) -> &'static str {
        "enterprise_tcp_l7"
    }

    fn dissect(&self, ctx: &DissectContext<'_>) -> Option<L7Output> {
        if ctx.transport != TransportProto::Tcp {
            return None;
        }
        let payload = ctx.payload();
        if payload.len() < 4 {
            return None;
        }

        // 1. Cleartext HTTP/2 / gRPC (h2c)
        if crate::http2::looks_like_http2(payload) {
            let is_grpc = payload
                .windows(16)
                .any(|w| w.eq_ignore_ascii_case(b"application/grpc"))
                || matches!(ctx.src_port, 50051 | 9090)
                || matches!(ctx.dst_port, 50051 | 9090);
            let proto = if is_grpc {
                AppProto::Grpc
            } else {
                AppProto::Http1
            };
            let title = if is_grpc { "gRPC / HTTP/2" } else { "HTTP/2" };
            let summary = if payload.starts_with(crate::http2::HTTP2_CLIENT_PREFACE) {
                format!("{title} Connection Preface ({}B)", payload.len())
            } else {
                format!("{title} Frame ({}B)", payload.len())
            };
            return Some(L7Output {
                proto,
                summary: summary.clone(),
                layer: LayerNode {
                    level: LayerLevel::L7,
                    title: title.to_string(),
                    byte_range: ctx.payload_range,
                    source: ByteSource::Frame,
                    fields: vec![FieldSpan {
                        name: "Summary".to_string(),
                        value: summary,
                        byte_range: ctx.payload_range,
                        source: ByteSource::Frame,
                    }],
                },
                payload_preview: None,
                curl: None,
                meta: L7Meta::default(),
            });
        }

        // 2. MySQL
        if crate::mysql::looks_like_mysql_packet(payload, ctx.src_port, ctx.dst_port) {
            let summary = quick_mysql_summary(payload);
            return Some(make_enterprise_l7(
                AppProto::MySql,
                "MySQL",
                summary,
                ctx.payload_range,
                payload,
            ));
        }

        // 3. PostgreSQL
        if crate::postgres::looks_like_postgres_packet(payload, ctx.src_port, ctx.dst_port) {
            let summary = quick_postgres_summary(payload);
            return Some(make_enterprise_l7(
                AppProto::Postgres,
                "PostgreSQL",
                summary,
                ctx.payload_range,
                payload,
            ));
        }

        // 4. Redis
        if crate::redis::looks_like_redis_packet(payload, ctx.src_port, ctx.dst_port) {
            let summary = quick_redis_summary(payload);
            return Some(make_enterprise_l7(
                AppProto::Redis,
                "Redis",
                summary,
                ctx.payload_range,
                payload,
            ));
        }

        // 5. Oracle TNS
        if crate::oracle::looks_like_oracle_packet(payload, ctx.src_port, ctx.dst_port) {
            let summary = quick_oracle_summary(payload);
            return Some(make_enterprise_l7(
                AppProto::Oracle,
                "Oracle TNS",
                summary,
                ctx.payload_range,
                payload,
            ));
        }

        // 6. Apache Kafka
        if crate::kafka::looks_like_kafka_packet(payload, ctx.src_port, ctx.dst_port) {
            let summary = quick_kafka_summary(payload);
            return Some(make_enterprise_l7(
                AppProto::Kafka,
                "Kafka",
                summary,
                ctx.payload_range,
                payload,
            ));
        }

        None
    }
}

fn make_enterprise_l7(
    proto: AppProto,
    title: &str,
    summary: String,
    byte_range: ByteRange,
    payload: &[u8],
) -> L7Output {
    let preview = std::str::from_utf8(payload)
        .ok()
        .filter(|s| s.chars().take(64).all(|c| !c.is_control() || c == '\r' || c == '\n' || c == '\t'))
        .map(|s| crate::transaction::truncate_preview(s, 200));
    L7Output {
        proto,
        summary: summary.clone(),
        layer: LayerNode {
            level: LayerLevel::L7,
            title: title.to_string(),
            byte_range,
            source: ByteSource::Frame,
            fields: vec![FieldSpan {
                name: "Summary".to_string(),
                value: summary,
                byte_range,
                source: ByteSource::Frame,
            }],
        },
        payload_preview: preview,
        curl: None,
        meta: L7Meta::default(),
    }
}

fn quick_mysql_summary(p: &[u8]) -> String {
    if p.len() < 5 {
        return format!("MySQL ({}B)", p.len());
    }
    let seq = p[3];
    let cmd = p[4];
    if seq == 0 && cmd == 0x0a {
        if let Some(nul) = p[5..].iter().position(|&b| b == 0) {
            let ver = String::from_utf8_lossy(&p[5..5 + nul]);
            return format!("MySQL Handshake {ver}");
        }
    }
    match cmd {
        0x03 if seq == 0 => {
            let sql = String::from_utf8_lossy(&p[5..]);
            let one_line: String = sql.split_whitespace().collect::<Vec<_>>().join(" ");
            format!("MySQL {}", crate::transaction::truncate_preview(&one_line, 72))
        }
        0x16 if seq == 0 => {
            let sql = String::from_utf8_lossy(&p[5..]);
            let one_line: String = sql.split_whitespace().collect::<Vec<_>>().join(" ");
            format!("MySQL PREPARE {}", crate::transaction::truncate_preview(&one_line, 64))
        }
        0x17 if seq == 0 => "MySQL STMT_EXECUTE".to_string(),
        0x0e if seq == 0 => "MySQL PING".to_string(),
        0x01 if seq == 0 => "MySQL QUIT".to_string(),
        0xff if p.len() >= 7 => {
            let code = u16::from_le_bytes([p[5], p[6]]);
            let msg = String::from_utf8_lossy(&p[7..]);
            format!("MySQL ERR {code}: {}", crate::transaction::truncate_preview(msg.trim(), 60))
        }
        0x00 if seq > 0 => "MySQL OK".to_string(),
        _ => format!("MySQL Packet (seq={seq}, {}B)", p.len()),
    }
}

fn quick_postgres_summary(p: &[u8]) -> String {
    if p.len() >= 8 && p[4..8] == [0x00, 0x03, 0x00, 0x00] {
        return "PG Startup".to_string();
    }
    if p.len() >= 8 && p[4..8] == [0x04, 0xd2, 0x16, 0x2f] {
        return "PG SSLRequest".to_string();
    }
    match p[0] {
        b'Q' if p.len() > 5 => {
            let sql = String::from_utf8_lossy(&p[5..]).trim_end_matches('\0').to_string();
            let one_line: String = sql.split_whitespace().collect::<Vec<_>>().join(" ");
            format!("PG {}", crate::transaction::truncate_preview(&one_line, 72))
        }
        b'P' => "PG Parse".to_string(),
        b'B' => "PG Bind".to_string(),
        b'E' => {
            let txt = String::from_utf8_lossy(&p[5..]);
            if txt.contains("ERROR") || txt.contains("FATAL") {
                format!("PG Error ({}B)", p.len())
            } else {
                "PG Execute".to_string()
            }
        }
        b'C' if p.len() > 5 => {
            let tag = String::from_utf8_lossy(&p[5..]).trim_end_matches('\0').to_string();
            format!("PG {tag}")
        }
        b'T' => format!("PG RowDescription ({}B)", p.len()),
        b'D' => format!("PG DataRow ({}B)", p.len()),
        b'R' => "PG Auth".to_string(),
        b'X' => "PG Terminate".to_string(),
        _ => format!("PG Message ({}B)", p.len()),
    }
}

fn quick_redis_summary(p: &[u8]) -> String {
    let text = String::from_utf8_lossy(p);
    if let Some(rest) = text.strip_prefix('*') {
        let mut lines = rest.lines();
        let _cnt = lines.next();
        let mut tokens = Vec::new();
        while let Some(l) = lines.next() {
            if l.starts_with('$') {
                if let Some(val) = lines.next() {
                    tokens.push(val);
                    if tokens.len() >= 3 {
                        break;
                    }
                }
            }
        }
        if !tokens.is_empty() {
            let cmd = tokens[0].to_ascii_uppercase();
            if cmd == "AUTH" {
                return "Redis AUTH ***".to_string();
            }
            return format!(
                "Redis {}",
                crate::transaction::truncate_preview(&tokens.join(" "), 72)
            );
        }
    }
    let first = text.lines().next().unwrap_or("").trim();
    format!("Redis {}", crate::transaction::truncate_preview(first, 72))
}

fn quick_oracle_summary(p: &[u8]) -> String {
    if p.len() < 8 {
        return format!("Oracle TNS ({}B)", p.len());
    }
    let pkt_type = p[4];
    let tname = crate::oracle::tns_packet_type_name(pkt_type);
    format!("Oracle TNS {tname} ({}B)", p.len())
}

fn quick_kafka_summary(p: &[u8]) -> String {
    if p.len() >= 12 {
        let api_key = i16::from_be_bytes([p[4], p[5]]);
        let api_ver = i16::from_be_bytes([p[6], p[7]]);
        let corr = i32::from_be_bytes([p[8], p[9], p[10], p[11]]);
        if (0..=75).contains(&api_key) && (0..=20).contains(&api_ver) {
            return format!(
                "Kafka {} v{api_ver} (corr={corr})",
                crate::kafka::kafka_api_name(api_key)
            );
        }
    }
    format!("Kafka Frame ({}B)", p.len())
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::*;

    #[test]
    fn http1_dissector_parses_gzip_body_and_query_params() {
        let raw_json = br#"{"ok":true}"#;
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(raw_json).unwrap();
        let gz = enc.finish().unwrap();

        let mut payload = Vec::new();
        payload.extend_from_slice(
            b"POST /api/save?dry_run=1 HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\n\r\n",
        );
        let body_start = payload.len();
        payload.extend_from_slice(&gz);

        let ctx = DissectContext {
            frame: &payload,
            payload_range: ByteRange::new(0, payload.len()),
            transport: TransportProto::Tcp,
            src_port: 50000,
            dst_port: 80,
        };
        let out = Http1Dissector.dissect(&ctx).expect("should parse gzip HTTP/1.1");
        assert_eq!(out.proto, AppProto::Http1);
        assert_eq!(out.meta.http_method.as_deref(), Some("POST"));
        assert!(
            out.layer
                .fields
                .iter()
                .any(|f| f.name == "Query Param (dry_run)" && f.value == "1")
        );
        let body_field = out
            .layer
            .fields
            .iter()
            .find(|f| f.name == "Body")
            .expect("body field");
        assert_eq!(body_field.byte_range, ByteRange::new(body_start, payload.len()));
        assert!(body_field.value.contains("application/json"));
        assert!(body_field.value.contains("gzip"));
        assert!(
            out.payload_preview
                .as_deref()
                .unwrap()
                .contains("{\"ok\":true}")
        );
        assert!(
            out.curl
                .as_deref()
                .unwrap()
                .contains("-d '{\"ok\":true}'")
        );
    }
}
