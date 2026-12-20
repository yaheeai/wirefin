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

/// Runs built-in L7 dissectors in deterministic order (`DNS -> TLS -> HTTP/1.1`).
pub fn dissect_builtin_l7(ctx: &DissectContext<'_>) -> Option<L7Output> {
    if ctx.payload_range.is_empty() {
        return None;
    }
    let dissectors: [&dyn ProtocolDissector; 3] = [&DnsDissector, &TlsDissector, &Http1Dissector];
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
        let text = std::str::from_utf8(payload).ok()?;
        let first_line_end = text.find("\r\n").or_else(|| text.find('\n'))?;
        let first_line = &text[..first_line_end];
        let base = ctx.payload_range.start;

        let is_request = matches!(
            first_line.split_whitespace().next(),
            Some("GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS")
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
        let header_sep = text.find("\r\n\r\n");
        let header_block_end = header_sep.unwrap_or(text.len());
        let mut line_start = first_line_end
            + if text[first_line_end..].starts_with("\r\n") {
                2
            } else {
                1
            };
        while line_start < header_block_end {
            let rel_end = text[line_start..header_block_end]
                .find("\r\n")
                .or_else(|| text[line_start..header_block_end].find('\n'))
                .unwrap_or(header_block_end - line_start);
            let line = &text[line_start..line_start + rel_end];
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                let val = v.trim();
                if key.eq_ignore_ascii_case("host") {
                    meta.http_host = Some(val.to_string());
                }
                fields.push(FieldSpan {
                    name: key.to_string(),
                    value: val.to_string(),
                    byte_range: ByteRange::new(base + line_start, base + line_start + rel_end),
                    source: ByteSource::Frame,
                });
                headers.push((key.to_string(), val.to_string()));
            }
            line_start += rel_end + 2;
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
            Some(cmd)
        } else {
            None
        };

        let preview = if text.len() > 240 {
            format!("{}…", &text[..240])
        } else {
            text.to_string()
        };

        Some(L7Output {
            proto: AppProto::Http1,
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
