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
    pub timestamp_ns: u64,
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
    pub sip_method: Option<String>,
    pub sip_uri: Option<String>,
    pub sip_host: Option<String>,
    pub sip_status: Option<u16>,
    pub sip_reason: Option<String>,
    pub sip_call_id: Option<String>,
    pub sip_cseq_num: Option<u32>,
    pub sip_cseq_method: Option<String>,
    pub sip_via_branch: Option<String>,
    pub sip_has_sdp: bool,
    pub sip_sdp_media: Vec<crate::rtp::SdpMediaEndpoint>,
    pub routing_alert: Option<String>,
}

/// Output produced by an L7 dissector.
#[derive(Debug, Clone)]
pub struct L7Output {
    pub proto: AppProto,
    pub summary: String,
    pub layer: LayerNode,
    pub extra_layers: Vec<LayerNode>,
    pub payload_preview: Option<String>,
    pub curl: Option<String>,
    pub meta: L7Meta,
}

/// Modular trait allowing community contributors to add new L7 dissectors cleanly.
pub trait ProtocolDissector {
    fn name(&self) -> &'static str;
    fn dissect(&self, ctx: &DissectContext<'_>) -> Option<L7Output>;
}

/// Runs built-in L7 dissectors in deterministic order (`DNS -> TLS -> HTTP/1.1 -> SIP -> BGP -> BFD -> Enterprise TCP L7`).
pub fn dissect_builtin_l7(ctx: &DissectContext<'_>) -> Option<L7Output> {
    if ctx.payload_range.is_empty() {
        return None;
    }
    let dissectors: [&dyn ProtocolDissector; 7] = [
        &DnsDissector,
        &TlsDissector,
        &Http1Dissector,
        &crate::sip::SipDissector,
        &crate::routing::BgpDissector,
        &crate::routing::BfdDissector,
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
        let aa = (flags & 0x0400) != 0;
        let tc = (flags & 0x0200) != 0;
        let rd = (flags & 0x0100) != 0;
        let ra = (flags & 0x0080) != 0;
        let ad = (flags & 0x0020) != 0;
        let rcode = (flags & 0x000f) as u8;
        let rcode_name = dns_rcode_name(rcode);
        let qdcount = u16::from_be_bytes([dns[4], dns[5]]);
        let ancount = u16::from_be_bytes([dns[6], dns[7]]);
        let nscount = u16::from_be_bytes([dns[8], dns[9]]);
        let arcount = u16::from_be_bytes([dns[10], dns[11]]);

        let mut flag_bits = Vec::new();
        flag_bits.push(if is_resp { "Response" } else { "Query" });
        if aa {
            flag_bits.push("AA");
        }
        if tc {
            flag_bits.push("TC");
        }
        if rd {
            flag_bits.push("RD");
        }
        if ra {
            flag_bits.push("RA");
        }
        if ad {
            flag_bits.push("AD");
        }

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
                    "0x{flags:04x} ({}, RCODE={rcode} {rcode_name})",
                    flag_bits.join(", ")
                ),
                byte_range: ByteRange::new(base + 2, base + 4),
                source: ByteSource::Frame,
            },
        ];
        if is_resp {
            fields.push(FieldSpan {
                name: "Response Code".to_string(),
                value: format!("{rcode} ({rcode_name})"),
                byte_range: ByteRange::new(base + 3, base + 4),
                source: ByteSource::Frame,
            });
        }
        fields.push(FieldSpan {
            name: "Questions".to_string(),
            value: qdcount.to_string(),
            byte_range: ByteRange::new(base + 4, base + 6),
            source: ByteSource::Frame,
        });
        fields.push(FieldSpan {
            name: "Answers".to_string(),
            value: ancount.to_string(),
            byte_range: ByteRange::new(base + 6, base + 8),
            source: ByteSource::Frame,
        });
        if nscount > 0 {
            fields.push(FieldSpan {
                name: "Authority RRs".to_string(),
                value: nscount.to_string(),
                byte_range: ByteRange::new(base + 8, base + 10),
                source: ByteSource::Frame,
            });
        }
        if arcount > 0 {
            fields.push(FieldSpan {
                name: "Additional RRs".to_string(),
                value: arcount.to_string(),
                byte_range: ByteRange::new(base + 10, base + 12),
                source: ByteSource::Frame,
            });
        }

        let mut cursor = 12usize;
        let mut qname = None;
        for qi in 0..qdcount.min(16) {
            let Some((name, next)) = read_dns_name(dns, cursor) else {
                break;
            };
            if qi == 0 {
                let qtype = if next + 2 <= dns.len() {
                    u16::from_be_bytes([dns[next], dns[next + 1]])
                } else {
                    0
                };
                fields.push(FieldSpan {
                    name: "Query Name".to_string(),
                    value: name.clone(),
                    byte_range: ByteRange::new(base + cursor, base + next.min(dns.len())),
                    source: ByteSource::Frame,
                });
                if qtype != 0 {
                    fields.push(FieldSpan {
                        name: "Query Type".to_string(),
                        value: format_dns_type(qtype),
                        byte_range: ByteRange::new(base + next, base + (next + 2).min(dns.len())),
                        source: ByteSource::Frame,
                    });
                }
                qname = Some(name);
            }
            cursor = (next + 4).min(dns.len());
        }

        let mut answers = Vec::new();
        let sections = [
            ("Answer", ancount),
            ("Authority", nscount),
            ("Additional", arcount),
        ];
        for (sec_name, count) in sections {
            for _ in 0..count.min(64) {
                let Some((rname, after_name)) = read_dns_name(dns, cursor) else {
                    break;
                };
                if after_name + 10 > dns.len() {
                    break;
                }
                let rtype = u16::from_be_bytes([dns[after_name], dns[after_name + 1]]);
                let rclass = u16::from_be_bytes([dns[after_name + 2], dns[after_name + 3]]);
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
                let rdata = &dns[rdata_start..rdata_end];
                match rtype {
                    1 if rdlen == 4 => {
                        let ip = Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]).to_string();
                        fields.push(FieldSpan {
                            name: format!("{sec_name} A (TTL {ttl}s)"),
                            value: ip.clone(),
                            byte_range: ByteRange::new(base + rdata_start, base + rdata_end),
                            source: ByteSource::Frame,
                        });
                        if sec_name == "Answer" {
                            answers.push(ip);
                        }
                    }
                    28 if rdlen == 16 => {
                        let mut b = [0u8; 16];
                        b.copy_from_slice(rdata);
                        let ip = Ipv6Addr::from(b).to_string();
                        fields.push(FieldSpan {
                            name: format!("{sec_name} AAAA (TTL {ttl}s)"),
                            value: ip.clone(),
                            byte_range: ByteRange::new(base + rdata_start, base + rdata_end),
                            source: ByteSource::Frame,
                        });
                        if sec_name == "Answer" {
                            answers.push(ip);
                        }
                    }
                    2 | 5 | 12 => {
                        if let Some((target, _)) = read_dns_name(dns, rdata_start) {
                            let tlabel = dns_type_name(rtype);
                            fields.push(FieldSpan {
                                name: format!("{sec_name} {tlabel} (TTL {ttl}s)"),
                                value: target,
                                byte_range: ByteRange::new(base + rdata_start, base + rdata_end),
                                source: ByteSource::Frame,
                            });
                        }
                    }
                    15 if rdlen >= 3 => {
                        let pref = u16::from_be_bytes([rdata[0], rdata[1]]);
                        if let Some((exch, _)) = read_dns_name(dns, rdata_start + 2) {
                            fields.push(FieldSpan {
                                name: format!("{sec_name} MX (TTL {ttl}s)"),
                                value: format!("pref={pref} exchange={exch}"),
                                byte_range: ByteRange::new(base + rdata_start, base + rdata_end),
                                source: ByteSource::Frame,
                            });
                        }
                    }
                    16 => {
                        let txt = parse_dns_txt(rdata);
                        fields.push(FieldSpan {
                            name: format!("{sec_name} TXT (TTL {ttl}s)"),
                            value: txt,
                            byte_range: ByteRange::new(base + rdata_start, base + rdata_end),
                            source: ByteSource::Frame,
                        });
                    }
                    6 => {
                        if let Some((mname, after_m)) = read_dns_name(dns, rdata_start)
                            && let Some((_rname, after_r)) = read_dns_name(dns, after_m)
                            && after_r + 20 <= rdata_end
                        {
                            let serial = u32::from_be_bytes([
                                dns[after_r],
                                dns[after_r + 1],
                                dns[after_r + 2],
                                dns[after_r + 3],
                            ]);
                            fields.push(FieldSpan {
                                name: format!("{sec_name} SOA (TTL {ttl}s)"),
                                value: format!("mname={mname} serial={serial}"),
                                byte_range: ByteRange::new(base + rdata_start, base + rdata_end),
                                source: ByteSource::Frame,
                            });
                        }
                    }
                    33 if rdlen >= 7 => {
                        let prio = u16::from_be_bytes([rdata[0], rdata[1]]);
                        let weight = u16::from_be_bytes([rdata[2], rdata[3]]);
                        let port = u16::from_be_bytes([rdata[4], rdata[5]]);
                        if let Some((target, _)) = read_dns_name(dns, rdata_start + 6) {
                            fields.push(FieldSpan {
                                name: format!("{sec_name} SRV (TTL {ttl}s)"),
                                value: format!(
                                    "prio={prio} weight={weight} port={port} target={target}"
                                ),
                                byte_range: ByteRange::new(base + rdata_start, base + rdata_end),
                                source: ByteSource::Frame,
                            });
                        }
                    }
                    35 if rdlen >= 4 => {
                        if let Some(val) = parse_dns_naptr(dns, rdata_start, rdata_end) {
                            fields.push(FieldSpan {
                                name: format!("{sec_name} NAPTR (TTL {ttl}s)"),
                                value: val,
                                byte_range: ByteRange::new(base + rdata_start, base + rdata_end),
                                source: ByteSource::Frame,
                            });
                        }
                    }
                    41 => {
                        let do_bit = (ttl >> 15) & 0x01;
                        let name_note = if rname.is_empty() {
                            String::new()
                        } else {
                            format!("{rname}, ")
                        };
                        fields.push(FieldSpan {
                            name: format!("{sec_name} OPT (EDNS0)"),
                            value: format!("{name_note}UDP Payload={rclass}, DO={do_bit}"),
                            byte_range: ByteRange::new(base + after_name, base + rdata_end),
                            source: ByteSource::Frame,
                        });
                    }
                    _ => {
                        fields.push(FieldSpan {
                            name: format!("{sec_name} {} (TTL {ttl}s)", format_dns_type(rtype)),
                            value: format!("{rdlen} B"),
                            byte_range: ByteRange::new(base + rdata_start, base + rdata_end),
                            source: ByteSource::Frame,
                        });
                    }
                }
                cursor = rdata_end;
            }
        }

        let domain_label = qname.clone().unwrap_or_else(|| "?".to_string());
        let summary = if is_resp {
            if !answers.is_empty() {
                format!("DNS Response {domain_label} -> {}", answers.join(", "))
            } else {
                format!("DNS Response {domain_label} ({rcode_name})")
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
            extra_layers: Vec::new(),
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

fn dns_rcode_name(rcode: u8) -> &'static str {
    match rcode {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => "OTHER",
    }
}

fn dns_type_name(rtype: u16) -> &'static str {
    match rtype {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        35 => "NAPTR",
        41 => "OPT",
        _ => "TYPE",
    }
}

fn format_dns_type(rtype: u16) -> String {
    let name = dns_type_name(rtype);
    if name == "TYPE" {
        format!("TYPE{rtype}")
    } else {
        format!("{name} ({rtype})")
    }
}

fn parse_dns_txt(rdata: &[u8]) -> String {
    let mut parts = Vec::new();
    let mut pos = 0usize;
    while pos < rdata.len() {
        let len = rdata[pos] as usize;
        pos += 1;
        if pos + len > rdata.len() {
            break;
        }
        parts.push(String::from_utf8_lossy(&rdata[pos..pos + len]).into_owned());
        pos += len;
    }
    parts.join(" ")
}

fn read_dns_char_str(buf: &[u8], pos: usize, limit: usize) -> Option<(String, usize)> {
    if pos >= limit || pos >= buf.len() {
        return None;
    }
    let len = buf[pos] as usize;
    let end = pos + 1 + len;
    if end > limit || end > buf.len() {
        return None;
    }
    Some((
        String::from_utf8_lossy(&buf[pos + 1..end]).into_owned(),
        end,
    ))
}

fn parse_dns_naptr(dns: &[u8], start: usize, end: usize) -> Option<String> {
    if start + 4 > end {
        return None;
    }
    let order = u16::from_be_bytes([dns[start], dns[start + 1]]);
    let pref = u16::from_be_bytes([dns[start + 2], dns[start + 3]]);
    let (flags, p1) = read_dns_char_str(dns, start + 4, end)?;
    let (service, p2) = read_dns_char_str(dns, p1, end)?;
    let (_regexp, p3) = read_dns_char_str(dns, p2, end)?;
    let repl = read_dns_name(dns, p3).map(|(n, _)| n).unwrap_or_default();
    Some(format!(
        "order={order} pref={pref} flags=\"{flags}\" service=\"{service}\" repl={repl}"
    ))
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
                let hs_all = &p[5..p.len().min(5 + rec_len)];
                let mut hs_off = 0usize;
                let mut title = format!("{version} Handshake");
                let mut summary = format!("{proto_label} Handshake Message");
                let mut set_primary = false;
                let mut hs_guard = 0usize;
                while hs_off + 4 <= hs_all.len() && hs_guard < 16 {
                    hs_guard += 1;
                    let hs_type = hs_all[hs_off];
                    let hs_len = ((hs_all[hs_off + 1] as usize) << 16)
                        | ((hs_all[hs_off + 2] as usize) << 8)
                        | (hs_all[hs_off + 3] as usize);
                    let msg_end = (hs_off + 4 + hs_len).min(hs_all.len());
                    let hs = &hs_all[hs_off..msg_end];
                    let abs_hs = base + 5 + hs_off;
                    match hs_type {
                        1 => {
                            let (sni, alpn) = parse_client_hello(hs, abs_hs, &mut fields);
                            if !set_primary {
                                summary = match &sni {
                                    Some(host) => format!("{proto_label} ClientHello (SNI={host})"),
                                    None => format!("{proto_label} ClientHello"),
                                };
                                title = format!("{version} ClientHello");
                                set_primary = true;
                            }
                            meta.tls_sni = sni;
                            meta.tls_alpn = alpn;
                        }
                        2 => {
                            let cipher_summary = parse_server_hello_cipher(hs, abs_hs, &mut fields);
                            if !set_primary {
                                title = format!("{version} ServerHello");
                                summary = cipher_summary
                                    .map(|c| format!("{proto_label} ServerHello ({c})"))
                                    .unwrap_or_else(|| format!("{proto_label} ServerHello"));
                                set_primary = true;
                            }
                        }
                        11 => {
                            let cert_cn = parse_tls_certificate_message(
                                hs,
                                abs_hs,
                                ctx.timestamp_ns,
                                &mut fields,
                            );
                            if !set_primary {
                                title = format!("{version} Certificate");
                                summary = match cert_cn {
                                    Some(cn) => format!("{proto_label} Certificate ({cn})"),
                                    None => format!("{proto_label} Certificate"),
                                };
                                set_primary = true;
                            }
                        }
                        _ => {}
                    }
                    if msg_end <= hs_off + 4 && hs_len > 0 {
                        break;
                    }
                    hs_off = hs_off + 4 + hs_len;
                    if hs_off >= hs_all.len() {
                        break;
                    }
                }
                (title, summary)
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
            extra_layers: Vec::new(),
            curl: None,
            meta,
        })
    }
}

fn is_grease_value(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff)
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
    let client_version = u16::from_be_bytes([hs[4], hs[5]]);
    let mut pos = 38usize;
    let sid_len = hs[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > hs.len() {
        return (None, Vec::new());
    }
    let cs_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    let cs_end = (pos + cs_len).min(hs.len());
    let mut ciphers = Vec::new();
    let mut cp = pos;
    while cp + 1 < cs_end {
        let cs = u16::from_be_bytes([hs[cp], hs[cp + 1]]);
        if !is_grease_value(cs) {
            ciphers.push(cs.to_string());
        }
        cp += 2;
    }
    pos = cs_end;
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
    let mut ext_ids = Vec::new();
    let mut groups = Vec::new();
    let mut ec_formats = Vec::new();
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let ext_len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        let data_start = pos + 4;
        let data_end = (data_start + ext_len).min(ext_end);
        let ext = &hs[data_start..data_end];

        if !is_grease_value(ext_type) {
            ext_ids.push(ext_type.to_string());
        }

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
        } else if ext_type == 0x000a && ext.len() >= 2 {
            // supported_groups
            let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
            let list_end = (2 + list_len).min(ext.len());
            let mut gp = 2usize;
            while gp + 1 < list_end {
                let g = u16::from_be_bytes([ext[gp], ext[gp + 1]]);
                if !is_grease_value(g) {
                    groups.push(g.to_string());
                }
                gp += 2;
            }
        } else if ext_type == 0x000b && !ext.is_empty() {
            // ec_point_formats
            let list_len = ext[0] as usize;
            let list_end = (1 + list_len).min(ext.len());
            for &fmt in &ext[1..list_end] {
                ec_formats.push(fmt.to_string());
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

    let ja3_full = format!(
        "{client_version},{},{},{},{}",
        ciphers.join("-"),
        ext_ids.join("-"),
        groups.join("-"),
        ec_formats.join("-")
    );
    let ja3_hash = md5_hex(ja3_full.as_bytes());
    let full_range = ByteRange::new(hs_base, hs_base + hs.len());
    fields.push(FieldSpan {
        name: "JA3 Fingerprint".to_string(),
        value: ja3_hash,
        byte_range: full_range,
        source: ByteSource::Frame,
    });
    fields.push(FieldSpan {
        name: "JA3 Fullstring".to_string(),
        value: ja3_full,
        byte_range: full_range,
        source: ByteSource::Frame,
    });

    (sni, alpn)
}

/// Pure-Rust RFC 1321 MD5 digest returning lowercase 32-char hex string (zero `unsafe`).
fn md5_hex(input: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xefcd_ab89;
    let mut c0: u32 = 0x98ba_dcfe;
    let mut d0: u32 = 0x1032_5476;

    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            *word = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    let mut hex = String::with_capacity(32);
    for byte in out {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

// ---------- Bounded ASN.1 DER X.509 Certificate Summary ----------

struct DerTlv<'a> {
    tag: u8,
    value: &'a [u8],
    next_offset: usize,
}

fn read_der_tlv(buf: &[u8], off: usize) -> Option<DerTlv<'_>> {
    if off >= buf.len() {
        return None;
    }
    let tag = buf[off];
    let len_byte = *buf.get(off + 1)?;
    let (len, hdr_end) = if (len_byte & 0x80) == 0 {
        (len_byte as usize, off + 2)
    } else {
        let num_octets = (len_byte & 0x7f) as usize;
        if num_octets == 0 || num_octets > 4 || off + 2 + num_octets > buf.len() {
            return None;
        }
        let mut l = 0usize;
        for &b in &buf[off + 2..off + 2 + num_octets] {
            l = (l << 8) | (b as usize);
        }
        (l, off + 2 + num_octets)
    };
    let val_end = hdr_end.checked_add(len)?;
    if val_end > buf.len() {
        return None;
    }
    Some(DerTlv {
        tag,
        value: &buf[hdr_end..val_end],
        next_offset: val_end,
    })
}

fn parse_x509_name(name_der: &[u8]) -> Option<String> {
    let mut cn = None;
    let mut org = None;
    let mut off = 0usize;
    let mut guard = 0usize;
    while off < name_der.len() && guard < 32 {
        guard += 1;
        let rdn = read_der_tlv(name_der, off)?;
        off = rdn.next_offset;
        if rdn.tag != 0x31 {
            continue;
        }
        let mut roff = 0usize;
        while roff < rdn.value.len() {
            let Some(atv) = read_der_tlv(rdn.value, roff) else {
                break;
            };
            roff = atv.next_offset;
            if atv.tag != 0x30 {
                continue;
            }
            let Some(oid) = read_der_tlv(atv.value, 0) else {
                continue;
            };
            let Some(val) = read_der_tlv(atv.value, oid.next_offset) else {
                continue;
            };
            if oid.tag == 0x06 {
                let text = String::from_utf8_lossy(val.value).into_owned();
                if oid.value == [0x55, 0x04, 0x03] {
                    cn = Some(text);
                } else if oid.value == [0x55, 0x04, 0x0a] {
                    org = Some(text);
                }
            }
        }
    }
    match (cn, org) {
        (Some(c), Some(o)) if c != o => Some(format!("CN={c}, O={o}")),
        (Some(c), _) => Some(format!("CN={c}")),
        (None, Some(o)) => Some(format!("O={o}")),
        (None, None) => None,
    }
}

fn parse_asn1_time(tlv: &DerTlv<'_>) -> Option<(String, i64)> {
    let s = std::str::from_utf8(tlv.value).ok()?;
    let (year, rest) = if tlv.tag == 0x17 && s.len() >= 12 {
        let yy: i32 = s.get(0..2)?.parse().ok()?;
        let y = if yy >= 50 { 1900 + yy } else { 2000 + yy };
        (y, &s[2..])
    } else if tlv.tag == 0x18 && s.len() >= 14 {
        let y: i32 = s.get(0..4)?.parse().ok()?;
        (y, &s[4..])
    } else {
        return None;
    };
    let month: u32 = rest.get(0..2)?.parse().ok()?;
    let day: u32 = rest.get(2..4)?.parse().ok()?;
    let hour: i64 = rest.get(4..6)?.parse().ok()?;
    let min: i64 = rest.get(6..8)?.parse().ok()?;
    let sec: i64 = rest.get(8..10)?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let date_str = format!("{year:04}-{month:02}-{day:02}");
    let days = days_from_civil(year, month, day);
    let unix = days * 86_400 + hour * 3_600 + min * 60 + sec;
    Some((date_str, unix))
}

/// Howard Hinnant's civil-to-days algorithm (UTC epoch 1970-01-01 = 0).
fn days_from_civil(y: i32, m: u32, d: u32) -> i64 {
    let y = (y as i64) - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn parse_x509_san(ext_val_der: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let Some(seq) = read_der_tlv(ext_val_der, 0) else {
        return out;
    };
    if seq.tag != 0x30 {
        return out;
    }
    let mut off = 0usize;
    let mut guard = 0usize;
    while off < seq.value.len() && guard < 32 {
        guard += 1;
        let Some(entry) = read_der_tlv(seq.value, off) else {
            break;
        };
        off = entry.next_offset;
        match entry.tag {
            0x82 => {
                out.push(String::from_utf8_lossy(entry.value).into_owned());
            }
            0x87 if entry.value.len() == 4 => {
                out.push(
                    Ipv4Addr::new(
                        entry.value[0],
                        entry.value[1],
                        entry.value[2],
                        entry.value[3],
                    )
                    .to_string(),
                );
            }
            0x87 if entry.value.len() == 16 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(entry.value);
                out.push(Ipv6Addr::from(b).to_string());
            }
            _ => {}
        }
    }
    out
}

fn parse_tls_certificate_message(
    hs: &[u8],
    hs_base: usize,
    timestamp_ns: u64,
    fields: &mut Vec<FieldSpan>,
) -> Option<String> {
    // Handshake(4) + CertsListLen(3) + FirstCertLen(3) = 10 bytes minimum
    if hs.len() < 10 {
        return None;
    }
    let certs_len = ((hs[4] as usize) << 16) | ((hs[5] as usize) << 8) | (hs[6] as usize);
    let list_end = (7 + certs_len).min(hs.len());
    if 7 + 3 > list_end {
        return None;
    }
    let leaf_len = ((hs[7] as usize) << 16) | ((hs[8] as usize) << 8) | (hs[9] as usize);
    let leaf_start = 10;
    let leaf_end = (leaf_start + leaf_len).min(list_end);
    let cert_der = &hs[leaf_start..leaf_end];
    let cert_range = ByteRange::new(hs_base + leaf_start, hs_base + leaf_end);

    let cert_seq = read_der_tlv(cert_der, 0)?;
    if cert_seq.tag != 0x30 {
        return None;
    }
    let tbs = read_der_tlv(cert_seq.value, 0)?;
    if tbs.tag != 0x30 {
        return None;
    }

    let mut pos = 0usize;
    let mut item = read_der_tlv(tbs.value, pos)?;
    // Optional [0] version
    if item.tag == 0xA0 {
        pos = item.next_offset;
        item = read_der_tlv(tbs.value, pos)?;
    }
    // serialNumber
    pos = item.next_offset;
    // signature algorithm
    let sig_alg = read_der_tlv(tbs.value, pos)?;
    pos = sig_alg.next_offset;
    // issuer
    let issuer_tlv = read_der_tlv(tbs.value, pos)?;
    pos = issuer_tlv.next_offset;
    // validity
    let validity_tlv = read_der_tlv(tbs.value, pos)?;
    pos = validity_tlv.next_offset;
    // subject
    let subject_tlv = read_der_tlv(tbs.value, pos)?;
    pos = subject_tlv.next_offset;
    // subjectPublicKeyInfo
    let spki_tlv = read_der_tlv(tbs.value, pos)?;
    pos = spki_tlv.next_offset;

    let subject_str = if subject_tlv.tag == 0x30 {
        parse_x509_name(subject_tlv.value)
    } else {
        None
    };
    let issuer_str = if issuer_tlv.tag == 0x30 {
        parse_x509_name(issuer_tlv.value)
    } else {
        None
    };

    let mut validity_str = None;
    if validity_tlv.tag == 0x30
        && let Some(nb) = read_der_tlv(validity_tlv.value, 0)
        && let Some(na) = read_der_tlv(validity_tlv.value, nb.next_offset)
        && let (Some((nb_s, _)), Some((na_s, na_unix))) =
            (parse_asn1_time(&nb), parse_asn1_time(&na))
    {
        let expired = timestamp_ns > 0 && na_unix < (timestamp_ns / 1_000_000_000) as i64;
        validity_str = Some(if expired {
            format!("{nb_s} ~ {na_s} (Expired)")
        } else {
            format!("{nb_s} ~ {na_s}")
        });
    }

    // Optional extensions [3]
    let mut san_list = Vec::new();
    while pos < tbs.value.len() {
        let Some(opt) = read_der_tlv(tbs.value, pos) else {
            break;
        };
        pos = opt.next_offset;
        if opt.tag == 0xA3
            && let Some(exts_seq) = read_der_tlv(opt.value, 0)
            && exts_seq.tag == 0x30
        {
            let mut eoff = 0usize;
            while eoff < exts_seq.value.len() {
                let Some(ext) = read_der_tlv(exts_seq.value, eoff) else {
                    break;
                };
                eoff = ext.next_offset;
                if ext.tag != 0x30 {
                    continue;
                }
                let Some(oid) = read_der_tlv(ext.value, 0) else {
                    continue;
                };
                // OID 2.5.29.17 (subjectAltName) = 55 1D 11
                if oid.tag == 0x06 && oid.value == [0x55, 0x1d, 0x11] {
                    let mut next = read_der_tlv(ext.value, oid.next_offset);
                    if let Some(ref n) = next
                        && n.tag == 0x01
                    {
                        next = read_der_tlv(ext.value, n.next_offset);
                    }
                    if let Some(oct) = next
                        && oct.tag == 0x04
                    {
                        san_list = parse_x509_san(oct.value);
                    }
                }
            }
        }
    }

    if let Some(ref s) = subject_str {
        fields.push(FieldSpan {
            name: "Certificate Subject".to_string(),
            value: s.clone(),
            byte_range: cert_range,
            source: ByteSource::Frame,
        });
    }
    if !san_list.is_empty() {
        fields.push(FieldSpan {
            name: "Certificate SAN".to_string(),
            value: san_list.join(", "),
            byte_range: cert_range,
            source: ByteSource::Frame,
        });
    }
    if let Some(ref i) = issuer_str {
        fields.push(FieldSpan {
            name: "Certificate Issuer".to_string(),
            value: i.clone(),
            byte_range: cert_range,
            source: ByteSource::Frame,
        });
    }
    if let Some(ref v) = validity_str {
        fields.push(FieldSpan {
            name: "Certificate Validity".to_string(),
            value: v.clone(),
            byte_range: cert_range,
            source: ByteSource::Frame,
        });
    }

    subject_str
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
        let (header_block_end, body_offset) = if let Some(pos) = find_bytes(payload, b"\r\n\r\n") {
            (pos, Some(pos + 4))
        } else if let Some(pos) = find_bytes(payload, b"\n\n") {
            (pos, Some(pos + 2))
        } else {
            (payload.len(), None)
        };

        let header_bytes = &payload[..header_block_end];
        let header_text = String::from_utf8_lossy(header_bytes);
        let (first_line_end, first_line_sep) = if let Some(pos) = find_bytes(header_bytes, b"\r\n")
        {
            (pos, 2)
        } else if let Some(pos) = find_bytes(header_bytes, b"\n") {
            (pos, 1)
        } else {
            (header_bytes.len(), 0)
        };
        let first_line = String::from_utf8_lossy(&header_bytes[..first_line_end]);

        let is_request = matches!(
            first_line.split_whitespace().next(),
            Some(
                "GET"
                    | "POST"
                    | "PUT"
                    | "DELETE"
                    | "PATCH"
                    | "HEAD"
                    | "OPTIONS"
                    | "CONNECT"
                    | "TRACE"
            )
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
        if first_line_sep > 0 && first_line_end + first_line_sep < header_bytes.len() {
            let mut line_start = first_line_end + first_line_sep;
            while line_start < header_bytes.len() {
                let slice = &header_bytes[line_start..];
                let (rel_end, sep_len) = if let Some(pos) = find_bytes(slice, b"\r\n") {
                    (pos, 2)
                } else if let Some(pos) = find_bytes(slice, b"\n") {
                    (pos, 1)
                } else {
                    (slice.len(), 0)
                };
                let line = String::from_utf8_lossy(&slice[..rel_end]);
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
                format!(
                    "{header_text}\r\n\r\n[{} bytes binary/encoded body]",
                    body_slice.len()
                )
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
            extra_layers: Vec::new(),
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
                extra_layers: Vec::new(),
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
            let summary = quick_postgres_summary(payload, ctx.src_port, ctx.dst_port);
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
        .filter(|s| {
            s.chars()
                .take(64)
                .all(|c| !c.is_control() || c == '\r' || c == '\n' || c == '\t')
        })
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
        extra_layers: Vec::new(),
        curl: None,
        meta: L7Meta::default(),
    }
}

fn quick_mysql_summary(p: &[u8]) -> String {
    if p.len() < 5 {
        return format!("MySQL ({}B)", p.len());
    }
    let body_len = (p[0] as usize) | ((p[1] as usize) << 8) | ((p[2] as usize) << 16);
    let pkt_end = 4usize.saturating_add(body_len).min(p.len());
    let seq = p[3];
    let cmd = p[4];
    let body = &p[5..pkt_end];
    if seq == 0 && cmd == 0x0a {
        if let Some(nul) = body.iter().position(|&b| b == 0) {
            let ver = String::from_utf8_lossy(&body[..nul]);
            return format!("MySQL Handshake {ver}");
        }
    }
    match cmd {
        0x03 if seq == 0 => {
            let sql = String::from_utf8_lossy(body);
            let one_line: String = sql.split_whitespace().collect::<Vec<_>>().join(" ");
            format!(
                "MySQL {}",
                crate::transaction::truncate_preview(&one_line, 72)
            )
        }
        0x16 if seq == 0 => {
            let sql = String::from_utf8_lossy(body);
            let one_line: String = sql.split_whitespace().collect::<Vec<_>>().join(" ");
            format!(
                "MySQL PREPARE {}",
                crate::transaction::truncate_preview(&one_line, 64)
            )
        }
        0x17 if seq == 0 => "MySQL STMT_EXECUTE".to_string(),
        0x0e if seq == 0 => "MySQL PING".to_string(),
        0x01 if seq == 0 => "MySQL QUIT".to_string(),
        0xff if body.len() >= 2 => {
            let code = u16::from_le_bytes([body[0], body[1]]);
            let msg_slice = if body.len() >= 8 && body[2] == b'#' {
                &body[8..]
            } else {
                &body[2..]
            };
            let msg = String::from_utf8_lossy(msg_slice);
            format!(
                "MySQL ERR {code}: {}",
                crate::transaction::truncate_preview(msg.trim(), 60)
            )
        }
        0x00 if seq > 0 => "MySQL OK".to_string(),
        _ => format!("MySQL Packet (seq={seq}, {}B)", p.len()),
    }
}

fn quick_postgres_summary(p: &[u8], src_port: u16, dst_port: u16) -> String {
    if p.len() >= 8 && p[4..8] == [0x00, 0x03, 0x00, 0x00] {
        return "PG Startup".to_string();
    }
    if p.len() >= 8 && p[4..8] == [0x04, 0xd2, 0x16, 0x2f] {
        return "PG SSLRequest".to_string();
    }

    let prefer_client = dst_port == 5432 && src_port != 5432;
    let prefer_server = src_port == 5432 && dst_port != 5432;

    let mut pos = 0usize;
    let mut parts: Vec<String> = Vec::new();
    let mut data_rows = 0usize;

    while pos + 5 <= p.len() && parts.len() < 6 {
        let tag = p[pos];
        let len = u32::from_be_bytes([p[pos + 1], p[pos + 2], p[pos + 3], p[pos + 4]]) as usize;
        if len < 4 || pos.saturating_add(1 + len) > p.len() {
            break;
        }
        let body = &p[pos + 5..pos + 1 + len];
        pos += 1 + len;

        match tag {
            b'Q' => {
                let raw = cstr_lossy(body);
                let one_line: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
                parts.push(crate::transaction::truncate_preview(&one_line, 72));
            }
            b'P' => {
                // Parse: [stmt\0][sql\0][nparams: u16]
                let stmt = cstr_lossy(body);
                let sql_start = body
                    .iter()
                    .position(|&b| b == 0)
                    .map(|i| i + 1)
                    .unwrap_or(body.len());
                let sql = if sql_start < body.len() {
                    cstr_lossy(&body[sql_start..])
                } else {
                    String::new()
                };
                let one_line: String = sql.split_whitespace().collect::<Vec<_>>().join(" ");
                if !one_line.is_empty() {
                    let prefix = if stmt.is_empty() {
                        "Parse".to_string()
                    } else {
                        format!("Parse({stmt})")
                    };
                    parts.push(format!(
                        "{prefix}: {}",
                        crate::transaction::truncate_preview(&one_line, 64)
                    ));
                } else {
                    parts.push("Parse".to_string());
                }
            }
            b'B' => parts.push("Bind".to_string()),
            b'D' => {
                let is_client_describe = !prefer_server
                    && !body.is_empty()
                    && (prefer_client
                        || (body.len() >= 2
                            && matches!(body[0], b'S' | b'P')
                            && body.last() == Some(&0)
                            && body[1..body.len() - 1]
                                .iter()
                                .all(|&b| (0x20..=0x7e).contains(&b))));
                if is_client_describe {
                    let name = cstr_lossy(body.get(1..).unwrap_or(&[]));
                    if name.is_empty() {
                        parts.push("Describe".to_string());
                    } else {
                        parts.push(format!("Describe({name})"));
                    }
                } else {
                    data_rows += 1;
                }
            }
            b'E' => {
                // Server ErrorResponse has NUL-terminated typed fields (e.g. S=ERROR, M=message);
                // Client Execute has [portal\0][max_rows: u32].
                let err_msg = extract_pg_error_msg(body);
                if !prefer_client && let Some(msg) = err_msg {
                    parts.push(format!(
                        "Error: {}",
                        crate::transaction::truncate_preview(&msg, 64)
                    ));
                } else {
                    parts.push("Execute".to_string());
                }
            }
            b'C' => {
                let is_client_close = !prefer_server
                    && !body.is_empty()
                    && (prefer_client
                        || (body.len() >= 2
                            && matches!(body[0], b'S' | b'P')
                            && body.last() == Some(&0)
                            && !body[1..].contains(&b' ')));
                if is_client_close {
                    let name = cstr_lossy(body.get(1..).unwrap_or(&[]));
                    if name.is_empty() {
                        parts.push("Close".to_string());
                    } else {
                        parts.push(format!("Close({name})"));
                    }
                } else {
                    let cmd_tag = cstr_lossy(body);
                    if !cmd_tag.is_empty() {
                        parts.push(cmd_tag);
                    }
                }
            }
            b'S' if body.is_empty() => parts.push("Sync".to_string()),
            b'T' => parts.push("RowDescription".to_string()),
            b'R' => parts.push("Auth".to_string()),
            b'X' => parts.push("Terminate".to_string()),
            b'Z' => {} // ReadyForQuery trailer — keep summary concise
            b'1' => parts.push("ParseComplete".to_string()),
            b'2' => parts.push("BindComplete".to_string()),
            b'3' => parts.push("CloseComplete".to_string()),
            _ => {}
        }
    }

    if data_rows > 0 {
        parts.push(format!("DataRow ×{data_rows}"));
    }

    if parts.is_empty() {
        format!("PG Message ({}B)", p.len())
    } else {
        format!("PG {}", parts.join(" · "))
    }
}

fn cstr_lossy(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn extract_pg_error_msg(body: &[u8]) -> Option<String> {
    let mut i = 0;
    let mut sev = None;
    let mut msg = None;
    while i < body.len() {
        let code = body[i];
        if code == 0 {
            break;
        }
        i += 1;
        let end = body[i..].iter().position(|&b| b == 0)? + i;
        let val = std::str::from_utf8(&body[i..end]).ok()?;
        match code {
            b'S' | b'V' => sev = Some(val.to_string()),
            b'M' => msg = Some(val.to_string()),
            _ => {}
        }
        i = end + 1;
    }
    match (sev, msg) {
        (Some(s), Some(m)) => Some(format!("{s}: {m}")),
        (None, Some(m)) => Some(m),
        _ => None,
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
            timestamp_ns: 0,
        };
        let out = Http1Dissector
            .dissect(&ctx)
            .expect("should parse gzip HTTP/1.1");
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
        assert_eq!(
            body_field.byte_range,
            ByteRange::new(body_start, payload.len())
        );
        assert!(body_field.value.contains("application/json"));
        assert!(body_field.value.contains("gzip"));
        assert!(
            out.payload_preview
                .as_deref()
                .unwrap()
                .contains("{\"ok\":true}")
        );
        assert!(out.curl.as_deref().unwrap().contains("-d '{\"ok\":true}'"));
    }

    #[test]
    fn postgres_pipelined_close_parse_describe_sync_has_no_garbled_bytes() {
        let mut frame = Vec::new();
        // 1. Close('S', "s24\0")
        frame.push(b'C');
        frame.extend_from_slice(&9u32.to_be_bytes());
        frame.extend_from_slice(b"Ss24\0");
        // 2. Parse("s25\0", long SQL >= 140 bytes so length byte > 0x80 like 0x99!)
        let sql = "SELECT pg_backend_pid()::text, COALESCE(host(inet_server_addr()), 'unix'), COALESCE(inet_server_port()::text, current_setting('port')) FROM pg_stat_activity";
        let mut pbody = Vec::new();
        pbody.extend_from_slice(b"s25\0");
        pbody.extend_from_slice(sql.as_bytes());
        pbody.push(0);
        pbody.extend_from_slice(&0u16.to_be_bytes());
        frame.push(b'P');
        frame.extend_from_slice(&((4 + pbody.len()) as u32).to_be_bytes());
        frame.extend_from_slice(&pbody);
        // 3. Describe('S', "s25\0")
        frame.push(b'D');
        frame.extend_from_slice(&9u32.to_be_bytes());
        frame.extend_from_slice(b"Ss25\0");
        // 4. Sync
        frame.push(b'S');
        frame.extend_from_slice(&4u32.to_be_bytes());

        let ctx = DissectContext {
            frame: &frame,
            payload_range: ByteRange::new(0, frame.len()),
            transport: TransportProto::Tcp,
            src_port: 54000,
            dst_port: 5432,
            timestamp_ns: 0,
        };
        let out = dissect_builtin_l7(&ctx).expect("pg pipelined packet");
        assert_eq!(out.proto, AppProto::Postgres);
        assert!(!out.summary.contains('\u{FFFD}'));
        assert!(out.summary.contains("Close(s24)"));
        assert!(out.summary.contains("Parse(s25): SELECT pg_backend_pid()"));
        assert!(out.summary.contains("Describe(s25)"));
        assert!(out.summary.contains("Sync"));
    }

    #[test]
    fn postgres_5_byte_describe_and_close_do_not_panic() {
        for tag in [b'D', b'C'] {
            let frame = [tag, 0, 0, 0, 4];
            let ctx = DissectContext {
                frame: &frame,
                payload_range: ByteRange::new(0, frame.len()),
                transport: TransportProto::Tcp,
                src_port: 54000,
                dst_port: 5432,
                timestamp_ns: 0,
            };
            let out = dissect_builtin_l7(&ctx);
            assert!(out.is_some());
        }
    }
}
