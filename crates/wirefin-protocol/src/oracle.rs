//! Oracle TNS / SQL*Net & TTC (Two-Task Common) wire protocol dissector.

use serde_json::{Map, Value};

use crate::payload::{DecodedPayload, ReassembledStream};
use crate::transaction::{
    ProtocolKind, ProtocolMessageSide, ProtocolTransaction, TxSeverity, truncate_preview,
};

const ORACLE_PORTS: &[u16] = &[1521, 1522, 1526, 2483, 2484];
const SQL_VERBS: &[&str] = &[
    "SELECT", "INSERT", "UPDATE", "DELETE", "MERGE", "WITH", "BEGIN", "DECLARE", "CREATE", "ALTER",
    "DROP", "CALL",
];

/// Maps an Oracle TNS packet type byte to its canonical name.
pub fn tns_packet_type_name(pkt_type: u8) -> &'static str {
    match pkt_type {
        1 => "CONNECT",
        2 => "ACCEPT",
        3 => "ACK",
        4 => "REFUSE",
        5 => "REDIRECT",
        6 => "DATA",
        7 => "NULL",
        9 => "ABORT",
        11 => "RESEND",
        12 => "MARKER",
        14 => "ATTENTION",
        _ => "UNKNOWN",
    }
}

fn is_valid_tns_type(pkt_type: u8) -> bool {
    matches!(pkt_type, 1 | 2 | 3 | 4 | 5 | 6 | 7 | 9 | 11 | 12 | 14)
}

#[derive(Debug, Clone)]
struct TnsPacket {
    pkt_type: u8,
    large_sdu: bool,
    stream_start: usize,
    stream_end: usize,
    payload_start: usize,
}

fn read_u16_be(buf: &[u8], off: usize) -> Option<u16> {
    let s = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

fn read_u32_be(buf: &[u8], off: usize) -> Option<u32> {
    let s = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn parse_tns_header(buf: &[u8]) -> Option<(usize, u8, bool)> {
    if buf.len() < 8 {
        return None;
    }
    let classic_len = read_u16_be(buf, 0)? as usize;
    let classic_type = buf[4];
    let classic_hdr_cksum = read_u16_be(buf, 6)?;
    let large_len = read_u32_be(buf, 0)? as usize;
    let large_type = buf[4];
    // Disambiguate Oracle 12c+ large-SDU >= 512 KiB (where high 16 bits >= 8 can look like a
    // classic TNS length): prefer large-SDU when its 32-bit length exactly matches the buffer
    // (or fits in the buffer with zero checksum bytes while classic_len does not match the buffer).
    if (8..=16 * 1024 * 1024).contains(&large_len)
        && is_valid_tns_type(large_type)
        && classic_hdr_cksum == 0
        && (large_len == buf.len()
            || (large_len <= buf.len() && buf[2..4] == [0, 0] && classic_len != buf.len()))
    {
        return Some((large_len, large_type, true));
    }
    // Try classic TNS v2/v3 header: [len: u16][pkt_cksum: u16][pkt_type: u8][reserved: u8][hdr_cksum: u16]
    if classic_len >= 8 && is_valid_tns_type(classic_type) && classic_hdr_cksum == 0 {
        return Some((classic_len, classic_type, false));
    }
    // Try Oracle 12c+ large-SDU header: [len: u32][pkt_type: u8][flags: u8][hdr_cksum: u16]
    if (8..=16 * 1024 * 1024).contains(&large_len)
        && is_valid_tns_type(large_type)
        && classic_hdr_cksum == 0
    {
        return Some((large_len, large_type, true));
    }
    // Relaxed classic fallback when checksums are populated.
    if classic_len >= 8 && is_valid_tns_type(classic_type) && classic_len <= buf.len() {
        return Some((classic_len, classic_type, false));
    }
    None
}

/// Validates whether directional byte streams match Oracle TNS framing and signatures.
pub fn looks_like_oracle(outbound: &[u8], inbound: &[u8]) -> bool {
    let out_hdr = parse_tns_header(outbound);
    let in_hdr = parse_tns_header(inbound);

    if let Some((len, pkt_type, _)) = out_hdr {
        let body = outbound.get(8..len.min(outbound.len())).unwrap_or(&[]);
        if pkt_type == 1 && contains_ascii_ci(body, b"(DESCRIPTION=") {
            return true;
        }
        if pkt_type == 6 && len == outbound.len() && body.len() >= 3 {
            let flags_ok = body[0] == 0x00 && body[1] <= 0x40;
            if flags_ok && (looks_like_ttc_code(body[2]) || extract_sql(body).is_some()) {
                return true;
            }
        }
    }

    if let Some((len, pkt_type, _)) = in_hdr {
        let body = inbound.get(8..len.min(inbound.len())).unwrap_or(&[]);
        if matches!(pkt_type, 4 | 5)
            && (contains_ascii_ci(body, b"(DESCRIPTION=")
                || contains_ascii_ci(body, b"(ERROR=")
                || contains_ascii_ci(body, b"ORA-")
                || contains_ascii_ci(body, b"TNS-"))
        {
            return true;
        }
        if pkt_type == 2 && out_hdr.is_some() && body.len() >= 2 {
            let tns_ver = read_u16_be(body, 0).unwrap_or(0);
            if (300..=320).contains(&tns_ver) {
                return true;
            }
        }
        if pkt_type == 6 && contains_ora_or_tns_error(body) {
            return true;
        }
    }

    false
}

/// Single-packet L7 detector for Oracle TNS traffic.
pub fn looks_like_oracle_packet(payload: &[u8], src_port: u16, dst_port: u16) -> bool {
    let on_oracle_port = ORACLE_PORTS.contains(&src_port) || ORACLE_PORTS.contains(&dst_port);
    let Some((len, pkt_type, _)) = parse_tns_header(payload) else {
        return false;
    };
    let body = payload.get(8..len.min(payload.len())).unwrap_or(&[]);
    match pkt_type {
        1 => contains_ascii_ci(body, b"(DESCRIPTION=") || on_oracle_port,
        2 => {
            let ver = read_u16_be(body, 0).unwrap_or(0);
            (300..=320).contains(&ver) && (on_oracle_port || len == payload.len())
        }
        4 | 5 => {
            contains_ascii_ci(body, b"(DESCRIPTION=")
                || contains_ascii_ci(body, b"(ERROR=")
                || contains_ascii_ci(body, b"TNS-")
                || contains_ascii_ci(body, b"ORA-")
        }
        _ => on_oracle_port && len == payload.len(),
    }
}

fn looks_like_ttc_code(code: u8) -> bool {
    matches!(
        code,
        0x01 | 0x02 | 0x03 | 0x04 | 0x06 | 0x07 | 0x08 | 0x09 | 0x11
    )
}

fn ttc_code_name(code: u8) -> &'static str {
    match code {
        0x01 => "PRO",
        0x02 => "DTY",
        0x03 => "OCI",
        0x04 => "OER",
        0x06 => "RXH",
        0x07 => "RXD",
        0x08 => "RPA",
        0x09 => "RTS",
        0x11 => "PIGGYBACK",
        _ => "TTC",
    }
}

fn oci_function_name(fn_code: u8) -> &'static str {
    match fn_code {
        0x09 => "LOGOFF",
        0x0e => "COMMIT",
        0x0f => "ROLLBACK",
        0x47 => "FETCH",
        0x5e => "OALL8",
        0x69 => "CLOSE",
        0x73 => "OALL8/AUTH",
        0x76 => "AUTH",
        _ => "OCI",
    }
}

/// Recursively parses an Oracle parenthesized TNS connect descriptor into structured JSON.
pub fn parse_tns_descriptor(text: &str) -> Value {
    let trimmed = text.trim();
    if let Some(start) = trimmed.find('(') {
        let mut chars = trimmed[start..].chars().peekable();
        if let Some((k, v)) = parse_tns_pair(&mut chars, 0) {
            let mut root = Map::new();
            insert_tns_field(&mut root, k, v);
            return Value::Object(root);
        }
    }
    Value::String(trimmed.to_string())
}

const MAX_TNS_DEPTH: usize = 32;

fn parse_tns_pair(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    depth: usize,
) -> Option<(String, Value)> {
    if depth >= MAX_TNS_DEPTH {
        return None;
    }
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
        } else {
            break;
        }
    }
    if chars.peek() != Some(&'(') {
        return None;
    }
    chars.next(); // consume '('

    let mut key = String::new();
    while let Some(&c) = chars.peek() {
        if c == '=' || c == ')' {
            break;
        }
        key.push(c);
        chars.next();
    }
    let key = key.trim().to_string();
    if key.is_empty() || chars.next() != Some('=') {
        return None;
    }

    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
        } else {
            break;
        }
    }

    let val = if chars.peek() == Some(&'(') {
        let mut obj = Map::new();
        while let Some(&c) = chars.peek() {
            if c.is_whitespace() {
                chars.next();
                continue;
            }
            if c == ')' {
                chars.next();
                break;
            }
            if c == '(' {
                if let Some((ck, cv)) = parse_tns_pair(chars, depth + 1) {
                    insert_tns_field(&mut obj, ck, cv);
                } else {
                    break;
                }
            } else {
                chars.next();
            }
        }
        Value::Object(obj)
    } else {
        let mut scalar = String::new();
        while let Some(&c) = chars.peek() {
            if c == ')' {
                chars.next();
                break;
            }
            scalar.push(c);
            chars.next();
        }
        Value::String(scalar.trim().to_string())
    };

    Some((key, val))
}

fn insert_tns_field(map: &mut Map<String, Value>, key: String, val: Value) {
    if let Some(existing) = map.get_mut(&key) {
        match existing {
            Value::Array(arr) => arr.push(val),
            other => {
                let old = std::mem::replace(other, Value::Null);
                *other = Value::Array(vec![old, val]);
            }
        }
    } else {
        map.insert(key, val);
    }
}

fn parse_tns_packets(bytes: &[u8]) -> Vec<TnsPacket> {
    let mut pkts = Vec::new();
    let mut offset = 0usize;
    while offset + 8 <= bytes.len() {
        let Some((len, pkt_type, large_sdu)) = parse_tns_header(&bytes[offset..]) else {
            break;
        };
        let Some(end) = offset.checked_add(len) else {
            break;
        };
        if end > bytes.len() {
            break;
        }
        pkts.push(TnsPacket {
            pkt_type,
            large_sdu,
            stream_start: offset,
            stream_end: end,
            payload_start: offset + 8,
        });
        offset = end;
    }
    pkts
}

/// Dissects directional Oracle TNS/TTC TCP streams into unified [`ProtocolTransaction`]s.
pub fn dissect_oracle_streams(
    outbound: &ReassembledStream,
    inbound: &ReassembledStream,
) -> Vec<ProtocolTransaction> {
    let out_pkts = parse_tns_packets(&outbound.bytes);
    let in_pkts = parse_tns_packets(&inbound.bytes);
    if out_pkts.is_empty() && in_pkts.is_empty() {
        return Vec::new();
    }

    let mut txs = Vec::new();
    let mut in_idx = 0usize;

    for out_pkt in &out_pkts {
        let req_ts = outbound.first_timestamp_for_range(out_pkt.stream_start, out_pkt.stream_end);
        let req_body = &outbound.bytes[out_pkt.payload_start..out_pkt.stream_end];

        // Pair with the next inbound packet chronologically (or next available response).
        let matched_in = if in_idx < in_pkts.len() {
            let candidate = &in_pkts[in_idx];
            if out_pkt.pkt_type == 1 && matches!(candidate.pkt_type, 2 | 4 | 5) {
                in_idx += 1;
                Some(candidate)
            } else if out_pkt.pkt_type == 6 && candidate.pkt_type == 6 {
                in_idx += 1;
                Some(candidate)
            } else if matches!(candidate.pkt_type, 4 | 5 | 9 | 12) {
                in_idx += 1;
                Some(candidate)
            } else if let Some(rt) = req_ts {
                let it =
                    inbound.first_timestamp_for_range(candidate.stream_start, candidate.stream_end);
                if it.is_some_and(|t| t >= rt) {
                    in_idx += 1;
                    Some(candidate)
                } else {
                    None
                }
            } else {
                in_idx += 1;
                Some(candidate)
            }
        } else {
            None
        };

        let tx = build_oracle_tx(txs.len(), outbound, inbound, out_pkt, req_body, matched_in);
        txs.push(tx);
    }

    // Emit any remaining unpaired server packets (e.g. standalone MARKER / ABORT / OER).
    while in_idx < in_pkts.len() {
        let in_pkt = &in_pkts[in_idx];
        in_idx += 1;
        let in_body = &inbound.bytes[in_pkt.payload_start..in_pkt.stream_end];
        let pkt_name = tns_packet_type_name(in_pkt.pkt_type);
        let (severity, status_text, error_detail, summary) =
            classify_server_packet(in_pkt.pkt_type, in_body);
        let in_pids = inbound.packet_ids_for_range(in_pkt.stream_start, in_pkt.stream_end);

        txs.push(ProtocolTransaction {
            kind: ProtocolKind::Oracle,
            index: txs.len(),
            tag: format!("TNS#{}", txs.len() + 1),
            operation: pkt_name.to_string(),
            target: summary.clone(),
            status_text,
            severity,
            error_detail,
            duration_ns: None,
            response_size: in_pkt.stream_end - in_pkt.stream_start,
            badges: vec![if in_pkt.large_sdu {
                "TNS-12c+".to_string()
            } else {
                "TNS".to_string()
            }],
            curl: None,
            request: None,
            response: Some(ProtocolMessageSide {
                label: "Server".to_string(),
                summary,
                metadata: vec![("TNS Type".to_string(), pkt_name.to_string())],
                query_params: Vec::new(),
                payload: DecodedPayload::Text {
                    subtype: "tns".to_string(),
                    text: extract_printable_summary(in_body)
                        .unwrap_or_else(|| pkt_name.to_string()),
                },
                raw_text: extract_printable_summary(in_body),
                note: None,
                byte_len: in_pkt.stream_end - in_pkt.stream_start,
                packet_ids: in_pids,
                stream_range: (in_pkt.stream_start, in_pkt.stream_end),
            }),
        });
    }

    txs
}

fn build_oracle_tx(
    index: usize,
    outbound: &ReassembledStream,
    inbound: &ReassembledStream,
    out_pkt: &TnsPacket,
    req_body: &[u8],
    matched_in: Option<&TnsPacket>,
) -> ProtocolTransaction {
    let req_name = tns_packet_type_name(out_pkt.pkt_type);
    let mut badges = vec![if out_pkt.large_sdu {
        "TNS-12c+".to_string()
    } else {
        "TNS".to_string()
    }];

    let (operation, target, req_payload, req_raw, req_meta) = match out_pkt.pkt_type {
        1 => {
            // CONNECT
            let desc_text = extract_descriptor_text(req_body).unwrap_or_default();
            let parsed = parse_tns_descriptor(&desc_text);
            let service = find_json_field_ci(&parsed, "SERVICE_NAME")
                .or_else(|| find_json_field_ci(&parsed, "SID"))
                .unwrap_or_else(|| "Oracle".to_string());
            let mut meta = vec![("TNS Type".to_string(), "CONNECT".to_string())];
            if let Some(prog) = find_json_field_ci(&parsed, "PROGRAM") {
                meta.push(("PROGRAM".to_string(), prog));
            }
            if let Some(user) = find_json_field_ci(&parsed, "USER") {
                meta.push(("USER".to_string(), user));
            }
            let pretty =
                serde_json::to_string_pretty(&parsed).unwrap_or_else(|_| desc_text.clone());
            let payload = DecodedPayload::Json {
                pretty: pretty.clone(),
                value: parsed,
                key_count: 1,
            };
            ("CONNECT".to_string(), service, payload, Some(pretty), meta)
        }
        6 => {
            // DATA (TTC)
            let ttc_body = req_body.get(2..).unwrap_or(&[]);
            let ttc_code = ttc_body.first().copied().unwrap_or(0);
            let ttc_name = ttc_code_name(ttc_code);
            let mut meta = vec![
                ("TNS Type".to_string(), "DATA".to_string()),
                (
                    "TTC Code".to_string(),
                    format!("0x{ttc_code:02x} ({ttc_name})"),
                ),
            ];
            let mut op = ttc_name.to_string();
            if ttc_code == 0x03 && ttc_body.len() >= 2 {
                let fn_code = ttc_body[1];
                let fn_name = oci_function_name(fn_code);
                meta.push((
                    "OCI Function".to_string(),
                    format!("0x{fn_code:02x} ({fn_name})"),
                ));
                op = fn_name.to_string();
                badges.push(fn_name.to_string());
            } else if ttc_code != 0 {
                badges.push(ttc_name.to_string());
            }

            if let Some(sql) = extract_sql(ttc_body) {
                let verb = sql
                    .split_whitespace()
                    .next()
                    .unwrap_or("SQL")
                    .to_ascii_uppercase();
                let preview = truncate_preview(&sql, 96);
                let payload = DecodedPayload::Text {
                    subtype: "sql".to_string(),
                    text: sql.clone(),
                };
                (verb, preview, payload, Some(sql), meta)
            } else {
                let text = extract_printable_summary(ttc_body)
                    .unwrap_or_else(|| format!("TTC {ttc_name} ({} B)", ttc_body.len()));
                let payload = DecodedPayload::Text {
                    subtype: "ttc".to_string(),
                    text: text.clone(),
                };
                (op, truncate_preview(&text, 72), payload, Some(text), meta)
            }
        }
        9 => (
            "ABORT".to_string(),
            "Session Aborted".to_string(),
            DecodedPayload::Empty,
            None,
            vec![("TNS Type".to_string(), "ABORT".to_string())],
        ),
        12 => (
            "MARKER".to_string(),
            "Break/Reset Marker".to_string(),
            DecodedPayload::Empty,
            None,
            vec![("TNS Type".to_string(), "MARKER".to_string())],
        ),
        _ => (
            req_name.to_string(),
            format!("{req_name} ({} B)", req_body.len()),
            DecodedPayload::Empty,
            None,
            vec![("TNS Type".to_string(), req_name.to_string())],
        ),
    };

    let req_pids = outbound.packet_ids_for_range(out_pkt.stream_start, out_pkt.stream_end);
    let req_side = ProtocolMessageSide {
        label: "Request".to_string(),
        summary: format!("{operation} {target}"),
        metadata: req_meta,
        query_params: Vec::new(),
        payload: req_payload,
        raw_text: req_raw,
        note: None,
        byte_len: out_pkt.stream_end - out_pkt.stream_start,
        packet_ids: req_pids,
        stream_range: (out_pkt.stream_start, out_pkt.stream_end),
    };

    let (resp_side, status_text, mut severity, error_detail, resp_size, duration_ns) =
        if let Some(in_pkt) = matched_in {
            let in_body = &inbound.bytes[in_pkt.payload_start..in_pkt.stream_end];
            let in_name = tns_packet_type_name(in_pkt.pkt_type);
            let (sev, st, err, summary) = classify_server_packet(in_pkt.pkt_type, in_body);

            let resp_payload = if matches!(in_pkt.pkt_type, 4 | 5)
                && let Some(desc) = extract_descriptor_text(in_body)
            {
                let parsed = parse_tns_descriptor(&desc);
                let pretty = serde_json::to_string_pretty(&parsed).unwrap_or(desc);
                DecodedPayload::Json {
                    pretty,
                    value: parsed,
                    key_count: 1,
                }
            } else if let Some(ref e) = err {
                DecodedPayload::Text {
                    subtype: "oracle-error".to_string(),
                    text: e.clone(),
                }
            } else {
                DecodedPayload::Text {
                    subtype: "tns".to_string(),
                    text: summary.clone(),
                }
            };

            let req_ts =
                outbound.first_timestamp_for_range(out_pkt.stream_start, out_pkt.stream_end);
            let resp_ts = inbound.last_timestamp_for_range(in_pkt.stream_start, in_pkt.stream_end);
            let duration_ns = match (req_ts, resp_ts) {
                (Some(t0), Some(t1)) if t1 >= t0 => Some(t1 - t0),
                _ => None,
            };

            let mut meta = vec![("TNS Type".to_string(), in_name.to_string())];
            if in_pkt.pkt_type == 6 && in_body.len() >= 3 {
                let code = in_body[2];
                meta.push((
                    "TTC Code".to_string(),
                    format!("0x{code:02x} ({})", ttc_code_name(code)),
                ));
            }
            if let Some(ref e) = err {
                meta.push(("Error".to_string(), e.clone()));
            }

            let resp_pids = inbound.packet_ids_for_range(in_pkt.stream_start, in_pkt.stream_end);
            let raw_text = resp_payload.formatted_text();
            let side = ProtocolMessageSide {
                label: "Response".to_string(),
                summary,
                metadata: meta,
                query_params: Vec::new(),
                payload: resp_payload,
                raw_text,
                note: None,
                byte_len: in_pkt.stream_end - in_pkt.stream_start,
                packet_ids: resp_pids,
                stream_range: (in_pkt.stream_start, in_pkt.stream_end),
            };

            (
                Some(side),
                st,
                sev,
                err,
                in_pkt.stream_end - in_pkt.stream_start,
                duration_ns,
            )
        } else {
            let sev = match out_pkt.pkt_type {
                9 => TxSeverity::Error,
                12 => TxSeverity::Warn,
                _ => TxSeverity::Ok,
            };
            (None, "…".to_string(), sev, None, 0, None)
        };

    if out_pkt.pkt_type == 9 {
        severity = TxSeverity::Error;
    } else if out_pkt.pkt_type == 12 && severity == TxSeverity::Ok {
        severity = TxSeverity::Warn;
    }

    ProtocolTransaction {
        kind: ProtocolKind::Oracle,
        index,
        tag: format!("TNS#{}", index + 1),
        operation,
        target,
        status_text,
        severity,
        error_detail,
        duration_ns,
        response_size: resp_size,
        badges,
        curl: None,
        request: Some(req_side),
        response: resp_side,
    }
}

fn classify_server_packet(
    pkt_type: u8,
    body: &[u8],
) -> (TxSeverity, String, Option<String>, String) {
    match pkt_type {
        2 => {
            let ver = read_u16_be(body, 0).unwrap_or(0);
            (
                TxSeverity::Ok,
                "ACCEPT".to_string(),
                None,
                format!("ACCEPT (TNS v{ver})"),
            )
        }
        4 => {
            // REFUSE
            let err_msg = extract_oracle_error(body)
                .or_else(|| extract_descriptor_text(body))
                .unwrap_or_else(|| "Connection refused".to_string());
            let code = extract_error_code(&err_msg).unwrap_or_else(|| "REFUSE".to_string());
            (
                TxSeverity::Error,
                code,
                Some(err_msg.clone()),
                truncate_preview(&err_msg, 96),
            )
        }
        5 => {
            // REDIRECT
            let addr = extract_descriptor_text(body).unwrap_or_else(|| "Redirected".to_string());
            (
                TxSeverity::Warn,
                "REDIRECT".to_string(),
                Some(addr.clone()),
                truncate_preview(&addr, 96),
            )
        }
        9 => (
            TxSeverity::Error,
            "ABORT".to_string(),
            Some("TNS ABORT".to_string()),
            "TNS ABORT".to_string(),
        ),
        12 => (
            TxSeverity::Warn,
            "MARKER".to_string(),
            Some("TNS Break/Reset Marker".to_string()),
            "TNS MARKER".to_string(),
        ),
        6 => {
            if let Some(err_msg) = extract_oracle_error(body) {
                let code = extract_error_code(&err_msg).unwrap_or_else(|| "ORA-ERROR".to_string());
                (
                    TxSeverity::Error,
                    code,
                    Some(err_msg.clone()),
                    truncate_preview(&err_msg, 96),
                )
            } else {
                let ttc_code = body.get(2).copied().unwrap_or(0);
                let label = ttc_code_name(ttc_code);
                (
                    TxSeverity::Ok,
                    "OK".to_string(),
                    None,
                    format!("{label} ({} B)", body.len()),
                )
            }
        }
        _ => {
            let name = tns_packet_type_name(pkt_type);
            (TxSeverity::Ok, name.to_string(), None, name.to_string())
        }
    }
}

fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

fn contains_ora_or_tns_error(body: &[u8]) -> bool {
    extract_oracle_error(body).is_some()
}

fn extract_descriptor_text(body: &[u8]) -> Option<String> {
    let pos = body
        .windows(13)
        .position(|w| w.eq_ignore_ascii_case(b"(DESCRIPTION="))?;
    let slice = &body[pos..];
    let text = String::from_utf8_lossy(slice);
    let end = text.find('\0').unwrap_or(text.len());
    let cleaned = text[..end].trim().to_string();
    (!cleaned.is_empty()).then_some(cleaned)
}

fn find_json_field_ci(val: &Value, key: &str) -> Option<String> {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                if k.eq_ignore_ascii_case(key)
                    && let Some(s) = v.as_str()
                {
                    return Some(s.to_string());
                }
            }
            for v in map.values() {
                if let Some(found) = find_json_field_ci(v, key) {
                    return Some(found);
                }
            }
            None
        }
        Value::Array(arr) => arr.iter().find_map(|v| find_json_field_ci(v, key)),
        _ => None,
    }
}

/// Scans a TTC client payload for a printable SQL statement starting with a known SQL verb.
fn extract_sql(body: &[u8]) -> Option<String> {
    let mut best: Option<String> = None;
    for verb in SQL_VERBS {
        let vb = verb.as_bytes();
        let mut search_from = 0usize;
        while search_from + vb.len() < body.len() {
            let rel = body[search_from..]
                .windows(vb.len())
                .position(|w| w.eq_ignore_ascii_case(vb));
            let Some(r) = rel else {
                break;
            };
            let start = search_from + r;
            let after_verb = body.get(start + vb.len()).copied().unwrap_or(0);
            if after_verb == b' '
                || after_verb == b'\t'
                || after_verb == b'\n'
                || after_verb == b'\r'
            {
                let mut end = start;
                while end < body.len() {
                    let b = body[end];
                    if (0x20..=0x7e).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r') {
                        end += 1;
                    } else {
                        break;
                    }
                }
                let candidate = String::from_utf8_lossy(&body[start..end])
                    .trim()
                    .to_string();
                if candidate.len() >= vb.len() + 3 {
                    best = match best {
                        Some(prev) if prev.len() >= candidate.len() => Some(prev),
                        _ => Some(candidate),
                    };
                    break;
                }
            }
            search_from = start + 1;
        }
    }
    best
}

fn extract_oracle_error(body: &[u8]) -> Option<String> {
    for prefix in [b"ORA-".as_slice(), b"TNS-".as_slice()] {
        let mut i = 0usize;
        while i + prefix.len() + 5 <= body.len() {
            if &body[i..i + prefix.len()] == prefix
                && body[i + 4..i + 9].iter().all(u8::is_ascii_digit)
            {
                let mut end = i + 9;
                while end < body.len() {
                    let b = body[end];
                    if (0x20..=0x7e).contains(&b) {
                        end += 1;
                    } else {
                        break;
                    }
                }
                return Some(String::from_utf8_lossy(&body[i..end]).trim().to_string());
            }
            i += 1;
        }
    }
    None
}

fn extract_error_code(msg: &str) -> Option<String> {
    for prefix in ["ORA-", "TNS-"] {
        if let Some(pos) = msg.find(prefix)
            && let Some(digits) = msg.as_bytes().get(pos + 4..pos + 9)
            && digits.iter().all(u8::is_ascii_digit)
        {
            return Some(msg[pos..pos + 9].to_string());
        }
    }
    None
}

fn extract_printable_summary(body: &[u8]) -> Option<String> {
    let mut best = String::new();
    let mut run_start = None;
    for (idx, &b) in body.iter().enumerate() {
        if (0x20..=0x7e).contains(&b) {
            if run_start.is_none() {
                run_start = Some(idx);
            }
        } else if let Some(s) = run_start.take() {
            if idx - s > best.len() && idx - s >= 4 {
                best = String::from_utf8_lossy(&body[s..idx]).trim().to_string();
            }
        }
    }
    if let Some(s) = run_start
        && body.len() - s > best.len()
        && body.len() - s >= 4
    {
        best = String::from_utf8_lossy(&body[s..]).trim().to_string();
    }
    (!best.is_empty()).then(|| truncate_preview(&best, 120))
}

#[cfg(test)]
mod tests {
    use wirefin_core::PacketId;

    use super::*;
    use crate::payload::StreamSegment;

    fn tns_classic(pkt_type: u8, payload: &[u8]) -> Vec<u8> {
        let len = (8 + payload.len()) as u16;
        let mut out = Vec::with_capacity(len as usize);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes()); // pkt checksum
        out.push(pkt_type);
        out.push(0); // reserved
        out.extend_from_slice(&0u16.to_be_bytes()); // hdr checksum
        out.extend_from_slice(payload);
        out
    }

    fn tns_large_sdu(pkt_type: u8, payload: &[u8]) -> Vec<u8> {
        let len = (8 + payload.len()) as u32;
        let mut out = Vec::with_capacity(len as usize);
        out.extend_from_slice(&len.to_be_bytes());
        out.push(pkt_type);
        out.push(0); // flags
        out.extend_from_slice(&0u16.to_be_bytes()); // hdr checksum
        out.extend_from_slice(payload);
        out
    }

    fn make_stream(bytes: Vec<u8>, ts_ns: u64, pid: u64) -> ReassembledStream {
        let len = bytes.len();
        ReassembledStream {
            direction: None,
            bytes,
            segments: vec![StreamSegment {
                packet_id: PacketId(pid),
                frame_no: pid,
                timestamp_ns: ts_ns,
                stream_start: 0,
                stream_end: len,
                frame_offset: 0,
            }],
            retransmit_count: 0,
            out_of_order_count: 0,
            gap_count: 0,
            is_datagram: false,
        }
    }

    #[test]
    fn tns_packet_type_names_match_spec() {
        assert_eq!(tns_packet_type_name(1), "CONNECT");
        assert_eq!(tns_packet_type_name(2), "ACCEPT");
        assert_eq!(tns_packet_type_name(4), "REFUSE");
        assert_eq!(tns_packet_type_name(5), "REDIRECT");
        assert_eq!(tns_packet_type_name(6), "DATA");
        assert_eq!(tns_packet_type_name(9), "ABORT");
        assert_eq!(tns_packet_type_name(12), "MARKER");
        assert_eq!(tns_packet_type_name(99), "UNKNOWN");
    }

    #[test]
    fn parses_nested_tns_descriptor_to_json() {
        let desc = "(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=10.0.0.5)(PORT=1521))(CONNECT_DATA=(SERVICE_NAME=ORCLPDB1)(CID=(PROGRAM=java)(USER=app))))";
        let val = parse_tns_descriptor(desc);
        assert_eq!(val["DESCRIPTION"]["ADDRESS"]["HOST"], "10.0.0.5");
        assert_eq!(val["DESCRIPTION"]["ADDRESS"]["PORT"], "1521");
        assert_eq!(
            val["DESCRIPTION"]["CONNECT_DATA"]["SERVICE_NAME"],
            "ORCLPDB1"
        );
        assert_eq!(val["DESCRIPTION"]["CONNECT_DATA"]["CID"]["PROGRAM"], "java");
        assert_eq!(val["DESCRIPTION"]["CONNECT_DATA"]["CID"]["USER"], "app");
    }

    #[test]
    fn dissects_connect_accept_sql_and_ora_error() {
        let desc = b"(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=10.0.0.5)(PORT=1521))(CONNECT_DATA=(SERVICE_NAME=ORCLPDB1)(CID=(PROGRAM=java)(USER=scott))))";
        let mut connect_payload = vec![0u8; 58];
        connect_payload.extend_from_slice(desc);
        let connect_pkt = tns_classic(1, &connect_payload);

        let mut sql_payload = vec![0x00, 0x00, 0x03, 0x5e, 0x00, 0x01];
        sql_payload.extend_from_slice(b"SELECT id, name FROM missing_table WHERE id = 1");
        let data_req = tns_classic(6, &sql_payload);

        let mut outbound = connect_pkt.clone();
        outbound.extend_from_slice(&data_req);

        // ACCEPT with TNS version 315
        let mut accept_payload = Vec::new();
        accept_payload.extend_from_slice(&315u16.to_be_bytes());
        accept_payload.extend_from_slice(&[0u8; 22]);
        let accept_pkt = tns_classic(2, &accept_payload);

        // Server OER error response
        let mut oer_payload = vec![0x00, 0x00, 0x04];
        oer_payload.extend_from_slice(b"ORA-00942: table or view does not exist\0");
        let data_resp = tns_classic(6, &oer_payload);

        let mut inbound = accept_pkt.clone();
        inbound.extend_from_slice(&data_resp);

        assert!(looks_like_oracle(&connect_pkt, &accept_pkt));
        assert!(looks_like_oracle_packet(&connect_pkt, 54321, 1521));

        let txs = dissect_oracle_streams(
            &make_stream(outbound, 1_000_000, 1),
            &make_stream(inbound, 4_000_000, 2),
        );
        assert_eq!(txs.len(), 2);

        assert_eq!(txs[0].kind, ProtocolKind::Oracle);
        assert_eq!(txs[0].operation, "CONNECT");
        assert_eq!(txs[0].target, "ORCLPDB1");
        assert_eq!(txs[0].status_text, "ACCEPT");
        assert_eq!(txs[0].severity, TxSeverity::Ok);

        assert_eq!(txs[1].operation, "SELECT");
        assert!(txs[1].target.contains("SELECT id, name FROM missing_table"));
        assert_eq!(txs[1].status_text, "ORA-00942");
        assert_eq!(txs[1].severity, TxSeverity::Error);
        assert!(
            txs[1]
                .error_detail
                .as_deref()
                .unwrap()
                .contains("table or view does not exist")
        );
    }

    #[test]
    fn dissects_refuse_redirect_and_large_sdu() {
        let desc = b"(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=FREEPDB1)))";
        let connect_pkt = tns_large_sdu(1, desc);
        let refuse_pkt = tns_large_sdu(4, b"(DESCRIPTION=(TMP=)(VSNNUM=0)(ERR=12514)(ERROR_STACK=(ERROR=(CODE=12514)))) TNS-12514: listener does not currently know of service");

        let txs = dissect_oracle_streams(
            &make_stream(connect_pkt, 10, 1),
            &make_stream(refuse_pkt, 20, 2),
        );
        assert_eq!(txs.len(), 1);
        assert_eq!(txs[0].severity, TxSeverity::Error);
        assert_eq!(txs[0].status_text, "TNS-12514");
        assert!(txs[0].badges.contains(&"TNS-12c+".to_string()));
    }

    #[test]
    fn extract_error_code_handles_non_ascii_safely() {
        assert_eq!(extract_error_code("ORA-中文测试"), None);
        assert_eq!(extract_error_code("ORA-\u{FFFD}\u{FFFD}"), None);
        assert_eq!(
            extract_error_code("error ORA-00942 table not found"),
            Some("ORA-00942".to_string())
        );
    }

    #[test]
    fn parse_tns_descriptor_caps_deep_recursion() {
        let mut s = String::new();
        for _ in 0..1200 {
            s.push_str("(A=");
        }
        s.push('1');
        for _ in 0..1200 {
            s.push(')');
        }
        let _ = parse_tns_descriptor(&s);
    }
}
