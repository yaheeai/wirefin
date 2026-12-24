//! Apache Kafka binary wire protocol dissector (request/response correlation & payload extraction).

use std::collections::{HashMap, VecDeque};

use serde_json::{Map, Value, json};

use crate::payload::{DecodedPayload, ReassembledStream};
use crate::transaction::{
    ProtocolKind, ProtocolMessageSide, ProtocolTransaction, TxSeverity, truncate_preview,
};

const MAX_KAFKA_FRAME_SIZE: usize = 64 * 1024 * 1024;
const KAFKA_PORTS: &[u16] = &[9092, 9093, 9094, 19092, 29092];

/// Maps a Kafka protocol API key to its canonical specification name.
pub fn kafka_api_name(api_key: i16) -> &'static str {
    match api_key {
        0 => "Produce",
        1 => "Fetch",
        2 => "ListOffsets",
        3 => "Metadata",
        4 => "LeaderAndIsr",
        5 => "StopReplica",
        6 => "UpdateMetadata",
        7 => "ControlledShutdown",
        8 => "OffsetCommit",
        9 => "OffsetFetch",
        10 => "FindCoordinator",
        11 => "JoinGroup",
        12 => "Heartbeat",
        13 => "LeaveGroup",
        14 => "SyncGroup",
        15 => "DescribeGroups",
        16 => "ListGroups",
        17 => "SaslHandshake",
        18 => "ApiVersions",
        19 => "CreateTopics",
        20 => "DeleteTopics",
        21 => "DeleteRecords",
        22 => "InitProducerId",
        23 => "OffsetForLeaderEpoch",
        24 => "AddPartitionsToTxn",
        25 => "AddOffsetsToTxn",
        26 => "EndTxn",
        27 => "WriteTxnMarkers",
        28 => "TxnOffsetCommit",
        29 => "DescribeAcls",
        30 => "CreateAcls",
        31 => "DeleteAcls",
        32 => "DescribeConfigs",
        33 => "AlterConfigs",
        36 => "SaslAuthenticate",
        37 => "CreatePartitions",
        42 => "DeleteGroups",
        45 => "AlterPartitionReassignments",
        48 => "DescribeClientQuotas",
        60 => "DescribeCluster",
        61 => "DescribeProducers",
        66 => "DescribeTransactions",
        68 => "ConsumerGroupHeartbeat",
        _ => "ApiKey",
    }
}

/// Maps an official Kafka protocol error code to its symbolic name.
pub fn kafka_error_name(code: i16) -> &'static str {
    match code {
        -1 => "UNKNOWN_SERVER_ERROR",
        0 => "NONE",
        1 => "OFFSET_OUT_OF_RANGE",
        2 => "CORRUPT_MESSAGE",
        3 => "UNKNOWN_TOPIC_OR_PARTITION",
        4 => "INVALID_FETCH_SIZE",
        5 => "LEADER_NOT_AVAILABLE",
        6 => "NOT_LEADER_OR_FOLLOWER",
        7 => "REQUEST_TIMED_OUT",
        8 => "BROKER_NOT_AVAILABLE",
        9 => "REPLICA_NOT_AVAILABLE",
        10 => "MESSAGE_TOO_LARGE",
        11 => "STALE_CONTROLLER_EPOCH",
        12 => "OFFSET_METADATA_TOO_LARGE",
        13 => "NETWORK_EXCEPTION",
        14 => "LOAD_IN_PROGRESS",
        15 => "COORDINATOR_NOT_AVAILABLE",
        16 => "NOT_COORDINATOR",
        17 => "INVALID_TOPIC_EXCEPTION",
        18 => "RECORD_LIST_TOO_LARGE",
        19 => "NOT_ENOUGH_REPLICAS",
        20 => "NOT_ENOUGH_REPLICAS_AFTER_APPEND",
        21 => "INVALID_REQUIRED_ACKS",
        22 => "ILLEGAL_GENERATION",
        23 => "INCONSISTENT_GROUP_PROTOCOL",
        24 => "INVALID_GROUP_ID",
        25 => "UNKNOWN_MEMBER_ID",
        26 => "INVALID_SESSION_TIMEOUT",
        27 => "REBALANCE_IN_PROGRESS",
        28 => "INVALID_COMMIT_OFFSET_SIZE",
        29 => "TOPIC_AUTHORIZATION_FAILED",
        30 => "GROUP_AUTHORIZATION_FAILED",
        31 => "CLUSTER_AUTHORIZATION_FAILED",
        32 => "INVALID_TIMESTAMP",
        33 => "UNSUPPORTED_SASL_MECHANISM",
        34 => "ILLEGAL_SASL_STATE",
        35 => "UNSUPPORTED_VERSION",
        36 => "TOPIC_ALREADY_EXISTS",
        37 => "INVALID_PARTITIONS",
        38 => "INVALID_REPLICATION_FACTOR",
        39 => "INVALID_REPLICA_ASSIGNMENT",
        40 => "INVALID_CONFIG",
        41 => "NOT_CONTROLLER",
        42 => "INVALID_REQUEST",
        43 => "UNSUPPORTED_FOR_MESSAGE_FORMAT",
        44 => "POLICY_VIOLATION",
        58 => "SASL_AUTHENTICATION_FAILED",
        _ => "UNKNOWN_ERROR",
    }
}

/// Validates whether directional byte streams match Kafka 4-byte length-prefixed framing.
pub fn looks_like_kafka(outbound: &[u8], inbound: &[u8]) -> bool {
    let Some(hdr) = parse_request_header(outbound) else {
        return false;
    };
    if inbound.len() >= 8 {
        let resp_size = read_u32_be(inbound, 0).unwrap_or(0) as usize;
        let resp_corr = read_i32_be(inbound, 4).unwrap_or(-1);
        if resp_size >= 4 && resp_size <= MAX_KAFKA_FRAME_SIZE && resp_corr == hdr.correlation_id {
            return true;
        }
    }
    outbound.len() >= 4 + hdr.frame_size
}

/// Single-packet L7 detector for Kafka wire protocol traffic.
pub fn looks_like_kafka_packet(payload: &[u8], src_port: u16, dst_port: u16) -> bool {
    let on_kafka_port = KAFKA_PORTS.contains(&src_port) || KAFKA_PORTS.contains(&dst_port);
    if let Some(hdr) = parse_request_header(payload) {
        if on_kafka_port {
            return true;
        }
        // On non-standard ports, require a known API name, complete frame, and plausible client_id.
        let known_api = kafka_api_name(hdr.api_key) != "ApiKey";
        let has_client_id = hdr.client_id.as_deref().is_some_and(|s| !s.is_empty());
        return known_api && has_client_id && payload.len() >= 4 + hdr.frame_size;
    }
    if on_kafka_port && payload.len() >= 8 {
        let resp_size = read_u32_be(payload, 0).unwrap_or(0) as usize;
        let corr = read_i32_be(payload, 4).unwrap_or(-1);
        return (4..=MAX_KAFKA_FRAME_SIZE).contains(&resp_size)
            && corr >= 0
            && payload.len() == 4 + resp_size;
    }
    false
}

#[derive(Debug, Clone)]
struct KafkaRequestHeader {
    frame_size: usize,
    api_key: i16,
    api_version: i16,
    correlation_id: i32,
    client_id: Option<String>,
    /// Byte offset inside the full stream slice (relative to frame start) where the body starts.
    body_offset: usize,
    flexible: bool,
}

#[derive(Debug, Clone)]
struct KafkaRequestFrame {
    header: KafkaRequestHeader,
    stream_start: usize,
    stream_end: usize,
    body_start: usize,
}

#[derive(Debug, Clone)]
struct KafkaResponseFrame {
    correlation_id: i32,
    stream_start: usize,
    stream_end: usize,
    body_start: usize,
}

/// Returns whether a Kafka request/response uses flexible (tagged-field) headers.
fn is_flexible_version(api_key: i16, api_version: i16) -> bool {
    match api_key {
        0 => api_version >= 9,  // Produce
        1 => api_version >= 12, // Fetch
        2 => api_version >= 6,  // ListOffsets
        3 => api_version >= 9,  // Metadata
        8 => api_version >= 8,  // OffsetCommit
        9 => api_version >= 6,  // OffsetFetch
        10 => api_version >= 3, // FindCoordinator
        11 => api_version >= 6, // JoinGroup
        12 => api_version >= 4, // Heartbeat
        13 => api_version >= 4, // LeaveGroup
        14 => api_version >= 4, // SyncGroup
        15 => api_version >= 5, // DescribeGroups
        16 => api_version >= 3, // ListGroups
        17 => false,            // SaslHandshake never uses flexible header v2
        18 => api_version >= 3, // ApiVersions v3+ uses flexible request header v2 (response always uses v0)
        19 => api_version >= 5, // CreateTopics
        20 => api_version >= 4, // DeleteTopics
        22 => api_version >= 2, // InitProducerId
        36 => api_version >= 2, // SaslAuthenticate
        _ => false,
    }
}

fn is_printable_ascii(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| (0x20..=0x7e).contains(&b))
}

fn parse_request_header(buf: &[u8]) -> Option<KafkaRequestHeader> {
    if buf.len() < 14 {
        return None;
    }
    let size = read_u32_be(buf, 0)? as usize;
    if !(10..=MAX_KAFKA_FRAME_SIZE).contains(&size) {
        return None;
    }
    let api_key = read_i16_be(buf, 4)?;
    let api_version = read_i16_be(buf, 6)?;
    let correlation_id = read_i32_be(buf, 8)?;
    let client_id_len = read_i16_be(buf, 12)?;

    if !(0..=75).contains(&api_key) || !(0..=20).contains(&api_version) || correlation_id < 0 {
        return None;
    }

    let (client_id, mut body_offset) = if client_id_len == -1 {
        (None, 14)
    } else if (0..=256).contains(&client_id_len) {
        let len = client_id_len as usize;
        let end = 14usize.checked_add(len)?;
        if end > buf.len() {
            return None;
        }
        let cid_bytes = &buf[14..end];
        if !is_printable_ascii(cid_bytes) {
            return None;
        }
        (Some(String::from_utf8_lossy(cid_bytes).into_owned()), end)
    } else {
        return None;
    };

    let flexible = is_flexible_version(api_key, api_version);
    if flexible && body_offset < buf.len() {
        let mut cursor = body_offset;
        if let Some(next) = skip_tagged_fields(buf, cursor) {
            cursor = next;
        }
        body_offset = cursor;
    }

    Some(KafkaRequestHeader {
        frame_size: size,
        api_key,
        api_version,
        correlation_id,
        client_id,
        body_offset,
        flexible,
    })
}

fn parse_request_frames(bytes: &[u8]) -> Vec<KafkaRequestFrame> {
    let mut frames = Vec::new();
    let mut offset = 0usize;
    while offset + 4 <= bytes.len() {
        let Some(size) = read_u32_be(bytes, offset).map(|v| v as usize) else {
            break;
        };
        if !(10..=MAX_KAFKA_FRAME_SIZE).contains(&size) {
            break;
        }
        let Some(frame_end) = offset.checked_add(4).and_then(|v| v.checked_add(size)) else {
            break;
        };
        if frame_end > bytes.len() {
            break;
        }
        let Some(header) = parse_request_header(&bytes[offset..frame_end]) else {
            break;
        };
        let body_start = (offset + header.body_offset).min(frame_end);
        frames.push(KafkaRequestFrame {
            header,
            stream_start: offset,
            stream_end: frame_end,
            body_start,
        });
        offset = frame_end;
    }
    frames
}

fn parse_response_frames(bytes: &[u8]) -> Vec<KafkaResponseFrame> {
    let mut frames = Vec::new();
    let mut offset = 0usize;
    while offset + 8 <= bytes.len() {
        let Some(size) = read_u32_be(bytes, offset).map(|v| v as usize) else {
            break;
        };
        if !(4..=MAX_KAFKA_FRAME_SIZE).contains(&size) {
            break;
        }
        let Some(frame_end) = offset.checked_add(4).and_then(|v| v.checked_add(size)) else {
            break;
        };
        if frame_end > bytes.len() {
            break;
        }
        let Some(correlation_id) = read_i32_be(bytes, offset + 4) else {
            break;
        };
        frames.push(KafkaResponseFrame {
            correlation_id,
            stream_start: offset,
            stream_end: frame_end,
            body_start: offset + 8,
        });
        offset = frame_end;
    }
    frames
}

/// Dissects directional Kafka TCP streams and correlates requests/responses by `correlation_id`.
pub fn dissect_kafka_streams(
    outbound: &ReassembledStream,
    inbound: &ReassembledStream,
) -> Vec<ProtocolTransaction> {
    let req_frames = parse_request_frames(&outbound.bytes);
    if req_frames.is_empty() {
        return Vec::new();
    }
    let resp_frames = parse_response_frames(&inbound.bytes);

    let mut resp_by_corr: HashMap<i32, VecDeque<&KafkaResponseFrame>> = HashMap::new();
    for rf in &resp_frames {
        resp_by_corr
            .entry(rf.correlation_id)
            .or_default()
            .push_back(rf);
    }

    let mut txs = Vec::with_capacity(req_frames.len());
    for (idx, req) in req_frames.iter().enumerate() {
        let api_key = req.header.api_key;
        let api_version = req.header.api_version;
        let corr_id = req.header.correlation_id;
        let op_name = kafka_api_name(api_key).to_string();
        let req_body = &outbound.bytes[req.body_start..req.stream_end];

        let req_parsed = decode_request_body(api_key, api_version, req.header.flexible, req_body);

        let resp_opt = resp_by_corr.get_mut(&corr_id).and_then(VecDeque::pop_front);

        let (resp_side, status_text, severity, error_detail, resp_size, duration_ns) =
            if let Some(resp) = resp_opt {
                let mut r_offset = resp.body_start;
                if req.header.flexible
                    && api_key != 18
                    && let Some(next) = skip_tagged_fields(&inbound.bytes, r_offset)
                {
                    r_offset = next.min(resp.stream_end);
                }
                let resp_body = &inbound.bytes[r_offset..resp.stream_end];
                let resp_parsed =
                    decode_response_body(api_key, api_version, req.header.flexible, resp_body);

                let (status_text, severity, error_detail) = match resp_parsed.error_code {
                    Some(code) if code != 0 => {
                        let name = kafka_error_name(code);
                        let st = format!("ERR {code} ({name})");
                        let detail = format!("{op_name} corr={corr_id} -> {st}");
                        (st, TxSeverity::Error, Some(detail))
                    }
                    _ => ("OK".to_string(), TxSeverity::Ok, None),
                };

                let mut meta = vec![
                    ("Correlation ID".to_string(), corr_id.to_string()),
                    (
                        "Frame Size".to_string(),
                        format!("{} B", resp.stream_end - resp.stream_start),
                    ),
                ];
                if let Some(code) = resp_parsed.error_code {
                    meta.push((
                        "Error".to_string(),
                        format!("{code} ({})", kafka_error_name(code)),
                    ));
                }

                let raw_text = serde_json::to_string_pretty(&resp_parsed.json).ok();
                let payload = make_json_payload(resp_parsed.json);
                let resp_pids = inbound.packet_ids_for_range(resp.stream_start, resp.stream_end);

                let req_ts = outbound.first_timestamp_for_range(req.stream_start, req.stream_end);
                let resp_ts = inbound.last_timestamp_for_range(resp.stream_start, resp.stream_end);
                let duration_ns = match (req_ts, resp_ts) {
                    (Some(t0), Some(t1)) if t1 >= t0 => Some(t1 - t0),
                    _ => None,
                };

                let summary = resp_parsed
                    .summary
                    .unwrap_or_else(|| format!("{op_name} response ({status_text})"));

                let side = ProtocolMessageSide {
                    label: "Response".to_string(),
                    summary,
                    metadata: meta,
                    query_params: Vec::new(),
                    payload,
                    raw_text,
                    note: None,
                    byte_len: resp.stream_end - resp.stream_start,
                    packet_ids: resp_pids,
                    stream_range: (resp.stream_start, resp.stream_end),
                };

                (
                    Some(side),
                    status_text,
                    severity,
                    error_detail,
                    resp.stream_end - resp.stream_start,
                    duration_ns,
                )
            } else {
                (None, "…".to_string(), TxSeverity::Ok, None, 0, None)
            };

        let target = req_parsed
            .target
            .clone()
            .or_else(|| req.header.client_id.clone())
            .unwrap_or_else(|| format!("v{api_version}"));

        let mut req_meta = vec![
            ("API Key".to_string(), format!("{api_key} ({op_name})")),
            ("API Version".to_string(), format!("v{api_version}")),
            ("Correlation ID".to_string(), corr_id.to_string()),
        ];
        if let Some(ref cid) = req.header.client_id {
            req_meta.push(("Client ID".to_string(), cid.clone()));
        }
        if req.header.flexible {
            req_meta.push(("Header".to_string(), "Flexible (v2)".to_string()));
        }

        let req_raw_text = serde_json::to_string_pretty(&req_parsed.json).ok();
        let req_payload = make_json_payload(req_parsed.json);
        let req_pids = outbound.packet_ids_for_range(req.stream_start, req.stream_end);

        let req_side = ProtocolMessageSide {
            label: "Request".to_string(),
            summary: format!("{op_name} {target}"),
            metadata: req_meta,
            query_params: Vec::new(),
            payload: req_payload,
            raw_text: req_raw_text,
            note: None,
            byte_len: req.stream_end - req.stream_start,
            packet_ids: req_pids,
            stream_range: (req.stream_start, req.stream_end),
        };

        let mut badges = vec![format!("v{api_version}")];
        if req.header.flexible {
            badges.push("flex".to_string());
        }

        txs.push(ProtocolTransaction {
            kind: ProtocolKind::Kafka,
            index: idx,
            tag: format!("corr={corr_id}"),
            operation: op_name,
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
        });
    }

    txs
}

struct ParsedRequestBody {
    target: Option<String>,
    json: Value,
}

struct ParsedResponseBody {
    error_code: Option<i16>,
    summary: Option<String>,
    json: Value,
}

fn make_json_payload(value: Value) -> DecodedPayload {
    let key_count = match &value {
        Value::Object(m) => m.len(),
        Value::Array(a) => a.len(),
        _ => 1,
    };
    let pretty = serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".to_string());
    DecodedPayload::Json {
        pretty,
        value,
        key_count,
    }
}

fn decode_request_body(
    api_key: i16,
    api_version: i16,
    flexible: bool,
    body: &[u8],
) -> ParsedRequestBody {
    let mut obj = Map::new();
    obj.insert("api_key".to_string(), json!(api_key));
    obj.insert("api_name".to_string(), json!(kafka_api_name(api_key)));
    obj.insert("api_version".to_string(), json!(api_version));

    let mut cur = 0usize;
    let mut target: Option<String> = None;

    match api_key {
        0 => {
            // Produce
            if api_version >= 3
                && let Some((txn_id, next)) = read_nullable_str(body, cur, flexible)
            {
                if let Some(id) = txn_id {
                    obj.insert("transactional_id".to_string(), json!(id));
                }
                cur = next;
            }
            if let Some(acks) = read_i16_be(body, cur) {
                obj.insert("acks".to_string(), json!(acks));
                cur += 2;
            }
            if let Some(timeout_ms) = read_i32_be(body, cur) {
                obj.insert("timeout_ms".to_string(), json!(timeout_ms));
                cur += 4;
            }
            if let Some((topic_count, next)) = read_array_len(body, cur, flexible) {
                cur = next;
                let mut topics = Vec::new();
                for _ in 0..topic_count.min(32) {
                    let Some((topic_name, next_t)) = read_str(body, cur, flexible) else {
                        break;
                    };
                    cur = next_t;
                    if target.is_none() && !topic_name.is_empty() {
                        target = Some(topic_name.clone());
                    }
                    let mut parts_json = Vec::new();
                    if let Some((part_count, next_p)) = read_array_len(body, cur, flexible) {
                        cur = next_p;
                        for _ in 0..part_count.min(64) {
                            let Some(partition) = read_i32_be(body, cur) else {
                                break;
                            };
                            cur += 4;
                            let mut p_obj = json!({ "partition": partition });
                            if let Some((rec_bytes, next_r)) = read_bytes(body, cur, flexible) {
                                cur = next_r;
                                if let Some(m) = p_obj.as_object_mut() {
                                    m.insert(
                                        "record_batch_bytes".to_string(),
                                        json!(rec_bytes.len()),
                                    );
                                    let previews = extract_text_previews(rec_bytes, 3);
                                    if !previews.is_empty() {
                                        m.insert("message_preview".to_string(), json!(previews));
                                    }
                                }
                            }
                            if flexible && let Some(next_tag) = skip_tagged_fields(body, cur) {
                                cur = next_tag;
                            }
                            parts_json.push(p_obj);
                        }
                    }
                    if flexible && let Some(next_tag) = skip_tagged_fields(body, cur) {
                        cur = next_tag;
                    }
                    topics.push(json!({ "topic": topic_name, "partitions": parts_json }));
                }
                obj.insert("topics".to_string(), Value::Array(topics));
            }
        }
        1 => {
            // Fetch
            if let Some(replica_id) = read_i32_be(body, cur) {
                obj.insert("replica_id".to_string(), json!(replica_id));
                cur += 4;
            }
            if let Some(max_wait_ms) = read_i32_be(body, cur) {
                obj.insert("max_wait_ms".to_string(), json!(max_wait_ms));
                cur += 4;
            }
            if let Some(min_bytes) = read_i32_be(body, cur) {
                obj.insert("min_bytes".to_string(), json!(min_bytes));
                cur += 4;
            }
            if api_version >= 3
                && let Some(max_bytes) = read_i32_be(body, cur)
            {
                obj.insert("max_bytes".to_string(), json!(max_bytes));
                cur += 4;
            }
            if api_version >= 4 && cur < body.len() {
                obj.insert("isolation_level".to_string(), json!(body[cur]));
                cur += 1;
            }
            if api_version >= 7 && cur + 8 <= body.len() {
                cur += 8; // session_id + session_epoch
            }
            if let Some((topic_count, next)) = read_array_len(body, cur, flexible) {
                cur = next;
                let mut topics = Vec::new();
                for _ in 0..topic_count.min(32) {
                    // Fetch v13+ uses topic_id UUID instead of topic name string.
                    let topic_label = if api_version >= 13 && cur + 16 <= body.len() {
                        let uuid = format_uuid(&body[cur..cur + 16]);
                        cur += 16;
                        uuid
                    } else if let Some((name, next_n)) = read_str(body, cur, flexible) {
                        cur = next_n;
                        name
                    } else {
                        break;
                    };
                    if target.is_none() && !topic_label.is_empty() {
                        target = Some(topic_label.clone());
                    }
                    let mut partitions = Vec::new();
                    if let Some((part_count, next_p)) = read_array_len(body, cur, flexible) {
                        cur = next_p;
                        for _ in 0..part_count.min(64) {
                            let Some(partition) = read_i32_be(body, cur) else {
                                break;
                            };
                            cur += 4;
                            if api_version >= 9 && cur + 4 <= body.len() {
                                cur += 4; // current_leader_epoch
                            }
                            let fetch_offset = read_i64_be(body, cur);
                            if fetch_offset.is_some() {
                                cur += 8;
                            }
                            if api_version >= 12 && cur + 4 <= body.len() {
                                cur += 4; // last_fetched_epoch
                            }
                            if api_version >= 5 && cur + 8 <= body.len() {
                                cur += 8; // log_start_offset
                            }
                            let max_bytes = read_i32_be(body, cur);
                            if max_bytes.is_some() {
                                cur += 4;
                            }
                            if flexible && let Some(next_tag) = skip_tagged_fields(body, cur) {
                                cur = next_tag;
                            }
                            partitions.push(json!({
                                "partition": partition,
                                "fetch_offset": fetch_offset,
                                "partition_max_bytes": max_bytes,
                            }));
                        }
                    }
                    if flexible && let Some(next_tag) = skip_tagged_fields(body, cur) {
                        cur = next_tag;
                    }
                    topics.push(json!({ "topic": topic_label, "partitions": partitions }));
                }
                obj.insert("topics".to_string(), Value::Array(topics));
            }
        }
        3 => {
            // Metadata
            if let Some((count, next)) = read_nullable_array_len(body, cur, flexible) {
                cur = next;
                let mut topics = Vec::new();
                for _ in 0..count.min(64) {
                    if api_version >= 10 && cur + 16 <= body.len() {
                        cur += 16; // topic_id UUID
                    }
                    if let Some((name_opt, next_t)) = read_nullable_str(body, cur, flexible) {
                        cur = next_t;
                        if let Some(name) = name_opt {
                            if target.is_none() && !name.is_empty() {
                                target = Some(name.clone());
                            }
                            topics.push(Value::String(name));
                        }
                    } else {
                        break;
                    }
                    if flexible && let Some(next_tag) = skip_tagged_fields(body, cur) {
                        cur = next_tag;
                    }
                }
                obj.insert("topics".to_string(), Value::Array(topics));
            }
        }
        8 | 9 | 10 | 11 | 12 | 13 | 14 => {
            // Group / coordinator APIs all lead with group_id (or key_type+key for FindCoordinator v1+)
            if api_key == 10 && api_version >= 4 {
                if cur < body.len() {
                    let key_type = body[cur];
                    cur += 1;
                    obj.insert("key_type".to_string(), json!(key_type));
                }
                if let Some((count, next)) = read_array_len(body, cur, flexible) {
                    cur = next;
                    let mut keys = Vec::new();
                    for _ in 0..count.min(16) {
                        let Some((k, next_k)) = read_str(body, cur, flexible) else {
                            break;
                        };
                        cur = next_k;
                        if target.is_none() && !k.is_empty() {
                            target = Some(k.clone());
                        }
                        keys.push(Value::String(k));
                    }
                    obj.insert("coordinator_keys".to_string(), Value::Array(keys));
                }
            } else if let Some((gid, _)) = read_str(body, cur, flexible) {
                if !gid.is_empty() {
                    target = Some(gid.clone());
                    let field = if api_key == 10 {
                        "coordinator_key"
                    } else {
                        "group_id"
                    };
                    obj.insert(field.to_string(), json!(gid));
                }
            }
        }
        17 => {
            // SaslHandshake
            if let Some((mech, _)) = read_str(body, cur, false) {
                if !mech.is_empty() {
                    target = Some(mech.clone());
                    obj.insert("mechanism".to_string(), json!(mech));
                }
            }
        }
        18 => {
            // ApiVersions
            if api_version >= 3 {
                if let Some((sw_name, next)) = read_str(body, cur, true) {
                    cur = next;
                    obj.insert("client_software_name".to_string(), json!(sw_name));
                    target = Some(sw_name);
                }
                if let Some((sw_ver, _)) = read_str(body, cur, true) {
                    obj.insert("client_software_version".to_string(), json!(sw_ver));
                }
            }
        }
        _ => {
            if !body.is_empty() {
                obj.insert("body_bytes".to_string(), json!(body.len()));
            }
        }
    }

    ParsedRequestBody {
        target,
        json: Value::Object(obj),
    }
}

fn decode_response_body(
    api_key: i16,
    api_version: i16,
    flexible: bool,
    body: &[u8],
) -> ParsedResponseBody {
    let mut obj = Map::new();
    let mut cur = 0usize;
    let mut error_code: Option<i16> = None;
    let mut summary: Option<String> = None;

    match api_key {
        0 => {
            // Produce response
            if let Some((topic_count, next)) = read_array_len(body, cur, flexible) {
                cur = next;
                let mut topics = Vec::new();
                for _ in 0..topic_count.min(32) {
                    let Some((topic_name, next_t)) = read_str(body, cur, flexible) else {
                        break;
                    };
                    cur = next_t;
                    let mut parts = Vec::new();
                    if let Some((part_count, next_p)) = read_array_len(body, cur, flexible) {
                        cur = next_p;
                        for _ in 0..part_count.min(64) {
                            let Some(partition) = read_i32_be(body, cur) else {
                                break;
                            };
                            cur += 4;
                            let code = read_i16_be(body, cur);
                            if let Some(c) = code {
                                cur += 2;
                                if error_code.is_none() || c != 0 {
                                    error_code = Some(c);
                                }
                            }
                            let base_offset = read_i64_be(body, cur);
                            if base_offset.is_some() {
                                cur += 8;
                            }
                            if api_version >= 2 && cur + 8 <= body.len() {
                                cur += 8; // log_append_time_ms
                            }
                            if api_version >= 5 && cur + 8 <= body.len() {
                                cur += 8; // log_start_offset
                            }
                            if api_version >= 8
                                && let Some((err_cnt, next_e)) = read_array_len(body, cur, flexible)
                            {
                                cur = next_e;
                                for _ in 0..err_cnt.min(16) {
                                    if cur + 4 > body.len() {
                                        break;
                                    }
                                    cur += 4;
                                    if let Some((_, next_m)) =
                                        read_nullable_str(body, cur, flexible)
                                    {
                                        cur = next_m;
                                    } else {
                                        break;
                                    }
                                    if flexible
                                        && let Some(next_tag) = skip_tagged_fields(body, cur)
                                    {
                                        cur = next_tag;
                                    }
                                }
                            }
                            if api_version >= 8
                                && let Some((_, next_m)) = read_nullable_str(body, cur, flexible)
                            {
                                cur = next_m;
                            }
                            if flexible && let Some(next_tag) = skip_tagged_fields(body, cur) {
                                cur = next_tag;
                            }
                            parts.push(json!({
                                "partition": partition,
                                "error_code": code,
                                "error_name": code.map(kafka_error_name),
                                "base_offset": base_offset,
                            }));
                        }
                    }
                    if flexible && let Some(next_tag) = skip_tagged_fields(body, cur) {
                        cur = next_tag;
                    }
                    topics.push(json!({ "topic": topic_name, "partitions": parts }));
                }
                obj.insert("topics".to_string(), Value::Array(topics));
            }
            if api_version >= 1
                && let Some(throttle_ms) = read_i32_be(body, cur)
            {
                obj.insert("throttle_time_ms".to_string(), json!(throttle_ms));
            }
        }
        1 => {
            // Fetch response
            if api_version >= 1
                && let Some(throttle_ms) = read_i32_be(body, cur)
            {
                obj.insert("throttle_time_ms".to_string(), json!(throttle_ms));
                cur += 4;
            }
            if api_version >= 7
                && let Some(code) = read_i16_be(body, cur)
            {
                error_code = Some(code);
                obj.insert("error_code".to_string(), json!(code));
                obj.insert("error_name".to_string(), json!(kafka_error_name(code)));
                cur += 2;
            }
            if api_version >= 7 && cur + 4 <= body.len() {
                cur += 4; // session_id
            }
            if let Some((topic_count, next)) = read_array_len(body, cur, flexible) {
                cur = next;
                let mut topics = Vec::new();
                let mut total_previews = Vec::new();
                for _ in 0..topic_count.min(32) {
                    let topic_label = if api_version >= 13 && cur + 16 <= body.len() {
                        let uuid = format_uuid(&body[cur..cur + 16]);
                        cur += 16;
                        uuid
                    } else if let Some((name, next_n)) = read_str(body, cur, flexible) {
                        cur = next_n;
                        name
                    } else {
                        break;
                    };
                    let mut parts = Vec::new();
                    if let Some((part_count, next_p)) = read_array_len(body, cur, flexible) {
                        cur = next_p;
                        for _ in 0..part_count.min(64) {
                            let Some(partition) = read_i32_be(body, cur) else {
                                break;
                            };
                            cur += 4;
                            let code = read_i16_be(body, cur);
                            if let Some(c) = code {
                                cur += 2;
                                if error_code.is_none() || (c != 0 && error_code == Some(0)) {
                                    error_code = Some(c);
                                }
                            }
                            let hwm = read_i64_be(body, cur);
                            if hwm.is_some() {
                                cur += 8;
                            }
                            if api_version >= 4 && cur + 8 <= body.len() {
                                cur += 8; // last_stable_offset
                            }
                            if api_version >= 5 && cur + 8 <= body.len() {
                                cur += 8; // log_start_offset
                            }
                            if api_version >= 4
                                && let Some((aborted_cnt, next_a)) =
                                    read_array_len(body, cur, flexible)
                            {
                                cur = next_a;
                                for _ in 0..aborted_cnt.min(64) {
                                    if cur + 16 > body.len() {
                                        break;
                                    }
                                    cur += 16;
                                    if flexible
                                        && let Some(next_tag) = skip_tagged_fields(body, cur)
                                    {
                                        cur = next_tag;
                                    }
                                }
                            }
                            if api_version >= 11 && cur + 4 <= body.len() {
                                cur += 4; // preferred_read_replica
                            }
                            let mut rec_len = 0usize;
                            let mut previews = Vec::new();
                            if let Some((rec_bytes, next_r)) = read_bytes(body, cur, flexible) {
                                cur = next_r;
                                rec_len = rec_bytes.len();
                                previews = extract_text_previews(rec_bytes, 3);
                                if total_previews.len() < 3 {
                                    total_previews.extend(previews.iter().cloned());
                                }
                            }
                            if flexible && let Some(next_tag) = skip_tagged_fields(body, cur) {
                                cur = next_tag;
                            }
                            let mut p_obj = json!({
                                "partition": partition,
                                "error_code": code,
                                "high_watermark": hwm,
                                "records_bytes": rec_len,
                            });
                            if !previews.is_empty()
                                && let Some(m) = p_obj.as_object_mut()
                            {
                                m.insert("message_preview".to_string(), json!(previews));
                            }
                            parts.push(p_obj);
                        }
                    }
                    if flexible && let Some(next_tag) = skip_tagged_fields(body, cur) {
                        cur = next_tag;
                    }
                    topics.push(json!({ "topic": topic_label, "partitions": parts }));
                }
                obj.insert("topics".to_string(), Value::Array(topics));
                if !total_previews.is_empty() {
                    summary = Some(truncate_preview(&total_previews[0], 80));
                }
            }
            // Fallback preview scan on remaining bytes if record parsing stopped early.
            if summary.is_none() && error_code.unwrap_or(0) == 0 && body.len() > 16 {
                let fallback = extract_text_previews(body, 2);
                if !fallback.is_empty() {
                    obj.insert("message_preview".to_string(), json!(fallback));
                }
            }
        }
        3 => {
            // Metadata response
            if api_version >= 3
                && let Some(throttle_ms) = read_i32_be(body, cur)
            {
                obj.insert("throttle_time_ms".to_string(), json!(throttle_ms));
                cur += 4;
            }
            if let Some((broker_count, next)) = read_array_len(body, cur, flexible) {
                cur = next;
                let mut brokers = Vec::new();
                for _ in 0..broker_count.min(64) {
                    let Some(node_id) = read_i32_be(body, cur) else {
                        break;
                    };
                    cur += 4;
                    let Some((host, next_h)) = read_str(body, cur, flexible) else {
                        break;
                    };
                    cur = next_h;
                    let Some(port) = read_i32_be(body, cur) else {
                        break;
                    };
                    cur += 4;
                    if api_version >= 1
                        && let Some((_, next_r)) = read_nullable_str(body, cur, flexible)
                    {
                        cur = next_r;
                    }
                    if flexible && let Some(next_tag) = skip_tagged_fields(body, cur) {
                        cur = next_tag;
                    }
                    brokers.push(json!({ "node_id": node_id, "host": host, "port": port }));
                }
                obj.insert("broker_count".to_string(), json!(brokers.len()));
                obj.insert("brokers".to_string(), Value::Array(brokers));
            }
            if api_version >= 2
                && let Some((cluster_id, next_c)) = read_nullable_str(body, cur, flexible)
            {
                if let Some(cid) = cluster_id {
                    obj.insert("cluster_id".to_string(), json!(cid));
                }
                cur = next_c;
            }
            if api_version >= 1
                && let Some(controller_id) = read_i32_be(body, cur)
            {
                obj.insert("controller_id".to_string(), json!(controller_id));
                cur += 4;
            }
            if let Some((topic_count, next_t)) = read_array_len(body, cur, flexible) {
                cur = next_t;
                let mut topic_names = Vec::new();
                for _ in 0..topic_count.min(64) {
                    let Some(t_err) = read_i16_be(body, cur) else {
                        break;
                    };
                    cur += 2;
                    if t_err != 0 && error_code.unwrap_or(0) == 0 {
                        error_code = Some(t_err);
                    }
                    let Some((t_name, next_n)) = read_str(body, cur, flexible) else {
                        break;
                    };
                    cur = next_n;
                    if !t_name.is_empty() {
                        topic_names.push(t_name);
                    }
                    if api_version >= 10 && cur + 16 <= body.len() {
                        cur += 16; // topic_id UUID
                    }
                    if api_version >= 1 && cur < body.len() {
                        cur += 1; // is_internal
                    }
                    // Skip partitions array to reach next topic cleanly when small.
                    if let Some((part_count, next_p)) = read_array_len(body, cur, flexible) {
                        cur = next_p;
                        let mut ok = true;
                        for _ in 0..part_count.min(256) {
                            // error_code(2) + partition_index(4) + leader_id(4)
                            if cur + 10 > body.len() {
                                ok = false;
                                break;
                            }
                            cur += 10;
                            if api_version >= 7 && cur + 4 <= body.len() {
                                cur += 4; // leader_epoch
                            }
                            for _ in 0..2 {
                                // replica_nodes, isr_nodes
                                if let Some((cnt, next_arr)) = read_array_len(body, cur, flexible) {
                                    let skip = cnt.saturating_mul(4);
                                    if next_arr + skip > body.len() {
                                        ok = false;
                                        break;
                                    }
                                    cur = next_arr + skip;
                                } else {
                                    ok = false;
                                    break;
                                }
                            }
                            if !ok {
                                break;
                            }
                            if api_version >= 5 {
                                if let Some((cnt, next_arr)) = read_array_len(body, cur, flexible) {
                                    let skip = cnt.saturating_mul(4);
                                    if next_arr + skip > body.len() {
                                        ok = false;
                                        break;
                                    }
                                    cur = next_arr + skip;
                                } else {
                                    ok = false;
                                    break;
                                }
                            }
                            if flexible && let Some(next_tag) = skip_tagged_fields(body, cur) {
                                cur = next_tag;
                            }
                        }
                        if !ok {
                            break;
                        }
                    } else {
                        break;
                    }
                    if api_version >= 8 && cur + 4 <= body.len() {
                        cur += 4; // topic_authorized_operations
                    }
                    if flexible && let Some(next_tag) = skip_tagged_fields(body, cur) {
                        cur = next_tag;
                    }
                }
                obj.insert("topic_count".to_string(), json!(topic_names.len()));
                obj.insert("topics".to_string(), json!(topic_names));
                let broker_cnt = obj.get("broker_count").and_then(Value::as_u64).unwrap_or(0);
                summary = Some(format!(
                    "{broker_cnt} broker(s), {} topic(s)",
                    topic_names.len()
                ));
            }
        }
        10 | 11 | 12 | 13 | 14 => {
            // FindCoordinator, JoinGroup, Heartbeat, LeaveGroup, SyncGroup
            if api_version >= 1
                && let Some(throttle_ms) = read_i32_be(body, cur)
            {
                obj.insert("throttle_time_ms".to_string(), json!(throttle_ms));
                cur += 4;
            }
            if let Some(code) = read_i16_be(body, cur) {
                error_code = Some(code);
                obj.insert("error_code".to_string(), json!(code));
                obj.insert("error_name".to_string(), json!(kafka_error_name(code)));
            }
        }
        17 => {
            // SaslHandshake response
            if let Some(code) = read_i16_be(body, cur) {
                error_code = Some(code);
                obj.insert("error_code".to_string(), json!(code));
                obj.insert("error_name".to_string(), json!(kafka_error_name(code)));
                cur += 2;
            }
            if let Some((cnt, next)) = read_array_len(body, cur, false) {
                cur = next;
                let mut mechs = Vec::new();
                for _ in 0..cnt.min(16) {
                    if let Some((m, next_m)) = read_str(body, cur, false) {
                        cur = next_m;
                        mechs.push(Value::String(m));
                    } else {
                        break;
                    }
                }
                obj.insert("mechanisms".to_string(), Value::Array(mechs));
            }
        }
        18 => {
            // ApiVersions response (always uses response header v0; v3+ uses compact array in body)
            let compact = api_version >= 3;
            if let Some(code) = read_i16_be(body, cur) {
                error_code = Some(code);
                obj.insert("error_code".to_string(), json!(code));
                obj.insert("error_name".to_string(), json!(kafka_error_name(code)));
                cur += 2;
            }
            if let Some((api_count, _)) = read_array_len(body, cur, compact) {
                obj.insert("supported_api_count".to_string(), json!(api_count));
                summary = Some(format!("{api_count} supported APIs"));
            }
        }
        _ => {
            if !body.is_empty() {
                obj.insert("body_bytes".to_string(), json!(body.len()));
            }
        }
    }

    ParsedResponseBody {
        error_code,
        summary,
        json: Value::Object(obj),
    }
}

fn read_u32_be(buf: &[u8], off: usize) -> Option<u32> {
    let slice = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_i32_be(buf: &[u8], off: usize) -> Option<i32> {
    read_u32_be(buf, off).map(|v| v as i32)
}

fn read_i16_be(buf: &[u8], off: usize) -> Option<i16> {
    let slice = buf.get(off..off.checked_add(2)?)?;
    Some(i16::from_be_bytes([slice[0], slice[1]]))
}

fn read_i64_be(buf: &[u8], off: usize) -> Option<i64> {
    let slice = buf.get(off..off.checked_add(8)?)?;
    Some(i64::from_be_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn read_uvarint(buf: &[u8], off: usize) -> Option<(u64, usize)> {
    let mut val = 0u64;
    let mut shift = 0u32;
    let mut i = off;
    while i < buf.len() && shift <= 35 {
        let b = buf[i];
        val |= u64::from(b & 0x7f) << shift;
        i += 1;
        if b & 0x80 == 0 {
            return Some((val, i));
        }
        shift += 7;
    }
    None
}

fn skip_tagged_fields(buf: &[u8], off: usize) -> Option<usize> {
    let (count, mut cur) = read_uvarint(buf, off)?;
    for _ in 0..count.min(32) {
        let (_, next_tag) = read_uvarint(buf, cur)?;
        let (len, next_len) = read_uvarint(buf, next_tag)?;
        cur = next_len.checked_add(len as usize)?;
        if cur > buf.len() {
            return None;
        }
    }
    Some(cur)
}

fn read_array_len(buf: &[u8], off: usize, compact: bool) -> Option<(usize, usize)> {
    if compact {
        let (raw, next) = read_uvarint(buf, off)?;
        if raw == 0 {
            return Some((0, next));
        }
        Some(((raw - 1) as usize, next))
    } else {
        let raw = read_i32_be(buf, off)?;
        if raw < 0 {
            return Some((0, off + 4));
        }
        Some((raw as usize, off + 4))
    }
}

fn read_nullable_array_len(buf: &[u8], off: usize, compact: bool) -> Option<(usize, usize)> {
    read_array_len(buf, off, compact)
}

fn read_str(buf: &[u8], off: usize, compact: bool) -> Option<(String, usize)> {
    let (opt, next) = read_nullable_str(buf, off, compact)?;
    Some((opt.unwrap_or_default(), next))
}

fn read_nullable_str(buf: &[u8], off: usize, compact: bool) -> Option<(Option<String>, usize)> {
    if compact {
        let (raw, next) = read_uvarint(buf, off)?;
        if raw == 0 {
            return Some((None, next));
        }
        let len = (raw - 1) as usize;
        let end = next.checked_add(len)?;
        let slice = buf.get(next..end)?;
        Some((Some(String::from_utf8_lossy(slice).into_owned()), end))
    } else {
        let raw = read_i16_be(buf, off)?;
        if raw < 0 {
            return Some((None, off + 2));
        }
        let end = off.checked_add(2)?.checked_add(raw as usize)?;
        let slice = buf.get(off + 2..end)?;
        Some((Some(String::from_utf8_lossy(slice).into_owned()), end))
    }
}

fn read_bytes(buf: &[u8], off: usize, compact: bool) -> Option<(&[u8], usize)> {
    if compact {
        let (raw, next) = read_uvarint(buf, off)?;
        if raw == 0 {
            return Some((&[], next));
        }
        let len = (raw - 1) as usize;
        let end = next.checked_add(len)?;
        Some((buf.get(next..end)?, end))
    } else {
        let raw = read_i32_be(buf, off)?;
        if raw < 0 {
            return Some((&[], off + 4));
        }
        let end = off.checked_add(4)?.checked_add(raw as usize)?;
        Some((buf.get(off + 4..end)?, end))
    }
}

fn format_uuid(b: &[u8]) -> String {
    if b.len() != 16 {
        return String::new();
    }
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

/// Scans a raw Kafka record batch slice for readable UTF-8 / JSON message previews.
fn extract_text_previews(bytes: &[u8], limit: usize) -> Vec<String> {
    let mut results = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() && results.len() < limit {
        if bytes[i] == b'{' || bytes[i] == b'[' {
            let start = i;
            let open = bytes[i];
            let close = if open == b'{' { b'}' } else { b']' };
            let mut depth = 0i32;
            let mut in_str = false;
            let mut esc = false;
            let mut j = i;
            while j < bytes.len() && j - start < 4096 {
                let c = bytes[j];
                if esc {
                    esc = false;
                } else if in_str {
                    if c == b'\\' {
                        esc = true;
                    } else if c == b'"' {
                        in_str = false;
                    }
                } else if c == b'"' {
                    in_str = true;
                } else if c == open {
                    depth += 1;
                } else if c == close {
                    depth -= 1;
                    if depth == 0 {
                        let candidate = &bytes[start..=j];
                        if let Ok(s) = std::str::from_utf8(candidate)
                            && serde_json::from_str::<Value>(s).is_ok()
                        {
                            results.push(truncate_preview(s, 160));
                            i = j + 1;
                            break;
                        }
                    }
                }
                j += 1;
            }
            if i == start {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    if results.is_empty() {
        // Fallback: collect printable ASCII runs of length >= 6.
        let mut run_start = None;
        for (idx, &b) in bytes.iter().enumerate() {
            if (0x20..=0x7e).contains(&b) {
                if run_start.is_none() {
                    run_start = Some(idx);
                }
            } else if let Some(s) = run_start.take() {
                if idx - s >= 6 {
                    let txt = String::from_utf8_lossy(&bytes[s..idx]).into_owned();
                    results.push(truncate_preview(&txt, 160));
                    if results.len() >= limit {
                        break;
                    }
                }
            }
        }
        if results.len() < limit
            && let Some(s) = run_start
            && bytes.len() - s >= 6
        {
            let txt = String::from_utf8_lossy(&bytes[s..]).into_owned();
            results.push(truncate_preview(&txt, 160));
        }
    }
    results
}

#[cfg(test)]
mod tests {
    use wirefin_core::PacketId;

    use super::*;
    use crate::payload::StreamSegment;

    fn frame(body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + body.len());
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    fn write_req_header(
        api_key: i16,
        api_version: i16,
        corr_id: i32,
        client_id: &str,
        flexible: bool,
    ) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&api_key.to_be_bytes());
        b.extend_from_slice(&api_version.to_be_bytes());
        b.extend_from_slice(&corr_id.to_be_bytes());
        b.extend_from_slice(&(client_id.len() as i16).to_be_bytes());
        b.extend_from_slice(client_id.as_bytes());
        if flexible {
            b.push(0); // empty tagged fields
        }
        b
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
    fn kafka_dictionaries_cover_standard_apis_and_errors() {
        assert_eq!(kafka_api_name(0), "Produce");
        assert_eq!(kafka_api_name(1), "Fetch");
        assert_eq!(kafka_api_name(3), "Metadata");
        assert_eq!(kafka_api_name(17), "SaslHandshake");
        assert_eq!(kafka_api_name(18), "ApiVersions");
        assert_eq!(kafka_api_name(68), "ConsumerGroupHeartbeat");
        assert_eq!(kafka_api_name(999), "ApiKey");

        assert_eq!(kafka_error_name(-1), "UNKNOWN_SERVER_ERROR");
        assert_eq!(kafka_error_name(0), "NONE");
        assert_eq!(kafka_error_name(3), "UNKNOWN_TOPIC_OR_PARTITION");
        assert_eq!(kafka_error_name(58), "SASL_AUTHENTICATION_FAILED");
    }

    #[test]
    fn detects_kafka_stream_and_single_packet() {
        let mut req = write_req_header(18, 2, 7, "producer-1", false);
        req.push(0);
        let out_frame = frame(&req);

        let mut resp = Vec::new();
        resp.extend_from_slice(&7i32.to_be_bytes());
        resp.extend_from_slice(&0i16.to_be_bytes());
        resp.extend_from_slice(&0i32.to_be_bytes());
        let in_frame = frame(&resp);

        assert!(looks_like_kafka(&out_frame, &in_frame));
        assert!(looks_like_kafka_packet(&out_frame, 54321, 9092));
        assert!(!looks_like_kafka(b"GET / HTTP/1.1\r\n", b"HTTP/1.1 200 OK"));
    }

    #[test]
    fn dissects_produce_and_correlates_out_of_order_responses() {
        // Produce v7 (corr=10)
        let mut prod = write_req_header(0, 7, 10, "orders-svc", false);
        prod.extend_from_slice(&(-1i16).to_be_bytes()); // transactional_id = null
        prod.extend_from_slice(&(-1i16).to_be_bytes()); // acks = -1 (all)
        prod.extend_from_slice(&5000i32.to_be_bytes()); // timeout_ms
        prod.extend_from_slice(&1i32.to_be_bytes()); // 1 topic
        let topic = b"orders.events";
        prod.extend_from_slice(&(topic.len() as i16).to_be_bytes());
        prod.extend_from_slice(topic);
        prod.extend_from_slice(&1i32.to_be_bytes()); // 1 partition
        prod.extend_from_slice(&0i32.to_be_bytes()); // partition 0
        let msg = br#"{"order_id":42,"status":"paid"}"#;
        prod.extend_from_slice(&(msg.len() as i32).to_be_bytes());
        prod.extend_from_slice(msg);
        let prod_frame = frame(&prod);

        // ApiVersions v2 (corr=11)
        let av_frame = frame(&write_req_header(18, 2, 11, "orders-svc", false));

        let mut outbound_bytes = prod_frame;
        outbound_bytes.extend_from_slice(&av_frame);

        // Return corr=11 FIRST, then corr=10 with an error!
        let mut av_resp = Vec::new();
        av_resp.extend_from_slice(&11i32.to_be_bytes());
        av_resp.extend_from_slice(&0i16.to_be_bytes()); // error NONE
        av_resp.extend_from_slice(&2i32.to_be_bytes()); // 2 APIs
        let av_resp_frame = frame(&av_resp);

        let mut prod_resp = Vec::new();
        prod_resp.extend_from_slice(&10i32.to_be_bytes());
        prod_resp.extend_from_slice(&1i32.to_be_bytes()); // 1 topic
        prod_resp.extend_from_slice(&(topic.len() as i16).to_be_bytes());
        prod_resp.extend_from_slice(topic);
        prod_resp.extend_from_slice(&1i32.to_be_bytes()); // 1 partition
        prod_resp.extend_from_slice(&0i32.to_be_bytes()); // partition 0
        prod_resp.extend_from_slice(&3i16.to_be_bytes()); // UNKNOWN_TOPIC_OR_PARTITION
        prod_resp.extend_from_slice(&(-1i64).to_be_bytes()); // base_offset
        prod_resp.extend_from_slice(&(-1i64).to_be_bytes()); // log_append_time_ms
        prod_resp.extend_from_slice(&(-1i64).to_be_bytes()); // log_start_offset
        prod_resp.extend_from_slice(&12i32.to_be_bytes()); // throttle_time_ms
        let prod_resp_frame = frame(&prod_resp);

        let mut inbound_bytes = av_resp_frame;
        inbound_bytes.extend_from_slice(&prod_resp_frame);

        let txs = dissect_kafka_streams(
            &make_stream(outbound_bytes, 1_000_000, 1),
            &make_stream(inbound_bytes, 5_500_000, 2),
        );
        assert_eq!(txs.len(), 2);

        let tx0 = &txs[0];
        assert_eq!(tx0.kind, ProtocolKind::Kafka);
        assert_eq!(tx0.tag, "corr=10");
        assert_eq!(tx0.operation, "Produce");
        assert_eq!(tx0.target, "orders.events");
        assert_eq!(tx0.severity, TxSeverity::Error);
        assert!(tx0.status_text.contains("ERR 3"));
        assert!(tx0.status_text.contains("UNKNOWN_TOPIC_OR_PARTITION"));
        let req_text = tx0.request.as_ref().unwrap().raw_text.as_deref().unwrap();
        assert!(req_text.contains("order_id"));

        let tx1 = &txs[1];
        assert_eq!(tx1.tag, "corr=11");
        assert_eq!(tx1.operation, "ApiVersions");
        assert_eq!(tx1.severity, TxSeverity::Ok);
        assert_eq!(tx1.status_text, "OK");
        let resp_text = tx1.response.as_ref().unwrap().raw_text.as_deref().unwrap();
        assert!(resp_text.contains("\"supported_api_count\": 2"));
    }

    #[test]
    fn dissects_metadata_and_sasl_handshake() {
        let mut meta = write_req_header(3, 5, 2, "cli", false);
        meta.extend_from_slice(&1i32.to_be_bytes()); // 1 topic
        meta.extend_from_slice(&5i16.to_be_bytes());
        meta.extend_from_slice(b"users");
        let mut outbound = frame(&meta);

        let mut sasl = write_req_header(17, 1, 3, "cli", false);
        sasl.extend_from_slice(&13i16.to_be_bytes());
        sasl.extend_from_slice(b"SCRAM-SHA-256");
        outbound.extend_from_slice(&frame(&sasl));

        // Metadata response
        let mut mr = Vec::new();
        mr.extend_from_slice(&2i32.to_be_bytes());
        mr.extend_from_slice(&0i32.to_be_bytes()); // throttle
        mr.extend_from_slice(&1i32.to_be_bytes()); // 1 broker
        mr.extend_from_slice(&1i32.to_be_bytes()); // node_id
        mr.extend_from_slice(&9i16.to_be_bytes());
        mr.extend_from_slice(b"127.0.0.1");
        mr.extend_from_slice(&9092i32.to_be_bytes());
        mr.extend_from_slice(&(-1i16).to_be_bytes()); // rack null
        mr.extend_from_slice(&(-1i16).to_be_bytes()); // cluster_id null
        mr.extend_from_slice(&1i32.to_be_bytes()); // controller_id
        mr.extend_from_slice(&1i32.to_be_bytes()); // 1 topic
        mr.extend_from_slice(&0i16.to_be_bytes()); // error NONE
        mr.extend_from_slice(&5i16.to_be_bytes());
        mr.extend_from_slice(b"users");
        mr.push(0); // is_internal = false
        mr.extend_from_slice(&0i32.to_be_bytes()); // 0 partitions
        let mut inbound = frame(&mr);

        // SaslHandshake response
        let mut sr = Vec::new();
        sr.extend_from_slice(&3i32.to_be_bytes());
        sr.extend_from_slice(&0i16.to_be_bytes());
        sr.extend_from_slice(&1i32.to_be_bytes());
        sr.extend_from_slice(&13i16.to_be_bytes());
        sr.extend_from_slice(b"SCRAM-SHA-256");
        inbound.extend_from_slice(&frame(&sr));

        let txs = dissect_kafka_streams(
            &make_stream(outbound, 100, 1),
            &make_stream(inbound, 200, 2),
        );
        assert_eq!(txs.len(), 2);
        assert_eq!(txs[0].operation, "Metadata");
        assert_eq!(txs[0].target, "users");
        assert_eq!(
            txs[0].response.as_ref().unwrap().summary,
            "1 broker(s), 1 topic(s)"
        );
        assert_eq!(txs[1].operation, "SaslHandshake");
        assert_eq!(txs[1].target, "SCRAM-SHA-256");
    }

    #[test]
    fn api_versions_v3_request_uses_flexible_header() {
        assert!(!is_flexible_version(18, 2));
        assert!(is_flexible_version(18, 3));
        assert!(is_flexible_version(18, 4));
    }
}
