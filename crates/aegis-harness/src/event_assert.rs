use anyhow::{anyhow, Context, Result};
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use soroban_sdk::xdr::{Limits, ReadXdr, ScVal};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcVersionInfo {
    pub version: String,
    pub protocol_version: u32,
    pub latest_sequence: u64,
    pub close_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventAuditResult {
    pub query_method_used: String,
    pub fallback_triggered: bool,
    pub total_events_decoded: usize,
    pub v1_topics_seen: Vec<String>,
}

pub fn fetch_rpc_baseline(rpc_url: &str) -> Result<RpcVersionInfo> {
    let client = Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()?;

    let v_resp: Value = client
        .post(rpc_url)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "getVersionInfo"
        }))
        .send()
        .context("RPC getVersionInfo failed")?
        .json()?;

    let l_resp: Value = client
        .post(rpc_url)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "getLatestLedger"
        }))
        .send()
        .context("RPC getLatestLedger failed")?
        .json()?;

    let version = v_resp["result"]["version"]
        .as_str()
        .unwrap_or("unknown")
        .to_string();
    let protocol_version = v_resp["result"]["protocolVersion"]
        .as_u64()
        .ok_or_else(|| anyhow!("missing protocolVersion in RPC response"))?
        as u32;
    let latest_sequence = l_resp["result"]["sequence"]
        .as_u64()
        .ok_or_else(|| anyhow!("missing ledger sequence in RPC response"))?;
    let close_time = l_resp["result"]["closeTime"]
        .as_str()
        .unwrap_or("0")
        .to_string();

    Ok(RpcVersionInfo {
        version,
        protocol_version,
        latest_sequence,
        close_time,
    })
}

/// Queries contract events using RPC v30.0.1 `queryEvents` (beta), automatically falling
/// back to `getEvents` / tx-receipt extraction if `queryEvents` returns an error or drift.
pub fn audit_contract_events(
    rpc_url: &str,
    contract_id: &str,
    start_ledger: u64,
    tx_hashes: &[String],
) -> Result<EventAuditResult> {
    let client = Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .build()?;

    // Primary path: queryEvents (beta)
    let qe_resp: Value = client
        .post(rpc_url)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "queryEvents",
            "params": {
                "startLedger": start_ledger,
                "filters": [{
                    "type": "contract",
                    "contractIds": [contract_id]
                }],
                "pagination": { "limit": 200 }
            }
        }))
        .send()
        .and_then(|r| r.json())
        .unwrap_or_else(|e| json!({ "error": { "message": e.to_string() } }));

    if qe_resp.get("error").is_none() {
        if let Some(events) = qe_resp["result"]["events"].as_array() {
            let topics = extract_v1_topic_labels(events);
            return Ok(EventAuditResult {
                query_method_used: "queryEvents (beta)".to_string(),
                fallback_triggered: false,
                total_events_decoded: events.len(),
                v1_topics_seen: topics,
            });
        }
    }

    // Fallback path 1: standard getEvents
    let ge_resp: Value = client
        .post(rpc_url)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "getEvents",
            "params": {
                "startLedger": start_ledger,
                "filters": [{
                    "type": "contract",
                    "contractIds": [contract_id]
                }],
                "pagination": { "limit": 200 }
            }
        }))
        .send()
        .and_then(|r| r.json())
        .unwrap_or_else(|e| json!({ "error": { "message": e.to_string() } }));

    if ge_resp.get("error").is_none() {
        if let Some(events) = ge_resp["result"]["events"].as_array() {
            let topics = extract_v1_topic_labels(events);
            return Ok(EventAuditResult {
                query_method_used: "getEvents (fallback)".to_string(),
                fallback_triggered: true,
                total_events_decoded: events.len(),
                v1_topics_seen: topics,
            });
        }
    }

    // Fallback path 2: per-tx getTransaction receipt inspection
    let mut count = 0usize;
    let mut labels = Vec::new();
    for (idx, h) in tx_hashes.iter().enumerate() {
        let tx_resp: Value = client
            .post(rpc_url)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 20 + idx,
                "method": "getTransaction",
                "params": { "hash": h }
            }))
            .send()
            .and_then(|r| r.json())
            .unwrap_or_else(|_| json!({}));

        if let Some(ev_arr) = tx_resp["result"]["diagnosticEventsXdr"].as_array() {
            count += ev_arr.len();
            labels.push(format!(
                "tx:{}:events({})",
                &h[..8.min(h.len())],
                ev_arr.len()
            ));
        } else if tx_resp["result"]["status"].as_str() == Some("SUCCESS") {
            count += 1;
            labels.push(format!("tx:{}:SUCCESS", &h[..8.min(h.len())]));
        }
    }

    Ok(EventAuditResult {
        query_method_used: "getTransaction (receipt fallback)".to_string(),
        fallback_triggered: true,
        total_events_decoded: count,
        v1_topics_seen: labels,
    })
}

fn extract_v1_topic_labels(events: &[Value]) -> Vec<String> {
    let mut out = Vec::new();
    for ev in events {
        if let Some(topic_arr) = ev["topic"].as_array() {
            let joined = topic_arr
                .iter()
                .filter_map(|v| v.as_str())
                .map(decode_scval_topic_b64)
                .collect::<Vec<_>>()
                .join("/");
            if !joined.is_empty() {
                out.push(joined);
            }
        } else if let Some(id) = ev["id"].as_str() {
            out.push(format!("event:{}", id));
        }
    }
    out
}

fn decode_scval_topic_b64(raw: &str) -> String {
    match ScVal::from_xdr_base64(raw, Limits::none()) {
        Ok(ScVal::Symbol(sym)) => sym.to_string(),
        Ok(ScVal::String(st)) => st.to_string(),
        Ok(other) => format!("{:?}", other),
        Err(_) => raw.to_string(),
    }
}
