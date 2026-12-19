use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};

use aegis_harness::attack_replay::{run_offline_verification_suite, OfflineReport};
use aegis_harness::crypto_helper::DemoSignerBundle;
use aegis_harness::event_assert::{
    audit_contract_events, fetch_rpc_baseline, EventAuditResult, RpcVersionInfo,
};
use aegis_vault::state::AlgId;
use soroban_sdk::{BytesN, Env};

#[derive(Parser)]
#[command(
    name = "aegis-cli",
    about = "AegisPQ Protocol 30 verification & signing CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run deterministic offline invariant + ML-DSA benchmark verification suite
    Offline {
        #[arg(long, default_value = "artifacts/judge-report.json")]
        out_report: PathBuf,
        #[arg(long, default_value = "artifacts/bench-mldsa.md")]
        out_bench: PathBuf,
    },
    /// Verify live Protocol 30 testnet RPC baseline and decode contract events
    AuditTestnet {
        #[arg(long, default_value = "deployments/testnet.json")]
        deployments: PathBuf,
        #[arg(long, default_value = "artifacts/judge-report.json")]
        out_report: PathBuf,
        #[arg(long)]
        cached_offline: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        skip_offline: bool,
    },
    /// Compute deterministic hex-encoded keys and hybrid signatures for testnet CLI invocations
    PrintTestnetSignPayload {
        #[arg(long, default_value_t = 7)]
        seed: u8,
        #[arg(long)]
        digest_hex: String,
    },
    /// Poll Circle Iris Sandbox V2 attestation API for a Stellar Domain 27 CCTP burn tx
    IrisPoll {
        #[arg(long)]
        tx_hash: String,
        #[arg(long, default_value_t = 27)]
        source_domain: u32,
        #[arg(long, default_value = "https://iris-api-sandbox.circle.com")]
        iris_url: String,
        #[arg(long, default_value_t = 120)]
        timeout_secs: u64,
        #[arg(long, default_value_t = false)]
        once: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TestnetDeployment {
    network: String,
    rpc_url: String,
    deploy_ledger: u64,
    #[serde(default)]
    wasm_hashes: BTreeMap<String, String>,
    admin_address: Option<String>,
    recipient_address: Option<String>,
    fleet_beacon_id: String,
    vault_1_id: String,
    vault_2_id: String,
    token_id: String,
    usdc_token_id: Option<String>,
    channel_factory_id: Option<String>,
    mpp_channel_id: Option<String>,
    mpp_close_tx_hash: Option<String>,
    cctp_messenger_id: Option<String>,
    cctp_forwarder_id: Option<String>,
    cctp_burn_tx_hash: Option<String>,
    cctp_evm_mint_tx_hash: Option<String>,
    cctp_forward_tx_hash: Option<String>,
    reflector_oracle_id: Option<String>,
    chainlink_oracle_id: Option<String>,
    mock_fault_oracle_id: Option<String>,
    lz_endpoint_status: Option<String>,
    muxed_bucket_101: String,
    muxed_bucket_102: String,
    muxed_bucket_103: Option<String>,
    muxed_spend_target_w101: Option<String>,
    tx_hashes: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct CombinedJudgeReport {
    mode: String,
    status: String,
    rpc_baseline: Option<RpcVersionInfo>,
    offline_suite: Option<OfflineReport>,
    testnet_deployment: Option<TestnetDeployment>,
    testnet_event_audit: Option<EventAuditResult>,
    beacon_event_audit: Option<EventAuditResult>,
    mpp_channel_event_audit: Option<EventAuditResult>,
    iris_attestation_status: Option<String>,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Offline {
            out_report,
            out_bench,
        } => {
            let offline = run_offline_verification_suite();
            write_bench_markdown(&out_bench, &offline)?;

            let combined = CombinedJudgeReport {
                mode: "offline".to_string(),
                status: offline.status.clone(),
                rpc_baseline: None,
                offline_suite: Some(offline),
                testnet_deployment: None,
                testnet_event_audit: None,
                beacon_event_audit: None,
                mpp_channel_event_audit: None,
                iris_attestation_status: None,
            };
            write_json_pretty(&out_report, &combined)?;
            println!(
                "[OK] Offline suite status={} -> {}",
                combined.status,
                out_report.display()
            );
            if combined.status != "PASS" {
                anyhow::bail!("Offline verification failed");
            }
        }
        Commands::AuditTestnet {
            deployments,
            out_report,
            cached_offline,
            skip_offline,
        } => {
            let raw = fs::read_to_string(&deployments)
                .with_context(|| format!("Failed reading {}", deployments.display()))?;
            let dep: TestnetDeployment = serde_json::from_str(&raw)?;

            let rpc_info = fetch_rpc_baseline(&dep.rpc_url)?;
            if rpc_info.protocol_version != 30 {
                anyhow::bail!(
                    "Expected Protocol 30 Bell on testnet RPC, got {}",
                    rpc_info.protocol_version
                );
            }

            let offline: Option<OfflineReport> = if skip_offline {
                None
            } else if let Some(ref cache_path) = cached_offline {
                let raw_cache = fs::read_to_string(cache_path)
                    .with_context(|| format!("Failed reading {}", cache_path.display()))?;
                let parsed: CombinedJudgeReport = serde_json::from_str(&raw_cache)?;
                parsed.offline_suite
            } else {
                Some(run_offline_verification_suite())
            };

            let ev_audit = audit_contract_events(
                &dep.rpc_url,
                &dep.vault_1_id,
                dep.deploy_ledger,
                &dep.tx_hashes,
            )?;
            let beacon_audit = audit_contract_events(
                &dep.rpc_url,
                &dep.fleet_beacon_id,
                dep.deploy_ledger,
                &dep.tx_hashes,
            )?;

            let mpp_channel_audit = match dep.mpp_channel_id.as_deref() {
                Some(cid) if !cid.is_empty() => {
                    let mut mpp_txs = dep.tx_hashes.clone();
                    if let Some(close_tx) = &dep.mpp_close_tx_hash {
                        mpp_txs.push(close_tx.clone());
                    }
                    audit_contract_events(&dep.rpc_url, cid, dep.deploy_ledger, &mpp_txs).ok()
                }
                _ => None,
            };

            let iris_status = dep.cctp_burn_tx_hash.as_deref().and_then(|tx_hash| {
                if tx_hash.is_empty() {
                    return None;
                }
                let clean = tx_hash.trim_start_matches("0x");
                let url = format!(
                    "https://iris-api-sandbox.circle.com/v2/messages/27?transactionHash={clean}"
                );
                let client = reqwest::blocking::Client::builder()
                    .timeout(std::time::Duration::from_secs(5))
                    .build()
                    .ok()?;
                let resp = client.get(&url).send().ok()?;
                if !resp.status().is_success() {
                    return Some(format!("http_{}", resp.status().as_u16()));
                }
                let body: serde_json::Value = resp.json().ok()?;
                let st = body["messages"]
                    .as_array()
                    .and_then(|a| a.first())
                    .and_then(|m| m["status"].as_str())
                    .unwrap_or("pending");
                Some(st.to_string())
            });

            let total_ev = ev_audit.total_events_decoded
                + beacon_audit.total_events_decoded
                + mpp_channel_audit
                    .as_ref()
                    .map(|a| a.total_events_decoded)
                    .unwrap_or(0);
            let offline_ok = offline.as_ref().map(|o| o.status == "PASS").unwrap_or(true);
            let status = if offline_ok && ev_audit.total_events_decoded > 0 {
                "PASS".to_string()
            } else {
                "FAIL".to_string()
            };

            println!(
                "[OK]  Vault events ({}): {} decoded -> {:?}",
                ev_audit.query_method_used, ev_audit.total_events_decoded, ev_audit.v1_topics_seen
            );
            println!(
                "[OK]  Beacon events ({}): {} decoded -> {:?}",
                beacon_audit.query_method_used,
                beacon_audit.total_events_decoded,
                beacon_audit.v1_topics_seen
            );
            if let Some(ref ma) = mpp_channel_audit {
                println!(
                    "[OK]  MPP Channel events ({}): {} decoded -> {:?}",
                    ma.query_method_used, ma.total_events_decoded, ma.v1_topics_seen
                );
            }
            if let Some(ref ist) = iris_status {
                println!("[OK]  Circle Iris Sandbox status (Domain 27): {}", ist);
            }

            let combined = CombinedJudgeReport {
                mode: "testnet".to_string(),
                status: status.clone(),
                rpc_baseline: Some(rpc_info),
                offline_suite: offline,
                testnet_deployment: Some(dep),
                testnet_event_audit: Some(ev_audit),
                beacon_event_audit: Some(beacon_audit),
                mpp_channel_event_audit: mpp_channel_audit,
                iris_attestation_status: iris_status,
            };
            write_json_pretty(&out_report, &combined)?;
            println!(
                "[OK] Testnet audit status={} (total_events={}) -> {}",
                status,
                total_ev,
                out_report.display()
            );
            if status != "PASS" {
                anyhow::bail!("Testnet audit failed");
            }
        }
        Commands::PrintTestnetSignPayload { seed, digest_hex } => {
            let env = Env::default();
            let bundle = DemoSignerBundle::from_seed_byte(seed);
            let clean = digest_hex.trim_start_matches("0x");
            let bytes = hex::decode(clean).context("invalid digest_hex")?;
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| anyhow::anyhow!("digest_hex must be 32 bytes"))?;
            let digest = BytesN::from_array(&env, &arr);

            let ed_pk = hex::encode(bundle.ed_sk.verifying_key().to_bytes());
            let ed_sig = hex::encode(bundle.sign_ed25519(&env, &digest).to_array());

            let mldsa_pk_bytes = bundle.mldsa_pk(&env, AlgId::MlDsa65);
            let mut pk_vec = vec![0u8; mldsa_pk_bytes.len() as usize];
            mldsa_pk_bytes.copy_into_slice(&mut pk_vec);

            let mldsa_sig_bytes = bundle.sign_mldsa(&env, AlgId::MlDsa65, &digest);
            let mut sig_vec = vec![0u8; mldsa_sig_bytes.len() as usize];
            mldsa_sig_bytes.copy_into_slice(&mut sig_vec);

            let out = serde_json::json!({
                "seed": seed,
                "ed25519_pk": ed_pk,
                "ed25519_sig": ed_sig,
                "mldsa65_pk": hex::encode(pk_vec),
                "mldsa65_sig": hex::encode(sig_vec)
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        Commands::IrisPoll {
            tx_hash,
            source_domain,
            iris_url,
            timeout_secs,
            once,
        } => {
            let clean_tx = tx_hash.trim_start_matches("0x");
            let url = format!(
                "{}/v2/messages/{}?transactionHash={}",
                iris_url.trim_end_matches('/'),
                source_domain,
                clean_tx
            );
            let client = reqwest::blocking::Client::builder()
                .timeout(std::time::Duration::from_secs(15))
                .build()?;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);

            loop {
                let resp = client.get(&url).send();
                match resp {
                    Ok(r) if r.status().is_success() => {
                        let body: serde_json::Value = r.json()?;
                        let msg_opt = body["messages"].as_array().and_then(|arr| arr.first());
                        if let Some(m) = msg_opt {
                            if m["status"].as_str() == Some("complete") {
                                let out = serde_json::json!({
                                    "url": url,
                                    "status": "complete",
                                    "message": m["message"],
                                    "attestation": m["attestation"],
                                });
                                println!("{}", serde_json::to_string_pretty(&out)?);
                                return Ok(());
                            }
                        }
                        if once {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "url": url,
                                    "status": "pending",
                                    "raw": body
                                }))?
                            );
                            return Ok(());
                        }
                    }
                    Ok(r) => {
                        if once {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "url": url,
                                    "status": format!("http_{}", r.status().as_u16()),
                                }))?
                            );
                            return Ok(());
                        }
                    }
                    Err(e) => {
                        if once {
                            anyhow::bail!("Iris query failed: {e}");
                        }
                    }
                }
                if std::time::Instant::now() >= deadline {
                    anyhow::bail!("Timed out after {}s polling {}", timeout_secs, url);
                }
                std::thread::sleep(std::time::Duration::from_secs(4));
            }
        }
    }
    Ok(())
}

fn write_json_pretty<T: Serialize>(path: &PathBuf, data: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, serde_json::to_string_pretty(data)?)?;
    Ok(())
}

fn write_bench_markdown(path: &PathBuf, report: &OfflineReport) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut md = String::from(
        "# AegisPQ CAP-87 ML-DSA Soroban Footprint Benchmark\n\n\
        Measured in `soroban-sdk v30.0.0` default Soroban budget (`execute_spend` = canonical payload hash + domain hash + Ed25519 + CAP-87 ML-DSA + bucket cap & balance + SAC transfer).\n\n\
        | Scheme | PK Bytes | Sig Bytes | CPU Instructions | Memory Bytes | Fits Single Tx Budget |\n\
        |---|---:|---:|---:|---:|---|\n",
    );
    for b in &report.benchmarks {
        md.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            b.algorithm,
            b.pk_bytes,
            b.sig_bytes,
            b.cpu_instructions,
            b.mem_bytes,
            if b.within_soroban_budget { "YES" } else { "NO" }
        ));
    }
    fs::write(path, md)?;
    Ok(())
}
