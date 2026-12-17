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
    },
    /// Compute deterministic hex-encoded keys and hybrid signatures for testnet CLI invocations
    PrintTestnetSignPayload {
        #[arg(long, default_value_t = 7)]
        seed: u8,
        #[arg(long)]
        digest_hex: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TestnetDeployment {
    network: String,
    rpc_url: String,
    deploy_ledger: u64,
    admin_address: Option<String>,
    recipient_address: Option<String>,
    fleet_beacon_id: String,
    vault_1_id: String,
    vault_2_id: String,
    token_id: String,
    muxed_bucket_101: String,
    muxed_bucket_102: String,
    muxed_spend_target_w101: Option<String>,
    tx_hashes: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct CombinedJudgeReport {
    mode: String,
    status: String,
    rpc_baseline: Option<RpcVersionInfo>,
    offline_suite: OfflineReport,
    testnet_deployment: Option<TestnetDeployment>,
    testnet_event_audit: Option<EventAuditResult>,
    beacon_event_audit: Option<EventAuditResult>,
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
                offline_suite: offline,
                testnet_deployment: None,
                testnet_event_audit: None,
                beacon_event_audit: None,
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

            let offline = run_offline_verification_suite();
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

            let total_ev = ev_audit.total_events_decoded + beacon_audit.total_events_decoded;
            let status = if offline.status == "PASS" && ev_audit.total_events_decoded > 0 {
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

            let combined = CombinedJudgeReport {
                mode: "testnet".to_string(),
                status: status.clone(),
                rpc_baseline: Some(rpc_info),
                offline_suite: offline,
                testnet_deployment: Some(dep),
                testnet_event_audit: Some(ev_audit),
                beacon_event_audit: Some(beacon_audit),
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
        Measured in `soroban-sdk v30.0.0` default Soroban budget (`execute_spend` = domain hash + Ed25519 + CAP-87 ML-DSA + bucket cap + SAC transfer).\n\n\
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
