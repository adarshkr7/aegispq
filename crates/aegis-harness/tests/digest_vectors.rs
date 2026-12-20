//! Holds the contract and the TypeScript signer to the same digests. Signers compute digests
//! themselves, so any difference would make valid approvals fail, or approve something else.
//! `apps/console/src/sdk/sdk.test.ts` checks the same file.

mod common;

use aegis_vault::state::{AlgId, BridgeRail};
use common::*;
use serde_json::Value;
use soroban_sdk::{testutils::Ledger as _, Address, Bytes, BytesN, Env, MuxedAddress};

fn text<'v>(v: &'v Value, name: &str) -> &'v str {
    v[name]
        .as_str()
        .unwrap_or_else(|| panic!("{name} in {v} is not a string"))
}

fn int(v: &Value, name: &str) -> i128 {
    match &v[name] {
        Value::Number(n) => n.as_i64().unwrap().into(),
        other => other.as_str().unwrap().parse().unwrap(),
    }
}

fn raw(v: &Value, name: &str) -> Vec<u8> {
    hex::decode(text(v, name).strip_prefix("0x").unwrap()).unwrap()
}

fn bytes32(env: &Env, v: &Value, name: &str) -> BytesN<32> {
    BytesN::from_array(env, &raw(v, name).try_into().unwrap())
}

fn address(env: &Env, v: &Value, name: &str) -> Address {
    Address::from_str(env, text(v, name))
}

#[test]
fn inv_contract_and_signer_agree_on_every_digest() {
    let vectors: Value = serde_json::from_str(include_str!("fixtures/digests.json")).unwrap();
    let context = &vectors["context"];
    let ctx = setup_at(Some(text(context, "vault")));
    let (env, vault) = (&ctx.env, &ctx.vault);
    let testnet = Bytes::from_slice(env, b"Test SDF Network ; September 2015");
    let network_id = env.crypto().sha256(&testnet).to_array();
    env.ledger().with_mut(|l| l.network_id = network_id);

    let epoch = int(context, "epoch") as u64;
    let nonce = int(context, "nonce") as u64;
    let valid_until = int(context, "valid_until_ledger") as u32;
    let actions = vectors["actions"].as_array().unwrap();
    assert_eq!(actions.len(), 7);
    for v in actions {
        let a = &v["args"];
        let mux_id = int(a, "mux_id") as u64;
        let session = v.get("session_key").map(|_| bytes32(env, v, "session_key"));
        let payload = match text(v, "action") {
            "spend" => vault.compute_spend_payload_hash(
                &address(env, a, "token"),
                MuxedAddress::from_str(env, text(a, "recipient")),
                &mux_id,
                &int(a, "amount"),
            ),
            "channel-open" => vault.compute_chan_open_payload_hash(
                &address(env, a, "token"),
                &address(env, a, "channel_factory"),
                &bytes32(env, a, "salt"),
                &address(env, a, "to"),
                &bytes32(env, a, "commitment_key"),
                &int(a, "initial_deposit"),
                &(int(a, "refund_waiting_period") as u32),
                &mux_id,
                &session,
            ),
            "channel-top-up" => vault.compute_chan_topup_payload_hash(
                &address(env, a, "channel_addr"),
                &address(env, a, "token"),
                &int(a, "additional_amount"),
                &mux_id,
                &session,
            ),
            "bridge" => {
                assert_eq!(int(a, "rail"), BridgeRail::Cctp as i128);
                vault.compute_bridge_payload_hash(
                    &BridgeRail::Cctp,
                    &address(env, a, "burn_token"),
                    &int(a, "amount"),
                    &int(a, "max_fee"),
                    &(int(a, "destination_domain") as u32),
                    &bytes32(env, a, "recipient_hash"),
                    &mux_id,
                    &epoch,
                    &nonce,
                    &session,
                )
            }
            other => panic!("unknown action {other}"),
        };
        assert_eq!(payload, bytes32(env, v, "payload_hash"), "{}", v["name"]);
        let digest = vault.compute_auth_digest(&mux_id, &epoch, &nonce, &valid_until, &payload);
        assert_eq!(digest, bytes32(env, v, "digest"), "{}", v["name"]);
    }

    let possession = vectors["possession"].as_array().unwrap();
    assert_eq!(possession.len(), 2);
    for v in possession {
        let alg = match int(v, "alg") {
            1 => AlgId::Ed25519,
            3 => AlgId::MlDsa65,
            other => panic!("unexpected algorithm {other}"),
        };
        assert_eq!(int(v, "next_epoch") as u64, vault.get_policy().epoch + 1);
        let key = Bytes::from_slice(env, &raw(v, "public_key"));
        assert_eq!(
            vault.compute_possession_digest(&alg, &key),
            bytes32(env, v, "digest")
        );
    }
}
