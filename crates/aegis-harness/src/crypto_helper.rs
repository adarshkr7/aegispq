use ed25519_dalek::{Signer, SigningKey};
use ml_dsa::{ExpandedSigningKey, MlDsa44, MlDsa65, MlDsa87};
use soroban_sdk::{Bytes, BytesN, Env};

use aegis_vault::adapters::MLDSA_CONTEXT;
use aegis_vault::state::{AlgId, HybridSignature};

#[derive(Clone)]
pub struct DemoSignerBundle {
    pub ed_sk: SigningKey,
    pub mldsa44_sk: ExpandedSigningKey<MlDsa44>,
    pub mldsa65_sk: ExpandedSigningKey<MlDsa65>,
    pub mldsa87_sk: ExpandedSigningKey<MlDsa87>,
}

impl DemoSignerBundle {
    pub fn from_seed_byte(seed: u8) -> Self {
        Self {
            ed_sk: SigningKey::from_bytes(&[seed; 32]),
            mldsa44_sk: ExpandedSigningKey::<MlDsa44>::from_seed(&[seed; 32].into()),
            mldsa65_sk: ExpandedSigningKey::<MlDsa65>::from_seed(&[seed; 32].into()),
            mldsa87_sk: ExpandedSigningKey::<MlDsa87>::from_seed(&[seed; 32].into()),
        }
    }

    pub fn ed25519_pk(&self, env: &Env) -> BytesN<32> {
        BytesN::from_array(env, &self.ed_sk.verifying_key().to_bytes())
    }

    pub fn mldsa_pk(&self, env: &Env, alg: AlgId) -> Bytes {
        match alg {
            AlgId::MlDsa44 => {
                let arr: [u8; 1312] = self.mldsa44_sk.verifying_key().encode().into();
                Bytes::from_slice(env, &arr)
            }
            AlgId::MlDsa65 => {
                let arr: [u8; 1952] = self.mldsa65_sk.verifying_key().encode().into();
                Bytes::from_slice(env, &arr)
            }
            AlgId::MlDsa87 => {
                let arr: [u8; 2592] = self.mldsa87_sk.verifying_key().encode().into();
                Bytes::from_slice(env, &arr)
            }
            _ => Bytes::new(env),
        }
    }

    pub fn sign_ed25519(&self, env: &Env, digest: &BytesN<32>) -> BytesN<64> {
        let sig = self.ed_sk.sign(&digest.to_array()).to_bytes();
        BytesN::from_array(env, &sig)
    }

    pub fn sign_mldsa(&self, env: &Env, alg: AlgId, digest: &BytesN<32>) -> Bytes {
        let msg = digest.to_array();
        match alg {
            AlgId::MlDsa44 => {
                let sig = self
                    .mldsa44_sk
                    .sign_deterministic(&msg, MLDSA_CONTEXT)
                    .expect("ml-dsa-44 sign");
                let arr: [u8; 2420] = sig.encode().into();
                Bytes::from_slice(env, &arr)
            }
            AlgId::MlDsa65 => {
                let sig = self
                    .mldsa65_sk
                    .sign_deterministic(&msg, MLDSA_CONTEXT)
                    .expect("ml-dsa-65 sign");
                let arr: [u8; 3309] = sig.encode().into();
                Bytes::from_slice(env, &arr)
            }
            AlgId::MlDsa87 => {
                let sig = self
                    .mldsa87_sk
                    .sign_deterministic(&msg, MLDSA_CONTEXT)
                    .expect("ml-dsa-87 sign");
                let arr: [u8; 4627] = sig.encode().into();
                Bytes::from_slice(env, &arr)
            }
            _ => Bytes::new(env),
        }
    }

    /// Proof of possession for `enroll_signer`.
    pub fn sign_possession(&self, env: &Env, alg: AlgId, digest: &BytesN<32>) -> Bytes {
        match alg {
            AlgId::Ed25519 => self.sign_ed25519(env, digest).into(),
            _ => self.sign_mldsa(env, alg, digest),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign_hybrid(
        &self,
        env: &Env,
        alg: AlgId,
        mux_id: u64,
        policy_epoch: u64,
        nonce: u64,
        valid_until_ledger: u32,
        payload_hash: BytesN<32>,
        digest: &BytesN<32>,
        include_ed25519: bool,
        include_pq: bool,
    ) -> HybridSignature {
        HybridSignature {
            mux_id,
            policy_epoch,
            nonce,
            valid_until_ledger,
            payload_hash,
            ed25519_sig: if include_ed25519 {
                Some(self.sign_ed25519(env, digest))
            } else {
                None
            },
            pq_alg: alg,
            pq_sig: if include_pq {
                self.sign_mldsa(env, alg, digest)
            } else {
                Bytes::new(env)
            },
        }
    }
}
