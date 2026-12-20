use aegis_vault::oracle_guard::{
    ChainlinkRound, ProxyReadError, ReflectorAsset, ReflectorPriceData,
};
use soroban_sdk::{
    contract, contractimpl, contracttype, token::Client as TokenClient, xdr::ToXdr, Address, Bytes,
    BytesN, Env, String, I256,
};

// ---------------------------------------------------------------------------
// Test-only parity double for stellar-experimental/one-way-channel
// ---------------------------------------------------------------------------

#[contracttype]
#[derive(Clone)]
pub enum ChKey {
    Token,
    From,
    CommitmentKey,
    To,
    Deposited,
    Withdrawn,
    WaitPeriod,
    CloseEffective,
    FailRefundOnClose,
}

#[contract]
pub struct MockOneWayChannel;

#[contractimpl]
impl MockOneWayChannel {
    pub fn __constructor(
        env: Env,
        token: Address,
        from: Address,
        commitment_key: BytesN<32>,
        to: Address,
        amount: i128,
        refund_waiting_period: u32,
    ) {
        env.storage().instance().set(&ChKey::Token, &token);
        env.storage().instance().set(&ChKey::From, &from);
        env.storage()
            .instance()
            .set(&ChKey::CommitmentKey, &commitment_key);
        env.storage().instance().set(&ChKey::To, &to);
        env.storage().instance().set(&ChKey::Deposited, &0i128);
        env.storage().instance().set(&ChKey::Withdrawn, &0i128);
        env.storage()
            .instance()
            .set(&ChKey::WaitPeriod, &refund_waiting_period);
        Self::top_up(env, amount);
    }

    pub fn top_up(env: Env, amount: i128) {
        let from: Address = env.storage().instance().get(&ChKey::From).unwrap();
        from.require_auth();
        let token: Address = env.storage().instance().get(&ChKey::Token).unwrap();
        let dep: i128 = env.storage().instance().get(&ChKey::Deposited).unwrap_or(0);
        env.storage()
            .instance()
            .set(&ChKey::Deposited, &(dep + amount));
        if amount > 0 {
            TokenClient::new(&env, &token).transfer(&from, env.current_contract_address(), &amount);
        }
    }

    pub fn set_fail_refund_on_close(env: Env, fail: bool) {
        env.storage()
            .instance()
            .set(&ChKey::FailRefundOnClose, &fail);
    }

    pub fn close(env: Env, amount: i128, _sig: BytesN<64>) {
        let to: Address = env.storage().instance().get(&ChKey::To).unwrap();
        to.require_auth();
        let deposited: i128 = env.storage().instance().get(&ChKey::Deposited).unwrap_or(0);
        let withdrawn: i128 = env.storage().instance().get(&ChKey::Withdrawn).unwrap_or(0);
        assert!(amount >= withdrawn && amount <= deposited, "InvalidAmount");

        let token: Address = env.storage().instance().get(&ChKey::Token).unwrap();
        let tc = TokenClient::new(&env, &token);
        let payout = amount - withdrawn;
        if payout > 0 {
            env.storage().instance().set(&ChKey::Withdrawn, &amount);
            tc.transfer(&env.current_contract_address(), &to, &payout);
        }
        let now = env.ledger().sequence();
        env.storage().instance().set(&ChKey::CloseEffective, &now);

        let fail_refund: bool = env
            .storage()
            .instance()
            .get(&ChKey::FailRefundOnClose)
            .unwrap_or(false);
        if !fail_refund {
            let from: Address = env.storage().instance().get(&ChKey::From).unwrap();
            let rem = tc.balance(&env.current_contract_address());
            if rem > 0 {
                let _ = tc.try_transfer(&env.current_contract_address(), &from, &rem);
            }
        }
    }

    pub fn close_start(env: Env) {
        let from: Address = env.storage().instance().get(&ChKey::From).unwrap();
        from.require_auth();
        let wait: u32 = env
            .storage()
            .instance()
            .get(&ChKey::WaitPeriod)
            .unwrap_or(0);
        let eff = env.ledger().sequence().saturating_add(wait);
        env.storage().instance().set(&ChKey::CloseEffective, &eff);
    }

    pub fn refund(env: Env) {
        let eff: u32 = env
            .storage()
            .instance()
            .get(&ChKey::CloseEffective)
            .expect("not closed");
        assert!(
            env.ledger().sequence() >= eff,
            "RefundWaitingPeriodNotElapsed"
        );
        let from: Address = env.storage().instance().get(&ChKey::From).unwrap();
        from.require_auth();
        let token: Address = env.storage().instance().get(&ChKey::Token).unwrap();
        let tc = TokenClient::new(&env, &token);
        let rem = tc.balance(&env.current_contract_address());
        if rem > 0 {
            tc.transfer(&env.current_contract_address(), &from, &rem);
        }
    }

    pub fn balance(env: Env) -> i128 {
        let token: Address = env.storage().instance().get(&ChKey::Token).unwrap();
        TokenClient::new(&env, &token).balance(&env.current_contract_address())
    }

    pub fn deposited(env: Env) -> i128 {
        Self::balance(env.clone()) + Self::withdrawn(env)
    }

    pub fn withdrawn(env: Env) -> i128 {
        env.storage().instance().get(&ChKey::Withdrawn).unwrap_or(0)
    }

    pub fn from(env: Env) -> Address {
        env.storage().instance().get(&ChKey::From).unwrap()
    }

    pub fn to(env: Env) -> Address {
        env.storage().instance().get(&ChKey::To).unwrap()
    }

    pub fn token(env: Env) -> Address {
        env.storage().instance().get(&ChKey::Token).unwrap()
    }

    pub fn refund_waiting_period(env: Env) -> u32 {
        env.storage()
            .instance()
            .get(&ChKey::WaitPeriod)
            .unwrap_or(0)
    }
}

#[contracttype]
#[derive(Clone)]
pub enum FacKey {
    WasmHash,
}

#[contracttype]
struct DeploymentSaltPreimage(Address, BytesN<32>);

#[contract]
pub struct MockChannelFactory;

#[contractimpl]
impl MockChannelFactory {
    pub fn set_wasm(env: Env, wasm_hash: BytesN<32>) {
        env.storage().instance().set(&FacKey::WasmHash, &wasm_hash);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open(
        env: Env,
        salt: BytesN<32>,
        token: Address,
        from: Address,
        commitment_key: BytesN<32>,
        to: Address,
        amount: i128,
        refund_waiting_period: u32,
    ) -> Address {
        from.require_auth();
        let wasm_hash: BytesN<32> = env
            .storage()
            .instance()
            .get(&FacKey::WasmHash)
            .expect("wasm_hash unset");
        let deployment_salt: BytesN<32> = env
            .crypto()
            .sha256(&DeploymentSaltPreimage(from.clone(), salt).to_xdr(&env))
            .into();
        env.deployer()
            .with_current_contract(deployment_salt)
            .deploy_contract(
                soroban_sdk::ContractExecutable::Wasm(wasm_hash),
                (
                    token,
                    from,
                    commitment_key,
                    to,
                    amount,
                    refund_waiting_period,
                ),
            )
    }
}

// ---------------------------------------------------------------------------
// Test-only parity doubles for Circle CCTP V2 TokenMessengerMinter & Forwarder
// ---------------------------------------------------------------------------

#[contracttype]
#[derive(Clone)]
pub enum CctpKey {
    BurnCount,
    ForwardTarget,
    ForwardToken,
    ExpectedAttestation,
    SeenMessage(BytesN<32>),
}

#[contract]
pub struct MockCctpMessenger;

#[contractimpl]
impl MockCctpMessenger {
    #[allow(clippy::too_many_arguments)]
    pub fn deposit_for_burn_with_hook(
        env: Env,
        caller: Address,
        amount: i128,
        _destination_domain: u32,
        mint_recipient: BytesN<32>,
        burn_token: Address,
        _destination_caller: BytesN<32>,
        max_fee: i128,
        _min_finality_threshold: u32,
        hook_data: Bytes,
    ) {
        caller.require_auth();
        assert!(amount > 0 && max_fee >= 0 && max_fee < amount);
        assert!(mint_recipient != BytesN::from_array(&env, &[0u8; 32]));
        assert!(!hook_data.is_empty(), "HookDataEmpty");

        let me = env.current_contract_address();
        let tc = TokenClient::new(&env, &burn_token);
        tc.transfer_from(&me, &caller, &me, &amount);
        tc.burn(&me, &amount);

        let cnt: u32 = env
            .storage()
            .instance()
            .get(&CctpKey::BurnCount)
            .unwrap_or(0);
        env.storage()
            .instance()
            .set(&CctpKey::BurnCount, &(cnt + 1));
    }

    pub fn burn_count(env: Env) -> u32 {
        env.storage()
            .instance()
            .get(&CctpKey::BurnCount)
            .unwrap_or(0)
    }
}

#[contract]
pub struct MockCctpForwarder;

#[contractimpl]
impl MockCctpForwarder {
    pub fn configure_inbound(
        env: Env,
        token: Address,
        recipient: Address,
        expected_attestation: Bytes,
    ) {
        env.storage().instance().set(&CctpKey::ForwardToken, &token);
        env.storage()
            .instance()
            .set(&CctpKey::ForwardTarget, &recipient);
        env.storage()
            .instance()
            .set(&CctpKey::ExpectedAttestation, &expected_attestation);
    }

    pub fn mint_and_forward(env: Env, message: Bytes, attestation: Bytes) {
        let expected_att: Bytes = env
            .storage()
            .instance()
            .get(&CctpKey::ExpectedAttestation)
            .expect("forwarder unconfigured");
        assert!(attestation == expected_att, "InvalidAttestation");
        assert!(message.len() >= 148 + 228, "InvalidMessageFormat");

        let msg_hash: BytesN<32> = env.crypto().sha256(&message).into();
        let seen_key = CctpKey::SeenMessage(msg_hash);
        assert!(
            !env.storage().persistent().has(&seen_key),
            "MessageAlreadyReceived"
        );
        env.storage().persistent().set(&seen_key, &true);

        let mut amt_low = [0u8; 16];
        for (i, b) in amt_low.iter_mut().enumerate() {
            *b = message.get(148 + 68 + 16 + (i as u32)).unwrap();
        }
        let amount = i128::try_from(u128::from_be_bytes(amt_low)).unwrap();
        let mut fee_low = [0u8; 16];
        for (i, b) in fee_low.iter_mut().enumerate() {
            *b = message.get(148 + 164 + 16 + (i as u32)).unwrap();
        }
        let fee_exec = i128::try_from(u128::from_be_bytes(fee_low)).unwrap();
        // Message amounts have 6 decimals; Circle mints 7-decimal Stellar USDC.
        let net = (amount - fee_exec) * aegis_vault::bridge::CCTP_DECIMAL_SCALE;
        assert!(net > 0, "InvalidAmount");

        let token: Address = env
            .storage()
            .instance()
            .get(&CctpKey::ForwardToken)
            .unwrap();
        let target: Address = env
            .storage()
            .instance()
            .get(&CctpKey::ForwardTarget)
            .unwrap();
        TokenClient::new(&env, &token).transfer(&env.current_contract_address(), &target, &net);
    }
}

// ---------------------------------------------------------------------------
// Test-only parity doubles for Reflector & Chainlink Price Feeds
// ---------------------------------------------------------------------------

#[contracttype]
#[derive(Clone)]
pub enum OrKey {
    Decimals,
    Price,
    Timestamp,
    Description,
}

#[contract]
pub struct MockReflectorOracle;

#[contractimpl]
impl MockReflectorOracle {
    pub fn set_feed(env: Env, decimals: u32, price: i128, timestamp: u64) {
        env.storage().instance().set(&OrKey::Decimals, &decimals);
        env.storage().instance().set(&OrKey::Price, &price);
        env.storage().instance().set(&OrKey::Timestamp, &timestamp);
    }

    pub fn decimals(env: Env) -> u32 {
        env.storage().instance().get(&OrKey::Decimals).unwrap_or(14)
    }

    pub fn lastprice(env: Env, _asset: ReflectorAsset) -> Option<ReflectorPriceData> {
        let price: i128 = env.storage().instance().get(&OrKey::Price)?;
        let timestamp: u64 = env.storage().instance().get(&OrKey::Timestamp)?;
        Some(ReflectorPriceData { price, timestamp })
    }
}

#[contract]
pub struct MockChainlinkProxy;

#[contractimpl]
impl MockChainlinkProxy {
    pub fn set_round(env: Env, answer_e8: i128, timestamp: u64) {
        env.storage().instance().set(&OrKey::Price, &answer_e8);
        env.storage().instance().set(&OrKey::Timestamp, &timestamp);
        if !env.storage().instance().has(&OrKey::Decimals) {
            env.storage().instance().set(&OrKey::Decimals, &18u32);
        }
        if !env.storage().instance().has(&OrKey::Description) {
            env.storage()
                .instance()
                .set(&OrKey::Description, &String::from_str(&env, "USDC/USD"));
        }
    }

    pub fn set_metadata(env: Env, native_decimals: u32, description: String) {
        env.storage()
            .instance()
            .set(&OrKey::Decimals, &native_decimals);
        env.storage()
            .instance()
            .set(&OrKey::Description, &description);
    }

    pub fn decimals(env: Env, _data_id: BytesN<32>) -> Result<u32, ProxyReadError> {
        Ok(env.storage().instance().get(&OrKey::Decimals).unwrap_or(18))
    }

    pub fn description(env: Env, _data_id: BytesN<32>) -> Result<String, ProxyReadError> {
        Ok(env
            .storage()
            .instance()
            .get(&OrKey::Description)
            .unwrap_or_else(|| String::from_str(&env, "USDC/USD")))
    }

    pub fn latest_round(
        env: Env,
        _data_id: BytesN<32>,
        decimals: u32,
    ) -> Result<ChainlinkRound, ProxyReadError> {
        let ans_e8: i128 = env
            .storage()
            .instance()
            .get(&OrKey::Price)
            .ok_or(ProxyReadError::NoDataPresent)?;
        let ts: u64 = env
            .storage()
            .instance()
            .get(&OrKey::Timestamp)
            .ok_or(ProxyReadError::NoDataPresent)?;
        if decimals > 18 {
            return Err(ProxyReadError::InvalidDecimals);
        }
        let scaled = if decimals > 8 {
            ans_e8
                .checked_mul(10i128.pow(decimals - 8))
                .ok_or(ProxyReadError::RoundsToZero)?
        } else if decimals < 8 {
            ans_e8 / 10i128.pow(8 - decimals)
        } else {
            ans_e8
        };
        Ok(ChainlinkRound {
            answer: I256::from_i128(&env, scaled),
            round_id: 1,
            timestamp: ts,
        })
    }
}

// ---------------------------------------------------------------------------
// A vault that accepts every fleet upgrade
// ---------------------------------------------------------------------------

#[contract]
pub struct MockManagedVault;

#[contractimpl]
impl MockManagedVault {
    pub fn apply_fleet_upgrade(_env: Env, _proposed_version: u64, _new_wasm_hash: BytesN<32>) {}
}
