#![cfg(test)]

use crate::{AccountSignature, GuardError, Pq402Guard, Pq402GuardClient};
use ed25519_dalek::{Signer as EdSigner, SigningKey as EdSigningKey};
use fips204::ml_dsa_44;
use fips204::traits::{SerDes, Signer as MlSigner};
use rand::rngs::OsRng;
use soroban_sdk::{
    auth::{Context, ContractContext},
    testutils::{Address as _, Ledger as _},
    vec, Address, Bytes, BytesN, Env, IntoVal, Symbol, Val, Vec,
};

#[test]
fn test_agent_limits_and_ml_dsa_44_override() {
    let env = Env::default();
    env.ledger().with_mut(|li| {
        li.timestamp = 1_735_000_000;
    });

    // 1. Generate Owner ML-DSA-44 keypair (1,312-byte public key)
    let (pq_pk, pq_sk) = ml_dsa_44::try_keygen().unwrap();
    let owner_pk_bytes: [u8; 1312] = pq_pk.into_bytes();
    let owner_ml_dsa_pk = BytesN::from_array(&env, &owner_pk_bytes);

    // 2. Generate Agent Ed25519 keypair (32-byte public key)
    let mut rng = OsRng;
    let agent_sk = EdSigningKey::generate(&mut rng);
    let agent_ed_pk = BytesN::from_array(&env, &agent_sk.verifying_key().to_bytes());

    let usdc_id = Address::generate(&env);
    let merchant = Address::generate(&env);

    // 3. Deploy PQ-402 Guard: per-call limit = 0.05 USDC (500_000), daily = 0.20 USDC (2_000_000)
    let per_call_limit: i128 = 500_000;
    let daily_limit: i128 = 2_000_000;
    let vault_id = env.register(
        Pq402Guard,
        (
            owner_ml_dsa_pk,
            agent_ed_pk,
            usdc_id.clone(),
            per_call_limit,
            daily_limit,
        ),
    );
    let vault_client = Pq402GuardClient::new(&env, &vault_id);

    // Helper to build a USDC transfer auth context
    let make_transfer_ctx = |amount: i128| -> Vec<Context> {
        let args: Vec<Val> = vec![
            &env,
            vault_id.clone().into_val(&env),
            merchant.clone().into_val(&env),
            amount.into_val(&env),
        ];
        vec![
            &env,
            Context::Contract(ContractContext {
                contract: usdc_id.clone(),
                fn_name: Symbol::new(&env, "transfer"),
                args,
            }),
        ]
    };

    // 4. Test A: Agent pays 0.01 USDC (100_000) -> SHOULD SUCCEED
    let payload_hash = env.crypto().sha256(&Bytes::from_slice(&env, b"x402_auth_payload"));
    let payload_bytes = payload_hash.to_array();
    let ed_sig = agent_sk.sign(&payload_bytes).to_bytes();
    let agent_sig = AccountSignature::AgentEd25519(BytesN::from_array(&env, &ed_sig));

    let res_ok = env.as_contract(&vault_id, || {
        <Pq402Guard as soroban_sdk::auth::CustomAccountInterface>::__check_auth(
            env.clone(),
            payload_hash.clone(),
            agent_sig.clone(),
            make_transfer_ctx(100_000),
        )
    });
    assert_eq!(res_ok, Ok(()));

    let (_, spent) = vault_client.get_status();
    assert_eq!(spent, 100_000);

    // 5. Test B: Agent tries to pay 0.10 USDC (1_000_000 > 500_000 limit) -> SHOULD FAIL
    let res_blocked = env.as_contract(&vault_id, || {
        <Pq402Guard as soroban_sdk::auth::CustomAccountInterface>::__check_auth(
            env.clone(),
            payload_hash.clone(),
            agent_sig,
            make_transfer_ctx(1_000_000),
        )
    });
    assert_eq!(res_blocked, Err(GuardError::PerCallLimitExceeded));

    // 6. Test C: Post-Quantum Owner ML-DSA-44 signature -> SHOULD SUCCEED
    let pq_sig_bytes: [u8; 2420] = pq_sk
        .try_sign(&payload_bytes, b"PQ402_GUARD_V1")
        .unwrap();
    let owner_sig = AccountSignature::OwnerMlDsa44(BytesN::from_array(&env, &pq_sig_bytes));

    let res_pq = env.as_contract(&vault_id, || {
        <Pq402Guard as soroban_sdk::auth::CustomAccountInterface>::__check_auth(
            env.clone(),
            payload_hash,
            owner_sig,
            make_transfer_ctx(1_000_000),
        )
    });
    assert_eq!(res_pq, Ok(()));

    // Sanity check raw host verification
    env.as_contract(&vault_id, || {
        env.crypto().ml_dsa_44_verify(
            &BytesN::from_array(&env, &owner_pk_bytes),
            &Bytes::from_slice(&env, &payload_bytes),
            &BytesN::from_array(&env, &pq_sig_bytes),
            &Bytes::from_slice(&env, b"PQ402_GUARD_V1"),
        );
    });
}
