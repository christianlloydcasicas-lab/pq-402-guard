#![no_std]

use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contracterror, contractimpl, contracttype,
    crypto::Hash,
    Address, Bytes, BytesN, Env, Symbol, TryIntoVal, Vec,
};

const DAY_IN_SECONDS: u64 = 86_400;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum GuardError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    VaultPaused = 3,
    UnsupportedOperation = 4,
    WrongTokenAsset = 5,
    PerCallLimitExceeded = 6,
    DailyLimitExceeded = 7,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AccountSignature {
    AgentEd25519(BytesN<64>),
    OwnerMlDsa44(BytesN<2420>),
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Policy {
    pub allowed_token: Address,
    pub per_call_limit: i128,
    pub daily_limit: i128,
    pub paused: bool,
}

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    OwnerMlDsaPk,
    AgentEdPk,
    Policy,
    DailySpent,
    WindowStart,
}

#[contract]
pub struct Pq402Guard;

#[contractimpl]
impl Pq402Guard {
    pub fn __constructor(
        env: Env,
        owner_ml_dsa_pk: BytesN<1312>,
        agent_ed_pk: BytesN<32>,
        allowed_token: Address,
        per_call_limit: i128,
        daily_limit: i128,
    ) -> Result<(), GuardError> {
        let policy = Policy {
            allowed_token,
            per_call_limit,
            daily_limit,
            paused: false,
        };

        env.storage().instance().set(&DataKey::OwnerMlDsaPk, &owner_ml_dsa_pk);
        env.storage().instance().set(&DataKey::AgentEdPk, &agent_ed_pk);
        env.storage().instance().set(&DataKey::Policy, &policy);
        env.storage().instance().set(&DataKey::DailySpent, &0_i128);
        env.storage()
            .instance()
            .set(&DataKey::WindowStart, &env.ledger().timestamp());

        Ok(())
    }

    pub fn update_policy(
        env: Env,
        new_agent_ed_pk: BytesN<32>,
        per_call_limit: i128,
        daily_limit: i128,
        paused: bool,
    ) -> Result<(), GuardError> {
        env.current_contract_address().require_auth();

        let mut policy: Policy = env
            .storage()
            .instance()
            .get(&DataKey::Policy)
            .ok_or(GuardError::NotInitialized)?;

        policy.per_call_limit = per_call_limit;
        policy.daily_limit = daily_limit;
        policy.paused = paused;

        env.storage().instance().set(&DataKey::AgentEdPk, &new_agent_ed_pk);
        env.storage().instance().set(&DataKey::Policy, &policy);
        Ok(())
    }

    pub fn get_status(env: Env) -> Result<(Policy, i128), GuardError> {
        let policy: Policy = env
            .storage()
            .instance()
            .get(&DataKey::Policy)
            .ok_or(GuardError::NotInitialized)?;

        let now = env.ledger().timestamp();
        let window_start: u64 = env.storage().instance().get(&DataKey::WindowStart).unwrap_or(0);
        let spent: i128 = if now >= window_start.saturating_add(DAY_IN_SECONDS) {
            0
        } else {
            env.storage().instance().get(&DataKey::DailySpent).unwrap_or(0)
        };

        Ok((policy, spent))
    }
}

#[contractimpl]
impl CustomAccountInterface for Pq402Guard {
    type Signature = AccountSignature;
    type Error = GuardError;

    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signature: AccountSignature,
        auth_contexts: Vec<Context>,
    ) -> Result<(), GuardError> {
        let policy: Policy = env
            .storage()
            .instance()
            .get(&DataKey::Policy)
            .ok_or(GuardError::NotInitialized)?;

        let payload_bytes: Bytes = signature_payload.into();

        match signature {
            AccountSignature::OwnerMlDsa44(sig_bytes) => {
                let owner_pk: BytesN<1312> = env
                    .storage()
                    .instance()
                    .get(&DataKey::OwnerMlDsaPk)
                    .ok_or(GuardError::NotInitialized)?;

                let context = Bytes::from_slice(&env, b"PQ402_GUARD_V1");
                env.crypto()
                    .ml_dsa_44_verify(&owner_pk, &payload_bytes, &sig_bytes, &context);

                Ok(())
            }

            AccountSignature::AgentEd25519(ed_sig) => {
                if policy.paused {
                    return Err(GuardError::VaultPaused);
                }

                let agent_pk: BytesN<32> = env
                    .storage()
                    .instance()
                    .get(&DataKey::AgentEdPk)
                    .ok_or(GuardError::NotInitialized)?;

                env.crypto()
                    .ed25519_verify(&agent_pk, &payload_bytes, &ed_sig);

                let transfer_fn = Symbol::new(&env, "transfer");
                let mut batch_spend: i128 = 0;

                for ctx in auth_contexts.iter() {
                    let contract_ctx = match ctx {
                        Context::Contract(c) => c,
                        _ => return Err(GuardError::UnsupportedOperation),
                    };

                    if contract_ctx.contract != policy.allowed_token {
                        return Err(GuardError::WrongTokenAsset);
                    }

                    if contract_ctx.fn_name != transfer_fn {
                        return Err(GuardError::UnsupportedOperation);
                    }

                    let amount_val = contract_ctx
                        .args
                        .get(2)
                        .ok_or(GuardError::UnsupportedOperation)?;
                    let amount: i128 = amount_val
                        .try_into_val(&env)
                        .map_err(|_| GuardError::UnsupportedOperation)?;

                    if amount <= 0 || amount > policy.per_call_limit {
                        return Err(GuardError::PerCallLimitExceeded);
                    }

                    batch_spend = batch_spend
                        .checked_add(amount)
                        .ok_or(GuardError::DailyLimitExceeded)?;
                }

                let now = env.ledger().timestamp();
                let mut window_start: u64 =
                    env.storage().instance().get(&DataKey::WindowStart).unwrap_or(0);
                let mut daily_spent: i128 =
                    env.storage().instance().get(&DataKey::DailySpent).unwrap_or(0);

                if now >= window_start.saturating_add(DAY_IN_SECONDS) {
                    window_start = now;
                    daily_spent = 0;
                }

                let updated_spent = daily_spent
                    .checked_add(batch_spend)
                    .ok_or(GuardError::DailyLimitExceeded)?;

                if updated_spent > policy.daily_limit {
                    return Err(GuardError::DailyLimitExceeded);
                }

                env.storage().instance().set(&DataKey::WindowStart, &window_start);
                env.storage().instance().set(&DataKey::DailySpent, &updated_spent);

                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod test;
