#![no_std]

#[cfg(test)]
extern crate std;

mod crypto;
mod policy;
mod recovery;
pub mod types;

#[cfg(test)]
mod test;

use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contractimpl,
    crypto::Hash,
    Bytes, BytesN, Env, String, Vec,
};

use crate::crypto::{
    auth_domain_context, compute_key_id as compute_key_id_impl, recovery_domain_context,
    verify_witness,
};
use crate::policy::{
    check_and_record_session_spend, classify_contexts, validate_policy_and_signers,
};
use crate::recovery::{build_recovery_request, recovery_message_digest};
use crate::types::{
    AccountInitialized, AccountPolicy, AccountSummary, AegisError, AuthMode, DataKey,
    PolicyUpdated, QDayLocked, RecoveryCancelled, RecoveryExecuted, RecoveryRequest,
    SignatureWitness, SignerAdded, SignerConfig, SignerRemoved, SignerRole, SignerScheme,
    SpendingState, MAX_SIGNERS,
};

const INSTANCE_LIFETIME_THRESHOLD: u32 = 17_280; // ~1 day
const INSTANCE_BUMP_AMOUNT: u32 = 518_400; // ~30 days

fn bump_instance(env: &Env) {
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
}

fn load_policy(env: &Env) -> Result<AccountPolicy, AegisError> {
    env.storage()
        .instance()
        .get(&DataKey::Policy)
        .ok_or(AegisError::NotInitialized)
}

fn load_signers(env: &Env) -> Result<Vec<SignerConfig>, AegisError> {
    env.storage()
        .instance()
        .get(&DataKey::Signers)
        .ok_or(AegisError::NotInitialized)
}

fn load_spending(env: &Env) -> SpendingState {
    env.storage()
        .instance()
        .get(&DataKey::Spending)
        .unwrap_or(SpendingState {
            window_start: 0,
            spent_in_window: 0,
        })
}

fn load_recovery_nonce(env: &Env) -> u64 {
    env.storage()
        .instance()
        .get(&DataKey::RecoveryNonce)
        .unwrap_or(0)
}

/// **Aegis** — Post-Quantum Modular Smart Account for Stellar Protocol 30 ("Bell").
///
/// Implements Soroban `CustomAccountInterface` (`__check_auth`) powered by native
/// CAP-0087 ML-DSA-44 / ML-DSA-65 / ML-DSA-87 host verification, 32-byte hash-committed
/// public keys (98.8% on-chain storage reduction), FIPS 204 domain separation,
/// Hybrid/PurePQ/Q-Day-Lock security modes, context-aware rolling spending limits,
/// and timelocked post-quantum guardian recovery.
#[contract]
pub struct AegisAccount;

#[contractimpl]
impl AegisAccount {
    /// Initialize a new Aegis quantum-safe smart account.
    pub fn __constructor(
        env: Env,
        initial_signers: Vec<SignerConfig>,
        policy: AccountPolicy,
    ) -> Result<(), AegisError> {
        if initial_signers.is_empty() || initial_signers.len() > MAX_SIGNERS {
            return Err(AegisError::InvalidSigner);
        }

        // Reject duplicate key_ids in initial signer set
        let mut seen: Vec<BytesN<32>> = Vec::new(&env);
        for s in initial_signers.iter() {
            if seen.contains(&s.key_id) {
                return Err(AegisError::SignerAlreadyExists);
            }
            if policy.q_day_locked && s.active && !s.scheme.is_post_quantum() {
                return Err(AegisError::QuantumSafeRequired);
            }
            seen.push_back(s.key_id.clone());
        }

        validate_policy_and_signers(&policy, &initial_signers)?;

        let signer_count = initial_signers.len();
        let auth_mode = policy.auth_mode;
        let admin_threshold = policy.admin_threshold;

        env.storage().instance().set(&DataKey::Policy, &policy);
        env.storage()
            .instance()
            .set(&DataKey::Signers, &initial_signers);
        env.storage().instance().set(
            &DataKey::Spending,
            &SpendingState {
                window_start: 0,
                spent_in_window: 0,
            },
        );
        env.storage().instance().set(&DataKey::RecoveryNonce, &0u64);
        bump_instance(&env);

        AccountInitialized {
            signer_count,
            auth_mode,
            admin_threshold,
        }
        .publish(&env);

        Ok(())
    }

    /// Add a new hash-committed signer (requires Owner admin authorization).
    pub fn add_signer(env: Env, signer: SignerConfig) -> Result<(), AegisError> {
        env.current_contract_address().require_auth();
        bump_instance(&env);

        let policy = load_policy(&env)?;
        if policy.q_day_locked && !signer.scheme.is_post_quantum() {
            return Err(AegisError::QuantumSafeRequired);
        }
        if signer.weight == 0 {
            return Err(AegisError::InvalidSigner);
        }

        let mut signers = load_signers(&env)?;
        if signers.len() >= MAX_SIGNERS {
            return Err(AegisError::MaxSignersReached);
        }
        for existing in signers.iter() {
            if existing.key_id == signer.key_id {
                return Err(AegisError::SignerAlreadyExists);
            }
        }

        let key_id = signer.key_id.clone();
        let scheme = signer.scheme;
        let role = signer.role;
        let weight = signer.weight;

        signers.push_back(signer);
        validate_policy_and_signers(&policy, &signers)?;
        env.storage().instance().set(&DataKey::Signers, &signers);

        SignerAdded {
            key_id,
            scheme,
            role,
            weight,
        }
        .publish(&env);

        Ok(())
    }

    /// Remove a signer by its 32-byte key commitment (anti-lockout protected).
    pub fn remove_signer(env: Env, key_id: BytesN<32>) -> Result<(), AegisError> {
        env.current_contract_address().require_auth();
        bump_instance(&env);

        let policy = load_policy(&env)?;
        let signers = load_signers(&env)?;

        let mut updated: Vec<SignerConfig> = Vec::new(&env);
        let mut found = false;
        for s in signers.iter() {
            if s.key_id == key_id {
                found = true;
            } else {
                updated.push_back(s);
            }
        }
        if !found {
            return Err(AegisError::SignerNotFound);
        }

        validate_policy_and_signers(&policy, &updated)?;
        env.storage().instance().set(&DataKey::Signers, &updated);

        SignerRemoved { key_id }.publish(&env);
        Ok(())
    }

    /// Atomically replace an existing signer with a new signer (zero-downtime key rotation).
    pub fn rotate_signer(
        env: Env,
        old_key_id: BytesN<32>,
        new_signer: SignerConfig,
    ) -> Result<(), AegisError> {
        env.current_contract_address().require_auth();
        bump_instance(&env);

        let policy = load_policy(&env)?;
        if policy.q_day_locked && !new_signer.scheme.is_post_quantum() {
            return Err(AegisError::QuantumSafeRequired);
        }
        if new_signer.weight == 0 {
            return Err(AegisError::InvalidSigner);
        }

        let signers = load_signers(&env)?;
        let mut updated: Vec<SignerConfig> = Vec::new(&env);
        let mut found = false;
        for s in signers.iter() {
            if s.key_id == old_key_id {
                found = true;
            } else {
                if s.key_id == new_signer.key_id {
                    return Err(AegisError::SignerAlreadyExists);
                }
                updated.push_back(s);
            }
        }
        if !found {
            return Err(AegisError::SignerNotFound);
        }

        let new_key_id = new_signer.key_id.clone();
        let scheme = new_signer.scheme;
        let role = new_signer.role;
        let weight = new_signer.weight;

        updated.push_back(new_signer);
        validate_policy_and_signers(&policy, &updated)?;
        env.storage().instance().set(&DataKey::Signers, &updated);

        SignerRemoved { key_id: old_key_id }.publish(&env);
        SignerAdded {
            key_id: new_key_id,
            scheme,
            role,
            weight,
        }
        .publish(&env);
        Ok(())
    }

    /// Update account policy (spending caps, thresholds, auth mode, guardian settings).
    /// Cannot disable `q_day_locked` once locked.
    pub fn update_policy(env: Env, new_policy: AccountPolicy) -> Result<(), AegisError> {
        env.current_contract_address().require_auth();
        bump_instance(&env);

        let current = load_policy(&env)?;
        if current.q_day_locked && (!new_policy.q_day_locked || new_policy.auth_mode != AuthMode::PurePQ)
        {
            return Err(AegisError::QDayAlreadyLocked);
        }

        let signers = load_signers(&env)?;
        validate_policy_and_signers(&new_policy, &signers)?;

        let auth_mode = new_policy.auth_mode;
        let admin_threshold = new_policy.admin_threshold;
        let transfer_threshold = new_policy.transfer_threshold;
        let session_daily_limit = new_policy.session_daily_limit;

        env.storage().instance().set(&DataKey::Policy, &new_policy);

        PolicyUpdated {
            auth_mode,
            admin_threshold,
            transfer_threshold,
            session_daily_limit,
        }
        .publish(&env);
        Ok(())
    }

    /// **Q-Day Lock Switch:** Irreversibly locks this account into `PurePQ` mode and
    /// deactivates all classical (`Ed25519` / `Secp256r1`) signers.
    ///
    /// Fails safely with `CannotLockoutAccount` if remaining active ML-DSA Owners
    /// do not satisfy `admin_threshold`.
    pub fn activate_q_day_lock(env: Env) -> Result<(), AegisError> {
        env.current_contract_address().require_auth();
        bump_instance(&env);

        let mut policy = load_policy(&env)?;
        if policy.q_day_locked {
            return Err(AegisError::QDayAlreadyLocked);
        }

        let signers = load_signers(&env)?;
        let mut updated_signers: Vec<SignerConfig> = Vec::new(&env);
        let mut active_pq_owners: u32 = 0;

        for mut s in signers.iter() {
            if !s.scheme.is_post_quantum() {
                s.active = false;
            } else if s.active && s.role == SignerRole::Owner {
                active_pq_owners += 1;
            }
            updated_signers.push_back(s);
        }

        policy.auth_mode = AuthMode::PurePQ;
        policy.q_day_locked = true;

        validate_policy_and_signers(&policy, &updated_signers)?;

        env.storage().instance().set(&DataKey::Policy, &policy);
        env.storage()
            .instance()
            .set(&DataKey::Signers, &updated_signers);

        QDayLocked {
            active_pq_owners,
            timestamp: env.ledger().timestamp(),
        }
        .publish(&env);

        Ok(())
    }

    /// Quantum-safe self-upgrade of this account contract's WASM code.
    pub fn upgrade(env: Env, new_wasm_hash: BytesN<32>) -> Result<(), AegisError> {
        env.current_contract_address().require_auth();
        bump_instance(&env);
        env.deployer()
            .update_current_contract(soroban_sdk::ContractExecutable::Wasm(new_wasm_hash));
        Ok(())
    }

    /// Initiate timelocked post-quantum guardian recovery to install a new ML-DSA owner key.
    /// Verified directly via guardian ML-DSA signatures over `get_recovery_digest(...)`.
    pub fn initiate_recovery(
        env: Env,
        new_owner_key_id: BytesN<32>,
        new_owner_scheme: SignerScheme,
        new_owner_weight: u32,
        new_owner_label: String,
        guardian_witnesses: Vec<SignatureWitness>,
    ) -> Result<RecoveryRequest, AegisError> {
        bump_instance(&env);

        if env.storage().instance().has(&DataKey::PendingRecovery) {
            return Err(AegisError::RecoveryAlreadyPending);
        }

        let policy = load_policy(&env)?;
        let signers = load_signers(&env)?;
        let nonce = load_recovery_nonce(&env);

        let req = build_recovery_request(
            &env,
            &policy,
            &signers,
            nonce,
            new_owner_key_id,
            new_owner_scheme,
            new_owner_weight,
            new_owner_label,
            &guardian_witnesses,
        )?;

        let next_nonce = nonce
            .checked_add(1)
            .ok_or(AegisError::ArithmeticOverflow)?;
        env.storage()
            .instance()
            .set(&DataKey::PendingRecovery, &req);
        env.storage()
            .instance()
            .set(&DataKey::RecoveryNonce, &next_nonce);

        Ok(req)
    }

    /// Cancel an active pending recovery (requires Owner authorization via `__check_auth`).
    pub fn cancel_recovery(env: Env) -> Result<(), AegisError> {
        env.current_contract_address().require_auth();
        bump_instance(&env);

        let pending: RecoveryRequest = env
            .storage()
            .instance()
            .get(&DataKey::PendingRecovery)
            .ok_or(AegisError::NoPendingRecovery)?;

        env.storage().instance().remove(&DataKey::PendingRecovery);
        RecoveryCancelled {
            nonce: pending.nonce,
        }
        .publish(&env);
        Ok(())
    }

    /// Execute a pending recovery once its timelock has elapsed (permissionless).
    /// Adds or activates the recovered ML-DSA owner key and ensures it satisfies `admin_threshold`.
    pub fn execute_recovery(env: Env) -> Result<(), AegisError> {
        bump_instance(&env);

        let pending: RecoveryRequest = env
            .storage()
            .instance()
            .get(&DataKey::PendingRecovery)
            .ok_or(AegisError::NoPendingRecovery)?;

        if env.ledger().timestamp() < pending.executable_after {
            return Err(AegisError::RecoveryTimelockActive);
        }

        let mut policy = load_policy(&env)?;
        let signers = load_signers(&env)?;

        // Promote or insert the recovered PQ owner key, deactivating previous compromised owners
        let mut updated: Vec<SignerConfig> = Vec::new(&env);
        let mut exists = false;
        for mut s in signers.iter() {
            if s.key_id == pending.new_owner_key_id {
                s.scheme = pending.new_owner_scheme;
                s.role = SignerRole::Owner;
                s.weight = pending.new_owner_weight;
                s.label = pending.new_owner_label.clone();
                s.active = true;
                exists = true;
                updated.push_back(s);
            } else {
                // Deactivate old owners during recovery so compromised keys lose access
                if s.role == SignerRole::Owner {
                    s.active = false;
                }
                updated.push_back(s);
            }
        }

        if !exists {
            if updated.len() >= MAX_SIGNERS {
                return Err(AegisError::MaxSignersReached);
            }
            updated.push_back(SignerConfig {
                key_id: pending.new_owner_key_id.clone(),
                scheme: pending.new_owner_scheme,
                role: SignerRole::Owner,
                weight: pending.new_owner_weight,
                label: pending.new_owner_label.clone(),
                active: true,
            });
        }

        // Recovered accounts always enforce PurePQ so a single new ML-DSA owner can immediately operate
        policy.auth_mode = AuthMode::PurePQ;
        if pending.new_owner_weight < policy.admin_threshold {
            policy.admin_threshold = pending.new_owner_weight;
        }
        if policy.transfer_threshold > policy.admin_threshold {
            policy.transfer_threshold = policy.admin_threshold;
        }

        validate_policy_and_signers(&policy, &updated)?;

        env.storage().instance().set(&DataKey::Policy, &policy);
        env.storage().instance().set(&DataKey::Signers, &updated);
        env.storage().instance().remove(&DataKey::PendingRecovery);

        RecoveryExecuted {
            new_owner_key_id: pending.new_owner_key_id,
            new_owner_scheme: pending.new_owner_scheme,
            nonce: pending.nonce,
        }
        .publish(&env);

        Ok(())
    }

    // -------------------------------------------------------------------------
    // Read-only view functions
    // -------------------------------------------------------------------------

    pub fn compute_key_id(
        env: Env,
        scheme: SignerScheme,
        public_key: Bytes,
    ) -> Result<BytesN<32>, AegisError> {
        compute_key_id_impl(&env, scheme, &public_key)
    }

    pub fn get_policy(env: Env) -> Result<AccountPolicy, AegisError> {
        load_policy(&env)
    }

    pub fn list_signers(env: Env) -> Result<Vec<SignerConfig>, AegisError> {
        load_signers(&env)
    }

    pub fn get_signer(env: Env, key_id: BytesN<32>) -> Result<SignerConfig, AegisError> {
        let signers = load_signers(&env)?;
        for s in signers.iter() {
            if s.key_id == key_id {
                return Ok(s);
            }
        }
        Err(AegisError::SignerNotFound)
    }

    pub fn get_spending_state(env: Env) -> SpendingState {
        load_spending(&env)
    }

    pub fn get_pending_recovery(env: Env) -> Option<RecoveryRequest> {
        env.storage().instance().get(&DataKey::PendingRecovery)
    }

    pub fn get_recovery_nonce(env: Env) -> u64 {
        load_recovery_nonce(&env)
    }

    pub fn get_domain_context(env: Env) -> Bytes {
        auth_domain_context(&env)
    }

    pub fn get_recovery_context(env: Env) -> Bytes {
        recovery_domain_context(&env)
    }

    pub fn get_recovery_digest(
        env: Env,
        new_owner_key_id: BytesN<32>,
        new_owner_scheme: SignerScheme,
        new_owner_weight: u32,
    ) -> BytesN<32> {
        let nonce = load_recovery_nonce(&env);
        recovery_message_digest(
            &env,
            nonce,
            &new_owner_key_id,
            new_owner_scheme,
            new_owner_weight,
        )
        .into()
    }

    pub fn get_summary(env: Env) -> Result<AccountSummary, AegisError> {
        let mut pending_recovery: Vec<RecoveryRequest> = Vec::new(&env);
        if let Some(req) = env
            .storage()
            .instance()
            .get::<DataKey, RecoveryRequest>(&DataKey::PendingRecovery)
        {
            pending_recovery.push_back(req);
        }
        Ok(AccountSummary {
            account_address: env.current_contract_address(),
            policy: load_policy(&env)?,
            signers: load_signers(&env)?,
            spending: load_spending(&env),
            pending_recovery,
            recovery_nonce: load_recovery_nonce(&env),
            domain_context: auth_domain_context(&env),
        })
    }
}

#[contractimpl]
impl CustomAccountInterface for AegisAccount {
    type Signature = Vec<SignatureWitness>;
    type Error = AegisError;

    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signatures: Vec<SignatureWitness>,
        auth_contexts: Vec<Context>,
    ) -> Result<(), AegisError> {
        bump_instance(&env);

        if signatures.is_empty() {
            return Err(AegisError::NoSignaturesProvided);
        }

        let policy = load_policy(&env)?;
        let signers = load_signers(&env)?;
        let domain_ctx = auth_domain_context(&env);

        let mut seen: Vec<BytesN<32>> = Vec::new(&env);
        let mut owner_weight: u32 = 0;
        let mut session_weight: u32 = 0;
        let mut pq_verified: u32 = 0;
        let mut classical_verified: u32 = 0;

        for witness in signatures.iter() {
            if seen.contains(&witness.key_id) {
                return Err(AegisError::DuplicateSigner);
            }
            seen.push_back(witness.key_id.clone());

            let mut found: Option<SignerConfig> = None;
            for s in signers.iter() {
                if s.key_id == witness.key_id {
                    found = Some(s);
                    break;
                }
            }
            let signer = found.ok_or(AegisError::SignerNotFound)?;

            // Guardians can only authorize recovery flows, never direct account actions
            if signer.role == SignerRole::Guardian {
                return Err(AegisError::InsufficientAuthority);
            }

            // Enforce PurePQ / Q-Day Lock before running any classical verification
            if (policy.q_day_locked || policy.auth_mode == AuthMode::PurePQ)
                && !signer.scheme.is_post_quantum()
            {
                return Err(AegisError::QuantumSafeRequired);
            }

            // Cryptographic verification via Protocol 30 CAP-0087 host functions
            verify_witness(&env, &signer, &signature_payload, &witness, &domain_ctx)?;

            if signer.scheme.is_post_quantum() {
                pq_verified += 1;
            } else {
                classical_verified += 1;
            }

            match signer.role {
                SignerRole::Owner => {
                    owner_weight = owner_weight
                        .checked_add(signer.weight)
                        .ok_or(AegisError::ArithmeticOverflow)?;
                }
                SignerRole::Session => {
                    session_weight = session_weight
                        .checked_add(signer.weight)
                        .ok_or(AegisError::ArithmeticOverflow)?;
                }
                SignerRole::Guardian => return Err(AegisError::InsufficientAuthority),
            }
        }

        // Enforce authentication mode invariants
        match policy.auth_mode {
            AuthMode::PurePQ => {
                if pq_verified == 0 || classical_verified > 0 {
                    return Err(AegisError::QuantumSafeRequired);
                }
            }
            AuthMode::HybridRequired => {
                if pq_verified == 0 || classical_verified == 0 {
                    return Err(AegisError::HybridRequirementNotMet);
                }
            }
            AuthMode::Flexible => {}
        }

        // Context-aware threshold & rolling spending limit check
        let classification = classify_contexts(&env, &policy, &auth_contexts)?;

        // If Owner quorum alone satisfies admin_threshold, authorize any context without
        // consuming the session spending cap.
        if owner_weight >= policy.admin_threshold {
            return Ok(());
        }

        // Otherwise, only bounded SAC transfers may use the session fast-path
        if !classification.is_session_eligible_transfer {
            return Err(AegisError::InsufficientAuthority);
        }

        let combined_weight = owner_weight
            .checked_add(session_weight)
            .ok_or(AegisError::ArithmeticOverflow)?;
        if combined_weight < policy.transfer_threshold {
            return Err(AegisError::InsufficientWeight);
        }

        let mut spending = load_spending(&env);
        check_and_record_session_spend(
            &env,
            &policy,
            &mut spending,
            classification.total_transfer_amount,
        )?;
        env.storage().instance().set(&DataKey::Spending, &spending);

        Ok(())
    }
}
