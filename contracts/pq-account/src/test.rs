use crate::types::{
    AccountPolicy, AegisError, AuthMode, SignatureWitness, SignerConfig, SignerRole, SignerScheme,
};
use crate::{AegisAccount, AegisAccountClient};

use ed25519_dalek::{Signer as EdSigner, SigningKey as EdSigningKey};
use fips204::traits::{SerDes, Signer as PqSigner};
use fips204::{ml_dsa_44, ml_dsa_65, ml_dsa_87};
use p256::ecdsa::{signature::hazmat::PrehashSigner, Signature as P256Sig, SigningKey as P256Sk};
use soroban_sdk::{
    auth::{Context, ContractContext},
    testutils::{Address as _, Ledger},
    vec, Address, Bytes, BytesN, Env, IntoVal, String, Symbol, Vec,
};

struct TestKey {
    scheme: SignerScheme,
    pk: std::vec::Vec<u8>,
    key_id: BytesN<32>,
    sign_fn: std::boxed::Box<dyn Fn(&[u8], &[u8]) -> std::vec::Vec<u8>>,
}

impl TestKey {
    fn ml_dsa_44(env: &Env) -> Self {
        let (pk, sk) = ml_dsa_44::try_keygen().unwrap();
        let pk_bytes = pk.into_bytes().to_vec();
        let key_id = compute_test_key_id(env, SignerScheme::MlDsa44, &pk_bytes);
        Self {
            scheme: SignerScheme::MlDsa44,
            pk: pk_bytes,
            key_id,
            sign_fn: std::boxed::Box::new(move |msg, ctx| sk.try_sign(msg, ctx).unwrap().to_vec()),
        }
    }

    fn ml_dsa_65(env: &Env) -> Self {
        let (pk, sk) = ml_dsa_65::try_keygen().unwrap();
        let pk_bytes = pk.into_bytes().to_vec();
        let key_id = compute_test_key_id(env, SignerScheme::MlDsa65, &pk_bytes);
        Self {
            scheme: SignerScheme::MlDsa65,
            pk: pk_bytes,
            key_id,
            sign_fn: std::boxed::Box::new(move |msg, ctx| sk.try_sign(msg, ctx).unwrap().to_vec()),
        }
    }

    fn ml_dsa_87(env: &Env) -> Self {
        let (pk, sk) = ml_dsa_87::try_keygen().unwrap();
        let pk_bytes = pk.into_bytes().to_vec();
        let key_id = compute_test_key_id(env, SignerScheme::MlDsa87, &pk_bytes);
        Self {
            scheme: SignerScheme::MlDsa87,
            pk: pk_bytes,
            key_id,
            sign_fn: std::boxed::Box::new(move |msg, ctx| sk.try_sign(msg, ctx).unwrap().to_vec()),
        }
    }

    fn ed25519(env: &Env, seed: [u8; 32]) -> Self {
        let sk = EdSigningKey::from_bytes(&seed);
        let pk_bytes = sk.verifying_key().to_bytes().to_vec();
        let key_id = compute_test_key_id(env, SignerScheme::Ed25519, &pk_bytes);
        Self {
            scheme: SignerScheme::Ed25519,
            pk: pk_bytes,
            key_id,
            sign_fn: std::boxed::Box::new(move |msg, _ctx| sk.sign(msg).to_bytes().to_vec()),
        }
    }

    fn secp256r1(env: &Env, seed: [u8; 32]) -> Self {
        let sk = P256Sk::from_slice(&seed).unwrap();
        let pk_point = sk.verifying_key().to_encoded_point(false);
        let pk_bytes = pk_point.as_bytes().to_vec();
        assert_eq!(pk_bytes.len(), 65);
        let key_id = compute_test_key_id(env, SignerScheme::Secp256r1, &pk_bytes);
        Self {
            scheme: SignerScheme::Secp256r1,
            pk: pk_bytes,
            key_id,
            sign_fn: std::boxed::Box::new(move |msg, _ctx| {
                let sig: P256Sig = sk.sign_prehash(msg).unwrap();
                let normalized = sig.normalize_s().unwrap_or(sig);
                normalized.to_bytes().to_vec()
            }),
        }
    }

    fn config(&self, env: &Env, role: SignerRole, weight: u32, label: &str) -> SignerConfig {
        SignerConfig {
            key_id: self.key_id.clone(),
            scheme: self.scheme,
            role,
            weight,
            label: String::from_str(env, label),
            active: true,
        }
    }

    fn witness(&self, env: &Env, payload: &[u8; 32], ctx: &[u8]) -> SignatureWitness {
        let sig = (self.sign_fn)(payload, ctx);
        SignatureWitness {
            key_id: self.key_id.clone(),
            public_key: Bytes::from_slice(env, &self.pk),
            signature: Bytes::from_slice(env, &sig),
        }
    }
}

fn compute_test_key_id(env: &Env, scheme: SignerScheme, pk: &[u8]) -> BytesN<32> {
    let mut preimage = Bytes::from_slice(env, &[scheme.tag()]);
    preimage.append(&Bytes::from_slice(env, pk));
    env.crypto().sha256(&preimage).into()
}

fn read_bytes(b: &Bytes) -> std::vec::Vec<u8> {
    let mut out = std::vec![0u8; b.len() as usize];
    b.copy_into_slice(&mut out);
    out
}

fn default_policy(env: &Env, auth_mode: AuthMode) -> AccountPolicy {
    AccountPolicy {
        admin_threshold: 2,
        transfer_threshold: 1,
        auth_mode,
        q_day_locked: false,
        session_tx_limit: 500_0000000,    // 500 XLM
        session_daily_limit: 1000_0000000, // 1,000 XLM
        allowed_tokens: Vec::new(env),
        guardian_threshold: 2,
        recovery_delay_secs: 3600,
    }
}

fn transfer_context(env: &Env, token: &Address, from: &Address, amount: i128) -> Vec<Context> {
    let to = Address::generate(env);
    vec![
        env,
        Context::Contract(ContractContext {
            contract: token.clone(),
            fn_name: Symbol::new(env, "transfer"),
            args: vec![
                env,
                from.into_val(env),
                to.into_val(env),
                amount.into_val(env),
            ],
        }),
    ]
}

fn admin_context(env: &Env, account: &Address) -> Vec<Context> {
    vec![
        env,
        Context::Contract(ContractContext {
            contract: account.clone(),
            fn_name: Symbol::new(env, "activate_q_day_lock"),
            args: vec![env],
        }),
    ]
}

#[test]
fn test_all_three_mldsa_levels_in_check_auth() {
    let env = Env::default();
    let k44 = TestKey::ml_dsa_44(&env);
    let k65 = TestKey::ml_dsa_65(&env);
    let k87 = TestKey::ml_dsa_87(&env);

    let signers = vec![
        &env,
        k44.config(&env, SignerRole::Owner, 1, "mldsa-44"),
        k65.config(&env, SignerRole::Owner, 1, "mldsa-65"),
        k87.config(&env, SignerRole::Owner, 1, "mldsa-87"),
    ];
    let mut policy = default_policy(&env, AuthMode::PurePQ);
    policy.admin_threshold = 1;

    let account = env.register(AegisAccount, (signers, policy));
    let client = AegisAccountClient::new(&env, &account);
    let ctx_bytes = read_bytes(&client.get_domain_context());
    let token = Address::generate(&env);
    let payload = [0xAAu8; 32];
    let payload_bn = BytesN::from_array(&env, &payload);
    let auth_ctx = transfer_context(&env, &token, &account, 10_0000000);

    for key in [&k44, &k65, &k87] {
        let witnesses = vec![&env, key.witness(&env, &payload, &ctx_bytes)];
        assert_eq!(
            env.try_invoke_contract_check_auth::<AegisError>(
                &account,
                &payload_bn,
                witnesses.into_val(&env),
                &auth_ctx,
            ),
            Ok(())
        );
    }
}

#[test]
fn test_hybrid_mode_and_q_day_lock() {
    let env = Env::default();
    let pq_owner = TestKey::ml_dsa_65(&env);
    let ed_owner = TestKey::ed25519(&env, [7u8; 32]);
    let p256_owner = TestKey::secp256r1(&env, [9u8; 32]);

    let signers = vec![
        &env,
        pq_owner.config(&env, SignerRole::Owner, 2, "cold-pq-65"),
        ed_owner.config(&env, SignerRole::Owner, 1, "ed25519-key"),
        p256_owner.config(&env, SignerRole::Owner, 1, "passkey-p256"),
    ];
    let mut policy = default_policy(&env, AuthMode::HybridRequired);
    policy.admin_threshold = 2;

    let account = env.register(AegisAccount, (signers, policy));
    let client = AegisAccountClient::new(&env, &account);
    let ctx_bytes = read_bytes(&client.get_domain_context());
    let payload = [0x33u8; 32];
    let payload_bn = BytesN::from_array(&env, &payload);
    let ctx = admin_context(&env, &account);

    // 1. ML-DSA alone must fail HybridRequired
    let only_pq = vec![&env, pq_owner.witness(&env, &payload, &ctx_bytes)];
    assert_eq!(
        env.try_invoke_contract_check_auth::<AegisError>(
            &account,
            &payload_bn,
            only_pq.into_val(&env),
            &ctx,
        ),
        Err(Ok(AegisError::HybridRequirementNotMet))
    );

    // 2. Classical Ed25519 + secp256r1 without ML-DSA must fail HybridRequired
    let only_classical = vec![
        &env,
        ed_owner.witness(&env, &payload, &ctx_bytes),
        p256_owner.witness(&env, &payload, &ctx_bytes),
    ];
    assert_eq!(
        env.try_invoke_contract_check_auth::<AegisError>(
            &account,
            &payload_bn,
            only_classical.into_val(&env),
            &ctx,
        ),
        Err(Ok(AegisError::HybridRequirementNotMet))
    );

    // 3. Hybrid ML-DSA-65 + Ed25519 succeeds
    let hybrid_ed = vec![
        &env,
        pq_owner.witness(&env, &payload, &ctx_bytes),
        ed_owner.witness(&env, &payload, &ctx_bytes),
    ];
    assert_eq!(
        env.try_invoke_contract_check_auth::<AegisError>(
            &account,
            &payload_bn,
            hybrid_ed.into_val(&env),
            &ctx,
        ),
        Ok(())
    );

    // 4. Hybrid ML-DSA-65 + Passkey secp256r1 succeeds
    let hybrid_p256 = vec![
        &env,
        pq_owner.witness(&env, &payload, &ctx_bytes),
        p256_owner.witness(&env, &payload, &ctx_bytes),
    ];
    assert_eq!(
        env.try_invoke_contract_check_auth::<AegisError>(
            &account,
            &payload_bn,
            hybrid_p256.into_val(&env),
            &ctx,
        ),
        Ok(())
    );

    // 5. Activate Q-Day Lock -> disables all classical keys permanently
    env.mock_all_auths();
    client.activate_q_day_lock();
    let updated_policy = client.get_policy();
    assert!(updated_policy.q_day_locked);
    assert_eq!(updated_policy.auth_mode, AuthMode::PurePQ);

    // 6. Now classical signer is rejected with QuantumSafeRequired, while pure ML-DSA-65 passes!
    let mixed_after_lock = vec![
        &env,
        pq_owner.witness(&env, &payload, &ctx_bytes),
        ed_owner.witness(&env, &payload, &ctx_bytes),
    ];
    assert_eq!(
        env.try_invoke_contract_check_auth::<AegisError>(
            &account,
            &payload_bn,
            mixed_after_lock.into_val(&env),
            &ctx,
        ),
        Err(Ok(AegisError::QuantumSafeRequired))
    );

    let pure_pq_after_lock = vec![&env, pq_owner.witness(&env, &payload, &ctx_bytes)];
    assert_eq!(
        env.try_invoke_contract_check_auth::<AegisError>(
            &account,
            &payload_bn,
            pure_pq_after_lock.into_val(&env),
            &ctx,
        ),
        Ok(())
    );

    // 7. Attempting to unlock Q-Day via update_policy fails
    let mut bad_policy = updated_policy.clone();
    bad_policy.q_day_locked = false;
    bad_policy.auth_mode = AuthMode::HybridRequired;
    assert_eq!(
        client.try_update_policy(&bad_policy),
        Err(Ok(AegisError::QDayAlreadyLocked))
    );
}

#[test]
fn test_session_spending_limits_and_rolling_window() {
    let env = Env::default();
    env.ledger().set_timestamp(1_700_000_000);

    let owner = TestKey::ml_dsa_87(&env);
    let session = TestKey::ml_dsa_44(&env);

    let signers = vec![
        &env,
        owner.config(&env, SignerRole::Owner, 2, "cold-87"),
        session.config(&env, SignerRole::Session, 1, "daily-44"),
    ];
    let policy = default_policy(&env, AuthMode::PurePQ); // tx limit 500, daily 1000
    let account = env.register(AegisAccount, (signers, policy));
    let client = AegisAccountClient::new(&env, &account);
    let ctx_bytes = read_bytes(&client.get_domain_context());
    let token = Address::generate(&env);
    let payload = [0x55u8; 32];
    let payload_bn = BytesN::from_array(&env, &payload);
    let session_wit = vec![&env, session.witness(&env, &payload, &ctx_bytes)];

    // 1. Session signer CANNOT perform admin actions
    assert_eq!(
        env.try_invoke_contract_check_auth::<AegisError>(
            &account,
            &payload_bn,
            session_wit.clone().into_val(&env),
            &admin_context(&env, &account),
        ),
        Err(Ok(AegisError::InsufficientAuthority))
    );

    // 2. Transfer of 400 XLM succeeds (spent: 400 / 1000)
    assert_eq!(
        env.try_invoke_contract_check_auth::<AegisError>(
            &account,
            &payload_bn,
            session_wit.clone().into_val(&env),
            &transfer_context(&env, &token, &account, 400_0000000),
        ),
        Ok(())
    );
    assert_eq!(client.get_spending_state().spent_in_window, 400_0000000);

    // 3. Single transfer of 600 XLM exceeds per-tx cap (500 XLM) -> rejected
    assert_eq!(
        env.try_invoke_contract_check_auth::<AegisError>(
            &account,
            &payload_bn,
            session_wit.clone().into_val(&env),
            &transfer_context(&env, &token, &account, 600_0000000),
        ),
        Err(Ok(AegisError::SpendingLimitExceeded))
    );

    // 4. Two more 350 XLM transfers: first succeeds (spent: 750), second exceeds 1000 daily cap
    assert_eq!(
        env.try_invoke_contract_check_auth::<AegisError>(
            &account,
            &payload_bn,
            session_wit.clone().into_val(&env),
            &transfer_context(&env, &token, &account, 350_0000000),
        ),
        Ok(())
    );
    assert_eq!(
        env.try_invoke_contract_check_auth::<AegisError>(
            &account,
            &payload_bn,
            session_wit.clone().into_val(&env),
            &transfer_context(&env, &token, &account, 350_0000000),
        ),
        Err(Ok(AegisError::SpendingLimitExceeded))
    );

    // 5. Cold ML-DSA-87 Owner bypasses session cap for large 50,000 XLM transfer
    let owner_wit = vec![&env, owner.witness(&env, &payload, &ctx_bytes)];
    assert_eq!(
        env.try_invoke_contract_check_auth::<AegisError>(
            &account,
            &payload_bn,
            owner_wit.into_val(&env),
            &transfer_context(&env, &token, &account, 50_000_0000000),
        ),
        Ok(())
    );

    // 6. After 24 hours, rolling window resets and session key can transfer again
    env.ledger().set_timestamp(1_700_000_000 + 86_401);
    assert_eq!(
        env.try_invoke_contract_check_auth::<AegisError>(
            &account,
            &payload_bn,
            session_wit.into_val(&env),
            &transfer_context(&env, &token, &account, 500_0000000),
        ),
        Ok(())
    );
    assert_eq!(client.get_spending_state().spent_in_window, 500_0000000);
}

#[test]
fn test_adversarial_duplicate_signer_and_pk_mismatch() {
    let env = Env::default();
    let owner1 = TestKey::ml_dsa_65(&env);
    let owner2 = TestKey::ml_dsa_65(&env);
    let rogue = TestKey::ml_dsa_65(&env);

    let signers = vec![
        &env,
        owner1.config(&env, SignerRole::Owner, 1, "owner-1"),
        owner2.config(&env, SignerRole::Owner, 1, "owner-2"),
    ];
    let mut policy = default_policy(&env, AuthMode::PurePQ);
    policy.admin_threshold = 2; // requires 2 distinct owners

    let account = env.register(AegisAccount, (signers, policy));
    let client = AegisAccountClient::new(&env, &account);
    let ctx_bytes = read_bytes(&client.get_domain_context());
    let payload = [0x99u8; 32];
    let payload_bn = BytesN::from_array(&env, &payload);
    let ctx = admin_context(&env, &account);

    // Replay same owner twice to try reaching weight 2 -> DuplicateSigner!
    let w1 = owner1.witness(&env, &payload, &ctx_bytes);
    let dup = vec![&env, w1.clone(), w1];
    assert_eq!(
        env.try_invoke_contract_check_auth::<AegisError>(
            &account,
            &payload_bn,
            dup.into_val(&env),
            &ctx,
        ),
        Err(Ok(AegisError::DuplicateSigner))
    );

    // Substitute rogue public key under owner1's key_id -> InvalidPublicKey!
    let mut spoofed = rogue.witness(&env, &payload, &ctx_bytes);
    spoofed.key_id = owner1.key_id.clone();
    let spoof_vec = vec![&env, spoofed, owner2.witness(&env, &payload, &ctx_bytes)];
    assert_eq!(
        env.try_invoke_contract_check_auth::<AegisError>(
            &account,
            &payload_bn,
            spoof_vec.into_val(&env),
            &ctx,
        ),
        Err(Ok(AegisError::InvalidPublicKey))
    );

    // Genuine 2-of-2 ML-DSA-65 multisig succeeds!
    let valid = vec![
        &env,
        owner1.witness(&env, &payload, &ctx_bytes),
        owner2.witness(&env, &payload, &ctx_bytes),
    ];
    assert_eq!(
        env.try_invoke_contract_check_auth::<AegisError>(
            &account,
            &payload_bn,
            valid.into_val(&env),
            &ctx,
        ),
        Ok(())
    );
}

#[test]
fn test_timelocked_pq_guardian_recovery_and_cancel() {
    let env = Env::default();
    env.ledger().set_timestamp(1_800_000_000);

    let old_owner = TestKey::ml_dsa_65(&env);
    let guardian1 = TestKey::ml_dsa_65(&env);
    let guardian2 = TestKey::ml_dsa_87(&env);
    let new_owner = TestKey::ml_dsa_87(&env);

    let signers = vec![
        &env,
        old_owner.config(&env, SignerRole::Owner, 2, "old-owner"),
        guardian1.config(&env, SignerRole::Guardian, 1, "guardian-1"),
        guardian2.config(&env, SignerRole::Guardian, 1, "guardian-2"),
    ];
    let policy = default_policy(&env, AuthMode::PurePQ); // guardian_threshold=2, delay=3600s
    let account = env.register(AegisAccount, (signers, policy));
    let client = AegisAccountClient::new(&env, &account);

    // 1. Guardian cannot directly sign __check_auth
    let auth_ctx_bytes = read_bytes(&client.get_domain_context());
    let payload = [0x12u8; 32];
    let payload_bn = BytesN::from_array(&env, &payload);
    let g_auth = vec![&env, guardian1.witness(&env, &payload, &auth_ctx_bytes)];
    assert_eq!(
        env.try_invoke_contract_check_auth::<AegisError>(
            &account,
            &payload_bn,
            g_auth.into_val(&env),
            &admin_context(&env, &account),
        ),
        Err(Ok(AegisError::InsufficientAuthority))
    );

    // 2. Initiate recovery with 2 ML-DSA guardians
    let rec_ctx = read_bytes(&client.get_recovery_context());
    let digest_bn = client.get_recovery_digest(&new_owner.key_id, &SignerScheme::MlDsa87, &2);
    let digest = digest_bn.to_array();
    let g_wits = vec![
        &env,
        guardian1.witness(&env, &digest, &rec_ctx),
        guardian2.witness(&env, &digest, &rec_ctx),
    ];

    let req = client.initiate_recovery(
        &new_owner.key_id,
        &SignerScheme::MlDsa87,
        &2,
        &String::from_str(&env, "recovered-owner-87"),
        &g_wits,
    );
    assert_eq!(req.executable_after, 1_800_003_600);

    // 3. Cannot execute before timelock elapses
    assert_eq!(
        client.try_execute_recovery(),
        Err(Ok(AegisError::RecoveryTimelockActive))
    );

    // 4. Owner cancels recovery
    env.mock_all_auths();
    client.cancel_recovery();
    assert!(client.get_pending_recovery().is_none());

    // 5. Re-initiate with updated nonce (old signatures cannot replay!)
    assert_eq!(client.get_recovery_nonce(), 1);
    let digest2_bn = client.get_recovery_digest(&new_owner.key_id, &SignerScheme::MlDsa87, &2);
    let digest2 = digest2_bn.to_array();
    let g_wits2 = vec![
        &env,
        guardian1.witness(&env, &digest2, &rec_ctx),
        guardian2.witness(&env, &digest2, &rec_ctx),
    ];
    client.initiate_recovery(
        &new_owner.key_id,
        &SignerScheme::MlDsa87,
        &2,
        &String::from_str(&env, "recovered-owner-87"),
        &g_wits2,
    );

    // 6. Advance time past timelock and execute recovery
    env.ledger().set_timestamp(1_800_003_601);
    client.execute_recovery();
    assert!(client.get_pending_recovery().is_none());

    // 7. Old owner is now deactivated; new ML-DSA-87 owner has full control!
    assert!(!client.get_signer(&old_owner.key_id).active);
    assert!(client.get_signer(&new_owner.key_id).active);

    let new_owner_wit = vec![&env, new_owner.witness(&env, &payload, &auth_ctx_bytes)];
    assert_eq!(
        env.try_invoke_contract_check_auth::<AegisError>(
            &account,
            &payload_bn,
            new_owner_wit.into_val(&env),
            &admin_context(&env, &account),
        ),
        Ok(())
    );
}

#[test]
fn test_anti_lockout_and_key_rotation() {
    let env = Env::default();
    let owner1 = TestKey::ml_dsa_65(&env);
    let owner2 = TestKey::ml_dsa_87(&env);

    let signers = vec![&env, owner1.config(&env, SignerRole::Owner, 2, "owner-65")];
    let policy = default_policy(&env, AuthMode::PurePQ);
    let account = env.register(AegisAccount, (signers, policy));
    let client = AegisAccountClient::new(&env, &account);

    env.mock_all_auths();

    // Removing the only active owner is rejected
    assert_eq!(
        client.try_remove_signer(&owner1.key_id),
        Err(Ok(AegisError::CannotLockoutAccount))
    );

    // Atomic rotation from ML-DSA-65 -> ML-DSA-87 succeeds seamlessly
    client.rotate_signer(
        &owner1.key_id,
        &owner2.config(&env, SignerRole::Owner, 2, "owner-87"),
    );
    assert!(client.try_get_signer(&owner1.key_id).is_err());
    assert_eq!(client.get_signer(&owner2.key_id).scheme, SignerScheme::MlDsa87);
}
