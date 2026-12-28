use soroban_sdk::{crypto::Hash, Bytes, BytesN, Env, String, Vec};

use crate::crypto::{recovery_domain_context, verify_witness};
use crate::types::{
    AccountPolicy, AegisError, RecoveryInitiated, RecoveryRequest, SignatureWitness, SignerConfig,
    SignerRole, SignerScheme,
};

/// Compute the deterministic 32-byte digest that guardians must sign to initiate recovery:
/// `sha256("aegis:recovery:v1" || contract_id || nonce_be || new_owner_key_id || scheme_tag || weight_be)`.
pub fn recovery_message_digest(
    env: &Env,
    nonce: u64,
    new_owner_key_id: &BytesN<32>,
    new_owner_scheme: SignerScheme,
    new_owner_weight: u32,
) -> Hash<32> {
    let mut preimage = recovery_domain_context(env);
    preimage.append(&Bytes::from_slice(env, &nonce.to_be_bytes()));
    preimage.append(&Bytes::from_array(env, &new_owner_key_id.to_array()));
    preimage.append(&Bytes::from_slice(env, &[new_owner_scheme.tag()]));
    preimage.append(&Bytes::from_slice(env, &new_owner_weight.to_be_bytes()));
    env.crypto().sha256(&preimage)
}

/// Verify post-quantum guardian quorum and create a timelocked recovery request.
pub fn build_recovery_request(
    env: &Env,
    policy: &AccountPolicy,
    signers: &Vec<SignerConfig>,
    nonce: u64,
    new_owner_key_id: BytesN<32>,
    new_owner_scheme: SignerScheme,
    new_owner_weight: u32,
    new_owner_label: String,
    guardian_witnesses: &Vec<SignatureWitness>,
) -> Result<RecoveryRequest, AegisError> {
    if policy.guardian_threshold == 0 {
        return Err(AegisError::InvalidGuardianQuorum);
    }
    if !new_owner_scheme.is_post_quantum() {
        return Err(AegisError::RecoveryRequiresPQKey);
    }
    if new_owner_weight == 0 {
        return Err(AegisError::InvalidSigner);
    }
    if guardian_witnesses.is_empty() {
        return Err(AegisError::NoSignaturesProvided);
    }

    let digest = recovery_message_digest(
        env,
        nonce,
        &new_owner_key_id,
        new_owner_scheme,
        new_owner_weight,
    );
    let ctx = recovery_domain_context(env);

    let mut seen: Vec<BytesN<32>> = Vec::new(env);
    let mut guardian_weight: u32 = 0;

    for witness in guardian_witnesses.iter() {
        if seen.contains(&witness.key_id) {
            return Err(AegisError::DuplicateSigner);
        }
        seen.push_back(witness.key_id.clone());

        let mut matched: Option<SignerConfig> = None;
        for s in signers.iter() {
            if s.key_id == witness.key_id {
                matched = Some(s);
                break;
            }
        }

        let signer = matched.ok_or(AegisError::SignerNotFound)?;
        if signer.role != SignerRole::Guardian {
            return Err(AegisError::InsufficientAuthority);
        }
        if !signer.scheme.is_post_quantum() {
            return Err(AegisError::QuantumSafeRequired);
        }

        verify_witness(env, &signer, &digest, &witness, &ctx)?;
        guardian_weight = guardian_weight
            .checked_add(signer.weight)
            .ok_or(AegisError::ArithmeticOverflow)?;
    }

    if guardian_weight < policy.guardian_threshold {
        return Err(AegisError::InvalidGuardianQuorum);
    }

    let now = env.ledger().timestamp();
    let executable_after = now
        .checked_add(policy.recovery_delay_secs)
        .ok_or(AegisError::ArithmeticOverflow)?;

    let req = RecoveryRequest {
        new_owner_key_id: new_owner_key_id.clone(),
        new_owner_scheme,
        new_owner_weight,
        new_owner_label,
        initiated_at: now,
        executable_after,
        nonce,
    };

    RecoveryInitiated {
        new_owner_key_id,
        new_owner_scheme,
        executable_after,
        nonce,
    }
    .publish(env);

    Ok(req)
}
