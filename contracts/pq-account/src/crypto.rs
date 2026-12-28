use soroban_sdk::{crypto::Hash, Bytes, BytesN, Env};

use crate::types::{
    AegisError, SignatureWitness, SignerConfig, SignerScheme, ED25519_PK_LEN, ED25519_SIG_LEN,
    ML_DSA_44_PK_LEN, ML_DSA_44_SIG_LEN, ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN, ML_DSA_87_PK_LEN,
    ML_DSA_87_SIG_LEN, SECP256R1_PK_LEN, SECP256R1_SIG_LEN,
};

fn bytes_to_fixed<const N: usize>(
    env: &Env,
    data: &Bytes,
    err: AegisError,
) -> Result<BytesN<N>, AegisError> {
    if data.len() as usize != N {
        return Err(err);
    }
    let mut buf = [0u8; N];
    data.copy_into_slice(&mut buf);
    Ok(BytesN::from_array(env, &buf))
}

/// Compute canonical 32-byte key commitment: `sha256(scheme_tag || raw_public_key)`.
///
/// Storing 32-byte commitments instead of 1,312–2,592 byte ML-DSA public keys reduces
/// on-chain Soroban instance storage by up to 98.8% per signer while preserving 128-bit
/// post-quantum collision/preimage resistance.
pub fn compute_key_id(
    env: &Env,
    scheme: SignerScheme,
    public_key: &Bytes,
) -> Result<BytesN<32>, AegisError> {
    if public_key.len() != scheme.expected_pk_len() {
        return Err(AegisError::InvalidPublicKey);
    }
    let mut preimage = Bytes::from_slice(env, &[scheme.tag()]);
    preimage.append(public_key);
    Ok(env.crypto().sha256(&preimage).into())
}

/// Build deterministic FIPS 204 domain separation context bound to this contract address:
/// `aegis:v1:<C-address>` (65 ASCII bytes, strictly <= 255 bytes per FIPS 204).
pub fn auth_domain_context(env: &Env) -> Bytes {
    let addr_str = env.current_contract_address().to_string();
    let len = addr_str.len() as usize;
    let mut addr_buf = [0u8; 64];
    // Soroban C... strkey addresses are always 56 ASCII bytes.
    let copy_len = if len <= addr_buf.len() {
        len
    } else {
        addr_buf.len()
    };
    addr_str.copy_into_slice(&mut addr_buf[..copy_len]);

    let mut ctx = Bytes::from_slice(env, b"aegis:v1:");
    ctx.append(&Bytes::from_slice(env, &addr_buf[..copy_len]));
    ctx
}

/// Domain separation context dedicated exclusively to guardian recovery messages.
pub fn recovery_domain_context(env: &Env) -> Bytes {
    let addr_str = env.current_contract_address().to_string();
    let len = addr_str.len() as usize;
    let mut addr_buf = [0u8; 64];
    let copy_len = if len <= addr_buf.len() {
        len
    } else {
        addr_buf.len()
    };
    addr_str.copy_into_slice(&mut addr_buf[..copy_len]);

    let mut ctx = Bytes::from_slice(env, b"aegis:recovery:v1:");
    ctx.append(&Bytes::from_slice(env, &addr_buf[..copy_len]));
    ctx
}

/// Verify a single witness against its registered hash-committed signer using native
/// Protocol 30 (CAP-0087) ML-DSA or classical Soroban host functions.
pub fn verify_witness(
    env: &Env,
    signer: &SignerConfig,
    payload: &Hash<32>,
    witness: &SignatureWitness,
    context: &Bytes,
) -> Result<(), AegisError> {
    if !signer.active {
        return Err(AegisError::SignerInactive);
    }

    let computed_id = compute_key_id(env, signer.scheme, &witness.public_key)?;
    if computed_id != signer.key_id {
        return Err(AegisError::InvalidPublicKey);
    }

    let msg_bytes = Bytes::from_array(env, &payload.to_array());

    match signer.scheme {
        SignerScheme::MlDsa44 => {
            if witness.public_key.len() != ML_DSA_44_PK_LEN {
                return Err(AegisError::InvalidPublicKey);
            }
            if witness.signature.len() != ML_DSA_44_SIG_LEN {
                return Err(AegisError::InvalidSignatureLength);
            }
            let pk = bytes_to_fixed::<1312>(env, &witness.public_key, AegisError::InvalidPublicKey)?;
            let sig =
                bytes_to_fixed::<2420>(env, &witness.signature, AegisError::InvalidSignatureLength)?;
            env.crypto().ml_dsa_44_verify(&pk, &msg_bytes, &sig, context);
        }
        SignerScheme::MlDsa65 => {
            if witness.public_key.len() != ML_DSA_65_PK_LEN {
                return Err(AegisError::InvalidPublicKey);
            }
            if witness.signature.len() != ML_DSA_65_SIG_LEN {
                return Err(AegisError::InvalidSignatureLength);
            }
            let pk = bytes_to_fixed::<1952>(env, &witness.public_key, AegisError::InvalidPublicKey)?;
            let sig =
                bytes_to_fixed::<3309>(env, &witness.signature, AegisError::InvalidSignatureLength)?;
            env.crypto().ml_dsa_65_verify(&pk, &msg_bytes, &sig, context);
        }
        SignerScheme::MlDsa87 => {
            if witness.public_key.len() != ML_DSA_87_PK_LEN {
                return Err(AegisError::InvalidPublicKey);
            }
            if witness.signature.len() != ML_DSA_87_SIG_LEN {
                return Err(AegisError::InvalidSignatureLength);
            }
            let pk = bytes_to_fixed::<2592>(env, &witness.public_key, AegisError::InvalidPublicKey)?;
            let sig =
                bytes_to_fixed::<4627>(env, &witness.signature, AegisError::InvalidSignatureLength)?;
            env.crypto().ml_dsa_87_verify(&pk, &msg_bytes, &sig, context);
        }
        SignerScheme::Ed25519 => {
            if witness.public_key.len() != ED25519_PK_LEN {
                return Err(AegisError::InvalidPublicKey);
            }
            if witness.signature.len() != ED25519_SIG_LEN {
                return Err(AegisError::InvalidSignatureLength);
            }
            let pk = bytes_to_fixed::<32>(env, &witness.public_key, AegisError::InvalidPublicKey)?;
            let sig =
                bytes_to_fixed::<64>(env, &witness.signature, AegisError::InvalidSignatureLength)?;
            env.crypto().ed25519_verify(&pk, &msg_bytes, &sig);
        }
        SignerScheme::Secp256r1 => {
            if witness.public_key.len() != SECP256R1_PK_LEN {
                return Err(AegisError::InvalidPublicKey);
            }
            if witness.signature.len() != SECP256R1_SIG_LEN {
                return Err(AegisError::InvalidSignatureLength);
            }
            let pk = bytes_to_fixed::<65>(env, &witness.public_key, AegisError::InvalidPublicKey)?;
            let sig =
                bytes_to_fixed::<64>(env, &witness.signature, AegisError::InvalidSignatureLength)?;
            env.crypto().secp256r1_verify(&pk, payload, &sig);
        }
    }

    Ok(())
}
