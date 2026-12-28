#![no_std]

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, Bytes, BytesN, Env,
};

pub const ML_DSA_44_PK_LEN: u32 = 1312;
pub const ML_DSA_44_SIG_LEN: u32 = 2420;
pub const ML_DSA_65_PK_LEN: u32 = 1952;
pub const ML_DSA_65_SIG_LEN: u32 = 3309;
pub const ML_DSA_87_PK_LEN: u32 = 2592;
pub const ML_DSA_87_SIG_LEN: u32 = 4627;
pub const MAX_CONTEXT_LEN: u32 = 255;

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum SecurityLevel {
    MlDsa44 = 1,
    MlDsa65 = 2,
    MlDsa87 = 3,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum VerifierError {
    InvalidPublicKeyLength = 1,
    InvalidSignatureLength = 2,
    ContextTooLong = 3,
    PublicKeyHashMismatch = 4,
    InvalidEncoding = 5,
    UnsupportedLevel = 6,
}

fn bytes_to_fixed<const N: usize>(
    env: &Env,
    data: &Bytes,
    err: VerifierError,
) -> Result<BytesN<N>, VerifierError> {
    if data.len() as usize != N {
        return Err(err);
    }
    let mut buf = [0u8; N];
    data.copy_into_slice(&mut buf);
    Ok(BytesN::from_array(env, &buf))
}

fn level_tag(level: SecurityLevel) -> u8 {
    match level {
        SecurityLevel::MlDsa44 => 1,
        SecurityLevel::MlDsa65 => 2,
        SecurityLevel::MlDsa87 => 3,
    }
}

fn level_from_tag(tag: u8) -> Result<SecurityLevel, VerifierError> {
    match tag {
        1 => Ok(SecurityLevel::MlDsa44),
        2 => Ok(SecurityLevel::MlDsa65),
        3 => Ok(SecurityLevel::MlDsa87),
        _ => Err(VerifierError::UnsupportedLevel),
    }
}

fn expected_pk_len(level: SecurityLevel) -> u32 {
    match level {
        SecurityLevel::MlDsa44 => ML_DSA_44_PK_LEN,
        SecurityLevel::MlDsa65 => ML_DSA_65_PK_LEN,
        SecurityLevel::MlDsa87 => ML_DSA_87_PK_LEN,
    }
}

/// Standalone, stateless NIST FIPS 204 (ML-DSA) verifier powered by Stellar
/// Protocol 30 (CAP-0087) native host functions.
///
/// Designed to be called directly or plugged into modular smart accounts
/// (including OpenZeppelin-style external verifier architectures).
#[contract]
pub struct MlDsaVerifier;

#[contractimpl]
impl MlDsaVerifier {
    /// Compute canonical 32-byte key commitment: `sha256(level_tag || public_key)`.
    pub fn compute_key_id(
        env: Env,
        level: SecurityLevel,
        public_key: Bytes,
    ) -> Result<BytesN<32>, VerifierError> {
        if public_key.len() != expected_pk_len(level) {
            return Err(VerifierError::InvalidPublicKeyLength);
        }
        let mut preimage = Bytes::from_slice(&env, &[level_tag(level)]);
        preimage.append(&public_key);
        Ok(env.crypto().sha256(&preimage).into())
    }

    /// Verify a pure FIPS 204 ML-DSA signature via Protocol 30 host functions.
    ///
    /// Returns `Ok(true)` if valid; traps on cryptographic verification failure
    /// per CAP-0087 host semantics, or returns typed `VerifierError` on invalid lengths.
    pub fn verify(
        env: Env,
        level: SecurityLevel,
        public_key: Bytes,
        message: Bytes,
        signature: Bytes,
        context: Bytes,
    ) -> Result<bool, VerifierError> {
        if context.len() > MAX_CONTEXT_LEN {
            return Err(VerifierError::ContextTooLong);
        }

        match level {
            SecurityLevel::MlDsa44 => {
                let pk = bytes_to_fixed::<1312>(
                    &env,
                    &public_key,
                    VerifierError::InvalidPublicKeyLength,
                )?;
                let sig = bytes_to_fixed::<2420>(
                    &env,
                    &signature,
                    VerifierError::InvalidSignatureLength,
                )?;
                env.crypto().ml_dsa_44_verify(&pk, &message, &sig, &context);
            }
            SecurityLevel::MlDsa65 => {
                let pk = bytes_to_fixed::<1952>(
                    &env,
                    &public_key,
                    VerifierError::InvalidPublicKeyLength,
                )?;
                let sig = bytes_to_fixed::<3309>(
                    &env,
                    &signature,
                    VerifierError::InvalidSignatureLength,
                )?;
                env.crypto().ml_dsa_65_verify(&pk, &message, &sig, &context);
            }
            SecurityLevel::MlDsa87 => {
                let pk = bytes_to_fixed::<2592>(
                    &env,
                    &public_key,
                    VerifierError::InvalidPublicKeyLength,
                )?;
                let sig = bytes_to_fixed::<4627>(
                    &env,
                    &signature,
                    VerifierError::InvalidSignatureLength,
                )?;
                env.crypto().ml_dsa_87_verify(&pk, &message, &sig, &context);
            }
        }

        Ok(true)
    }

    /// Verify an ML-DSA signature against a 32-byte hash commitment of the public key,
    /// allowing smart accounts to store 32 bytes instead of 1,312–2,592 bytes on-chain.
    pub fn verify_committed(
        env: Env,
        level: SecurityLevel,
        expected_key_id: BytesN<32>,
        public_key: Bytes,
        message: Bytes,
        signature: Bytes,
        context: Bytes,
    ) -> Result<bool, VerifierError> {
        let computed = Self::compute_key_id(env.clone(), level, public_key.clone())?;
        if computed != expected_key_id {
            return Err(VerifierError::PublicKeyHashMismatch);
        }
        Self::verify(env, level, public_key, message, signature, context)
    }

    /// Modular verifier entry point matching external-verifier smart account conventions:
    /// - `key_data`: `[level_tag (1B) || key_id (32B)]` (33 bytes total)
    /// - `sig_data`: `[ctx_len (1B) || ctx (ctx_len B) || public_key (PK_LEN B) || signature (SIG_LEN B)]`
    pub fn verify_external(
        env: Env,
        signature_payload: Bytes,
        key_data: Bytes,
        sig_data: Bytes,
    ) -> Result<bool, VerifierError> {
        if key_data.len() != 33 {
            return Err(VerifierError::InvalidEncoding);
        }
        let tag = key_data.get(0).ok_or(VerifierError::InvalidEncoding)?;
        let level = level_from_tag(tag)?;
        let key_id_bytes = key_data.slice(1..33);
        let expected_key_id =
            bytes_to_fixed::<32>(&env, &key_id_bytes, VerifierError::InvalidEncoding)?;

        if sig_data.is_empty() {
            return Err(VerifierError::InvalidEncoding);
        }
        let ctx_len = sig_data.get(0).ok_or(VerifierError::InvalidEncoding)? as u32;
        let pk_len = expected_pk_len(level);
        let ctx_end = 1u32
            .checked_add(ctx_len)
            .ok_or(VerifierError::InvalidEncoding)?;
        let pk_end = ctx_end
            .checked_add(pk_len)
            .ok_or(VerifierError::InvalidEncoding)?;
        if sig_data.len() <= pk_end {
            return Err(VerifierError::InvalidEncoding);
        }

        let context = sig_data.slice(1..ctx_end);
        let public_key = sig_data.slice(ctx_end..pk_end);
        let signature = sig_data.slice(pk_end..sig_data.len());

        Self::verify_committed(
            env,
            level,
            expected_key_id,
            public_key,
            signature_payload,
            signature,
            context,
        )
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use fips204::traits::{SerDes, Signer};
    use fips204::{ml_dsa_44, ml_dsa_65, ml_dsa_87};

    #[test]
    fn test_verify_all_three_nist_levels() {
        let env = Env::default();
        let contract_id = env.register(MlDsaVerifier, ());
        let client = MlDsaVerifierClient::new(&env, &contract_id);

        let msg_raw = b"Aegis Protocol 30 ML-DSA verification message";
        let ctx_raw = b"aegis:v1:verifier-test";
        let msg = Bytes::from_slice(&env, msg_raw);
        let ctx = Bytes::from_slice(&env, ctx_raw);

        // ML-DSA-44 (NIST Level 2)
        let (pk44, sk44) = ml_dsa_44::try_keygen().unwrap();
        let sig44 = sk44.try_sign(msg_raw, ctx_raw).unwrap();
        let pk44_b = Bytes::from_slice(&env, &pk44.into_bytes());
        let sig44_b = Bytes::from_slice(&env, &sig44);
        let kid44 = client.compute_key_id(&SecurityLevel::MlDsa44, &pk44_b);
        assert!(client.verify_committed(
            &SecurityLevel::MlDsa44,
            &kid44,
            &pk44_b,
            &msg,
            &sig44_b,
            &ctx,
        ));

        // ML-DSA-65 (NIST Level 3)
        let (pk65, sk65) = ml_dsa_65::try_keygen().unwrap();
        let sig65 = sk65.try_sign(msg_raw, ctx_raw).unwrap();
        let pk65_b = Bytes::from_slice(&env, &pk65.into_bytes());
        let sig65_b = Bytes::from_slice(&env, &sig65);
        let kid65 = client.compute_key_id(&SecurityLevel::MlDsa65, &pk65_b);
        assert!(client.verify_committed(
            &SecurityLevel::MlDsa65,
            &kid65,
            &pk65_b,
            &msg,
            &sig65_b,
            &ctx,
        ));

        // ML-DSA-87 (NIST Level 5)
        let (pk87, sk87) = ml_dsa_87::try_keygen().unwrap();
        let sig87 = sk87.try_sign(msg_raw, ctx_raw).unwrap();
        let pk87_b = Bytes::from_slice(&env, &pk87.into_bytes());
        let sig87_b = Bytes::from_slice(&env, &sig87);
        let kid87 = client.compute_key_id(&SecurityLevel::MlDsa87, &pk87_b);
        assert!(client.verify_committed(
            &SecurityLevel::MlDsa87,
            &kid87,
            &pk87_b,
            &msg,
            &sig87_b,
            &ctx,
        ));
    }

    #[test]
    fn test_verify_external_oz_format() {
        let env = Env::default();
        let contract_id = env.register(MlDsaVerifier, ());
        let client = MlDsaVerifierClient::new(&env, &contract_id);

        let msg_raw = [42u8; 32];
        let ctx_raw = b"aegis:oz-compat";
        let (pk65, sk65) = ml_dsa_65::try_keygen().unwrap();
        let sig65 = sk65.try_sign(&msg_raw, ctx_raw).unwrap();
        let pk_bytes = Bytes::from_slice(&env, &pk65.into_bytes());
        let key_id = client.compute_key_id(&SecurityLevel::MlDsa65, &pk_bytes);

        let mut key_data = Bytes::from_slice(&env, &[2u8]);
        key_data.append(&Bytes::from_array(&env, &key_id.to_array()));

        let mut sig_data = Bytes::from_slice(&env, &[ctx_raw.len() as u8]);
        sig_data.append(&Bytes::from_slice(&env, ctx_raw));
        sig_data.append(&pk_bytes);
        sig_data.append(&Bytes::from_slice(&env, &sig65));

        assert!(client.verify_external(
            &Bytes::from_slice(&env, &msg_raw),
            &key_data,
            &sig_data,
        ));
    }

    #[test]
    fn test_rejects_pk_hash_mismatch() {
        let env = Env::default();
        let contract_id = env.register(MlDsaVerifier, ());
        let client = MlDsaVerifierClient::new(&env, &contract_id);

        let msg_raw = b"payload";
        let (pk1, sk1) = ml_dsa_44::try_keygen().unwrap();
        let (pk2, _) = ml_dsa_44::try_keygen().unwrap();
        let sig1 = sk1.try_sign(msg_raw, b"").unwrap();

        let kid2 = client.compute_key_id(
            &SecurityLevel::MlDsa44,
            &Bytes::from_slice(&env, &pk2.into_bytes()),
        );
        let res = client.try_verify_committed(
            &SecurityLevel::MlDsa44,
            &kid2,
            &Bytes::from_slice(&env, &pk1.into_bytes()),
            &Bytes::from_slice(&env, msg_raw),
            &Bytes::from_slice(&env, &sig1),
            &Bytes::new(&env),
        );
        assert_eq!(res, Err(Ok(VerifierError::PublicKeyHashMismatch)));
    }

    #[test]
    #[should_panic]
    fn test_tampered_signature_panics() {
        let env = Env::default();
        let contract_id = env.register(MlDsaVerifier, ());
        let client = MlDsaVerifierClient::new(&env, &contract_id);

        let msg_raw = b"tamper-me";
        let (pk, sk) = ml_dsa_65::try_keygen().unwrap();
        let mut sig = sk.try_sign(msg_raw, b"ctx").unwrap();
        sig[10] ^= 0x01; // flip 1 bit

        client.verify(
            &SecurityLevel::MlDsa65,
            &Bytes::from_slice(&env, &pk.into_bytes()),
            &Bytes::from_slice(&env, msg_raw),
            &Bytes::from_slice(&env, &sig),
            &Bytes::from_slice(&env, b"ctx"),
        );
    }

    #[test]
    #[should_panic]
    fn test_wrong_context_panics() {
        let env = Env::default();
        let contract_id = env.register(MlDsaVerifier, ());
        let client = MlDsaVerifierClient::new(&env, &contract_id);

        let msg_raw = b"context-bound";
        let (pk, sk) = ml_dsa_44::try_keygen().unwrap();
        let sig = sk.try_sign(msg_raw, b"aegis:v1:accountA").unwrap();

        client.verify(
            &SecurityLevel::MlDsa44,
            &Bytes::from_slice(&env, &pk.into_bytes()),
            &Bytes::from_slice(&env, msg_raw),
            &Bytes::from_slice(&env, &sig),
            &Bytes::from_slice(&env, b"aegis:v1:accountB"),
        );
    }
}
