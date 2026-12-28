#![no_std]

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, Address, BytesN, Env,
    String, Vec,
};

const INSTANCE_LIFETIME_THRESHOLD: u32 = 17_280;
const INSTANCE_BUMP_AMOUNT: u32 = 518_400;

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum SignerScheme {
    MlDsa44 = 1,
    MlDsa65 = 2,
    MlDsa87 = 3,
    Ed25519 = 4,
    Secp256r1 = 5,
}

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum SignerRole {
    Owner = 1,
    Session = 2,
    Guardian = 3,
}

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum AuthMode {
    PurePQ = 1,
    HybridRequired = 2,
    Flexible = 3,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignerConfig {
    pub key_id: BytesN<32>,
    pub scheme: SignerScheme,
    pub role: SignerRole,
    pub weight: u32,
    pub label: String,
    pub active: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountPolicy {
    pub admin_threshold: u32,
    pub transfer_threshold: u32,
    pub auth_mode: AuthMode,
    pub q_day_locked: bool,
    pub session_tx_limit: i128,
    pub session_daily_limit: i128,
    pub allowed_tokens: Vec<Address>,
    pub guardian_threshold: u32,
    pub recovery_delay_secs: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FactoryConfig {
    pub admin: Address,
    pub account_wasm_hash: BytesN<32>,
    pub verifier_address: Address,
    pub deployed_count: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FactoryDataKey {
    Config,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum FactoryError {
    NotInitialized = 1,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountDeployed {
    pub account: Address,
    pub salt: BytesN<32>,
    pub index: u64,
}

fn bump_instance(env: &Env) {
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
}

/// Deterministic factory for deploying Aegis quantum-safe smart accounts (`C...` addresses).
#[contract]
pub struct AegisFactory;

#[contractimpl]
impl AegisFactory {
    pub fn __constructor(
        env: Env,
        admin: Address,
        account_wasm_hash: BytesN<32>,
        verifier_address: Address,
    ) {
        let cfg = FactoryConfig {
            admin,
            account_wasm_hash,
            verifier_address,
            deployed_count: 0,
        };
        env.storage().instance().set(&FactoryDataKey::Config, &cfg);
        bump_instance(&env);
    }

    /// Predict the deterministic `C...` address for a given 32-byte deployment salt.
    pub fn predict_address(env: Env, salt: BytesN<32>) -> Address {
        env.deployer()
            .with_current_contract(salt)
            .deployed_address()
    }

    /// Deploy and initialize a new Aegis quantum-safe smart account deterministically.
    pub fn deploy_account(
        env: Env,
        salt: BytesN<32>,
        initial_signers: Vec<SignerConfig>,
        policy: AccountPolicy,
    ) -> Result<Address, FactoryError> {
        bump_instance(&env);

        let mut cfg: FactoryConfig = env
            .storage()
            .instance()
            .get(&FactoryDataKey::Config)
            .ok_or(FactoryError::NotInitialized)?;

        let deployed_addr = env
            .deployer()
            .with_current_contract(salt.clone())
            .deploy_contract(
                soroban_sdk::ContractExecutable::Wasm(cfg.account_wasm_hash.clone()),
                (initial_signers, policy),
            );

        cfg.deployed_count = cfg.deployed_count.saturating_add(1);
        let index = cfg.deployed_count;
        env.storage().instance().set(&FactoryDataKey::Config, &cfg);

        AccountDeployed {
            account: deployed_addr.clone(),
            salt,
            index,
        }
        .publish(&env);

        Ok(deployed_addr)
    }

    /// Update the account WASM hash used for future deployments (admin only).
    pub fn update_account_wasm(env: Env, new_wasm_hash: BytesN<32>) -> Result<(), FactoryError> {
        bump_instance(&env);
        let mut cfg: FactoryConfig = env
            .storage()
            .instance()
            .get(&FactoryDataKey::Config)
            .ok_or(FactoryError::NotInitialized)?;
        cfg.admin.require_auth();
        cfg.account_wasm_hash = new_wasm_hash;
        env.storage().instance().set(&FactoryDataKey::Config, &cfg);
        Ok(())
    }

    pub fn get_config(env: Env) -> Result<FactoryConfig, FactoryError> {
        env.storage()
            .instance()
            .get(&FactoryDataKey::Config)
            .ok_or(FactoryError::NotInitialized)
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use soroban_sdk::{testutils::Address as _, vec};

    #[test]
    fn test_factory_predict_and_config() {
        let env = Env::default();
        let admin = Address::generate(&env);
        let verifier = Address::generate(&env);
        let wasm_hash = BytesN::from_array(&env, &[0x11u8; 32]);

        let factory_id = env.register(AegisFactory, (&admin, &wasm_hash, &verifier));
        let client = AegisFactoryClient::new(&env, &factory_id);

        let cfg = client.get_config();
        assert_eq!(cfg.admin, admin);
        assert_eq!(cfg.verifier_address, verifier);
        assert_eq!(cfg.account_wasm_hash, wasm_hash);
        assert_eq!(cfg.deployed_count, 0);

        let salt1 = BytesN::from_array(&env, &[1u8; 32]);
        let salt2 = BytesN::from_array(&env, &[2u8; 32]);
        let p1 = client.predict_address(&salt1);
        let p2 = client.predict_address(&salt2);
        assert_ne!(p1, p2);
        assert_eq!(p1, client.predict_address(&salt1));

        // Admin can update WASM hash
        env.mock_all_auths();
        let new_hash = BytesN::from_array(&env, &[0x22u8; 32]);
        client.update_account_wasm(&new_hash);
        assert_eq!(client.get_config().account_wasm_hash, new_hash);
        let _ = vec![&env, 1u32];
    }
}
