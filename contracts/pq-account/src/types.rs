use soroban_sdk::{contracterror, contractevent, contracttype, Address, Bytes, BytesN, String, Vec};

pub const ML_DSA_44_PK_LEN: u32 = 1312;
pub const ML_DSA_44_SIG_LEN: u32 = 2420;
pub const ML_DSA_65_PK_LEN: u32 = 1952;
pub const ML_DSA_65_SIG_LEN: u32 = 3309;
pub const ML_DSA_87_PK_LEN: u32 = 2592;
pub const ML_DSA_87_SIG_LEN: u32 = 4627;
pub const ED25519_PK_LEN: u32 = 32;
pub const ED25519_SIG_LEN: u32 = 64;
pub const SECP256R1_PK_LEN: u32 = 65;
pub const SECP256R1_SIG_LEN: u32 = 64;

pub const ROLLING_WINDOW_SECS: u64 = 86_400; // 24 hours
pub const MAX_SIGNERS: u32 = 16;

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

impl SignerScheme {
    pub fn is_post_quantum(self) -> bool {
        matches!(
            self,
            SignerScheme::MlDsa44 | SignerScheme::MlDsa65 | SignerScheme::MlDsa87
        )
    }

    pub fn tag(self) -> u8 {
        match self {
            SignerScheme::MlDsa44 => 1,
            SignerScheme::MlDsa65 => 2,
            SignerScheme::MlDsa87 => 3,
            SignerScheme::Ed25519 => 4,
            SignerScheme::Secp256r1 => 5,
        }
    }

    pub fn expected_pk_len(self) -> u32 {
        match self {
            SignerScheme::MlDsa44 => ML_DSA_44_PK_LEN,
            SignerScheme::MlDsa65 => ML_DSA_65_PK_LEN,
            SignerScheme::MlDsa87 => ML_DSA_87_PK_LEN,
            SignerScheme::Ed25519 => ED25519_PK_LEN,
            SignerScheme::Secp256r1 => SECP256R1_PK_LEN,
        }
    }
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
    /// Only ML-DSA (post-quantum) signatures are accepted.
    PurePQ = 1,
    /// Defense-in-depth: at least one ML-DSA AND one classical (Ed25519/secp256r1) signer required.
    HybridRequired = 2,
    /// Any registered signer scheme counts toward thresholds until Q-Day Lock is activated.
    Flexible = 3,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignerConfig {
    /// 32-byte commitment: `sha256(scheme_tag || raw_public_key)`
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
    /// Total Owner weight required for admin actions, upgrades, or transfers over session cap.
    pub admin_threshold: u32,
    /// Total (Owner + Session) weight required for bounded token transfers.
    pub transfer_threshold: u32,
    /// Authentication mode (PurePQ, HybridRequired, or Flexible).
    pub auth_mode: AuthMode,
    /// Once enabled via `activate_q_day_lock`, classical signers can never be re-enabled.
    pub q_day_locked: bool,
    /// Max amount per single transfer allowed under `transfer_threshold` (stroops). 0 disables session fast-path.
    pub session_tx_limit: i128,
    /// Max cumulative transfer amount per rolling 24h window allowed under `transfer_threshold` (stroops).
    pub session_daily_limit: i128,
    /// Optional allowlist of SAC token addresses eligible for session fast-path (empty = any SAC token).
    pub allowed_tokens: Vec<Address>,
    /// Guardian weight required to initiate timelocked key recovery.
    pub guardian_threshold: u32,
    /// Timelock delay in seconds before a guardian recovery can execute.
    pub recovery_delay_secs: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpendingState {
    pub window_start: u64,
    pub spent_in_window: i128,
}

/// Witness passed inside `__check_auth`'s `signatures: Vec<SignatureWitness>`.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignatureWitness {
    pub key_id: BytesN<32>,
    pub public_key: Bytes,
    pub signature: Bytes,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryRequest {
    pub new_owner_key_id: BytesN<32>,
    pub new_owner_scheme: SignerScheme,
    pub new_owner_weight: u32,
    pub new_owner_label: String,
    pub initiated_at: u64,
    pub executable_after: u64,
    pub nonce: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountSummary {
    pub account_address: Address,
    pub policy: AccountPolicy,
    pub signers: Vec<SignerConfig>,
    pub spending: SpendingState,
    pub pending_recovery: Vec<RecoveryRequest>,
    pub recovery_nonce: u64,
    pub domain_context: Bytes,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    Policy,
    Signers,
    Spending,
    PendingRecovery,
    RecoveryNonce,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum AegisError {
    NotInitialized = 1,
    InvalidPolicy = 2,
    InvalidSigner = 3,
    SignerAlreadyExists = 4,
    SignerNotFound = 5,
    MaxSignersReached = 6,
    NoSignaturesProvided = 7,
    DuplicateSigner = 8,
    SignerInactive = 9,
    InvalidPublicKey = 10,
    InvalidSignatureLength = 11,
    QuantumSafeRequired = 12,
    HybridRequirementNotMet = 13,
    InsufficientWeight = 14,
    InsufficientAuthority = 15,
    SpendingLimitExceeded = 16,
    TokenNotAllowlisted = 17,
    UnsupportedContext = 18,
    CannotLockoutAccount = 19,
    QDayAlreadyLocked = 20,
    RecoveryAlreadyPending = 21,
    NoPendingRecovery = 22,
    RecoveryTimelockActive = 23,
    RecoveryRequiresPQKey = 24,
    InvalidGuardianQuorum = 25,
    ArithmeticOverflow = 26,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountInitialized {
    pub signer_count: u32,
    pub auth_mode: AuthMode,
    pub admin_threshold: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignerAdded {
    pub key_id: BytesN<32>,
    pub scheme: SignerScheme,
    pub role: SignerRole,
    pub weight: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignerRemoved {
    pub key_id: BytesN<32>,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyUpdated {
    pub auth_mode: AuthMode,
    pub admin_threshold: u32,
    pub transfer_threshold: u32,
    pub session_daily_limit: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QDayLocked {
    pub active_pq_owners: u32,
    pub timestamp: u64,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryInitiated {
    pub new_owner_key_id: BytesN<32>,
    pub new_owner_scheme: SignerScheme,
    pub executable_after: u64,
    pub nonce: u64,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryCancelled {
    pub nonce: u64,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryExecuted {
    pub new_owner_key_id: BytesN<32>,
    pub new_owner_scheme: SignerScheme,
    pub nonce: u64,
}
