use soroban_sdk::{
    auth::{Context, ContractContext},
    Address, Env, Symbol, TryFromVal, Vec,
};

use crate::types::{
    AccountPolicy, AegisError, AuthMode, SignerConfig, SignerRole, SpendingState,
    ROLLING_WINDOW_SECS,
};

/// Result of inspecting all `auth_contexts` passed to `__check_auth`.
pub struct ContextClassification {
    /// True if every authorized call is a SAC-style `transfer(from, to, amount)` from this account
    /// targeting an allowlisted token (if allowlist is non-empty).
    pub is_session_eligible_transfer: bool,
    /// Cumulative outgoing transfer amount across all transfer contexts in this invocation.
    pub total_transfer_amount: i128,
}

/// Validate policy invariants against the active signer set to guarantee the account
/// can never enter an unrecoverable / locked-out state.
pub fn validate_policy_and_signers(
    policy: &AccountPolicy,
    signers: &Vec<SignerConfig>,
) -> Result<(), AegisError> {
    if policy.admin_threshold == 0 || policy.transfer_threshold == 0 {
        return Err(AegisError::InvalidPolicy);
    }
    if policy.session_tx_limit < 0 || policy.session_daily_limit < 0 {
        return Err(AegisError::InvalidPolicy);
    }
    if policy.session_tx_limit > 0
        && policy.session_daily_limit > 0
        && policy.session_tx_limit > policy.session_daily_limit
    {
        return Err(AegisError::InvalidPolicy);
    }
    if policy.q_day_locked && policy.auth_mode != AuthMode::PurePQ {
        return Err(AegisError::QuantumSafeRequired);
    }

    let mut total_owner_weight: u32 = 0;
    let mut pq_owner_weight: u32 = 0;
    let mut classical_owner_count: u32 = 0;
    let mut pq_owner_count: u32 = 0;

    for s in signers.iter() {
        if s.weight == 0 {
            return Err(AegisError::InvalidSigner);
        }
        if !s.active {
            continue;
        }
        if s.role == SignerRole::Owner {
            total_owner_weight = total_owner_weight
                .checked_add(s.weight)
                .ok_or(AegisError::ArithmeticOverflow)?;
            if s.scheme.is_post_quantum() {
                pq_owner_count += 1;
                pq_owner_weight = pq_owner_weight
                    .checked_add(s.weight)
                    .ok_or(AegisError::ArithmeticOverflow)?;
            } else {
                classical_owner_count += 1;
            }
        }
    }

    match policy.auth_mode {
        AuthMode::PurePQ => {
            if pq_owner_weight < policy.admin_threshold {
                return Err(AegisError::CannotLockoutAccount);
            }
        }
        AuthMode::HybridRequired => {
            if pq_owner_count == 0
                || classical_owner_count == 0
                || total_owner_weight < policy.admin_threshold
            {
                return Err(AegisError::CannotLockoutAccount);
            }
        }
        AuthMode::Flexible => {
            if total_owner_weight < policy.admin_threshold {
                return Err(AegisError::CannotLockoutAccount);
            }
        }
    }

    Ok(())
}

/// Inspect all `auth_contexts` to determine whether this authorization can use the
/// bounded session fast-path or requires full `Owner` admin quorum.
pub fn classify_contexts(
    env: &Env,
    policy: &AccountPolicy,
    auth_contexts: &Vec<Context>,
) -> Result<ContextClassification, AegisError> {
    if auth_contexts.is_empty() {
        return Err(AegisError::UnsupportedContext);
    }

    let self_addr = env.current_contract_address();
    let transfer_sym = Symbol::new(env, "transfer");

    let mut all_transfers = true;
    let mut total_amount: i128 = 0;

    for ctx in auth_contexts.iter() {
        match ctx {
            Context::Contract(ContractContext {
                contract,
                fn_name,
                args,
            }) => {
                // Any call into the account contract itself is strictly an Admin action.
                if contract == self_addr {
                    all_transfers = false;
                    continue;
                }

                // Check if this matches SAC `transfer(from: Address, to: Address, amount: i128)`
                if fn_name == transfer_sym && args.len() == 3 {
                    let from_val = args.get(0).ok_or(AegisError::UnsupportedContext)?;
                    let amt_val = args.get(2).ok_or(AegisError::UnsupportedContext)?;

                    let from_ok = Address::try_from_val(env, &from_val)
                        .map(|a| a == self_addr)
                        .unwrap_or(false);
                    let amt_res = i128::try_from_val(env, &amt_val);

                    if from_ok {
                        if let Ok(amount) = amt_res {
                            if amount <= 0 {
                                all_transfers = false;
                                continue;
                            }
                            // Check token allowlist if configured
                            if !policy.allowed_tokens.is_empty()
                                && !policy.allowed_tokens.contains(&contract)
                            {
                                all_transfers = false;
                                continue;
                            }
                            total_amount = total_amount
                                .checked_add(amount)
                                .ok_or(AegisError::ArithmeticOverflow)?;
                            continue;
                        }
                    }
                }

                // Any other external contract call requires full Owner admin threshold.
                all_transfers = false;
            }
            // Contract deployments always require full Owner admin threshold.
            Context::CreateContractHostFn(_) | Context::CreateContractWithCtorHostFn(_) => {
                all_transfers = false;
            }
        }
    }

    Ok(ContextClassification {
        is_session_eligible_transfer: all_transfers
            && policy.session_tx_limit > 0
            && policy.session_daily_limit > 0,
        total_transfer_amount: total_amount,
    })
}

/// Check and update rolling 24-hour spending state for session-authorized transfers.
pub fn check_and_record_session_spend(
    env: &Env,
    policy: &AccountPolicy,
    spending: &mut SpendingState,
    amount: i128,
) -> Result<(), AegisError> {
    if amount > policy.session_tx_limit {
        return Err(AegisError::SpendingLimitExceeded);
    }

    let now = env.ledger().timestamp();
    if spending.window_start == 0 || now >= spending.window_start.saturating_add(ROLLING_WINDOW_SECS)
    {
        spending.window_start = now;
        spending.spent_in_window = 0;
    }

    let new_spent = spending
        .spent_in_window
        .checked_add(amount)
        .ok_or(AegisError::ArithmeticOverflow)?;
    if new_spent > policy.session_daily_limit {
        return Err(AegisError::SpendingLimitExceeded);
    }

    spending.spent_in_window = new_spent;
    Ok(())
}
