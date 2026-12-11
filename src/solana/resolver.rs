use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::core::policy::Policy;
use crate::core::primitive::FailureDomain;
use crate::core::principal::{ExposureStatus, Principal, PrincipalRegistry};
use crate::core::state::SystemState;
use crate::engine::evaluator::FailureScenario;
use crate::engine::exploration::SearchLimits;
use crate::engine::transition::Action;
use crate::solana::adapter::{ParsedMultisig, ParsedProgramData, ParsedTokenAccount};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelMetadata {
    pub name: String,
    pub description: String,
    pub cluster: String,
    pub slot: Option<u64>,
    pub asset_symbol: String,
    pub asset_decimals: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixtureBundle {
    pub metadata: ModelMetadata,
    pub principals: Vec<Principal>,
    pub initial_state: SystemState,
    pub actions: Vec<Action>,
    pub scenario: FailureScenario,
    #[serde(default)]
    pub limits: Option<SearchLimitsFixture>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchLimitsFixture {
    pub max_states: usize,
    pub max_depth: usize,
    pub max_policy_depth: usize,
}

impl From<SearchLimitsFixture> for SearchLimits {
    fn from(f: SearchLimitsFixture) -> Self {
        Self {
            max_states: f.max_states,
            max_depth: f.max_depth,
            max_policy_depth: f.max_policy_depth,
        }
    }
}

impl FixtureBundle {
    pub fn build_registry(&self) -> PrincipalRegistry {
        let mut reg = PrincipalRegistry::new();
        for p in &self.principals {
            reg.insert(p.clone());
        }
        reg
    }

    pub fn search_limits(&self) -> SearchLimits {
        self.limits.map(Into::into).unwrap_or_default()
    }
}

/// Authority classification metadata supplied by an RPC/account resolver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorityBinding {
    /// Standard Ed25519 wallet pubkey exposed on-chain.
    ClassicalEd25519,
    /// Post-quantum custody policy (e.g., Lattice/Hash-based gate).
    PostQuantumPolicy(Policy),
    /// Parsed SPL Multisig account on-chain.
    SplMultisig(ParsedMultisig),
    /// Program-derived address whose controlling program is not yet resolved.
    UnresolvedPda,
}

/// Converts parsed Solana on-chain accounts into a canonical Lynceus `SystemState` + `PrincipalRegistry`.
pub fn resolve_solana_snapshot(
    token_account: &ParsedTokenAccount,
    bindings: &BTreeMap<String, AuthorityBinding>,
    program_data: Option<&ParsedProgramData>,
    upgrade_bypasses_custody: bool,
) -> (SystemState, PrincipalRegistry) {
    let mut registry = PrincipalRegistry::new();
    let mut has_unresolved = token_account.has_unsupported_extensions;

    let owner_policy = resolve_pubkey_policy(
        &token_account.owner,
        bindings,
        &mut registry,
        &mut has_unresolved,
    );

    let mut state = SystemState::new(token_account.amount, owner_policy);
    state.has_unresolved_controller = has_unresolved;

    // Token-2022 permanent delegate supersedes ordinary delegate with full balance authority
    if let Some(perm_del) = &token_account.permanent_delegate {
        let del_policy =
            resolve_pubkey_policy(perm_del, bindings, &mut registry, &mut has_unresolved);
        state.delegate_policy = Some(del_policy);
        state.delegate_allowance = token_account.amount;
        state.initial_delegate_allowance = token_account.amount;
    } else if let Some(del) = &token_account.delegate {
        if token_account.delegated_amount > 0 {
            let del_policy =
                resolve_pubkey_policy(del, bindings, &mut registry, &mut has_unresolved);
            state.delegate_policy = Some(del_policy);
            state.delegate_allowance = token_account.delegated_amount;
            state.initial_delegate_allowance = token_account.delegated_amount;
        }
    }

    if let Some(pd) = program_data {
        if let Some(upg_auth) = &pd.upgrade_authority {
            let upg_policy =
                resolve_pubkey_policy(upg_auth, bindings, &mut registry, &mut has_unresolved);
            state.upgrade_policy = Some(upg_policy);
            state.upgrade_bypasses_custody = upgrade_bypasses_custody;
        }
    }

    state.has_unresolved_controller = has_unresolved;
    (state, registry)
}

fn resolve_pubkey_policy(
    pubkey: &str,
    bindings: &BTreeMap<String, AuthorityBinding>,
    registry: &mut PrincipalRegistry,
    has_unresolved: &mut bool,
) -> Policy {
    match bindings.get(pubkey) {
        Some(AuthorityBinding::ClassicalEd25519) => {
            registry.insert(Principal::new(
                pubkey,
                ExposureStatus::Exposed,
                [FailureDomain::Ed25519],
            ));
            Policy::Signer(pubkey.to_string())
        }
        Some(AuthorityBinding::PostQuantumPolicy(policy)) => policy.clone(),
        Some(AuthorityBinding::SplMultisig(ms)) => {
            for signer in &ms.signers {
                registry.insert(Principal::new(
                    signer,
                    ExposureStatus::Exposed,
                    [FailureDomain::Ed25519],
                ));
            }
            Policy::Threshold {
                required: ms.required,
                signers: ms.signers.clone(),
            }
        }
        Some(AuthorityBinding::UnresolvedPda) | None => {
            *has_unresolved = true;
            registry.insert(Principal::new(pubkey, ExposureStatus::Unknown, []));
            Policy::Signer(pubkey.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::exploration::explore_reachability;
    use crate::evidence::Verdict;
    use crate::solana::adapter::{
        parse_spl_multisig, parse_spl_token_account, parse_upgradeable_program_data,
        SPL_MULTISIG_ACCOUNT_LEN, SPL_TOKEN_ACCOUNT_LEN,
    };

    #[test]
    fn parses_real_spl_token_and_multisig_bytes_end_to_end() {
        // Build a real 165-byte SPL Token account buffer
        let mut token_bytes = vec![0u8; SPL_TOKEN_ACCOUNT_LEN];
        token_bytes[0..32].fill(1); // mint
        token_bytes[32..64].fill(2); // owner pubkey
        token_bytes[64..72].copy_from_slice(&1_000_000_000_000u64.to_le_bytes());
        token_bytes[72..76].copy_from_slice(&1u32.to_le_bytes()); // delegate Some
        token_bytes[76..108].fill(3); // delegate pubkey
        token_bytes[108] = 1; // Initialized
        token_bytes[121..129].copy_from_slice(&10_000_000_000u64.to_le_bytes());

        let parsed_token = parse_spl_token_account(&token_bytes).unwrap();
        assert_eq!(parsed_token.amount, 1_000_000_000_000);
        assert_eq!(parsed_token.delegated_amount, 10_000_000_000);
        assert!(!parsed_token.is_frozen);

        // Build a real 355-byte 2-of-3 SPL Multisig buffer
        let mut ms_bytes = vec![0u8; SPL_MULTISIG_ACCOUNT_LEN];
        ms_bytes[0] = 2; // m = 2
        ms_bytes[1] = 3; // n = 3
        ms_bytes[2] = 1; // is_initialized = true
        ms_bytes[3..35].fill(4);
        ms_bytes[35..67].fill(5);
        ms_bytes[67..99].fill(6);

        let parsed_ms = parse_spl_multisig(&ms_bytes).unwrap();
        assert_eq!(parsed_ms.required, 2);
        assert_eq!(parsed_ms.signers.len(), 3);

        // Build a 45-byte BPF Upgradeable Loader ProgramData header (mutable authority)
        let mut pd_bytes = vec![0u8; 45];
        pd_bytes[0..4].copy_from_slice(&3u32.to_le_bytes());
        pd_bytes[4..12].copy_from_slice(&310_000_000u64.to_le_bytes());
        pd_bytes[12] = 1; // Some(upgrade_authority)
        pd_bytes[13..45].fill(7);

        let parsed_pd = parse_upgradeable_program_data(&pd_bytes).unwrap();
        assert_eq!(parsed_pd.deployed_slot, 310_000_000);
        assert!(parsed_pd.upgrade_authority.is_some());

        let mut bindings = BTreeMap::new();
        bindings.insert(
            parsed_token.owner.clone(),
            AuthorityBinding::PostQuantumPolicy(Policy::Signer("pq_vault_owner".into())),
        );
        bindings.insert(
            parsed_token.delegate.clone().unwrap(),
            AuthorityBinding::ClassicalEd25519,
        );
        bindings.insert(
            parsed_pd.upgrade_authority.clone().unwrap(),
            AuthorityBinding::ClassicalEd25519,
        );

        let (mut state, mut reg) =
            resolve_solana_snapshot(&parsed_token, &bindings, Some(&parsed_pd), false);
        reg.insert(Principal::new(
            "pq_vault_owner",
            ExposureStatus::Exposed,
            [FailureDomain::LatticePq],
        ));
        state.recovery_policy = Some(Policy::Threshold {
            required: parsed_ms.required,
            signers: parsed_ms.signers.clone(),
        });
        for s in &parsed_ms.signers {
            reg.insert(Principal::new(
                s,
                ExposureStatus::Exposed,
                [FailureDomain::Ed25519],
            ));
        }
        reg.insert(Principal::new("attacker", ExposureStatus::Compromised, []));

        let report = explore_reachability(
            state,
            &[
                Action::TransferViaOwner,
                Action::TransferViaDelegate,
                Action::RecoveryReplaceOwner {
                    new_owner_policy: Policy::Signer("attacker".into()),
                },
                Action::UpgradeBypassCustody,
            ],
            &reg,
            &FailureScenario::new([FailureDomain::Ed25519], []),
            SearchLimits::default(),
        )
        .unwrap();

        assert_eq!(report.verdict, Verdict::Vulnerable);
        assert_eq!(report.exposure.exact_maximum, Some(1_000_000_000_000));
    }
}
