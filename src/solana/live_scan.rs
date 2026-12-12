use std::collections::BTreeSet;
use std::fmt::Write;

use serde::{Deserialize, Serialize};

use crate::core::policy::Policy;
use crate::core::primitive::FailureDomain;
use crate::core::principal::{ExposureStatus, Principal, PrincipalRegistry};
use crate::core::state::SystemState;
use crate::engine::evaluator::FailureScenario;
use crate::engine::exploration::{explore_reachability, SearchLimits};
use crate::engine::transition::Action;
use crate::evidence::{format_token_amount, AnalysisReport};
use crate::pq::PqEnforcementLevel;
use crate::solana::adapter::{
    ParsedMintAccount, ParsedStakeAccount, ParsedTokenAccount, StakeAccountVariant,
};
use crate::solana::dispatch::{
    classify_authority_address, dispatch_fetched_account, ClassifiedAuthority, DispatchConfig,
    DispatchedAccount,
};
use crate::solana::pq_custody::RecoveryPolicyMode;
use crate::solana::rpc::{AccountFetcher, CachingAccountFetcher, FetchedAccount, RpcError};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanOptions {
    pub dispatch: DispatchConfig,
    /// Optional chain clock context used when evaluating Stake lockups (`is_locked_at`).
    pub current_epoch: u64,
    pub current_unix_timestamp: i64,
    /// Whether an upgradeable program's `upgrade_authority` can bypass custody of the target asset.
    pub upgrade_bypasses_custody: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            dispatch: DispatchConfig::default(),
            current_epoch: 0,
            current_unix_timestamp: 0,
            upgrade_bypasses_custody: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchedAccountSummary {
    pub pubkey: String,
    pub role: String,
    pub slot: u64,
    pub exists: bool,
    pub owner_program: String,
    pub lamports: u64,
    pub data_len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotConsistency {
    pub min_slot: u64,
    pub max_slot: u64,
    pub slot_spread: u64,
    pub is_single_slot: bool,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedControlPath {
    pub role: String,
    pub address: String,
    pub classification: String,
    pub cryptographic_domains: Vec<String>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StakeExposureBreakdown {
    pub total_lamports: u64,
    pub rent_exempt_reserve: u64,
    pub delegated_stake: u64,
    pub immediately_withdrawable_lamports: u64,
    pub recoverable_after_cooldown_lamports: u64,
    pub is_locked: bool,
    pub lockup_epoch: u64,
    pub lockup_unix_timestamp: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationStep {
    pub priority: u8,
    pub action_id: String,
    pub title: String,
    pub target_address: String,
    pub rationale: String,
    pub exposure_reduced_base_units: Option<u64>,
    pub resulting_verdict_hint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveScanReport {
    pub target_pubkey: String,
    pub cluster: String,
    pub target_kind: String,
    pub asset_symbol: String,
    pub asset_decimals: u8,
    pub verified_mint: Option<String>,
    pub snapshot_consistency: SnapshotConsistency,
    pub fetched_accounts: Vec<FetchedAccountSummary>,
    pub control_paths: Vec<ResolvedControlPath>,
    pub stake_breakdown: Option<StakeExposureBreakdown>,
    pub pq_provenance: Vec<(String, PqEnforcementLevel)>,
    pub analysis: AnalysisReport,
    pub remediations: Vec<RemediationStep>,
}

fn known_verified_mint_symbol(mint_pubkey: &str) -> &'static str {
    match mint_pubkey {
        // Mainnet USDC & Devnet USDC
        "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
        | "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU" => "USDC",
        // Mainnet USDT
        "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB" => "USDT",
        // Native Wrapped SOL
        "So11111111111111111111111111111111111111112" => "wSOL",
        _ => "TOKEN",
    }
}

struct ScanAccumulator {
    fetched: Vec<FetchedAccountSummary>,
    control_paths: Vec<ResolvedControlPath>,
    pq_provenance: Vec<(String, PqEnforcementLevel)>,
    registry: PrincipalRegistry,
    has_unresolved: bool,
}

impl ScanAccumulator {
    fn new() -> Self {
        let mut registry = PrincipalRegistry::new();
        registry.insert(Principal::new("attacker", ExposureStatus::Compromised, []));
        Self {
            fetched: Vec::new(),
            control_paths: Vec::new(),
            pq_provenance: Vec::new(),
            registry,
            has_unresolved: false,
        }
    }

    fn record_account(&mut self, role: &str, acc: &FetchedAccount) {
        self.fetched.push(FetchedAccountSummary {
            pubkey: acc.pubkey.clone(),
            role: role.to_string(),
            slot: acc.slot,
            exists: acc.exists,
            owner_program: acc.owner.clone(),
            lamports: acc.lamports,
            data_len: acc.data.len(),
        });
    }

    fn classify_and_bind<F: AccountFetcher>(
        &mut self,
        role: &str,
        address: &str,
        fetcher: &F,
        config: &DispatchConfig,
    ) -> Result<(Policy, Option<Policy>), RpcError> {
        let auth_acc = fetcher.fetch_account(address)?;
        self.record_account(role, &auth_acc);

        let classified =
            classify_authority_address(address, fetcher, config, &mut BTreeSet::new(), 0)?;
        let (policy, rec_policy) = self.register_classified(role, &classified);
        Ok((policy, rec_policy))
    }

    fn register_classified(
        &mut self,
        role: &str,
        classified: &ClassifiedAuthority,
    ) -> (Policy, Option<Policy>) {
        match classified {
            ClassifiedAuthority::ClassicalEd25519 {
                address, exists, ..
            } => {
                self.registry.insert(Principal::new(
                    address,
                    ExposureStatus::Exposed,
                    [FailureDomain::Ed25519],
                ));
                self.control_paths.push(ResolvedControlPath {
                    role: role.to_string(),
                    address: address.clone(),
                    classification: "ClassicalEd25519".into(),
                    cryptographic_domains: vec!["Ed25519".into()],
                    detail: Some(if *exists {
                        "on-curve allocated System address (Ed25519 key-ownership assumption)"
                            .into()
                    } else {
                        "on-curve unallocated address (Ed25519 key-ownership assumption)".into()
                    }),
                });
                (Policy::Signer(address.clone()), None)
            }
            ClassifiedAuthority::SplMultisig {
                address,
                required,
                signers,
                ..
            } => {
                let mut member_policies = Vec::with_capacity(signers.len());
                let mut domains = BTreeSet::new();
                for (idx, s) in signers.iter().enumerate() {
                    let sub_role = format!("{role}.signer[{}]", idx + 1);
                    let (sub_pol, _) = self.register_classified(&sub_role, s);
                    collect_domains_from_classified(s, &mut domains);
                    member_policies.push(sub_pol);
                }
                let policy = if signers
                    .iter()
                    .all(|s| matches!(s, ClassifiedAuthority::ClassicalEd25519 { .. }))
                {
                    let ids: Vec<String> = signers
                        .iter()
                        .filter_map(|s| match s {
                            ClassifiedAuthority::ClassicalEd25519 { address, .. } => {
                                Some(address.clone())
                            }
                            _ => None,
                        })
                        .collect();
                    Policy::Threshold {
                        required: *required,
                        signers: ids,
                    }
                } else {
                    // Mixed/nested threshold: if any member is UnresolvedPda, propagate uncertainty
                    self.has_unresolved = true;
                    Policy::All(member_policies)
                };

                self.control_paths.push(ResolvedControlPath {
                    role: role.to_string(),
                    address: address.clone(),
                    classification: format!("SplMultisig({required}-of-{})", signers.len()),
                    cryptographic_domains: domains.into_iter().collect(),
                    detail: None,
                });
                (policy, None)
            }
            ClassifiedAuthority::SquadsV4Multisig {
                address,
                multisig_pda,
                threshold,
                time_lock_seconds,
                voting_signers,
                config_authority,
                ..
            } => {
                let mut member_policies = Vec::with_capacity(voting_signers.len());
                let mut domains = BTreeSet::new();
                for (idx, s) in voting_signers.iter().enumerate() {
                    let sub_role = format!("{role}.member[{}]", idx + 1);
                    let (sub_pol, _) = self.register_classified(&sub_role, s);
                    collect_domains_from_classified(s, &mut domains);
                    member_policies.push(sub_pol);
                }
                let mut policy = if voting_signers
                    .iter()
                    .all(|s| matches!(s, ClassifiedAuthority::ClassicalEd25519 { .. }))
                {
                    let ids: Vec<String> = voting_signers
                        .iter()
                        .filter_map(|s| match s {
                            ClassifiedAuthority::ClassicalEd25519 { address, .. } => {
                                Some(address.clone())
                            }
                            _ => None,
                        })
                        .collect();
                    Policy::Threshold {
                        required: *threshold,
                        signers: ids,
                    }
                } else {
                    self.has_unresolved = true;
                    Policy::All(member_policies)
                };

                let mut detail_parts = vec![format!(
                    "multisig_pda={multisig_pda}, time_lock={time_lock_seconds}s"
                )];
                if let Some(ca) = config_authority {
                    let (ca_pol, _) =
                        self.register_classified(&format!("{role}.config_authority"), ca);
                    collect_domains_from_classified(ca, &mut domains);
                    detail_parts.push("WARNING: non-zero config_authority can unilaterally alter threshold/members".into());
                    policy = Policy::Any(vec![policy, ca_pol]);
                }

                self.control_paths.push(ResolvedControlPath {
                    role: role.to_string(),
                    address: address.clone(),
                    classification: format!(
                        "SquadsV4Multisig({threshold}-of-{})",
                        voting_signers.len()
                    ),
                    cryptographic_domains: domains.into_iter().collect(),
                    detail: Some(detail_parts.join("; ")),
                });
                (policy, None)
            }
            ClassifiedAuthority::PqCustodyVault { address, vault, .. } => {
                let owner_fp = vault.owner_ml_dsa_44.fingerprint_hex();
                let owner_id = format!("mldsa44_owner:{}", &owner_fp[..12]);
                self.registry.insert(Principal::new(
                    owner_id.clone(),
                    ExposureStatus::Exposed,
                    [FailureDomain::LatticePq],
                ));
                self.pq_provenance.push((
                    owner_id.clone(),
                    PqEnforcementLevel::VerifiedFips204MlDsa44 {
                        pubkey_sha256: owner_fp,
                    },
                ));

                let mut domains = vec!["LatticePq(ML-DSA-44)".to_string()];
                let rec_policy = match vault.recovery_mode {
                    RecoveryPolicyMode::Classical2Of3Ed25519 => {
                        self.has_unresolved = true;
                        domains.push("Ed25519(unverified-recovery)".into());
                        None
                    }
                    RecoveryPolicyMode::HybridEd25519AndMlDsa44 => {
                        let rec_fp = vault.recovery_ml_dsa_44.fingerprint_hex();
                        let rec_id = format!("mldsa44_recovery:{}", &rec_fp[..12]);
                        self.registry.insert(Principal::new(
                            rec_id.clone(),
                            ExposureStatus::Exposed,
                            [FailureDomain::LatticePq],
                        ));
                        self.pq_provenance.push((
                            rec_id.clone(),
                            PqEnforcementLevel::VerifiedFips204MlDsa44 {
                                pubkey_sha256: rec_fp,
                            },
                        ));
                        Some(Policy::Signer(rec_id))
                    }
                };

                self.control_paths.push(ResolvedControlPath {
                    role: role.to_string(),
                    address: address.clone(),
                    classification: "PqCustodyVault(ML-DSA-44)".into(),
                    cryptographic_domains: domains,
                    detail: Some(format!(
                        "recovery_mode={:?}, nonce={}",
                        vault.recovery_mode, vault.nonce
                    )),
                });
                (Policy::Signer(owner_id), rec_policy)
            }
            ClassifiedAuthority::UnresolvedPda {
                address, reason, ..
            } => {
                self.has_unresolved = true;
                self.registry
                    .insert(Principal::new(address, ExposureStatus::Unknown, []));
                self.control_paths.push(ResolvedControlPath {
                    role: role.to_string(),
                    address: address.clone(),
                    classification: "UnresolvedPda".into(),
                    cryptographic_domains: Vec::new(),
                    detail: Some(reason.clone()),
                });
                (Policy::Signer(address.clone()), None)
            }
        }
    }
}

fn collect_domains_from_classified(c: &ClassifiedAuthority, out: &mut BTreeSet<String>) {
    match c {
        ClassifiedAuthority::ClassicalEd25519 { .. } => {
            out.insert("Ed25519".into());
        }
        ClassifiedAuthority::PqCustodyVault { .. } => {
            out.insert("LatticePq(ML-DSA-44)".into());
        }
        ClassifiedAuthority::SplMultisig { signers, .. }
        | ClassifiedAuthority::SquadsV4Multisig {
            voting_signers: signers,
            ..
        } => {
            for s in signers {
                collect_domains_from_classified(s, out);
            }
        }
        ClassifiedAuthority::UnresolvedPda { .. } => {
            out.insert("Unknown".into());
        }
    }
}

fn build_consistency(fetched: &[FetchedAccountSummary]) -> SnapshotConsistency {
    let min_slot = fetched.iter().map(|a| a.slot).min().unwrap_or(0);
    let max_slot = fetched.iter().map(|a| a.slot).max().unwrap_or(0);
    let slot_spread = max_slot.saturating_sub(min_slot);
    let is_single_slot = slot_spread == 0;
    let note = if fetched.len() <= 1 {
        format!("single account fetched at confirmed slot {max_slot}")
    } else if is_single_slot {
        format!(
            "all {} linked accounts observed at slot {max_slot}",
            fetched.len()
        )
    } else {
        format!(
            "non-atomic multi-slot scan across {} accounts (slots {}..={}, spread={} slots)",
            fetched.len(),
            min_slot,
            max_slot,
            slot_spread
        )
    };
    SnapshotConsistency {
        min_slot,
        max_slot,
        slot_spread,
        is_single_slot,
        note,
    }
}

fn has_ed25519_domain(path: &ResolvedControlPath) -> bool {
    path.cryptographic_domains
        .iter()
        .any(|d| d.starts_with("Ed25519"))
}

/// Synthesizes prioritized, quantitative hardening actions from the resolved control paths
/// and formal reachability analysis.
pub fn synthesize_remediations(
    target_pubkey: &str,
    target_kind: &str,
    control_paths: &[ResolvedControlPath],
    analysis: &AnalysisReport,
) -> Vec<RemediationStep> {
    let mut steps = Vec::new();
    let mut next_priority = 1u8;

    let observed = analysis.exposure.observed_loss;
    let exact_max = analysis.exposure.exact_maximum;

    for path in control_paths {
        if (path.role == "token_delegate" || path.role == "permanent_delegate")
            && has_ed25519_domain(path)
        {
            let is_perm = path.role == "permanent_delegate";
            steps.push(RemediationStep {
                priority: next_priority,
                action_id: if is_perm {
                    "REVOKE_OR_MIGRATE_PERMANENT_DELEGATE".into()
                } else {
                    "REVOKE_CLASSICAL_TOKEN_DELEGATE".into()
                },
                title: if is_perm {
                    "Migrate Token-2022 PermanentDelegate away from classical Ed25519".into()
                } else {
                    "Revoke classical Ed25519 SPL Token delegate approval".into()
                },
                target_address: target_pubkey.to_string(),
                rationale: format!(
                    "Delegate {} relies solely on Ed25519 ({}); a common-cause Ed25519 break allows immediate unauthorized outflow without owner approval.",
                    path.address, path.classification
                ),
                exposure_reduced_base_units: exact_max.or(Some(observed)),
                resulting_verdict_hint: "Eliminates delegate drain vector (INV-01 / INV-04)".into(),
            });
            next_priority += 1;
        }
    }

    for path in control_paths {
        if matches!(
            path.role.as_str(),
            "token_owner"
                | "wallet_owner"
                | "stake_withdrawer"
                | "mint_authority"
                | "freeze_authority"
        ) && has_ed25519_domain(path)
        {
            steps.push(RemediationStep {
                priority: next_priority,
                action_id: "MIGRATE_AUTHORITY_TO_PQ_VAULT".into(),
                title: format!(
                    "Migrate '{}' from {} to a FIPS 204 ML-DSA-44 (LYNC_PQ1) custody vault",
                    path.role, path.classification
                ),
                target_address: path.address.clone(),
                rationale: format!(
                    "Authority {} ({}) collapses completely under a single-domain Ed25519 compromise because all signers share the Ed25519 failure domain.",
                    path.address, path.classification
                ),
                exposure_reduced_base_units: exact_max.or(Some(observed)),
                resulting_verdict_hint: "PROTECTED UNDER MODEL (under Ed25519 failure domain)".into(),
            });
            next_priority += 1;
        }
    }

    for path in control_paths {
        if path.classification == "PqCustodyVault(ML-DSA-44)"
            && path
                .detail
                .as_deref()
                .unwrap_or("")
                .contains("Classical2Of3Ed25519")
        {
            steps.push(RemediationStep {
                priority: next_priority,
                action_id: "UPGRADE_PQ_VAULT_RECOVERY_TO_HYBRID".into(),
                title: "Upgrade LYNC_PQ1 recovery policy to HybridEd25519AndMlDsa44".into(),
                target_address: path.address.clone(),
                rationale: "Primary spending is ML-DSA-44 protected, but classical 2-of-3 Ed25519 recovery can still rotate the vault owner under an Ed25519 break (INV-02 / INV-03).".into(),
                exposure_reduced_base_units: exact_max.or(Some(observed)),
                resulting_verdict_hint: "PROTECTED UNDER MODEL".into(),
            });
            next_priority += 1;
        }
    }

    for path in control_paths {
        if path.role.ends_with(".config_authority") {
            steps.push(RemediationStep {
                priority: next_priority,
                action_id: "REMOVE_SQUADS_CONFIG_AUTHORITY".into(),
                title: "Set Squads v4 Multisig config_authority to Pubkey::default() (autonomous)"
                    .into(),
                target_address: path.address.clone(),
                rationale: "A non-zero config_authority can unilaterally modify Squads members or lower the approval threshold without a multisig vote.".into(),
                exposure_reduced_base_units: None,
                resulting_verdict_hint: "Removes unilateral governance override".into(),
            });
            next_priority += 1;
        }
    }

    for path in control_paths {
        if path.role == "upgrade_authority" && has_ed25519_domain(path) {
            steps.push(RemediationStep {
                priority: next_priority,
                action_id: "HARDEN_PROGRAM_UPGRADE_AUTHORITY".into(),
                title: "Transfer BPF program upgrade_authority to PQ governance PDA or make immutable"
                    .into(),
                target_address: path.address.clone(),
                rationale: "A classical Ed25519 upgrade_authority can replace program bytecode and bypass custody invariants.".into(),
                exposure_reduced_base_units: None,
                resulting_verdict_hint: "Eliminates UpgradeBypassCustody vector".into(),
            });
            next_priority += 1;
        }
    }

    for path in control_paths {
        if path.classification == "UnresolvedPda" {
            steps.push(RemediationStep {
                priority: next_priority,
                action_id: "RESOLVE_OFF_CURVE_PDA_CONTROLLER".into(),
                title: format!(
                    "Supply Squads v4 multisig PDA or custom program model for '{}'",
                    path.role
                ),
                target_address: path.address.clone(),
                rationale: format!(
                    "Off-curve PDA {} ({}) cannot be verified from a single account fetch; re-run with `--squads-multisig <MULTISIG_PDA>` if controlled by Squads v4.",
                    path.address,
                    path.detail.as_deref().unwrap_or("unmodeled program")
                ),
                exposure_reduced_base_units: None,
                resulting_verdict_hint: "Resolves UNKNOWN verdict into exact exposure bounds".into(),
            });
            next_priority += 1;
        }
    }

    if steps.is_empty() && target_kind != "UnallocatedOnCurve" {
        steps.push(RemediationStep {
            priority: 1,
            action_id: "NO_ACTION_REQUIRED".into(),
            title: "No classical Ed25519 single-domain exposure paths detected in modeled graph"
                .into(),
            target_address: target_pubkey.to_string(),
            rationale: "All resolved control paths require independent post-quantum (ML-DSA-44) approval or are permanently renounced.".into(),
            exposure_reduced_base_units: Some(0),
            resulting_verdict_hint: analysis.verdict.as_str().to_string(),
        });
    }

    steps
}

impl LiveScanReport {
    fn with_synthesized_remediations(mut self) -> Self {
        self.remediations = synthesize_remediations(
            &self.target_pubkey,
            &self.target_kind,
            &self.control_paths,
            &self.analysis,
        );
        self
    }
}

/// Fetches a target Solana account and recursively resolves its linked authorities & Mint/ProgramData
/// dependencies into a formal Lynceus reachability analysis report.
pub fn scan_solana_account<F: AccountFetcher>(
    target_pubkey: &str,
    cluster_label: &str,
    raw_fetcher: &F,
    options: &ScanOptions,
) -> Result<LiveScanReport, RpcError> {
    let cached_fetcher = CachingAccountFetcher::new(raw_fetcher);
    let fetcher = &cached_fetcher;
    let target_acc = fetcher.fetch_account(target_pubkey)?;
    let mut acc = ScanAccumulator::new();
    acc.record_account("target", &target_acc);

    let scenario = FailureScenario::new([FailureDomain::Ed25519], []);
    let actions = vec![
        Action::TransferViaOwner,
        Action::TransferViaDelegate,
        Action::RecoveryReplaceOwner {
            new_owner_policy: Policy::Signer("attacker".into()),
        },
        Action::UpgradeBypassCustody,
    ];

    match dispatch_fetched_account(&target_acc, &options.dispatch) {
        DispatchedAccount::SplTokenAccount { program_id, parsed } => scan_spl_token_target(
            target_pubkey,
            cluster_label,
            &program_id,
            &parsed,
            fetcher,
            options,
            &mut acc,
            &actions,
            &scenario,
        ),
        DispatchedAccount::SplMintAccount { program_id, parsed } => scan_spl_mint_target(
            target_pubkey,
            cluster_label,
            &program_id,
            &parsed,
            fetcher,
            options,
            &mut acc,
            &actions,
            &scenario,
        ),
        DispatchedAccount::StakeAccount { lamports, parsed } => scan_stake_target(
            target_pubkey,
            cluster_label,
            lamports,
            &parsed,
            fetcher,
            options,
            &mut acc,
            &actions,
            &scenario,
        ),
        DispatchedAccount::UpgradeableProgram {
            programdata_address,
        } => {
            let pd_acc = fetcher.fetch_account(&programdata_address)?;
            acc.record_account("program_data", &pd_acc);
            match dispatch_fetched_account(&pd_acc, &options.dispatch) {
                DispatchedAccount::UpgradeableProgramData(pd) => scan_program_data_target(
                    target_pubkey,
                    cluster_label,
                    "UpgradeableProgram",
                    pd.upgrade_authority.as_deref(),
                    fetcher,
                    options,
                    &mut acc,
                    &actions,
                    &scenario,
                ),
                _ => {
                    acc.has_unresolved = true;
                    finalize_unknown_report(
                        target_pubkey,
                        cluster_label,
                        "UpgradeableProgram(invalid_programdata)",
                        "SOL",
                        9,
                        None,
                        None,
                        &mut acc,
                        &actions,
                        &scenario,
                    )
                }
            }
        }
        DispatchedAccount::UpgradeableProgramData(pd) => scan_program_data_target(
            target_pubkey,
            cluster_label,
            "UpgradeableProgramData",
            pd.upgrade_authority.as_deref(),
            fetcher,
            options,
            &mut acc,
            &actions,
            &scenario,
        ),
        DispatchedAccount::SystemWalletOnCurve { lamports } => {
            let (owner_policy, rec_policy) =
                acc.classify_and_bind("wallet_owner", target_pubkey, fetcher, &options.dispatch)?;
            let mut state = SystemState::new(lamports, owner_policy);
            state.recovery_policy = rec_policy;
            state.has_unresolved_controller = acc.has_unresolved;
            let analysis = explore_reachability(
                state,
                &actions,
                &acc.registry,
                &scenario,
                SearchLimits::default(),
            )
            .expect("generated live scan policy is valid");
            Ok(LiveScanReport {
                target_pubkey: target_pubkey.to_string(),
                cluster: cluster_label.to_string(),
                target_kind: "SystemWalletOnCurve".into(),
                asset_symbol: "SOL".into(),
                asset_decimals: 9,
                verified_mint: None,
                snapshot_consistency: build_consistency(&acc.fetched),
                fetched_accounts: acc.fetched,
                control_paths: acc.control_paths,
                stake_breakdown: None,
                pq_provenance: acc.pq_provenance,
                remediations: Vec::new(),
                analysis,
            }
            .with_synthesized_remediations())
        }
        DispatchedAccount::UnallocatedOnCurve => {
            let (owner_policy, _) = acc.classify_and_bind(
                "unallocated_address",
                target_pubkey,
                fetcher,
                &options.dispatch,
            )?;
            let state = SystemState::new(0, owner_policy);
            let analysis = explore_reachability(
                state,
                &actions,
                &acc.registry,
                &scenario,
                SearchLimits::default(),
            )
            .expect("generated live scan policy is valid");
            Ok(LiveScanReport {
                target_pubkey: target_pubkey.to_string(),
                cluster: cluster_label.to_string(),
                target_kind: "UnallocatedOnCurve".into(),
                asset_symbol: "SOL".into(),
                asset_decimals: 9,
                verified_mint: None,
                snapshot_consistency: build_consistency(&acc.fetched),
                fetched_accounts: acc.fetched,
                control_paths: acc.control_paths,
                stake_breakdown: None,
                pq_provenance: acc.pq_provenance,
                remediations: Vec::new(),
                analysis,
            }
            .with_synthesized_remediations())
        }
        other => {
            acc.has_unresolved = true;
            let kind_label = match other {
                DispatchedAccount::SystemOffCurvePda { .. } => "SystemOffCurvePda",
                DispatchedAccount::UnallocatedOffCurve => "UnallocatedOffCurvePda",
                DispatchedAccount::CustomProgramAccount { owner_program, .. } => {
                    acc.control_paths.push(ResolvedControlPath {
                        role: "owning_program".into(),
                        address: owner_program,
                        classification: "UnmodeledProgram".into(),
                        cryptographic_domains: Vec::new(),
                        detail: Some("custom program control flow is not modeled".into()),
                    });
                    "CustomProgramAccount"
                }
                DispatchedAccount::UnsupportedOrAmbiguous { reason } => {
                    acc.control_paths.push(ResolvedControlPath {
                        role: "target_validation".into(),
                        address: target_pubkey.to_string(),
                        classification: "UnsupportedOrAmbiguous".into(),
                        cryptographic_domains: Vec::new(),
                        detail: Some(reason),
                    });
                    "UnsupportedOrAmbiguous"
                }
                DispatchedAccount::NativeProgram => "NativeProgram",
                DispatchedAccount::InvalidAddress => "InvalidAddress",
                _ => "UnresolvedAccount",
            };
            finalize_unknown_report(
                target_pubkey,
                cluster_label,
                kind_label,
                "SOL",
                9,
                None,
                None,
                &mut acc,
                &actions,
                &scenario,
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_spl_token_target<F: AccountFetcher>(
    target_pubkey: &str,
    cluster_label: &str,
    token_program_id: &str,
    token: &ParsedTokenAccount,
    fetcher: &F,
    options: &ScanOptions,
    acc: &mut ScanAccumulator,
    actions: &[Action],
    scenario: &FailureScenario,
) -> Result<LiveScanReport, RpcError> {
    if token.has_unsupported_extensions {
        acc.has_unresolved = true;
    }

    // Prefetch linked owner, mint, delegate, close_authority, and optional Squads multisig atomically
    let mut batch_keys: Vec<&str> = vec![token.owner.as_str(), token.mint.as_str()];
    if let Some(del) = &token.delegate {
        batch_keys.push(del.as_str());
    }
    if let Some(ca) = &token.close_authority {
        batch_keys.push(ca.as_str());
    }
    if let Some(pd) = &token.permanent_delegate {
        batch_keys.push(pd.as_str());
    }
    if let Some(sqds) = &options.dispatch.squads_multisig {
        batch_keys.push(sqds.as_str());
    }
    fetcher.prefetch(&batch_keys)?;

    // 1. Resolve token owner
    let (owner_policy, rec_policy) =
        acc.classify_and_bind("token_owner", &token.owner, fetcher, &options.dispatch)?;

    // 2. Fetch and validate linked Mint
    let mint_acc = fetcher.fetch_account(&token.mint)?;
    acc.record_account("linked_mint", &mint_acc);

    let mut decimals = 0u8;
    let mut verified_mint = None;
    let mut mint_perm_delegate: Option<String> = None;

    if mint_acc.exists && mint_acc.owner == token_program_id {
        if let DispatchedAccount::SplMintAccount { parsed: mint, .. } =
            dispatch_fetched_account(&mint_acc, &options.dispatch)
        {
            decimals = mint.decimals;
            verified_mint = Some(token.mint.clone());
            if mint.has_unsupported_extensions {
                acc.has_unresolved = true;
            }
            resolve_mint_governance_paths(&mint, fetcher, options, acc)?;
            mint_perm_delegate = mint.permanent_delegate;
        } else {
            acc.has_unresolved = true;
        }
    } else {
        acc.has_unresolved = true;
    }

    // 3. Resolve close_authority if present
    if let Some(close_auth) = &token.close_authority {
        let _ = acc.classify_and_bind(
            "token_close_authority",
            close_auth,
            fetcher,
            &options.dispatch,
        )?;
    }

    // 4. Resolve effective delegate (Mint/Account PermanentDelegate supersedes ordinary delegate)
    let effective_perm_delegate = mint_perm_delegate.or_else(|| token.permanent_delegate.clone());
    let mut state = SystemState::new(token.amount, owner_policy);
    state.recovery_policy = rec_policy;

    if let Some(perm_del) = effective_perm_delegate {
        let (del_pol, _) =
            acc.classify_and_bind("permanent_delegate", &perm_del, fetcher, &options.dispatch)?;
        state.delegate_policy = Some(del_pol);
        state.delegate_allowance = token.amount;
        state.initial_delegate_allowance = token.amount;
    } else if let Some(del) = &token.delegate {
        let (del_pol, _) =
            acc.classify_and_bind("token_delegate", del, fetcher, &options.dispatch)?;
        let capped = token.delegated_amount.min(token.amount);
        if capped > 0 {
            state.delegate_policy = Some(del_pol);
            state.delegate_allowance = capped;
            state.initial_delegate_allowance = capped;
        }
    }

    state.has_unresolved_controller = acc.has_unresolved;
    let analysis = explore_reachability(
        state,
        actions,
        &acc.registry,
        scenario,
        SearchLimits::default(),
    )
    .expect("generated token scan policy is valid");

    let symbol = verified_mint
        .as_deref()
        .map(known_verified_mint_symbol)
        .unwrap_or("TOKEN")
        .to_string();

    Ok(LiveScanReport {
        target_pubkey: target_pubkey.to_string(),
        cluster: cluster_label.to_string(),
        target_kind: "SplTokenAccount".into(),
        asset_symbol: symbol,
        asset_decimals: decimals,
        verified_mint,
        snapshot_consistency: build_consistency(&acc.fetched),
        fetched_accounts: acc.fetched.clone(),
        control_paths: acc.control_paths.clone(),
        stake_breakdown: None,
        pq_provenance: acc.pq_provenance.clone(),
        remediations: Vec::new(),
        analysis,
    }
    .with_synthesized_remediations())
}

fn resolve_mint_governance_paths<F: AccountFetcher>(
    mint: &ParsedMintAccount,
    fetcher: &F,
    options: &ScanOptions,
    acc: &mut ScanAccumulator,
) -> Result<Vec<Policy>, RpcError> {
    let mut policies = Vec::new();
    if let Some(ma) = &mint.mint_authority {
        let (p, _) = acc.classify_and_bind("mint_authority", ma, fetcher, &options.dispatch)?;
        policies.push(p);
    }
    if let Some(fa) = &mint.freeze_authority {
        let (p, _) = acc.classify_and_bind("freeze_authority", fa, fetcher, &options.dispatch)?;
        policies.push(p);
    }
    if let Some(ca) = &mint.mint_close_authority {
        let (p, _) =
            acc.classify_and_bind("mint_close_authority", ca, fetcher, &options.dispatch)?;
        policies.push(p);
    }
    Ok(policies)
}

#[allow(clippy::too_many_arguments)]
fn scan_spl_mint_target<F: AccountFetcher>(
    target_pubkey: &str,
    cluster_label: &str,
    _program_id: &str,
    mint: &ParsedMintAccount,
    fetcher: &F,
    options: &ScanOptions,
    acc: &mut ScanAccumulator,
    actions: &[Action],
    scenario: &FailureScenario,
) -> Result<LiveScanReport, RpcError> {
    if mint.has_unsupported_extensions {
        acc.has_unresolved = true;
    }

    let mut mint_batch: Vec<&str> = Vec::new();
    if let Some(ma) = &mint.mint_authority {
        mint_batch.push(ma.as_str());
    }
    if let Some(fa) = &mint.freeze_authority {
        mint_batch.push(fa.as_str());
    }
    if let Some(ca) = &mint.mint_close_authority {
        mint_batch.push(ca.as_str());
    }
    if let Some(pd) = &mint.permanent_delegate {
        mint_batch.push(pd.as_str());
    }
    if let Some(sqds) = &options.dispatch.squads_multisig {
        mint_batch.push(sqds.as_str());
    }
    fetcher.prefetch(&mint_batch)?;

    let mut authority_policies = resolve_mint_governance_paths(mint, fetcher, options, acc)?;
    if let Some(pd) = &mint.permanent_delegate {
        let (p, _) =
            acc.classify_and_bind("mint_permanent_delegate", pd, fetcher, &options.dispatch)?;
        authority_policies.push(p);
    }

    let (owner_policy, recovery_policy) = if authority_policies.is_empty() {
        acc.registry.insert(Principal::new(
            "renounced_mint",
            ExposureStatus::Unexposed,
            [],
        ));
        (Policy::Signer("renounced_mint".into()), None)
    } else if authority_policies.len() == 1 {
        let pol = authority_policies.remove(0);
        (pol.clone(), Some(pol))
    } else {
        let pol = Policy::Any(authority_policies);
        (pol.clone(), Some(pol))
    };

    let mut state = SystemState::new(mint.supply, owner_policy);
    state.recovery_policy = recovery_policy;
    state.has_unresolved_controller = acc.has_unresolved;

    let analysis = explore_reachability(
        state,
        actions,
        &acc.registry,
        scenario,
        SearchLimits::default(),
    )
    .expect("generated mint scan policy is valid");

    Ok(LiveScanReport {
        target_pubkey: target_pubkey.to_string(),
        cluster: cluster_label.to_string(),
        target_kind: "SplMintAccount".into(),
        asset_symbol: known_verified_mint_symbol(target_pubkey).to_string(),
        asset_decimals: mint.decimals,
        verified_mint: Some(target_pubkey.to_string()),
        snapshot_consistency: build_consistency(&acc.fetched),
        fetched_accounts: acc.fetched.clone(),
        control_paths: acc.control_paths.clone(),
        stake_breakdown: None,
        pq_provenance: acc.pq_provenance.clone(),
        remediations: Vec::new(),
        analysis,
    }
    .with_synthesized_remediations())
}

#[allow(clippy::too_many_arguments)]
fn scan_stake_target<F: AccountFetcher>(
    target_pubkey: &str,
    cluster_label: &str,
    lamports: u64,
    stake: &ParsedStakeAccount,
    fetcher: &F,
    options: &ScanOptions,
    acc: &mut ScanAccumulator,
    actions: &[Action],
    scenario: &FailureScenario,
) -> Result<LiveScanReport, RpcError> {
    let mut stake_batch: Vec<&str> = vec![stake.withdrawer.as_str(), stake.staker.as_str()];
    if let Some(cust) = &stake.lockup_custodian {
        stake_batch.push(cust.as_str());
    }
    if let Some(sqds) = &options.dispatch.squads_multisig {
        stake_batch.push(sqds.as_str());
    }
    fetcher.prefetch(&stake_batch)?;

    let (withdrawer_policy, rec_policy) = acc.classify_and_bind(
        "stake_withdrawer",
        &stake.withdrawer,
        fetcher,
        &options.dispatch,
    )?;
    let _ = acc.classify_and_bind("stake_staker", &stake.staker, fetcher, &options.dispatch)?;

    let is_locked = stake.is_locked_at(options.current_unix_timestamp, options.current_epoch);
    let mut effective_withdrawer_policy = withdrawer_policy;

    if is_locked {
        if let Some(custodian) = &stake.lockup_custodian {
            let (cust_pol, _) = acc.classify_and_bind(
                "stake_lockup_custodian",
                custodian,
                fetcher,
                &options.dispatch,
            )?;
            effective_withdrawer_policy = Policy::All(vec![effective_withdrawer_policy, cust_pol]);
        } else {
            acc.registry.insert(Principal::new(
                "unbypassable_time_lockup",
                ExposureStatus::Unexposed,
                [],
            ));
            effective_withdrawer_policy = Policy::All(vec![
                effective_withdrawer_policy,
                Policy::Signer("unbypassable_time_lockup".into()),
            ]);
        }
    }

    let (immediately_withdrawable, recoverable_after_cooldown) = match stake.variant {
        StakeAccountVariant::Initialized => {
            if is_locked {
                (0, lamports)
            } else {
                (lamports, 0)
            }
        }
        StakeAccountVariant::Stake => {
            let locked_in_stake = stake
                .rent_exempt_reserve
                .saturating_add(stake.delegated_stake);
            let excess = lamports.saturating_sub(locked_in_stake);
            if is_locked {
                (0, lamports)
            } else {
                (excess, lamports.saturating_sub(excess))
            }
        }
    };

    // Without StakeHistory / epoch cooldown timing, delegated stake requires cooldown before withdrawal;
    // model immediate withdrawable balance directly and retain full lamports as conservative upper bound.
    if recoverable_after_cooldown > 0 {
        acc.has_unresolved = true;
    }

    let mut state = SystemState::new(immediately_withdrawable, effective_withdrawer_policy);
    state.recovery_policy = rec_policy;
    state.has_unresolved_controller = acc.has_unresolved;

    let mut analysis = explore_reachability(
        state,
        actions,
        &acc.registry,
        scenario,
        SearchLimits::default(),
    )
    .expect("generated stake scan policy is valid");
    analysis.exposure.closed_upper_bound = lamports;

    let breakdown = StakeExposureBreakdown {
        total_lamports: lamports,
        rent_exempt_reserve: stake.rent_exempt_reserve,
        delegated_stake: stake.delegated_stake,
        immediately_withdrawable_lamports: immediately_withdrawable,
        recoverable_after_cooldown_lamports: recoverable_after_cooldown,
        is_locked,
        lockup_epoch: stake.lockup_epoch,
        lockup_unix_timestamp: stake.lockup_unix_timestamp,
    };

    Ok(LiveScanReport {
        target_pubkey: target_pubkey.to_string(),
        cluster: cluster_label.to_string(),
        target_kind: "StakeAccount".into(),
        asset_symbol: "SOL".into(),
        asset_decimals: 9,
        verified_mint: None,
        snapshot_consistency: build_consistency(&acc.fetched),
        fetched_accounts: acc.fetched.clone(),
        control_paths: acc.control_paths.clone(),
        stake_breakdown: Some(breakdown),
        pq_provenance: acc.pq_provenance.clone(),
        remediations: Vec::new(),
        analysis,
    }
    .with_synthesized_remediations())
}

#[allow(clippy::too_many_arguments)]
fn scan_program_data_target<F: AccountFetcher>(
    target_pubkey: &str,
    cluster_label: &str,
    kind_label: &str,
    upgrade_authority: Option<&str>,
    fetcher: &F,
    options: &ScanOptions,
    acc: &mut ScanAccumulator,
    actions: &[Action],
    scenario: &FailureScenario,
) -> Result<LiveScanReport, RpcError> {
    acc.registry.insert(Principal::new(
        "immutable_program_custody",
        ExposureStatus::Unexposed,
        [],
    ));
    let mut state = SystemState::new(1, Policy::Signer("immutable_program_custody".into()));

    if let Some(upg_auth) = upgrade_authority {
        let (upg_policy, _) =
            acc.classify_and_bind("upgrade_authority", upg_auth, fetcher, &options.dispatch)?;
        state.upgrade_policy = Some(upg_policy);
        state.upgrade_bypasses_custody = options.upgrade_bypasses_custody;
    } else {
        acc.control_paths.push(ResolvedControlPath {
            role: "upgrade_authority".into(),
            address: "None (immutable)".into(),
            classification: "ImmutableProgram".into(),
            cryptographic_domains: Vec::new(),
            detail: Some("upgrade authority permanently renounced".into()),
        });
    }

    state.has_unresolved_controller = acc.has_unresolved;
    let analysis = explore_reachability(
        state,
        actions,
        &acc.registry,
        scenario,
        SearchLimits::default(),
    )
    .expect("generated upgradeable program scan policy is valid");

    Ok(LiveScanReport {
        target_pubkey: target_pubkey.to_string(),
        cluster: cluster_label.to_string(),
        target_kind: kind_label.into(),
        asset_symbol: "PROGRAM_AUTHORITY".into(),
        asset_decimals: 0,
        verified_mint: None,
        snapshot_consistency: build_consistency(&acc.fetched),
        fetched_accounts: acc.fetched.clone(),
        control_paths: acc.control_paths.clone(),
        stake_breakdown: None,
        pq_provenance: acc.pq_provenance.clone(),
        remediations: Vec::new(),
        analysis,
    }
    .with_synthesized_remediations())
}

#[allow(clippy::too_many_arguments)]
fn finalize_unknown_report(
    target_pubkey: &str,
    cluster_label: &str,
    kind_label: &str,
    symbol: &str,
    decimals: u8,
    verified_mint: Option<String>,
    stake_breakdown: Option<StakeExposureBreakdown>,
    acc: &mut ScanAccumulator,
    actions: &[Action],
    scenario: &FailureScenario,
) -> Result<LiveScanReport, RpcError> {
    acc.registry
        .insert(Principal::new(target_pubkey, ExposureStatus::Unknown, []));
    let mut state = SystemState::new(0, Policy::Signer(target_pubkey.to_string()));
    state.has_unresolved_controller = true;
    let analysis = explore_reachability(
        state,
        actions,
        &acc.registry,
        scenario,
        SearchLimits::default(),
    )
    .expect("generated unknown scan policy is valid");
    Ok(LiveScanReport {
        target_pubkey: target_pubkey.to_string(),
        cluster: cluster_label.to_string(),
        target_kind: kind_label.into(),
        asset_symbol: symbol.into(),
        asset_decimals: decimals,
        verified_mint,
        snapshot_consistency: build_consistency(&acc.fetched),
        fetched_accounts: acc.fetched.clone(),
        control_paths: acc.control_paths.clone(),
        stake_breakdown,
        pq_provenance: acc.pq_provenance.clone(),
        remediations: Vec::new(),
        analysis,
    }
    .with_synthesized_remediations())
}

/// Formats a `LiveScanReport` as an operator-grade human-readable security audit report.
pub fn format_live_scan_human_report(report: &LiveScanReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "=== LYNCEUS LIVE SOLANA RPC SECURITY SCAN ===");
    let _ = writeln!(out, "Target Account:   {}", report.target_pubkey);
    let _ = writeln!(out, "Cluster:          {}", report.cluster);
    let _ = writeln!(out, "Account Kind:     {}", report.target_kind);
    if let Some(mint) = &report.verified_mint {
        let _ = writeln!(
            out,
            "Verified Mint:    {} ({}, {} decimals)",
            mint, report.asset_symbol, report.asset_decimals
        );
    }
    let _ = writeln!(
        out,
        "Snapshot Slots:   {}",
        report.snapshot_consistency.note
    );
    let _ = writeln!(
        out,
        "Verdict:          {}",
        report.analysis.verdict.as_str()
    );

    if report.target_kind != "UpgradeableProgram" && report.target_kind != "UpgradeableProgramData"
    {
        let _ = writeln!(
            out,
            "Observed Loss:    {}",
            format_token_amount(
                report.analysis.exposure.observed_loss,
                report.asset_decimals,
                &report.asset_symbol
            )
        );
        match report.analysis.exposure.exact_maximum {
            Some(exact) => {
                let _ = writeln!(
                    out,
                    "Exact Max Loss:   {}",
                    format_token_amount(exact, report.asset_decimals, &report.asset_symbol)
                );
            }
            None => {
                let _ = writeln!(
                    out,
                    "Exact Max Loss:   UNBOUNDED / INCOMPLETE (upper bound: {})",
                    format_token_amount(
                        report.analysis.exposure.closed_upper_bound,
                        report.asset_decimals,
                        &report.asset_symbol
                    )
                );
            }
        }
    }

    if let Some(sb) = &report.stake_breakdown {
        let _ = writeln!(out, "\n--- STAKE EXPOSURE BREAKDOWN ---");
        let _ = writeln!(
            out,
            "  Total Lamports:               {}",
            format_token_amount(sb.total_lamports, 9, "SOL")
        );
        let _ = writeln!(
            out,
            "  Immediately Withdrawable:     {}",
            format_token_amount(sb.immediately_withdrawable_lamports, 9, "SOL")
        );
        let _ = writeln!(
            out,
            "  Recoverable After Cooldown:   {}",
            format_token_amount(sb.recoverable_after_cooldown_lamports, 9, "SOL")
        );
        let _ = writeln!(
            out,
            "  Lockup Active:                {} (epoch={}, unix_ts={})",
            sb.is_locked, sb.lockup_epoch, sb.lockup_unix_timestamp
        );
    }

    let _ = writeln!(out, "\n--- RESOLVED AUTHORITY & CONTROL PATHS ---");
    for path in &report.control_paths {
        let domains = if path.cryptographic_domains.is_empty() {
            "none".to_string()
        } else {
            path.cryptographic_domains.join(", ")
        };
        let _ = writeln!(
            out,
            "  - {:<24} {} -> {} [domains: {}]",
            path.role, path.address, path.classification, domains
        );
        if let Some(detail) = &path.detail {
            let _ = writeln!(out, "      note: {detail}");
        }
    }

    if !report.pq_provenance.is_empty() {
        let _ = writeln!(out, "\n--- VERIFIED POST-QUANTUM PROVENANCE ---");
        for (id, level) in &report.pq_provenance {
            let _ = writeln!(out, "  - {id}: {level:?}");
        }
    }

    if !report.remediations.is_empty() {
        let _ = writeln!(out, "\n--- RECOMMENDED REMEDIATION PLAN ---");
        for step in &report.remediations {
            let savings = match step.exposure_reduced_base_units {
                Some(amt)
                    if report.target_kind != "UpgradeableProgram"
                        && report.target_kind != "UpgradeableProgramData" =>
                {
                    format!(
                        " [reduces exposure by {}]",
                        format_token_amount(amt, report.asset_decimals, &report.asset_symbol)
                    )
                }
                _ => String::new(),
            };
            let _ = writeln!(
                out,
                "  {}. [{}] {}{}",
                step.priority, step.action_id, step.title, savings
            );
            let _ = writeln!(out, "      target: {}", step.target_address);
            let _ = writeln!(out, "      why:    {}", step.rationale);
        }
    }

    out
}

#[cfg(test)]
mod live_scan_tests {
    use super::*;
    use crate::evidence::Verdict;
    use crate::pq::MlDsa44Keypair;
    use crate::solana::adapter::{
        PROGRAM_DATA_HEADER_LEN, SPL_MINT_ACCOUNT_LEN, SPL_MULTISIG_ACCOUNT_LEN,
        SPL_TOKEN_ACCOUNT_LEN, STAKE_ACCOUNT_LEN,
    };
    use crate::solana::dispatch::BPF_UPGRADEABLE_PROGRAM_ACCOUNT_LEN;
    use crate::solana::pq_custody::PqCustodyVaultAccount;
    use crate::solana::rpc::{
        InMemoryAccountFetcher, BPF_LOADER_UPGRADEABLE_ID, SPL_TOKEN_PROGRAM_ID, STAKE_PROGRAM_ID,
        TOKEN_2022_PROGRAM_ID,
    };
    use solana_address::Address;
    use solana_keypair::Keypair;
    use solana_signer::Signer;

    const DEVNET_USDC_MINT: &str = "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU";

    fn mint_bytes(
        mint_auth: Option<[u8; 32]>,
        supply: u64,
        decimals: u8,
        freeze_auth: Option<[u8; 32]>,
    ) -> Vec<u8> {
        let mut buf = vec![0u8; SPL_MINT_ACCOUNT_LEN];
        if let Some(pk) = mint_auth {
            buf[0..4].copy_from_slice(&1u32.to_le_bytes());
            buf[4..36].copy_from_slice(&pk);
        }
        buf[36..44].copy_from_slice(&supply.to_le_bytes());
        buf[44] = decimals;
        buf[45] = 1;
        if let Some(pk) = freeze_auth {
            buf[46..50].copy_from_slice(&1u32.to_le_bytes());
            buf[50..82].copy_from_slice(&pk);
        }
        buf
    }

    fn token_bytes(
        mint: [u8; 32],
        owner: [u8; 32],
        amount: u64,
        delegate: Option<([u8; 32], u64)>,
    ) -> Vec<u8> {
        let mut buf = vec![0u8; SPL_TOKEN_ACCOUNT_LEN];
        buf[0..32].copy_from_slice(&mint);
        buf[32..64].copy_from_slice(&owner);
        buf[64..72].copy_from_slice(&amount.to_le_bytes());
        if let Some((del, allowance)) = delegate {
            buf[72..76].copy_from_slice(&1u32.to_le_bytes());
            buf[76..108].copy_from_slice(&del);
            buf[121..129].copy_from_slice(&allowance.to_le_bytes());
        }
        buf[108] = 1;
        buf
    }

    fn multisig_bytes(m: u8, signers: &[[u8; 32]]) -> Vec<u8> {
        let mut buf = vec![0u8; SPL_MULTISIG_ACCOUNT_LEN];
        buf[0] = m;
        buf[1] = signers.len() as u8;
        buf[2] = 1;
        for (i, s) in signers.iter().enumerate() {
            buf[3 + i * 32..3 + (i + 1) * 32].copy_from_slice(s);
        }
        buf
    }

    #[test]
    fn r06_and_r20_scan_spl_token_and_mint_governance_authorities() {
        let mut store = InMemoryAccountFetcher::new(1000);
        let mint_pk = crate::solana::decode_base58_pubkey(DEVNET_USDC_MINT).unwrap();
        let mint_auth = Keypair::new().pubkey().to_bytes();
        let freeze_auth = Keypair::new().pubkey().to_bytes();
        let owner = Keypair::new().pubkey().to_bytes();
        let token_addr = Keypair::new().pubkey().to_string();

        store.insert(FetchedAccount {
            pubkey: DEVNET_USDC_MINT.into(),
            slot: 1000,
            exists: true,
            lamports: 1_461_600,
            owner: SPL_TOKEN_PROGRAM_ID.into(),
            executable: false,
            data: mint_bytes(Some(mint_auth), 5_000_000_000_000, 6, Some(freeze_auth)),
            rent_epoch: Some(0),
        });
        store.insert(FetchedAccount {
            pubkey: token_addr.clone(),
            slot: 1000,
            exists: true,
            lamports: 2_039_280,
            owner: SPL_TOKEN_PROGRAM_ID.into(),
            executable: false,
            data: token_bytes(mint_pk, owner, 1_000_000_000_000, None),
            rent_epoch: Some(0),
        });

        let report =
            scan_solana_account(&token_addr, "test-cluster", &store, &ScanOptions::default())
                .unwrap();
        assert_eq!(report.analysis.verdict, Verdict::Vulnerable);
        assert_eq!(
            report.analysis.exposure.exact_maximum,
            Some(1_000_000_000_000)
        );
        assert_eq!(report.asset_symbol, "USDC");
        assert_eq!(report.asset_decimals, 6);
        assert!(report
            .control_paths
            .iter()
            .any(|p| p.role == "mint_authority"));
        assert!(report
            .control_paths
            .iter()
            .any(|p| p.role == "freeze_authority"));
    }

    #[test]
    fn r07_scan_spl_multisig_2_of_3_ed25519_collapses_under_common_domain() {
        let mut store = InMemoryAccountFetcher::new(1000);
        let mint = Keypair::new().pubkey().to_bytes();
        let s1 = Keypair::new().pubkey().to_bytes();
        let s2 = Keypair::new().pubkey().to_bytes();
        let s3 = Keypair::new().pubkey().to_bytes();
        let ms_addr = Keypair::new().pubkey().to_bytes();
        let token_addr = Keypair::new().pubkey().to_string();

        store.insert(FetchedAccount {
            pubkey: crate::solana::encode_base58(&mint),
            slot: 1000,
            exists: true,
            lamports: 1_461_600,
            owner: SPL_TOKEN_PROGRAM_ID.into(),
            executable: false,
            data: mint_bytes(None, 10_000_000, 6, None),
            rent_epoch: Some(0),
        });
        store.insert(FetchedAccount {
            pubkey: crate::solana::encode_base58(&ms_addr),
            slot: 1000,
            exists: true,
            lamports: 2_000_000,
            owner: SPL_TOKEN_PROGRAM_ID.into(),
            executable: false,
            data: multisig_bytes(2, &[s1, s2, s3]),
            rent_epoch: Some(0),
        });
        store.insert(FetchedAccount {
            pubkey: token_addr.clone(),
            slot: 1000,
            exists: true,
            lamports: 2_039_280,
            owner: SPL_TOKEN_PROGRAM_ID.into(),
            executable: false,
            data: token_bytes(mint, ms_addr, 500_000_000, None),
            rent_epoch: Some(0),
        });

        let report =
            scan_solana_account(&token_addr, "test-cluster", &store, &ScanOptions::default())
                .unwrap();
        assert_eq!(report.analysis.verdict, Verdict::Vulnerable);
        assert_eq!(report.analysis.exposure.exact_maximum, Some(500_000_000));
    }

    #[test]
    fn r08_and_r15_scan_verified_pq_vault_with_and_without_delegate_and_deterministic_json() {
        let mut store = InMemoryAccountFetcher::new(2000);
        let pq_prog = Keypair::new().pubkey().to_string();
        let vault_addr = Keypair::new().pubkey().to_bytes();
        let mint = Keypair::new().pubkey().to_bytes();
        let delegate = Keypair::new().pubkey().to_bytes();
        let token_addr = Keypair::new().pubkey().to_string();

        let owner_kp = MlDsa44Keypair::generate().unwrap();
        let rec_kp = MlDsa44Keypair::generate().unwrap();
        let vault = PqCustodyVaultAccount {
            owner_ml_dsa_44: owner_kp.verifying_key().clone(),
            recovery_mode: RecoveryPolicyMode::HybridEd25519AndMlDsa44,
            recovery_ml_dsa_44: rec_kp.verifying_key().clone(),
            nonce: 0,
        };

        store.insert(FetchedAccount {
            pubkey: crate::solana::encode_base58(&mint),
            slot: 2000,
            exists: true,
            lamports: 1_461_600,
            owner: SPL_TOKEN_PROGRAM_ID.into(),
            executable: false,
            data: mint_bytes(None, 1_000_000_000_000, 6, None),
            rent_epoch: Some(0),
        });
        store.insert(FetchedAccount {
            pubkey: crate::solana::encode_base58(&vault_addr),
            slot: 2000,
            exists: true,
            lamports: 25_000_000,
            owner: pq_prog.clone(),
            executable: false,
            data: vault.to_bytes(),
            rent_epoch: Some(0),
        });
        store.insert(FetchedAccount {
            pubkey: token_addr.clone(),
            slot: 2000,
            exists: true,
            lamports: 2_039_280,
            owner: SPL_TOKEN_PROGRAM_ID.into(),
            executable: false,
            data: token_bytes(
                mint,
                vault_addr,
                1_000_000_000_000,
                Some((delegate, 10_000_000_000)),
            ),
            rent_epoch: Some(0),
        });

        let opts = ScanOptions {
            dispatch: DispatchConfig {
                pq_custody_program_id: Some(pq_prog),
                squads_multisig: None,
            },
            ..ScanOptions::default()
        };

        let rep_before = scan_solana_account(&token_addr, "test-cluster", &store, &opts).unwrap();
        assert_eq!(rep_before.analysis.verdict, Verdict::Vulnerable);
        assert_eq!(
            rep_before.analysis.exposure.exact_maximum,
            Some(10_000_000_000)
        );
        assert_eq!(rep_before.pq_provenance.len(), 2);

        // R15: Deterministic JSON serialization across repeated runs
        let rep_before_2 = scan_solana_account(&token_addr, "test-cluster", &store, &opts).unwrap();
        assert_eq!(
            serde_json::to_string(&rep_before).unwrap(),
            serde_json::to_string(&rep_before_2).unwrap()
        );

        // Revoke delegate -> ProtectedUnderModel (0 exposure)
        store.insert(FetchedAccount {
            pubkey: token_addr.clone(),
            slot: 2001,
            exists: true,
            lamports: 2_039_280,
            owner: SPL_TOKEN_PROGRAM_ID.into(),
            executable: false,
            data: token_bytes(mint, vault_addr, 1_000_000_000_000, None),
            rent_epoch: Some(0),
        });
        let rep_after = scan_solana_account(&token_addr, "test-cluster", &store, &opts).unwrap();
        assert_eq!(rep_after.analysis.verdict, Verdict::ProtectedUnderModel);
        assert_eq!(rep_after.analysis.exposure.exact_maximum, Some(0));
    }

    #[test]
    fn r09_and_r21_resolve_token_2022_mint_permanent_delegate_path() {
        let mut store = InMemoryAccountFetcher::new(3000);
        let pq_prog = Keypair::new().pubkey().to_string();
        let vault_addr = Keypair::new().pubkey().to_bytes();
        let mint_addr = Keypair::new().pubkey().to_bytes();
        let perm_del = Keypair::new().pubkey().to_bytes();
        let token_addr = Keypair::new().pubkey().to_string();

        let owner_kp = MlDsa44Keypair::generate().unwrap();
        let rec_kp = MlDsa44Keypair::generate().unwrap();
        let vault = PqCustodyVaultAccount {
            owner_ml_dsa_44: owner_kp.verifying_key().clone(),
            recovery_mode: RecoveryPolicyMode::HybridEd25519AndMlDsa44,
            recovery_ml_dsa_44: rec_kp.verifying_key().clone(),
            nonce: 0,
        };

        // 238-byte Token-2022 Mint with PermanentDelegate (type 12, len 32)
        let mut t22_mint = mint_bytes(None, 1_000_000_000, 6, None);
        t22_mint.resize(165, 0);
        t22_mint.push(1); // AccountType::Mint
        t22_mint.extend_from_slice(&12u16.to_le_bytes());
        t22_mint.extend_from_slice(&32u16.to_le_bytes());
        t22_mint.extend_from_slice(&perm_del);

        store.insert(FetchedAccount {
            pubkey: crate::solana::encode_base58(&mint_addr),
            slot: 3000,
            exists: true,
            lamports: 2_500_000,
            owner: TOKEN_2022_PROGRAM_ID.into(),
            executable: false,
            data: t22_mint,
            rent_epoch: Some(0),
        });
        store.insert(FetchedAccount {
            pubkey: crate::solana::encode_base58(&vault_addr),
            slot: 3000,
            exists: true,
            lamports: 25_000_000,
            owner: pq_prog.clone(),
            executable: false,
            data: vault.to_bytes(),
            rent_epoch: Some(0),
        });
        store.insert(FetchedAccount {
            pubkey: token_addr.clone(),
            slot: 3000,
            exists: true,
            lamports: 2_039_280,
            owner: TOKEN_2022_PROGRAM_ID.into(),
            executable: false,
            data: token_bytes(mint_addr, vault_addr, 750_000_000, None),
            rent_epoch: Some(0),
        });

        let opts = ScanOptions {
            dispatch: DispatchConfig {
                pq_custody_program_id: Some(pq_prog),
                squads_multisig: None,
            },
            ..ScanOptions::default()
        };
        let report = scan_solana_account(&token_addr, "test-cluster", &store, &opts).unwrap();
        assert_eq!(report.analysis.verdict, Verdict::Vulnerable);
        assert_eq!(report.analysis.exposure.exact_maximum, Some(750_000_000));
        assert!(report
            .control_paths
            .iter()
            .any(|p| p.role == "permanent_delegate"));
    }

    #[test]
    fn r10_and_r26_unknown_pda_and_unsupported_extensions_yield_unknown() {
        let mut store = InMemoryAccountFetcher::new(4000);
        let mint = Keypair::new().pubkey().to_bytes();
        let unknown_prog = Address::new_from_array([99u8; 32]);
        let (pda_owner, _) = Address::find_program_address(&[b"squads"], &unknown_prog);
        let token_addr = Keypair::new().pubkey().to_string();

        store.insert(FetchedAccount {
            pubkey: crate::solana::encode_base58(&mint),
            slot: 4000,
            exists: true,
            lamports: 1_461_600,
            owner: SPL_TOKEN_PROGRAM_ID.into(),
            executable: false,
            data: mint_bytes(None, 1_000_000, 6, None),
            rent_epoch: Some(0),
        });
        store.insert(FetchedAccount {
            pubkey: token_addr.clone(),
            slot: 4000,
            exists: true,
            lamports: 2_039_280,
            owner: SPL_TOKEN_PROGRAM_ID.into(),
            executable: false,
            data: token_bytes(mint, pda_owner.to_bytes(), 1_000_000, None),
            rent_epoch: Some(0),
        });

        // R10: Unmodeled PDA owner -> Unknown
        let rep10 =
            scan_solana_account(&token_addr, "test-cluster", &store, &ScanOptions::default())
                .unwrap();
        assert_eq!(rep10.analysis.verdict, Verdict::Unknown);
        assert_eq!(rep10.analysis.exposure.exact_maximum, None);

        // R26: Verified PQ owner + unsupported Token-2022 extension -> Unknown (not ProtectedUnderModel)
        let pq_prog = Keypair::new().pubkey().to_string();
        let vault_addr = Keypair::new().pubkey().to_bytes();
        let owner_kp = MlDsa44Keypair::generate().unwrap();
        let rec_kp = MlDsa44Keypair::generate().unwrap();
        let vault = PqCustodyVaultAccount {
            owner_ml_dsa_44: owner_kp.verifying_key().clone(),
            recovery_mode: RecoveryPolicyMode::HybridEd25519AndMlDsa44,
            recovery_ml_dsa_44: rec_kp.verifying_key().clone(),
            nonce: 0,
        };
        let t22_mint = Keypair::new().pubkey().to_bytes();
        let t22_token_addr = Keypair::new().pubkey().to_string();

        store.insert(FetchedAccount {
            pubkey: crate::solana::encode_base58(&t22_mint),
            slot: 4000,
            exists: true,
            lamports: 1_461_600,
            owner: TOKEN_2022_PROGRAM_ID.into(),
            executable: false,
            data: mint_bytes(None, 1_000_000, 6, None),
            rent_epoch: Some(0),
        });
        store.insert(FetchedAccount {
            pubkey: crate::solana::encode_base58(&vault_addr),
            slot: 4000,
            exists: true,
            lamports: 25_000_000,
            owner: pq_prog.clone(),
            executable: false,
            data: vault.to_bytes(),
            rent_epoch: Some(0),
        });
        let mut ext_tok = token_bytes(t22_mint, vault_addr, 1_000_000, None);
        ext_tok.push(2); // AccountType::Account
        ext_tok.extend_from_slice(&777u16.to_le_bytes()); // unknown extension
        ext_tok.extend_from_slice(&4u16.to_le_bytes());
        ext_tok.extend_from_slice(&[1, 2, 3, 4]);

        store.insert(FetchedAccount {
            pubkey: t22_token_addr.clone(),
            slot: 4000,
            exists: true,
            lamports: 2_500_000,
            owner: TOKEN_2022_PROGRAM_ID.into(),
            executable: false,
            data: ext_tok,
            rent_epoch: Some(0),
        });

        let opts = ScanOptions {
            dispatch: DispatchConfig {
                pq_custody_program_id: Some(pq_prog),
                squads_multisig: None,
            },
            ..ScanOptions::default()
        };
        let rep26 = scan_solana_account(&t22_token_addr, "test-cluster", &store, &opts).unwrap();
        assert_eq!(rep26.analysis.verdict, Verdict::Unknown);
        assert_eq!(rep26.analysis.exposure.exact_maximum, None);
    }

    #[test]
    fn r11_r12_r13_r14_r24_cover_upgradeable_stake_cycles_and_multislot_consistency() {
        let mut store = InMemoryAccountFetcher::new(5000);

        // R11: Upgradeable Program -> ProgramData with Ed25519 upgrade_authority
        let prog_addr = Keypair::new().pubkey().to_string();
        let pd_addr = Keypair::new().pubkey().to_bytes();
        let upg_auth = Keypair::new().pubkey().to_bytes();

        let mut prog_bytes = vec![0u8; BPF_UPGRADEABLE_PROGRAM_ACCOUNT_LEN];
        prog_bytes[0..4].copy_from_slice(&2u32.to_le_bytes());
        prog_bytes[4..36].copy_from_slice(&pd_addr);

        let mut pd_bytes = vec![0u8; PROGRAM_DATA_HEADER_LEN];
        pd_bytes[0..4].copy_from_slice(&3u32.to_le_bytes());
        pd_bytes[4..12].copy_from_slice(&4900u64.to_le_bytes());
        pd_bytes[12] = 1;
        pd_bytes[13..45].copy_from_slice(&upg_auth);

        store.insert(FetchedAccount {
            pubkey: prog_addr.clone(),
            slot: 5000,
            exists: true,
            lamports: 1_141_440,
            owner: BPF_LOADER_UPGRADEABLE_ID.into(),
            executable: true,
            data: prog_bytes,
            rent_epoch: Some(0),
        });
        store.insert(FetchedAccount {
            pubkey: crate::solana::encode_base58(&pd_addr),
            slot: 5005, // Different slot to verify R24 multi-slot reporting!
            exists: true,
            lamports: 50_000_000,
            owner: BPF_LOADER_UPGRADEABLE_ID.into(),
            executable: false,
            data: pd_bytes,
            rent_epoch: Some(0),
        });

        let rep11 =
            scan_solana_account(&prog_addr, "test-cluster", &store, &ScanOptions::default())
                .unwrap();
        assert_eq!(rep11.analysis.verdict, Verdict::Vulnerable);
        // R24: Preserves multi-slot spread (5000..=5005)
        assert!(!rep11.snapshot_consistency.is_single_slot);
        assert_eq!(rep11.snapshot_consistency.slot_spread, 5);

        // R12 & R13: 200-byte Stake account with excess lamports + delegated stake + lockup
        let stake_addr = Keypair::new().pubkey().to_string();
        let staker = Keypair::new().pubkey().to_bytes();
        let withdrawer = Keypair::new().pubkey().to_bytes();
        let voter = Keypair::new().pubkey().to_bytes();
        let mut stake_bytes = vec![0u8; STAKE_ACCOUNT_LEN];
        stake_bytes[0..4].copy_from_slice(&2u32.to_le_bytes()); // Stake
        stake_bytes[4..12].copy_from_slice(&2_282_880u64.to_le_bytes());
        stake_bytes[12..44].copy_from_slice(&staker);
        stake_bytes[44..76].copy_from_slice(&withdrawer);
        stake_bytes[76..84].copy_from_slice(&1_800_000_000i64.to_le_bytes()); // locked until ts
        stake_bytes[84..92].copy_from_slice(&900u64.to_le_bytes());
        stake_bytes[124..156].copy_from_slice(&voter);
        stake_bytes[156..164].copy_from_slice(&500_000_000_000u64.to_le_bytes());
        stake_bytes[164..172].copy_from_slice(&700u64.to_le_bytes());
        stake_bytes[172..180].copy_from_slice(&u64::MAX.to_le_bytes());
        stake_bytes[180..188].copy_from_slice(&0.09f64.to_le_bytes());

        store.insert(FetchedAccount {
            pubkey: stake_addr.clone(),
            slot: 5010,
            exists: true,
            lamports: 505_000_000_000, // 500 SOL delegated + ~5 SOL excess
            owner: STAKE_PROGRAM_ID.into(),
            executable: false,
            data: stake_bytes,
            rent_epoch: Some(0),
        });

        // R12: Unlocked (epoch 950, ts 1_900_000_000) -> immediately withdrawable excess exposed
        let unlocked_opts = ScanOptions {
            current_epoch: 950,
            current_unix_timestamp: 1_900_000_000,
            ..ScanOptions::default()
        };
        let rep12 =
            scan_solana_account(&stake_addr, "test-cluster", &store, &unlocked_opts).unwrap();
        assert_eq!(rep12.analysis.verdict, Verdict::Vulnerable);
        let sb12 = rep12.stake_breakdown.unwrap();
        assert!(!sb12.is_locked);
        assert!(sb12.immediately_withdrawable_lamports > 0);
        assert!(sb12.recoverable_after_cooldown_lamports >= 500_000_000_000);
        assert_eq!(rep12.analysis.exposure.exact_maximum, None); // cooldown unknown
        assert_eq!(rep12.analysis.exposure.closed_upper_bound, 505_000_000_000);

        // R13: Active lockup (epoch 800, ts 1_700_000_000) -> 0 immediately withdrawable, Unknown cooldown
        let locked_opts = ScanOptions {
            current_epoch: 800,
            current_unix_timestamp: 1_700_000_000,
            ..ScanOptions::default()
        };
        let rep13 = scan_solana_account(&stake_addr, "test-cluster", &store, &locked_opts).unwrap();
        assert_eq!(rep13.analysis.verdict, Verdict::Unknown);
        assert_eq!(
            rep13
                .stake_breakdown
                .unwrap()
                .immediately_withdrawable_lamports,
            0
        );

        // R14: Cyclic authority reference terminates cleanly
        let cyc_a = Keypair::new().pubkey().to_string();
        let mut cyc_ms = vec![0u8; SPL_MULTISIG_ACCOUNT_LEN];
        cyc_ms[0] = 1;
        cyc_ms[1] = 1;
        cyc_ms[2] = 1;
        cyc_ms[3..35].copy_from_slice(&crate::solana::decode_base58_pubkey(&cyc_a).unwrap());
        store.insert(FetchedAccount {
            pubkey: cyc_a.clone(),
            slot: 5020,
            exists: true,
            lamports: 1_000_000,
            owner: SPL_TOKEN_PROGRAM_ID.into(),
            executable: false,
            data: cyc_ms,
            rent_epoch: Some(0),
        });
        let cyc_res = classify_authority_address(
            &cyc_a,
            &store,
            &DispatchConfig::default(),
            &mut BTreeSet::new(),
            0,
        )
        .unwrap();
        assert!(matches!(cyc_res, ClassifiedAuthority::SplMultisig { .. }));
    }

    #[test]
    #[ignore = "requires live internet access to Solana Devnet RPC"]
    fn r16_live_devnet_scan_solana_account_end_to_end() {
        let client = crate::solana::rpc::SolanaRpcClient::new("devnet").unwrap();
        let report =
            scan_solana_account(DEVNET_USDC_MINT, "devnet", &client, &ScanOptions::default())
                .unwrap();
        assert_eq!(report.target_pubkey, DEVNET_USDC_MINT);
        assert_eq!(report.target_kind, "SplMintAccount");
        assert_eq!(report.asset_symbol, "USDC");
        assert_eq!(report.asset_decimals, 6);
        assert!(!report.fetched_accounts.is_empty());
        assert!(report.fetched_accounts[0].slot > 0);
    }
}

#[cfg(test)]
mod squads_and_batch_tests {
    use super::*;
    use crate::evidence::Verdict;
    use crate::solana::adapter::{
        parse_squads_v4_multisig, SQUADS_V4_MULTISIG_DISCRIMINATOR, SQUADS_V4_PERM_EXECUTE,
        SQUADS_V4_PERM_INITIATE, SQUADS_V4_PERM_VOTE, SQUADS_V4_PROGRAM_ID,
    };
    use crate::solana::find_program_address;
    use crate::solana::rpc::{
        parse_get_multiple_accounts_response, InMemoryAccountFetcher, SPL_TOKEN_PROGRAM_ID,
    };
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use base64::Engine;
    use solana_address::Address;
    use solana_keypair::Keypair;
    use solana_signer::Signer;

    fn build_squads_v4_bytes(
        threshold: u16,
        time_lock: u32,
        config_authority: Option<[u8; 32]>,
        members: &[([u8; 32], u8)],
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&SQUADS_V4_MULTISIG_DISCRIMINATOR);
        buf.extend_from_slice(&[11u8; 32]); // create_key
        buf.extend_from_slice(&config_authority.unwrap_or([0u8; 32]));
        buf.extend_from_slice(&threshold.to_le_bytes());
        buf.extend_from_slice(&time_lock.to_le_bytes());
        buf.extend_from_slice(&42u64.to_le_bytes()); // transaction_index
        buf.extend_from_slice(&40u64.to_le_bytes()); // stale_transaction_index
        buf.push(0); // rent_collector = None
        buf.push(254); // bump
        buf.extend_from_slice(&(members.len() as u32).to_le_bytes());
        for (pk, mask) in members {
            buf.extend_from_slice(pk);
            buf.push(*mask);
        }
        buf
    }

    #[test]
    fn q01_find_program_address_matches_solana_address_across_200_seeds() {
        let sqds_id = crate::solana::decode_base58_pubkey(SQUADS_V4_PROGRAM_ID).unwrap();
        let sqds_addr = Address::new_from_array(sqds_id);
        for i in 0..200u32 {
            let ms = [i as u8; 32];
            let (expected_pda, expected_bump) =
                Address::find_program_address(&[b"multisig", &ms, b"vault", &[0]], &sqds_addr);
            let (actual_pda, actual_bump) =
                find_program_address(&[b"multisig", &ms, b"vault", &[0]], &sqds_id).unwrap();
            assert_eq!(actual_pda, expected_pda.to_bytes());
            assert_eq!(actual_bump, expected_bump);
        }
    }

    #[test]
    fn q02_parse_get_multiple_accounts_response_decodes_batch_at_single_slot() {
        let b64_a = BASE64_STANDARD.encode([1u8, 2, 3, 4]);
        let raw = format!(
            r#"{{
                "jsonrpc": "2.0",
                "id": 9,
                "result": {{
                    "context": {{ "slot": 888999 }},
                    "value": [
                        {{
                            "lamports": 5000,
                            "owner": "{SPL_TOKEN_PROGRAM_ID}",
                            "executable": false,
                            "rentEpoch": 0,
                            "data": ["{b64_a}", "base64"]
                        }},
                        null
                    ]
                }}
            }}"#
        );
        let res = parse_get_multiple_accounts_response(&["PkA", "PkB"], 9, &raw).unwrap();
        assert_eq!(res.len(), 2);
        assert!(res[0].exists);
        assert_eq!(res[0].slot, 888_999);
        assert_eq!(res[0].data, vec![1, 2, 3, 4]);
        assert!(!res[1].exists);
        assert_eq!(res[1].slot, 888_999);
    }

    #[test]
    fn q03_and_q04_squads_v4_parser_filters_non_voting_members_and_flags_config_authority() {
        let m1 = Keypair::new().pubkey().to_bytes();
        let m2 = Keypair::new().pubkey().to_bytes();
        let m3_executor_only = Keypair::new().pubkey().to_bytes();
        let cfg_auth = Keypair::new().pubkey().to_bytes();

        let full_perm = SQUADS_V4_PERM_INITIATE | SQUADS_V4_PERM_VOTE | SQUADS_V4_PERM_EXECUTE;
        let bytes = build_squads_v4_bytes(
            2,
            3600,
            Some(cfg_auth),
            &[
                (m1, full_perm),
                (m2, full_perm),
                (m3_executor_only, SQUADS_V4_PERM_EXECUTE),
            ],
        );

        let parsed = parse_squads_v4_multisig(&bytes).unwrap();
        assert_eq!(parsed.threshold, 2);
        assert_eq!(parsed.time_lock_seconds, 3600);
        assert_eq!(parsed.members.len(), 3);
        assert_eq!(parsed.voting_signers.len(), 2);
        assert!(parsed.config_authority.is_some());
    }

    #[test]
    fn q05_scan_spl_token_owned_by_cryptographically_verified_squads_v4_vault_pda() {
        let mut store = InMemoryAccountFetcher::new(7777);
        let sqds_prog = crate::solana::decode_base58_pubkey(SQUADS_V4_PROGRAM_ID).unwrap();
        let ms_pda = Keypair::new().pubkey().to_bytes();
        let (vault_pda, _) =
            find_program_address(&[b"multisig", &ms_pda, b"vault", &[0]], &sqds_prog).unwrap();

        let m1 = Keypair::new().pubkey().to_bytes();
        let m2 = Keypair::new().pubkey().to_bytes();
        let m3 = Keypair::new().pubkey().to_bytes();
        let full_perm = SQUADS_V4_PERM_INITIATE | SQUADS_V4_PERM_VOTE | SQUADS_V4_PERM_EXECUTE;
        let ms_bytes = build_squads_v4_bytes(
            2,
            0,
            None,
            &[(m1, full_perm), (m2, full_perm), (m3, full_perm)],
        );

        let mint = Keypair::new().pubkey().to_bytes();
        let mut mint_buf = vec![0u8; 82];
        mint_buf[36..44].copy_from_slice(&1_000_000_000u64.to_le_bytes());
        mint_buf[44] = 6;
        mint_buf[45] = 1;

        let token_addr = Keypair::new().pubkey().to_string();
        let mut tok_buf = vec![0u8; 165];
        tok_buf[0..32].copy_from_slice(&mint);
        tok_buf[32..64].copy_from_slice(&vault_pda);
        tok_buf[64..72].copy_from_slice(&250_000_000u64.to_le_bytes());
        tok_buf[108] = 1;

        store.insert(FetchedAccount {
            pubkey: crate::solana::encode_base58(&ms_pda),
            slot: 7777,
            exists: true,
            lamports: 5_000_000,
            owner: SQUADS_V4_PROGRAM_ID.into(),
            executable: false,
            data: ms_bytes,
            rent_epoch: Some(0),
        });
        store.insert(FetchedAccount {
            pubkey: crate::solana::encode_base58(&mint),
            slot: 7777,
            exists: true,
            lamports: 1_461_600,
            owner: SPL_TOKEN_PROGRAM_ID.into(),
            executable: false,
            data: mint_buf,
            rent_epoch: Some(0),
        });
        store.insert(FetchedAccount {
            pubkey: token_addr.clone(),
            slot: 7777,
            exists: true,
            lamports: 2_039_280,
            owner: SPL_TOKEN_PROGRAM_ID.into(),
            executable: false,
            data: tok_buf,
            rent_epoch: Some(0),
        });

        let opts = ScanOptions {
            dispatch: DispatchConfig {
                pq_custody_program_id: None,
                squads_multisig: Some(crate::solana::encode_base58(&ms_pda)),
            },
            ..ScanOptions::default()
        };

        let report = scan_solana_account(&token_addr, "test-cluster", &store, &opts).unwrap();
        assert_eq!(report.analysis.verdict, Verdict::Vulnerable);
        assert_eq!(report.analysis.exposure.exact_maximum, Some(250_000_000));
        assert!(report
            .control_paths
            .iter()
            .any(|p| p.classification == "SquadsV4Multisig(2-of-3)"));
    }
}

#[cfg(test)]
mod remediation_tests {
    use super::*;
    use crate::pq::MlDsa44Keypair;
    use crate::solana::pq_custody::PqCustodyVaultAccount;
    use crate::solana::rpc::{InMemoryAccountFetcher, SPL_TOKEN_PROGRAM_ID};
    use solana_keypair::Keypair;
    use solana_signer::Signer;

    #[test]
    fn m01_and_m02_synthesizes_delegate_and_pq_migration_remediations() {
        let mut store = InMemoryAccountFetcher::new(9000);
        let pq_prog = Keypair::new().pubkey().to_string();
        let vault_addr = Keypair::new().pubkey().to_bytes();
        let mint = Keypair::new().pubkey().to_bytes();
        let delegate = Keypair::new().pubkey().to_bytes();
        let token_addr = Keypair::new().pubkey().to_string();

        let owner_kp = MlDsa44Keypair::generate().unwrap();
        let rec_kp = MlDsa44Keypair::generate().unwrap();
        let vault = PqCustodyVaultAccount {
            owner_ml_dsa_44: owner_kp.verifying_key().clone(),
            recovery_mode: RecoveryPolicyMode::Classical2Of3Ed25519,
            recovery_ml_dsa_44: rec_kp.verifying_key().clone(),
            nonce: 0,
        };

        let mut mint_buf = vec![0u8; 82];
        mint_buf[36..44].copy_from_slice(&1_000_000_000_000u64.to_le_bytes());
        mint_buf[44] = 6;
        mint_buf[45] = 1;

        let mut tok_buf = vec![0u8; 165];
        tok_buf[0..32].copy_from_slice(&mint);
        tok_buf[32..64].copy_from_slice(&vault_addr);
        tok_buf[64..72].copy_from_slice(&500_000_000_000u64.to_le_bytes());
        tok_buf[72..76].copy_from_slice(&1u32.to_le_bytes());
        tok_buf[76..108].copy_from_slice(&delegate);
        tok_buf[108] = 1;
        tok_buf[121..129].copy_from_slice(&25_000_000_000u64.to_le_bytes());

        store.insert(FetchedAccount {
            pubkey: crate::solana::encode_base58(&mint),
            slot: 9000,
            exists: true,
            lamports: 1_461_600,
            owner: SPL_TOKEN_PROGRAM_ID.into(),
            executable: false,
            data: mint_buf,
            rent_epoch: Some(0),
        });
        store.insert(FetchedAccount {
            pubkey: crate::solana::encode_base58(&vault_addr),
            slot: 9000,
            exists: true,
            lamports: 25_000_000,
            owner: pq_prog.clone(),
            executable: false,
            data: vault.to_bytes(),
            rent_epoch: Some(0),
        });
        store.insert(FetchedAccount {
            pubkey: token_addr.clone(),
            slot: 9000,
            exists: true,
            lamports: 2_039_280,
            owner: SPL_TOKEN_PROGRAM_ID.into(),
            executable: false,
            data: tok_buf,
            rent_epoch: Some(0),
        });

        let opts = ScanOptions {
            dispatch: DispatchConfig {
                pq_custody_program_id: Some(pq_prog),
                squads_multisig: None,
            },
            ..ScanOptions::default()
        };

        let report = scan_solana_account(&token_addr, "test-cluster", &store, &opts).unwrap();
        assert!(report
            .remediations
            .iter()
            .any(|r| r.action_id == "REVOKE_CLASSICAL_TOKEN_DELEGATE"));
        assert!(report
            .remediations
            .iter()
            .any(|r| r.action_id == "UPGRADE_PQ_VAULT_RECOVERY_TO_HYBRID"));

        let human = format_live_scan_human_report(&report);
        assert!(human.contains("--- RECOMMENDED REMEDIATION PLAN ---"));
        assert!(human.contains("REVOKE_CLASSICAL_TOKEN_DELEGATE"));
        assert!(human.contains("UPGRADE_PQ_VAULT_RECOVERY_TO_HYBRID"));
    }
}
