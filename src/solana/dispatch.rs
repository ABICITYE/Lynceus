use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::solana::adapter::{
    parse_spl_mint_account, parse_spl_multisig, parse_spl_token_account, parse_squads_v4_multisig,
    parse_stake_account, parse_upgradeable_program_data, ParsedMintAccount, ParsedMultisig,
    ParsedProgramData, ParsedSquadsV4Multisig, ParsedStakeAccount, ParsedTokenAccount,
    PROGRAM_DATA_HEADER_LEN, SPL_MINT_ACCOUNT_LEN, SPL_MULTISIG_ACCOUNT_LEN, SPL_TOKEN_ACCOUNT_LEN,
    SQUADS_V4_PROGRAM_ID, STAKE_ACCOUNT_LEN,
};
use crate::solana::pq_custody::{PqCustodyVaultAccount, PQ_VAULT_ACCOUNT_LEN, PQ_VAULT_MAGIC};
use crate::solana::rpc::{
    AccountFetcher, FetchedAccount, RpcError, BPF_LOADER_UPGRADEABLE_ID, SPL_TOKEN_PROGRAM_ID,
    STAKE_PROGRAM_ID, SYSTEM_PROGRAM_ID, TOKEN_2022_PROGRAM_ID,
};
use crate::solana::{
    decode_base58_pubkey, encode_base58, find_program_address, is_ed25519_on_curve,
};

pub const BPF_UPGRADEABLE_PROGRAM_ACCOUNT_LEN: usize = 36;
pub const MAX_AUTHORITY_HOP_DEPTH: usize = 4;

/// Configuration governing trusted program IDs during on-chain account dispatch.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchConfig {
    /// Expected owning program ID for serialized `LYNC_PQ1` post-quantum custody vaults.
    /// If `None` or mismatched, `LYNC_PQ1`-shaped accounts are rejected / treated as `UnresolvedPda`.
    pub pq_custody_program_id: Option<String>,
    /// Optional Squads v4 Multisig PDA address used to cryptographically verify off-curve
    /// Squads vault PDAs (`["multisig", multisig_pda, "vault", idx]`).
    pub squads_multisig: Option<String>,
}

/// Returns true for built-in Solana native programs and sysvars that are not user wallets.
pub fn is_well_known_solana_program(pubkey: &str) -> bool {
    matches!(
        pubkey,
        SYSTEM_PROGRAM_ID
            | SPL_TOKEN_PROGRAM_ID
            | TOKEN_2022_PROGRAM_ID
            | STAKE_PROGRAM_ID
            | BPF_LOADER_UPGRADEABLE_ID
            | "BPFLoader2111111111111111111111111111111111"
            | "BPFLoader1111111111111111111111111111111111"
            | "Config1111111111111111111111111111111111111"
            | "Vote111111111111111111111111111111111111111"
            | "AddressLookupTab1e1111111111111111111111111"
            | "ComputeBudget111111111111111111111111111111"
            | "Ed25519SigVerify111111111111111111111111111"
            | "KeccakSecp256k11111111111111111111111111111"
            | "Sysvar1111111111111111111111111111111111111"
            | "SysvarC1ock11111111111111111111111111111111"
            | "SysvarEpochSchedu1e111111111111111111111111"
            | "SysvarFees111111111111111111111111111111111"
            | "SysvarRecentB1ockHashes11111111111111111111"
            | "SysvarRent111111111111111111111111111111111"
            | "SysvarRewards111111111111111111111111111111"
            | "SysvarS1otHashes111111111111111111111111111"
            | "SysvarS1otHistory11111111111111111111111111"
            | "SysvarStakeHistory1111111111111111111111111"
            | "SysvarInstructions1111111111111111111111111"
    )
}

#[derive(Debug, Clone, PartialEq)]
pub enum DispatchedAccount {
    InvalidAddress,
    NativeProgram,
    UnallocatedOnCurve,
    UnallocatedOffCurve,
    SystemWalletOnCurve {
        lamports: u64,
    },
    SystemOffCurvePda {
        lamports: u64,
    },
    SplTokenAccount {
        program_id: String,
        parsed: ParsedTokenAccount,
    },
    SplMintAccount {
        program_id: String,
        parsed: ParsedMintAccount,
    },
    SplMultisigAccount {
        program_id: String,
        parsed: ParsedMultisig,
    },
    SquadsV4MultisigAccount(ParsedSquadsV4Multisig),
    StakeAccount {
        lamports: u64,
        parsed: ParsedStakeAccount,
    },
    UpgradeableProgram {
        programdata_address: String,
    },
    UpgradeableProgramData(ParsedProgramData),
    PqCustodyVault {
        program_id: String,
        vault: Box<PqCustodyVaultAccount>,
    },
    CustomProgramAccount {
        owner_program: String,
        data_len: usize,
    },
    UnsupportedOrAmbiguous {
        reason: String,
    },
}

/// Dispatches a fetched Solana account strictly by owning program ID before invoking any byte parser.
pub fn dispatch_fetched_account(
    account: &FetchedAccount,
    config: &DispatchConfig,
) -> DispatchedAccount {
    let Some(pk_bytes) = decode_base58_pubkey(&account.pubkey) else {
        return DispatchedAccount::InvalidAddress;
    };

    if is_well_known_solana_program(&account.pubkey) {
        return DispatchedAccount::NativeProgram;
    }

    if !account.exists {
        return if is_ed25519_on_curve(&pk_bytes) {
            DispatchedAccount::UnallocatedOnCurve
        } else {
            DispatchedAccount::UnallocatedOffCurve
        };
    }

    match account.owner.as_str() {
        SYSTEM_PROGRAM_ID => {
            if !account.data.is_empty() || account.executable {
                return DispatchedAccount::UnsupportedOrAmbiguous {
                    reason: format!(
                        "System-owned account {} has non-empty data ({} bytes) or executable flag",
                        account.pubkey,
                        account.data.len()
                    ),
                };
            }
            if is_ed25519_on_curve(&pk_bytes) {
                DispatchedAccount::SystemWalletOnCurve {
                    lamports: account.lamports,
                }
            } else {
                DispatchedAccount::SystemOffCurvePda {
                    lamports: account.lamports,
                }
            }
        }
        SPL_TOKEN_PROGRAM_ID => dispatch_spl_token_program(SPL_TOKEN_PROGRAM_ID, &account.data),
        TOKEN_2022_PROGRAM_ID => dispatch_token_2022_program(&account.data),
        STAKE_PROGRAM_ID => {
            if account.data.len() != STAKE_ACCOUNT_LEN {
                return DispatchedAccount::UnsupportedOrAmbiguous {
                    reason: format!(
                        "Stake-owned account has unexpected length {} (expected 200)",
                        account.data.len()
                    ),
                };
            }
            match parse_stake_account(&account.data) {
                Ok(parsed) => DispatchedAccount::StakeAccount {
                    lamports: account.lamports,
                    parsed,
                },
                Err(err) => DispatchedAccount::UnsupportedOrAmbiguous {
                    reason: format!("invalid Stake account layout: {err}"),
                },
            }
        }
        BPF_LOADER_UPGRADEABLE_ID => dispatch_bpf_upgradeable_account(&account.data),
        SQUADS_V4_PROGRAM_ID => match parse_squads_v4_multisig(&account.data) {
            Ok(parsed) => DispatchedAccount::SquadsV4MultisigAccount(parsed),
            Err(err) => DispatchedAccount::UnsupportedOrAmbiguous {
                reason: format!("invalid Squads v4 Multisig layout: {err}"),
            },
        },
        owner_prog => {
            if let Some(expected_pq) = &config.pq_custody_program_id {
                if owner_prog == expected_pq
                    && account.data.len() >= PQ_VAULT_ACCOUNT_LEN
                    && &account.data[0..8] == PQ_VAULT_MAGIC
                {
                    return match PqCustodyVaultAccount::from_bytes(&account.data) {
                        Ok(vault) => DispatchedAccount::PqCustodyVault {
                            program_id: owner_prog.to_string(),
                            vault: Box::new(vault),
                        },
                        Err(err) => DispatchedAccount::UnsupportedOrAmbiguous {
                            reason: format!("malformed LYNC_PQ1 vault bytes: {err}"),
                        },
                    };
                }
            }
            DispatchedAccount::CustomProgramAccount {
                owner_program: owner_prog.to_string(),
                data_len: account.data.len(),
            }
        }
    }
}

fn dispatch_spl_token_program(program_id: &str, data: &[u8]) -> DispatchedAccount {
    match data.len() {
        SPL_TOKEN_ACCOUNT_LEN => match parse_spl_token_account(data) {
            Ok(parsed) => DispatchedAccount::SplTokenAccount {
                program_id: program_id.to_string(),
                parsed,
            },
            Err(err) => DispatchedAccount::UnsupportedOrAmbiguous {
                reason: format!("invalid SPL Token account: {err}"),
            },
        },
        SPL_MINT_ACCOUNT_LEN => match parse_spl_mint_account(data) {
            Ok(parsed) => DispatchedAccount::SplMintAccount {
                program_id: program_id.to_string(),
                parsed,
            },
            Err(err) => DispatchedAccount::UnsupportedOrAmbiguous {
                reason: format!("invalid SPL Mint account: {err}"),
            },
        },
        SPL_MULTISIG_ACCOUNT_LEN => dispatch_multisig(program_id, data),
        other => DispatchedAccount::UnsupportedOrAmbiguous {
            reason: format!("unexpected SPL Token account length {other}"),
        },
    }
}

fn dispatch_token_2022_program(data: &[u8]) -> DispatchedAccount {
    match data.len() {
        SPL_TOKEN_ACCOUNT_LEN => match parse_spl_token_account(data) {
            Ok(parsed) => DispatchedAccount::SplTokenAccount {
                program_id: TOKEN_2022_PROGRAM_ID.to_string(),
                parsed,
            },
            Err(err) => DispatchedAccount::UnsupportedOrAmbiguous {
                reason: format!("invalid base Token-2022 account: {err}"),
            },
        },
        SPL_MINT_ACCOUNT_LEN => match parse_spl_mint_account(data) {
            Ok(parsed) => DispatchedAccount::SplMintAccount {
                program_id: TOKEN_2022_PROGRAM_ID.to_string(),
                parsed,
            },
            Err(err) => DispatchedAccount::UnsupportedOrAmbiguous {
                reason: format!("invalid base Token-2022 Mint: {err}"),
            },
        },
        SPL_MULTISIG_ACCOUNT_LEN => dispatch_multisig(TOKEN_2022_PROGRAM_ID, data),
        len if len > SPL_TOKEN_ACCOUNT_LEN => match data[SPL_TOKEN_ACCOUNT_LEN] {
            1 => match parse_spl_mint_account(data) {
                Ok(parsed) => DispatchedAccount::SplMintAccount {
                    program_id: TOKEN_2022_PROGRAM_ID.to_string(),
                    parsed,
                },
                Err(err) => DispatchedAccount::UnsupportedOrAmbiguous {
                    reason: format!("invalid extended Token-2022 Mint: {err}"),
                },
            },
            2 => match parse_spl_token_account(data) {
                Ok(parsed) => DispatchedAccount::SplTokenAccount {
                    program_id: TOKEN_2022_PROGRAM_ID.to_string(),
                    parsed,
                },
                Err(err) => DispatchedAccount::UnsupportedOrAmbiguous {
                    reason: format!("invalid extended Token-2022 account: {err}"),
                },
            },
            other_type => DispatchedAccount::UnsupportedOrAmbiguous {
                reason: format!("unsupported Token-2022 AccountType byte {other_type}"),
            },
        },
        other => DispatchedAccount::UnsupportedOrAmbiguous {
            reason: format!("unsupported Token-2022 buffer length {other}"),
        },
    }
}

fn dispatch_multisig(program_id: &str, data: &[u8]) -> DispatchedAccount {
    match parse_spl_multisig(data) {
        Ok(parsed) => {
            let unique_count = parsed.signers.iter().collect::<BTreeSet<_>>().len();
            if unique_count != parsed.signers.len() {
                return DispatchedAccount::UnsupportedOrAmbiguous {
                    reason: "SPL Multisig contains duplicate signer keys".into(),
                };
            }
            DispatchedAccount::SplMultisigAccount {
                program_id: program_id.to_string(),
                parsed,
            }
        }
        Err(err) => DispatchedAccount::UnsupportedOrAmbiguous {
            reason: format!("invalid SPL Multisig: {err}"),
        },
    }
}

fn dispatch_bpf_upgradeable_account(data: &[u8]) -> DispatchedAccount {
    if data.len() == BPF_UPGRADEABLE_PROGRAM_ACCOUNT_LEN {
        let tag = u32::from_le_bytes(data[0..4].try_into().unwrap());
        if tag == 2 {
            return DispatchedAccount::UpgradeableProgram {
                programdata_address: encode_base58(&data[4..36]),
            };
        }
    }
    if data.len() >= PROGRAM_DATA_HEADER_LEN {
        let tag = u32::from_le_bytes(data[0..4].try_into().unwrap());
        if tag == 3 {
            return match parse_upgradeable_program_data(data) {
                Ok(parsed) => DispatchedAccount::UpgradeableProgramData(parsed),
                Err(err) => DispatchedAccount::UnsupportedOrAmbiguous {
                    reason: format!("invalid ProgramData header: {err}"),
                },
            };
        }
    }
    DispatchedAccount::UnsupportedOrAmbiguous {
        reason: format!(
            "unsupported BPF Upgradeable Loader account ({} bytes)",
            data.len()
        ),
    }
}

/// Authority classification result produced by inspecting an authority address and its on-chain account.
#[derive(Debug, Clone, PartialEq)]
pub enum ClassifiedAuthority {
    /// On-curve address compatible with ordinary Ed25519 keypair signing under the model's assumption.
    ClassicalEd25519 {
        address: String,
        slot: u64,
        exists: bool,
    },
    /// Verified SPL Token / Token-2022 m-of-n multisig with recursive classification of each signer.
    SplMultisig {
        address: String,
        slot: u64,
        required: usize,
        signers: Vec<ClassifiedAuthority>,
    },
    /// Verified Squads v4 Multisig PDA (either direct or via cryptographically derived vault PDA).
    SquadsV4Multisig {
        address: String,
        multisig_pda: String,
        slot: u64,
        threshold: usize,
        time_lock_seconds: u32,
        voting_signers: Vec<ClassifiedAuthority>,
        config_authority: Option<Box<ClassifiedAuthority>>,
    },
    /// Verified NIST FIPS 204 ML-DSA-44 custody vault owned by the trusted PQ custody program.
    PqCustodyVault {
        address: String,
        slot: u64,
        vault: Box<PqCustodyVaultAccount>,
    },
    /// Off-curve PDA, third-party program-controlled account, native program, or cycle/cutoff -> `UNKNOWN`.
    UnresolvedPda {
        address: String,
        slot: Option<u64>,
        reason: String,
    },
}

fn match_squads_vault_pda(address: &str, config: &DispatchConfig) -> Option<String> {
    let ms_addr = config.squads_multisig.as_deref()?;
    let target_bytes = decode_base58_pubkey(address)?;
    let ms_bytes = decode_base58_pubkey(ms_addr)?;
    let sqds_prog = decode_base58_pubkey(SQUADS_V4_PROGRAM_ID)?;
    for vault_idx in 0u8..=15 {
        if let Some((derived, _)) = find_program_address(
            &[b"multisig", &ms_bytes, b"vault", &[vault_idx]],
            &sqds_prog,
        ) {
            if derived == target_bytes {
                return Some(ms_addr.to_string());
            }
        }
    }
    None
}

/// Classifies an authority pubkey with bounded recursion and cycle detection.
pub fn classify_authority_address<F: AccountFetcher>(
    address: &str,
    fetcher: &F,
    config: &DispatchConfig,
    visited: &mut BTreeSet<String>,
    depth: usize,
) -> Result<ClassifiedAuthority, RpcError> {
    if depth > MAX_AUTHORITY_HOP_DEPTH {
        return Ok(ClassifiedAuthority::UnresolvedPda {
            address: address.to_string(),
            slot: None,
            reason: format!("exceeded maximum authority hop depth ({MAX_AUTHORITY_HOP_DEPTH})"),
        });
    }
    if !visited.insert(address.to_string()) {
        return Ok(ClassifiedAuthority::UnresolvedPda {
            address: address.to_string(),
            slot: None,
            reason: "cyclic authority reference detected".into(),
        });
    }

    let account = fetcher.fetch_account(address)?;
    let slot = account.slot;
    let result = match dispatch_fetched_account(&account, config) {
        DispatchedAccount::UnallocatedOnCurve => ClassifiedAuthority::ClassicalEd25519 {
            address: address.to_string(),
            slot,
            exists: false,
        },
        DispatchedAccount::SystemWalletOnCurve { .. } => ClassifiedAuthority::ClassicalEd25519 {
            address: address.to_string(),
            slot,
            exists: true,
        },
        DispatchedAccount::UnallocatedOffCurve | DispatchedAccount::SystemOffCurvePda { .. } => {
            if let Some(ms_pda) = match_squads_vault_pda(address, config) {
                let mut sub_cfg = config.clone();
                sub_cfg.squads_multisig = None;
                match classify_authority_address(&ms_pda, fetcher, &sub_cfg, visited, depth + 1)? {
                    ClassifiedAuthority::SquadsV4Multisig {
                        multisig_pda,
                        slot: ms_slot,
                        threshold,
                        time_lock_seconds,
                        voting_signers,
                        config_authority,
                        ..
                    } => ClassifiedAuthority::SquadsV4Multisig {
                        address: address.to_string(),
                        multisig_pda,
                        slot: ms_slot,
                        threshold,
                        time_lock_seconds,
                        voting_signers,
                        config_authority,
                    },
                    other => other,
                }
            } else {
                ClassifiedAuthority::UnresolvedPda {
                    address: address.to_string(),
                    slot: Some(slot),
                    reason: "off-curve PDA address (no private key)".into(),
                }
            }
        }
        DispatchedAccount::SquadsV4MultisigAccount(parsed) => {
            let mut sub_signers = Vec::with_capacity(parsed.voting_signers.len());
            for signer in &parsed.voting_signers {
                sub_signers.push(classify_authority_address(
                    signer,
                    fetcher,
                    config,
                    visited,
                    depth + 1,
                )?);
            }
            let cfg_auth = match &parsed.config_authority {
                Some(ca) => Some(Box::new(classify_authority_address(
                    ca,
                    fetcher,
                    config,
                    visited,
                    depth + 1,
                )?)),
                None => None,
            };
            ClassifiedAuthority::SquadsV4Multisig {
                address: address.to_string(),
                multisig_pda: address.to_string(),
                slot,
                threshold: parsed.threshold,
                time_lock_seconds: parsed.time_lock_seconds,
                voting_signers: sub_signers,
                config_authority: cfg_auth,
            }
        }
        DispatchedAccount::SplMultisigAccount { parsed, .. } => {
            let mut sub_signers = Vec::with_capacity(parsed.signers.len());
            for signer in &parsed.signers {
                sub_signers.push(classify_authority_address(
                    signer,
                    fetcher,
                    config,
                    visited,
                    depth + 1,
                )?);
            }
            ClassifiedAuthority::SplMultisig {
                address: address.to_string(),
                slot,
                required: parsed.required,
                signers: sub_signers,
            }
        }
        DispatchedAccount::PqCustodyVault { vault, .. } => ClassifiedAuthority::PqCustodyVault {
            address: address.to_string(),
            slot,
            vault,
        },
        DispatchedAccount::NativeProgram => ClassifiedAuthority::UnresolvedPda {
            address: address.to_string(),
            slot: Some(slot),
            reason: "built-in Solana native program or sysvar ID".into(),
        },
        DispatchedAccount::CustomProgramAccount { owner_program, .. } => {
            ClassifiedAuthority::UnresolvedPda {
                address: address.to_string(),
                slot: Some(slot),
                reason: format!("account owned by unmodeled program {owner_program}"),
            }
        }
        DispatchedAccount::UnsupportedOrAmbiguous { reason } => {
            ClassifiedAuthority::UnresolvedPda {
                address: address.to_string(),
                slot: Some(slot),
                reason,
            }
        }
        other => ClassifiedAuthority::UnresolvedPda {
            address: address.to_string(),
            slot: Some(slot),
            reason: format!("unexpected authority account variant: {other:?}"),
        },
    };

    visited.remove(address);
    Ok(result)
}

#[cfg(test)]
mod dispatch_tests {
    use super::*;
    use crate::pq::MlDsa44Keypair;
    use crate::solana::pq_custody::RecoveryPolicyMode;
    use crate::solana::rpc::InMemoryAccountFetcher;
    use solana_address::Address;
    use solana_keypair::Keypair;
    use solana_signer::Signer;

    fn valid_base_token_bytes(owner: [u8; 32], amount: u64) -> Vec<u8> {
        let mut buf = vec![0u8; SPL_TOKEN_ACCOUNT_LEN];
        buf[0..32].copy_from_slice(&[9u8; 32]); // mint
        buf[32..64].copy_from_slice(&owner);
        buf[64..72].copy_from_slice(&amount.to_le_bytes());
        buf[108] = 1; // Initialized
        buf
    }

    #[test]
    fn ed25519_curve_check_matches_solana_address_across_1000_keys_and_pdas() {
        let prog = Address::new_from_array([42u8; 32]);
        for i in 0..500u32 {
            let (pda, _) = Address::find_program_address(&[b"vault", &i.to_le_bytes()], &prog);
            let pda_bytes = pda.to_bytes();
            assert_eq!(
                is_ed25519_on_curve(&pda_bytes),
                pda.is_on_curve(),
                "PDA mismatch at {i}"
            );
            assert!(!is_ed25519_on_curve(&pda_bytes));

            let mut candidate = [0u8; 32];
            candidate[0..4].copy_from_slice(&i.to_le_bytes());
            candidate[4..8].copy_from_slice(&(i.wrapping_mul(2654435761)).to_le_bytes());
            let addr = Address::new_from_array(candidate);
            assert_eq!(
                is_ed25519_on_curve(&candidate),
                addr.is_on_curve(),
                "candidate mismatch at {i}"
            );
            let b58 = encode_base58(&candidate);
            assert_eq!(decode_base58_pubkey(&b58), Some(candidate));
        }
    }

    #[test]
    fn r05_and_r19_reject_system_owned_token_shaped_data() {
        // Real on-curve pubkey (basepoint y = 4/5 mod p)
        let on_curve_pk = Address::new_unique().to_bytes();
        let addr_str = encode_base58(&on_curve_pk);
        let spoofed = FetchedAccount {
            pubkey: addr_str,
            slot: 100,
            exists: true,
            lamports: 2_039_280,
            owner: SYSTEM_PROGRAM_ID.into(),
            executable: false,
            data: valid_base_token_bytes(on_curve_pk, 1_000_000_000),
            rent_epoch: Some(0),
        };

        let dispatched = dispatch_fetched_account(&spoofed, &DispatchConfig::default());
        assert!(matches!(
            dispatched,
            DispatchedAccount::UnsupportedOrAmbiguous { .. }
        ));
    }

    #[test]
    fn r17_dispatches_165_byte_token_2022_account_as_base_token_account() {
        let owner = Address::new_unique().to_bytes();
        let acct = Address::new_unique().to_bytes();
        let fetched = FetchedAccount {
            pubkey: encode_base58(&acct),
            slot: 200,
            exists: true,
            lamports: 2_039_280,
            owner: TOKEN_2022_PROGRAM_ID.into(),
            executable: false,
            data: valid_base_token_bytes(owner, 500_000),
            rent_epoch: Some(0),
        };

        let dispatched = dispatch_fetched_account(&fetched, &DispatchConfig::default());
        match dispatched {
            DispatchedAccount::SplTokenAccount { program_id, parsed } => {
                assert_eq!(program_id, TOKEN_2022_PROGRAM_ID);
                assert_eq!(parsed.amount, 500_000);
                assert!(!parsed.has_unsupported_extensions);
            }
            other => panic!("expected SplTokenAccount, got {other:?}"),
        }
    }

    #[test]
    fn r18_and_r25_classify_off_curve_pda_as_unresolved_not_ed25519() {
        let prog = Address::new_from_array([7u8; 32]);
        let (pda_alloc, _) = Address::find_program_address(&[b"alloc"], &prog);
        let (pda_unalloc, _) = Address::find_program_address(&[b"unalloc"], &prog);

        let mut store = InMemoryAccountFetcher::new(300);
        store.insert(FetchedAccount {
            pubkey: pda_alloc.to_string(),
            slot: 300,
            exists: true,
            lamports: 1_000_000,
            owner: SYSTEM_PROGRAM_ID.into(),
            executable: false,
            data: Vec::new(),
            rent_epoch: Some(0),
        });

        let cfg = DispatchConfig::default();
        // R18: System-owned empty-data off-curve address -> UnresolvedPda
        let c1 = classify_authority_address(
            &pda_alloc.to_string(),
            &store,
            &cfg,
            &mut BTreeSet::new(),
            0,
        )
        .unwrap();
        assert!(matches!(c1, ClassifiedAuthority::UnresolvedPda { .. }));

        // R25: Unallocated off-curve address -> UnresolvedPda
        let c2 = classify_authority_address(
            &pda_unalloc.to_string(),
            &store,
            &cfg,
            &mut BTreeSet::new(),
            0,
        )
        .unwrap();
        assert!(matches!(c2, ClassifiedAuthority::UnresolvedPda { .. }));

        // Contrast: On-curve address -> ClassicalEd25519
        let on_curve = Keypair::new().pubkey();
        let c3 = classify_authority_address(
            &on_curve.to_string(),
            &store,
            &cfg,
            &mut BTreeSet::new(),
            0,
        )
        .unwrap();
        assert!(matches!(
            c3,
            ClassifiedAuthority::ClassicalEd25519 { exists: false, .. }
        ));
    }

    #[test]
    fn r22_verifies_pq_vault_owning_program_id_before_trusting_bytes() {
        let owner_kp = MlDsa44Keypair::generate().unwrap();
        let rec_kp = MlDsa44Keypair::generate().unwrap();
        let vault = PqCustodyVaultAccount {
            owner_ml_dsa_44: owner_kp.verifying_key().clone(),
            recovery_mode: RecoveryPolicyMode::HybridEd25519AndMlDsa44,
            recovery_ml_dsa_44: rec_kp.verifying_key().clone(),
            nonce: 1,
        };
        let vault_addr = Address::new_unique().to_string();
        let trusted_prog = Address::new_unique().to_string();
        let rogue_prog = Address::new_unique().to_string();

        let fetched = FetchedAccount {
            pubkey: vault_addr.clone(),
            slot: 400,
            exists: true,
            lamports: 20_000_000,
            owner: rogue_prog,
            executable: false,
            data: vault.to_bytes(),
            rent_epoch: Some(0),
        };

        // Owned by rogue program -> rejected as CustomProgramAccount (UnresolvedPda)
        let cfg = DispatchConfig {
            pq_custody_program_id: Some(trusted_prog.clone()),
            squads_multisig: None,
        };
        assert!(matches!(
            dispatch_fetched_account(&fetched, &cfg),
            DispatchedAccount::CustomProgramAccount { .. }
        ));

        // Owned by trusted PQ program -> verified PqCustodyVault
        let mut valid_fetched = fetched;
        valid_fetched.owner = trusted_prog;
        assert!(matches!(
            dispatch_fetched_account(&valid_fetched, &cfg),
            DispatchedAccount::PqCustodyVault { .. }
        ));
    }
}
