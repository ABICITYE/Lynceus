use std::fmt;

use serde::{Deserialize, Serialize};

use crate::solana::encode_base58;

pub const SPL_MINT_ACCOUNT_LEN: usize = 82;
pub const SPL_TOKEN_ACCOUNT_LEN: usize = 165;
pub const STAKE_ACCOUNT_LEN: usize = 200;
pub const SPL_MULTISIG_ACCOUNT_LEN: usize = 355;
pub const PROGRAM_DATA_HEADER_LEN: usize = 45;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdapterError {
    InvalidAccountLength { expected_min: usize, actual: usize },
    InvalidExactAccountLength { expected: usize, actual: usize },
    UninitializedAccount,
    InvalidBooleanByte(u8),
    InvalidCOptionTag(u32),
    InvalidStakeStateTag(u32),
    UnsupportedStakeState(u32),
    InvalidWarmupCooldownRate,
    InvalidProgramDataTag(u32),
    InvalidMultisigThreshold { m: u8, n: u8 },
    InvalidSquadsMultisigLayout(&'static str),
}

impl fmt::Display for AdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAccountLength {
                expected_min,
                actual,
            } => write!(
                f,
                "invalid Solana account length: expected at least {expected_min} bytes, got {actual}"
            ),
            Self::InvalidExactAccountLength { expected, actual } => write!(
                f,
                "invalid Solana account length: expected exactly {expected} bytes, got {actual}"
            ),
            Self::UninitializedAccount => write!(f, "Solana account is uninitialized"),
            Self::InvalidSquadsMultisigLayout(msg) => write!(f, "invalid Squads v4 Multisig: {msg}"),
            Self::InvalidBooleanByte(b) => {
                write!(f, "invalid boolean byte {b} (expected 0 or 1)")
            }
            Self::InvalidCOptionTag(tag) => {
                write!(f, "invalid COption discriminant {tag} (expected 0 or 1)")
            }
            Self::InvalidStakeStateTag(tag) => {
                write!(
                    f,
                    "unexpected Solana StakeStateV2 discriminant {tag} (expected 0..=3)"
                )
            }
            Self::UnsupportedStakeState(tag) => {
                write!(f, "unsupported Solana StakeStateV2 variant {tag}")
            }
            Self::InvalidWarmupCooldownRate => {
                write!(f, "invalid or non-finite Stake warmup/cooldown rate")
            }
            Self::InvalidProgramDataTag(tag) => {
                write!(f, "unexpected BPF Upgradeable Loader tag {tag} (expected 3)")
            }
            Self::InvalidMultisigThreshold { m, n } => {
                write!(f, "invalid SPL multisig threshold {m}-of-{n}")
            }
        }
    }
}

impl std::error::Error for AdapterError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedMintAccount {
    pub mint_authority: Option<String>,
    pub supply: u64,
    pub decimals: u8,
    pub freeze_authority: Option<String>,
    pub permanent_delegate: Option<String>,
    pub mint_close_authority: Option<String>,
    pub has_unsupported_extensions: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StakeAccountVariant {
    Initialized,
    Stake,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParsedStakeAccount {
    pub variant: StakeAccountVariant,
    pub rent_exempt_reserve: u64,
    pub staker: String,
    pub withdrawer: String,
    pub lockup_unix_timestamp: i64,
    pub lockup_epoch: u64,
    pub lockup_custodian: Option<String>,
    pub voter_pubkey: Option<String>,
    pub delegated_stake: u64,
    pub activation_epoch: Option<u64>,
    pub deactivation_epoch: Option<u64>,
    pub warmup_cooldown_rate: Option<f64>,
    pub credits_observed: Option<u64>,
    pub stake_flags: u8,
}

impl ParsedStakeAccount {
    /// Returns true if the time or epoch lockup is currently in force at the given chain clock.
    pub fn is_locked_at(&self, current_unix_timestamp: i64, current_epoch: u64) -> bool {
        self.lockup_unix_timestamp > current_unix_timestamp || self.lockup_epoch > current_epoch
    }

    /// Evaluates withdrawal authorization accounting for active lockups and custodian override.
    pub fn can_withdraw_at(
        &self,
        current_unix_timestamp: i64,
        current_epoch: u64,
        withdrawer_signed: bool,
        custodian_signed: bool,
    ) -> bool {
        if !withdrawer_signed {
            return false;
        }
        if self.is_locked_at(current_unix_timestamp, current_epoch) {
            return self.lockup_custodian.is_some() && custodian_signed;
        }
        true
    }

    /// Checks whether a delegated account's warmup/cooldown rate matches Solana's canonical
    /// protocol constants (0.25 pre-SIMD-0075 or 0.09 post-SIMD-0075).
    pub fn is_canonical_solana_rate(&self) -> Option<bool> {
        self.warmup_cooldown_rate
            .map(|r| (r - 0.25).abs() <= f64::EPSILON || (r - 0.09).abs() <= f64::EPSILON)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedTokenAccount {
    pub mint: String,
    pub owner: String,
    pub amount: u64,
    pub is_frozen: bool,
    pub delegate: Option<String>,
    pub delegated_amount: u64,
    pub close_authority: Option<String>,
    pub permanent_delegate: Option<String>,
    pub has_unsupported_extensions: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedMultisig {
    pub required: usize,
    pub signers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedProgramData {
    pub deployed_slot: u64,
    pub upgrade_authority: Option<String>,
}

fn read_pubkey(slice: &[u8]) -> String {
    encode_base58(&slice[..32])
}

fn is_zero_pubkey(slice: &[u8]) -> bool {
    slice[..32].iter().all(|&b| b == 0)
}

fn parse_coption_pubkey(
    tag_bytes: &[u8],
    key_bytes: &[u8],
) -> Result<Option<String>, AdapterError> {
    let tag = u32::from_le_bytes(tag_bytes.try_into().unwrap());
    match tag {
        0 => Ok(None),
        1 => Ok(Some(read_pubkey(key_bytes))),
        other => Err(AdapterError::InvalidCOptionTag(other)),
    }
}

/// Pure byte-layout parser for an 82-byte SPL Token Mint (and Token-2022 Mint TLV extensions).
/// Note: Callers must verify account program ownership (`Tokenkeg...` or `TokenzQd...`) before trusting.
pub fn parse_spl_mint_account(data: &[u8]) -> Result<ParsedMintAccount, AdapterError> {
    if data.len() < SPL_MINT_ACCOUNT_LEN {
        return Err(AdapterError::InvalidAccountLength {
            expected_min: SPL_MINT_ACCOUNT_LEN,
            actual: data.len(),
        });
    }

    match data[45] {
        0 => return Err(AdapterError::UninitializedAccount),
        1 => {}
        other => return Err(AdapterError::InvalidBooleanByte(other)),
    }

    let mint_authority = parse_coption_pubkey(&data[0..4], &data[4..36])?;
    let supply = u64::from_le_bytes(data[36..44].try_into().unwrap());
    let decimals = data[44];
    let freeze_authority = parse_coption_pubkey(&data[46..50], &data[50..82])?;

    let mut permanent_delegate = None;
    let mut mint_close_authority = None;
    let mut has_unsupported_extensions = false;

    if data.len() > SPL_MINT_ACCOUNT_LEN {
        if data.get(SPL_TOKEN_ACCOUNT_LEN) != Some(&1) {
            has_unsupported_extensions = true;
        } else {
            let mut seen_perm_delegate = false;
            let mut seen_close_authority = false;
            let mut cursor = SPL_TOKEN_ACCOUNT_LEN + 1;

            while cursor < data.len() {
                if data.len() - cursor < 4 {
                    has_unsupported_extensions = true;
                    break;
                }
                let ext_type = u16::from_le_bytes([data[cursor], data[cursor + 1]]);
                let ext_len = u16::from_le_bytes([data[cursor + 2], data[cursor + 3]]) as usize;
                let value_start = cursor + 4;

                if ext_type == 0 {
                    if ext_len != 0 || data[value_start..].iter().any(|&b| b != 0) {
                        has_unsupported_extensions = true;
                    }
                    break;
                }

                let Some(value_end) = value_start.checked_add(ext_len) else {
                    has_unsupported_extensions = true;
                    break;
                };
                if value_end > data.len() {
                    has_unsupported_extensions = true;
                    break;
                }

                match (ext_type, ext_len) {
                    (3, 32) => {
                        if seen_close_authority {
                            has_unsupported_extensions = true;
                        } else {
                            seen_close_authority = true;
                            if !is_zero_pubkey(&data[value_start..value_end]) {
                                mint_close_authority =
                                    Some(read_pubkey(&data[value_start..value_end]));
                            }
                        }
                    }
                    (12, 32) => {
                        if seen_perm_delegate {
                            has_unsupported_extensions = true;
                        } else {
                            seen_perm_delegate = true;
                            if !is_zero_pubkey(&data[value_start..value_end]) {
                                permanent_delegate =
                                    Some(read_pubkey(&data[value_start..value_end]));
                            }
                        }
                    }
                    _ => {
                        has_unsupported_extensions = true;
                    }
                }

                cursor = value_end;
            }
        }
    }

    Ok(ParsedMintAccount {
        mint_authority,
        supply,
        decimals,
        freeze_authority,
        permanent_delegate,
        mint_close_authority,
        has_unsupported_extensions,
    })
}

/// Pure byte-layout parser for a 200-byte Solana `StakeStateV2` account.
/// Note: Callers must verify `owner == Stake11111111111111111111111111111111111111` before trusting.
pub fn parse_stake_account(data: &[u8]) -> Result<ParsedStakeAccount, AdapterError> {
    if data.len() != STAKE_ACCOUNT_LEN {
        return Err(AdapterError::InvalidExactAccountLength {
            expected: STAKE_ACCOUNT_LEN,
            actual: data.len(),
        });
    }

    let state_tag = u32::from_le_bytes(data[0..4].try_into().unwrap());
    let variant = match state_tag {
        0 => return Err(AdapterError::UninitializedAccount),
        1 => StakeAccountVariant::Initialized,
        2 => StakeAccountVariant::Stake,
        3 => return Err(AdapterError::UnsupportedStakeState(3)),
        other => return Err(AdapterError::InvalidStakeStateTag(other)),
    };

    let rent_exempt_reserve = u64::from_le_bytes(data[4..12].try_into().unwrap());
    let staker = read_pubkey(&data[12..44]);
    let withdrawer = read_pubkey(&data[44..76]);
    let lockup_unix_timestamp = i64::from_le_bytes(data[76..84].try_into().unwrap());
    let lockup_epoch = u64::from_le_bytes(data[84..92].try_into().unwrap());
    let lockup_custodian = if is_zero_pubkey(&data[92..124]) {
        None
    } else {
        Some(read_pubkey(&data[92..124]))
    };

    match variant {
        StakeAccountVariant::Initialized => Ok(ParsedStakeAccount {
            variant,
            rent_exempt_reserve,
            staker,
            withdrawer,
            lockup_unix_timestamp,
            lockup_epoch,
            lockup_custodian,
            voter_pubkey: None,
            delegated_stake: 0,
            activation_epoch: None,
            deactivation_epoch: None,
            warmup_cooldown_rate: None,
            credits_observed: None,
            stake_flags: 0,
        }),
        StakeAccountVariant::Stake => {
            let voter_pubkey = Some(read_pubkey(&data[124..156]));
            let delegated_stake = u64::from_le_bytes(data[156..164].try_into().unwrap());
            let activation_epoch = Some(u64::from_le_bytes(data[164..172].try_into().unwrap()));
            let deactivation_epoch = Some(u64::from_le_bytes(data[172..180].try_into().unwrap()));
            let rate = f64::from_le_bytes(data[180..188].try_into().unwrap());
            if !rate.is_finite() || rate <= 0.0 || rate > 1.0 {
                return Err(AdapterError::InvalidWarmupCooldownRate);
            }
            let credits_observed = Some(u64::from_le_bytes(data[188..196].try_into().unwrap()));
            let stake_flags = data[196];

            Ok(ParsedStakeAccount {
                variant,
                rent_exempt_reserve,
                staker,
                withdrawer,
                lockup_unix_timestamp,
                lockup_epoch,
                lockup_custodian,
                voter_pubkey,
                delegated_stake,
                activation_epoch,
                deactivation_epoch,
                warmup_cooldown_rate: Some(rate),
                credits_observed,
                stake_flags,
            })
        }
    }
}

/// Parses a 165-byte SPL Token account (and inspects Token-2022 TLV extensions if present).
pub fn parse_spl_token_account(data: &[u8]) -> Result<ParsedTokenAccount, AdapterError> {
    if data.len() < SPL_TOKEN_ACCOUNT_LEN {
        return Err(AdapterError::InvalidAccountLength {
            expected_min: SPL_TOKEN_ACCOUNT_LEN,
            actual: data.len(),
        });
    }

    let state_byte = data[108];
    if state_byte == 0 {
        return Err(AdapterError::UninitializedAccount);
    }
    let is_frozen = state_byte == 2;

    let mint = read_pubkey(&data[0..32]);
    let owner = read_pubkey(&data[32..64]);
    let amount = u64::from_le_bytes(data[64..72].try_into().unwrap());

    let delegate_opt = u32::from_le_bytes(data[72..76].try_into().unwrap());
    let delegate = if delegate_opt == 1 {
        Some(read_pubkey(&data[76..108]))
    } else {
        None
    };
    let delegated_amount = u64::from_le_bytes(data[121..129].try_into().unwrap());

    let close_opt = u32::from_le_bytes(data[129..133].try_into().unwrap());
    let close_authority = if close_opt == 1 {
        Some(read_pubkey(&data[133..165]))
    } else {
        None
    };

    let mut permanent_delegate = None;
    let mut has_unsupported_extensions = false;

    if data.len() > SPL_TOKEN_ACCOUNT_LEN {
        if data.get(SPL_TOKEN_ACCOUNT_LEN) != Some(&2) {
            has_unsupported_extensions = true;
        } else {
            let mut offset = SPL_TOKEN_ACCOUNT_LEN + 1;
            while offset + 4 <= data.len() {
                let ext_type = u16::from_le_bytes(data[offset..offset + 2].try_into().unwrap());
                let ext_len =
                    u16::from_le_bytes(data[offset + 2..offset + 4].try_into().unwrap()) as usize;
                offset += 4;
                if ext_type == 0 {
                    break;
                }
                if offset + ext_len > data.len() {
                    has_unsupported_extensions = true;
                    break;
                }
                match ext_type {
                    12 if ext_len == 32 => {
                        if !is_zero_pubkey(&data[offset..offset + 32]) {
                            permanent_delegate = Some(read_pubkey(&data[offset..offset + 32]));
                        }
                    }
                    _ => {
                        has_unsupported_extensions = true;
                    }
                }
                offset += ext_len;
            }
        }
    }

    Ok(ParsedTokenAccount {
        mint,
        owner,
        amount,
        is_frozen,
        delegate,
        delegated_amount,
        close_authority,
        permanent_delegate,
        has_unsupported_extensions,
    })
}

/// Parses a 355-byte SPL Token Multisig account.
pub fn parse_spl_multisig(data: &[u8]) -> Result<ParsedMultisig, AdapterError> {
    if data.len() < SPL_MULTISIG_ACCOUNT_LEN {
        return Err(AdapterError::InvalidAccountLength {
            expected_min: SPL_MULTISIG_ACCOUNT_LEN,
            actual: data.len(),
        });
    }

    let m = data[0];
    let n = data[1];
    let is_initialized = data[2];

    if is_initialized != 1 {
        return Err(AdapterError::UninitializedAccount);
    }
    if m == 0 || n == 0 || m > n || n > 11 {
        return Err(AdapterError::InvalidMultisigThreshold { m, n });
    }

    let mut signers = Vec::with_capacity(n as usize);
    for i in 0..(n as usize) {
        let start = 3 + i * 32;
        signers.push(read_pubkey(&data[start..start + 32]));
    }

    Ok(ParsedMultisig {
        required: m as usize,
        signers,
    })
}

/// Parses the 45-byte header of a BPF Upgradeable Loader ProgramData account.
pub fn parse_upgradeable_program_data(data: &[u8]) -> Result<ParsedProgramData, AdapterError> {
    if data.len() < PROGRAM_DATA_HEADER_LEN {
        return Err(AdapterError::InvalidAccountLength {
            expected_min: PROGRAM_DATA_HEADER_LEN,
            actual: data.len(),
        });
    }

    let tag = u32::from_le_bytes(data[0..4].try_into().unwrap());
    if tag != 3 {
        return Err(AdapterError::InvalidProgramDataTag(tag));
    }

    let deployed_slot = u64::from_le_bytes(data[4..12].try_into().unwrap());
    let upgrade_authority = match data[12] {
        0 => None,
        1 => Some(read_pubkey(&data[13..45])),
        _ => return Err(AdapterError::InvalidProgramDataTag(tag)),
    };

    Ok(ParsedProgramData {
        deployed_slot,
        upgrade_authority,
    })
}

#[cfg(test)]
mod mint_tests {
    use super::*;

    fn valid_mint_bytes(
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

    fn token2022_mint_header() -> Vec<u8> {
        let mut buf = valid_mint_bytes(None, 1_000_000, 6, None);
        buf.resize(165, 0);
        buf.push(1);
        buf
    }

    #[test]
    fn m01_rejects_truncated_mint_buffers() {
        assert_eq!(
            parse_spl_mint_account(&[]),
            Err(AdapterError::InvalidAccountLength {
                expected_min: 82,
                actual: 0
            })
        );
        assert_eq!(
            parse_spl_mint_account(&[0u8; 81]),
            Err(AdapterError::InvalidAccountLength {
                expected_min: 82,
                actual: 81
            })
        );
    }

    #[test]
    fn m02_and_m03_validate_is_initialized_byte() {
        let mut uninit = valid_mint_bytes(None, 0, 6, None);
        uninit[45] = 0;
        assert_eq!(
            parse_spl_mint_account(&uninit),
            Err(AdapterError::UninitializedAccount)
        );

        let mut corrupt = valid_mint_bytes(None, 0, 6, None);
        corrupt[45] = 2;
        assert_eq!(
            parse_spl_mint_account(&corrupt),
            Err(AdapterError::InvalidBooleanByte(2))
        );
    }

    #[test]
    fn m04_and_m05_reject_invalid_coption_discriminants() {
        let mut bad_mint = valid_mint_bytes(None, 100, 6, None);
        bad_mint[0..4].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            parse_spl_mint_account(&bad_mint),
            Err(AdapterError::InvalidCOptionTag(2))
        );

        let mut bad_freeze = valid_mint_bytes(None, 100, 6, None);
        bad_freeze[46..50].copy_from_slice(&99u32.to_le_bytes());
        assert_eq!(
            parse_spl_mint_account(&bad_freeze),
            Err(AdapterError::InvalidCOptionTag(99))
        );
    }

    #[test]
    fn m06_and_m07_parse_authorities_and_ignore_none_residuals() {
        let mint_pk = [11u8; 32];
        let freeze_pk = [22u8; 32];
        let buf = valid_mint_bytes(Some(mint_pk), 1_000_000_000_000, 6, Some(freeze_pk));
        let parsed = parse_spl_mint_account(&buf).unwrap();
        assert_eq!(parsed.mint_authority, Some(encode_base58(&mint_pk)));
        assert_eq!(parsed.freeze_authority, Some(encode_base58(&freeze_pk)));
        assert_eq!(parsed.supply, 1_000_000_000_000);
        assert_eq!(parsed.decimals, 6);
        assert!(!parsed.has_unsupported_extensions);

        let mut none_buf = valid_mint_bytes(None, 500_000, 9, None);
        none_buf[4..36].fill(0xAA);
        none_buf[50..82].fill(0xBB);
        let none_parsed = parse_spl_mint_account(&none_buf).unwrap();
        assert_eq!(none_parsed.mint_authority, None);
        assert_eq!(none_parsed.freeze_authority, None);
    }

    #[test]
    fn m08_and_m09_parse_valid_238_byte_token2022_mint_extensions() {
        let perm_del = [33u8; 32];
        let mut buf = token2022_mint_header();
        buf.extend_from_slice(&12u16.to_le_bytes());
        buf.extend_from_slice(&32u16.to_le_bytes());
        buf.extend_from_slice(&perm_del);
        buf.extend_from_slice(&3u16.to_le_bytes());
        buf.extend_from_slice(&32u16.to_le_bytes());
        buf.extend_from_slice(&[0u8; 32]);

        assert_eq!(buf.len(), 238);
        let parsed = parse_spl_mint_account(&buf).unwrap();
        assert_eq!(parsed.permanent_delegate, Some(encode_base58(&perm_del)));
        assert_eq!(parsed.mint_close_authority, None);
        assert!(!parsed.has_unsupported_extensions);
    }

    #[test]
    fn m10_and_m11_reject_unknown_extensions_and_invalid_lengths() {
        let mut unknown = token2022_mint_header();
        unknown.extend_from_slice(&999u16.to_le_bytes());
        unknown.extend_from_slice(&4u16.to_le_bytes());
        unknown.extend_from_slice(&[1, 2, 3, 4]);
        assert!(
            parse_spl_mint_account(&unknown)
                .unwrap()
                .has_unsupported_extensions
        );

        let mut short_del = token2022_mint_header();
        short_del.extend_from_slice(&12u16.to_le_bytes());
        short_del.extend_from_slice(&31u16.to_le_bytes());
        short_del.extend_from_slice(&[44u8; 31]);
        let parsed_short = parse_spl_mint_account(&short_del).unwrap();
        assert!(parsed_short.has_unsupported_extensions);
        assert_eq!(parsed_short.permanent_delegate, None);

        let mut long_close = token2022_mint_header();
        long_close.extend_from_slice(&3u16.to_le_bytes());
        long_close.extend_from_slice(&33u16.to_le_bytes());
        long_close.extend_from_slice(&[55u8; 33]);
        let parsed_long = parse_spl_mint_account(&long_close).unwrap();
        assert!(parsed_long.has_unsupported_extensions);
        assert_eq!(parsed_long.mint_close_authority, None);
    }

    #[test]
    fn m12_flags_duplicate_recognized_extensions() {
        let mut dup = token2022_mint_header();
        for fill in [10u8, 20u8] {
            dup.extend_from_slice(&12u16.to_le_bytes());
            dup.extend_from_slice(&32u16.to_le_bytes());
            dup.extend_from_slice(&[fill; 32]);
        }
        assert!(
            parse_spl_mint_account(&dup)
                .unwrap()
                .has_unsupported_extensions
        );
    }

    #[test]
    fn m13_m14_m15_m16_handle_tlv_truncation_account_type_and_trailing_bytes() {
        let mut trunc_hdr = token2022_mint_header();
        trunc_hdr.extend_from_slice(&[12, 0, 32]);
        assert!(
            parse_spl_mint_account(&trunc_hdr)
                .unwrap()
                .has_unsupported_extensions
        );

        let mut trunc_val = token2022_mint_header();
        trunc_val.extend_from_slice(&12u16.to_le_bytes());
        trunc_val.extend_from_slice(&32u16.to_le_bytes());
        trunc_val.extend_from_slice(&[9u8; 16]);
        assert!(
            parse_spl_mint_account(&trunc_val)
                .unwrap()
                .has_unsupported_extensions
        );

        let mut wrong_type = token2022_mint_header();
        wrong_type[165] = 2;
        assert!(
            parse_spl_mint_account(&wrong_type)
                .unwrap()
                .has_unsupported_extensions
        );

        let mut short_pad = valid_mint_bytes(None, 100, 6, None);
        short_pad.resize(100, 0);
        assert!(
            parse_spl_mint_account(&short_pad)
                .unwrap()
                .has_unsupported_extensions
        );

        let mut valid_pad = token2022_mint_header();
        valid_pad.extend_from_slice(&12u16.to_le_bytes());
        valid_pad.extend_from_slice(&32u16.to_le_bytes());
        valid_pad.extend_from_slice(&[7u8; 32]);
        valid_pad.extend_from_slice(&[0u8; 16]);
        assert!(
            !parse_spl_mint_account(&valid_pad)
                .unwrap()
                .has_unsupported_extensions
        );

        let mut dirty_pad = valid_pad.clone();
        *dirty_pad.last_mut().unwrap() = 0xFF;
        assert!(
            parse_spl_mint_account(&dirty_pad)
                .unwrap()
                .has_unsupported_extensions
        );
    }

    #[test]
    fn m17_never_panics_on_arbitrary_byte_inputs() {
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        for len in 0..=300 {
            for trial in 0..8 {
                let mut buf = vec![0u8; len];
                for byte in &mut buf {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    *byte = if trial == 0 { 0 } else { (seed & 0xFF) as u8 };
                }
                if len >= 46 && trial % 2 == 0 {
                    buf[45] = 1;
                }
                if len >= 166 && trial % 3 == 0 {
                    buf[165] = 1;
                }
                let _ = parse_spl_mint_account(&buf);
            }
        }
    }
}

#[cfg(test)]
mod stake_tests {
    use super::*;

    fn initialized_stake_bytes(
        reserve: u64,
        staker: [u8; 32],
        withdrawer: [u8; 32],
        lockup_ts: i64,
        lockup_epoch: u64,
        custodian: [u8; 32],
    ) -> [u8; STAKE_ACCOUNT_LEN] {
        let mut buf = [0u8; STAKE_ACCOUNT_LEN];
        buf[0..4].copy_from_slice(&1u32.to_le_bytes());
        buf[4..12].copy_from_slice(&reserve.to_le_bytes());
        buf[12..44].copy_from_slice(&staker);
        buf[44..76].copy_from_slice(&withdrawer);
        buf[76..84].copy_from_slice(&lockup_ts.to_le_bytes());
        buf[84..92].copy_from_slice(&lockup_epoch.to_le_bytes());
        buf[92..124].copy_from_slice(&custodian);
        buf
    }

    #[allow(clippy::too_many_arguments)]
    fn delegated_stake_bytes(
        reserve: u64,
        staker: [u8; 32],
        withdrawer: [u8; 32],
        voter: [u8; 32],
        stake_lamports: u64,
        activation_epoch: u64,
        deactivation_epoch: u64,
        rate: f64,
        credits: u64,
        flags: u8,
    ) -> [u8; STAKE_ACCOUNT_LEN] {
        let mut buf = initialized_stake_bytes(reserve, staker, withdrawer, 0, 0, [0u8; 32]);
        buf[0..4].copy_from_slice(&2u32.to_le_bytes());
        buf[124..156].copy_from_slice(&voter);
        buf[156..164].copy_from_slice(&stake_lamports.to_le_bytes());
        buf[164..172].copy_from_slice(&activation_epoch.to_le_bytes());
        buf[172..180].copy_from_slice(&deactivation_epoch.to_le_bytes());
        buf[180..188].copy_from_slice(&rate.to_le_bytes());
        buf[188..196].copy_from_slice(&credits.to_le_bytes());
        buf[196] = flags;
        buf
    }

    #[test]
    fn s01_s02_s19_enforce_exact_200_byte_length() {
        assert_eq!(
            parse_stake_account(&[]),
            Err(AdapterError::InvalidExactAccountLength {
                expected: 200,
                actual: 0
            })
        );
        assert_eq!(
            parse_stake_account(&[0u8; 199]),
            Err(AdapterError::InvalidExactAccountLength {
                expected: 200,
                actual: 199
            })
        );
        assert_eq!(
            parse_stake_account(&[0u8; 201]),
            Err(AdapterError::InvalidExactAccountLength {
                expected: 200,
                actual: 201
            })
        );
    }

    #[test]
    fn s03_s04_s05_validate_stake_state_discriminants() {
        let uninit = [0u8; STAKE_ACCOUNT_LEN];
        assert_eq!(
            parse_stake_account(&uninit),
            Err(AdapterError::UninitializedAccount)
        );

        let mut rewards_pool = [0u8; STAKE_ACCOUNT_LEN];
        rewards_pool[0..4].copy_from_slice(&3u32.to_le_bytes());
        assert_eq!(
            parse_stake_account(&rewards_pool),
            Err(AdapterError::UnsupportedStakeState(3))
        );

        let mut invalid = [0u8; STAKE_ACCOUNT_LEN];
        invalid[0..4].copy_from_slice(&4u32.to_le_bytes());
        assert_eq!(
            parse_stake_account(&invalid),
            Err(AdapterError::InvalidStakeStateTag(4))
        );
    }

    #[test]
    fn s06_s07_s18_parse_initialized_variant_and_ignore_tail_bytes() {
        let staker = [11u8; 32];
        let withdrawer = [22u8; 32];
        let mut buf = initialized_stake_bytes(2_282_880, staker, withdrawer, 0, 0, [0u8; 32]);
        // Populate non-zero bytes in 124..200 (including NaN at 180..188) to verify tail is ignored
        buf[124..200].fill(0xFF);

        let parsed = parse_stake_account(&buf).unwrap();
        assert_eq!(parsed.variant, StakeAccountVariant::Initialized);
        assert_eq!(parsed.rent_exempt_reserve, 2_282_880);
        assert_eq!(parsed.staker, encode_base58(&staker));
        assert_eq!(parsed.withdrawer, encode_base58(&withdrawer));
        assert_eq!(parsed.lockup_custodian, None);
        assert_eq!(parsed.voter_pubkey, None);
        assert_eq!(parsed.delegated_stake, 0);
        assert_eq!(parsed.activation_epoch, None);
        assert_eq!(parsed.deactivation_epoch, None);
        assert_eq!(parsed.warmup_cooldown_rate, None);
        assert_eq!(parsed.credits_observed, None);
        assert_eq!(parsed.stake_flags, 0);
        assert_eq!(parsed.is_canonical_solana_rate(), None);
    }

    #[test]
    fn s08_s09_s12_s14_s15_s16_parse_canonical_delegated_stake_offsets() {
        let staker = [1u8; 32];
        let withdrawer = [2u8; 32];
        let voter = [3u8; 32];
        let buf = delegated_stake_bytes(
            2_282_880,
            staker,
            withdrawer,
            voter,
            500_000_000_000,
            700,
            u64::MAX,
            0.25,
            1_234_567_890,
            0x01,
        );

        let parsed = parse_stake_account(&buf).unwrap();
        assert_eq!(parsed.variant, StakeAccountVariant::Stake);
        assert_eq!(parsed.voter_pubkey, Some(encode_base58(&voter)));
        assert_eq!(parsed.delegated_stake, 500_000_000_000);
        assert_eq!(parsed.activation_epoch, Some(700));
        assert_eq!(parsed.deactivation_epoch, Some(u64::MAX));
        assert!((parsed.warmup_cooldown_rate.unwrap() - 0.25).abs() <= f64::EPSILON);
        assert_eq!(parsed.is_canonical_solana_rate(), Some(true));
        assert_eq!(parsed.credits_observed, Some(1_234_567_890));
        assert_eq!(parsed.stake_flags, 0x01);

        // S09: Deactivating stake with post-SIMD-0075 0.09 rate
        let deact = delegated_stake_bytes(
            2_282_880,
            staker,
            withdrawer,
            voter,
            500_000_000_000,
            700,
            715,
            0.09,
            9_999,
            0,
        );
        let parsed_deact = parse_stake_account(&deact).unwrap();
        assert_eq!(parsed_deact.deactivation_epoch, Some(715));
        assert!((parsed_deact.warmup_cooldown_rate.unwrap() - 0.09).abs() <= f64::EPSILON);
        assert_eq!(parsed_deact.is_canonical_solana_rate(), Some(true));
    }

    #[test]
    fn s10_and_s11_evaluate_lockup_and_custodian_override() {
        let custodian = [99u8; 32];
        let buf = initialized_stake_bytes(
            2_282_880,
            [1u8; 32],
            [2u8; 32],
            1_800_000_000,
            900,
            custodian,
        );
        let parsed = parse_stake_account(&buf).unwrap();
        assert_eq!(parsed.lockup_custodian, Some(encode_base58(&custodian)));
        assert!(parsed.is_locked_at(1_700_000_000, 800));
        assert!(!parsed.can_withdraw_at(1_700_000_000, 800, true, false));
        assert!(parsed.can_withdraw_at(1_700_000_000, 800, true, true));
        assert!(!parsed.is_locked_at(1_800_000_000, 900));
        assert!(parsed.can_withdraw_at(1_800_000_000, 900, true, false));

        // S11: Negative unix_timestamp (pre-1970) parses cleanly as signed i64
        let neg_buf = initialized_stake_bytes(2_282_880, [1u8; 32], [2u8; 32], -100, 0, [0u8; 32]);
        let neg_parsed = parse_stake_account(&neg_buf).unwrap();
        assert_eq!(neg_parsed.lockup_unix_timestamp, -100);
        assert!(!neg_parsed.is_locked_at(0, 0));
    }

    #[test]
    fn s17_rejects_non_finite_or_out_of_domain_warmup_cooldown_rates() {
        for bad_rate in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 0.0, -0.25, 1.5] {
            let buf = delegated_stake_bytes(
                2_282_880,
                [1u8; 32],
                [2u8; 32],
                [3u8; 32],
                100,
                10,
                u64::MAX,
                bad_rate,
                0,
                0,
            );
            assert_eq!(
                parse_stake_account(&buf),
                Err(AdapterError::InvalidWarmupCooldownRate)
            );
        }
    }

    #[test]
    fn s13_never_panics_across_lengths_discriminants_and_random_inputs() {
        let mut seed: u64 = 0xD1B5_4A32_D192_ED03;
        for len in 0..=250 {
            let mut buf = vec![0u8; len];
            for byte in &mut buf {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                *byte = (seed & 0xFF) as u8;
            }
            let _ = parse_stake_account(&buf);
        }

        // Sweep 200-byte inputs across all discriminants (0, 1, 2, 3, invalid)
        for tag in [0u32, 1, 2, 3, 4, u32::MAX] {
            for trial in 0..200 {
                let mut buf = [0u8; STAKE_ACCOUNT_LEN];
                buf[0..4].copy_from_slice(&tag.to_le_bytes());
                for byte in &mut buf[4..] {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    *byte = if trial == 0 {
                        0xFF
                    } else {
                        (seed & 0xFF) as u8
                    };
                }
                let _ = parse_stake_account(&buf);
            }
        }
    }
}

pub const SQUADS_V4_PROGRAM_ID: &str = "SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf";
/// Anchor account discriminator `sha256("account:Multisig")[..8]`
pub const SQUADS_V4_MULTISIG_DISCRIMINATOR: [u8; 8] = [224, 116, 121, 186, 68, 161, 79, 236];
pub const SQUADS_V4_PERM_INITIATE: u8 = 0x01;
pub const SQUADS_V4_PERM_VOTE: u8 = 0x02;
pub const SQUADS_V4_PERM_EXECUTE: u8 = 0x04;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SquadsV4Member {
    pub pubkey: String,
    pub permissions_mask: u8,
}

impl SquadsV4Member {
    pub fn can_vote(&self) -> bool {
        (self.permissions_mask & SQUADS_V4_PERM_VOTE) != 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSquadsV4Multisig {
    pub create_key: String,
    /// Non-None when `config_authority != Pubkey::default()`, meaning a single key can unilaterally
    /// alter members or thresholds on this Squads v4 multisig.
    pub config_authority: Option<String>,
    pub threshold: usize,
    pub time_lock_seconds: u32,
    pub transaction_index: u64,
    pub stale_transaction_index: u64,
    pub rent_collector: Option<String>,
    pub bump: u8,
    pub members: Vec<SquadsV4Member>,
    pub voting_signers: Vec<String>,
}

/// Parses a canonical Squads v4 `Multisig` PDA account buffer.
pub fn parse_squads_v4_multisig(data: &[u8]) -> Result<ParsedSquadsV4Multisig, AdapterError> {
    if data.len() < 100 || data[0..8] != SQUADS_V4_MULTISIG_DISCRIMINATOR {
        return Err(AdapterError::InvalidSquadsMultisigLayout(
            "invalid Squads v4 Multisig discriminator or truncated header",
        ));
    }

    let create_key = encode_base58(&data[8..40]);
    let config_auth_bytes: [u8; 32] = data[40..72].try_into().unwrap();
    let config_authority = if config_auth_bytes == [0u8; 32] {
        None
    } else {
        Some(encode_base58(&config_auth_bytes))
    };

    let threshold = u16::from_le_bytes(data[72..74].try_into().unwrap()) as usize;
    let time_lock_seconds = u32::from_le_bytes(data[74..78].try_into().unwrap());
    let transaction_index = u64::from_le_bytes(data[78..86].try_into().unwrap());
    let stale_transaction_index = u64::from_le_bytes(data[86..94].try_into().unwrap());

    let (rent_collector, offset_after_rent) = match data[94] {
        0 => (None, 95usize),
        1 => {
            if data.len() < 132 {
                return Err(AdapterError::InvalidSquadsMultisigLayout(
                    "truncated Squads v4 Multisig rent_collector option",
                ));
            }
            (Some(encode_base58(&data[95..127])), 127usize)
        }
        _ => {
            return Err(AdapterError::InvalidSquadsMultisigLayout(
                "invalid Squads v4 Multisig Option discriminant",
            ));
        }
    };

    let bump = data[offset_after_rent];
    let vec_len_offset = offset_after_rent + 1;
    let member_count =
        u32::from_le_bytes(data[vec_len_offset..vec_len_offset + 4].try_into().unwrap()) as usize;

    if member_count == 0 || member_count > 64 {
        return Err(AdapterError::InvalidSquadsMultisigLayout(
            "Squads v4 Multisig member count out of bounds (1..=64)",
        ));
    }

    let members_start = vec_len_offset + 4;
    let expected_len = members_start + member_count * 33;
    if data.len() != expected_len {
        return Err(AdapterError::InvalidSquadsMultisigLayout(
            "Squads v4 Multisig buffer length mismatch with member vector",
        ));
    }

    let mut members = Vec::with_capacity(member_count);
    let mut voting_signers = Vec::new();
    let mut seen_keys = std::collections::BTreeSet::new();

    for i in 0..member_count {
        let base = members_start + i * 33;
        let pk = encode_base58(&data[base..base + 32]);
        if !seen_keys.insert(pk.clone()) {
            return Err(AdapterError::InvalidSquadsMultisigLayout(
                "Squads v4 Multisig contains duplicate member pubkey",
            ));
        }
        let permissions_mask = data[base + 32];
        let member = SquadsV4Member {
            pubkey: pk.clone(),
            permissions_mask,
        };
        if member.can_vote() {
            voting_signers.push(pk);
        }
        members.push(member);
    }

    if threshold == 0 || threshold > voting_signers.len() {
        return Err(AdapterError::InvalidSquadsMultisigLayout(
            "Squads v4 Multisig threshold exceeds voting members or is zero",
        ));
    }

    Ok(ParsedSquadsV4Multisig {
        create_key,
        config_authority,
        threshold,
        time_lock_seconds,
        transaction_index,
        stale_transaction_index,
        rent_collector,
        bump,
        members,
        voting_signers,
    })
}
