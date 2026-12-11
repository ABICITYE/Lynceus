use std::fmt;

use serde::{Deserialize, Serialize};

use crate::solana::encode_base58;

pub const SPL_MINT_ACCOUNT_LEN: usize = 82;
pub const SPL_TOKEN_ACCOUNT_LEN: usize = 165;
pub const SPL_MULTISIG_ACCOUNT_LEN: usize = 355;
pub const PROGRAM_DATA_HEADER_LEN: usize = 45;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdapterError {
    InvalidAccountLength { expected_min: usize, actual: usize },
    UninitializedAccount,
    InvalidBooleanByte(u8),
    InvalidCOptionTag(u32),
    InvalidProgramDataTag(u32),
    InvalidMultisigThreshold { m: u8, n: u8 },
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
            Self::UninitializedAccount => write!(f, "Solana account is uninitialized"),
            Self::InvalidBooleanByte(b) => {
                write!(f, "invalid boolean byte {b} (expected 0 or 1)")
            }
            Self::InvalidCOptionTag(tag) => {
                write!(f, "invalid COption discriminant {tag} (expected 0 or 1)")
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
            // Token-2022 Mint requires padding to offset 165 and AccountType::Mint (1) at offset 165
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
                    // Uninitialized padding terminator is valid only with zero length and trailing zeros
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
                    // ExtensionType::MintCloseAuthority = 3 (exact 32-byte value)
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
                    // ExtensionType::PermanentDelegate = 12 (exact 32-byte value)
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
                    // Unrecognized extension type OR malformed length on a recognized extension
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
        buf.push(1); // AccountType::Mint = 1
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
        // 166-byte header + 36-byte PermanentDelegate + 36-byte MintCloseAuthority = 238 bytes
        let perm_del = [33u8; 32];
        let mut buf = token2022_mint_header();
        buf.extend_from_slice(&12u16.to_le_bytes());
        buf.extend_from_slice(&32u16.to_le_bytes());
        buf.extend_from_slice(&perm_del);
        buf.extend_from_slice(&3u16.to_le_bytes());
        buf.extend_from_slice(&32u16.to_le_bytes());
        buf.extend_from_slice(&[0u8; 32]); // zero pubkey = unset close authority

        assert_eq!(buf.len(), 238);
        let parsed = parse_spl_mint_account(&buf).unwrap();
        assert_eq!(parsed.permanent_delegate, Some(encode_base58(&perm_del)));
        assert_eq!(parsed.mint_close_authority, None);
        assert!(!parsed.has_unsupported_extensions);
    }

    #[test]
    fn m10_and_m11_reject_unknown_extensions_and_invalid_lengths() {
        // M10: Unknown TLV extension type 999
        let mut unknown = token2022_mint_header();
        unknown.extend_from_slice(&999u16.to_le_bytes());
        unknown.extend_from_slice(&4u16.to_le_bytes());
        unknown.extend_from_slice(&[1, 2, 3, 4]);
        assert!(
            parse_spl_mint_account(&unknown)
                .unwrap()
                .has_unsupported_extensions
        );

        // M11a: PermanentDelegate with length 31 (no partial extraction)
        let mut short_del = token2022_mint_header();
        short_del.extend_from_slice(&12u16.to_le_bytes());
        short_del.extend_from_slice(&31u16.to_le_bytes());
        short_del.extend_from_slice(&[44u8; 31]);
        let parsed_short = parse_spl_mint_account(&short_del).unwrap();
        assert!(parsed_short.has_unsupported_extensions);
        assert_eq!(parsed_short.permanent_delegate, None);

        // M11b: MintCloseAuthority with length 33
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
        // M13: Truncated 3-byte TLV header
        let mut trunc_hdr = token2022_mint_header();
        trunc_hdr.extend_from_slice(&[12, 0, 32]);
        assert!(
            parse_spl_mint_account(&trunc_hdr)
                .unwrap()
                .has_unsupported_extensions
        );

        // M14: Declared TLV value length (32) exceeds remaining buffer (16)
        let mut trunc_val = token2022_mint_header();
        trunc_val.extend_from_slice(&12u16.to_le_bytes());
        trunc_val.extend_from_slice(&32u16.to_le_bytes());
        trunc_val.extend_from_slice(&[9u8; 16]);
        assert!(
            parse_spl_mint_account(&trunc_val)
                .unwrap()
                .has_unsupported_extensions
        );

        // M15: Wrong AccountType (2 = TokenAccount instead of 1 = Mint) and short padding (100B)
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

        // M16a: Valid zero-padded trailing bytes after ext_type == 0, ext_len == 0
        let mut valid_pad = token2022_mint_header();
        valid_pad.extend_from_slice(&12u16.to_le_bytes());
        valid_pad.extend_from_slice(&32u16.to_le_bytes());
        valid_pad.extend_from_slice(&[7u8; 32]);
        valid_pad.extend_from_slice(&[0u8; 16]); // Uninitialized TLV terminator + zero pad
        assert!(
            !parse_spl_mint_account(&valid_pad)
                .unwrap()
                .has_unsupported_extensions
        );

        // M16b: Non-zero garbage after ext_type == 0 -> unsupported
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
