use std::fmt;

use serde::{Deserialize, Serialize};

use crate::solana::encode_base58;

pub const SPL_TOKEN_ACCOUNT_LEN: usize = 165;
pub const SPL_MULTISIG_ACCOUNT_LEN: usize = 355;
pub const PROGRAM_DATA_HEADER_LEN: usize = 45;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdapterError {
    InvalidAccountLength { expected_min: usize, actual: usize },
    UninitializedAccount,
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

    // Token-2022 accounts append 1 byte AccountType (2 = Account) + TLV entries after byte 165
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
                    // ExtensionType::PermanentDelegate = 12
                    12 if ext_len >= 32 => {
                        if !is_zero_pubkey(&data[offset..offset + 32]) {
                            permanent_delegate = Some(read_pubkey(&data[offset..offset + 32]));
                        }
                    }
                    // TransferHook (14), NonTransferable (9), ConfidentialTransferAccount (16)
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
