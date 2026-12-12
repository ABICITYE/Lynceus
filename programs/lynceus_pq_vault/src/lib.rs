use fips204::ml_dsa_44::{PublicKey, PK_LEN, SIG_LEN};
use fips204::traits::{SerDes, Verifier};
pub use solana_program;
use solana_program::{
    account_info::{next_account_info, AccountInfo},
    entrypoint::ProgramResult,
    instruction::{AccountMeta, Instruction},
    program::invoke_signed,
    program_error::ProgramError,
    pubkey::Pubkey,
};

#[cfg(not(feature = "no-entrypoint"))]
solana_program::entrypoint!(process_instruction);

pub const PQ_VAULT_MAGIC: &[u8; 8] = b"LYNC_PQ1";
/// 8 (magic) + 1 (recovery_mode) + 8 (nonce) + 1312 (owner pk) + 1312 (recovery pk) = 2,641 bytes
pub const PQ_VAULT_ACCOUNT_LEN: usize = 8 + 1 + 8 + PK_LEN + PK_LEN;

pub const SIG_BUF_MAGIC: &[u8; 8] = b"LYNC_SB1";
/// 8 (magic) + 32 (vault_pubkey) + 8 (target_nonce) + 1 (complete_mask) + 2420 (sig) = 2,469 bytes
pub const SIG_BUF_ACCOUNT_LEN: usize = 8 + 32 + 8 + 1 + SIG_LEN;
pub const MAX_CHUNK_PAYLOAD: usize = 850;
const CUSTODY_CONTEXT: &[u8] = b"lynceus-solana-pq-custody-v1";

pub const SPL_TOKEN_PROGRAM_ID_BYTES: [u8; 32] = [
    6, 221, 246, 225, 215, 101, 161, 147, 217, 203, 225, 70, 206, 235, 121, 172, 28, 180, 133, 237,
    95, 91, 55, 145, 58, 140, 245, 133, 126, 255, 0, 169,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RecoveryPolicyMode {
    Classical2Of3Ed25519 = 0,
    HybridEd25519AndMlDsa44 = 1,
}

impl RecoveryPolicyMode {
    pub fn from_u8(v: u8) -> Result<Self, ProgramError> {
        match v {
            0 => Ok(Self::Classical2Of3Ed25519),
            1 => Ok(Self::HybridEd25519AndMlDsa44),
            _ => Err(ProgramError::InvalidInstructionData),
        }
    }
}

/// On-chain instruction discriminants (compact enough to fit well inside Solana's 1,232-byte MTU).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum VaultInstructionTag {
    InitializeVault = 0,
    UploadSignatureChunk = 1,
    RotateRecoveryOwner = 2,
    ExecuteSplTransfer = 3,
}

pub fn derive_vault_pda(create_key: &Pubkey, program_id: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[b"pq_vault", create_key.as_ref()], program_id)
}

pub fn derive_sig_buffer_pda(vault_pda: &Pubkey, nonce: u64, program_id: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(
        &[b"sig_buf", vault_pda.as_ref(), &nonce.to_le_bytes()],
        program_id,
    )
}

/// Pure-Rust Base58 encoder matching `solana_address::Address::to_string()` for domain-separated messages.
pub fn encode_pubkey_base58(bytes: &[u8; 32]) -> String {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut digits = [0u8; 64];
    let mut digit_len = 1usize;

    for &byte in bytes {
        let mut carry = byte as u32;
        for d in digits.iter_mut().take(digit_len) {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits[digit_len] = (carry % 58) as u8;
            digit_len += 1;
            carry /= 58;
        }
    }

    let mut out = String::with_capacity(44);
    for &b in bytes {
        if b == 0 {
            out.push('1');
        } else {
            break;
        }
    }
    for i in (0..digit_len).rev() {
        out.push(ALPHABET[digits[i] as usize] as char);
    }
    out
}

/// Pure-Rust SHA-256 hex fingerprint matching `lynceus::pq::MlDsa44VerifyingKey::fingerprint_hex()`.
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    #[allow(clippy::chunks_exact_to_as_chunks)]
    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..(i + 1) * 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for word in h {
        for b in word.to_be_bytes() {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

pub fn build_custody_auth_message(
    vault_pda: &Pubkey,
    action_tag: &str,
    nonce: u64,
    target_principal: &str,
) -> Vec<u8> {
    let vault_str = encode_pubkey_base58(&vault_pda.to_bytes());
    let mut msg = Vec::with_capacity(64 + target_principal.len());
    msg.extend_from_slice(b"LYNCEUS_CUSTODY_AUTH_V1|");
    msg.extend_from_slice(vault_str.as_bytes());
    msg.push(b'|');
    msg.extend_from_slice(action_tag.as_bytes());
    msg.push(b'|');
    msg.extend_from_slice(&nonce.to_le_bytes());
    msg.push(b'|');
    msg.extend_from_slice(target_principal.as_bytes());
    msg
}

pub fn process_instruction(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    instruction_data: &[u8],
) -> ProgramResult {
    let (&tag, payload) = instruction_data
        .split_first()
        .ok_or(ProgramError::InvalidInstructionData)?;

    match tag {
        0 => process_initialize_vault(program_id, accounts, payload),
        1 => process_upload_signature_chunk(program_id, accounts, payload),
        2 => process_rotate_recovery_owner(program_id, accounts, payload),
        3 => process_execute_spl_transfer(program_id, accounts, payload),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

/// Tag 0 (`InitializeVault`):
/// payload: [recovery_mode: u8]
/// accounts:
///   0. `[signer]` create_key
///   1. `[writable]` vault_pda (`["pq_vault", create_key]`, pre-allocated 2,641 bytes owned by program_id)
///   2. `[]` owner_pk_account (1,312-byte account holding initial owner ML-DSA-44 verifying key)
///   3. `[]` recovery_pk_account (1,312-byte account holding recovery ML-DSA-44 verifying key)
#[inline(never)]
fn process_initialize_vault(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    payload: &[u8],
) -> ProgramResult {
    if payload.len() != 1 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let recovery_mode = RecoveryPolicyMode::from_u8(payload[0])?;

    let iter = &mut accounts.iter();
    let create_key = next_account_info(iter)?;
    let vault_acc = next_account_info(iter)?;
    let owner_pk_acc = next_account_info(iter)?;
    let recovery_pk_acc = next_account_info(iter)?;

    if !create_key.is_signer || !vault_acc.is_writable || vault_acc.owner != program_id {
        return Err(ProgramError::MissingRequiredSignature);
    }

    let (expected_pda, _bump) = derive_vault_pda(create_key.key, program_id);
    if vault_acc.key != &expected_pda {
        return Err(ProgramError::InvalidSeeds);
    }

    let owner_bytes = owner_pk_acc.try_borrow_data()?;
    let recovery_bytes = recovery_pk_acc.try_borrow_data()?;
    if owner_bytes.len() != PK_LEN || recovery_bytes.len() != PK_LEN {
        return Err(ProgramError::InvalidAccountData);
    }
    let owner_arr: Box<[u8; PK_LEN]> = owner_bytes
        .as_ref()
        .to_vec()
        .into_boxed_slice()
        .try_into()
        .unwrap();
    let rec_arr: Box<[u8; PK_LEN]> = recovery_bytes
        .as_ref()
        .to_vec()
        .into_boxed_slice()
        .try_into()
        .unwrap();
    PublicKey::try_from_bytes(*owner_arr).map_err(|_| ProgramError::InvalidAccountData)?;
    PublicKey::try_from_bytes(*rec_arr).map_err(|_| ProgramError::InvalidAccountData)?;

    let mut vault_data = vault_acc.try_borrow_mut_data()?;
    if vault_data.len() != PQ_VAULT_ACCOUNT_LEN {
        return Err(ProgramError::InvalidAccountData);
    }
    if &vault_data[0..8] == PQ_VAULT_MAGIC {
        return Err(ProgramError::AccountAlreadyInitialized);
    }

    vault_data[0..8].copy_from_slice(PQ_VAULT_MAGIC);
    vault_data[8] = recovery_mode as u8;
    vault_data[9..17].copy_from_slice(&0u64.to_le_bytes());
    vault_data[17..17 + PK_LEN].copy_from_slice(&*owner_arr);
    vault_data[17 + PK_LEN..PQ_VAULT_ACCOUNT_LEN].copy_from_slice(&*rec_arr);
    Ok(())
}

/// Tag 1 (`UploadSignatureChunk`):
/// payload: [chunk_index: u8 (0..=2), target_nonce: u64 LE, chunk_bytes: &[u8]]
/// accounts:
///   0. `[signer]` uploader
///   1. `[]` vault_pda
///   2. `[writable]` sig_buf_pda (`["sig_buf", vault_pda, target_nonce]`, 2,469 bytes owned by program_id)
#[inline(never)]
fn process_upload_signature_chunk(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    payload: &[u8],
) -> ProgramResult {
    if payload.len() < 9 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let chunk_index = payload[0];
    if chunk_index > 2 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let target_nonce = u64::from_le_bytes(payload[1..9].try_into().unwrap());
    let chunk = &payload[9..];
    if chunk.is_empty() || chunk.len() > MAX_CHUNK_PAYLOAD {
        return Err(ProgramError::InvalidInstructionData);
    }

    let iter = &mut accounts.iter();
    let uploader = next_account_info(iter)?;
    let vault_acc = next_account_info(iter)?;
    let sig_buf_acc = next_account_info(iter)?;

    if !uploader.is_signer || !sig_buf_acc.is_writable || sig_buf_acc.owner != program_id {
        return Err(ProgramError::IncorrectProgramId);
    }
    let (expected_buf, _) = derive_sig_buffer_pda(vault_acc.key, target_nonce, program_id);
    if sig_buf_acc.key != &expected_buf {
        return Err(ProgramError::InvalidSeeds);
    }

    let mut buf = sig_buf_acc.try_borrow_mut_data()?;
    if buf.len() != SIG_BUF_ACCOUNT_LEN {
        return Err(ProgramError::InvalidAccountData);
    }

    if &buf[0..8] != SIG_BUF_MAGIC {
        buf[0..8].copy_from_slice(SIG_BUF_MAGIC);
        buf[8..40].copy_from_slice(vault_acc.key.as_ref());
        buf[40..48].copy_from_slice(&target_nonce.to_le_bytes());
        buf[48] = 0;
    } else if &buf[8..40] != vault_acc.key.as_ref()
        || u64::from_le_bytes(buf[40..48].try_into().unwrap()) != target_nonce
    {
        return Err(ProgramError::InvalidAccountData);
    }

    let sig_offset = match chunk_index {
        0 => {
            if chunk.len() != 850 {
                return Err(ProgramError::InvalidInstructionData);
            }
            0usize
        }
        1 => {
            if chunk.len() != 850 {
                return Err(ProgramError::InvalidInstructionData);
            }
            850usize
        }
        2 => {
            if chunk.len() != 720 {
                return Err(ProgramError::InvalidInstructionData);
            }
            1700usize
        }
        _ => unreachable!(),
    };

    let dst_start = 49 + sig_offset;
    buf[dst_start..dst_start + chunk.len()].copy_from_slice(chunk);
    buf[48] |= 1u8 << chunk_index;
    Ok(())
}

#[inline(never)]
fn verify_and_consume_pq_signature(
    program_id: &Pubkey,
    vault_acc: &AccountInfo,
    sig_buf_acc: &AccountInfo,
    expected_nonce: u64,
    verifying_pk_bytes: &[u8; PK_LEN],
    message: &[u8],
) -> ProgramResult {
    if sig_buf_acc.owner != program_id || !sig_buf_acc.is_writable {
        return Err(ProgramError::IncorrectProgramId);
    }
    let (expected_buf, _) = derive_sig_buffer_pda(vault_acc.key, expected_nonce, program_id);
    if sig_buf_acc.key != &expected_buf {
        return Err(ProgramError::InvalidSeeds);
    }

    let mut buf = sig_buf_acc.try_borrow_mut_data()?;
    if buf.len() != SIG_BUF_ACCOUNT_LEN || &buf[0..8] != SIG_BUF_MAGIC {
        return Err(ProgramError::UninitializedAccount);
    }
    if &buf[8..40] != vault_acc.key.as_ref()
        || u64::from_le_bytes(buf[40..48].try_into().unwrap()) != expected_nonce
        || buf[48] != 0b0000_0111
    {
        return Err(ProgramError::InvalidAccountData);
    }

    let sig_arr: Box<[u8; SIG_LEN]> = buf[49..49 + SIG_LEN]
        .to_vec()
        .into_boxed_slice()
        .try_into()
        .unwrap();
    let pk = Box::new(
        PublicKey::try_from_bytes(*verifying_pk_bytes)
            .map_err(|_| ProgramError::InvalidAccountData)?,
    );
    if !pk.verify(message, &sig_arr, CUSTODY_CONTEXT) {
        return Err(ProgramError::MissingRequiredSignature);
    }

    // Invalidate buffer immediately so a signature cannot be replayed
    buf[48] = 0;
    Ok(())
}

/// Tag 2 (`RotateRecoveryOwner`):
/// payload: []
/// accounts:
///   0. `[writable]` vault_pda
///   1. `[writable]` sig_buf_pda
///   2. `[]` new_owner_pk_account (1,312-byte account holding new owner ML-DSA-44 key)
///      3..5. `[signer]` classical guardian signers (2 required in Classical2Of3Ed25519; >=1 in Hybrid)
#[inline(never)]
fn process_rotate_recovery_owner(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    payload: &[u8],
) -> ProgramResult {
    if !payload.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }
    let iter = &mut accounts.iter();
    let vault_acc = next_account_info(iter)?;
    let sig_buf_acc = next_account_info(iter)?;
    let new_owner_pk_acc = next_account_info(iter)?;

    if !vault_acc.is_writable || vault_acc.owner != program_id {
        return Err(ProgramError::IncorrectProgramId);
    }

    let classical_signers = iter.filter(|a| a.is_signer).count();

    let new_owner_bytes = new_owner_pk_acc.try_borrow_data()?;
    if new_owner_bytes.len() != PK_LEN {
        return Err(ProgramError::InvalidAccountData);
    }
    let new_owner_arr: Box<[u8; PK_LEN]> = new_owner_bytes
        .as_ref()
        .to_vec()
        .into_boxed_slice()
        .try_into()
        .unwrap();
    PublicKey::try_from_bytes(*new_owner_arr).map_err(|_| ProgramError::InvalidAccountData)?;
    let new_owner_fp = sha256_hex(&*new_owner_arr);

    let mut vault_data = vault_acc.try_borrow_mut_data()?;
    if vault_data.len() != PQ_VAULT_ACCOUNT_LEN || &vault_data[0..8] != PQ_VAULT_MAGIC {
        return Err(ProgramError::UninitializedAccount);
    }
    let mode = RecoveryPolicyMode::from_u8(vault_data[8])?;
    let nonce = u64::from_le_bytes(vault_data[9..17].try_into().unwrap());
    let rec_pk: Box<[u8; PK_LEN]> = vault_data[17 + PK_LEN..PQ_VAULT_ACCOUNT_LEN]
        .to_vec()
        .into_boxed_slice()
        .try_into()
        .unwrap();

    match mode {
        RecoveryPolicyMode::Classical2Of3Ed25519 => {
            if classical_signers < 2 {
                return Err(ProgramError::MissingRequiredSignature);
            }
        }
        RecoveryPolicyMode::HybridEd25519AndMlDsa44 => {
            if classical_signers < 1 {
                return Err(ProgramError::MissingRequiredSignature);
            }
            let msg = build_custody_auth_message(
                vault_acc.key,
                "RECOVERY_ROTATE_OWNER",
                nonce,
                &new_owner_fp,
            );
            verify_and_consume_pq_signature(
                program_id,
                vault_acc,
                sig_buf_acc,
                nonce,
                &rec_pk,
                &msg,
            )?;
        }
    }

    vault_data[17..17 + PK_LEN].copy_from_slice(&*new_owner_arr);
    vault_data[9..17].copy_from_slice(&nonce.saturating_add(1).to_le_bytes());
    Ok(())
}

/// Tag 3 (`ExecuteSplTransfer`):
/// payload: [amount: u64 LE]
/// accounts:
///   0. `[]` create_key (PDA seed for vault)
///   1. `[writable]` vault_pda
///   2. `[writable]` sig_buf_pda
///   3. `[writable]` source_token_account
///   4. `[writable]` destination_token_account
///   5. `[]` spl_token_program
#[inline(never)]
fn process_execute_spl_transfer(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    payload: &[u8],
) -> ProgramResult {
    if payload.len() != 8 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let amount = u64::from_le_bytes(payload[0..8].try_into().unwrap());

    let iter = &mut accounts.iter();
    let create_key = next_account_info(iter)?;
    let vault_acc = next_account_info(iter)?;
    let sig_buf_acc = next_account_info(iter)?;
    let source_token_acc = next_account_info(iter)?;
    let dest_token_acc = next_account_info(iter)?;
    let token_program_acc = next_account_info(iter)?;

    if !vault_acc.is_writable
        || vault_acc.owner != program_id
        || token_program_acc.key.to_bytes() != SPL_TOKEN_PROGRAM_ID_BYTES
    {
        return Err(ProgramError::IncorrectProgramId);
    }

    let (expected_pda, bump) = derive_vault_pda(create_key.key, program_id);
    if vault_acc.key != &expected_pda {
        return Err(ProgramError::InvalidSeeds);
    }

    let mut vault_data = vault_acc.try_borrow_mut_data()?;
    if vault_data.len() != PQ_VAULT_ACCOUNT_LEN || &vault_data[0..8] != PQ_VAULT_MAGIC {
        return Err(ProgramError::UninitializedAccount);
    }
    let nonce = u64::from_le_bytes(vault_data[9..17].try_into().unwrap());
    let owner_pk: Box<[u8; PK_LEN]> = vault_data[17..17 + PK_LEN]
        .to_vec()
        .into_boxed_slice()
        .try_into()
        .unwrap();

    let dest_str = encode_pubkey_base58(&dest_token_acc.key.to_bytes());
    let target_spec = format!("{dest_str}:{amount}");
    let msg = build_custody_auth_message(vault_acc.key, "SPL_TRANSFER", nonce, &target_spec);

    verify_and_consume_pq_signature(program_id, vault_acc, sig_buf_acc, nonce, &owner_pk, &msg)?;
    vault_data[9..17].copy_from_slice(&nonce.saturating_add(1).to_le_bytes());
    drop(vault_data);

    // Build canonical SPL Token Transfer instruction (tag = 3, amount = u64 LE)
    let mut cpi_data = [0u8; 9];
    cpi_data[0] = 3;
    cpi_data[1..9].copy_from_slice(&amount.to_le_bytes());

    let transfer_ix = Instruction {
        program_id: *token_program_acc.key,
        accounts: vec![
            AccountMeta::new(*source_token_acc.key, false),
            AccountMeta::new(*dest_token_acc.key, false),
            AccountMeta::new_readonly(*vault_acc.key, true),
        ],
        data: cpi_data.to_vec(),
    };

    let signer_seeds: &[&[u8]] = &[b"pq_vault", create_key.key.as_ref(), &[bump]];
    invoke_signed(
        &transfer_ix,
        &[
            source_token_acc.clone(),
            dest_token_acc.clone(),
            vault_acc.clone(),
            token_program_acc.clone(),
        ],
        &[signer_seeds],
    )
}
