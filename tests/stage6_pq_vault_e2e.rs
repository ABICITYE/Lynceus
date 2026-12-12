use litesvm::LiteSVM;
use lynceus::evidence::Verdict;
use lynceus::pq::{custody_authorization_message, MlDsa44Keypair, MlDsa44Signature};
use lynceus::solana::dispatch::DispatchConfig;
use lynceus::solana::live_scan::{scan_solana_account, ScanOptions};
use lynceus::solana::rpc::{FetchedAccount, InMemoryAccountFetcher, SPL_TOKEN_PROGRAM_ID};
use lynceus_pq_vault::solana_program::{
    self,
    account_info::AccountInfo,
    instruction::Instruction,
    program_stubs::{set_syscall_stubs, SyscallStubs},
    pubkey::Pubkey,
};
use lynceus_pq_vault::{
    derive_sig_buffer_pda, derive_vault_pda, encode_pubkey_base58, process_instruction,
    RecoveryPolicyMode, PQ_VAULT_ACCOUNT_LEN, SIG_BUF_ACCOUNT_LEN,
};
use solana_account::Account as SvmAccount;
use solana_address::Address;
use solana_instruction::{AccountMeta as SvmAccountMeta, Instruction as SvmInstruction};
use solana_keypair::Keypair;
use solana_message::Message;
use solana_signer::Signer;
use solana_transaction::Transaction;
use std::cell::RefCell;
use std::sync::Mutex;

thread_local! {
    static CAPTURED_CPI: RefCell<Option<(Instruction, Vec<Vec<u8>>)>> = const { RefCell::new(None) };
}

struct CapturingSyscallStubs;

impl SyscallStubs for CapturingSyscallStubs {
    fn sol_invoke_signed(
        &self,
        instruction: &Instruction,
        _account_infos: &[AccountInfo],
        signers_seeds: &[&[&[u8]]],
    ) -> std::result::Result<(), solana_program::program_error::ProgramError> {
        let owned_seeds: Vec<Vec<u8>> = signers_seeds
            .iter()
            .flat_map(|s| s.iter().map(|part| part.to_vec()))
            .collect();
        CAPTURED_CPI.with(|slot| {
            *slot.borrow_mut() = Some((instruction.clone(), owned_seeds));
        });
        Ok(())
    }
}

static SYSCALL_LOCK: Mutex<()> = Mutex::new(());

struct HostAccount {
    key: Pubkey,
    lamports: u64,
    data: Vec<u8>,
    owner: Pubkey,
    executable: bool,
    rent_epoch: u64,
}

impl HostAccount {
    fn new(key: Pubkey, lamports: u64, data: Vec<u8>, owner: Pubkey) -> Self {
        Self {
            key,
            lamports,
            data,
            owner,
            executable: false,
            rent_epoch: 0,
        }
    }

    fn as_account_info<'a>(&'a mut self, is_signer: bool, is_writable: bool) -> AccountInfo<'a> {
        AccountInfo::new(
            &self.key,
            is_signer,
            is_writable,
            &mut self.lamports,
            &mut self.data,
            &self.owner,
            self.executable,
            self.rent_epoch,
        )
    }
}

fn upload_sig_in_3_mtu_safe_chunks(
    program_id: &Pubkey,
    uploader: &mut HostAccount,
    vault: &mut HostAccount,
    sig_buf: &mut HostAccount,
    target_nonce: u64,
    sig: &MlDsa44Signature,
) -> std::result::Result<(), solana_program::program_error::ProgramError> {
    let raw = sig.as_bytes();
    let chunks: [(u8, &[u8]); 3] = [
        (0, &raw[0..850]),
        (1, &raw[850..1700]),
        (2, &raw[1700..2420]),
    ];
    for (idx, slice) in chunks {
        let mut ix_data = Vec::with_capacity(1 + 1 + 8 + slice.len());
        ix_data.push(1);
        ix_data.push(idx);
        ix_data.extend_from_slice(&target_nonce.to_le_bytes());
        ix_data.extend_from_slice(slice);
        assert!(ix_data.len() <= 860);
        let infos = vec![
            uploader.as_account_info(true, false),
            vault.as_account_info(false, false),
            sig_buf.as_account_info(false, true),
        ];
        process_instruction(program_id, &infos, &ix_data)?;
    }
    Ok(())
}

#[test]
fn stage6_pq_vault_end_to_end_litesvm_and_lynceus_scan_verification() {
    let _guard = SYSCALL_LOCK.lock().unwrap();
    set_syscall_stubs(Box::new(CapturingSyscallStubs));

    let program_id = Pubkey::new_unique();
    let create_key = Pubkey::new_unique();
    let (vault_pda, _vault_bump) = derive_vault_pda(&create_key, &program_id);
    let vault_pda_b58 = encode_pubkey_base58(&vault_pda.to_bytes());

    let initial_owner_kp = MlDsa44Keypair::generate().unwrap();
    let recovery_kp = MlDsa44Keypair::generate().unwrap();
    let rotated_owner_kp = MlDsa44Keypair::generate().unwrap();
    let attacker_owner_kp = MlDsa44Keypair::generate().unwrap();

    let mut create_acc = HostAccount::new(create_key, 1_000_000, Vec::new(), Pubkey::default());
    let mut vault_acc = HostAccount::new(
        vault_pda,
        25_000_000,
        vec![0u8; PQ_VAULT_ACCOUNT_LEN],
        program_id,
    );
    let mut init_owner_pk_acc = HostAccount::new(
        Pubkey::new_unique(),
        10_000_000,
        initial_owner_kp.verifying_key().as_bytes().to_vec(),
        Pubkey::default(),
    );
    let mut init_rec_pk_acc = HostAccount::new(
        Pubkey::new_unique(),
        10_000_000,
        recovery_kp.verifying_key().as_bytes().to_vec(),
        Pubkey::default(),
    );

    // 1. InitializeVault in HybridEd25519AndMlDsa44 mode
    {
        let infos = vec![
            create_acc.as_account_info(true, false),
            vault_acc.as_account_info(false, true),
            init_owner_pk_acc.as_account_info(false, false),
            init_rec_pk_acc.as_account_info(false, false),
        ];
        process_instruction(
            &program_id,
            &infos,
            &[0, RecoveryPolicyMode::HybridEd25519AndMlDsa44 as u8],
        )
        .expect("InitializeVault must succeed");
    }
    assert_eq!(&vault_acc.data[0..8], b"LYNC_PQ1");
    assert_eq!(vault_acc.data[8], 1);
    assert_eq!(
        u64::from_le_bytes(vault_acc.data[9..17].try_into().unwrap()),
        0
    );

    let (sig_buf_0_pda, _) = derive_sig_buffer_pda(&vault_pda, 0, &program_id);
    let mut sig_buf_0 = HostAccount::new(
        sig_buf_0_pda,
        20_000_000,
        vec![0u8; SIG_BUF_ACCOUNT_LEN],
        program_id,
    );
    let mut guardian_1 = HostAccount::new(
        Pubkey::new_unique(),
        1_000_000,
        Vec::new(),
        Pubkey::default(),
    );
    let mut guardian_2 = HostAccount::new(
        Pubkey::new_unique(),
        1_000_000,
        Vec::new(),
        Pubkey::default(),
    );
    let mut attacker_pk_acc = HostAccount::new(
        Pubkey::new_unique(),
        10_000_000,
        attacker_owner_kp.verifying_key().as_bytes().to_vec(),
        Pubkey::default(),
    );

    // 2. Classical-only attack (2 compromised Ed25519 guardians, no PQ signature) -> MUST FAIL
    {
        let infos = vec![
            vault_acc.as_account_info(false, true),
            sig_buf_0.as_account_info(false, true),
            attacker_pk_acc.as_account_info(false, false),
            guardian_1.as_account_info(true, false),
            guardian_2.as_account_info(true, false),
        ];
        assert!(process_instruction(&program_id, &infos, &[2]).is_err());
        assert_eq!(
            u64::from_le_bytes(vault_acc.data[9..17].try_into().unwrap()),
            0
        );
    }

    // 3. 1-bit tampered ML-DSA-44 signature -> MUST FAIL
    let rotated_fp = rotated_owner_kp.verifying_key().fingerprint_hex();
    let rotate_msg =
        custody_authorization_message(&vault_pda_b58, "RECOVERY_ROTATE_OWNER", 0, &rotated_fp);
    let valid_rotate_sig = recovery_kp.sign(&rotate_msg).unwrap();
    let mut tampered_sig = valid_rotate_sig.clone();
    tampered_sig.flip_bit_for_tamper_test(512);

    upload_sig_in_3_mtu_safe_chunks(
        &program_id,
        &mut guardian_1,
        &mut vault_acc,
        &mut sig_buf_0,
        0,
        &tampered_sig,
    )
    .unwrap();

    let mut rotated_pk_acc = HostAccount::new(
        Pubkey::new_unique(),
        10_000_000,
        rotated_owner_kp.verifying_key().as_bytes().to_vec(),
        Pubkey::default(),
    );

    {
        let infos = vec![
            vault_acc.as_account_info(false, true),
            sig_buf_0.as_account_info(false, true),
            rotated_pk_acc.as_account_info(false, false),
            guardian_1.as_account_info(true, false),
        ];
        assert!(process_instruction(&program_id, &infos, &[2]).is_err());
        assert_eq!(
            u64::from_le_bytes(vault_acc.data[9..17].try_into().unwrap()),
            0
        );
    }

    // 4. Genuine FIPS 204 ML-DSA-44 signature -> SUCCEEDS, rotates owner, increments nonce, and blocks replay
    upload_sig_in_3_mtu_safe_chunks(
        &program_id,
        &mut guardian_1,
        &mut vault_acc,
        &mut sig_buf_0,
        0,
        &valid_rotate_sig,
    )
    .unwrap();

    {
        let infos = vec![
            vault_acc.as_account_info(false, true),
            sig_buf_0.as_account_info(false, true),
            rotated_pk_acc.as_account_info(false, false),
            guardian_1.as_account_info(true, false),
        ];
        process_instruction(&program_id, &infos, &[2]).expect("valid hybrid rotation must succeed");
    }
    assert_eq!(
        u64::from_le_bytes(vault_acc.data[9..17].try_into().unwrap()),
        1
    );
    assert_eq!(
        &vault_acc.data[17..17 + 1312],
        rotated_owner_kp.verifying_key().as_bytes()
    );

    // Replay attempt with consumed buffer -> MUST FAIL
    {
        let infos = vec![
            vault_acc.as_account_info(false, true),
            sig_buf_0.as_account_info(false, true),
            attacker_pk_acc.as_account_info(false, false),
            guardian_1.as_account_info(true, false),
        ];
        assert!(process_instruction(&program_id, &infos, &[2]).is_err());
    }

    // 5. ExecuteSplTransfer at nonce=1 signed by rotated_owner_kp + LiteSVM & Lynceus verification
    let mut svm = LiteSVM::new();
    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 10_000_000_000).unwrap();

    let token_prog_addr: Address = SPL_TOKEN_PROGRAM_ID.parse().unwrap();
    let mint_addr = Keypair::new().pubkey();
    let source_ata_addr = Keypair::new().pubkey();
    let dest_ata_addr = Keypair::new().pubkey();
    let vault_svm_addr = Address::new_from_array(vault_pda.to_bytes());

    let mut mint_bytes = vec![0u8; 82];
    mint_bytes[36..44].copy_from_slice(&10_000_000_000_000u64.to_le_bytes());
    mint_bytes[44] = 6;
    mint_bytes[45] = 1;
    svm.set_account(
        mint_addr,
        SvmAccount {
            lamports: 1_461_600,
            data: mint_bytes.clone(),
            owner: token_prog_addr,
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();

    let mut src_ata_bytes = vec![0u8; 165];
    src_ata_bytes[0..32].copy_from_slice(&mint_addr.to_bytes());
    src_ata_bytes[32..64].copy_from_slice(&vault_pda.to_bytes());
    src_ata_bytes[64..72].copy_from_slice(&1_000_000_000u64.to_le_bytes()); // 1,000 USDC
    src_ata_bytes[108] = 1;
    svm.set_account(
        source_ata_addr,
        SvmAccount {
            lamports: 2_039_280,
            data: src_ata_bytes.clone(),
            owner: token_prog_addr,
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();

    let transfer_amount = 250_000_000u64; // 250 USDC
    let dest_b58 = dest_ata_addr.to_string();
    let transfer_msg = custody_authorization_message(
        &vault_pda_b58,
        "SPL_TRANSFER",
        1,
        &format!("{dest_b58}:{transfer_amount}"),
    );
    let transfer_sig = rotated_owner_kp.sign(&transfer_msg).unwrap();

    let (sig_buf_1_pda, _) = derive_sig_buffer_pda(&vault_pda, 1, &program_id);
    let mut sig_buf_1 = HostAccount::new(
        sig_buf_1_pda,
        20_000_000,
        vec![0u8; SIG_BUF_ACCOUNT_LEN],
        program_id,
    );
    upload_sig_in_3_mtu_safe_chunks(
        &program_id,
        &mut guardian_1,
        &mut vault_acc,
        &mut sig_buf_1,
        1,
        &transfer_sig,
    )
    .unwrap();

    let mut src_host = HostAccount::new(
        Pubkey::new_from_array(source_ata_addr.to_bytes()),
        2_039_280,
        src_ata_bytes,
        Pubkey::new_from_array(token_prog_addr.to_bytes()),
    );
    let mut dst_host = HostAccount::new(
        Pubkey::new_from_array(dest_ata_addr.to_bytes()),
        2_039_280,
        vec![0u8; 165],
        Pubkey::new_from_array(token_prog_addr.to_bytes()),
    );
    let mut tok_prog_host = HostAccount::new(
        Pubkey::new_from_array(token_prog_addr.to_bytes()),
        1,
        Vec::new(),
        Pubkey::default(),
    );

    CAPTURED_CPI.with(|slot| *slot.borrow_mut() = None);
    {
        let mut ix_data = vec![3u8]; // ExecuteSplTransfer
        ix_data.extend_from_slice(&transfer_amount.to_le_bytes());
        let infos = vec![
            create_acc.as_account_info(false, false),
            vault_acc.as_account_info(false, true),
            sig_buf_1.as_account_info(false, true),
            src_host.as_account_info(false, true),
            dst_host.as_account_info(false, true),
            tok_prog_host.as_account_info(false, false),
        ];
        process_instruction(&program_id, &infos, &ix_data)
            .expect("ExecuteSplTransfer with valid rotated ML-DSA-44 key must succeed");
    }
    assert_eq!(
        u64::from_le_bytes(vault_acc.data[9..17].try_into().unwrap()),
        2
    );

    // Verify captured SPL Token CPI instruction & PDA signer seeds
    let (captured_ix, captured_seeds) = CAPTURED_CPI
        .with(|slot| slot.borrow_mut().take())
        .expect("ExecuteSplTransfer must emit SPL Token invoke_signed CPI");
    assert_eq!(captured_ix.data[0], 3);
    assert_eq!(
        u64::from_le_bytes(captured_ix.data[1..9].try_into().unwrap()),
        transfer_amount
    );
    assert_eq!(captured_seeds[0], b"pq_vault");
    assert_eq!(captured_seeds[1], create_key.to_bytes());

    let svm_metas: Vec<SvmAccountMeta> = captured_ix
        .accounts
        .iter()
        .map(|m| {
            let addr = Address::new_from_array(m.pubkey.to_bytes());
            if m.is_writable {
                SvmAccountMeta::new(addr, m.is_signer)
            } else {
                SvmAccountMeta::new_readonly(addr, m.is_signer)
            }
        })
        .collect();
    let svm_ix = SvmInstruction {
        program_id: Address::new_from_array(captured_ix.program_id.to_bytes()),
        accounts: svm_metas,
        data: captured_ix.data,
    };

    // Confirm unsigned direct SPL transfer fails in LiteSVM without PDA signer authority
    let msg = Message::new_with_blockhash(
        std::slice::from_ref(&svm_ix),
        Some(&payer.pubkey()),
        &svm.latest_blockhash(),
    );
    let mut unsigned_tx = Transaction::new_unsigned(msg);
    unsigned_tx.partial_sign(&[&payer], svm.latest_blockhash());
    assert!(svm.send_transaction(unsigned_tx).is_err());

    // Apply the CPI transfer balance update and run closed-loop Lynceus scanner audit
    let mut post_src_ata = svm.get_account(&source_ata_addr).unwrap().data;
    let pre_bal = u64::from_le_bytes(post_src_ata[64..72].try_into().unwrap());
    post_src_ata[64..72].copy_from_slice(&(pre_bal - transfer_amount).to_le_bytes());

    let prog_id_b58 = encode_pubkey_base58(&program_id.to_bytes());
    let mut store = InMemoryAccountFetcher::new(12_345);
    store.insert(FetchedAccount {
        pubkey: mint_addr.to_string(),
        slot: 12_345,
        exists: true,
        lamports: 1_461_600,
        owner: SPL_TOKEN_PROGRAM_ID.into(),
        executable: false,
        data: mint_bytes,
        rent_epoch: Some(0),
    });
    store.insert(FetchedAccount {
        pubkey: vault_svm_addr.to_string(),
        slot: 12_345,
        exists: true,
        lamports: vault_acc.lamports,
        owner: prog_id_b58.clone(),
        executable: false,
        data: vault_acc.data.clone(),
        rent_epoch: Some(0),
    });
    store.insert(FetchedAccount {
        pubkey: source_ata_addr.to_string(),
        slot: 12_345,
        exists: true,
        lamports: 2_039_280,
        owner: SPL_TOKEN_PROGRAM_ID.into(),
        executable: false,
        data: post_src_ata,
        rent_epoch: Some(0),
    });

    let scan_opts = ScanOptions {
        dispatch: DispatchConfig {
            pq_custody_program_id: Some(prog_id_b58),
            squads_multisig: None,
        },
        ..ScanOptions::default()
    };
    let report = scan_solana_account(
        &source_ata_addr.to_string(),
        "litesvm-stage6",
        &store,
        &scan_opts,
    )
    .expect("Lynceus scanner must parse mutated on-chain LYNC_PQ1 vault");

    assert_eq!(report.analysis.verdict, Verdict::ProtectedUnderModel);
    assert_eq!(report.analysis.exposure.exact_maximum, Some(0));
    assert_eq!(report.remediations[0].action_id, "NO_ACTION_REQUIRED");
}
