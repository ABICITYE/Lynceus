use std::str::FromStr;

use litesvm::LiteSVM;
use lynceus::core::policy::Policy;
use lynceus::core::primitive::FailureDomain;
use lynceus::engine::evaluator::FailureScenario;
use lynceus::engine::exploration::{explore_reachability, SearchLimits};
use lynceus::engine::transition::Action;
use lynceus::evidence::Verdict;
use lynceus::pq::{custody_authorization_message, MlDsa44Keypair, PqEnforcementLevel};
use lynceus::solana::adapter::{parse_spl_token_account, SPL_TOKEN_ACCOUNT_LEN};
use lynceus::solana::pq_custody::{CustodyError, PqCustodyVaultAccount, RecoveryPolicyMode};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::Message;
use solana_signer::Signer;
use solana_transaction::Transaction;

const TOKEN_PROGRAM_ID: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const ONE_MILLION_USDC: u64 = 1_000_000_000_000;
const TEN_THOUSAND_USDC: u64 = 10_000_000_000;

fn build_token_account_bytes(
    mint: &Address,
    owner: &Address,
    amount: u64,
    delegate: Option<(&Address, u64)>,
) -> Vec<u8> {
    let mut data = vec![0u8; SPL_TOKEN_ACCOUNT_LEN];
    data[0..32].copy_from_slice(mint.as_ref());
    data[32..64].copy_from_slice(owner.as_ref());
    data[64..72].copy_from_slice(&amount.to_le_bytes());
    if let Some((del_addr, allowance)) = delegate {
        data[72..76].copy_from_slice(&1u32.to_le_bytes());
        data[76..108].copy_from_slice(del_addr.as_ref());
        data[121..129].copy_from_slice(&allowance.to_le_bytes());
    }
    data[108] = 1;
    data
}

#[test]
fn real_fips204_mldsa44_custody_and_litesvm_end_to_end() {
    // 1. Generate real NIST FIPS 204 ML-DSA-44 keypairs (1,312-byte pubkeys, 2,420-byte sigs)
    let owner_pq = MlDsa44Keypair::generate().unwrap();
    let recovery_pq = MlDsa44Keypair::generate().unwrap();
    let legitimate_new_owner_pq = MlDsa44Keypair::generate().unwrap();
    let attacker_pq = MlDsa44Keypair::generate().unwrap();

    // 2. Spin up LiteSVM with real SPL Token treasury + classical Ed25519 delegate
    let token_program = Address::from_str(TOKEN_PROGRAM_ID).unwrap();
    let mut svm = LiteSVM::new();

    let vault_pda = Keypair::new();
    let delegate_kp = Keypair::new();
    let attacker_kp = Keypair::new();
    svm.airdrop(&vault_pda.pubkey(), 1_000_000_000).unwrap();
    svm.airdrop(&delegate_kp.pubkey(), 1_000_000_000).unwrap();
    svm.airdrop(&attacker_kp.pubkey(), 1_000_000_000).unwrap();

    let mint_addr = Address::new_unique();
    let treasury_ata = Address::new_unique();
    let attacker_ata = Address::new_unique();

    svm.set_account(
        treasury_ata,
        Account {
            lamports: 10_000_000,
            data: build_token_account_bytes(
                &mint_addr,
                &vault_pda.pubkey(),
                ONE_MILLION_USDC,
                Some((&delegate_kp.pubkey(), TEN_THOUSAND_USDC)),
            ),
            owner: token_program,
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();

    svm.set_account(
        attacker_ata,
        Account {
            lamports: 10_000_000,
            data: build_token_account_bytes(&mint_addr, &attacker_kp.pubkey(), 0, None),
            owner: token_program,
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();

    // 3. Serialize 2,641-byte PQ Custody Vault PDA into LiteSVM state
    let pq_vault_addr = Address::new_unique();
    let mut vault = PqCustodyVaultAccount {
        owner_ml_dsa_44: owner_pq.verifying_key().clone(),
        recovery_mode: RecoveryPolicyMode::Classical2Of3Ed25519,
        recovery_ml_dsa_44: recovery_pq.verifying_key().clone(),
        nonce: 0,
    };
    svm.set_account(
        pq_vault_addr,
        Account {
            lamports: 25_000_000,
            data: vault.to_bytes(),
            owner: Address::new_unique(),
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();

    let guardians = vec![
        "ed_guardian_1".to_string(),
        "ed_guardian_2".to_string(),
        "ed_guardian_3".to_string(),
    ];
    let actions = vec![
        Action::TransferViaOwner,
        Action::TransferViaDelegate,
        Action::RecoveryReplaceOwner {
            new_owner_policy: Policy::Signer("attacker".into()),
        },
    ];
    let scenario = FailureScenario::new([FailureDomain::Ed25519], []);

    // 4. Parse both accounts from LiteSVM -> Lynceus detects 1,000,000 USDC exposure via classical recovery
    let parsed_token =
        parse_spl_token_account(&svm.get_account(&treasury_ata).unwrap().data).unwrap();
    let parsed_vault =
        PqCustodyVaultAccount::from_bytes(&svm.get_account(&pq_vault_addr).unwrap().data).unwrap();
    let (state_1, reg_1, prov_1) = parsed_vault.to_lynceus_model(&parsed_token, &guardians);

    assert!(prov_1
        .values()
        .any(|p| matches!(p, PqEnforcementLevel::VerifiedFips204MlDsa44 { .. })));

    let report_1 = explore_reachability(
        state_1,
        &actions,
        &reg_1,
        &scenario,
        SearchLimits::default(),
    )
    .unwrap();
    assert_eq!(report_1.verdict, Verdict::Vulnerable);
    assert_eq!(report_1.exposure.exact_maximum, Some(ONE_MILLION_USDC));

    // 5. Remediate recovery policy to require real FIPS 204 ML-DSA-44 signature
    vault.recovery_mode = RecoveryPolicyMode::HybridEd25519AndMlDsa44;

    // 5a. Attacker submits forged ML-DSA-44 signature -> cryptographically rejected
    let vault_id_str = pq_vault_addr.to_string();
    let forge_msg = custody_authorization_message(
        &vault_id_str,
        "RECOVERY_ROTATE_OWNER",
        vault.nonce,
        &attacker_pq.verifying_key().fingerprint_hex(),
    );
    let forged_sig = attacker_pq.sign(&forge_msg).unwrap();
    assert_eq!(
        vault
            .execute_recovery_rotation(
                &vault_id_str,
                2,
                Some(&forged_sig),
                attacker_pq.verifying_key().clone(),
            )
            .unwrap_err(),
        CustodyError::InvalidPostQuantumSignature
    );

    // 5b. Legitimate recovery guardian signs with genuine ML-DSA-44 key -> succeeds & increments nonce
    let auth_msg = custody_authorization_message(
        &vault_id_str,
        "RECOVERY_ROTATE_OWNER",
        vault.nonce,
        &legitimate_new_owner_pq.verifying_key().fingerprint_hex(),
    );
    let genuine_sig = recovery_pq.sign(&auth_msg).unwrap();
    assert!(vault
        .execute_recovery_rotation(
            &vault_id_str,
            1,
            Some(&genuine_sig),
            legitimate_new_owner_pq.verifying_key().clone(),
        )
        .is_ok());
    assert_eq!(vault.nonce, 1);

    // 6. Re-evaluate with Lynceus -> exposure drops from 1,000,000 USDC to 10,000 USDC (remaining delegate)
    let (state_2, reg_2, _) = vault.to_lynceus_model(&parsed_token, &guardians);
    let report_2 = explore_reachability(
        state_2,
        &actions,
        &reg_2,
        &scenario,
        SearchLimits::default(),
    )
    .unwrap();
    assert_eq!(report_2.verdict, Verdict::Vulnerable);
    assert_eq!(report_2.exposure.exact_maximum, Some(TEN_THOUSAND_USDC));

    // 7. Revoke delegate in LiteSVM -> Lynceus confirms PROTECTED UNDER MODEL (0 USDC)
    let revoke_ix = Instruction {
        program_id: token_program,
        accounts: vec![
            AccountMeta::new(treasury_ata, false),
            AccountMeta::new_readonly(vault_pda.pubkey(), true),
        ],
        data: vec![5u8],
    };
    let tx_revoke = Transaction::new(
        &[&vault_pda],
        Message::new(&[revoke_ix], Some(&vault_pda.pubkey())),
        svm.latest_blockhash(),
    );
    assert!(svm.send_transaction(tx_revoke).is_ok());

    let parsed_token_after =
        parse_spl_token_account(&svm.get_account(&treasury_ata).unwrap().data).unwrap();
    let (state_3, reg_3, _) = vault.to_lynceus_model(&parsed_token_after, &guardians);
    let report_3 = explore_reachability(
        state_3,
        &actions,
        &reg_3,
        &scenario,
        SearchLimits::default(),
    )
    .unwrap();
    assert_eq!(report_3.verdict, Verdict::ProtectedUnderModel);
    assert_eq!(report_3.exposure.exact_maximum, Some(0));
}
