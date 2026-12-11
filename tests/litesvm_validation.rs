use std::collections::BTreeMap;
use std::str::FromStr;

use litesvm::LiteSVM;
use lynceus::core::policy::Policy;
use lynceus::core::primitive::FailureDomain;
use lynceus::core::principal::{ExposureStatus, Principal};
use lynceus::engine::evaluator::FailureScenario;
use lynceus::engine::exploration::{explore_reachability, SearchLimits};
use lynceus::engine::transition::Action;
use lynceus::evidence::Verdict;
use lynceus::solana::adapter::{parse_spl_token_account, SPL_TOKEN_ACCOUNT_LEN};
use lynceus::solana::resolver::{resolve_solana_snapshot, AuthorityBinding};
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

fn build_mint_bytes(mint_authority: &Address, decimals: u8) -> Vec<u8> {
    let mut data = vec![0u8; 82];
    data[0..4].copy_from_slice(&1u32.to_le_bytes()); // COption::Some
    data[4..36].copy_from_slice(mint_authority.as_ref());
    data[36..44].copy_from_slice(&ONE_MILLION_USDC.to_le_bytes());
    data[44] = decimals;
    data[45] = 1; // is_initialized = true
    data
}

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
    data[108] = 1; // AccountState::Initialized
    data
}

fn spl_transfer_ix(
    token_program: Address,
    source: Address,
    destination: Address,
    authority: Address,
    amount: u64,
) -> Instruction {
    let mut data = Vec::with_capacity(9);
    data.push(3u8); // SPL Token Instruction::Transfer
    data.extend_from_slice(&amount.to_le_bytes());
    Instruction {
        program_id: token_program,
        accounts: vec![
            AccountMeta::new(source, false),
            AccountMeta::new(destination, false),
            AccountMeta::new_readonly(authority, true),
        ],
        data,
    }
}

fn spl_revoke_ix(token_program: Address, source: Address, owner: Address) -> Instruction {
    Instruction {
        program_id: token_program,
        accounts: vec![
            AccountMeta::new(source, false),
            AccountMeta::new_readonly(owner, true),
        ],
        data: vec![5u8], // SPL Token Instruction::Revoke
    }
}

#[test]
fn litesvm_runtime_matches_lynceus_predictions_before_and_after_revoke() {
    let token_program = Address::from_str(TOKEN_PROGRAM_ID).unwrap();
    let mut svm = LiteSVM::new();

    // Test keys: `owner_kp` models our PQ-protected vault owner (not possessed by adversary);
    // `delegate_kp` models a classical Ed25519 delegate key compromised under Ed25519 failure.
    let owner_kp = Keypair::new();
    let delegate_kp = Keypair::new();
    let attacker_kp = Keypair::new();

    svm.airdrop(&owner_kp.pubkey(), 1_000_000_000).unwrap();
    svm.airdrop(&delegate_kp.pubkey(), 1_000_000_000).unwrap();
    svm.airdrop(&attacker_kp.pubkey(), 1_000_000_000).unwrap();

    let mint_addr = Address::new_unique();
    let treasury_ata = Address::new_unique();
    let attacker_ata = Address::new_unique();

    svm.set_account(
        mint_addr,
        Account {
            lamports: 10_000_000,
            data: build_mint_bytes(&owner_kp.pubkey(), 6),
            owner: token_program,
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();

    svm.set_account(
        treasury_ata,
        Account {
            lamports: 10_000_000,
            data: build_token_account_bytes(
                &mint_addr,
                &owner_kp.pubkey(),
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

    // -------------------------------------------------------------------------
    // STEP 1: Parse live LiteSVM account bytes and derive Lynceus prediction FIRST
    // -------------------------------------------------------------------------
    let raw_before = svm.get_account(&treasury_ata).unwrap().data;
    let parsed_before = parse_spl_token_account(&raw_before).unwrap();

    let mut bindings = BTreeMap::new();
    bindings.insert(
        parsed_before.owner.clone(),
        AuthorityBinding::PostQuantumPolicy(Policy::Signer("pq_vault_owner".into())),
    );
    bindings.insert(
        parsed_before.delegate.clone().unwrap(),
        AuthorityBinding::ClassicalEd25519,
    );

    let (state_before, mut reg_before) =
        resolve_solana_snapshot(&parsed_before, &bindings, None, false);
    reg_before.insert(Principal::new(
        "pq_vault_owner",
        ExposureStatus::Exposed,
        [FailureDomain::LatticePq],
    ));

    let prediction_before = explore_reachability(
        state_before,
        &[Action::TransferViaOwner, Action::TransferViaDelegate],
        &reg_before,
        &FailureScenario::new([FailureDomain::Ed25519], []),
        SearchLimits::default(),
    )
    .unwrap();

    assert_eq!(prediction_before.verdict, Verdict::Vulnerable);
    assert_eq!(
        prediction_before.exposure.exact_maximum,
        Some(TEN_THOUSAND_USDC)
    );

    // -------------------------------------------------------------------------
    // STEP 2: Execute real SPL Token transfers in LiteSVM under Ed25519 failure
    // -------------------------------------------------------------------------
    // 2a. Adversary uses compromised Ed25519 delegate to drain full 10,000 USDC allowance
    let drain_ix = spl_transfer_ix(
        token_program,
        treasury_ata,
        attacker_ata,
        delegate_kp.pubkey(),
        TEN_THOUSAND_USDC,
    );
    let tx_drain = Transaction::new(
        &[&delegate_kp],
        Message::new(&[drain_ix], Some(&delegate_kp.pubkey())),
        svm.latest_blockhash(),
    );
    assert!(
        svm.send_transaction(tx_drain).is_ok(),
        "delegate transfer up to allowance must succeed in SPL Token runtime"
    );

    // 2b. Adversary attempts to drain even 1 additional base unit via delegate -> rejected
    let overdraw_ix = spl_transfer_ix(
        token_program,
        treasury_ata,
        attacker_ata,
        delegate_kp.pubkey(),
        1,
    );
    let tx_overdraw = Transaction::new(
        &[&delegate_kp],
        Message::new(&[overdraw_ix], Some(&delegate_kp.pubkey())),
        svm.latest_blockhash(),
    );
    assert!(
        svm.send_transaction(tx_overdraw).is_err(),
        "delegate transfer beyond allowance must fail in SPL Token runtime"
    );

    // Confirm actual runtime outflow matches Lynceus's exact prediction (10,000 USDC)
    let post_drain_attacker =
        parse_spl_token_account(&svm.get_account(&attacker_ata).unwrap().data).unwrap();
    assert_eq!(
        post_drain_attacker.amount,
        prediction_before.exposure.exact_maximum.unwrap()
    );

    // -------------------------------------------------------------------------
    // STEP 3: Remediate by revoking classical delegate on-chain, then re-verify
    // -------------------------------------------------------------------------
    let revoke_ix = spl_revoke_ix(token_program, treasury_ata, owner_kp.pubkey());
    let tx_revoke = Transaction::new(
        &[&owner_kp],
        Message::new(&[revoke_ix], Some(&owner_kp.pubkey())),
        svm.latest_blockhash(),
    );
    assert!(svm.send_transaction(tx_revoke).is_ok());

    let raw_after = svm.get_account(&treasury_ata).unwrap().data;
    let parsed_after = parse_spl_token_account(&raw_after).unwrap();
    assert!(parsed_after.delegate.is_none());

    let (state_after, mut reg_after) =
        resolve_solana_snapshot(&parsed_after, &bindings, None, false);
    reg_after.insert(Principal::new(
        "pq_vault_owner",
        ExposureStatus::Exposed,
        [FailureDomain::LatticePq],
    ));

    let prediction_after = explore_reachability(
        state_after,
        &[Action::TransferViaOwner, Action::TransferViaDelegate],
        &reg_after,
        &FailureScenario::new([FailureDomain::Ed25519], []),
        SearchLimits::default(),
    )
    .unwrap();

    assert_eq!(prediction_after.verdict, Verdict::ProtectedUnderModel);
    assert_eq!(prediction_after.exposure.exact_maximum, Some(0));

    // Confirm delegate can no longer execute transfers after revocation
    let post_revoke_ix = spl_transfer_ix(
        token_program,
        treasury_ata,
        attacker_ata,
        delegate_kp.pubkey(),
        1,
    );
    let tx_post_revoke = Transaction::new(
        &[&delegate_kp],
        Message::new(&[post_revoke_ix], Some(&delegate_kp.pubkey())),
        svm.latest_blockhash(),
    );
    assert!(svm.send_transaction(tx_post_revoke).is_err());
}
