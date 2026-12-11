use std::env;
use std::fs;
use std::process;

use lynceus::core::policy::Policy;
use lynceus::engine::exploration::{explore_reachability, SearchLimits};
use lynceus::engine::transition::Action;
use lynceus::evidence::{
    compare_reports, format_human_report, format_token_amount, AnalysisReport,
};
use lynceus::pq::{
    custody_authorization_message, MlDsa44Keypair, ML_DSA_44_PK_LEN, ML_DSA_44_SIG_LEN,
};
use lynceus::solana::adapter::{parse_spl_token_account, SPL_TOKEN_ACCOUNT_LEN};
use lynceus::solana::dispatch::DispatchConfig;
use lynceus::solana::live_scan::{format_live_scan_human_report, scan_solana_account, ScanOptions};
use lynceus::solana::pq_custody::{PqCustodyVaultAccount, RecoveryPolicyMode};
use lynceus::solana::resolver::{FixtureBundle, ModelMetadata};
use lynceus::solana::rpc::SolanaRpcClient;

fn load_and_run(path: &str) -> Result<(FixtureBundle, AnalysisReport), String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("failed to read '{path}': {e}"))?;
    let bundle: FixtureBundle =
        serde_json::from_str(&raw).map_err(|e| format!("invalid fixture JSON '{path}': {e}"))?;
    let registry = bundle.build_registry();
    let limits = bundle.search_limits();
    let report = explore_reachability(
        bundle.initial_state.clone(),
        &bundle.actions,
        &registry,
        &bundle.scenario,
        limits,
    )
    .map_err(|e| format!("invalid policy model in '{path}': {e}"))?;
    Ok((bundle, report))
}

fn run_real_pq_demo() -> Result<(), String> {
    println!("=== LYNCEUS REAL POST-QUANTUM CUSTODY VERIFICATION (NIST FIPS 204 ML-DSA-44) ===");
    let owner_pq = MlDsa44Keypair::generate().map_err(|e| e.to_string())?;
    let recovery_pq = MlDsa44Keypair::generate().map_err(|e| e.to_string())?;
    let replacement_pq = MlDsa44Keypair::generate().map_err(|e| e.to_string())?;

    println!(
        "Generated NIST FIPS 204 ML-DSA-44 keys: pubkey={} bytes, signature={} bytes",
        ML_DSA_44_PK_LEN, ML_DSA_44_SIG_LEN
    );
    println!(
        "  Vault Owner ML-DSA-44 SHA-256:    {}",
        owner_pq.verifying_key().fingerprint_hex()
    );
    println!(
        "  Recovery PQ ML-DSA-44 SHA-256:    {}\n",
        recovery_pq.verifying_key().fingerprint_hex()
    );

    // Build a 165-byte SPL Token account (1,000,000 USDC + 10,000 USDC Ed25519 delegate)
    let mut token_bytes = vec![0u8; SPL_TOKEN_ACCOUNT_LEN];
    token_bytes[0..32].fill(11);
    token_bytes[32..64].fill(22);
    token_bytes[64..72].copy_from_slice(&1_000_000_000_000u64.to_le_bytes());
    token_bytes[72..76].copy_from_slice(&1u32.to_le_bytes());
    token_bytes[76..108].fill(33);
    token_bytes[108] = 1;
    token_bytes[121..129].copy_from_slice(&10_000_000_000u64.to_le_bytes());
    let parsed_token = parse_spl_token_account(&token_bytes).map_err(|e| e.to_string())?;

    let recovery_signers = vec![
        "ed25519_guardian_1".to_string(),
        "ed25519_guardian_2".to_string(),
        "ed25519_guardian_3".to_string(),
    ];
    let actions = vec![
        Action::TransferViaOwner,
        Action::TransferViaDelegate,
        Action::RecoveryReplaceOwner {
            new_owner_policy: Policy::Signer("attacker".into()),
        },
    ];

    // Stage 1: Real ML-DSA-44 owner, but classical 2-of-3 Ed25519 recovery + 10k Ed25519 delegate
    let mut vault = PqCustodyVaultAccount {
        owner_ml_dsa_44: owner_pq.verifying_key().clone(),
        recovery_mode: RecoveryPolicyMode::Classical2Of3Ed25519,
        recovery_ml_dsa_44: recovery_pq.verifying_key().clone(),
        nonce: 0,
    };
    let vault_bytes = vault.to_bytes();
    let decoded_vault =
        PqCustodyVaultAccount::from_bytes(&vault_bytes).map_err(|e| e.to_string())?;
    let (state_1, reg_1, prov_1) = decoded_vault.to_lynceus_model(&parsed_token, &recovery_signers);
    let rep_1 = explore_reachability(
        state_1,
        &actions,
        &reg_1,
        &lynceus::engine::evaluator::FailureScenario::new(
            [lynceus::core::primitive::FailureDomain::Ed25519],
            [],
        ),
        SearchLimits::default(),
    )
    .map_err(|e| e.to_string())?;
    println!("Provenance labels: {:?}", prov_1);
    print!(
        "{}",
        format_human_report(
            &rep_1,
            Some(&ModelMetadata {
                name: "stage_1_mldsa44_owner_with_classical_recovery".into(),
                description: format!(
                    "Serialized {}-byte PQ vault PDA + 165-byte SPL Token account",
                    vault_bytes.len()
                ),
                cluster: "litesvm-local".into(),
                slot: Some(1),
                asset_symbol: "USDC".into(),
                asset_decimals: 6,
            })
        )
    );

    // Stage 2: Upgrade recovery gate to require genuine ML-DSA-44 signature + verify rejection of tampered sig
    vault.recovery_mode = RecoveryPolicyMode::HybridEd25519AndMlDsa44;
    let auth_msg = custody_authorization_message(
        "lynceus_vault_pda",
        "RECOVERY_ROTATE_OWNER",
        vault.nonce,
        &replacement_pq.verifying_key().fingerprint_hex(),
    );
    let valid_sig = recovery_pq.sign(&auth_msg).map_err(|e| e.to_string())?;
    let mut tampered_sig = valid_sig.clone();
    tampered_sig.flip_bit_for_tamper_test(42);

    let rejected = vault.execute_recovery_rotation(
        "lynceus_vault_pda",
        2,
        Some(&tampered_sig),
        replacement_pq.verifying_key().clone(),
    );
    println!(
        "\nCryptographic gate check (1-bit tampered 2,420-byte ML-DSA-44 sig): {:?}",
        rejected.unwrap_err()
    );

    let (state_2, reg_2, _) = vault.to_lynceus_model(&parsed_token, &recovery_signers);
    let rep_2 = explore_reachability(
        state_2,
        &actions,
        &reg_2,
        &lynceus::engine::evaluator::FailureScenario::new(
            [lynceus::core::primitive::FailureDomain::Ed25519],
            [],
        ),
        SearchLimits::default(),
    )
    .map_err(|e| e.to_string())?;
    println!(
        "Stage 2 (Hybrid ML-DSA-44 recovery enforced; delegate active): {} -> {}",
        rep_2.verdict.as_str(),
        format_token_amount(rep_2.exposure.exact_maximum.unwrap(), 6, "USDC")
    );

    // Stage 3: Revoke classical delegate -> 0 USDC exposure
    let mut secured_token = parsed_token;
    secured_token.delegate = None;
    secured_token.delegated_amount = 0;
    let (state_3, reg_3, _) = vault.to_lynceus_model(&secured_token, &recovery_signers);
    let rep_3 = explore_reachability(
        state_3,
        &actions,
        &reg_3,
        &lynceus::engine::evaluator::FailureScenario::new(
            [lynceus::core::primitive::FailureDomain::Ed25519],
            [],
        ),
        SearchLimits::default(),
    )
    .map_err(|e| e.to_string())?;
    println!(
        "Stage 3 (Hybrid ML-DSA-44 recovery + delegate revoked):         {} -> {}",
        rep_3.verdict.as_str(),
        format_token_amount(rep_3.exposure.exact_maximum.unwrap(), 6, "USDC")
    );
    Ok(())
}

fn run_scan_rpc(args: &[String]) -> Result<(), String> {
    let mut target_pubkey: Option<String> = None;
    let mut rpc_target = "devnet".to_string();
    let mut pq_program: Option<String> = None;
    let mut squads_multisig: Option<String> = None;
    let mut current_epoch = 0u64;
    let mut current_unix_timestamp = 0i64;
    let mut json_output = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_output = true,
            "--rpc" => {
                i += 1;
                rpc_target = args
                    .get(i)
                    .ok_or_else(|| "missing value after --rpc".to_string())?
                    .clone();
            }
            "--pq-program" => {
                i += 1;
                pq_program = Some(
                    args.get(i)
                        .ok_or_else(|| "missing value after --pq-program".to_string())?
                        .clone(),
                );
            }
            "--squads-multisig" => {
                i += 1;
                squads_multisig = Some(
                    args.get(i)
                        .ok_or_else(|| "missing value after --squads-multisig".to_string())?
                        .clone(),
                );
            }
            "--epoch" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "missing value after --epoch".to_string())?;
                current_epoch = raw
                    .parse::<u64>()
                    .map_err(|e| format!("invalid --epoch '{raw}': {e}"))?;
            }
            "--unix-ts" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "missing value after --unix-ts".to_string())?;
                current_unix_timestamp = raw
                    .parse::<i64>()
                    .map_err(|e| format!("invalid --unix-ts '{raw}': {e}"))?;
            }
            flag if flag.starts_with("--") => {
                return Err(format!("unknown flag '{flag}'"));
            }
            pos => {
                if target_pubkey.is_some() {
                    return Err(format!("unexpected extra argument '{pos}'"));
                }
                target_pubkey = Some(pos.to_string());
            }
        }
        i += 1;
    }

    let pubkey = target_pubkey
        .ok_or_else(|| "usage: lynceus scan-rpc <PUBKEY> [--rpc ...] [--json]".to_string())?;
    let client = SolanaRpcClient::new(&rpc_target).map_err(|e| e.to_string())?;
    let options = ScanOptions {
        dispatch: DispatchConfig {
            pq_custody_program_id: pq_program,
            squads_multisig,
        },
        current_epoch,
        current_unix_timestamp,
        upgrade_bypasses_custody: true,
    };

    let report = scan_solana_account(&pubkey, client.endpoint(), &client, &options)
        .map_err(|e| e.to_string())?;
    if json_output {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        print!("{}", format_live_scan_human_report(&report));
    }
    Ok(())
}

fn print_usage() {
    eprintln!(
        "Lynceus -- Cryptographic failure propagation & authorization resilience engine\n\
         Usage:\n\
         \x20 lynceus analyze <fixture.json> [--json]\n\
         \x20 lynceus compare <before.json> <after.json> [--json]\n\
         \x20 lynceus demo\n\
         \x20 lynceus pq-demo\n\
         \x20 lynceus scan-rpc <PUBKEY> [--rpc <devnet|mainnet-beta|testnet|localnet|URL>] [--pq-program <ID>] [--squads-multisig <PUBKEY>] [--epoch <U64>] [--unix-ts <I64>] [--json]"
    );
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.get(1).map(String::as_str) == Some("scan-rpc") {
        if let Err(err) = run_scan_rpc(&args[2..]) {
            eprintln!("Error: {err}");
            process::exit(1);
        }
        return;
    }
    let json_output = args.iter().any(|a| a == "--json");
    let positional: Vec<&str> = args
        .iter()
        .skip(1)
        .filter(|a| *a != "--json")
        .map(String::as_str)
        .collect();

    match positional.as_slice() {
        ["analyze", path] => match load_and_run(path) {
            Ok((bundle, report)) => {
                if json_output {
                    println!("{}", serde_json::to_string_pretty(&report).unwrap());
                } else {
                    print!("{}", format_human_report(&report, Some(&bundle.metadata)));
                }
            }
            Err(err) => {
                eprintln!("Error: {err}");
                process::exit(1);
            }
        },
        ["compare", before_path, after_path] => {
            let (b_bundle, b_report) = match load_and_run(before_path) {
                Ok(v) => v,
                Err(err) => {
                    eprintln!("Error: {err}");
                    process::exit(1);
                }
            };
            let (a_bundle, a_report) = match load_and_run(after_path) {
                Ok(v) => v,
                Err(err) => {
                    eprintln!("Error: {err}");
                    process::exit(1);
                }
            };
            let diff = compare_reports(
                &b_bundle.metadata.name,
                &b_report,
                &a_bundle.metadata.name,
                &a_report,
            );
            if json_output {
                println!("{}", serde_json::to_string_pretty(&diff).unwrap());
            } else {
                let sym = &b_bundle.metadata.asset_symbol;
                let dec = b_bundle.metadata.asset_decimals;
                println!("=== LYNCEUS MIGRATION EXPOSURE DIFF ===");
                println!(
                    "Before ({}): {} -> {}",
                    diff.before_name,
                    diff.verdict_before.as_str(),
                    format_token_amount(diff.observed_loss_before, dec, sym)
                );
                println!(
                    "After  ({}): {} -> {}",
                    diff.after_name,
                    diff.verdict_after.as_str(),
                    format_token_amount(diff.observed_loss_after, dec, sym)
                );
                if let Some(exact) = diff.exact_reduction {
                    println!(
                        "Exact Exposure Reduction: {}",
                        format_token_amount(exact.max(0) as u64, dec, sym)
                    );
                }
            }
        }
        ["demo"] => {
            let stages = [
                "fixtures/treasury_before.json",
                "fixtures/treasury_after_recovery_pq.json",
                "fixtures/treasury_secured.json",
            ];
            for path in stages {
                match load_and_run(path) {
                    Ok((bundle, report)) => {
                        println!("{}", format_human_report(&report, Some(&bundle.metadata)));
                    }
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                }
            }
        }
        ["pq-demo"] => {
            if let Err(err) = run_real_pq_demo() {
                eprintln!("Error: {err}");
                process::exit(1);
            }
        }
        _ => {
            print_usage();
            process::exit(2);
        }
    }
}
