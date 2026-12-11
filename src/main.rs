use std::env;
use std::fs;
use std::process;

use lynceus::engine::exploration::explore_reachability;
use lynceus::evidence::{
    compare_reports, format_human_report, format_token_amount, AnalysisReport,
};
use lynceus::solana::resolver::FixtureBundle;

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

fn print_usage() {
    eprintln!(
        "Lynceus — Cryptographic failure propagation & authorization resilience engine\n\
         Usage:\n\
         \x20 lynceus analyze <fixture.json> [--json]\n\
         \x20 lynceus compare <before.json> <after.json> [--json]\n\
         \x20 lynceus demo"
    );
}

fn main() {
    let args: Vec<String> = env::args().collect();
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
        _ => {
            print_usage();
            process::exit(2);
        }
    }
}
