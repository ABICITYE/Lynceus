use std::fmt::Write;

use serde::{Deserialize, Serialize};

use crate::core::state::{InvariantId, SystemState};
use crate::engine::transition::Action;
use crate::solana::resolver::ModelMetadata;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Verdict {
    /// A valid witness demonstrates at least one violated invariant in the stated model.
    Vulnerable,
    /// The finite model is complete, explored exhaustively, and no modeled violation exists.
    ProtectedUnderModel,
    /// Unresolved behavior or incomplete exploration prevents a protection claim.
    Unknown,
}

impl Verdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Vulnerable => "VULNERABLE",
            Self::ProtectedUnderModel => "PROTECTED UNDER MODEL",
            Self::Unknown => "UNKNOWN",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessStep {
    pub action: Action,
    pub resulting_state: SystemState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExposureBounds {
    /// Maximum unauthorized asset outflow observed across explored states (base units).
    pub observed_loss: u64,
    /// Present only when exploration is complete and no unknown guards exist.
    pub exact_maximum: Option<u64>,
    /// Conservative upper bound in a closed, no-inflow single-asset fixture.
    pub closed_upper_bound: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchStats {
    pub states_explored: usize,
    pub max_depth_reached: usize,
    pub truncated_by_limits: bool,
    pub has_unresolved_branches: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisReport {
    pub verdict: Verdict,
    pub violations: Vec<InvariantId>,
    pub first_violation_witness: Vec<WitnessStep>,
    pub max_loss_witness: Vec<WitnessStep>,
    pub exposure: ExposureBounds,
    pub stats: SearchStats,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComparisonReport {
    pub before_name: String,
    pub after_name: String,
    pub verdict_before: Verdict,
    pub verdict_after: Verdict,
    pub observed_loss_before: u64,
    pub observed_loss_after: u64,
    pub observed_loss_reduction: i128,
    pub exact_reduction: Option<i128>,
}

pub fn compare_reports(
    before_name: impl Into<String>,
    before: &AnalysisReport,
    after_name: impl Into<String>,
    after: &AnalysisReport,
) -> ComparisonReport {
    let observed_loss_reduction =
        (before.exposure.observed_loss as i128) - (after.exposure.observed_loss as i128);
    let exact_reduction = match (before.exposure.exact_maximum, after.exposure.exact_maximum) {
        (Some(b), Some(a)) => Some((b as i128) - (a as i128)),
        _ => None,
    };

    ComparisonReport {
        before_name: before_name.into(),
        after_name: after_name.into(),
        verdict_before: before.verdict,
        verdict_after: after.verdict,
        observed_loss_before: before.exposure.observed_loss,
        observed_loss_after: after.exposure.observed_loss,
        observed_loss_reduction,
        exact_reduction,
    }
}

pub fn format_token_amount(base_units: u64, decimals: u8, symbol: &str) -> String {
    if decimals == 0 {
        return format!("{base_units} {symbol}");
    }
    let divisor = 10u64.pow(decimals as u32);
    let whole = base_units / divisor;
    let frac = base_units % divisor;
    if frac == 0 {
        format!("{whole} {symbol}")
    } else {
        let width = decimals as usize;
        let frac_str = format!("{frac:0width$}");
        let trimmed = frac_str.trim_end_matches('0');
        format!("{whole}.{trimmed} {symbol}")
    }
}

pub fn format_human_report(report: &AnalysisReport, meta: Option<&ModelMetadata>) -> String {
    let mut out = String::new();
    let (symbol, decimals) = meta
        .map(|m| (m.asset_symbol.as_str(), m.asset_decimals))
        .unwrap_or(("BASE_UNITS", 0));

    let _ = writeln!(out, "=== LYNCEUS AUTHORIZATION RESILIENCE REPORT ===");
    if let Some(m) = meta {
        let _ = writeln!(out, "Model:       {}", m.name);
        let _ = writeln!(out, "Description: {}", m.description);
        let _ = writeln!(
            out,
            "Provenance:  cluster={} slot={}",
            m.cluster,
            m.slot
                .map(|s| s.to_string())
                .unwrap_or_else(|| "fixture".into())
        );
    }
    let _ = writeln!(out, "Verdict:     {}", report.verdict.as_str());

    if report.violations.is_empty() {
        let _ = writeln!(out, "Violations:  none");
    } else {
        let names: Vec<String> = report.violations.iter().map(|v| format!("{v:?}")).collect();
        let _ = writeln!(out, "Violations:  {}", names.join(", "));
    }

    match report.exposure.exact_maximum {
        Some(exact) => {
            let _ = writeln!(
                out,
                "Exposure:    {} (EXACT MAXIMUM under complete finite model)",
                format_token_amount(exact, decimals, symbol)
            );
        }
        None => {
            let _ = writeln!(
                out,
                "Exposure:    lower_bound={} | closed_upper_bound={} (INCOMPLETE COVERAGE)",
                format_token_amount(report.exposure.observed_loss, decimals, symbol),
                format_token_amount(report.exposure.closed_upper_bound, decimals, symbol),
            );
        }
    }

    if !report.max_loss_witness.is_empty() {
        let _ = writeln!(out, "Witness trace:");
        for (idx, step) in report.max_loss_witness.iter().enumerate() {
            let _ = writeln!(
                out,
                "  {}. {} -> cumulative_loss={}, owner_replaced={}",
                idx + 1,
                step.action.label(),
                format_token_amount(step.resulting_state.cumulative_loss, decimals, symbol),
                step.resulting_state.owner_replaced
            );
        }
    }

    let _ = writeln!(
        out,
        "Search:      states_explored={}, max_depth={}, truncated={}, unresolved_branches={}",
        report.stats.states_explored,
        report.stats.max_depth_reached,
        report.stats.truncated_by_limits,
        report.stats.has_unresolved_branches
    );
    out
}
