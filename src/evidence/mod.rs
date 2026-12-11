use crate::core::state::{InvariantId, SystemState};
use crate::engine::transition::Action;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// A valid witness demonstrates at least one violated invariant in the stated model.
    Vulnerable,
    /// The finite model is complete, explored exhaustively, and no modeled violation exists.
    ProtectedUnderModel,
    /// Unresolved behavior or incomplete exploration prevents a protection claim.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessStep {
    pub action: Action,
    pub resulting_state: SystemState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExposureBounds {
    /// Maximum unauthorized asset outflow observed across explored states (base units).
    pub observed_loss: u64,
    /// Present only when exploration is complete and no unknown guards exist.
    pub exact_maximum: Option<u64>,
    /// Conservative upper bound in a closed, no-inflow single-asset fixture.
    pub closed_upper_bound: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchStats {
    pub states_explored: usize,
    pub max_depth_reached: usize,
    pub truncated_by_limits: bool,
    pub has_unresolved_branches: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalysisReport {
    pub verdict: Verdict,
    pub violations: Vec<InvariantId>,
    pub first_violation_witness: Vec<WitnessStep>,
    pub max_loss_witness: Vec<WitnessStep>,
    pub exposure: ExposureBounds,
    pub stats: SearchStats,
}
