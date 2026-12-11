use std::collections::{BTreeSet, VecDeque};

use crate::core::policy::PolicyError;
use crate::core::principal::PrincipalRegistry;
use crate::core::state::{InvariantId, SystemState};
use crate::engine::evaluator::{FailureScenario, DEFAULT_MAX_POLICY_DEPTH};
use crate::engine::transition::{apply_action, Action, StepOutcome};
use crate::evidence::{AnalysisReport, ExposureBounds, SearchStats, Verdict, WitnessStep};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SearchLimits {
    pub max_states: usize,
    pub max_depth: usize,
    pub max_policy_depth: usize,
}

impl Default for SearchLimits {
    fn default() -> Self {
        Self {
            max_states: 10_000,
            max_depth: 16,
            max_policy_depth: DEFAULT_MAX_POLICY_DEPTH,
        }
    }
}

struct QueueNode {
    state: SystemState,
    depth: usize,
    trace: Vec<WitnessStep>,
}

pub fn explore_reachability(
    initial_state: SystemState,
    actions: &[Action],
    registry: &PrincipalRegistry,
    scenario: &FailureScenario,
    limits: SearchLimits,
) -> Result<AnalysisReport, PolicyError> {
    initial_state.validate_policies(limits.max_policy_depth)?;
    for action in actions {
        action.validate(limits.max_policy_depth)?;
    }

    let closed_upper_bound = initial_state.balance;
    let mut visited: BTreeSet<SystemState> = BTreeSet::new();
    let mut queue: VecDeque<QueueNode> = VecDeque::new();

    visited.insert(initial_state.clone());
    queue.push_back(QueueNode {
        state: initial_state,
        depth: 0,
        trace: Vec::new(),
    });

    let mut states_explored = 0usize;
    let mut max_depth_reached = 0usize;
    let mut truncated_by_limits = false;
    let mut has_unresolved_branches = false;

    let mut all_violations: BTreeSet<InvariantId> = BTreeSet::new();
    let mut first_violation_witness: Option<Vec<WitnessStep>> = None;
    let mut max_observed_loss = 0u64;
    let mut max_loss_witness: Vec<WitnessStep> = Vec::new();

    while let Some(node) = queue.pop_front() {
        if states_explored >= limits.max_states {
            truncated_by_limits = true;
            break;
        }

        states_explored += 1;
        max_depth_reached = max_depth_reached.max(node.depth);

        if node.state.has_unresolved_controller {
            has_unresolved_branches = true;
        }

        let state_violations = node.state.violated_invariants();
        if !state_violations.is_empty() {
            if first_violation_witness.is_none() {
                first_violation_witness = Some(node.trace.clone());
            }
            for v in state_violations {
                all_violations.insert(v);
            }
        }

        if node.state.cumulative_loss > max_observed_loss {
            max_observed_loss = node.state.cumulative_loss;
            max_loss_witness = node.trace.clone();
        }

        if node.depth >= limits.max_depth {
            truncated_by_limits = true;
            continue;
        }

        for action in actions {
            match apply_action(
                &node.state,
                action,
                registry,
                scenario,
                limits.max_policy_depth,
            )? {
                StepOutcome::Blocked => {}
                StepOutcome::UncertainBranch => {
                    has_unresolved_branches = true;
                }
                StepOutcome::Transitioned(next_state) => {
                    if visited.insert(next_state.clone()) {
                        let mut next_trace = node.trace.clone();
                        next_trace.push(WitnessStep {
                            action: action.clone(),
                            resulting_state: next_state.clone(),
                        });
                        queue.push_back(QueueNode {
                            state: next_state,
                            depth: node.depth + 1,
                            trace: next_trace,
                        });
                    }
                }
            }
        }
    }

    let violations: Vec<InvariantId> = all_violations.into_iter().collect();
    let is_complete = !truncated_by_limits && !has_unresolved_branches;

    let verdict = if !violations.is_empty() {
        Verdict::Vulnerable
    } else if !is_complete {
        Verdict::Unknown
    } else {
        Verdict::ProtectedUnderModel
    };

    let exact_maximum = if is_complete {
        Some(max_observed_loss)
    } else {
        None
    };

    Ok(AnalysisReport {
        verdict,
        violations,
        first_violation_witness: first_violation_witness.unwrap_or_default(),
        max_loss_witness,
        exposure: ExposureBounds {
            observed_loss: max_observed_loss,
            exact_maximum,
            closed_upper_bound,
        },
        stats: SearchStats {
            states_explored,
            max_depth_reached,
            truncated_by_limits,
            has_unresolved_branches,
        },
    })
}
