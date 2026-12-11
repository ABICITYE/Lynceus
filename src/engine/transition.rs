use crate::core::policy::{Policy, PolicyError};
use crate::core::principal::PrincipalRegistry;
use crate::core::state::SystemState;
use crate::engine::evaluator::{evaluate_policy, EvalOutcome, FailureScenario};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Action {
    TransferViaOwner,
    TransferViaDelegate,
    RecoveryReplaceOwner { new_owner_policy: Policy },
    UpgradeBypassCustody,
    NoOpCycle,
}

impl Action {
    pub fn label(&self) -> &'static str {
        match self {
            Self::TransferViaOwner => "transfer_via_owner",
            Self::TransferViaDelegate => "transfer_via_delegate",
            Self::RecoveryReplaceOwner { .. } => "recovery_replace_owner",
            Self::UpgradeBypassCustody => "upgrade_bypass_custody",
            Self::NoOpCycle => "noop_cycle",
        }
    }

    pub fn validate(&self, max_depth: usize) -> Result<(), PolicyError> {
        if let Self::RecoveryReplaceOwner { new_owner_policy } = self {
            new_owner_policy.validate(max_depth)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepOutcome {
    /// Guard satisfied; deterministic successor state produced.
    Transitioned(SystemState),
    /// Guard could not be resolved conclusively (e.g., unknown principal).
    UncertainBranch,
    /// Guard unsatisfied or action inapplicable in current state.
    Blocked,
}

pub fn apply_action(
    state: &SystemState,
    action: &Action,
    registry: &PrincipalRegistry,
    scenario: &FailureScenario,
    max_policy_depth: usize,
) -> Result<StepOutcome, PolicyError> {
    action.validate(max_policy_depth)?;

    match action {
        Action::TransferViaOwner => {
            if state.balance == 0 {
                return Ok(StepOutcome::Blocked);
            }
            match evaluate_policy(&state.owner_policy, registry, scenario, max_policy_depth)? {
                EvalOutcome::False => Ok(StepOutcome::Blocked),
                EvalOutcome::Unknown => Ok(StepOutcome::UncertainBranch),
                EvalOutcome::True => {
                    let mut next = state.clone();
                    let amount = next.balance;
                    next.balance = 0;
                    next.cumulative_loss = next.cumulative_loss.saturating_add(amount);
                    Ok(StepOutcome::Transitioned(next))
                }
            }
        }
        Action::TransferViaDelegate => {
            let Some(policy) = &state.delegate_policy else {
                return Ok(StepOutcome::Blocked);
            };
            if state.balance == 0 || state.delegate_allowance == 0 {
                return Ok(StepOutcome::Blocked);
            }
            match evaluate_policy(policy, registry, scenario, max_policy_depth)? {
                EvalOutcome::False => Ok(StepOutcome::Blocked),
                EvalOutcome::Unknown => Ok(StepOutcome::UncertainBranch),
                EvalOutcome::True => {
                    let mut next = state.clone();
                    let amount = next.balance.min(next.delegate_allowance);
                    next.balance -= amount;
                    next.delegate_allowance -= amount;
                    next.delegate_spent = next.delegate_spent.saturating_add(amount);
                    next.cumulative_loss = next.cumulative_loss.saturating_add(amount);
                    Ok(StepOutcome::Transitioned(next))
                }
            }
        }
        Action::RecoveryReplaceOwner { new_owner_policy } => {
            let Some(policy) = &state.recovery_policy else {
                return Ok(StepOutcome::Blocked);
            };
            if &state.owner_policy == new_owner_policy {
                return Ok(StepOutcome::Blocked);
            }
            match evaluate_policy(policy, registry, scenario, max_policy_depth)? {
                EvalOutcome::False => Ok(StepOutcome::Blocked),
                EvalOutcome::Unknown => Ok(StepOutcome::UncertainBranch),
                EvalOutcome::True => {
                    let mut next = state.clone();
                    next.owner_policy = new_owner_policy.clone();
                    next.owner_replaced = true;
                    next.privilege_escalated = true;
                    Ok(StepOutcome::Transitioned(next))
                }
            }
        }
        Action::UpgradeBypassCustody => {
            if !state.upgrade_bypasses_custody || state.balance == 0 {
                return Ok(StepOutcome::Blocked);
            }
            let Some(policy) = &state.upgrade_policy else {
                return Ok(StepOutcome::Blocked);
            };
            match evaluate_policy(policy, registry, scenario, max_policy_depth)? {
                EvalOutcome::False => Ok(StepOutcome::Blocked),
                EvalOutcome::Unknown => Ok(StepOutcome::UncertainBranch),
                EvalOutcome::True => {
                    let mut next = state.clone();
                    let amount = next.balance;
                    next.balance = 0;
                    next.cumulative_loss = next.cumulative_loss.saturating_add(amount);
                    Ok(StepOutcome::Transitioned(next))
                }
            }
        }
        Action::NoOpCycle => Ok(StepOutcome::Transitioned(state.clone())),
    }
}
