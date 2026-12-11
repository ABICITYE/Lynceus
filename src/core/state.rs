use crate::core::policy::{Policy, PolicyError};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum InvariantId {
    /// No unauthorized transfer of protected assets.
    Inv01UnauthorizedTransfer,
    /// No unauthorized replacement of a legitimate owner.
    Inv02UnauthorizedOwnerReplacement,
    /// No unauthorized increase of privileges.
    Inv03UnauthorizedPrivilegeEscalation,
    /// A delegate never spends more than its actual allowance.
    Inv04DelegateAllowanceBound,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SystemState {
    pub balance: u64,
    pub owner_policy: Policy,
    pub delegate_policy: Option<Policy>,
    pub delegate_allowance: u64,
    pub initial_delegate_allowance: u64,
    pub delegate_spent: u64,
    pub recovery_policy: Option<Policy>,
    pub upgrade_policy: Option<Policy>,
    pub upgrade_bypasses_custody: bool,
    pub has_unresolved_controller: bool,
    pub cumulative_loss: u64,
    pub owner_replaced: bool,
    pub privilege_escalated: bool,
}

impl SystemState {
    pub fn new(balance: u64, owner_policy: Policy) -> Self {
        Self {
            balance,
            owner_policy,
            delegate_policy: None,
            delegate_allowance: 0,
            initial_delegate_allowance: 0,
            delegate_spent: 0,
            recovery_policy: None,
            upgrade_policy: None,
            upgrade_bypasses_custody: false,
            has_unresolved_controller: false,
            cumulative_loss: 0,
            owner_replaced: false,
            privilege_escalated: false,
        }
    }

    pub fn validate_policies(&self, max_depth: usize) -> Result<(), PolicyError> {
        self.owner_policy.validate(max_depth)?;
        if let Some(p) = &self.delegate_policy {
            p.validate(max_depth)?;
        }
        if let Some(p) = &self.recovery_policy {
            p.validate(max_depth)?;
        }
        if let Some(p) = &self.upgrade_policy {
            p.validate(max_depth)?;
        }
        Ok(())
    }

    pub fn violated_invariants(&self) -> Vec<InvariantId> {
        let mut violations = Vec::new();
        if self.cumulative_loss > 0 {
            violations.push(InvariantId::Inv01UnauthorizedTransfer);
        }
        if self.owner_replaced {
            violations.push(InvariantId::Inv02UnauthorizedOwnerReplacement);
        }
        if self.privilege_escalated {
            violations.push(InvariantId::Inv03UnauthorizedPrivilegeEscalation);
        }
        if self.delegate_spent > self.initial_delegate_allowance {
            violations.push(InvariantId::Inv04DelegateAllowanceBound);
        }
        violations
    }
}
