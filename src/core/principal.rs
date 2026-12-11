use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::core::primitive::FailureDomain;

pub type PrincipalId = String;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExposureStatus {
    /// Public key or signing capability is observable/reachable under the failure model.
    Exposed,
    /// Public key has not been exposed and cannot be derived from public ledger state alone.
    Unexposed,
    /// Adversary holds the signing capability directly regardless of domain failure.
    Compromised,
    /// Exposure or controlling authority could not be resolved from available state.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    pub id: PrincipalId,
    pub failure_domains: BTreeSet<FailureDomain>,
    pub exposure_status: ExposureStatus,
}

impl Principal {
    pub fn new(
        id: impl Into<String>,
        exposure_status: ExposureStatus,
        domains: impl IntoIterator<Item = FailureDomain>,
    ) -> Self {
        Self {
            id: id.into(),
            failure_domains: domains.into_iter().collect(),
            exposure_status,
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalRegistry {
    principals: BTreeMap<PrincipalId, Principal>,
}

impl PrincipalRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, principal: Principal) {
        self.principals.insert(principal.id.clone(), principal);
    }

    pub fn get(&self, id: &str) -> Option<&Principal> {
        self.principals.get(id)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&PrincipalId, &Principal)> {
        self.principals.iter()
    }
}
