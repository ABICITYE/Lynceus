use std::collections::BTreeSet;
use std::fmt;

use crate::core::principal::PrincipalId;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Policy {
    Signer(PrincipalId),
    All(Vec<Policy>),
    Any(Vec<Policy>),
    Threshold {
        required: usize,
        signers: Vec<PrincipalId>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    EmptyPrincipalId,
    EmptyCompositePolicy,
    ZeroThreshold,
    DuplicateThresholdSigner(PrincipalId),
    ThresholdExceedsMembers { required: usize, members: usize },
    NestingLimitExceeded { max_depth: usize },
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyPrincipalId => write!(f, "principal identifier cannot be empty"),
            Self::EmptyCompositePolicy => write!(f, "composite policy gate cannot be empty"),
            Self::ZeroThreshold => write!(f, "threshold requirement must be at least 1"),
            Self::DuplicateThresholdSigner(id) => {
                write!(f, "duplicate signer '{id}' in threshold policy")
            }
            Self::ThresholdExceedsMembers { required, members } => {
                write!(
                    f,
                    "threshold {required} exceeds unique member count {members}"
                )
            }
            Self::NestingLimitExceeded { max_depth } => {
                write!(f, "policy nesting exceeds maximum depth of {max_depth}")
            }
        }
    }
}

impl std::error::Error for PolicyError {}

impl Policy {
    pub fn validate(&self, max_depth: usize) -> Result<(), PolicyError> {
        self.validate_at_depth(1, max_depth)
    }

    fn validate_at_depth(&self, depth: usize, max_depth: usize) -> Result<(), PolicyError> {
        if depth > max_depth {
            return Err(PolicyError::NestingLimitExceeded { max_depth });
        }

        match self {
            Policy::Signer(id) => {
                if id.trim().is_empty() {
                    return Err(PolicyError::EmptyPrincipalId);
                }
                Ok(())
            }
            Policy::All(children) | Policy::Any(children) => {
                if children.is_empty() {
                    return Err(PolicyError::EmptyCompositePolicy);
                }
                for child in children {
                    child.validate_at_depth(depth + 1, max_depth)?;
                }
                Ok(())
            }
            Policy::Threshold { required, signers } => {
                if signers.is_empty() {
                    return Err(PolicyError::EmptyCompositePolicy);
                }
                if *required == 0 {
                    return Err(PolicyError::ZeroThreshold);
                }

                let mut seen = BTreeSet::new();
                for signer in signers {
                    if signer.trim().is_empty() {
                        return Err(PolicyError::EmptyPrincipalId);
                    }
                    if !seen.insert(signer.clone()) {
                        return Err(PolicyError::DuplicateThresholdSigner(signer.clone()));
                    }
                }

                if *required > seen.len() {
                    return Err(PolicyError::ThresholdExceedsMembers {
                        required: *required,
                        members: seen.len(),
                    });
                }

                Ok(())
            }
        }
    }
}
