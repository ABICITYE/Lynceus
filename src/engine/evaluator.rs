use std::collections::BTreeSet;

use crate::core::policy::{Policy, PolicyError};
use crate::core::primitive::FailureDomain;
use crate::core::principal::{ExposureStatus, PrincipalId, PrincipalRegistry};

pub const DEFAULT_MAX_POLICY_DEPTH: usize = 32;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EvalOutcome {
    /// Adversary can satisfy the policy under the stipulated scenario.
    True,
    /// Adversary cannot satisfy the policy under the stipulated scenario.
    False,
    /// Insufficient information (e.g., unresolved signer) prevents a conclusive verdict.
    Unknown,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailureScenario {
    pub failed_domains: BTreeSet<FailureDomain>,
    pub initially_controlled: BTreeSet<PrincipalId>,
}

impl FailureScenario {
    pub fn new(
        failed_domains: impl IntoIterator<Item = FailureDomain>,
        initially_controlled: impl IntoIterator<Item = PrincipalId>,
    ) -> Self {
        Self {
            failed_domains: failed_domains.into_iter().collect(),
            initially_controlled: initially_controlled.into_iter().collect(),
        }
    }
}

pub fn evaluate_principal(
    principal_id: &str,
    registry: &PrincipalRegistry,
    scenario: &FailureScenario,
) -> EvalOutcome {
    if scenario.initially_controlled.contains(principal_id) {
        return EvalOutcome::True;
    }

    let Some(principal) = registry.get(principal_id) else {
        return EvalOutcome::Unknown;
    };

    match principal.exposure_status {
        ExposureStatus::Compromised => EvalOutcome::True,
        ExposureStatus::Unexposed => EvalOutcome::False,
        ExposureStatus::Unknown => EvalOutcome::Unknown,
        ExposureStatus::Exposed => {
            if principal.failure_domains.is_empty() {
                return EvalOutcome::Unknown;
            }
            let domain_failed = principal
                .failure_domains
                .iter()
                .any(|d| scenario.failed_domains.contains(d));
            if domain_failed {
                EvalOutcome::True
            } else {
                EvalOutcome::False
            }
        }
    }
}

pub fn evaluate_policy(
    policy: &Policy,
    registry: &PrincipalRegistry,
    scenario: &FailureScenario,
    max_depth: usize,
) -> Result<EvalOutcome, PolicyError> {
    policy.validate(max_depth)?;
    Ok(eval_validated(policy, registry, scenario))
}

fn eval_validated(
    policy: &Policy,
    registry: &PrincipalRegistry,
    scenario: &FailureScenario,
) -> EvalOutcome {
    match policy {
        Policy::Signer(id) => evaluate_principal(id, registry, scenario),
        Policy::All(children) => {
            let mut saw_unknown = false;
            for child in children {
                match eval_validated(child, registry, scenario) {
                    EvalOutcome::False => return EvalOutcome::False,
                    EvalOutcome::Unknown => saw_unknown = true,
                    EvalOutcome::True => {}
                }
            }
            if saw_unknown {
                EvalOutcome::Unknown
            } else {
                EvalOutcome::True
            }
        }
        Policy::Any(children) => {
            let mut saw_unknown = false;
            for child in children {
                match eval_validated(child, registry, scenario) {
                    EvalOutcome::True => return EvalOutcome::True,
                    EvalOutcome::Unknown => saw_unknown = true,
                    EvalOutcome::False => {}
                }
            }
            if saw_unknown {
                EvalOutcome::Unknown
            } else {
                EvalOutcome::False
            }
        }
        Policy::Threshold { required, signers } => {
            let mut true_count = 0usize;
            let mut unknown_count = 0usize;

            for signer in signers {
                match evaluate_principal(signer, registry, scenario) {
                    EvalOutcome::True => true_count += 1,
                    EvalOutcome::Unknown => unknown_count += 1,
                    EvalOutcome::False => {}
                }
            }

            if true_count >= *required {
                EvalOutcome::True
            } else if true_count + unknown_count < *required {
                EvalOutcome::False
            } else {
                EvalOutcome::Unknown
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::principal::Principal;

    fn sample_registry() -> PrincipalRegistry {
        let mut reg = PrincipalRegistry::new();
        reg.insert(Principal::new(
            "ed_1",
            ExposureStatus::Exposed,
            [FailureDomain::Ed25519],
        ));
        reg.insert(Principal::new(
            "ed_2",
            ExposureStatus::Exposed,
            [FailureDomain::Ed25519],
        ));
        reg.insert(Principal::new(
            "ed_3",
            ExposureStatus::Exposed,
            [FailureDomain::Ed25519],
        ));
        reg.insert(Principal::new(
            "pq_owner",
            ExposureStatus::Exposed,
            [FailureDomain::LatticePq],
        ));
        reg.insert(Principal::new(
            "unexposed_ed",
            ExposureStatus::Unexposed,
            [FailureDomain::Ed25519],
        ));
        reg
    }

    #[test]
    fn t08_rejects_invalid_thresholds_and_duplicate_signers() {
        let reg = sample_registry();
        let scenario = FailureScenario::default();

        let zero = Policy::Threshold {
            required: 0,
            signers: vec!["ed_1".into()],
        };
        assert_eq!(
            evaluate_policy(&zero, &reg, &scenario, DEFAULT_MAX_POLICY_DEPTH),
            Err(PolicyError::ZeroThreshold)
        );

        let dup = Policy::Threshold {
            required: 2,
            signers: vec!["ed_1".into(), "ed_1".into()],
        };
        assert_eq!(
            evaluate_policy(&dup, &reg, &scenario, DEFAULT_MAX_POLICY_DEPTH),
            Err(PolicyError::DuplicateThresholdSigner("ed_1".into()))
        );

        let too_high = Policy::Threshold {
            required: 3,
            signers: vec!["ed_1".into(), "ed_2".into()],
        };
        assert_eq!(
            evaluate_policy(&too_high, &reg, &scenario, DEFAULT_MAX_POLICY_DEPTH),
            Err(PolicyError::ThresholdExceedsMembers {
                required: 3,
                members: 2
            })
        );
    }

    #[test]
    fn t12_classical_2_of_3_fails_under_common_ed25519_domain() {
        let reg = sample_registry();
        let scenario = FailureScenario::new([FailureDomain::Ed25519], []);
        let multisig = Policy::Threshold {
            required: 2,
            signers: vec!["ed_1".into(), "ed_2".into(), "ed_3".into()],
        };

        assert_eq!(
            evaluate_policy(&multisig, &reg, &scenario, DEFAULT_MAX_POLICY_DEPTH).unwrap(),
            EvalOutcome::True
        );
    }

    #[test]
    fn t13_classical_and_independent_pq_not_satisfied_by_classical_failure() {
        let reg = sample_registry();
        let scenario = FailureScenario::new([FailureDomain::Ed25519], []);
        let hybrid = Policy::All(vec![
            Policy::Signer("ed_1".into()),
            Policy::Signer("pq_owner".into()),
        ]);

        assert_eq!(
            evaluate_policy(&hybrid, &reg, &scenario, DEFAULT_MAX_POLICY_DEPTH).unwrap(),
            EvalOutcome::False
        );
    }

    #[test]
    fn unknown_principal_propagates_three_valued_logic() {
        let reg = sample_registry();
        let scenario = FailureScenario::new([FailureDomain::Ed25519], []);

        let partial_threshold = Policy::Threshold {
            required: 2,
            signers: vec!["ed_1".into(), "pq_owner".into(), "unresolved_pda".into()],
        };
        assert_eq!(
            evaluate_policy(
                &partial_threshold,
                &reg,
                &scenario,
                DEFAULT_MAX_POLICY_DEPTH
            )
            .unwrap(),
            EvalOutcome::Unknown
        );

        let impossible_threshold = Policy::Threshold {
            required: 3,
            signers: vec!["ed_1".into(), "pq_owner".into(), "unresolved_pda".into()],
        };
        assert_eq!(
            evaluate_policy(
                &impossible_threshold,
                &reg,
                &scenario,
                DEFAULT_MAX_POLICY_DEPTH
            )
            .unwrap(),
            EvalOutcome::False
        );
    }

    #[test]
    fn enforces_nesting_limit() {
        let reg = sample_registry();
        let scenario = FailureScenario::default();
        let nested = Policy::All(vec![Policy::Any(vec![Policy::Signer("ed_1".into())])]);

        assert_eq!(
            evaluate_policy(&nested, &reg, &scenario, 2),
            Err(PolicyError::NestingLimitExceeded { max_depth: 2 })
        );
    }
}
