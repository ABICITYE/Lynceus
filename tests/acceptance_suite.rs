use lynceus::core::policy::{Policy, PolicyError};
use lynceus::core::primitive::FailureDomain;
use lynceus::core::principal::{ExposureStatus, Principal, PrincipalRegistry};
use lynceus::core::state::{InvariantId, SystemState};
use lynceus::engine::evaluator::FailureScenario;
use lynceus::engine::exploration::{explore_reachability, SearchLimits};
use lynceus::engine::transition::Action;
use lynceus::evidence::Verdict;

const ONE_MILLION_USDC: u64 = 1_000_000_000_000;
const TEN_THOUSAND_USDC: u64 = 10_000_000_000;

fn base_registry() -> PrincipalRegistry {
    let mut reg = PrincipalRegistry::new();
    reg.insert(Principal::new(
        "pq_owner",
        ExposureStatus::Exposed,
        [FailureDomain::LatticePq],
    ));
    reg.insert(Principal::new(
        "ed_delegate",
        ExposureStatus::Exposed,
        [FailureDomain::Ed25519],
    ));
    reg.insert(Principal::new(
        "ed_rec_1",
        ExposureStatus::Exposed,
        [FailureDomain::Ed25519],
    ));
    reg.insert(Principal::new(
        "ed_rec_2",
        ExposureStatus::Exposed,
        [FailureDomain::Ed25519],
    ));
    reg.insert(Principal::new(
        "ed_rec_3",
        ExposureStatus::Exposed,
        [FailureDomain::Ed25519],
    ));
    reg.insert(Principal::new(
        "pq_recovery",
        ExposureStatus::Exposed,
        [FailureDomain::LatticePq],
    ));
    reg.insert(Principal::new(
        "ed_upgrade",
        ExposureStatus::Exposed,
        [FailureDomain::Ed25519],
    ));
    reg.insert(Principal::new("attacker", ExposureStatus::Compromised, []));
    reg
}

fn default_actions() -> Vec<Action> {
    vec![
        Action::TransferViaOwner,
        Action::TransferViaDelegate,
        Action::RecoveryReplaceOwner {
            new_owner_policy: Policy::Signer("attacker".into()),
        },
        Action::UpgradeBypassCustody,
    ]
}

fn ed25519_failure() -> FailureScenario {
    FailureScenario::new([FailureDomain::Ed25519], [])
}

#[test]
fn t01_and_t07_pq_owner_only_is_protected_under_model() {
    let reg = base_registry();
    let state = SystemState::new(ONE_MILLION_USDC, Policy::Signer("pq_owner".into()));

    let report = explore_reachability(
        state,
        &default_actions(),
        &reg,
        &ed25519_failure(),
        SearchLimits::default(),
    )
    .unwrap();

    assert_eq!(report.verdict, Verdict::ProtectedUnderModel);
    assert_eq!(report.exposure.observed_loss, 0);
    assert_eq!(report.exposure.exact_maximum, Some(0));
}

#[test]
fn t02_and_t09_classical_delegate_bounded_by_allowance_and_stops_when_consumed() {
    let reg = base_registry();
    let mut state = SystemState::new(ONE_MILLION_USDC, Policy::Signer("pq_owner".into()));
    state.delegate_policy = Some(Policy::Signer("ed_delegate".into()));
    state.delegate_allowance = TEN_THOUSAND_USDC;
    state.initial_delegate_allowance = TEN_THOUSAND_USDC;

    let report = explore_reachability(
        state,
        &default_actions(),
        &reg,
        &ed25519_failure(),
        SearchLimits::default(),
    )
    .unwrap();

    assert_eq!(report.verdict, Verdict::Vulnerable);
    assert_eq!(
        report.violations,
        vec![InvariantId::Inv01UnauthorizedTransfer]
    );
    assert_eq!(report.exposure.observed_loss, TEN_THOUSAND_USDC);
    assert_eq!(report.exposure.exact_maximum, Some(TEN_THOUSAND_USDC));
    assert_eq!(report.max_loss_witness.len(), 1);
    assert_eq!(
        report.max_loss_witness[0]
            .resulting_state
            .delegate_allowance,
        0
    );
}

#[test]
fn t03_classical_recovery_multisig_exposes_full_treasury_without_double_counting() {
    let reg = base_registry();
    let mut state = SystemState::new(ONE_MILLION_USDC, Policy::Signer("pq_owner".into()));
    state.delegate_policy = Some(Policy::Signer("ed_delegate".into()));
    state.delegate_allowance = TEN_THOUSAND_USDC;
    state.initial_delegate_allowance = TEN_THOUSAND_USDC;
    state.recovery_policy = Some(Policy::Threshold {
        required: 2,
        signers: vec!["ed_rec_1".into(), "ed_rec_2".into(), "ed_rec_3".into()],
    });

    let report = explore_reachability(
        state,
        &default_actions(),
        &reg,
        &ed25519_failure(),
        SearchLimits::default(),
    )
    .unwrap();

    assert_eq!(report.verdict, Verdict::Vulnerable);
    // Must be 1,000,000 USDC, NOT 1,010,000 USDC (no double counting overlapping paths)
    assert_eq!(report.exposure.observed_loss, ONE_MILLION_USDC);
    assert_eq!(report.exposure.exact_maximum, Some(ONE_MILLION_USDC));
    assert!(report
        .violations
        .contains(&InvariantId::Inv02UnauthorizedOwnerReplacement));
    assert!(report
        .violations
        .contains(&InvariantId::Inv01UnauthorizedTransfer));
    assert_eq!(report.max_loss_witness.len(), 2);
}

#[test]
fn t04_and_t15_pq_gated_recovery_reduces_exposure_to_delegate_allowance() {
    let reg = base_registry();
    let mut state = SystemState::new(ONE_MILLION_USDC, Policy::Signer("pq_owner".into()));
    state.delegate_policy = Some(Policy::Signer("ed_delegate".into()));
    state.delegate_allowance = TEN_THOUSAND_USDC;
    state.initial_delegate_allowance = TEN_THOUSAND_USDC;
    state.recovery_policy = Some(Policy::All(vec![
        Policy::Signer("ed_rec_1".into()),
        Policy::Signer("pq_recovery".into()),
    ]));

    let report = explore_reachability(
        state,
        &default_actions(),
        &reg,
        &ed25519_failure(),
        SearchLimits::default(),
    )
    .unwrap();

    assert_eq!(report.verdict, Verdict::Vulnerable);
    assert_eq!(report.exposure.exact_maximum, Some(TEN_THOUSAND_USDC));
}

#[test]
fn t05_classical_upgrade_authority_with_modeled_custody_bypass() {
    let reg = base_registry();
    let mut state = SystemState::new(ONE_MILLION_USDC, Policy::Signer("pq_owner".into()));
    state.upgrade_policy = Some(Policy::Signer("ed_upgrade".into()));
    state.upgrade_bypasses_custody = true;

    let report = explore_reachability(
        state,
        &default_actions(),
        &reg,
        &ed25519_failure(),
        SearchLimits::default(),
    )
    .unwrap();

    assert_eq!(report.verdict, Verdict::Vulnerable);
    assert_eq!(report.exposure.exact_maximum, Some(ONE_MILLION_USDC));
}

#[test]
fn t06_unresolved_controlling_program_returns_unknown_and_no_exact_max() {
    let reg = base_registry();
    let mut state = SystemState::new(ONE_MILLION_USDC, Policy::Signer("pq_owner".into()));
    state.has_unresolved_controller = true;

    let report = explore_reachability(
        state,
        &default_actions(),
        &reg,
        &ed25519_failure(),
        SearchLimits::default(),
    )
    .unwrap();

    assert_eq!(report.verdict, Verdict::Unknown);
    assert_eq!(report.exposure.exact_maximum, None);
    assert_eq!(report.exposure.closed_upper_bound, ONE_MILLION_USDC);
}

#[test]
fn t08_invalid_model_policy_returns_input_error() {
    let reg = base_registry();
    let mut state = SystemState::new(ONE_MILLION_USDC, Policy::Signer("pq_owner".into()));
    state.recovery_policy = Some(Policy::Threshold {
        required: 2,
        signers: vec!["ed_rec_1".into(), "ed_rec_1".into()],
    });

    let err = explore_reachability(
        state,
        &default_actions(),
        &reg,
        &ed25519_failure(),
        SearchLimits::default(),
    )
    .unwrap_err();

    assert_eq!(
        err,
        PolicyError::DuplicateThresholdSigner("ed_rec_1".into())
    );
}

#[test]
fn t10_reachable_cycle_deduplicates_and_terminates() {
    let reg = base_registry();
    let state = SystemState::new(ONE_MILLION_USDC, Policy::Signer("pq_owner".into()));

    let report = explore_reachability(
        state,
        &[Action::NoOpCycle],
        &reg,
        &ed25519_failure(),
        SearchLimits::default(),
    )
    .unwrap();

    assert_eq!(report.verdict, Verdict::ProtectedUnderModel);
    assert_eq!(report.stats.states_explored, 1);
}

#[test]
fn t11_search_cutoff_returns_unknown_and_bound_only() {
    let reg = base_registry();
    let state = SystemState::new(ONE_MILLION_USDC, Policy::Signer("pq_owner".into()));
    let limits = SearchLimits {
        max_states: 10,
        max_depth: 0,
        max_policy_depth: 32,
    };

    let report =
        explore_reachability(state, &default_actions(), &reg, &ed25519_failure(), limits).unwrap();

    assert_eq!(report.verdict, Verdict::Unknown);
    assert!(report.stats.truncated_by_limits);
    assert_eq!(report.exposure.exact_maximum, None);
}

#[test]
fn t14_confirmed_violation_plus_unresolved_branch_remains_vulnerable_with_incomplete_bounds() {
    let reg = base_registry();
    let mut state = SystemState::new(ONE_MILLION_USDC, Policy::Signer("pq_owner".into()));
    state.delegate_policy = Some(Policy::Signer("ed_delegate".into()));
    state.delegate_allowance = TEN_THOUSAND_USDC;
    state.initial_delegate_allowance = TEN_THOUSAND_USDC;
    state.recovery_policy = Some(Policy::Signer("unknown_pda_controller".into()));

    let report = explore_reachability(
        state,
        &default_actions(),
        &reg,
        &ed25519_failure(),
        SearchLimits::default(),
    )
    .unwrap();

    assert_eq!(report.verdict, Verdict::Vulnerable);
    assert!(report.stats.has_unresolved_branches);
    assert_eq!(report.exposure.observed_loss, TEN_THOUSAND_USDC);
    assert_eq!(report.exposure.exact_maximum, None);
}
