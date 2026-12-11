# LYNCEUS

**Cryptographic failure propagation and authorization resilience engine for Solana.**  
*See beyond the signature.*

---

## Why Lynceus Exists

Replacing a primary wallet key with a post-quantum signature scheme does not secure an on-chain asset if an independent classical (`Ed25519`) authority can still move funds or overwrite the owner.

Consider a treasury holding **1,000,000 USDC** whose primary owner upgrades to a real **NIST FIPS 204 (`ML-DSA-44`)** post-quantum key, while retaining:

1. A classical `Ed25519` token delegate with a **10,000 USDC** allowance.
2. A classical `Ed25519` **2-of-3 recovery multisig** capable of replacing the owner.

Under a common-cause failure of exposed `Ed25519` keys, the delegate can drain `10,000 USDC`, and the recovery multisig can replace the owner and drain all `1,000,000 USDC`. Upgrading the primary key alone leaves **100% of the treasury exposed**, and naive scanners either miss the transitive recovery path or double-count overlapping paths (`1,010,000 USDC`).

**Lynceus** models authorization architectures as finite transition systems, explores reachable adversarial states via bounded breadth-first search (BFS), and outputs **reproducible counterexample traces** and **defensible exposure bounds** rather than heuristic scores.

---

## Core Capabilities

- **Real NIST FIPS 204 (`ML-DSA-44`) Post-Quantum Integration:** Generates, serializes, and verifies genuine **1,312-byte** `ML-DSA-44` verifying keys and **2,420-byte** lattice signatures (`src/pq/mod.rs`), modeling a **2,641-byte** Solana PQ custody PDA (`src/solana/pq_custody.rs`) with replay-protected authorization payloads and explicit cryptographic provenance tracking (`VerifiedFips204MlDsa44` vs. `TopologyModelOnly`).
- **Common-Cause Failure Domains:** Models shared cryptographic assumptions (`Ed25519`, `Secp256k1`, `Bls12381`, `LatticePq`, `HashBasedPq`, and custom domains) so a 2-of-3 `Ed25519` multisig collapses together under an `Ed25519` failure scenario rather than being treated as independent keys.
- **Kleene Three-Valued Policy Evaluation (`True` / `False` / `Unknown`):** Evaluates `Signer`, `All`, `Any`, and `Threshold(k, distinct)` policies while preserving uncertainty—unresolved PDAs or unknown controllers never silently evaluate to safe.
- **Guarded State-Space Exploration & Non-Overlapping Accounting:** Tracks mutable balances, allowances, owner replacements, and privilege escalations across transitions, computing exact maximum loss `max { L(S) }` in integer base units without double-counting overlapping paths.
- **Native Solana Binary Account Parsers:** Decodes raw on-chain account layouts directly into Lynceus's canonical model:
  - **165-byte SPL Token accounts** (owner, balance, delegate, delegated allowance, frozen state, close authority)
  - **Token-2022 TLV extensions** (`PermanentDelegate` full-balance authority and unsupported extension detection)
  - **355-byte SPL Multisig accounts** (`m-of-n` threshold and distinct member signers)
  - **45-byte BPF Upgradeable Loader `ProgramData` headers** (deployed slot and mutable upgrade authority)
- **Live `LiteSVM` Runtime Verification:** Derives formal model predictions from raw account bytes *before* execution, then verifies exact agreement against actual SPL Token `Transfer` and `Revoke` transactions in an in-process Solana VM.

---

## Decision Semantics

Lynceus enforces strict three-valued verdicts so incomplete models or search cutoffs are never misrepresented as proof of safety:

| Verdict | Meaning | Exposure Guarantee |
|---|---|---|
| `VULNERABLE` | At least one reachable state violates a security invariant (`INV-01`..`INV-04`) with a reproducible witness trace. | Exact maximum if exploration is complete; conservative lower bound if unknown branches remain. |
| `PROTECTED UNDER MODEL` | The finite model is complete, explored exhaustively within bounds, and zero violations exist. | Exact maximum exposure of `0` within the stated model. |
| `UNKNOWN` | Unresolved controlling programs, unsupported extensions, or search cutoffs prevent a conclusive proof. | Lower bound + closed-fixture upper bound only (never labeled an exact maximum). |

---

## Architecture

    Solana account bytes / PQ custody PDA / JSON fixture
                             |
                             v
            Solana & FIPS 204 authority adapter
         (SPL Token, Token-2022, Multisig, ProgramData,
               ML-DSA-44 1,312B keys / 2,420B sigs)
                             |
                             v
               Validated canonical system model
                             |
                             v
            Three-valued failure-domain & policy
             evaluator (True / False / Unknown)
                             |
                             v
            Guarded BFS state-space exploration
                             |
                             v
         Verdict + witness trace + exposure bounds

### Repository Structure

    lynceus/
      Cargo.toml                 # Rust crate (serde, serde_json, fips204; dev: litesvm)
      README.md                  # Project documentation and verification guide
      LICENSE                    # Apache License 2.0
      src/
        lib.rs                   # Library root
        main.rs                  # Standalone CLI (pq-demo, demo, analyze, compare)
        core/
          primitive.rs           # Cryptographic failure domain definitions
          principal.rs           # Principal registry and exposure status
          policy.rs              # Validated Boolean and threshold policy AST
          state.rs               # SystemState and security invariants (INV-01..INV-04)
        engine/
          evaluator.rs           # Kleene three-valued policy evaluator
          transition.rs          # Guarded state transitions and checked accounting
          exploration.rs         # Bounded BFS reachability and cycle deduplication
        pq/
          mod.rs                 # NIST FIPS 204 ML-DSA-44 keygen, signing, verification & SHA-256
        solana/
          mod.rs                 # Base58 encoder and Solana module exports
          adapter.rs             # SPL Token, Token-2022, Multisig, and ProgramData parsers
          pq_custody.rs          # 2,641-byte PQ Custody Vault PDA & hybrid recovery enforcement
          resolver.rs            # Snapshot-to-model resolution and JSON fixture schema
        evidence/
          mod.rs                 # Verdict formatting, witness traces, and before/after diffs
      fixtures/
        treasury_before.json            # Stage 1: 1,000,000 USDC exposed via recovery + delegate
        treasury_after_recovery_pq.json # Stage 2: 10,000 USDC exposed via remaining delegate
        treasury_secured.json           # Stage 3: 0 USDC exposed after delegate revocation
      tests/
        acceptance_suite.rs      # Deterministic T01-T15 formal acceptance test suite
        litesvm_validation.rs    # Prediction vs. live LiteSVM SPL Token execution
        pq_litesvm_e2e.rs        # End-to-end FIPS 204 ML-DSA-44 + LiteSVM custody verification

---

## Quickstart

### Prerequisites
- Rust toolchain (`rustc` / `cargo`, 2021 edition)

### 1. Run the Real NIST FIPS 204 (`ML-DSA-44`) Custody Demo

    cargo run -- pq-demo

This generates real 1,312-byte `ML-DSA-44` keys, serializes a 2,641-byte PQ vault PDA alongside a 165-byte SPL Token account (`1,000,000 USDC`), verifies that a 1-bit tampered 2,420-byte lattice signature is rejected (`InvalidPostQuantumSignature`), and proves progressive exposure reduction (`1,000,000 USDC` -> `10,000 USDC` -> `0 USDC`).

### 2. Run the 3-Stage JSON Fixture Migration Demo & Diff

    cargo run -- demo
    cargo run -- compare fixtures/treasury_before.json fixtures/treasury_secured.json

### 3. Analyze Any Fixture (Human-Readable or JSON Evidence)

    cargo run -- analyze fixtures/treasury_before.json
    cargo run -- analyze fixtures/treasury_before.json --json

### 4. Run All 19 Unit, Acceptance (T01-T15), FIPS 204 & LiteSVM Tests

    cargo test

---

## Acceptance Test Matrix (T01-T15 & Runtime E2E)

| Test ID / Suite | Scenario | Expected Verdict & Exposure |
|---|---|---|
| `T01` / `T07` | PQ owner only; complete finite model | `PROTECTED UNDER MODEL` (`0 USDC` exact max) |
| `T02` / `T09` | Classical delegate (`10k` allowance); stops when consumed | `VULNERABLE` (`10,000 USDC` exact max) |
| `T03` | Classical 2-of-3 recovery + `10k` delegate (overlapping) | `VULNERABLE` (`1,000,000 USDC` exact max, no double-count) |
| `T04` / `T15` | PQ-gated recovery + remaining `10k` classical delegate | `VULNERABLE` (`10,000 USDC` exact max) |
| `T05` | Classical upgrade authority with modeled custody bypass | `VULNERABLE` (`1,000,000 USDC` exact max) |
| `T06` | Unresolved controlling PDA program; no confirmed violation | `UNKNOWN` (lower/upper bound only; no exact max) |
| `T08` | Duplicate threshold signers or zero/impossible threshold | Rejected with typed `PolicyError` before search |
| `T10` | Reachable state cycle (`NoOpCycle`) | Deduplicated via `BTreeSet<SystemState>`; terminates cleanly |
| `T11` | Search depth/state limit reached before completion | `UNKNOWN` (`truncated_by_limits = true`) |
| `T12` | Classical 2-of-3 multisig under common `Ed25519` failure | Policy evaluates to `True` (common-cause collapse) |
| `T13` | Hybrid `Ed25519 AND LatticePq` policy under `Ed25519` failure | Policy evaluates to `False` (independent PQ blocks attack) |
| `T14` | Confirmed `10k` delegate violation + unresolved branch | `VULNERABLE` (`10,000 USDC` lower bound; incomplete coverage) |
| `litesvm_validation` | Live SPL Token `Transfer` + overdraw rejection + `Revoke` | Matches Lynceus (`10,000 USDC` -> `0 USDC`) to the base unit |
| `pq_litesvm_e2e` | Real FIPS 204 `ML-DSA-44` 2,641B vault PDA + forged sig + `LiteSVM` | Rejects forged 2,420B sig; proves `1M` -> `10k` -> `0 USDC` |

---

## Scope, Limitations & Hackathon Disclosure

- **Diagnostic verification engine:** Lynceus evaluates authorization composition, cryptographic failure propagation, and FIPS 204 `ML-DSA-44` custody policies; it does not perform quantum key recovery.
- **Model boundaries:** `PROTECTED UNDER MODEL` applies strictly to the modeled accounts, transitions, and stipulated failure domains. Arbitrary Solana bytecode decompilation is out of scope for v0.1; unresolved PDA controllers and unsupported Token-2022 extensions are flagged as `UNKNOWN`.
- **Pre-existing work disclosure:** Built for the **Quantum Solana Hackathon** (Readiness track) by **Abicity (`ABICITYE`)**. The formal specification and threat model were drafted prior to implementation; all Rust engine code, NIST FIPS 204 `ML-DSA-44` integration, Solana binary parsers, fixtures, CLI, and `LiteSVM` validation tests were implemented during the competition window.

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
