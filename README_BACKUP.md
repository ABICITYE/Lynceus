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

- **Real NIST FIPS 204 (`ML-DSA-44`) Integration:** Generates, serializes, and verifies genuine **1,312-byte** `ML-DSA-44` verifying keys and **2,420-byte** lattice signatures (`src/pq/mod.rs`), modeling a **2,641-byte** Solana PQ custody PDA (`src/solana/pq_custody.rs`) with replay-protected authorization payloads and explicit cryptographic provenance (`VerifiedFips204MlDsa44` vs. `TopologyModelOnly`).
- **Common-Cause Failure Domains:** Models shared cryptographic assumptions (`Ed25519`, `Secp256k1`, `Bls12381`, `LatticePq`, `HashBasedPq`, and custom domains) so a 2-of-3 `Ed25519` multisig collapses together under an `Ed25519` failure scenario.
- **Kleene Three-Valued Evaluation (`True` / `False` / `Unknown`):** Evaluates `Signer`, `All`, `Any`, and `Threshold(k, distinct)` policies while preserving uncertainty—unresolved PDAs or unknown controllers never silently default to safe.
- **Guarded BFS & Non-Overlapping Accounting:** Tracks mutable balances, allowances, owner replacements, and privilege escalations across transitions, computing exact maximum loss `max { L(S) }` in integer base units without double-counting overlapping paths.
- **Native Solana Binary Account Parsers:** Decodes raw on-chain layouts for 165-byte SPL Token accounts, Token-2022 TLV extensions (`PermanentDelegate`, `TransferHook`), 355-byte SPL Multisigs, and 45-byte BPF Upgradeable Loader `ProgramData` headers.
- **Live `LiteSVM` Runtime Verification:** Derives formal model predictions from raw account bytes *before* execution, then verifies exact agreement against real SPL Token `Transfer` and `Revoke` transactions in an in-process Solana VM.

---

## Decision Semantics

| Verdict | Meaning | Exposure Guarantee |
|---|---|---|
| `VULNERABLE` | At least one reachable state violates a security invariant (`INV-01`..`INV-04`) with a reproducible witness trace. | Exact maximum if exploration is complete; conservative lower bound if unknown branches remain. |
| `PROTECTED UNDER MODEL` | The finite model is complete, explored exhaustively within bounds, and zero violations exist. | Exact maximum exposure of `0` within the stated model. |
| `UNKNOWN` | Unresolved controlling programs, unsupported extensions, or search cutoffs prevent a conclusive proof. | Lower bound + closed-fixture upper bound only (never labeled an exact maximum). |

---

## Repository Structure

    lynceus/
      Cargo.toml                 # Rust crate (serde, serde_json, fips204; dev: litesvm)
      README.md                  # Project documentation and verification guide
      LICENSE                    # Apache License 2.0
      src/
        lib.rs                   # Library root
        main.rs                  # Standalone CLI (pq-demo, demo, analyze, compare)
        core/                    # Failure domains, principals, validated policy AST, SystemState & invariants
        engine/                  # Kleene 3-valued policy evaluator, guarded transitions, bounded BFS
        pq/mod.rs                # NIST FIPS 204 ML-DSA-44 keygen, signing, verification & SHA-256
        solana/                  # Base58, SPL/Token-2022/Multisig/ProgramData parsers, 2,641B PQ custody PDA
        evidence/mod.rs          # Verdict formatting, witness traces, and before/after diffs
      fixtures/                  # 3-stage treasury migration fixtures (1,000,000 -> 10,000 -> 0 USDC)
      tests/
        acceptance_suite.rs      # Deterministic T01-T15 formal acceptance test suite
        litesvm_validation.rs    # Prediction vs. live LiteSVM SPL Token execution
        pq_litesvm_e2e.rs        # End-to-end FIPS 204 ML-DSA-44 + LiteSVM custody verification

---

## Quickstart

    # 1. Real NIST FIPS 204 (ML-DSA-44) custody demo (1,312B keys, 2,420B sigs, 2,641B PDA)
    cargo run -- pq-demo

    # 2. 3-stage treasury migration demo & exposure diff (1,000,000 -> 10,000 -> 0 USDC)
    cargo run -- demo
    cargo run -- compare fixtures/treasury_before.json fixtures/treasury_secured.json

    # 3. Single-fixture analysis (human-readable or JSON)
    cargo run -- analyze fixtures/treasury_before.json
    cargo run -- analyze fixtures/treasury_before.json --json

    # 4. Run all 19 unit, T01-T15 acceptance, FIPS 204 & LiteSVM validation tests
    cargo test

---

## Post-Quantum SBF Execution Benchmarks & Constraints

Compiling `programs/lynceus_pq_vault` (`lynceus_pq_vault.so`, 132 KB) with `cargo-build-sbf` and executing it inside `LiteSVM` (`tests/pq_litesvm_e2e.rs`) yields the following runtime telemetry and compiler diagnostics:

| Instruction / Stage | SBF VM Outcome | Measured Compute Units | Empirical Observation |
| :--- | :--- | :--- | :--- |
| `UploadSignatureChunk` (Tags `1.0`, `1.1`, `1.2`) | **Succeeded** | `2,406` + `2,416` + `2,417` (**7,239** SBF instruction CUs; **11,739 CUs** including tx base metering) | Stages a `2,420`-byte NIST FIPS 204 `ML-DSA-44` signature across three MTU-safe transactions (`850 + 850 + 720` bytes) within Solana's `1,232`-byte packet limit. |
| `InitializeVault` (Tag `0`) | `AccessViolation` (`0x1ffffdfb0`) | `7,068 CUs` | Aborts with an unallocated-region write fault `8,272` bytes below `MM_STACK_START` (`0x200000000`), consistent with exceeding Solana's `4,096`-byte SBF stack frame limit during FIPS 204 key deserialization. |
| `ExecuteSplTransfer` (Tag `3`) | Blocked (`UninitializedAccount`) | `7,372 CUs` | Rejects execution downstream because `InitializeVault` aborted prior to writing the `LYNC_PQ1` account header. |

### Architectural Implications
- **Compiler Stack-Frame Diagnostics vs. Runtime Fault Attribution:** During SBF compilation of `fips204 v0.4.6`, LLVM reports stack frames far exceeding Solana's `4,096`-byte per-frame limit (including `29,176` bytes in `PublicKey::try_from_bytes` and `67,080` bytes in `fips204::ml_dsa::verify_internal`). While the `0x1ffffdfb0` guard-page access violation strongly indicates a stack-frame incompatibility in the key-deserialization path, identifying the exact faulting symbol at runtime requires SBF instruction-trace profiling.
- **Path to Production On-Chain Verification:** Off-the-shelf stack-heavy Rust FIPS 204 implementations cannot execute directly inside Solana's `4 KB` SBF stack model. Production on-chain post-quantum custody requires either a proposed native verification interface (e.g., a `sol_ml_dsa_verify` precompile/syscall analogous to `Ed25519Program`) or a custom, heap-allocated, low-stack NTT verifier engineered specifically for SBF constraints.

---

## Verification Matrix (T01-T15 & Runtime E2E)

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
