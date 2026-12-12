# Lynceus

Cryptographic failure propagation, formal invariant reachability, and Solana vault scanner with NIST FIPS 204 ML-DSA-44 custody verification.

## Capabilities
- **Three-Valued Policy Evaluator (`src/core/`, `src/engine/`):** Evaluates `Signer`, `All`, `Any`, and `Threshold` policies across `True`, `False`, and `Unknown` under isolated cryptographic failure domains (`Ed25519` vs. `LatticePq`).
- **Bounded Invariant Reachability:** Verifies `INV-01` (Unauthorized Transfer), `INV-02` (Owner Replacement), `INV-03` (Privilege Escalation), and `INV-04` (Delegate Allowance Bound), emitting minimal attack witnesses and exact/upper-bound exposure.
- **NIST FIPS 204 `ML-DSA-44` & LiteSVM Parity (`src/pq/`, `src/solana/pq_custody.rs`):** Verifies `1,312`-byte keys and `2,420`-byte signatures in `2,641`-byte `LYNC_PQ1` custody accounts (`Classical2Of3Ed25519` and `HybridEd25519AndMlDsa44`), cross-checked against `LiteSVM`.
- **Live RPC Graph Scanner (`src/solana/rpc.rs`, `dispatch.rs`, `live_scan.rs`):** Atomic `getMultipleAccounts` batching, RFC 8032 Ed25519 curve checks, SPL Token/Mint/Multisig, Token-2022 TLV extensions, Squads v4 multisig/vault PDAs, `StakeStateV2`, BPF Upgradeable programs, and quantitative remediation synthesis.

## CLI
- `cargo run -- analyze fixtures/treasury_before.json [--json]`
- `cargo run -- compare fixtures/treasury_before.json fixtures/treasury_secured.json [--json]`
- `cargo run -- demo`
- `cargo run -- pq-demo`
- `cargo run -- scan-rpc <PUBKEY> --rpc devnet [--pq-program <ID>] [--squads-multisig <PUBKEY>] [--epoch <U64>] [--unix-ts <I64>] [--json]`

## Verification
- `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`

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
