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
