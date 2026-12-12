# Lynceus

**Cryptographic Authorization Resilience Analysis for Solana**

Lynceus is an open-source Rust security analysis engine that examines how cryptographic failures can propagate through authorization systems and whether those failures can lead to unsafe states.

It is designed to help developers understand more than which keys control an account. It examines the relationships between signers, thresholds, delegates, recovery mechanisms, program authorities and their underlying cryptographic dependencies.

> Lynceus is an experimental security research project. It is not a formal verification system, a production security certification, or an audited Solana security product.

---

## 1. The Problem

Blockchain security often depends on more than one key.

A protocol may have:
- Multiple signers.
- Multisignature authorization.
- Administrative and upgrade authorities.
- Delegated permissions.
- Recovery mechanisms.
- Governance-controlled authority changes.

These mechanisms can appear independent while depending on the same cryptographic assumptions.

For example, a multisignature wallet may require three out of five signers. However, if all five keys depend on the same vulnerable signature scheme, the apparent redundancy may not provide meaningful protection against a failure of that scheme.

A key inventory can identify the keys involved. It does not necessarily explain how a failure propagates through the entire authorization structure.

**Lynceus addresses this analysis gap.**

## 2. What Lynceus Does

Lynceus models authorization structures, introduces specified failure assumptions, explores reachable states and evaluates security invariants.

Its analytical pipeline is:

1. **Failure modelling:** Define cryptographic dependencies and failure scenarios.
2. **Authority modelling:** Represent signers, policies, delegates and administrative relationships.
3. **State exploration:** Evaluate bounded state transitions under the selected assumptions.
4. **Invariant evaluation:** Check whether security properties remain satisfied.
5. **Exposure analysis:** Estimate the impact of reachable unsafe states.
6. **Evidence generation:** Present findings and witness paths explaining how a state can be reached.

The objective is to make authorization resilience measurable and explainable.

## 3. Core Capabilities

### Authorization policy evaluation

The policy engine supports:
- Single signer requirements.
- AND policies.
- OR policies.
- Threshold policies.
- Nested authorization structures.

### Three-valued logic

Lynceus distinguishes:

| Result | Meaning |
|---|---|
| True | The evaluated condition is satisfied. |
| False | The evaluated condition is not satisfied. |
| Unknown | Available evidence is insufficient to determine the result. |

Unknown must not be interpreted as safe.

### Cryptographic failure domains

The engine models shared cryptographic dependencies so that a failure can affect every authority relying on the same assumption.

### Bounded state exploration

The analysis engine explores reachable states within configured bounds, uses cycle guards and records witness paths.

This makes it possible to investigate how an initial cryptographic failure could propagate into an authorization violation.

### Exposure analysis

The engine evaluates the exposure associated with reachable states and supports comparisons between different authorization configurations.

Exposure estimates depend on the supplied model and assumptions; they are not guarantees of actual financial loss.

## 4. Solana Analysis

Lynceus includes account-analysis paths for several Solana authority structures.

| Account or authority family | Analysis focus |
|---|---|
| SPL Token | Mint and freeze authorities, token-account relationships |
| SPL Token multisig | Signer requirements and threshold authorization |
| Token-2022 | Relevant TLV extensions, including PermanentDelegate |
| Squads v4 | Multisig and administrative authority relationships |
| Stake accounts | Relevant stake authority relationships |
| Upgradeable programs | ProgramData upgrade authority |
| Lynceus PQ vault | Experimental post-quantum custody authority model |

Coverage is implementation-dependent. A listed account family does not imply that every possible account configuration or program behavior is fully modelled.

## 5. Architecture

Lynceus separates its analytical engine from Solana-specific account interpretation and experimental post-quantum custody research.

```mermaid
flowchart TD
    A["Cryptographic Failure Model"] --> B["Authority and Policy Model"]
    B --> C["State Transition Engine"]
    C --> D["Reachability Analysis"]
    D --> E["Invariant Evaluation"]
    E --> F["Exposure Analysis"]
    F --> G["Evidence and Findings"]

    H["Solana Account Adapters"] --> B
    I["PQ Custody Research"] --> B
```

### Architectural responsibilities

| Layer | Responsibility |
|---|---|
| Core | Shared types, policies and domain models |
| Engine | State transitions, reachability and invariant evaluation |
| Solana | Account decoding and authority extraction |
| PQ | Experimental post-quantum custody components |
| Evidence | Findings, witness paths and analysis output |

The root Rust workspace intentionally excludes `programs/lynceus_pq_vault`, which is maintained as a standalone Cargo workspace with its own lockfile.

## 6. Post-Quantum Custody Research

Lynceus includes an experimental Solana custody vault exploring the use of NIST ML-DSA-44 (FIPS 204) for post-quantum authorization.

The research investigates whether post-quantum signatures can be integrated into a Solana application-level custody workflow under SBF execution constraints.

This is application-level authorization research. It does not modify Solana consensus or claim that the Solana network itself has become post-quantum secure.

### Demonstrated

- Off-chain ML-DSA-44 key and signature operations using the `fips204` implementation.
- Signature staging through multiple SBF instructions.
- LiteSVM execution telemetry for the compiled vault program.
- A hybrid custody simulation in which the modelled exposure was reduced from $1,000,000 to $10,000 and then to $0.

### Current SBF execution evidence

The signature staging instructions successfully handled a 2,420-byte signature across three chunks:

| Instruction | Compute units |
|---|---:|
| Chunk 1 | 2,406 |
| Chunk 2 | 2,416 |
| Chunk 3 | 2,417 |
| Total | 7,239 |

The subsequent execution tests exposed unresolved runtime constraints:

- `InitializeVault` failed with an SBF access violation while writing 1,024 bytes at `0x1ffffdfb0`.
- `ExecuteSplTransfer` did not complete because vault initialization had failed; it encountered an uninitialized account.
- Compiler stack-frame diagnostics for parts of the current `fips204` implementation exceed the SBF stack-frame limit.

### Not yet demonstrated

- Successful ML-DSA-44 verification inside the compiled SBF program.
- A successful SBF-authorized SPL token transfer following post-quantum verification.
- Production-ready post-quantum custody on Solana.

The current evidence indicates a serious compatibility problem between parts of the verifier implementation and SBF resource constraints. The exact runtime faulting symbol has not been conclusively established.

Potential research directions include a low-stack, heap-oriented verifier implementation and investigation of officially supported Solana runtime capabilities. No hypothetical native verification syscall is assumed to exist.

**Signature staging is working; successful on-chain post-quantum verification remains an open engineering problem.**

## 7. Verification and Testing

The reported test baseline is:

| Test group | Passed | Failed | Ignored |
|---|---:|---:|---:|
| Library unit tests | 45 | 0 | 2 |
| Acceptance tests | 10 | 0 | 0 |
| LiteSVM validation | 1 | 0 | 0 |
| PQ LiteSVM end-to-end tests | 2 | 0 | 0 |
| Stage 6 PQ vault test | 1 | 0 | 0 |
| **Total** | **59** | **0** | **2** |

The two ignored tests require live network or Solana Devnet RPC access.

The reported CI checks include:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

These results describe the recorded development baseline, not an independent security audit.

## 8. Getting Started

Requirements:
- Rust toolchain and Cargo.
- Git.
- Solana tooling for relevant Solana and SBF workflows.

Clone the repository:

```bash
git clone https://github.com/ABICITYE/Lynceus.git
cd Lynceus
```

Run formatting and lint checks:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
```

Run the test suite:

```bash
cargo test
```

The CLI includes analysis, comparison, demonstration, PQ demonstration and RPC scanning workflows. Run the available help command to inspect the exact arguments supported by the current build:

```bash
cargo run -- --help
```

The standalone vault has its own manifest and build workflow under:

```text
programs/lynceus_pq_vault/
```

## 9. Development Roadmap

| Milestone | Focus | Objective |
|---|---|---|
| M0 | Core foundations | Stable domain models and policy semantics |
| M1 | Analysis engine | Reachability, invariants and witness paths |
| M2 | Solana integration | Reliable authority extraction across supported account families |
| M3 | PQ custody research | Resolve SBF constraints and demonstrate on-chain verification |
| M4 | Evidence and usability | Reproducible findings, comparisons and developer workflows |
| M5 | Validation | Broader test coverage, independent review and security hardening |

Milestone completion requires evidence against defined acceptance criteria. A research experiment or passing unit test alone does not establish production readiness.

## 10. Contributing

Lynceus is open source, and contributions are welcome.

Areas of interest include:

- Rust systems engineering.
- Solana programs and account analysis.
- Applied cryptography and post-quantum cryptography.
- Formal methods and state-space exploration.
- SBF memory, stack and compute optimization.
- Security testing and reproducible benchmarks.

Good first contributions include:
- Adding tests for authorization-policy edge cases.
- Improving Solana authority extraction.
- Reviewing cryptographic dependency assumptions.
- Improving evidence output and documentation.

Please open an issue before undertaking a substantial architectural change. Include the problem, proposed approach, test plan and any relevant evidence.

## 11. Security and Research Limitations

Lynceus is an evolving research project.

- Findings depend on the completeness and correctness of input data.
- Bounded exploration cannot establish properties outside its configured search bounds.
- Unknown or unsupported account states must not be treated as secure.
- Exposure estimates depend on explicit modelling assumptions.
- The experimental PQ vault is not production-ready.
- No independent audit or formal security certification is claimed.

Do not use Lynceus as the sole basis for securing funds or authorizing production deployments.

Please report security vulnerabilities privately to the maintainers rather than publishing exploitable details in public issues.

## 12. Project

- **Repository:** https://github.com/ABICITYE/Lynceus
- **Language:** Rust
- **Blockchain focus:** Solana
- **Research focus:** Authorization resilience and post-quantum custody

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
