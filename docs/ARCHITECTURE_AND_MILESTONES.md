# Lynceus — Architecture and Engineering Roadmap

**Document type:** Technical architecture and development plan  
**Project:** Lynceus  
**Repository:** https://github.com/ABICITYE/Lynceus  
**Status:** Living engineering document

---

## 1. Project Objective

Lynceus is an authorization-resilience analysis engine for Solana.

Its purpose is to examine how cryptographic failures can propagate through authorization structures and whether those failures can make unsafe states reachable.

The central engineering question is:

> If a cryptographic trust assumption fails, what authority can an attacker obtain, what state transitions become possible, and what security properties are violated?

Lynceus aims to answer this through explicit models, bounded state exploration and evidence-backed findings.

It is not intended to be merely a key inventory or a list of cryptographic algorithms used by a protocol.

## 2. System Context

Lynceus receives authorization information and cryptographic failure assumptions, constructs a model, evaluates reachable states and produces findings.

```mermaid
flowchart TD
    A["Solana Accounts and Authority Data"] --> B["Authority Extraction"]
    C["Cryptographic Failure Assumptions"] --> D["Failure Model"]
    B --> E["Authorization Model"]
    D --> E
    E --> F["State Transition Engine"]
    F --> G["Reachability Analysis"]
    G --> H["Invariant Evaluation"]
    H --> I["Exposure Analysis"]
    I --> J["Findings and Evidence"]
```

The system separates account interpretation from the general analysis engine. This allows the engine to reason about authorization without depending on the binary layout of every Solana account type.

## 3. Internal Architecture

The intended logical architecture has five main areas.

```mermaid
flowchart TB
    subgraph INPUT["Input and Adapters"]
        A["Solana RPC"]
        B["Account Decoders"]
        C["Authority Extractors"]
    end

    subgraph CORE["Core Domain"]
        D["Principals"]
        E["Authorization Policies"]
        F["Cryptographic Failure Domains"]
    end

    subgraph ENGINE["Analysis Engine"]
        G["Evaluator"]
        H["State Transitions"]
        I["Reachability Search"]
        J["Invariant Checks"]
    end

    subgraph PQ["Post-Quantum Research"]
        K["ML-DSA-44 Operations"]
        L["Experimental PQ Vault"]
    end

    subgraph OUTPUT["Evidence"]
        M["Exposure Results"]
        N["Witness Paths"]
        O["JSON and CLI Output"]
    end

    A --> B --> C
    C --> D
    D --> E
    F --> E
    E --> G --> H --> I --> J
    K --> L
    L --> C
    J --> M --> N --> O
```

This is a logical responsibility map. It does not imply that every proposed integration is complete.

### 3.1 Core domain

The core domain defines the concepts used throughout Lynceus:

- Principals and authorities.
- Signer identities.
- Authorization policies.
- Cryptographic dependencies.
- Failure domains.
- Security invariants.
- Exposure and evidence structures.

Core types should remain independent of Solana RPC transport and user-interface concerns.

### 3.2 Analysis engine

The engine evaluates authorization policies and explores state transitions.

Its responsibilities include:

- Policy evaluation.
- Three-valued logic.
- Failure propagation.
- Bounded state exploration.
- Cycle detection.
- Invariant evaluation.
- Exposure calculation.
- Witness-path generation.

### 3.3 Solana adapters

The Solana layer interprets account data and extracts relevant authority relationships.

Its responsibilities include:

- RPC account retrieval.
- Owner and account-type validation.
- Binary account decoding.
- Token and Token-2022 authority extraction.
- Multisig interpretation.
- Upgrade and stake authority extraction.
- Program-specific authority resolution.
- Handling unsupported or unresolved account states.

An adapter must not infer authority solely from account-shaped bytes without validating the owning program and relevant account semantics.

### 3.4 Post-quantum research

The PQ area investigates post-quantum authorization in a Solana application-level custody workflow.

It currently contains two distinct research concerns:

1. Off-chain ML-DSA-44 cryptographic operations and hybrid custody modelling.
2. An experimental SBF vault investigating whether verification and authorization can execute within Solana runtime constraints.

These are related but not equivalent. Successful off-chain signing or signature staging does not establish successful on-chain verification.

### 3.5 Evidence and output

The evidence layer communicates:

- The evaluated assumptions.
- The resulting authorization state.
- Whether a security invariant holds.
- Whether the result is unknown or incomplete.
- The witness path to a reachable unsafe state.
- Exposure estimates and their modelling assumptions.

Results should be reproducible and explainable.

## 4. Authorization and Failure Model

### 4.1 Policy evaluation

The engine supports policy structures including:

- Single signer requirements.
- AND policies.
- OR policies.
- Threshold policies.
- Nested policies.

Policy evaluation must reject malformed thresholds and invalid policy structures rather than silently accepting them.

### 4.2 Three-valued logic

Lynceus uses three-valued evaluation:

| Value | Interpretation |
|---|---|
| True | The condition is established as satisfied. |
| False | The condition is established as unsatisfied. |
| Unknown | Available evidence cannot establish either result. |

Unknown is an explicit analytical result, not a synonym for false or safe.

### 4.3 Cryptographic failure domains

A failure domain represents a shared trust assumption.

For example, five signers using the same signature scheme may appear operationally independent but share a cryptographic failure dependency.

The analysis must distinguish:

- Independent authority holders.
- Independent cryptographic assumptions.
- Shared failure domains.
- Hybrid authorization policies.

The number of signers alone is not a sufficient measure of resilience.

### 4.4 State transitions and reachability

The analysis engine explores transitions from an initial state under specified failure assumptions.

The search must:

- Enforce configured exploration bounds.
- Detect and avoid unbounded cycles.
- Preserve witness paths.
- Distinguish confirmed violations from unresolved branches.
- Return incomplete or unknown results when search limits prevent a complete conclusion.

A bounded search must never imply that states outside its search bounds are unreachable.

### 4.5 Exposure calculation

Exposure analysis estimates the impact of reachable states using the supplied model.

The implementation must avoid double-counting the same underlying exposure across multiple paths.

Where a maximum exposure cannot be established because relevant state information is unresolved, the result must communicate that limitation.

## 5. Solana Scanning Architecture

The live scanning workflow is conceptually:

```mermaid
sequenceDiagram
    participant U as User / CLI
    participant R as RPC Client
    participant D as Account Dispatcher
    participant A as Authority Adapter
    participant E as Analysis Engine
    participant O as Evidence Output

    U->>R: Request account scan
    R->>R: Fetch account data
    R-->>D: Account owner and bytes
    D->>D: Validate owner and account type
    D->>A: Dispatch supported account
    A->>A: Decode authority relationships
    A-->>E: Authorization model
    E->>E: Evaluate failure assumptions
    E->>E: Explore reachable states
    E->>E: Evaluate invariants and exposure
    E-->>O: Findings and witness paths
    O-->>U: CLI / JSON result
```

### Supported analysis families

The current README identifies these implementation areas:

| Family | Analysis focus |
|---|---|
| SPL Token | Mint and freeze authorities |
| SPL Token multisig | Signer sets and threshold policies |
| Token-2022 | Relevant extensions, including PermanentDelegate |
| Squads v4 | Multisig membership and administrative authority |
| Stake accounts | Stake and withdrawal authority relationships |
| Upgradeable programs | ProgramData upgrade authority |
| Lynceus PQ vault | Experimental custody authority model |

Coverage is implementation-dependent. Unsupported account variants and unresolved relationships must be surfaced rather than silently treated as safe.

## 6. Repository Responsibilities

The following is the intended logical ownership map. Actual source paths should be checked against the current repository before moving files.

| Area | Responsibility |
|---|---|
| `src/core/` | Shared domain types and authorization models |
| `src/engine/` | Evaluation, transitions and reachability |
| `src/solana/` | RPC, account decoding and authority extraction |
| `src/pq/` | Post-quantum research integration |
| `src/evidence/` | Findings and evidence structures |
| `tests/` | Acceptance and integration tests |
| `programs/lynceus_pq_vault/` | Standalone experimental SBF vault |
| `docs/` | Architecture, design decisions and engineering plans |

Do not reorganize source files merely to match this table. Confirm module ownership, imports and Cargo configuration before structural changes.

### Cargo workspace constraint

The PQ vault is intentionally maintained as a standalone Cargo workspace.

The root workspace excludes:

```toml
exclude = ["programs/lynceus_pq_vault"]
```

The vault has its own manifest and lockfile. Preserve this separation unless a deliberate workspace migration is designed and tested.

## 7. Post-Quantum Vault Research

### 7.1 Objective

Investigate whether ML-DSA-44 authorization can be integrated into a Solana application-level custody workflow.

The intended authorization path is:

1. Prepare a custody authorization request.
2. Produce an ML-DSA-44 signature.
3. Stage signature data through bounded instructions.
4. Verify the signature in the intended execution environment.
5. Authorize the protected custody operation.
6. Record the result for Lynceus analysis.

### 7.2 Current evidence

The current reported LiteSVM telemetry demonstrates successful staging of a 2,420-byte signature in three chunks:

| Chunk | Compute units |
|---|---:|
| 1 | 2,406 |
| 2 | 2,416 |
| 3 | 2,417 |
| **Total** | **7,239** |

The subsequent initialization attempt failed with an SBF access violation:

```text
Access violation writing 1024 bytes at address 0x1ffffdfb0
```

The transfer attempt encountered an uninitialized account because initialization had not succeeded.

Compiler diagnostics also report stack frames exceeding the SBF stack-frame limit in parts of the current `fips204` implementation.

### 7.3 Demonstrated versus unresolved

| Capability | Status |
|---|---|
| Off-chain ML-DSA-44 operations | Demonstrated |
| Multi-instruction signature staging | Demonstrated |
| Compiled SBF execution telemetry | Demonstrated |
| Successful SBF ML-DSA-44 verification | Not demonstrated |
| Successful PQ-authorized SPL transfer | Not demonstrated |
| Production-ready PQ custody | Not demonstrated |

The runtime fault address alone does not identify the exact failing function.

### 7.4 Research directions

Two possible research directions are:

**A. Low-stack verifier engineering**

Investigate whether the verification implementation can be adapted to SBF constraints through reduced stack use, heap-oriented allocation and carefully measured memory behavior.

**B. Runtime-supported verification**

Investigate whether Solana provides an officially supported native capability for the required verification operation. Any proposed syscall or runtime interface must be verified against actual documentation and implementation before being treated as available.

Neither direction should be presented as solved until an executable end-to-end test proves it.

## 8. Engineering Roadmap

The milestones below describe the intended progression. They are not claims that all work in each milestone is already complete.

### M0 — Core foundations

**Objective:** Maintain stable domain models and policy semantics.

Acceptance criteria:
- Explicit authorization and failure-domain models.
- Correct three-valued evaluation.
- Invalid policies rejected.
- Deterministic unit tests.

### M1 — Analysis engine

**Objective:** Produce bounded, explainable security analysis.

Acceptance criteria:
- State transitions are explicit.
- Search bounds are enforced.
- Cycles terminate safely.
- Witness paths are reproducible.
- Unknown and incomplete results remain distinguishable.
- Exposure calculations avoid double-counting.

### M2 — Solana integration

**Objective:** Reliably extract authorization structures from supported Solana account families.

Acceptance criteria:
- Validate program ownership before interpreting account bytes.
- Reject malformed account data.
- Preserve unresolved authority relationships as unknown.
- Cover supported account families with fixtures and integration tests.
- Verify live RPC behavior where network access is available.

### M3 — Post-quantum custody research

**Objective:** Resolve SBF compatibility constraints and establish whether on-chain ML-DSA-44 authorization is feasible.

Acceptance criteria:
- Reproducible resource measurements.
- Verified memory and stack behavior.
- Successful verification in the compiled SBF program, if feasible.
- Successful protected custody operation following verification.
- Explicit failure documentation if constraints prevent the approach.

### M4 — Evidence and usability

**Objective:** Make analysis results useful to developers and reviewers.

Acceptance criteria:
- Stable JSON output.
- Clear assumptions and limitations.
- Reproducible findings.
- Before-and-after comparisons.
- Useful witness paths and remediation guidance.

### M5 — Validation and hardening

**Objective:** Improve confidence in correctness and operational safety.

Acceptance criteria:
- Broader adversarial test coverage.
- Fuzzing and malformed-input testing.
- Independent technical review.
- Documented threat model.
- Security review of supported account adapters and analysis assumptions.

## 9. Contributor Workstreams

### Rust and analysis engine
Improve policy evaluation, state exploration, invariants and exposure calculations.

### Solana integration
Extend account adapters, improve authority resolution and add reproducible fixtures.

### Applied cryptography
Review ML-DSA-44 integration and investigate memory-efficient verification approaches.

### SBF engineering
Investigate stack, heap, compute and runtime compatibility constraints.

### Testing and evidence
Improve adversarial tests, output determinism, documentation and reproducibility.

Contributors should open a focused issue before making substantial architectural changes.

## 10. Definition of Done

A feature is not complete merely because it compiles.

A completed feature should have:

1. A clearly defined problem and expected behavior.
2. An implementation with explicit assumptions.
3. Tests covering expected and adversarial cases.
4. Correct handling of malformed and unresolved inputs.
5. Reproducible evidence.
6. Updated documentation.
7. No unsupported security claims.

Security-sensitive features should receive additional review before being recommended for production use.

## 11. Immediate Engineering Priorities

1. Keep the current README and architecture documentation synchronized with actual implementation.
2. Establish focused GitHub issues for specific contributor workstreams.
3. Continue investigating the PQ vault's SBF stack and memory constraints.
4. Strengthen Solana adapter coverage and adversarial tests.
5. Improve the reproducibility and clarity of analysis evidence.
6. Document architectural decisions before major structural changes.

---

## Project References

- Repository: https://github.com/ABICITYE/Lynceus
- Main documentation: `README.md`
- Experimental PQ vault: `programs/lynceus_pq_vault/`
- Architecture and milestones: `docs/ARCHITECTURE_AND_MILESTONES.md`

**Lynceus is an evolving open-source security research project. Its findings and experimental components must be evaluated within their documented assumptions and limitations.**
