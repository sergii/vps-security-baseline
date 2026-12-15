# Architecture decision records

Architecture: [v3](../ARCHITECTURE.md). Date: 2026-12-14.

These MADR-style records specify the implementation contracts for the accepted architecture. Their status is **Proposed (for maintainer review)**; no implementation or PoC result is claimed.

| ADR | Decision |
|---|---|
| [001](0001-compliance-engine-and-runtime.md) | Compliance engine and runtime |
| [002](0002-evidence-envelope-and-provenance.md) | Evidence envelope and provenance |
| [003](0003-outcome-semantics-and-exit-codes.md) | Outcome semantics and exit codes |
| [004](0004-execution-and-privilege-model.md) | Execution and privilege model |
| [005](0005-laboratory-lifecycle.md) | Laboratory lifecycle |
| [006](0006-public-cli-and-product-interface.md) | Public CLI and product interface (proposed) |

Keep architecture v3 frozen. Record a material change in a superseding ADR with the concrete finding, alternatives, rationale and consequences. Runtime-specific assumptions remain subject to Phase A. Phase B must pass before Phase C. Deferred providers and tools remain backlog only.

Testing design: [Security acceptance laboratory](../TESTING.md). Phase A implementation: [Phase A acceptance](../PHASE-A.md).
