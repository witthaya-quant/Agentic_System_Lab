# Feature Map & Runtime Verification Vocabulary (`Agentic System Lab`)

## Features
- **Core Lifecycle (`ASL-CORE`):** Primary domain workflow launched and verified via `scripts/verify_runtime.sh`.

## Verification Commands
- `bash scripts/verify_runtime.sh` — Runs clean-scratch smoke & invariant verification (`exit 0`).
- `python3 -I -B scripts/enforce_product_quality_gate.py --run-runtime` — Verifies AST, Dune boundaries, Able-to-Fail Statecharts, Latency/RSS baseline & `QUALITY-GATE-RECEIPT/v2`.

## Invariants
- `NO_UNVERIFIED_READY`: System reports `READY` only after domain configuration and state invariants initialize cleanly.
