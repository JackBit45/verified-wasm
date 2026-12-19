# Layer 1 — `Build Def` W3C Extension Socket Proposals (`proposals/`)

VerifiedWasm organizes every runtime socket into a first-class **3-Layer Lifecycle (`1. Build Def -> 2. Build Impl -> 3. Optimise`)** with **20% (`2,000 bps`) cross-layer royalty attribution**:

1. **Layer 1 — `Build Def` (`proposals/`):** Define a new standard W3C WebAssembly extension socket contract (`requires`/`ensures` sound-anchored to root `VerifiedWasmSpec`), an explicit `UNVERIFIED_STUB` fallback descriptor, and an isolated W3C `.wast` differential oracle test case verified against `wasmtime` (`0` divergence).
2. **Layer 2 — `Build Impl` (`crates/verified_wasm_core/`):** Replace the `UNVERIFIED_STUB` fallback with the first zero-axiom Rattle + Dual-Kernel AnTT proof within CI envelopes (`0` hot-path heap allocations, `<= 400` LOC, `<= 32 KiB` binary delta, `< 30s` check). Dissolving `UNVERIFIED_STUB` **automatically promotes** the socket into Layer 3 (`OPEN_OPTIMISE`, `current_rung: 0`).
3. **Layer 3 — `Optimise` (`--mode optimise`):** Perpetual open-ended deterministic Cachegrind `Ir` speed ratchet on every proved socket while keeping the frozen Layer-1 socket contract 100% unchanged, paying **3-tier superlinear jump multipliers** relative to standing record `S` (`min_step_delta = 500,000 Ir`):
   - **`Step (-2% / 200 bps)`**: `<= min(floor(0.98 * S), S - 500,000)` -> **`1.0x`** points
   - **`Leap (-6% / 600 bps)`**: `<= min(floor(0.94 * S), S - 500,000)` -> **`2.0x`** points
   - **`Architectural (-15% / 1,500 bps)`**: `<= min(floor(0.85 * S), S - 500,000)` -> **`4.0x`** points

## Immutability of Existing Sealed Sockets

All 180 Day-0 W3C Core 2.0 + `v128` SIMD sockets have `lifecycle.def.status == "sealed_day0"` and are SHA-256 locked in `bricks/sockets/src/Sockets.antt`.
- A `--mode def` submission **cannot** overwrite, weaken, or shadow any existing sealed socket or modify `spec/`, `bricks/sockets/`, or `verifier/`.
- If an open `UNVERIFIED_STUB` socket contract in `bricks/sockets/src/Sockets.antt` is logically uninhabited or conflicts with official W3C `spectest`, challenge it via `--mode refutation` (`refutations/`) for **100% full brick bounty credit**.

## Submitting a Layer-1 `Build Def` Proposal (`OPEN_DEF` Extension Lane)

Create `proposals/<brick-id>/` (`brick_id` matching `^s[1-4]-ext-[a-z0-9-]+$`) for a post-Core-2.0 standard W3C WebAssembly proposal (`tail-call`, `multi-memory`, `extended-const`, `exception-handling`, `gc`, `relaxed-simd`, `threads`, `memory64`, `wide-arithmetic`, or `custom-page-sizes`):

1. **`proposals/<brick-id>/def.json`** matching `proposals/schema.json`.
2. **`proposals/<brick-id>/<Socket>.antt`** declaring `pub record Stage<N><Name>ExtSocket ... : Type 0 where ...` with zero axioms/holes and connective-sound **Frozen-Spec Anchoring** to `VerifiedWasmSpec` (`spec/src/*.antt`). Vacuous preconditions (`⊥`), tautologies (`⊤`, `x ≡ x`, `(P) ⊎ ¬(P)`), and unanchored local predicates are deterministically rejected.
3. **`proposals/<brick-id>/<probe>.wast`** containing at least one valid W3C WebAssembly `(module ...)` and at least one `(assert_return ...)`, `(assert_trap ...)`, or `(assert_invalid ...)` directive agreeing 100% with `wasmtime`.

## Local Machine Verification

```bash
python3 verifier/verify_submission.py \
  --mode def \
  --def-manifest proposals/<brick-id>/def.json
```

Once merged and sealed, your `author` handle is permanently recorded as `royalty_chain.def_author` on `<brick-id>`, attributing **20% (`2,000 bps`) cross-layer royalties** when Layer-2 `Impl` dissolves the stub and across subsequent Layer-3 `Optimise` speed-ratchet rungs.
