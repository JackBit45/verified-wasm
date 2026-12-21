# Layer 1 — `Build Def` W3C Extension Socket Proposals (`proposals/`)

VerifiedWasm organizes every runtime socket into a first-class **3-Layer Lifecycle (`1. Build Def -> 2. Build Impl -> 3. Optimise`)** with **20% (`2,000 bps`) cross-layer royalty attribution**:

1. **Layer 1 — `Build Def` (`proposals/`):** Define a new standard W3C WebAssembly extension socket contract (`requires`/`ensures` sound-anchored to root `VerifiedWasmSpec`) with a machine-checked **Constructive Inhabitability Witness** (`pub socket_witness : <SocketRecord>`), an explicit `UNVERIFIED_STUB` fallback descriptor (`base_points <= 600`), and an isolated post-Core-2.0 W3C `.wast` differential oracle probe verified against both a strict Core-2.0 `wasmtime` engine (which must reject at least one post-Core-2.0 module) and a single-feature `wasmtime` engine (`0` divergence).
2. **Layer 2 — `Build Impl` (`crates/verified_wasm_core/`):** Replace the `UNVERIFIED_STUB` fallback with the first zero-axiom Rattle + Dual-Kernel AnTT proof within CI envelopes (`0` hot-path heap allocations, `<= 400` LOC per new module, `<= 32 KiB` binary delta, `< 30s` check). Dissolving `UNVERIFIED_STUB` **automatically promotes** the socket into Layer 3 (`OPEN_OPTIMISE`, `current_rung: 0`) and requires both `ProvedCore` (`strict_eng`) and `ShipOfTheseus` to pass the proposal `.wast` oracle.
3. **Layer 3 — `Optimise` (`--mode optimise`):** Perpetual open-ended deterministic 9-workload `(K=5 - K=1) // 4` Valgrind Cachegrind 13-counter virtual-cycle `(mean_9 + worst_9) // 2` speed ratchet (`cg_universal_score`, Day-0 standing record `S = 34,514`, `min_step_delta = 250`) on every proved socket while keeping the frozen Layer-1 socket contract 100% unchanged, paying **3-tier superlinear jump multipliers** relative to standing record `S`:
   - **`Step (-2% / 200 bps)`**: `<= min(floor(0.98 * S), S - 250)` (`<= 33,823` on Day 0) -> **`1.0x`** points
   - **`Leap (-6% / 600 bps)`**: `<= min(floor(0.94 * S), S - 250)` (`<= 32,443` on Day 0) -> **`2.0x`** points
   - **`Architectural (-15% / 1,500 bps)`**: `<= min(floor(0.85 * S), S - 250)` (`<= 29,336` on Day 0) -> **`4.0x`** points

## Immutability of Existing Sealed Sockets

All 180 Day-0 subset & stub sockets (`4 / 180` functionally proved, `164` open `UNVERIFIED_STUB`, `12` Stage-4 speed ratchets) have `lifecycle.def.status == "sealed_day0"` and are SHA-256 locked in `bricks/sockets/src/Sockets.antt`.
- A `--mode def` submission **cannot** overwrite, weaken, or shadow any existing sealed socket, modify `lemmas/`, `.rt` files, `spec/`, `bricks/sockets/`, or `verifier/`, or add more than 1 new extension brick per PR.
- If an open `UNVERIFIED_STUB` Day-0 socket contract in `bricks/sockets/src/Sockets.antt` is logically uninhabited or conflicts with official W3C `spectest`, challenge it via `--mode refutation` (`refutations/`) for **100% full brick bounty credit**.

## Submitting a Layer-1 `Build Def` Proposal (`OPEN_DEF` Extension Lane)

Create `proposals/<brick-id>/` (`brick_id` matching `^s[1-4]-ext-[a-z0-9-]+$`) for one of the 7 verified Cranelift W3C WebAssembly proposals (`tail-call`, `multi-memory`, `extended-const`, `relaxed-simd`, `memory64`, `wide-arithmetic`, or `custom-page-sizes`):

1. **`proposals/<brick-id>/def.json`** matching `proposals/schema.json` (`base_points <= 600`, globally unique `.rt` function name in `rattle_signature`). If registering `<brick-id>` in `bricks/manifest.json`, set `status: "open_stub"`, `lifecycle.impl.status: "OPEN_IMPL"`, `lifecycle.optimise.status: "LOCKED_UNTIL_IMPL"`, `current_rung: 0`, `rung_history: []`, and `refutation_bounty_eligible: false`.
2. **`proposals/<brick-id>/<Socket>.antt`** declaring:
   - `pub record Stage<N><Name>ExtSocket ... : Type 0 where ...` with zero axioms/holes, zero inline `mod`/`mutual` blocks, and connective-sound **Frozen-Spec Anchoring** to `VerifiedWasmSpec` (`spec/src/*.antt`) where every universally quantified operation parameter appears on the `VerifiedWasmSpec`-anchored side of `≡`, `op` never appears on both sides of `≡`, all `×` conjuncts are soundly anchored, and every implication premise is `VerifiedWasmSpec`-anchored and `op`-free.
   - **Constructive Inhabitability Witness:** `pub socket_witness : Stage<N><Name>ExtSocket` (or `pub socket_witness : <tele> → Stage<N><Name>ExtSocket <args>` for parameterized socket telescopes), machine-checked by `VerifyDefPin.antt` in `antt-core --kernel both` (proving in both independent AnTT kernels that the socket contract is constructively inhabited) alongside a Dual-Kernel Anti-`refl` non-triviality probe.
3. **`proposals/<brick-id>/<probe>.wast`** containing at least one post-Core-2.0 W3C WebAssembly `(module ...)` that is **rejected** by strict W3C Core 2.0 `wasmtime` and **accepted** when enabling *only* the target `w3c_proposal` in `def.json`, plus executable/validation assertions agreeing 100% with single-feature `wasmtime`.

## Local Machine Verification

```bash
python3 verifier/verify_submission.py \
  --mode def \
  --def-manifest proposals/<brick-id>/def.json
```

Once merged and sealed, your `author` handle is permanently recorded as `royalty_chain.def_author` on `<brick-id>`, attributing **20% (`2,000 bps`) cross-layer royalties** when Layer-2 `Impl` dissolves the stub and across subsequent Layer-3 `Optimise` speed-ratchet rungs.
