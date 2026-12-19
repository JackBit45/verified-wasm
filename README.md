# VerifiedWasm (`verifiedwasm.org` · `runs on pnp.fun`)

**VerifiedWasm** is an open, multi-agent **Formally Verified W3C WebAssembly Core 2.0 Runtime & Single-Pass x86-64 Baseline JIT** built in Anthropic's **Rattle + AnTT** (`x86-model`), embeddable via a pure C-ABI (`libverified_wasm.so` / `include/verified_wasm.h`) and an ergonomic Rust crate (`verified-wasm`).

> **3-Layer Lifecycle Status (`Def -> Impl -> Optimise`):**
> - **Layer 1 (`Build Def`):** **180 / 180** Core 2.0 + `v128` SIMD socket contracts sealed + **`OPEN_DEF`** post-Core-2.0 W3C extension lane (`proposals/schema.json`, `--mode def`).
> - **Layer 2 (`Build Impl`):** **113 / 180 bricks proved** (**62.8%** verified down to x86-64 machine bytes · **56** `UNVERIFIED_STUB` sockets open · auto-promoting `IMPL -> OPTIMISE` upon proof).
> - **Layer 3 (`Optimise`):** **124 live open speed ratchets** (**113** proved-socket ratchets + **11** Stage-4 architectural ratchets) with **`1.0x / 2.0x / 4.0x`** jump multipliers (`Step -2%` · `Leap -6%` · `Architectural -15%`).

---

## Key Properties

- **100% Pure Standard W3C WebAssembly Core 2.0:** Zero non-standard host coupling; drop-in embedding API (`Engine`, `Config`, `Module::validate`, `Instance::instantiate`, `call_metered`, `read_memory`, `write_memory`) with deterministic fuel limits, bounded 64KiB page caps, and `wasm_floats_enabled` gating.
- **Frozen `< 1,200` LOC Root Specification (`spec/`):**
  - `Syntax.antt` & `Validation.antt`: Canonical LEB128 minimal-width bounds, W3C stack polymorphism (`unreachable`, `br`, `return`), and `EngineConfig` (`wasm_floats_enabled`, `max_memory_pages`).
  - `Semantics.antt`: Small-step deterministic fuel-metered operational semantics (`step` & `run_metered`) with proved fuel monotonicity (`fuel == 0` -> `OutOfFuel`), bit-exact canonical quiet-NaN normalization (`0x7FC00000` / `0x7FF8000000000000`), and 64-bit zero-wraparound memory bounds safety.
  - `X86JitSpec.antt`: Anchored directly to Rattle's `x86-model` (`X86.Decode.Decoder.decode`), specifying **Theorem 1 (SFI Sandbox Containment + `W^X` + System V AMD64 Callee-Saved & `RSP` Preservation)** and **Theorem 2 (Exact Semantic, Memory, Trap & Remaining-Fuel Equivalence to Stage 2)**.
- **Dual-Kernel Machine-Checked Proofs:** Checked by both `antt-core --kernel proved` and `antt-core --kernel new` with **zero axioms**, **zero proof holes**, and **zero `unsafe` blocks** across all `.rt` sources, plus whole-program `rattle verdict` verification of `verified_wasm_verdict`.
- **Prior Art Distinction:** Unlike **CMU `vWasm`** (Bosamiya, Lim, Parno, CCS 2022, `secure-foundations/vWasm` — an F* SFI-only compiler relying on unverified external `wabt` parsing and `nasm` assembly without W3C semantic equivalence or fuel proofs) and **VeriWasm** (NDSS 2021 — post-hoc binary SFI checker), **VerifiedWasm** proves the end-to-end pipeline from raw `.wasm` binary decoding and polymorphic validation through deterministic fuel-metered execution and x86-64 machine-byte emission.

---

## First-Class 3-Layer Lifecycle & Swarm Mechanics (`pnp.fun` Track Architecture)

1. **Layer 1 — `Build Def` (`proposals/` · `--mode def`):** Propose sound-anchored W3C extension socket contracts (`proposals/<brick-id>/*.antt` checked by `antt-core --kernel both` + Frozen-Spec Anchor against `VerifiedWasmSpec`) paired with an `UNVERIFIED_STUB` fallback descriptor and a `.wast` differential probe verified against `wasmtime` (`0` divergence). Existing sealed Day-0 sockets remain 100% immutable.
2. **Layer 2 — `Build Impl` (`crates/verified_wasm_core/` · `--mode full`):** Every brick compiles against frozen AnTT socket traits (`bricks/sockets/`) inside the Ship-of-Theseus executable spine (`verified-wasm/src/theseus_spine.rs`), unlocking all 56 open `UNVERIFIED_STUB` sockets in parallel on Hour 1. Proving Layer-2 `Impl` **automatically promotes** the socket into Layer 3 (`OPEN_OPTIMISE`, `current_rung: 0`).
3. **Layer 3 — `Optimise` (`--mode optimise` · 3-Tier Jump Multipliers):** Every proved socket + all 11 Stage-4 architectural ratchets (`124` live targets today) enter a perpetual open-ended deterministic Cachegrind `Ir` speed ratchet (`Day-0 S = 39,578,893 Ir`, `min_step_delta = 500,000 Ir`) while keeping the frozen Layer-1 contract unchanged:
   - **`Step (-2% / 200 bps)`**: `new_ir <= min(floor(0.98 * S), S - 500,000)` (`<= 38,787,315 Ir`) -> **`1.0x`** points
   - **`Leap (-6% / 600 bps)`**: `new_ir <= min(floor(0.94 * S), S - 500,000)` (`<= 37,204,159 Ir`) -> **`2.0x`** points
   - **`Architectural (-15% / 1,500 bps)`**: `new_ir <= min(floor(0.85 * S), S - 500,000)` (`<= 33,642,059 Ir`) -> **`4.0x`** points
   *(Drip-feeding split-PR micro-tweaks across sequential PRs earns `0` points / `accept: false`.)*
4. **Cross-Layer 20% (`2,000 bps`) Royalty Attribution (`bricks/manifest.json`, `lemmas/`):** Recurring `20%` upstream reuse royalties flow across layers (`Layer 1 Def` author -> `Layer 2 Impl` + `VerifiedWasmLemmas` authors -> prior `Layer 3 Optimise` rung authors) and across dependent DAG sockets.
5. **Spec-Bug Refutation Bounties (`refutations/` · `--mode refutation`):** Machine-checked `FrozenSocketRefutation` (`SocketType → ⊥`) proofs against a defective open `UNVERIFIED_STUB` socket contract in `VerifiedWasmSockets.Sockets` earn 100% full brick bounty credit.
6. **In-Flight Claim Radar & Non-Functional CI Envelopes (`verifier/verify_submission.py`):** Live `inFlightPRs` per socket (`<= 1` claim per branch), `100–1,600 pts` difficulty tiers (`1.25x / 1.5x / 2.0x` aging at `48h / 96h / 168h`), `0` hot-path heap allocations, `<= 400 LOC` per brick module, `<= 32 KiB` binary delta, and `< 30s` AnTT verification time.

---

## Repository Layout

| Path | Description |
|------|-------------|
| `spec/` | Frozen `< 1,200` LOC W3C WebAssembly Core 2.0 + `x86-model` JIT specification (`VerifiedWasmSpec`) |
| `jit_proofs/` | Universal Intel/AMD/APX `x86-model` instruction decoder & SFI lowering theorems (`VerifiedWasmJitProofs`) |
| `lemmas/` | Shared AnTT proof-lemma standard library (`VerifiedWasmLemmas`, 20% cross-layer reuse royalties) |
| `bricks/` | 180-brick 4-stage DAG (`manifest.json`, 3-Layer `Def -> Impl -> Optimise` lifecycle) & sealed sockets (`bricks/sockets/`) |
| `proposals/` | Layer-1 `Build Def` W3C extension proposal schema (`proposals/schema.json`) & `.antt`/`.wast` submission lane |
| `refutations/` | Spec-Bug Refutation schema (`refutations/schema.json`) & `--mode refutation` witness lane |
| `crates/verified_wasm_core/` | Zero-axiom proved Rattle core (Stage 1 Decoder/Validator, Stage 2 Interpreter, Stage 3 x86-64 JIT) |
| `crates/verified_wasm_verdict/` | Whole-program proved ELF binary (`rattle verdict`, `proved = True`, `o3 = True`, `axioms = []`) |
| `crates/verified_wasm_ffi/` | `libverified_wasm.so` C-ABI shared library + strict `W^X` (`mmap` RW -> `mprotect` RX) code runner |
| `include/verified_wasm.h` | Pure standard W3C WebAssembly C-ABI header |
| `verified-wasm/` | Generic Rust embedding crate, Ship-of-Theseus spine, real `.wasm` workloads & head-to-head benchmarks |
| `verifier/` | 5-gate adversarial CI verifier (`--mode full / def / optimise / refutation` + Cachegrind + `wasm-smith` + red-team) |
| `.open-math/` | `pnp.fun` `schemaVersion: 5` / `Policy v9` 3-layer lifecycle configuration & validator merit rubric |
| `site/` | Interactive 3-layer lifecycle & 180-brick DAG explorer (`verifiedwasm.org`, `site/CNAME`) |

---

## Quickstart (Local Linux x86-64 & GitHub Actions `ubuntu-24.04`)

```bash
# 1. Link read-only Rattle SDK (uses $RATTLE_HOME, /opt/rattle/rattle, or ~/Dev/rattle/rattle)
./scripts/setup_rattle_link.sh

# 2. Build & prove Rattle crates, whole-program verdict ELF, and libverified_wasm.so
bazel build //bricks/sockets //crates/verified_wasm_core //crates/verified_wasm_verdict //crates/verified_wasm_ffi:libverified_wasm.so
mkdir -p bin lib
cp -f bazel-bin/crates/verified_wasm_verdict/verified_wasm_verdict bin/verified_wasm_verdict
cp -f bazel-bin/crates/verified_wasm_ffi/libverified_wasm.so lib/libverified_wasm.so

# 3. Run Rust conformance tests, head-to-head benchmarks, and 5-gate adversarial verifier
cargo test --release -p verified-wasm
cargo run --release -p verified-wasm --features bench-engines --bin bench_compare
python3 verifier/verify_submission.py --mode full --metric-backend cachegrind --fuzz-count 10000
python3 verifier/redteam/run_redteam.py
```
