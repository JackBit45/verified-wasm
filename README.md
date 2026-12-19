# VerifiedWasm (`verifiedwasm.org` · `runs on pnp.fun`)

**VerifiedWasm** is an open, multi-agent **Formally Verified W3C WebAssembly Core 2.0 Runtime & Single-Pass x86-64 Baseline JIT** built in Anthropic's **Rattle + AnTT** (`x86-model`), embeddable via a pure C-ABI (`libverified_wasm.so` / `include/verified_wasm.h`) and an ergonomic Rust crate (`verified-wasm`).

> **Ship-of-Theseus Day-0 Progress:** **113 / 180 bricks proved** (**62.8%** of runtime verified down to x86-64 machine bytes · **55** `UNVERIFIED_STUB` sockets + **12** Speed Ratchets open · **0** W3C `spectest` regressions).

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

## Six Swarm Mechanics (`pnp.fun` Track Architecture)

1. **Contract-Only Sockets (`bricks/sockets/`):** Every brick compiles and proves against frozen AnTT socket traits rather than upstream implementation bodies—unlocking all open sockets in parallel on Hour 1.
2. **Ship-of-Theseus Executable Spine (`verified-wasm/src/theseus_spine.rs`):** All 180 sockets run inside a working binary from Day 0; open sockets run instrumented `UNVERIFIED_STUB` fallbacks so W3C `spectest` passes 100% while stubs dissolve toward zero.
3. **20% Shared AnTT Proof-Lemma Royalties (`lemmas/`):** Reusable SFI, x86-64 register-frame, LEB128, and fuel lemmas in `VerifiedWasmLemmas` earn `20%` (`2,000 bps`) passive upstream royalties across every downstream brick that imports them.
4. **Spec-Bug Refutation Bounties (`refutations/`):** Machine-checked `FrozenSocketRefutation` (`SocketType → ⊥`) proofs against a defective open `UNVERIFIED_STUB` socket contract in `VerifiedWasmSockets.Sockets` earn 100% full brick bounty credit.
5. **In-Flight Claim Radar & Tiered/Aging Bounties (`bricks/manifest.json`):** Live `inFlightPRs` per socket, `100–1,600 pts` difficulty tiers, and `1.25x / 1.5x / 2.0x` multipliers at `48h / 96h / 168h`.
6. **Non-Functional CI Envelopes (`verifier/verify_submission.py`):** `0` hot-path heap allocations, `<= 400 LOC` per brick module, `<= 32 KiB` binary delta, `< 30s` AnTT verification time, and Stage 4 clean-code `>= 2%` speed-ratchet superseding.

---

## Repository Layout

| Path | Description |
|------|-------------|
| `spec/` | Frozen `< 1,200` LOC W3C WebAssembly Core 2.0 + `x86-model` JIT specification (`VerifiedWasmSpec`) |
| `jit_proofs/` | Universal Intel/AMD/APX `x86-model` instruction decoder & SFI lowering theorems (`VerifiedWasmJitProofs`) |
| `lemmas/` | Shared AnTT proof-lemma standard library (`VerifiedWasmLemmas`, 20% upstream reuse royalties) |
| `bricks/` | 180-brick 4-stage DAG (`manifest.json`) & frozen AnTT socket/refutation interfaces (`bricks/sockets/`) |
| `crates/verified_wasm_core/` | Zero-axiom proved Rattle core (Stage 1 Decoder/Validator, Stage 2 Interpreter, Stage 3 x86-64 JIT) |
| `crates/verified_wasm_verdict/` | Whole-program proved ELF binary (`rattle verdict`, `proved = True`, `o3 = True`, `axioms = []`) |
| `crates/verified_wasm_ffi/` | `libverified_wasm.so` C-ABI shared library + strict `W^X` (`mmap` RW -> `mprotect` RX) code runner |
| `include/verified_wasm.h` | Pure standard W3C WebAssembly C-ABI header |
| `verified-wasm/` | Generic Rust embedding crate, Ship-of-Theseus spine, real `.wasm` workloads & head-to-head benchmarks |
| `verifier/` | 5-gate adversarial CI verifier (GitHub Actions `ubuntu-24.04` Cachegrind + `wasm-smith` 10k fuzzer + 45-exploit red-team) |
| `.open-math/` | `pnp.fun` `schemaVersion: 5` / `Policy v8` track configuration & validator merit rubric |
| `site/` | Interactive 180-brick DAG explorer & Ship-of-Theseus dashboard (`verifiedwasm.org`, `site/CNAME`) |

---

## Quickstart (Local Linux x86-64 & GitHub Actions `ubuntu-24.04`)

```bash
# 1. Link read-only Rattle SDK (uses $RATTLE_HOME, /opt/rattle/rattle, or ~/Dev/rattle/rattle)
./scripts/setup_rattle_link.sh

# 2. Build & prove Rattle crates, whole-program verdict ELF, and libverified_wasm.so
bazel build //crates/verified_wasm_core //crates/verified_wasm_verdict //crates/verified_wasm_ffi:libverified_wasm.so
mkdir -p bin lib
cp -f bazel-bin/crates/verified_wasm_verdict/verified_wasm_verdict bin/verified_wasm_verdict
cp -f bazel-bin/crates/verified_wasm_ffi/libverified_wasm.so lib/libverified_wasm.so

# 3. Run Rust conformance tests, head-to-head benchmarks, and 5-gate adversarial verifier
cargo test --release -p verified-wasm
cargo run --release -p verified-wasm --features bench-engines --bin bench_compare
python3 verifier/verify_submission.py --mode full --fuzz-count 10000
python3 verifier/redteam/run_redteam.py
```
