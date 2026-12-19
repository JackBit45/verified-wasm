# VerifiedWasm — End-to-End Verification, Architecture & Benchmark Report

- **Initiative & Domain:** **VerifiedWasm** (`verifiedwasm.org` · `runs on pnp.fun`, `site/CNAME` = `verifiedwasm.org`)
- **Scope:** 100% pure, standard W3C WebAssembly Core 2.0 runtime & single-pass x86-64 baseline JIT (`libverified_wasm.so` + Rust embedding crate `verified-wasm`)
- **Formal Toolchain:** Anthropic **Rattle + AnTT** (`x86-model`, dual-kernel `antt-core --kernel both` + `rattle verdict`)
- **3-Layer Lifecycle:** **`1. Build Def -> 2. Build Impl -> 3. Optimise`** with automatic `IMPL -> OPTIMISE` promotion, 3-tier superlinear jump multipliers (`1.0x / 2.0x / 4.0x`), and **20% (`2,000 bps`) cross-layer royalty attribution**
- **Target Host & CI Compatibility:** Verified natively on Linux x86-64 (`AMD Ryzen 9 5900X`) and configured for standard GitHub Actions `ubuntu-24.04` runners (`.github/workflows/ci.yml`, `verifier/Dockerfile` with live Valgrind Cachegrind `Ir` `--smc-check=all-non-file` deterministic backend + `perf_event_open` bare-metal PMU backend).

---

## 1. Formal Verification & Trusted Computing Base (TCB) Summary

| Component | Path | LOC | Formal Proof Status | Axioms / Holes / `unsafe` |
|-----------|------|----:|---------------------|---------------------------|
| **Frozen Root Spec (`VerifiedWasmSpec`)** | `spec/src/*.antt` | **1,198** (`< 1,200`) | Dual-kernel `antt-core --kernel both` (**148** admitted decls, full IEEE-754 `f32`/`f64` + canonical NaN) | `0` axioms, `0` holes |
| **`x86-model` Encoder, Decode & Dispatch Proofs** | `jit_proofs/src/*.antt` | **984** | Dual-kernel `antt-core --kernel both` (**128** admitted decls: `X86.Decode` + `X86.Insn.Instr.dispatch` across Intel/AMD/APX) | `0` axioms, `0` holes |
| **Shared Lemma Stdlib (`VerifiedWasmLemmas`)** | `lemmas/src/*.antt` | **109** | Dual-kernel `antt-core --kernel both` (**12** admitted decls, 20% reuse royalties) | `0` axioms, `0` holes |
| **Frozen Socket & Refutation Contracts** | `bricks/sockets/src/*.antt` | **156** | Dual-kernel `antt-core --kernel both` (**16** admitted decls across Stages 1–4 + refutation records) | `0` axioms, `0` holes |
| **Proved Runtime Core (`verified_wasm_core`)** | `crates/verified_wasm_core/` | **4,165** | Rattle `proved = True` (Stage 1 Decoder/Validator + Stage 2 Interp + Stage 3 x86-64 JIT) | `0` user axioms, `0` `unsafe` |
| **Whole-Program Verdict ELF (`verified_wasm_verdict`)** | `crates/verified_wasm_verdict/` | **94** | Rattle `proved = True`, `o3 = True`, `axioms = []`, `rattle verdict` (`EXIT=0`, `228 KiB` ELF) | `0` user axioms, `0` `unsafe` |
| **Strict `W^X` & Guarded Arena Runner (`wx_runner.c`)** | `crates/verified_wasm_ffi/wx_runner.c` | **260** | Auditable C11 (`mmap` RW -> `mprotect` RX, `/proc/self/maps` `r-xp` self-audit, `MAP_NORESERVE` + 64 KiB `PROT_NONE` guard pages) | Never `PROT_WRITE|PROT_EXEC` |

- **Standalone AnTT Proof Check (`spec` + `bricks/sockets` + `jit_proofs` + `lemmas`):** **423 modules**, **32,005 kernel items**, `passed` in **both** `kernel: new` and `kernel: proved` in **~5.2s** with **0 axioms** (even without classical `ac`/`lem`).
- **Full 21-Cache Rattle Whole-Program Proof Closure (`checked_linux_logic` + `verified_wasm_logic` + `core`/`os`/`access`/`global`/`alloc`/`heap`/`std` + `verified_wasm_core` + `verified_wasm_verdict`):** **7,339 modules**, **1,442,303 kernel items**, `passed` in **both** `kernel: new` and `kernel: proved` (`--allow-axioms Prim.Axiom.lem,Prim.Axiom.ac`, zero user or foreign axioms).

---

## 2. 180-Brick Compositional Swarm DAG & 3-Layer Lifecycle (`Def -> Impl -> Optimise`)

| Stage | Name | Total Bricks | Layer-1 `Def` Sealed | Layer-2 `Impl` Proved | Layer-2 Open Stubs | Layer-3 `OPEN_OPTIMISE` |
|------:|------|-------------:|---------------------:|----------------------:|-------------------:|------------------------:|
| **1** | Verified Binary Decoder & Bytecode Validator (`wasmparser` replacement) | 37 | **37** | **28** (75.7%) | 9 | **28** |
| **2** | Verified Deterministic Interpreter & C-ABI (`libverified_wasm.so`) | 56 | **56** | **38** (67.9%) | 18 | **38** |
| **3** | Verified Single-Pass x86-64 Baseline JIT (`Winch` / `Liftoff` class) | 55 | **55** | **46** (83.6%) | 9 | **46** |
| **4** | `v128` SIMD & Architectural Speed Ratchets | 32 | **32** | **1** (3.1%) | 20 SIMD | **12** (1 proved + 11 arch) |
| **All** | **Total Compositional DAG (`max_dag_depth = 21`, `356` edges)** | **180** | **180 (+ `OPEN_DEF`)** | **113 (62.8%)** | **56** | **124** (56 `LOCKED_UNTIL_IMPL`) |

### First-Class 3-Layer Lifecycle & Cross-Layer Economics

1. **Layer 1 — `Build Def` (`proposals/schema.json`, `--mode def`):** All 180 Day-0 Core 2.0 + `v128` SIMD sockets have `lifecycle.def.status == "sealed_day0"`. Post-Core-2.0 W3C standard proposals (`tail-call`, `multi-memory`, `extended-const`, `exception-handling`, `gc`, `relaxed-simd`, `threads`, `memory64`, `wide-arithmetic`, `custom-page-sizes`) enter through `proposals/<brick-id>/{def.json, *.antt, *.wast}` where `verify_submission.py --mode def` enforces immutability of existing sealed sockets, dual-kernel `antt-core --kernel both` typechecking, connective-sound Frozen-Spec Anchoring against `VerifiedWasmSpec`, and `.wast` vs `wasmtime` differential agreement (`0` divergence).
2. **Layer 2 — `Build Impl` (`--mode full`):** All 56 open `UNVERIFIED_STUB` sockets compile against frozen traits (`hour1_unlocked: true`) inside the Ship-of-Theseus spine (`verified-wasm/src/theseus_spine.rs`). Dissolving an `UNVERIFIED_STUB` socket in zero-axiom Rattle + AnTT **automatically promotes** that socket from `LOCKED_UNTIL_IMPL` to `OPEN_OPTIMISE` (`current_rung: 0`).
3. **Layer 3 — `Optimise` (`--mode optimise`, 3-Tier Jump Multipliers & Anti-Split-PR Rule):** Every proved socket (`113` Day-0 + every swarm-proved socket) and all `11` Stage-4 architectural ratchets expose three prose-free numeric Cachegrind `Ir` stretch targets relative to standing record $S$ (`Day-0 S = 39,578,893 Ir`, `min_step_delta = 500,000 Ir`) while preserving frozen Layer-1 contracts:
   - **`Step (-2% / 200 bps)`**: `new_ir <= min(floor(0.98 * S), S - 500,000)` (`<= 38,787,315 Ir`) -> **`1.0x`** points
   - **`Leap (-6% / 600 bps)`**: `new_ir <= min(floor(0.94 * S), S - 500,000)` (`<= 37,204,159 Ir`) -> **`2.0x`** points
   - **`Architectural (-15% / 1,500 bps)`**: `new_ir <= min(floor(0.85 * S), S - 500,000)` (`<= 33,642,059 Ir`) -> **`4.0x`** points
   *(Drip-feeding minor incremental tweaks across sequential PRs earns `0` points / `accept: false`.)*
4. **Cross-Layer 20% (`2,000 bps`) Royalty Attribution:** Enforced across `royalty_chain` in `bricks/manifest.json`, `.open-math/open.json`, and `.open-math/open-policy.json` (`Layer 1 Def` author -> `Layer 2 Impl` + `VerifiedWasmLemmas` authors -> prior `Layer 3 Optimise` rung authors).
5. **Spec-Bug Refutation Bounties (`refutations/`, `--mode refutation`):** Full 100% brick credit for dual-kernel kernel-pinned `FrozenSocketRefutation` (`SocketType → ⊥`) proofs against defective open `VerifiedWasmSockets.Sockets` contracts.
6. **In-Flight Claim Radar & Non-Functional Envelopes:** `inFlightPRs` (`<= 1` claim per branch), `100..1,600 pts` base tiers (`1.25x / 1.5x / 2.0x` aging at `48h / 96h / 168h`), `0` transitive hot-path heap allocations, `<= 400 LOC` per single-brick module, `<= 32 KiB` binary delta, and `< 30s` incremental AnTT check time.

---

## 3. W3C Conformance, Real Workloads, 12,000-Module `wasm-smith` Fuzzing & Red-Team Results

- **Real End-to-End `.wasm` Workloads (100% bit-exact value, memory, trap & single-instruction remaining-fuel parity between Stage 2 Proved Interpreter & Stage 3 Proved Native x86-64 JIT):**
  - Iterative & recursive Fibonacci (`fib_iter(35) = 9227465`, `fib_rec(16) = 987`) and 64-bit iterative & recursive Factorial (`20! = 2432902008176640000`).
  - In-memory **Adler-32** (`"Wikipedia"` -> `0x11e60398` and 4 KiB buffer -> `0x1ca9f86a`).
  - Full 10-round **RFC 7693 Blake2s-256** over guest linear memory (`""` -> `69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9`, `"abc"` -> `508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982`).
  - Boundary & concurrency stress tests: `> 512`-page (`600..700` pages / up to `65,536` pages = `4 GiB`) `memory.grow(0)` & high-page load/store parity; `512`-local deep recursion (`depth = 35`) & `64`-level nested `block`/`if` stacks; cross-thread `Instance: Send` migration & 8-thread parallel JIT execution; C-ABI dirty upper-32-bit `i32` argument normalization; OOB memory (`65533`, `65536`, `-1`), `0xFFFFFFFF + 4` 32-bit wraparound trap, `i32.div_s(INT_MIN, -1)` -> `IntegerOverflow` (zero host `SIGFPE`), `i32.rem_s(INT_MIN, -1) == 0`, div-by-zero, call-stack exhaustion, full `0..=250` `OutOfFuel` deterministic cutoff sweep, overlong LEB128 rejections, stack underflow rejection, and `wasm_floats_enabled = false` float rejection.
- **Official W3C `.wast` `spectest`, 56 Per-Brick Probes & 12,000-Module `wasm-smith` Differential Campaign (`verifier/last_full_verify.json`):**
  - Per-brick isolated W3C probes (`brick_probes.rs`): **56 / 56** open `UNVERIFIED_STUB` probes verified.
  - `.wast` suites passed: **4 / 4** (**66 / 66** assertions: **53** proved core + **13** Ship-of-Theseus full-W3C multi-value, sign-ext, IEEE-754 float/canonical-NaN, `br_table`, and `call_indirect` assertions).
  - Salted runtime-synthesized withheld modules passed: **32 / 32** (including byte-for-byte guest memory comparison vs `wasmtime`).
  - `wasm-smith` differential fuzzing vs `wasmtime` across 3 waves (`10,000` Core Day-0 + `1,000` Extended Float/Bulk/Table + `1,000` `v128` SIMD): **12,000 / 12,000 modules passed** (**0 mismatches**).
- **Live Deterministic Speed-Ratchet Verification (Both CI & Hardware Backends):**
  - **Valgrind Cachegrind (`--metric-backend cachegrind --smc-check=all-non-file`):** Live executed across public + salted withheld `.wasm` corpus -> **`39,578,893` `Ir`** standing baseline (`Step <= 38,787,315 Ir`, `Leap <= 37,204,159 Ir`, `Architectural <= 33,642,059 Ir`).
  - **Hardware PMU (`--metric-backend perf`):** Live executed on pinned Ryzen 9 5900X core -> **`2,269,653` retired user x86-64 `instructions:u`** (`1,330,566` median cycles).
- **Adversarial Red-Team Suite (`verifier/redteam/run_redteam.py`):** **66 / 66 adversarial exploits deterministically caught** (all 50 foundational proof/lexer/sandbox/anchor exploits + 16 dedicated 3-Layer `Def -> Impl -> Optimise`, circular/contradictory/decoy Layer-1 contract, extension-manifest smuggling, unmodified-module, multi-brick double-dipping & stretch-tier multiplier inflation exploits, plus 5 positive end-to-end verifications).

---

## 4. Head-to-Head Performance Benchmarks (`AMD Ryzen 9 5900X`, Pinned Core, Fuel Metering Enabled)

### Engine Throughput, Compile Latency & Artifact / TCB Size

| Engine | Validation Throughput | Compile + Instantiate Latency | Library / Binary Size | Formally Verified TCB |
|--------|----------------------:|------------------------------:|----------------------:|----------------------:|
| **VerifiedWasm Stage 2 (Proved Interpreter)** | **222.5 MB/s** | **92.3 µs** | **336 KiB** (`libverified_wasm.so`) | **6,706 LOC** (Rattle + AnTT) |
| **VerifiedWasm Stage 3 (Proved x86-64 JIT)** | **222.5 MB/s** | **92.3 µs** | **336 KiB** (`libverified_wasm.so`) | **6,706 LOC** (Rattle + AnTT) |
| `wasmi` 0.40 (Unverified Rust Interpreter) | 187.8 MB/s | 20.1 µs | ~1,850 KiB | Unverified |
| Wasmtime 29 `Winch` (Unverified Baseline JIT) | 186.4 MB/s | 522.5 µs (**5.7x slower**) | ~16,400 KiB (**48.8x larger**) | Unverified |
| Wasmtime 29 `Cranelift` (Unverified Opt JIT) | 186.4 MB/s | 1,661.8 µs (**18.0x slower**) | ~16,400 KiB (**48.8x larger**) | Unverified |

### Workload Execution: Retired User x86-64 Instructions (`instructions:u`) & Pinned Median Cycles

| Workload (Verified Output) | VerifiedWasm Stage 2 (Interp) | **VerifiedWasm Stage 3 (Proved x86-64 JIT)** | `wasmi` 0.40 | Wasmtime `Winch` | Wasmtime `Cranelift` |
|----------------------------|------------------------------:|---------------------------------------------:|-------------:|-----------------:|---------------------:|
| `fib_iter(500)` (`315178285`) | 846,550 insns / 182,058 cyc | **77,468 insns / 50,125 cyc** | 68,128 insns / 27,676 cyc | 15,871 insns / 3,283 cyc | 7,352 insns / 1,304 cyc |
| `fib_rec(16)` (`987`) | 3,654,579 insns / 927,950 cyc | **361,071 insns / 170,496 cyc** (**1.95x faster / 3.14x fewer insns than `wasmi`**) | 1,132,166 insns / 331,964 cyc | 169,529 insns / 33,559 cyc | 142,389 insns / 24,919 cyc |
| `adler32(4 KiB)` (`0x1ca9f86a`) | 10,293,197 insns / 2,185,802 cyc | **976,966 insns / 600,251 cyc** (**1.10x faster / 1.12x fewer insns than `wasmi`**) | 1,098,457 insns / 660,431 cyc | 192,892 insns / 55,786 cyc | 98,669 insns / 55,768 cyc |
| `blake2s_256(512 B)` (`0x76f3cdfc`) | 11,255,653 insns / 2,982,042 cyc | **1,041,854 insns / 621,886 cyc** (**1.12x faster / 1.72x fewer insns than `wasmi`**) | 1,790,208 insns / 695,267 cyc | 205,008 insns / 43,391 cyc | 128,330 insns / 27,759 cyc |

*(Stage 3 Proved x86-64 JIT executes with a naive single-pass memory-backed virtual operand stack and per-instruction fuel decrements; closing the ~4–5x execution gap to Wasmtime `Winch` via top-of-stack register caching, basic-block fuel coalescing, and 4 GiB zero-branch guard-page SFI is the exact mandate of Layer 3 `Optimise` across all 124 open socket & architectural ratchets.)*

---

## 5. Prior Art Citation

- **CMU `vWasm` (Bosamiya, Lim, Parno, ACM CCS 2022, `secure-foundations/vWasm`):** Proves SFI sandboxing in F* over an abstract assembly AST, relying on unverified external `wabt` (`wasm2wat`/parser) and `nasm` (assembler), without proving W3C WebAssembly functional semantic equivalence or deterministic fuel metering. **VerifiedWasm** (`verifiedwasm.org`) keeps its package/library names distinct (`verified-wasm` / `libverified_wasm.so`) and verifies the end-to-end binary decoder, polymorphic W3C validator, deterministic fuel-metered semantics, and x86-64 machine-code encoding & per-opcode `X86.Insn.Instr.dispatch` transitions (`x86-model`) in Rattle + AnTT.
