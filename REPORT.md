# VerifiedWasm — Verification, Subset Coverage, Trusted Base & Benchmark Report

- **Initiative & Domain:** **VerifiedWasm** (`verifiedwasm.org` · `runs on pnp.fun`, `site/CNAME` = `verifiedwasm.org`)
- **Scope:** W3C WebAssembly subset runtime & single-pass `x86-64-v3` baseline JIT (`libverified_wasm.so` + `include/verified_wasm.h` + Rust crate `verified-wasm`) with **4 / 180 sockets (`2.2%`) functionally proved** today, **164 open `UNVERIFIED_STUB` sockets** (`108` running unproved Rattle seed code + `56` routing to `wasmi 0.45` when `ship_of_theseus_stubs` is enabled), **12 Stage-4 speed ratchets**, and an **`OPEN_DEF`** extension lane ([`docs/WASM_COVERAGE.md`](docs/WASM_COVERAGE.md)).
- **Formal Toolchain & Research-Preview Caveat:** Anthropic **Rattle + AnTT** (`x86-model`, dual-kernel `antt-core --kernel both` + `rattle verdict`). [Rattle and AnTT (`anthropics/rattle`)](https://github.com/anthropics/rattle) are an unmaintained, unaudited research preview with known soundness gaps; Anthropic warns not to use Rattle in production or to verify untrusted or malicious code.
- **3-Layer Lifecycle & Universal 9-Workload Scoreboard:** **`1. Build Def -> 2. Build Impl -> 3. Optimise`** (`wasm-core20-x86-64-universal-9w-v2`) scored on 9-workload `(K=5 - K=1) // 4` Valgrind Cachegrind 13-counter virtual cycles `cg_universal_score = (mean_9 + worst_9) // 2` (`Day-0 S = 34,514`, lower is faster; `mean_9 = 28,472`, `worst_9 = 40,557`, `min_step_delta = 250`, per-workload regression cap `<= +20%`).

---

## 1. Honest Proof & Codebase Breakdown (Single Source: `bricks/manifest.json`)

| Component | Path | LOC | Actual Proof & Trust Status Today |
|-----------|------|----:|-----------------------------------|
| **Frozen Subset & `ExecutesOnModel` Spec (`VerifiedWasmSpec`)** | `spec/src/*.antt` | **1,564** | Trusted specification: Wasm subset syntax (`40` `Instr` forms, `8` `SimdOp`, `5` `ValType`), validation, fuel-metered semantics, and `x86-model` multi-step execution (`ExecutesOnModel`, `ProgWp`, `ModelWp`, `JitEntryState`, `DecodeJitExit`) |
| **Sealed Socket Contracts & Refutation Harness** | `bricks/sockets/src/*.antt` | **288** | Trusted socket contracts (`180` sealed subset & stub sockets + `FrozenSocketRefutation`; all Stage-3/Stage-4 lowering sockets bound to `ExecutesOnModel`, see [`docs/SOCKET_AUDIT_S3_S4.md`](docs/SOCKET_AUDIT_S3_S4.md)) |
| **Proved AnTT Lemmas, Lowering Proofs & Non-Vacuity Suite** | `lemmas/src/*.antt`, `jit_proofs/src/*.antt`, `verifier/nonvacuity/*.antt` | **3,277** | Dual-kernel `antt-core --kernel both` proofs (`0` axioms, `0` holes): `x86-model` encoder/SFI/WP theorems, 3 `-> ⊥` mutant refutations, and complete whole-function `add_i32_module` `ExecutesOnModel` satisfiability witness |
| **4 Functionally Proved Rattle Leaf Helpers (`4 / 180 = 2.2%`)** | `crates/verified_wasm_core/src/{leb128,interp,x86_enc}.rt` | **~75** | `uleb32_5th_byte_ok` (`s1-leb128-u32`), `consume_fuel_step` (`s2-fuel-meter`), `sfi_effective_addr` (`s2-mem-ea-guard`), `encode_modrm_reg_reg` (`s3-x86-reg-modrm`) |
| **Unproved Rattle Seed Runtime & FFI Code** | `crates/verified_wasm_core/src/*.rt` (117 other fns), `crates/verified_wasm_verdict/src/main.rt`, `crates/verified_wasm_ffi/src/lib.rt` | **~4,871** | Compiled by Rattle (`o3 = True`, panic/bounds checked by Rattle, **without** functional Wasm/JIT `ensures` contracts yet) |
| **Trusted Unverified C Runner & Host Rust Wrapper** | `crates/verified_wasm_ffi/wx_runner.c`, `verified-wasm/src/*.rs` (+ optional `wasmi 0.45`) | **7,310** | Unverified C `W^X` `mmap`/`mprotect`, 8 GiB `PROT_NONE` arena, `SIGSEGV` handler & `fn(ctx)` JIT jump (`wx_runner.c:132-703`) + Rust `dlopen` wrapper & optional `wasmi 0.45` fallback |

---

## 2. 180-Socket Compositional DAG & 3-Layer Lifecycle (`Def -> Impl -> Optimise`)

| Stage | Name | Total Bricks | Layer-1 `Def` Sealed | Layer-2 `Impl` Proved | Layer-2 Open Stubs | Layer-3 `OPEN_OPTIMISE` |
|------:|------|-------------:|---------------------:|----------------------:|-------------------:|------------------------:|
| **1** | Binary Decoder & Bytecode Validator | 37 | **37** | **1** (`2.7%`) | 36 | **1** |
| **2** | Deterministic Interpreter & C-ABI (`libverified_wasm.so`) | 56 | **56** | **2** (`3.6%`) | 54 | **2** |
| **3** | Single-Pass x86-64 Baseline JIT (`ExecutesOnModel`) | 55 | **55** | **1** (`1.8%`) | 54 | **1** |
| **4** | `v128` SIMD & Cycle-Count Speed Ratchets | 32 | **32** | **0** (`0.0%`) | 20 SIMD | **12** (12 arch ratchets) |
| **All** | **Total Compositional DAG (`max_dag_depth = 21`, `356` edges)** | **180** | **180 (+ `OPEN_DEF`)** | **4 (`2.2%`)** | **164** | **16** (164 `LOCKED_UNTIL_IMPL`) |

---

## 3. Subset Conformance, Non-Vacuity Verification & Trusted Base

- **Dual-Kernel Non-Vacuity Gate (`scripts/run_nonvacuity_checks.py`):**
  1. Asserts `verifier/nonvacuity/TrivialJitInhabitant.antt` (which inhabited `f8d3722`'s pre-Fix-1 `Stage3BaselineJitSocket` with `compile_func _ _ = some []` and `accesses = []`) **FAILS** to typecheck against the `ExecutesOnModel`-bound contracts.
  2. Verifies three machine-checked `-> Prim.⊥` mutant refutations in `verifier/nonvacuity/MutantRefutations.antt` on both kernels (`i32.add` lowered as `sub eax, ecx`, `i32.load` without SFI bounds guard, `jmp rel32` with wrong target displacement).
  3. Verifies a complete zero-axiom whole-function satisfiability witness (`verifier/nonvacuity/AddFuncWitness.antt`, `Stage3CompiledFuncSocket add_i32_module 0`) stepping 56 concrete x86-64 bytes for `(func (param i32 i32) (result i32) local.get 0; local.get 1; i32.add)` through `x86-model`'s `decode` + `dispatch` (`ExecutesOnModel` & `ModelWp`) across both fuel-exhaustion (`fuel < 3`) and arithmetic (`3 <= fuel < 2^64`) paths.
- **W3C `.wast` Subset Breakdown (`verifier/spectest/*.wast`, 66 assertions across 4 files; [`docs/WASM_COVERAGE.md`](docs/WASM_COVERAGE.md)):**
  - **53 / 66 (`80.3%`)** pass purely on the Rattle seed core (`Config::rattle_seed_core_no_wasmi()`, zero `wasmi` fallback).
  - **13 / 66 (`19.7%`)** (`ship_of_theseus_full_w3c.wast`) pass via `wasmi 0.45` fallback (`Config::theseus_with_wasmi_fallback()`).
  - **0 / 66** end-to-end assertions run exclusively through the 4 proved leaf helpers; **2** assertions directly exercise proved leaf helpers (`uleb32_5th_byte_ok`, `sfi_effective_addr`).
- **Trusted Base Outside Proofs:** `crates/verified_wasm_ffi/wx_runner.c:132-765` (`vw_segv_handler`, `vw_arena_map_guarded`, `vw_wx_map_rx`, `vw_wx_invoke` `trap = fn(ctx)` at line `574`, `vw_wx_audit_proc_maps`), `crates/verified_wasm_ffi/src/lib.rt:19-723`, `verified-wasm/src/{ffi,lib,theseus_spine}.rs`, Rattle's surface `.rt` -> MIR frontend, AnTT's two kernels (`judge` + `proved`), and `Linux x86_64` OS/CPU hardware vs `x86-model`.

---

## 4. Head-to-Head 9-Workload Performance Benchmarks (`AMD Ryzen 9 5900X`, Fuel Metering Enabled)

**Lower Universal Score is faster steady-state execution:** at `34,514`, the Rattle Seed x86-64-v3 JIT is ~2.8x slower on steady-state execution than Wasmtime Winch (`12,212`), while `57.9 µs` vs Winch `524.2 µs` is single-pass compile + instantiate latency only.

| Engine | Universal Score (`(mean_9 + worst_9) // 2`, Lower = Faster) | `mean_9` / `worst_9` (Bottleneck) | Validation Throughput | Compile + Instantiate Latency | Artifact Size | Proof Status |
|--------|------------------------------------------------------------:|----------------------------------:|----------------------:|------------------------------:|--------------:|-------------:|
| **VerifiedWasm Stage 2 — Rattle Seed Interpreter (4/180 proved)** | `165,392` | `118,374` / `212,410` (`sfi_mem_streaming`) | **485.4 MB/s** | **57.9 µs** | **336 KiB** | **4 / 180 sockets proved (2.2%)** |
| **VerifiedWasm Stage 3 — Rattle Seed x86-64-v3 JIT (4/180 proved)** | **`34,514`** (**Day-0 Starter `S`**) | **`28,472` / `40,557`** (`simd_v128_kernel`) | **485.4 MB/s** | **57.9 µs** | **336 KiB** | **4 / 180 sockets proved (2.2%)** |
| Wasmtime 29 `Cranelift` (Unverified Opt JIT, 9-wl) | `33,284` (`2,630` 8-wl exec mean) | `8,761` / `57,808` (`decode_validate_compile`) | 188.8 MB/s | 1,598.6 µs | ~16,400 KiB | Unverified |
| `wasmi` 0.45 (Unverified Rust Interpreter) | `29,528` | `24,664` / `34,392` (`call_frames_recursion`) | 202.7 MB/s | 19.9 µs | ~1,850 KiB | Unverified |
| Wasmtime 29 `Winch` (Unverified Baseline JIT) | `12,212` | `6,514` / `17,911` (`simd_v128_kernel`*) | 188.8 MB/s | 524.2 µs | ~16,400 KiB | Unverified |

### Per-Workload Cachegrind Virtual-Cycle Score (`vcyc // work_units`) & Pinned Hardware PMU Cycles

| Workload (`work_units`, Execution Path Today) | Rattle Seed Interp (4/180 proved) | **Rattle Seed x86-64-v3 JIT (4/180 proved)** | `wasmi` 0.45 | Wasmtime 29 `Winch` | Wasmtime 29 `Cranelift` |
|-----------------------------------------------|----------------------------------:|---------------------------------------------:|-------------:|--------------------:|------------------------:|
| `simd_v128_kernel` (`wu=24`, `wasmi` fallback) | 40,557 (503k cyc) | **`40,557`** (**#1 `worst_9`**, 428k cyc) | 33,105 (453k cyc) | 17,911* (120k cyc) | 2,365 (31k cyc) |
| `ieee754_float_kernel` (`wu=26`, `wasmi` fallback) | 38,737 (341k cyc) | **`38,737`** (#2 queue, 221k cyc) | 31,445 (257k cyc) | 4,485 (94k cyc) | 2,583 (71k cyc) |
| `blake2s_rot_spill` (`wu=24`, Rattle seed core) | 166,937 (1.89M cyc) | **`35,548`** (#3 queue, 393k cyc) | 17,377 (131k cyc) | 2,616 (19k cyc) | 2,658 (22k cyc) |
| `sfi_mem_streaming` (`wu=55`, Rattle seed core) | 212,410 (5.43M cyc) | **`33,780`** (#4 queue, 1.15M cyc) | 30,508 (508k cyc) | 5,088 (103k cyc) | 2,258 (79k cyc) |
| `cfg_branch_sort` (`wu=44`, `wasmi` fallback) | 160,404 (3.85M cyc) | **`31,027`** (#5 queue, 748k cyc) | 25,485 (271k cyc) | 5,266 (80k cyc) | 2,202 (34k cyc) |
| `adversarial_wasm_torture` (`wu=24`, Rattle seed core) | 176,742 (2.21M cyc) | **`30,569`** (#6 queue, 430k cyc) | 24,625 (244k cyc) | 4,014 (35k cyc) | 2,700 (28k cyc) |
| `int_alu_loops` (`wu=32`, Rattle seed core) | 176,513 (4.79M cyc) | **`28,919`** (#7 queue, 560k cyc) | 23,164 (268k cyc) | 3,163 (61k cyc) | 2,000 (42k cyc) |
| `call_frames_recursion` (`wu=250`, Rattle seed core) | 89,915 (12.8M cyc) | **`13,640`** (1.93M cyc) | 34,392 (3.31M cyc) | 5,180 (430k cyc) | 4,275 (349k cyc) |
| `decode_validate_compile` (`wu=2600`, Rattle seed core, 24 KiB 65-fn Wasm) | 3,157 (2.48M cyc) | **`3,473`** (2.75M cyc) | 1,875 (1.16M cyc) | 10,910 (7.63M cyc) | 57,808 (37.8M cyc) |

*Note on `simd_v128_kernel` (`*`): Wasmtime 29.0's `Winch` baseline compiler lacks native `0xFD` `i32x4`/`i8x16` lane ALU codegen, so `Winch` is measured via a bit-exact scalar-lane Wasm fallback (`WAT_SIMD_V128_WINCH_SCALAR_LANES`) while `VerifiedWasm`, `wasmi`, and `Wasmtime Cranelift` execute identical `v128` `.wasm` bytes.*
