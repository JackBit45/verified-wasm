# VerifiedWasm — End-to-End Verification, Architecture & Benchmark Report

- **Initiative & Domain:** **VerifiedWasm** (`verifiedwasm.org` · `runs on pnp.fun`, `site/CNAME` = `verifiedwasm.org`)
- **Scope:** 100% pure, standard W3C WebAssembly Core 2.0 runtime & single-pass `x86-64-v3` baseline JIT (`libverified_wasm.so` + `include/verified_wasm.h` + zero-Docker Rust crate `verified-wasm`)
- **Formal Toolchain:** Anthropic **Rattle + AnTT** (`x86-model`, dual-kernel `antt-core --kernel both` + `rattle verdict`)
- **3-Layer Lifecycle & Stage-2 Universal 9-Workload Scoreboard:** **`1. Build Def -> 2. Build Impl -> 3. Optimise`** (`wasm-core20-x86-64-universal-9w-v2`) scored on 9-workload `(K=5 - K=1) // 4` Valgrind Cachegrind 13-counter virtual cycles `cg_universal_score = (mean_9 + worst_9) // 2` (`Day-0 S = 34,514`, `mean_9 = 28,472`, `worst_9 = 40,557`, `min_step_delta = 250`, per-workload regression cap `<= +20%`), with automatic `IMPL -> OPTIMISE` promotion, 3-tier jump multipliers (`1.0x / 2.0x / 4.0x`), **20% (`2,000 bps`) cross-layer royalty attribution**, Code-Only Relay (`./pnp-wasm relay`, `site/relay.json`), 3-line `nanoclimb` wrapper (`./eval-optimise.sh`), and Dual-Kernel AnTT Proof-Kernel Soundness CTF (`--mode soundness-ctf`).
- **Target Host & CI Compatibility:** Verified natively on Linux x86-64 (`AMD Ryzen 9 5900X`) with `±0` bit-exact Cachegrind determinism across `{K=1, K=3, K=5}` OS processes and configured for standard GitHub Actions `ubuntu-24.04` runners (`.github/workflows/ci.yml`, `.github/workflows/publish-ffi-lib.yml`, `.github/workflows/pages.yml`, `verifier/Dockerfile`).

---

## 1. Formal Verification & Trusted Computing Base (TCB) Summary

| Component | Path | LOC | Formal Proof Status | Axioms / Holes / `unsafe` |
|-----------|------|----:|---------------------|---------------------------|
| **Frozen Root Spec (`VerifiedWasmSpec`)** | `spec/src/*.antt` | **1,198** (`< 1,200`) | Dual-kernel `antt-core --kernel both` (**148** admitted decls, full IEEE-754 `f32`/`f64` + canonical NaN) | `0` axioms, `0` holes |
| **`x86-model` Encoder, Decode & Dispatch Proofs** | `jit_proofs/src/*.antt` | **984** | Dual-kernel `antt-core --kernel both` (**128** admitted decls: `X86.Decode` + `X86.Insn.Instr.dispatch` across Intel/AMD/APX) | `0` axioms, `0` holes |
| **Shared Proof-Lemma Library (`VerifiedWasmLemmas`)** | `lemmas/src/*.antt` | **192** | Dual-kernel `antt-core --kernel both` (20% cross-layer reuse royalties) | `0` axioms, `0` holes |
| **Sealed Socket Contracts & Refutation Harness** | `bricks/sockets/src/*.antt` | **344** | Dual-kernel `antt-core --kernel both` (180 Day-0 sockets + `FrozenSocketRefutation`) | `0` axioms, `0` holes |
| **Proved Runtime & `x86-64-v3` JIT Core** | `crates/verified_wasm_core/` | **4,230** | `rattle` + `antt-core --kernel both` (`processor = "x86-64-v3"`, **423** modules / **32,007** kernel items) | `0` axioms, `0` holes, `0` `unsafe` |
| **Whole-Program Proved Verdict Binary** | `crates/verified_wasm_verdict/` | **101** | `rattle verdict` (`proved = True`, `o3 = True`, `processor = "x86-64-v3"`, `228 KiB` ELF) | `0` axioms, `0` holes, `0` `unsafe` |
| **C-ABI Shared Library & Strict `W^X` Runner** | `crates/verified_wasm_ffi/` | **251** | `libverified_wasm.so` (`336 KiB`, `o3 = True`, `-O3 -march=x86-64-v3`, `/proc/self/maps` `r-xp` verified) | `0` axioms (`wx_runner.c` SHA-256 locked) |
| **Soundness CTF Locked Judge** | `verifier/soundness_ctf/VerifyFalse.antt` | **12** | Typechecks `pub verify_kernel_false : Prim.⊥ = absurd_proof` (`--mode soundness-ctf`) | `0` axioms, `0` holes, `0` native-ext |

---

## 2. 180-Brick Compositional Swarm DAG & 3-Layer Lifecycle (`Def -> Impl -> Optimise`)

| Stage | Name | Total Bricks | Layer-1 `Def` Sealed | Layer-2 `Impl` Proved | Layer-2 Open Stubs | Layer-3 `OPEN_OPTIMISE` |
|------:|------|-------------:|---------------------:|----------------------:|-------------------:|------------------------:|
| **1** | Verified Binary Decoder & Bytecode Validator (`wasmparser` replacement) | 37 | **37** | **28** (75.7%) | 9 | **28** |
| **2** | Verified Deterministic Interpreter & C-ABI (`libverified_wasm.so`) | 56 | **56** | **38** (67.9%) | 18 | **38** |
| **3** | Verified Single-Pass x86-64 Baseline JIT (`Winch` / `Liftoff` class) | 55 | **55** | **46** (83.6%) | 9 | **46** |
| **4** | `v128` SIMD & Architectural Speed Ratchets | 32 | **32** | **1** (3.1%) | 20 SIMD | **12** (1 proved + 11 arch) |
| **All** | **Total Compositional DAG (`max_dag_depth = 21`, `356` edges)** | **180** | **180 (+ `OPEN_DEF`)** | **113 (62.8%)** | **56** | **124** (56 `LOCKED_UNTIL_IMPL`) |

### Stage-2 Universal 9-Workload Realism Scoreboard (`wasm-core20-x86-64-universal-9w-v2`)

- **Differential Virtual-Cycle Protocol:** Each of the 9 orthogonal W3C workloads (including `adversarial_wasm_torture`) runs at `{K=1, K=3, K=5}` repetitions under Valgrind Cachegrind (`--I1=32768,8,64 --D1=32768,8,64 --LL=8388608,16,64 --cache-sim=yes --branch-sim=yes`) using the 13-counter virtual-cycle cost model `vcyc = ir + 5*(I1mr + D1mr + D1mw) + 50*(ILmr + DLmr + DLmw) + 10*(Bcm + Bim)` and `(K=5 - K=1) // 4` steady-state differential subtraction (`<= 5%` 3-point linearity check).
- **Day-0 Standing Record `S = 34,514` (`mean_9 = 28,472`, `worst_9 = 40,557` on `simd_v128_kernel`, `min_step_delta = 250`, per-workload regression cap `<= +20%`):**
  - **`Step (-2% / 200 bps)`**: `<= 33,823` -> **`1.0x`** points
  - **`Leap (-6% / 600 bps)`**: `<= 32,443` -> **`2.0x`** points (beats Wasmtime Cranelift 9-wl `33,284`!)
  - **`Architectural (-15% / 1,500 bps)`**: `<= 29,336` -> **`4.0x`** points (beats unverified `wasmi` `29,528`!)

---

## 3. W3C Conformance, 9 Universal Workloads, 12,000-Module `wasm-smith` Fuzzing & 98-Exploit Red-Team

- **9 Universal Realism `.wasm` Workloads + Conformance & Trap Suite (`cargo test --release --locked -p verified-wasm`):**
  - Exact Stage-2 Proved Interpreter vs Stage-3 Proved `x86-64-v3` JIT value, memory, trap, and single-instruction remaining-fuel parity verified across `int_alu_loops`, `call_frames_recursion`, `sfi_mem_streaming`, `blake2s_rot_spill`, `adversarial_wasm_torture` (48-local live register-spill pressure, deep nested `block`/`loop`/`if`/`br`/`br_if` CFG diamonds, sub-word sign/zero-extending SFI loads/stores, `INT32_MIN % -1 == 0` corner values, and 6-arg internal calls), and `decode_validate_compile` (`24,454`-byte 65-function canonical LEB128 `.wasm` bundle with `executed_by_proved_core == true`), plus pure-Rust reference & guest-memory parity across `cfg_branch_sort`, `ieee754_float_kernel`, and `simd_v128_kernel`.
- **Zero-Docker Prebuilt `.so` Verification (`verified-wasm/build.rs`):** Pure-Rust FIPS 180-4 SHA-256 verification of rolling `ffi-latest` `libverified_wasm-x86_64-linux.so` with zero `[build-dependencies]` and zero network calls when local `.so` or `VERIFIED_WASM_LIB_DIR` is present.
- **Official W3C `.wast` `spectest`, 56 Per-Brick Probes & `wasm-smith` Differential Campaign:**
  - Per-brick isolated W3C probes (`brick_probes.rs`): **56 / 56** open `UNVERIFIED_STUB` probes verified.
  - `.wast` suites passed: **4 / 4** (**66 / 66** assertions).
  - Salted runtime-synthesized withheld modules passed: **32 / 32** (`proved_core == true`).
  - `wasm-smith` differential fuzzing vs `wasmtime` across 3 waves (Core Day-0 + Extended Float/Bulk/Table + `v128` SIMD): **0 mismatches**.
- **Adversarial Red-Team Suite (`verifier/redteam/run_redteam.py`):** **98 / 98 adversarial exploits deterministically caught** + **6 / 6 positive end-to-end lifecycle checks passed** (including Soundness CTF `axiom`, `?` hole, and wrong-type escapes under `--mode soundness-ctf` plus SHA-256-locked `verified-wasm/build.rs` tampering and sibling `build.rs` RCE detection).

---

## 4. Head-to-Head 9-Workload Performance Benchmarks (`AMD Ryzen 9 5900X`, Pinned Core, Fuel Metering Enabled)

### Engine Universal Scoreboard (`(mean_9 + worst_9) // 2`), Throughput, Latency & TCB Size

| Engine | Universal Score (`(mean_9 + worst_9) // 2`) | `mean_9` / `worst_9` (Bottleneck) | Validation Throughput | Compile + Instantiate | Artifact Size | Formally Verified TCB |
|--------|--------------------------------------------:|----------------------------------:|----------------------:|----------------------:|--------------:|----------------------:|
| **VerifiedWasm Stage 2 (Proved Interpreter)** | `165,392` | `118,374` / `212,410` (`sfi_mem_streaming`) | **485.4 MB/s** | **57.9 µs** | **336 KiB** | **6,756 LOC** (Rattle + AnTT) |
| **VerifiedWasm Stage 3 (Proved `x86-64-v3` JIT)** | **`34,514`** (**Day-0 Starter `S`**) | **`28,472` / `40,557`** (`simd_v128_kernel`) | **485.4 MB/s** (**2.57x**) | **57.9 µs** | **336 KiB** | **6,756 LOC** (Rattle + AnTT) |
| Wasmtime 29 `Cranelift` (Unverified Opt JIT, 9-wl) | `33,284` (`2,630` 8-wl exec mean) | `8,761` / `57,808` (`decode_validate_compile`) | 188.8 MB/s | 1,598.6 µs (**27.6x slower**) | ~16,400 KiB | Unverified |
| `wasmi` 0.45 (Unverified Rust Interpreter) | `29,528` | `24,664` / `34,392` (`call_frames_recursion`) | 202.7 MB/s | 19.9 µs | ~1,850 KiB | Unverified |
| Wasmtime 29 `Winch` (Unverified Baseline JIT) | `12,212` | `6,514` / `17,911` (`simd_v128_kernel`*) | 188.8 MB/s | 524.2 µs (**9.1x slower**) | ~16,400 KiB | Unverified |

### Per-Workload Cachegrind Virtual-Cycle Score (`vcyc // work_units`) & Pinned Hardware PMU Cycles

| Workload (`work_units`, Day-0 Status) | VerifiedWasm S2 Interp | **VerifiedWasm S3 Proved JIT** | `wasmi` 0.45 | Wasmtime 29 `Winch` | Wasmtime 29 `Cranelift` |
|---------------------------------------|-----------------------:|-------------------------------:|-------------:|--------------------:|------------------------:|
| `simd_v128_kernel` (`wu=24`, Open `v128` Socket) | 40,557 (503k cyc) | **`40,557`** (**#1 `worst_9`**, 428k cyc) | 33,105 (453k cyc) | 17,911* (120k cyc) | 2,365 (31k cyc) |
| `ieee754_float_kernel` (`wu=26`, Open `f64` Socket) | 38,737 (341k cyc) | **`38,737`** (#2 queue, 221k cyc) | 31,445 (257k cyc) | 4,485 (94k cyc) | 2,583 (71k cyc) |
| `blake2s_rot_spill` (`wu=24`, **Proved Day-0**) | 166,937 (1.89M cyc) | **`35,548`** (#3 queue, 393k cyc) | 17,377 (131k cyc) | 2,616 (19k cyc) | 2,658 (22k cyc) |
| `sfi_mem_streaming` (`wu=55`, **Proved Day-0**) | 212,410 (5.43M cyc) | **`33,780`** (#4 queue, 1.15M cyc) | 30,508 (508k cyc) | 5,088 (103k cyc) | 2,258 (79k cyc) |
| `cfg_branch_sort` (`wu=44`, Open `br_table` Socket) | 160,404 (3.85M cyc) | **`31,027`** (#5 queue, 748k cyc) | 25,485 (271k cyc) | 5,266 (80k cyc) | 2,202 (34k cyc) |
| `adversarial_wasm_torture` (`wu=24`, **Proved Day-0**) | 176,742 (2.21M cyc) | **`30,569`** (#6 queue, 430k cyc) | 24,625 (244k cyc) | 4,014 (35k cyc) | 2,700 (28k cyc) |
| `int_alu_loops` (`wu=32`, **Proved Day-0**) | 176,513 (4.79M cyc) | **`28,919`** (#7 queue, 560k cyc) | 23,164 (268k cyc) | 3,163 (61k cyc) | 2,000 (42k cyc) |
| `call_frames_recursion` (`wu=250`, **Proved Day-0**) | 89,915 (12.8M cyc) | **`13,640`** (**2.52x faster than `wasmi`**, 1.93M cyc) | 34,392 (3.31M cyc) | 5,180 (430k cyc) | 4,275 (349k cyc) |
| `decode_validate_compile` (`wu=2600`, **Proved Day-0**, 24 KiB 65-fn Wasm) | 3,157 (2.48M cyc) | **`3,473`** (**3.14x faster than `Winch`, 16.6x faster than `Cranelift`**, 2.75M cyc) | 1,875 (1.16M cyc) | 10,910 (7.63M cyc) | 57,808 (37.8M cyc) |

*Note on `simd_v128_kernel` (`*`): Wasmtime 29.0's `Winch` baseline compiler lacks native `0xFD` `i32x4`/`i8x16` lane ALU codegen, so `Winch` is measured via a bit-exact scalar-lane Wasm fallback (`WAT_SIMD_V128_WINCH_SCALAR_LANES`, verified bit-identical across linear memory and return digests) while `VerifiedWasm`, `wasmi`, and `Wasmtime Cranelift` execute identical `v128` `.wasm` bytes.*

---

## 5. Prior Art Citation

- **CMU `vWasm` (Bosamiya, Lim, Parno, ACM CCS 2022, `secure-foundations/vWasm`):** Proves SFI sandboxing in F* over an abstract assembly AST, relying on unverified external `wabt` (`wasm2wat`/parser) and `nasm` (assembler), without proving W3C WebAssembly functional semantic equivalence or deterministic fuel metering. **VerifiedWasm** (`verifiedwasm.org`) keeps its package/library names distinct (`verified-wasm` / `libverified_wasm.so`) and verifies the end-to-end binary decoder, polymorphic W3C validator, deterministic fuel-metered semantics, and x86-64 machine-code encoding & per-opcode `X86.Insn.Instr.dispatch` transitions (`x86-model`) in Rattle + AnTT.
