# Stage 3 & Stage 4 Socket Audit (`ExecutesOnModel` Binding)

This document audits **every** Stage 3 and Stage 4 AnTT socket record in `bricks/sockets/src/Sockets.antt` and **all 87** Stage 3 (`55`) and Stage 4 (`32`) socket entries in `bricks/manifest.json` (`scripts/generate_brick_dag.py`).

## Design Principle

For pure Rattle functions (Stage 1 decoders/validators, Stage 2 interpreter ops, byte-level x86 instruction encoders, pure `v128` lane evaluators, and non-JIT Rattle speed ratchets), Rattle's verification semantics directly govern the function's return value and mutated state.

For **JIT code-generating and lowering sockets**, the emitted `Vec<u8>` bytes execute *outside* Rattle's runtime semantics. Therefore:
1. No Stage 3 or Stage 4 socket may accept a prover-supplied `JitMachineRun`, `run_compiled`, `trace_x86`, `x86_instr`, or `MemoryAccess` list as the object of the theorem.
2. Every code-generating / lowering socket is bound directly to `ExecutesOnModel` and `ModelWp` (`spec/src/X86JitSpec.antt`), built exclusively from Anthropic `x86-model`'s fetch-at-`rip`, `X86.Decode.Decoder.decode`, and `X86.Insn.Instr.dispatch` over `X86.Machine.Prog.Prog` & `X86.Machine.Request.Req`, with `MemoryAccess` records emitted automatically by `Req.load` / `Req.store` / `Req.rmw` and `Prog.exit` forbidden.

---

## 1. Frozen AnTT Socket Records (`bricks/sockets/src/Sockets.antt`)

| AnTT Socket Record | Verdict | Reason (1-line) |
| --- | --- | --- |
| `Stage3RegAlu64Socket` | **Changed** | Removed prover-supplied `x86_instr`/`step_len` and restated via `SimulatesChunkOnModel` (`ExecutesOnModel` + `ModelWp`) preserving `SysVCalleeSavedPreserved`. |
| `Stage3RegAlu32Socket` | **Changed** | Removed prover-supplied `x86_instr`/`step_len` and restated via `SimulatesChunkOnModel` (`ExecutesOnModel` + `ModelWp`) with 32-to-64 zero-extension and `SysVCalleeSavedPreserved`. |
| `Stage3SfiAddrSocket` | **Changed** | Removed prover-supplied `x86_instr`/`step_len` and restated via `SimulatesChunkOnModel` (`ExecutesOnModel` + `ModelWp`) computing `sfi_ea64` with `SysVCalleeSavedPreserved`. |
| `Stage3MemLoad32Socket` | **Added / Changed** | New per-chunk `SimulatesChunkOnModel` socket executing emitted SFI load bytes on `x86-model` against `mem_load_bytes` with zero out-of-sandbox reads on OOB trap. |
| `Stage3BranchLoweringSocket` | **Added / Changed** | New per-chunk `SimulatesChunkOnModel` socket requiring emitted `jmp rel32` bytes to step on `x86-model` from `sb.code_base + source_off` to exact `sb.code_base + target_off`. |
| `Stage3ChunkSimulationSocket` | **Added / Changed** | Reusable Stage-3 per-instruction `SimulatesChunkOnModel` relation stepping `x86-model` from `RelConfig sb cfg st` to `RelStep sb (step ...) final`. |
| `Stage3CompiledFuncSocket` | **Added / Changed** | Single-function compiled-code socket requiring `Theorem1_SandboxContainment` and `Theorem2_SemanticEquivalence` over `ExecutesOnModel` from `JitEntryState` to `DecodeJitExit`. |
| `Stage3BaselineJitSocket` | **Changed** | Deleted prover-supplied `run_compiled` and `trace_x86`, added `compile_total`, and bound `containment` + `equivalence` universally to `ExecutesOnModel` from `JitEntryState` to `DecodeJitExit`. |
| `Stage4SimdLaneSocket` | **Already sound** | Pure Rattle `V128 → V128 → V128` function contract directly equating `eval a b ≡ eval_simd_binop op a b` (no generated machine bytes). |
| `Stage4Avx2SimdLoweringSocket` | **Added / Changed** | Binds Stage-4 AVX2/SSE `v128` JIT code emission directly to `SimulatesChunkOnModel` (`ExecutesOnModel` + `ModelWp`) on `xmm0`/`xmm1` against `eval_simd_binop`. |
| `Stage4RatchetSocket` | **Already sound** | Pure Rattle function equivalence `(x : A) → candidate x ≡ baseline x` plus `< 98.01%` Cachegrind cost gate for non-JIT Rattle functions. |
| `Stage4JitRatchetSocket` | **Added / Changed** | Requires `candidate_jit : Stage3BaselineJitSocket` (bound to `ExecutesOnModel`) plus `< 98.01%` Cachegrind cost improvement for JIT speed ratchets. |

---

## 2. All 55 Stage 3 Manifest Sockets (`bricks/manifest.json`)

**Summary:** `39` changed, `16` already sound (`55` total). Day-0 proved socket `s3-x86-reg-modrm` remains unchanged and checks on both AnTT kernels.

| # | Socket ID | Category | Verdict | Reason (1-line) |
| --- | --- | --- | --- | --- |
| 1 | `s3-x86-reg-modrm` | `x86-encoder` | **Already sound** | Pure Rattle byte arithmetic helper (`modrm_checked`, Day-0 proved) computing `mode * 64 + reg * 8 + rm < 256`; emits no standalone machine execution claim. |
| 2 | `s3-x86-le-imm` | `x86-encoder` | **Already sound** | Pure Rattle little-endian `u32`/`u64` byte serializer (`Bits.toBytes`); emits data bytes rather than claiming Wasm execution semantics. |
| 3 | `s3-x86-enc-mov` | `x86-encoder` | **Already sound** | Single-instruction byte encoder checked directly against `X86.Decode.Decoder.decode` for fixed `x86_mov64`; execution simulation belongs to callers. |
| 4 | `s3-x86-enc-extend-cwd` | `x86-encoder` | **Already sound** | Single-instruction byte encoder checked directly against `X86.Decode.Decoder.decode` for fixed `movsxd`/`movzx`/`cdq`/`cqo` AST nodes. |
| 5 | `s3-x86-enc-alu32` | `x86-encoder` | **Already sound** | Single-instruction byte encoder checked directly against `X86.Decode.Decoder.decode` for fixed 32-bit ALU AST nodes. |
| 6 | `s3-x86-enc-alu64` | `x86-encoder` | **Already sound** | Single-instruction byte encoder checked directly against `X86.Decode.Decoder.decode` for fixed 64-bit ALU AST nodes. |
| 7 | `s3-x86-enc-div-idiv` | `x86-encoder` | **Already sound** | Single-instruction byte encoder checked directly against `X86.Decode.Decoder.decode` for fixed `div`/`idiv` AST nodes. |
| 8 | `s3-x86-enc-shift-rot` | `x86-encoder` | **Already sound** | Single-instruction byte encoder checked directly against `X86.Decode.Decoder.decode` for fixed `CL`-count shift/rotate AST nodes. |
| 9 | `s3-x86-enc-bitscan-popcnt` | `x86-encoder` | **Already sound** | Single-instruction byte encoder checked directly against `X86.Decode.Decoder.decode` for fixed `lzcnt`/`tzcnt`/`popcnt` AST nodes. |
| 10 | `s3-x86-enc-cmp-setcc` | `x86-encoder` | **Already sound** | Single-instruction byte encoder checked directly against `X86.Decode.Decoder.decode` for fixed `cmp`/`test`/`setcc al` AST nodes. |
| 11 | `s3-x86-enc-mem-disp32` | `x86-encoder` | **Already sound** | Single-instruction byte encoder checked directly against `X86.Decode.Decoder.decode` for fixed `[base + disp32]` memory-operand AST nodes. |
| 12 | `s3-x86-enc-sfi-sib` | `x86-encoder` | **Already sound** | Single-instruction byte encoder checked directly against `X86.Decode.Decoder.decode` for fixed `[rdx + rax]` SIB memory-operand AST nodes. |
| 13 | `s3-x86-enc-stack-branch` | `x86-encoder` | **Already sound** | Single-instruction byte encoder checked directly against `X86.Decode.Decoder.decode` for fixed `push`/`pop`/`jmp`/`jcc`/`call`/`ret` AST nodes. |
| 14 | `s3-x86-enc-sse-avx2-scalar` | `x86-encoder` | **Already sound** | Single-instruction byte encoder checked directly against `X86.Decode.Decoder.decode` for fixed scalar SSE2/AVX float AST nodes. |
| 15 | `s3-abi-vmctx-layout` | `sfi-abi` | **Already sound** | Pure Rattle offset lookup (`vmctx_offset`) returning `#[repr(C)] JitVmCtx` byte offsets `0..72`; generates no machine code. |
| 16 | `s3-sysv-prologue-epilogue` | `sfi-abi` | **Changed** | Replaced abstract `PreservesSysVCalleeSavedAndRsp` with `SimulatesSysVPrologueEpilogueOnX86Model` executing emitted prologue/epilogue bytes on `ExecutesOnModel`. |
| 17 | `s3-fuel-check-lowering` | `sfi-abi` | **Changed** | Replaced `SimulatesSpecFuelTick` placeholder with `SimulatesSpecFuelTickOnX86Model` stepping emitted bytes and `[rbx + 24]` memory accesses on `ExecutesOnModel`. |
| 18 | `s3-sfi-bounds-lowering` | `sfi-abi` | **Changed** | Replaced `GuaranteesSfiGuestContainment` with `SimulatesSfiBoundsGuardOnX86Model` proving emitted guard branches to trap pad with zero OOB accesses on `ExecutesOnModel`. |
| 19 | `s3-sfi-4gib-guard-lowering` | `sfi-abi` | **Changed** | Replaced `FaultsOnlyInsideProtNoneGuard` with `Simulates4GiBGuardEaOnX86Model` binding zero-branch 64-bit EA execution and guard-arena fault range to `x86-model`. |
| 20 | `s3-scratch-vstack-ops` | `sfi-abi` | **Changed** | Replaced `ScratchContainedAccess` with `SimulatesScratchVstackPushOnX86Model` proving model-emitted `MemoryAccess` records stay in `sb.scratch` with `rsp` preserved. |
| 21 | `s3-reloc-label-patcher` | `sfi-abi` | **Changed** | Replaced arithmetic-only `ValidPcRel32Target` with `PatchedBranchExecutesToTargetOnX86Model` requiring patched branch execution on `ExecutesOnModel` to land at `sb.code_base + target_pos`. |
| 22 | `s3-call-depth-guard-lowering` | `sfi-abi` | **Changed** | Replaced `BoundsCallScratchGrowth` with `SimulatesCallDepthGuardOnX86Model` stepping emitted depth guard & scratch-frame advance on `ExecutesOnModel`. |
| 23 | `s3-trap-landing-pads` | `sfi-abi` | **Changed** | Replaced `AllTrapsWriteExactCodeAndRestoreSysV` with `SimulatesTrapLandingPadsOnX86Model` stepping trap pads to `ret_rip` via `ExecutesOnModel` and checking `DecodeJitExit`. |
| 24 | `s3-multi-func-call-linker` | `sfi-abi` | **Changed** | Replaced `AllCallSitesTargetVerifiedFuncEntries` with `LinkedDirectCallsExecuteCalleeEntryOnX86Model` executing linked `call rel32` sites on `ExecutesOnModel`. |
| 25 | `s3-lower-const` | `wasm-x86-lowering` | **Changed** | Replaced compiler-state `EquivToStage2Instr ... st.old st.new` with `SimulatesWasmChunkOnX86Model` over `added_bytes st.old.code st.new.code`. |
| 26 | `s3-lower-locals` | `wasm-x86-lowering` | **Changed** | Replaced compiler-state `EquivAndScratchContainedLocal` with `SimulatesLocalOpOnX86Model` over `added_bytes st.old.code st.new.code` and model-emitted `MemoryAccess`es. |
| 27 | `s3-lower-drop-select-nop` | `wasm-x86-lowering` | **Changed** | Replaced compiler-state `EquivToStage2Instr Instr.select` with `SimulatesWasmChunkOnX86Model` over `added_bytes st.old.code st.new.code`. |
| 28 | `s3-lower-i32-add-sub-mul` | `wasm-x86-lowering` | **Changed** | Replaced compiler-state `EquivToStage2I32Arith op st.old st.new` with `SimulatesI32ArithChunkOnX86Model` over `added_bytes st.old.code st.new.code`. |
| 29 | `s3-lower-i32-div-s` | `wasm-x86-lowering` | **Changed** | Replaced compiler-state `EquivToStage2Instr` with `SimulatesWasmChunkOnX86Model` proving `#DE`-free `ExecutesOnModel` execution of `added_bytes st.old.code st.new.code`. |
| 30 | `s3-lower-i32-div-u-rem-u` | `wasm-x86-lowering` | **Changed** | Replaced compiler-state `EquivToStage2I32UdivUrem` with `SimulatesI32UdivUremChunkOnX86Model` proving `#DE`-free `ExecutesOnModel` execution of `added_bytes`. |
| 31 | `s3-lower-i32-rem-s` | `wasm-x86-lowering` | **Changed** | Replaced compiler-state `EquivToStage2Instr` with `SimulatesWasmChunkOnX86Model` proving `INT32_MIN % -1 == 0` without `#DE` on `ExecutesOnModel`. |
| 32 | `s3-lower-i32-bitwise` | `wasm-x86-lowering` | **Changed** | Replaced compiler-state `EquivToStage2I32Bitwise` with `SimulatesI32BitwiseChunkOnX86Model` over `added_bytes st.old.code st.new.code`. |
| 33 | `s3-lower-i32-shifts-rotates` | `wasm-x86-lowering` | **Changed** | Replaced compiler-state `EquivToStage2I32ShiftRot` with `SimulatesI32ShiftRotChunkOnX86Model` over `added_bytes st.old.code st.new.code`. |
| 34 | `s3-lower-i32-comparisons` | `wasm-x86-lowering` | **Changed** | Replaced compiler-state `EquivToStage2I32Relop` with `SimulatesI32RelopChunkOnX86Model` over `added_bytes st.old.code st.new.code`. |
| 35 | `s3-lower-i64-add-sub-mul` | `wasm-x86-lowering` | **Changed** | Replaced compiler-state `EquivToStage2I64Arith` with `SimulatesI64ArithChunkOnX86Model` over `added_bytes st.old.code st.new.code`. |
| 36 | `s3-lower-i64-div-rem` | `wasm-x86-lowering` | **Changed** | Replaced compiler-state `EquivToStage2I64DivRem` with `SimulatesI64DivRemChunkOnX86Model` proving `#DE`-free `ExecutesOnModel` execution of `added_bytes`. |
| 37 | `s3-lower-i64-bitwise-shifts` | `wasm-x86-lowering` | **Changed** | Replaced compiler-state `EquivToStage2I64BitShift` with `SimulatesI64BitShiftChunkOnX86Model` over `added_bytes st.old.code st.new.code`. |
| 38 | `s3-lower-int-bitcount` | `wasm-x86-lowering` | **Changed** | Replaced compiler-state `BitcountLoweringEquivStage2` with `SimulatesIntBitcountChunkOnX86Model` over `added_bytes st.old.code st.new.code`. |
| 39 | `s3-lower-i64-comparisons` | `wasm-x86-lowering` | **Changed** | Replaced compiler-state `EquivToStage2I64Relop` with `SimulatesI64RelopChunkOnX86Model` over `added_bytes st.old.code st.new.code`. |
| 40 | `s3-lower-int-conversions` | `wasm-x86-lowering` | **Changed** | Replaced compiler-state `EquivToStage2IntConv` with `SimulatesIntConvChunkOnX86Model` over `added_bytes st.old.code st.new.code`. |
| 41 | `s3-lower-mem-load32-store32` | `wasm-x86-lowering` | **Changed** | Replaced compiler-state `SfiContainedAndEquivLoad32` with `SimulatesSfiLoad32ChunkOnX86Model` binding model-emitted `MemoryAccess`es directly to `ExecutesOnModel`. |
| 42 | `s3-lower-mem-load8-store8` | `wasm-x86-lowering` | **Changed** | Replaced compiler-state `SfiContainedAndEquivLoad8U` with `SimulatesSfiLoad8UChunkOnX86Model` over `added_bytes` and model-emitted `MemoryAccess`es. |
| 43 | `s3-lower-mem-load16-store16` | `wasm-x86-lowering` | **Changed** | Replaced compiler-state `SfiContainedAndEquivLoad16` with `SimulatesSfiLoad16ChunkOnX86Model` over `added_bytes` and model-emitted `MemoryAccess`es. |
| 44 | `s3-lower-mem-load64-store64` | `wasm-x86-lowering` | **Changed** | Replaced compiler-state `SfiContainedAndEquivLoad64` with `SimulatesSfiLoad64ChunkOnX86Model` over `added_bytes` and model-emitted `MemoryAccess`es. |
| 45 | `s3-lower-globals-mem-grow` | `wasm-x86-lowering` | **Changed** | Replaced compiler-state `GlobalAndMemOpEquivStage2` with `SimulatesGlobalOrMemChunkOnX86Model` over `added_bytes st.old.code st.new.code`. |
| 46 | `s3-lower-fp-canon-ops` | `wasm-x86-lowering` | **Changed** | Replaced compiler-state `FpLoweringBitExactCanonNaN` with `SimulatesFpCanonBinopChunkOnX86Model` stepping SSE/AVX float ops on `ExecutesOnModel`. |
| 47 | `s3-lower-block-loop-if` | `wasm-x86-lowering` | **Changed** | Replaced compiler-state `EquivCtrlFrameTransition` with `SimulatesCtrlFrameChunkOnX86Model` over `added_bytes st.old.code st.new.code`. |
| 48 | `s3-lower-br-br-if-return` | `wasm-x86-lowering` | **Changed** | Replaced compiler-state `EquivToStage2Branch` with `SimulatesBranchChunkOnX86Model` stepping emitted PC-relative branches on `ExecutesOnModel`. |
| 49 | `s3-lower-br-table` | `wasm-x86-lowering` | **Changed** | Replaced compiler-state `SfiContainedAndEquivBrTable` with `SimulatesBrTableChunkOnX86Model` stepping jump-table dispatch on `ExecutesOnModel`. |
| 50 | `s3-lower-direct-call` | `wasm-x86-lowering` | **Changed** | Replaced compiler-state `SfiContainedAndEquivCall` with `SimulatesDirectCallChunkOnX86Model` over `added_bytes st.old.code st.new.code`. |
| 51 | `s3-lower-call-indirect` | `wasm-x86-lowering` | **Changed** | Replaced compiler-state `SfiContainedAndEquivCallIndirect` with `SimulatesCallIndirectChunkOnX86Model` over `added_bytes st.old.code st.new.code`. |
| 52 | `s3-jit-module-compiler` | `wx-runner` | **Changed** | Replaced prover-supplied `SatisfiesTheorems1And2` with `SatisfiesTheorems1And2OnX86Model` binding every compiled function's bytes to `ExecutesOnModel` (`JitEntryState` -> `DecodeJitExit`). |
| 53 | `s3-wx-mmap-mprotect` | `wx-runner` | **Already sound** | OS `W^X` permission transition contract (`NeverSimultaneouslyWritableAndExecutable` on trusted C stub `wx_runner.c`, documented in TCB); generates no machine bytes. |
| 54 | `s3-wx-native-trampoline` | `wx-runner` | **Changed** | Restated as `ExecutesMappedBytesFromJitEntryToDecodeJitExit` explicitly specifying the trusted C trampoline boundary (`wx_runner.c`, documented in TCB). |
| 55 | `s3-cabi-call-jit-metered` | `wx-runner` | **Changed** | Restated as `JitCAbiMarshalsJitEntryAndDecodeJitExitMatchingRunMetered` tying C-ABI buffer marshaling to `JitEntryState` -> `ExecutesOnModel` -> `DecodeJitExit`. |

---

## 3. All 32 Stage 4 Manifest Sockets (`bricks/manifest.json`)

**Summary:** `10` changed, `22` already sound (`32` total).

| # | Socket ID | Category | Verdict | Reason (1-line) |
| --- | --- | --- | --- | --- |
| 56 | `s4-simd-v128-const-mem` | `v128-simd` | **Already sound** | Pure Rattle 128-bit memory load/store function contract (`MatchesSpecMemLoad128`); Rattle's semantics cover the function directly. |
| 57 | `s4-simd-v128-bitwise` | `v128-simd` | **Already sound** | Pure Rattle `[u8; 16]` lane evaluator contract (`MatchesSpecSimdBitwise`); generates no machine bytes. |
| 58 | `s4-simd-i8x16-shuffle-swizzle` | `v128-simd` | **Already sound** | Pure Rattle `[u8; 16]` swizzle/shuffle evaluator contract (`MatchesW3CI8x16Swizzle`); generates no machine bytes. |
| 59 | `s4-simd-splat-all-lanes` | `v128-simd` | **Already sound** | Pure Rattle lane splat evaluator (`result ≡ [x, x, x, x]`); generates no machine bytes. |
| 60 | `s4-simd-extract-replace-lane` | `v128-simd` | **Already sound** | Pure Rattle lane extract/replace evaluator (`LaneUpdated v lane x result`); generates no machine bytes. |
| 61 | `s4-simd-i8x16-arith-sat` | `v128-simd` | **Already sound** | Pure Rattle `i8x16` saturating arithmetic evaluator (`MatchesW3CI8x16AddSatU`); generates no machine bytes. |
| 62 | `s4-simd-i8x16-cmp-bitmask` | `v128-simd` | **Already sound** | Pure Rattle `i8x16` comparison/bitmask evaluator (`MatchesW3CI8x16Bitmask`); generates no machine bytes. |
| 63 | `s4-simd-i8x16-shifts` | `v128-simd` | **Already sound** | Pure Rattle `i8x16` shift/popcnt evaluator (`MatchesW3CI8x16Shl`); generates no machine bytes. |
| 64 | `s4-simd-i16x8-arith-sat` | `v128-simd` | **Already sound** | Pure Rattle `i16x8` saturating arithmetic evaluator (`MatchesW3CI16x8AddSatS`); generates no machine bytes. |
| 65 | `s4-simd-i16x8-cmp-shifts` | `v128-simd` | **Already sound** | Pure Rattle `i16x8` comparison/shift evaluator (`MatchesW3CI16x8ShrU`); generates no machine bytes. |
| 66 | `s4-simd-i16x8-extmul-extadd` | `v128-simd` | **Already sound** | Pure Rattle `i16x8` widening multiply/pairwise-add evaluator (`MatchesW3CI16x8ExtaddPairwiseU`); generates no machine bytes. |
| 67 | `s4-simd-i32x4-arith-dot` | `v128-simd` | **Already sound** | Pure Rattle `i32x4` lane arithmetic evaluator (`MatchesSpecSimdI32x4Add`); generates no machine bytes. |
| 68 | `s4-simd-i32x4-cmp-shifts` | `v128-simd` | **Already sound** | Pure Rattle `i32x4` comparison/shift evaluator (`MatchesW3CI32x4Shl`); generates no machine bytes. |
| 69 | `s4-simd-i32x4-extmul-extadd` | `v128-simd` | **Already sound** | Pure Rattle `i32x4` widening multiply/pairwise-add evaluator (`MatchesW3CI32x4ExtmulLowU`); generates no machine bytes. |
| 70 | `s4-simd-i64x2-arith-shifts` | `v128-simd` | **Already sound** | Pure Rattle `i64x2` lane arithmetic evaluator (`MatchesSpecSimdI64x2Add`); generates no machine bytes. |
| 71 | `s4-simd-i64x2-extmul` | `v128-simd` | **Already sound** | Pure Rattle `i64x2` widening multiply & lane narrowing evaluator (`MatchesW3CI64x2ExtmulLowS`); generates no machine bytes. |
| 72 | `s4-simd-f32x4-canon-nan` | `v128-simd` | **Already sound** | Pure Rattle `f32x4` canonical-NaN lane evaluator (`AllLanesCanonicalNanF32`); generates no machine bytes. |
| 73 | `s4-simd-f64x2-canon-nan` | `v128-simd` | **Already sound** | Pure Rattle `f64x2` canonical-NaN lane evaluator (`AllLanesCanonicalNanF64`); generates no machine bytes. |
| 74 | `s4-simd-float-int-lanes` | `v128-simd` | **Already sound** | Pure Rattle `v128` saturating float-int lane conversion evaluator (`MatchesW3CI32x4TruncSatF32x4S`); generates no machine bytes. |
| 75 | `s4-simd-x86-avx2-jit-lowering` | `v128-simd` | **Changed** | Replaced `DecodesAndEquivSimdX86Model` with `SimulatesAvx2SimdChunkOnX86Model` binding emitted AVX2/SSE bytes directly to `ExecutesOnModel` (`Stage4Avx2SimdLoweringSocket`). |
| 76 | `s4-ratchet-baseline-rung0` | `speed-ratchet` | **Changed** | Replaced prover-supplied `SatisfiesTheorems1And2` with `SatisfiesTheorems1And2OnX86Model` (`Stage4JitRatchetSocket` over `ExecutesOnModel`). |
| 77 | `s4-ratchet-superblock-fuel` | `speed-ratchet` | **Changed** | Replaced compiler-state `ExactRemainingFuelRollbackOnMidBlockTrap` with `SimulatesCoalescedBlockFuelOnX86Model` over `added_bytes st.old.code st.new.code`. |
| 78 | `s4-ratchet-tos-reg-cache` | `speed-ratchet` | **Changed** | Replaced compiler-state `ScratchStackMatchesAbstractStack` with `SimulatesTosCacheFlushOnX86Model` stepping emitted register-flush bytes on `ExecutesOnModel`. |
| 79 | `s4-ratchet-local-reg-pinning` | `speed-ratchet` | **Changed** | Replaced `PreservesSysVAndEquivLocalAccess` with `PinnedLocalsPreserveSysVAndSimulateOnX86Model` binding `r12..r15` save/restore and local access to `ExecutesOnModel`. |
| 80 | `s4-ratchet-peephole-cmp-br-if` | `speed-ratchet` | **Changed** | Replaced compiler-state `EquivToRelopThenBrIf` with `SimulatesFusedCmpBrIfOnX86Model` stepping fused flag-jump bytes on `ExecutesOnModel`. |
| 81 | `s4-ratchet-imm-alu-encoding` | `speed-ratchet` | **Changed** | Replaced `DecodesAndEquivAluImm32` with `SimulatesFusedAluImm32OnX86Model` stepping short `imm8`/`imm32` ALU bytes on `ExecutesOnModel`. |
| 82 | `s4-ratchet-4gib-zero-branch-sfi` | `speed-ratchet` | **Changed** | Replaced compiler-state `ExactTrapOnPageFaultAndZeroBranchInBounds` with `SimulatesZeroBranchGuardLoad32OnX86Model` over `added_bytes` on `x86-model`. |
| 83 | `s4-ratchet-strength-div-const` | `speed-ratchet` | **Already sound** | Pure Rattle Granlund-Montgomery multiplier synthesizer (`(n : U32) → FastMulShift n result ≡ n / (d # 32)`); emits no raw x86 bytes directly. |
| 84 | `s4-ratchet-simd-leb128-decoder` | `speed-ratchet` | **Already sound** | Pure Stage-1 Rattle LEB128 decoder (`result ≡ decode_u32_leb bytes.now pos`); Rattle's semantics govern it directly. |
| 85 | `s4-ratchet-singlepass-validate-jit` | `speed-ratchet` | **Changed** | Replaced `StreamingOutputEquivStaged` with `ValidatedAndSatisfiesTheorems1And2OnX86Model` binding streamed x86-64 image bytes directly to `ExecutesOnModel`. |
| 86 | `s4-ratchet-threaded-interp-dispatch` | `speed-ratchet` | **Already sound** | Pure Stage-2 Rattle interpreter loop (`MatchesSpecRunMetered`); Rattle's semantics govern it directly with no generated machine code. |
| 87 | `s4-ratchet-leaf-call-inlining` | `speed-ratchet` | **Changed** | Replaced compiler-state `PreservesExactFuelAndCallDepthSemantics` with `SimulatesInlinedLeafCallOnX86Model` over `added_bytes` on `ExecutesOnModel`. |
