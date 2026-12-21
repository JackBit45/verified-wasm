#!/usr/bin/env python3
"""Generates and validates the 180-brick VerifiedWasm compositional swarm DAG (`bricks/manifest.json`)."""
import hashlib
import json
import sys
from pathlib import Path

DAY0_UNIVERSAL_SCORE = 34_514
DAY0_MEAN_9 = 28_472
DAY0_WORST_9 = 40_557
DAY0_WORST_WORKLOAD = "simd_v128_kernel"
OPTIMISE_MIN_STEP_DELTA = 250
MAX_WORKLOAD_REGRESSION_BPS = 2_000

DAY0_MEAN_8 = DAY0_MEAN_9
DAY0_WORST_8 = DAY0_WORST_9
DAY0_CACHEGRIND_BASELINE_IR = DAY0_UNIVERSAL_SCORE
OPTIMISE_MIN_STEP_DELTA_IR = OPTIMISE_MIN_STEP_DELTA
STEP_TARGET_IR = min((DAY0_UNIVERSAL_SCORE * 98) // 100, DAY0_UNIVERSAL_SCORE - OPTIMISE_MIN_STEP_DELTA)
LEAP_TARGET_IR = min((DAY0_UNIVERSAL_SCORE * 94) // 100, DAY0_UNIVERSAL_SCORE - OPTIMISE_MIN_STEP_DELTA)
ARCH_TARGET_IR = min((DAY0_UNIVERSAL_SCORE * 85) // 100, DAY0_UNIVERSAL_SCORE - OPTIMISE_MIN_STEP_DELTA)

DAY0_BOSS_MARKERS = {
    "verified_wasm_stage2_interp": 165_392,
    "verified_wasm_day0_starter": 34_514,
    "wasmtime_cranelift": 33_284,
    "wasmi": 29_528,
    "wasmtime_winch": 12_212,
    "wasmtime_cranelift_exec_mean8": 2_630,
}

DAY0_WORKLOAD_SCORES = {
    "simd_v128_kernel": 40_557,
    "ieee754_float_kernel": 38_737,
    "blake2s_rot_spill": 35_548,
    "sfi_mem_streaming": 33_780,
    "cfg_branch_sort": 31_027,
    "adversarial_wasm_torture": 30_569,
    "int_alu_loops": 28_919,
    "call_frames_recursion": 13_640,
    "decode_validate_compile": 3_473,
}

ROOT = Path(__file__).resolve().parents[1]

STAGE_NAMES = {
    1: "Stage 1: Verified Binary Decoder & Bytecode Validator",
    2: "Stage 2: Verified Deterministic Interpreter & C-ABI (libverified_wasm)",
    3: "Stage 3: Verified Single-Pass x86-64 Baseline JIT",
    4: "Stage 4: v128 SIMD & Cycle-Count Speed Ratchets",
}

def b(bid, stage, cat, title, deps, status, sig, req, ens, day0_mod=None, ratchet=None):
    item = {
        "id": bid,
        "stage": stage,
        "stage_name": STAGE_NAMES[stage],
        "category": cat,
        "title": title,
        "dependencies": deps,
        "upstream_reuse_royalty_bps": 2000,
        "status": status,
        "rattle_signature": sig,
        "requires": req,
        "ensures": ens,
        "day0_module": day0_mod,
        "bounty_points_range": [225, 1200] if ratchet else [150, 900],
    }
    if ratchet is not None:
        item["ratchet"] = ratchet
    return item

BRICKS = [
    # =========================================================================
    # STAGE 1 — Verified Binary Decoder & Bytecode Validator (36 bricks)
    # =========================================================================
    b("s1-cursor-bounds", 1, "framing", "Panic-free byte slice cursor & remaining-length guard", [],
      "proved_day0", "pub fn read_byte(bytes: &[u8], pos: usize) -> Option<(u8, usize)>",
      "⊤", "pos < length bytes.now ↔ result ≢ None", "crates/verified_wasm_core/src/leb128.rt"),
    b("s1-leb128-u32", 1, "leb128", "Canonical u32 LEB128 decoder with 5-byte overlong & high-bit rejection", ["s1-cursor-bounds"],
      "proved_day0", "pub fn decode_u32_leb(bytes: &[u8], pos: usize) -> Option<(u32, usize)>",
      "pos ≤ length bytes.now", "MatchesUleb32 bytes.now pos result", "crates/verified_wasm_core/src/leb128.rt"),
    b("s1-leb128-s32", 1, "leb128", "Canonical s32 signed LEB128 decoder with sign-extension bit check", ["s1-cursor-bounds"],
      "proved_day0", "pub fn decode_s32_leb(bytes: &[u8], pos: usize) -> Option<(i32, usize)>",
      "pos ≤ length bytes.now", "MatchesSleb32 bytes.now pos result", "crates/verified_wasm_core/src/leb128.rt"),
    b("s1-leb128-s64", 1, "leb128", "Canonical s64 signed LEB128 decoder with 10-byte unused-bit rejection", ["s1-cursor-bounds"],
      "proved_day0", "pub fn decode_s64_leb(bytes: &[u8], pos: usize) -> Option<(i64, usize)>",
      "pos ≤ length bytes.now", "MatchesSleb64 bytes.now pos result", "crates/verified_wasm_core/src/leb128.rt"),
    b("s1-leb128-u64", 1, "leb128", "Canonical u64 unsigned LEB128 decoder (memory64 & limits)", ["s1-cursor-bounds"],
      "proved_day0", "pub fn decode_u64_leb(bytes: &[u8], pos: usize) -> Option<(u64, usize)>",
      "pos ≤ length bytes.now", "MatchesUleb64 bytes.now pos result", "crates/verified_wasm_core/src/leb128.rt"),
    b("s1-leb128-s33-blocktype", 1, "leb128", "Signed 33-bit LEB128 blocktype type-index decoder", ["s1-leb128-s64"],
      "proved_day0", "pub fn decode_blocktype(bytes: &[u8], pos: usize) -> Option<(WasmBlockType, usize)>",
      "pos ≤ length bytes.now", "ValidBlockTypeEncoding bytes.now pos result", "crates/verified_wasm_core/src/decoder.rt"),
    b("s1-magic-version", 1, "framing", "W3C 8-byte binary header (\\0asm + version 1) verifier", ["s1-cursor-bounds"],
      "proved_day0", "pub fn check_magic_header(bytes: &[u8]) -> bool",
      "⊤", "result ≡ true ↔ HasWasmHeader bytes.now", "crates/verified_wasm_core/src/decoder.rt"),
    b("s1-section-framing", 1, "framing", "Section ID, payload byte-slice bounds & exact consumption framing", ["s1-leb128-u32", "s1-magic-version"],
      "proved_day0", "pub fn next_section(bytes: &[u8], pos: usize) -> Option<(u8, usize, usize, usize)>",
      "pos ≤ length bytes.now", "SectionSliceInBounds bytes.now pos result", "crates/verified_wasm_core/src/decoder.rt"),
    b("s1-section-ordering", 1, "framing", "Strict W3C monotonically increasing known-section order & custom-section skipper", ["s1-section-framing"],
      "proved_day0", "pub fn check_section_order(prev_id: u8, cur_id: u8) -> Option<u8>",
      "prev_id ≤ 12", "ValidSectionOrder prev_id cur_id result", "crates/verified_wasm_core/src/decoder.rt"),
    b("s1-utf8-export-name", 1, "framing", "Length-prefixed UTF-8 identifier validator for imports & exports", ["s1-leb128-u32"],
      "proved_day0", "pub fn decode_name(bytes: &[u8], pos: usize) -> Option<(Vec<u8>, usize)>",
      "pos ≤ length bytes.now", "ValidUtf8NameSlice bytes.now pos result", "crates/verified_wasm_core/src/decoder.rt"),
    b("s1-valtype-decoder", 1, "sections", "Value type byte decoder (i32, i64, f32, f64, v128)", ["s1-cursor-bounds"],
      "proved_day0", "pub fn decode_valtype(b: u8) -> Option<WasmValType>",
      "⊤", "MatchesSpecValType b result", "crates/verified_wasm_core/src/decoder.rt"),
    b("s1-limits-decoder", 1, "sections", "Limits flag (0x00/0x01) min/max decoder & range bound check", ["s1-leb128-u32"],
      "proved_day0", "pub fn decode_limits(bytes: &[u8], pos: usize, max_bound: u32) -> Option<(WasmLimits, usize)>",
      "pos ≤ length bytes.now", "ValidSpecLimits max_bound result", "crates/verified_wasm_core/src/decoder.rt"),
    b("s1-type-section", 1, "sections", "Section 1 (Type): 0x60 functype vector decoder with OOM cap", ["s1-section-ordering", "s1-valtype-decoder", "s1-leb128-u32"],
      "proved_day0", "pub fn decode_type_section(bytes: &[u8], start: usize, end: usize) -> Option<Vec<WasmFuncType>>",
      "start ≤ end × end ≤ length bytes.now", "ExactTypeSection bytes.now start end result", "crates/verified_wasm_core/src/decoder.rt"),
    b("s1-import-section", 1, "sections", "Section 2 (Import): module/field UTF-8 names & import descriptor decoder", ["s1-section-ordering", "s1-utf8-export-name", "s1-limits-decoder"],
      "open_bounty", "pub fn decode_import_section(bytes: &[u8], start: usize, end: usize) -> Option<Vec<WasmImport>>",
      "start ≤ end × end ≤ length bytes.now", "ExactImportSection bytes.now start end result"),
    b("s1-func-section", 1, "sections", "Section 3 (Function): signature type-index vector decoder", ["s1-section-ordering", "s1-type-section"],
      "proved_day0", "pub fn decode_func_section(bytes: &[u8], start: usize, end: usize) -> Option<Vec<u32>>",
      "start ≤ end × end ≤ length bytes.now", "ExactFuncSection bytes.now start end result", "crates/verified_wasm_core/src/decoder.rt"),
    b("s1-table-section", 1, "sections", "Section 4 (Table): funcref/externref table limits decoder", ["s1-section-ordering", "s1-limits-decoder"],
      "open_bounty", "pub fn decode_table_section(bytes: &[u8], start: usize, end: usize) -> Option<Vec<WasmTableType>>",
      "start ≤ end × end ≤ length bytes.now", "ExactTableSection bytes.now start end result"),
    b("s1-memory-section", 1, "sections", "Section 5 (Memory): linear memory 64KiB page limits (<= 65536) decoder", ["s1-section-ordering", "s1-limits-decoder"],
      "proved_day0", "pub fn decode_memory_section(bytes: &[u8], start: usize, end: usize) -> Option<Vec<WasmLimits>>",
      "start ≤ end × end ≤ length bytes.now", "ExactMemorySection bytes.now start end result", "crates/verified_wasm_core/src/decoder.rt"),
    b("s1-global-section", 1, "sections", "Section 6 (Global): mutability flag & constant init-expr validator", ["s1-section-ordering", "s1-valtype-decoder", "s1-leb128-s32", "s1-leb128-s64"],
      "open_bounty", "pub fn decode_global_section(bytes: &[u8], start: usize, end: usize) -> Option<Vec<WasmGlobal>>",
      "start ≤ end × end ≤ length bytes.now", "ExactGlobalSection bytes.now start end result"),
    b("s1-export-section", 1, "sections", "Section 7 (Export): duplicate-free export table & index decoder", ["s1-section-ordering", "s1-utf8-export-name"],
      "proved_day0", "pub fn decode_export_section(bytes: &[u8], start: usize, end: usize) -> Option<Vec<WasmExport>>",
      "start ≤ end × end ≤ length bytes.now", "ExactExportSection bytes.now start end result", "crates/verified_wasm_core/src/decoder.rt"),
    b("s1-start-section", 1, "sections", "Section 8 (Start): void-signature start function index validator", ["s1-section-ordering", "s1-func-section"],
      "open_bounty", "pub fn decode_start_section(bytes: &[u8], start: usize, end: usize) -> Option<u32>",
      "start ≤ end × end ≤ length bytes.now", "ValidStartFunc result"),
    b("s1-element-section", 1, "sections", "Section 9 (Element): active/passive funcref table initializer decoder", ["s1-table-section", "s1-func-section"],
      "open_bounty", "pub fn decode_element_section(bytes: &[u8], start: usize, end: usize) -> Option<Vec<WasmElemSeg>>",
      "start ≤ end × end ≤ length bytes.now", "ExactElemSection bytes.now start end result"),
    b("s1-locals-rle-decoder", 1, "sections", "Code body compressed locals (count, valtype) overflow-checked expander", ["s1-leb128-u32", "s1-valtype-decoder"],
      "proved_day0", "pub fn decode_CompressedLocals(bytes: &[u8], pos: usize, end: usize) -> Option<(Vec<WasmValType>, usize)>",
      "pos ≤ end × end ≤ length bytes.now", "BoundedLocalsVec result", "crates/verified_wasm_core/src/decoder.rt"),
    b("s1-memarg-decoder", 1, "sections", "Memory immediate (align_log2, offset_u32) decoder & natural alignment check", ["s1-leb128-u32"],
      "proved_day0", "pub fn decode_memarg(bytes: &[u8], pos: usize, max_align: u32) -> Option<(WasmMemArg, usize)>",
      "pos ≤ length bytes.now", "ValidMemArg max_align result", "crates/verified_wasm_core/src/decoder.rt"),
    b("s1-instr-core-decoder", 1, "sections", "Core integer, local, memory & structured control-flow bytecode parser",
      ["s1-leb128-u32", "s1-leb128-s32", "s1-leb128-s64", "s1-leb128-s33-blocktype", "s1-memarg-decoder"],
      "proved_day0", "pub fn decode_instr_seq(bytes: &[u8], pos: usize, end: usize) -> Option<(Vec<WasmInstr>, usize)>",
      "pos ≤ end × end ≤ length bytes.now", "DecodesToSpecInstrSeq bytes.now pos end result", "crates/verified_wasm_core/src/decoder.rt"),
    b("s1-instr-float-decoder", 1, "sections", "IEEE-754 f32/f64 constant & arithmetic opcode decoder", ["s1-instr-core-decoder"],
      "open_bounty", "pub fn decode_float_opcode(op: u8, bytes: &[u8], pos: usize) -> Option<(WasmInstr, usize)>",
      "pos ≤ length bytes.now", "ValidFloatOpcode op bytes.now pos result"),
    b("s1-instr-simd-prefix-decoder", 1, "sections", "0xFD prefix LEB128 v128 SIMD opcode & lane-index decoder", ["s1-instr-core-decoder"],
      "open_bounty", "pub fn decode_simd_opcode(bytes: &[u8], pos: usize) -> Option<(WasmInstr, usize)>",
      "pos ≤ length bytes.now", "ValidSimdOpcode bytes.now pos result"),
    b("s1-code-section", 1, "sections", "Section 10 (Code): function body framing, locals & 0x0B end-delimiter decoder",
      ["s1-section-ordering", "s1-func-section", "s1-locals-rle-decoder", "s1-instr-core-decoder"],
      "proved_day0", "pub fn decode_code_section(bytes: &[u8], start: usize, end: usize) -> Option<Vec<WasmCodeBody>>",
      "start ≤ end × end ≤ length bytes.now", "ExactCodeSection bytes.now start end result", "crates/verified_wasm_core/src/decoder.rt"),
    b("s1-data-section", 1, "sections", "Section 11 (Data): active memory offset init-expr & byte segment decoder",
      ["s1-section-ordering", "s1-memory-section", "s1-leb128-s32", "s1-leb128-u32"],
      "proved_day0", "pub fn decode_data_section(bytes: &[u8], start: usize, end: usize) -> Option<Vec<WasmDataSeg>>",
      "start ≤ end × end ≤ length bytes.now", "ExactDataSection bytes.now start end result", "crates/verified_wasm_core/src/decoder.rt"),
    b("s1-datacount-section", 1, "sections", "Section 12 (DataCount): bulk-memory segment count consistency check", ["s1-section-ordering", "s1-leb128-u32"],
      "open_bounty", "pub fn decode_datacount_section(bytes: &[u8], start: usize, end: usize) -> Option<u32>",
      "start ≤ end × end ≤ length bytes.now", "ExactDataCount bytes.now start end result"),
    b("s1-poly-operand-stack", 1, "typechecker", "Polymorphic operand-stack abstract state (pop_one, pop_any, push_list, finish_frame)", ["s1-valtype-decoder"],
      "proved_day0", "pub fn stack_step_sig(st: &mut PolyStack, params: &[WasmValType], results: &[WasmValType]) -> bool",
      "⊤", "MatchesSpecStepSig st.old params.now results.now st.new result", "crates/verified_wasm_core/src/validator.rt"),
    b("s1-ctrl-label-stack", 1, "typechecker", "Structured control-frame label stack (block/loop/if label arity & loop entry typing)", ["s1-poly-operand-stack", "s1-leb128-s33-blocktype"],
      "proved_day0", "pub fn resolve_label_arity(labels: &[Vec<WasmValType>], depth: u32) -> Option<&[WasmValType]>",
      "⊤", "MatchesSpecLabelLookup labels.now depth result", "crates/verified_wasm_core/src/validator.rt"),
    b("s1-typecheck-alu-locals", 1, "typechecker", "Typechecker for i32/i64 ALU, comparisons, conversions & local.get/set/tee", ["s1-poly-operand-stack"],
      "proved_day0", "pub fn check_alu_or_local(ctx: &ValContext, ins: &WasmInstr, st: &mut PolyStack) -> bool",
      "⊤", "SoundAluLocalTyping ctx.now ins.now st.old st.new result", "crates/verified_wasm_core/src/validator.rt"),
    b("s1-typecheck-memory", 1, "typechecker", "Typechecker for linear-memory load/store alignment & memory-existence check", ["s1-poly-operand-stack", "s1-memory-section", "s1-memarg-decoder"],
      "proved_day0", "pub fn check_mem_instr(ctx: &ValContext, ins: &WasmInstr, st: &mut PolyStack) -> bool",
      "⊤", "SoundMemTyping ctx.now ins.now st.old st.new result", "crates/verified_wasm_core/src/validator.rt"),
    b("s1-typecheck-control-calls", 1, "typechecker", "Typechecker for block/loop/if/else/br/br_if/return/unreachable/call & stack polymorphism",
      ["s1-ctrl-label-stack", "s1-typecheck-alu-locals", "s1-typecheck-memory"],
      "proved_day0", "pub fn check_func_body(ctx: &ValContext, body: &[WasmInstr], ret: &[WasmValType]) -> bool",
      "⊤", "result ≡ true → VerifiedWasmSpec.Validation.TypedInstrs (to_spec_ctx ctx.now) (to_spec_seq body.now) [] (to_spec_tys ret.now)", "crates/verified_wasm_core/src/validator.rt"),
    b("s1-typecheck-br-table-indirect", 1, "typechecker", "Typechecker for br_table Homogeneous label-arity & call_indirect table check", ["s1-typecheck-control-calls", "s1-table-section"],
      "open_bounty", "pub fn check_br_table(ctx: &ValContext, targets: &[u32], default_lbl: u32, st: &mut PolyStack) -> bool",
      "⊤", "SoundBrTableTyping ctx.now targets.now default_lbl st.old st.new result"),
    b("s1-module-validator", 1, "typechecker", "End-to-end W3C module decoder + validator soundness compositor (wasmparser replacement)",
      ["s1-type-section", "s1-func-section", "s1-memory-section", "s1-export-section", "s1-code-section", "s1-data-section", "s1-typecheck-control-calls"],
      "proved_day0", "pub fn decode_and_validate_module(wasm: &[u8]) -> Result<VerifiedModule, DecodeValidateErr>",
      "⊤", "IsOk result → VerifiedWasmSpec.Validation.validate_module (to_spec_mod (unwrap result)) ≡ true", "crates/verified_wasm_core/src/validator.rt"),
    b("s1-config-floats-gate", 1, "typechecker", "Deterministic `EngineConfig` (`wasm_floats_enabled` & `max_memory_pages`) validator gate",
      ["s1-module-validator"], "proved_day0",
      "pub fn validate_module_with_config(cfg: &EngineConfig, m: &DecodedModule) -> Result<(), DecodeValidateErr>",
      "cfg.max_memory_pages <= 65536", "result.is_ok() == validate_module_cfg (to_spec_cfg cfg) (to_spec_mod m)",
      "crates/verified_wasm_core/src/validator.rt"),

    # =========================================================================
    # STAGE 2 — Verified Deterministic Interpreter & C-ABI (56 bricks)
    # =========================================================================
    b("s2-fuel-meter", 2, "fuel-memory", "Exact monotonic deterministic fuel counter (`fuel == 0` -> OutOfFuel)", ["s1-module-validator"],
      "proved_day0", "pub fn consume_fuel(fuel: &mut u64) -> Result<(), WasmTrap>",
      "⊤", "(fuel.old ≡ 0 → result ≡ Err WasmTrap::OutOfFuel × fuel.new ≡ 0) × (fuel.old > 0 → result ≡ Ok () × fuel.new + 1 ≡ fuel.old)", "crates/verified_wasm_core/src/interp.rt"),
    b("s2-mem-alloc-init", 2, "fuel-memory", "Deterministic zeroed 64KiB page allocator & active data-segment loader", ["s1-module-validator"],
      "proved_day0", "pub fn init_linear_memory(mod_ref: &VerifiedModule, max_pages: u32) -> Result<Vec<u8>, WasmTrap>",
      "max_pages ≤ 65536", "ValidInitialMemory mod_ref.now max_pages result", "crates/verified_wasm_core/src/interp.rt"),
    b("s2-mem-ea-guard", 2, "fuel-memory", "64-bit zero-wraparound effective address (`u64(base) + u64(offset) + width <= len`) check", ["s2-mem-alloc-init"],
      "proved_day0", "pub fn check_ea(mem_len: usize, base: u32, offset: u32, width: usize) -> Result<usize, WasmTrap>",
      "width ≤ 16", "MatchesSpecEffectiveAddr mem_len base offset width result", "crates/verified_wasm_core/src/interp.rt"),
    b("s2-mem-load-i32", 2, "fuel-memory", "Verified little-endian i32.load with deterministic OutOfBoundsMemory trap", ["s2-mem-ea-guard"],
      "proved_day0", "pub fn exec_i32_load(mem: &[u8], base: u32, offset: u32) -> Result<u32, WasmTrap>",
      "⊤", "MatchesSpecMemLoad32 mem.now base offset result", "crates/verified_wasm_core/src/interp.rt"),
    b("s2-mem-store-i32", 2, "fuel-memory", "Verified little-endian i32.store preserving memory on OOB trap", ["s2-mem-ea-guard"],
      "proved_day0", "pub fn exec_i32_store(mem: &mut [u8], base: u32, offset: u32, val: u32) -> Result<(), WasmTrap>",
      "⊤", "MatchesSpecMemStore32 mem.old base offset val mem.new result", "crates/verified_wasm_core/src/interp.rt"),
    b("s2-mem-load8-store8", 2, "fuel-memory", "Sub-word i32.load8_u / i32.load8_s / i32.store8 byte accessors", ["s2-mem-ea-guard"],
      "proved_day0", "pub fn exec_i32_load8_u(mem: &[u8], base: u32, offset: u32) -> Result<u32, WasmTrap>",
      "⊤", "MatchesSpecMemLoad8U mem.now base offset result", "crates/verified_wasm_core/src/interp.rt"),
    b("s2-mem-load16-store16", 2, "fuel-memory", "Sub-word i32.load16_u / i32.load16_s / i32.store16 16-bit accessors", ["s2-mem-ea-guard"],
      "open_bounty", "pub fn exec_i32_load16_s(mem: &[u8], base: u32, offset: u32) -> Result<u32, WasmTrap>",
      "⊤", "MatchesSpecMemLoad16S mem.now base offset result"),
    b("s2-mem-load64-store64", 2, "fuel-memory", "Verified little-endian i64.load / i64.store & 32-bit sign/zero extending loads", ["s2-mem-ea-guard"],
      "proved_day0", "pub fn exec_i64_load(mem: &[u8], base: u32, offset: u32) -> Result<u64, WasmTrap>",
      "⊤", "MatchesSpecMemLoad64 mem.now base offset result", "crates/verified_wasm_core/src/interp.rt"),
    b("s2-mem-size-grow", 2, "fuel-memory", "Deterministic memory.size & page-capped memory.grow (`-1` on limit refusal)", ["s2-mem-alloc-init"],
      "proved_day0", "pub fn exec_memory_grow(mem: &mut Vec<u8>, delta_pages: u32, max_pages: u32) -> u32",
      "max_pages ≤ 4096", "MatchesSpecMemGrow mem.old delta_pages max_pages mem.new result", "crates/verified_wasm_core/src/interp.rt"),
    b("s2-mem-bulk-copy-fill", 2, "fuel-memory", "Bulk-memory `memory.copy` & `memory.fill` overlapping-range semantics", ["s2-mem-ea-guard"],
      "open_bounty", "pub fn exec_memory_copy(mem: &mut [u8], dst: u32, src: u32, len: u32) -> Result<(), WasmTrap>",
      "⊤", "MatchesSpecMemoryCopy mem.old dst src len mem.new result"),

    # i32 ALU & Comparisons
    b("s2-i32-add-sub-mul", 2, "i32-alu", "Wrapping 32-bit i32.add, i32.sub, i32.mul", ["s1-module-validator"],
      "proved_day0", "pub fn i32_add_sub_mul(op: u8, a: u32, b: u32) -> u32",
      "op < 3", "MatchesSpecI32AddSubMul op a b result", "crates/verified_wasm_core/src/interp.rt"),
    b("s2-i32-div-s", 2, "i32-alu", "Signed i32.div_s with DivByZero & INT_MIN / -1 IntegerOverflow traps", ["s1-module-validator"],
      "proved_day0", "pub fn exec_i32_div_s(a: u32, b: u32) -> Result<u32, WasmTrap>",
      "⊤", "MatchesSpecResult (eval_i32_binop I32BinOp.div_s (a # 32) (b # 32)) result", "crates/verified_wasm_core/src/interp.rt"),
    b("s2-i32-div-u", 2, "i32-alu", "Unsigned i32.div_u with DivByZero trap", ["s1-module-validator"],
      "proved_day0", "pub fn exec_i32_div_u(a: u32, b: u32) -> Result<u32, WasmTrap>",
      "⊤", "MatchesSpecResult (eval_i32_binop I32BinOp.div_u (a # 32) (b # 32)) result", "crates/verified_wasm_core/src/interp.rt"),
    b("s2-i32-rem-s", 2, "i32-alu", "Signed i32.rem_s with DivByZero trap & non-trapping INT_MIN % -1 == 0", ["s1-module-validator"],
      "proved_day0", "pub fn exec_i32_rem_s(a: u32, b: u32) -> Result<u32, WasmTrap>",
      "⊤", "MatchesSpecResult (eval_i32_binop I32BinOp.rem_s (a # 32) (b # 32)) result", "crates/verified_wasm_core/src/interp.rt"),
    b("s2-i32-rem-u", 2, "i32-alu", "Unsigned i32.rem_u with DivByZero trap", ["s1-module-validator"],
      "proved_day0", "pub fn exec_i32_rem_u(a: u32, b: u32) -> Result<u32, WasmTrap>",
      "⊤", "MatchesSpecResult (eval_i32_binop I32BinOp.rem_u (a # 32) (b # 32)) result", "crates/verified_wasm_core/src/interp.rt"),
    b("s2-i32-bitwise", 2, "i32-alu", "32-bit bitwise i32.and, i32.or, i32.xor", ["s1-module-validator"],
      "proved_day0", "pub fn i32_bitwise(op: u8, a: u32, b: u32) -> u32",
      "op < 3", "MatchesSpecI32Bitwise op a b result", "crates/verified_wasm_core/src/interp.rt"),
    b("s2-i32-shifts", 2, "i32-alu", "Modulo-32 masked i32.shl, i32.shr_s, i32.shr_u", ["s1-module-validator"],
      "proved_day0", "pub fn i32_shift(op: u8, a: u32, b: u32) -> u32",
      "op < 3", "MatchesSpecI32Shift op a b result", "crates/verified_wasm_core/src/interp.rt"),
    b("s2-i32-rotates", 2, "i32-alu", "Modulo-32 masked i32.rotl & i32.rotr (used in SHA-256 & Blake2s!)", ["s2-i32-shifts"],
      "proved_day0", "pub fn i32_rotate(is_right: bool, a: u32, b: u32) -> u32",
      "⊤", "MatchesSpecI32Rotate is_right a b result", "crates/verified_wasm_core/src/interp.rt"),
    b("s2-i32-bitcount", 2, "i32-alu", "32-bit unary i32.clz, i32.ctz, i32.popcnt", ["s1-module-validator"],
      "proved_day0", "pub fn i32_unop(op: u8, a: u32) -> u32",
      "op < 3", "MatchesSpecI32Unop op a result", "crates/verified_wasm_core/src/interp.rt"),
    b("s2-i32-comparisons", 2, "i32-alu", "32-bit i32.eqz & all 10 signed/unsigned relational ops (eq..ge_u)", ["s1-module-validator"],
      "proved_day0", "pub fn i32_relop(op: u8, a: u32, b: u32) -> u32",
      "op < 10", "MatchesSpecI32Relop op a b result", "crates/verified_wasm_core/src/interp.rt"),

    # i64 ALU & Conversions
    b("s2-i64-add-sub-mul", 2, "i64-alu", "Wrapping 64-bit i64.add, i64.sub, i64.mul", ["s1-module-validator"],
      "proved_day0", "pub fn i64_add_sub_mul(op: u8, a: u64, b: u64) -> u64",
      "op < 3", "MatchesSpecI64AddSubMul op a b result", "crates/verified_wasm_core/src/interp.rt"),
    b("s2-i64-div-rem-s", 2, "i64-alu", "Signed 64-bit i64.div_s & i64.rem_s with INT64_MIN / -1 trap & rem 0", ["s1-module-validator"],
      "proved_day0", "pub fn exec_i64_div_s(a: u64, b: u64) -> Result<u64, WasmTrap>",
      "⊤", "MatchesSpecResult (eval_i64_binop I64BinOp.div_s (a # 64) (b # 64)) result", "crates/verified_wasm_core/src/interp.rt"),
    b("s2-i64-div-rem-u", 2, "i64-alu", "Unsigned 64-bit i64.div_u & i64.rem_u with DivByZero trap", ["s1-module-validator"],
      "proved_day0", "pub fn exec_i64_div_u(a: u64, b: u64) -> Result<u64, WasmTrap>",
      "⊤", "MatchesSpecResult (eval_i64_binop I64BinOp.div_u (a # 64) (b # 64)) result", "crates/verified_wasm_core/src/interp.rt"),
    b("s2-i64-bitwise-shifts", 2, "i64-alu", "64-bit i64.and/or/xor & modulo-64 masked i64.shl/shr_s/shr_u/rotl/rotr", ["s1-module-validator"],
      "proved_day0", "pub fn i64_shift(op: u8, a: u64, b: u64) -> u64",
      "op < 5", "MatchesSpecI64Shift op a b result", "crates/verified_wasm_core/src/interp.rt"),
    b("s2-i64-bitcount", 2, "i64-alu", "64-bit unary i64.clz, i64.ctz, i64.popcnt", ["s1-module-validator"],
      "proved_day0", "pub fn i64_unop(op: u8, a: u64) -> u64",
      "op < 3", "MatchesSpecI64Unop op a result", "crates/verified_wasm_core/src/interp.rt"),
    b("s2-i64-comparisons", 2, "i64-alu", "64-bit i64.eqz & all 10 signed/unsigned relational ops returning i32 (0/1)", ["s1-module-validator"],
      "proved_day0", "pub fn i64_relop(op: u8, a: u64, b: u64) -> u32",
      "op < 10", "MatchesSpecI64Relop op a b result", "crates/verified_wasm_core/src/interp.rt"),
    b("s2-int-conversions", 2, "i64-alu", "Integer width conversions: i32.wrap_i64, i64.extend_i32_s, i64.extend_i32_u", ["s2-i32-add-sub-mul", "s2-i64-add-sub-mul"],
      "proved_day0", "pub fn extend_i32_s(a: u32) -> u64",
      "⊤", "(result # 64) ≡ Bits.sext 64 (a # 32)", "crates/verified_wasm_core/src/interp.rt"),
    b("s2-sign-ext-ops", 2, "i64-alu", "In-register sign-extension ops (`i32.extend8_s`, `i32.extend16_s`, `i64.extend8/16/32_s`)", ["s2-int-conversions"],
      "open_bounty", "pub fn i32_extend8_s(a: u32) -> u32",
      "⊤", "(result # 32) ≡ Bits.sext 32 (Bits.zext 8 (a # 32))"),

    # Canonical-NaN Floating Point (12 bricks)
    b("s2-f32-canon-nan", 2, "canonical-nan-fp", "Bit-exact f32 canonical quiet-NaN normalizer (`0x7FC00000`)", ["s1-module-validator"],
      "proved_day0", "pub fn canonicalize_f32_bits(bits: u32) -> u32",
      "⊤", "(result # 32) ≡ VerifiedWasmSpec.Semantics.canonicalize_f32 (bits # 32)", "crates/verified_wasm_core/src/interp.rt"),
    b("s2-f64-canon-nan", 2, "canonical-nan-fp", "Bit-exact f64 canonical quiet-NaN normalizer (`0x7FF8000000000000`)", ["s1-module-validator"],
      "proved_day0", "pub fn canonicalize_f64_bits(bits: u64) -> u64",
      "⊤", "(result # 64) ≡ VerifiedWasmSpec.Semantics.canonicalize_f64 (bits # 64)", "crates/verified_wasm_core/src/interp.rt"),
    b("s2-f32-abs-neg-copysign", 2, "canonical-nan-fp", "Bitwise IEEE-754 f32.abs, f32.neg, f32.copysign", ["s2-f32-canon-nan"],
      "open_bounty", "pub fn f32_copysign_bits(a: u32, b: u32) -> u32",
      "⊤", "MatchesIeee754F32Copysign a b result"),
    b("s2-f64-abs-neg-copysign", 2, "canonical-nan-fp", "Bitwise IEEE-754 f64.abs, f64.neg, f64.copysign", ["s2-f64-canon-nan"],
      "open_bounty", "pub fn f64_copysign_bits(a: u64, b: u64) -> u64",
      "⊤", "MatchesIeee754F64Copysign a b result"),
    b("s2-f32-add-sub", 2, "canonical-nan-fp", "Deterministic round-to-nearest-even f32.add & f32.sub with canonical NaN", ["s2-f32-canon-nan"],
      "open_bounty", "pub fn f32_add_det(a: u32, b: u32) -> u32",
      "⊤", "CanonicalNanF32Add a b result"),
    b("s2-f32-mul-div-sqrt", 2, "canonical-nan-fp", "Deterministic round-to-nearest-even f32.mul, f32.div & f32.sqrt with canonical NaN", ["s2-f32-canon-nan"],
      "open_bounty", "pub fn f32_mul_det(a: u32, b: u32) -> u32",
      "⊤", "CanonicalNanF32Mul a b result"),
    b("s2-f32-min-max-round", 2, "canonical-nan-fp", "W3C `-0.0 < +0.0` & NaN-propagating f32.min, f32.max, ceil/floor/trunc/nearest", ["s2-f32-canon-nan"],
      "open_bounty", "pub fn f32_min_det(a: u32, b: u32) -> u32",
      "⊤", "CanonicalNanF32Min a b result"),
    b("s2-f32-comparisons", 2, "canonical-nan-fp", "IEEE-754 unordered-NaN f32.eq, ne, lt, gt, le, ge", ["s2-f32-canon-nan"],
      "open_bounty", "pub fn f32_relop_det(op: u8, a: u32, b: u32) -> u32",
      "op < 6", "MatchesIeee754F32Relop op a b result"),
    b("s2-f64-add-sub", 2, "canonical-nan-fp", "Deterministic round-to-nearest-even f64.add & f64.sub with canonical NaN", ["s2-f64-canon-nan"],
      "open_bounty", "pub fn f64_add_det(a: u64, b: u64) -> u64",
      "⊤", "CanonicalNanF64Add a b result"),
    b("s2-f64-mul-div-sqrt", 2, "canonical-nan-fp", "Deterministic round-to-nearest-even f64.mul, f64.div & f64.sqrt with canonical NaN", ["s2-f64-canon-nan"],
      "open_bounty", "pub fn f64_mul_det(a: u64, b: u64) -> u64",
      "⊤", "CanonicalNanF64Mul a b result"),
    b("s2-f64-min-max-round", 2, "canonical-nan-fp", "W3C `-0.0 < +0.0` & NaN-propagating f64.min, f64.max, ceil/floor/trunc/nearest", ["s2-f64-canon-nan"],
      "open_bounty", "pub fn f64_min_det(a: u64, b: u64) -> u64",
      "⊤", "CanonicalNanF64Min a b result"),
    b("s2-f64-comparisons", 2, "canonical-nan-fp", "IEEE-754 unordered-NaN f64.eq, ne, lt, gt, le, ge", ["s2-f64-canon-nan"],
      "open_bounty", "pub fn f64_relop_det(op: u8, a: u64, b: u64) -> u32",
      "op < 6", "MatchesIeee754F64Relop op a b result"),
    b("s2-float-int-conversions", 2, "canonical-nan-fp", "Trapping & saturating (`trunc_sat`) float <-> int conversions & reinterprets",
      ["s2-f32-canon-nan", "s2-f64-canon-nan", "s2-int-conversions"],
      "open_bounty", "pub fn i32_trunc_f64_s(bits: u64) -> Result<u32, WasmTrap>",
      "⊤", "MatchesW3CTruncF64S bits result"),

    # Locals, Globals, Tables, Control Flow, Calls & C-ABI (15 bricks)
    b("s2-locals-frame", 2, "control-calls", "Function activation frame with zero-initialized locals & local.get/set/tee", ["s1-module-validator"],
      "proved_day0", "pub fn local_get(locals: &[WasmRuntimeVal], idx: usize) -> Option<WasmRuntimeVal>",
      "⊤", "MatchesSpecLocalGet locals.now idx result", "crates/verified_wasm_core/src/interp.rt"),
    b("s2-parametric-ops", 2, "control-calls", "Operand-stack `drop`, `select`, `nop`, and `unreachable` trap", ["s2-locals-frame"],
      "proved_day0", "pub fn exec_select(v1: WasmRuntimeVal, v2: WasmRuntimeVal, cond: u32) -> WasmRuntimeVal",
      "⊤", "result ≡ (cond (cond ≠ 0) v1 v2)", "crates/verified_wasm_core/src/interp.rt"),
    b("s2-globals-store", 2, "control-calls", "Module global store & mutable global.get / global.set", ["s1-global-section", "s2-locals-frame"],
      "open_bounty", "pub fn global_set(globals: &mut [WasmRuntimeVal], idx: usize, val: WasmRuntimeVal) -> bool",
      "⊤", "MatchesSpecGlobalSet globals.old idx val globals.new result"),
    b("s2-ctrl-block-if", 2, "control-calls", "Structured `block` & `if`/`else` frame entry, normal exit & arity unwinding", ["s2-fuel-meter", "s2-locals-frame"],
      "proved_day0", "pub fn enter_block(ctrls: &mut Vec<RuntimeCtrl>, arity: usize, stack_base: usize, target_pc: usize)",
      "⊤", "PushesBlockCtrl ctrls.old arity stack_base target_pc ctrls.new", "crates/verified_wasm_core/src/interp.rt"),
    b("s2-ctrl-loop-br", 2, "control-calls", "Structured `loop` backedge & `br` / `br_if` multi-level label unwinding", ["s2-ctrl-block-if"],
      "proved_day0", "pub fn unwind_br(depth: u32, stack: &mut Vec<WasmRuntimeVal>, ctrls: &mut Vec<RuntimeCtrl>) -> Option<usize>",
      "⊤", "MatchesSpecUnwindBranch depth stack.old ctrls.old stack.new ctrls.new result", "crates/verified_wasm_core/src/interp.rt"),
    b("s2-ctrl-br-table", 2, "control-calls", "Indexed `br_table` target clamping & O(1) jump-table dispatch", ["s2-ctrl-loop-br", "s1-typecheck-br-table-indirect"],
      "open_bounty", "pub fn dispatch_br_table(idx: u32, targets: &[u32], default_lbl: u32) -> u32",
      "⊤", "MatchesSpecBrTableSelect idx targets.now default_lbl result"),
    b("s2-call-frame-stack", 2, "control-calls", "Direct `call` & `return` activation stack with `MAX_CALL_DEPTH = 64` guard", ["s2-ctrl-loop-br"],
      "proved_day0", "pub fn push_call_frame(depth: usize) -> Result<usize, WasmTrap>",
      "⊤", "(depth ≥ 64 → result ≡ Err WasmTrap::CallStackExhausted) × (depth < 64 → result ≡ Ok (depth + 1))", "crates/verified_wasm_core/src/interp.rt"),
    b("s2-tables-call-indirect", 2, "control-calls", "Funcref table lookup & dynamic `call_indirect` structural signature check",
      ["s2-call-frame-stack", "s1-table-section", "s1-element-section"],
      "open_bounty", "pub fn resolve_call_indirect(table: &[Option<u32>], elem_idx: u32, expected_sig: &WasmFuncType) -> Result<u32, WasmTrap>",
      "⊤", "MatchesSpecCallIndirect table.now elem_idx expected_sig.now result"),
    b("s2-host-import-trampoline", 2, "control-calls", "Deterministic metered host-import callback trampoline & memory-reborrow guard",
      ["s2-call-frame-stack", "s1-import-section"],
      "open_bounty", "pub fn invoke_host_import(host_id: u32, args: &[WasmRuntimeVal], mem: &mut [u8], fuel: &mut u64) -> Result<Option<WasmRuntimeVal>, WasmTrap>",
      "⊤", "FuelMonotonicHostCall fuel.old fuel.new result"),
    b("s2-interp-step-engine", 2, "control-calls", "Complete fuel-metered Stage 2 reference interpreter loop (`wasmi` replacement)",
      ["s2-fuel-meter", "s2-mem-load-i32", "s2-mem-store-i32", "s2-mem-load8-store8", "s2-i32-div-s", "s2-i32-rotates", "s2-i64-div-rem-s", "s2-call-frame-stack"],
      "proved_day0", "pub fn interpret_exported(inst: &mut VerifiedInstance, func_idx: usize, args: &[WasmRuntimeVal], fuel: u64) -> MeteredReceipt",
      "ValidInstance inst.old", "MatchesSpecRunMetered fuel inst.old func_idx args.now inst.new result", "crates/verified_wasm_core/src/interp.rt"),
    b("s2-export-lookup", 2, "c-abi", "Exported function & linear-memory lookup by UTF-8 name", ["s1-export-section", "s2-interp-step-engine"],
      "proved_day0", "pub fn find_exported_func(mod_ref: &VerifiedModule, name: &[u8]) -> Option<usize>",
      "⊤", "MatchesSpecExportLookup mod_ref.now name.now result", "crates/verified_wasm_core/src/interp.rt"),
    b("s2-cabi-validate", 2, "c-abi", "C-ABI `verified_wasm_validate(wasm_ptr, wasm_len)` safe FFI boundary", ["s1-module-validator"],
      "proved_day0", "pub extern \"C\" fn verified_wasm_validate(ptr: *const u8, len: usize) -> i32",
      "ValidReadSlice ptr len", "result ≡ 0 ↔ ValidWasmBytes ptr len", "crates/verified_wasm_ffi/src/lib.rt"),
    b("s2-cabi-instantiate", 2, "c-abi", "C-ABI `verified_wasm_instantiate(wasm_ptr, wasm_len, max_pages)` opaque handle constructor",
      ["s2-mem-alloc-init", "s2-cabi-validate"],
      "proved_day0", "pub extern \"C\" fn verified_wasm_instantiate(ptr: *const u8, len: usize, max_pages: u32, err_out: *mut i32) -> *mut VerifiedHandle",
      "ValidReadSlice ptr len", "ValidOpaqueHandleOrNull result err_out", "crates/verified_wasm_ffi/src/lib.rt"),
    b("s2-cabi-call-metered", 2, "c-abi", "C-ABI `verified_wasm_call_metered` returning deterministic result, trap code & remaining fuel",
      ["s2-interp-step-engine", "s2-export-lookup", "s2-cabi-instantiate"],
      "proved_day0", "pub extern \"C\" fn verified_wasm_call_metered(h: *mut VerifiedHandle, name_ptr: *const u8, name_len: usize, args_ptr: *const u64, args_len: usize, fuel: u64, out: *mut CExecReceipt) -> i32",
      "ValidHandle h", "ReceiptMatchesRunMetered h fuel out result", "crates/verified_wasm_ffi/src/lib.rt"),
    b("s2-cabi-memory-slice", 2, "c-abi", "C-ABI `verified_wasm_memory_slice` & `verified_wasm_write_memory` zero-copy guest linear-memory slice access",
      ["s2-cabi-instantiate"],
      "proved_day0", "pub extern \"C\" fn verified_wasm_memory_slice(h: *const VerifiedHandle, len_out: *mut usize) -> *const u8",
      "ValidHandle h", "SliceSpansExactGuestMemory h result len_out", "crates/verified_wasm_ffi/src/lib.rt"),

    # =========================================================================
    # STAGE 3 — Verified Single-Pass x86-64 Baseline JIT (56 bricks)
    # =========================================================================
    b("s3-x86-reg-modrm", 3, "x86-encoder", "Verified low-GPR (RAX..RDI) ModR/M & SIB byte encoder against `x86-model`", [],
      "proved_day0", "pub fn modrm_reg(reg: X86Reg, rm: X86Reg) -> u8",
      "⊤", "result ≡ 0xC0 + 8 * reg_num reg + reg_num rm", "crates/verified_wasm_core/src/x86_enc.rt"),
    b("s3-x86-le-imm", 3, "x86-encoder", "Verified 32-bit & 64-bit little-endian immediate byte emitter (`Bits.toBytes`)", ["s3-x86-reg-modrm"],
      "proved_day0", "pub fn emit_u32_le(buf: &mut Vec<u8>, val: u32)",
      "⊤", "AppendsLittleEndian32 buf.old val buf.new", "crates/verified_wasm_core/src/x86_enc.rt"),
    b("s3-x86-enc-mov", 3, "x86-encoder", "x86-64 `mov r64,r64`, `mov r32,r32`, `movabs r64,imm64`, `mov r32,imm32` proved in `x86-model`",
      ["s3-x86-reg-modrm", "s3-x86-le-imm"],
      "proved_day0", "pub fn emit_mov64(buf: &mut Vec<u8>, dst: X86Reg, src: X86Reg)",
      "⊤", "DecodesOnX86Model (added_bytes buf.old buf.new) (x86_mov64 dst src)", "crates/verified_wasm_core/src/x86_enc.rt"),
    b("s3-x86-enc-extend-cwd", 3, "x86-encoder", "x86-64 `movsxd r64,r32`, `movzx eax,al`, `cdq`, and `cqo` encoder proved in `x86-model`",
      ["s3-x86-reg-modrm"],
      "proved_day0", "pub fn emit_movsxd(buf: &mut Vec<u8>, dst: X86Reg, src: X86Reg)",
      "⊤", "DecodesOnX86Model (added_bytes buf.old buf.new) (x86_movsxd dst src)", "crates/verified_wasm_core/src/x86_enc.rt"),
    b("s3-x86-enc-alu32", 3, "x86-encoder", "32-bit `add`, `sub`, `and`, `or`, `xor` & `imul r32,r32` encoder proved in `x86-model`",
      ["s3-x86-reg-modrm"],
      "proved_day0", "pub fn emit_alu32(buf: &mut Vec<u8>, op: X86AluOp, dst: X86Reg, src: X86Reg)",
      "⊤", "DecodesOnX86Model (added_bytes buf.old buf.new) (x86_alu32 op dst src)", "crates/verified_wasm_core/src/x86_enc.rt"),
    b("s3-x86-enc-alu64", 3, "x86-encoder", "64-bit `add`, `sub`, `and`, `or`, `xor` & `imul r64,r64` encoder proved in `x86-model`",
      ["s3-x86-reg-modrm"],
      "proved_day0", "pub fn emit_alu64(buf: &mut Vec<u8>, op: X86AluOp, dst: X86Reg, src: X86Reg)",
      "⊤", "DecodesOnX86Model (added_bytes buf.old buf.new) (x86_alu64 op dst src)", "crates/verified_wasm_core/src/x86_enc.rt"),
    b("s3-x86-enc-div-idiv", 3, "x86-encoder", "32/64-bit unsigned `div` & signed `idiv` encoder proved in `x86-model`", ["s3-x86-reg-modrm"],
      "proved_day0", "pub fn emit_div(buf: &mut Vec<u8>, is_64: bool, signed: bool, src: X86Reg)",
      "⊤", "DecodesOnX86ModelDiv (added_bytes buf.old buf.new) is_64 signed src", "crates/verified_wasm_core/src/x86_enc.rt"),
    b("s3-x86-enc-shift-rot", 3, "x86-encoder", "32/64-bit `shl`, `shr`, `sar`, `rol`, `ror` by `CL` encoder proved in `x86-model`", ["s3-x86-reg-modrm"],
      "proved_day0", "pub fn emit_shift_cl(buf: &mut Vec<u8>, is_64: bool, kind: X86ShiftKind, dst: X86Reg)",
      "⊤", "DecodesOnX86ModelShift (added_bytes buf.old buf.new) is_64 kind dst", "crates/verified_wasm_core/src/x86_enc.rt"),
    b("s3-x86-enc-bitscan-popcnt", 3, "x86-encoder", "x86-64-v3 `lzcnt`, `tzcnt`, `popcnt` encoder proved against `X86.Syntax.BitOps`", ["s3-x86-reg-modrm"],
      "open_bounty", "pub fn emit_lzcnt(buf: &mut Vec<u8>, is_64: bool, dst: X86Reg, src: X86Reg)",
      "⊤", "DecodesOnX86ModelLzcnt (added_bytes buf.old buf.new) is_64 dst src"),
    b("s3-x86-enc-cmp-setcc", 3, "x86-encoder", "32/64-bit `cmp`, `test`, and all 10 `setcc al` condition encoders proved in `x86-model`", ["s3-x86-reg-modrm"],
      "proved_day0", "pub fn emit_setcc_al(buf: &mut Vec<u8>, cond: X86Cond)",
      "⊤", "DecodesOnX86Model (added_bytes buf.old buf.new) (x86_setcc_al cond)", "crates/verified_wasm_core/src/x86_enc.rt"),
    b("s3-x86-enc-mem-disp32", 3, "x86-encoder", "64-bit `[rbx + disp32]`, `[rbp + disp32]`, `[rsi + disp32]` context/frame load & store encoders",
      ["s3-x86-reg-modrm", "s3-x86-le-imm"],
      "proved_day0", "pub fn emit_load64_disp32(buf: &mut Vec<u8>, dst: X86Reg, base: X86Reg, disp: i32)",
      "base ≢ X86Reg::Rsp", "DecodesOnX86ModelLoadDisp32 (added_bytes buf.old buf.new) dst base disp", "crates/verified_wasm_core/src/x86_enc.rt"),
    b("s3-x86-enc-sfi-sib", 3, "x86-encoder", "SFI-indexed `[rdx + rax]` 8/32/64-bit guest linear-memory load & store encoders proved in `x86-model`",
      ["s3-x86-reg-modrm"],
      "proved_day0", "pub fn emit_sfi_load32(buf: &mut Vec<u8>)",
      "⊤", "DecodesOnX86Model (added_bytes buf.old buf.new) sfi_load32_instr", "crates/verified_wasm_core/src/x86_enc.rt"),
    b("s3-x86-enc-stack-branch", 3, "x86-encoder", "x86-64 `push`, `pop`, `jmp rel32`, `jcc rel32`, `call rel32`, `ret` encoders proved in `x86-model`",
      ["s3-x86-reg-modrm", "s3-x86-le-imm"],
      "proved_day0", "pub fn emit_jcc_rel32(buf: &mut Vec<u8>, cond: X86Cond, rel32: i32)",
      "⊤", "DecodesOnX86Model (added_bytes buf.old buf.new) (x86_jcc_rel32 cond rel32)", "crates/verified_wasm_core/src/x86_enc.rt"),
    b("s3-x86-enc-sse-avx2-scalar", 3, "x86-encoder", "SSE2/AVX scalar `addss/sd`, `subss/sd`, `mulss/sd`, `divss/sd`, `ucomiss/sd` encoders", ["s3-x86-reg-modrm"],
      "open_bounty", "pub fn emit_sse_float_op(buf: &mut Vec<u8>, is_f64: bool, op: u8, dst_xmm: u8, src_xmm: u8)",
      "dst_xmm < 8 × src_xmm < 8", "DecodesOnX86ModelSimdFloat (added_bytes buf.old buf.new) is_f64 op dst_xmm src_xmm"),

    # SFI Sandbox, ABI, Fuel & Relocation Infrastructure (10 bricks)
    b("s3-abi-vmctx-layout", 3, "sfi-abi", "`#[repr(C)] JitVmCtx` field offset layout (`mem_base`, `mem_len`, `fuel`, `locals_base`, `trap_code`, `result`)",
      ["s3-x86-enc-mem-disp32"],
      "proved_day0", "pub fn vmctx_offset(field: VmCtxField) -> i32",
      "⊤", "ValidVmCtxOffset field result", "crates/verified_wasm_core/src/jit.rt"),
    b("s3-sysv-prologue-epilogue", 3, "sfi-abi", "System V AMD64 entry prologue (`push rbx; push rbp`) & trap/ok epilogue (`pop rbp; pop rbx; ret`)",
      ["s3-x86-enc-mov", "s3-x86-enc-stack-branch", "s3-abi-vmctx-layout"],
      "proved_day0", "pub fn emit_entry_prologue(buf: &mut Vec<u8>)",
      "⊤", "PreservesSysVCalleeSavedAndRsp (added_bytes buf.old buf.new)", "crates/verified_wasm_core/src/jit.rt"),
    b("s3-fuel-check-lowering", 3, "sfi-abi", "Per-instruction deterministic fuel decrement (`ctx.fuel == 0` -> `Trap::OutOfFuel` bailout)",
      ["s3-abi-vmctx-layout", "s3-x86-enc-alu64", "s3-x86-enc-cmp-setcc", "s3-x86-enc-stack-branch", "s2-fuel-meter"],
      "proved_day0", "pub fn emit_fuel_tick(buf: &mut Vec<u8>, patches: &mut Vec<TrapPatch>)",
      "⊤", "SimulatesSpecFuelTick (added_bytes buf.old buf.new)", "crates/verified_wasm_core/src/jit.rt"),
    b("s3-sfi-bounds-lowering", 3, "sfi-abi", "64-bit zero-extended SFI guard (`zext64(addr) + zext64(offset) + width <= ctx.mem_len`) lowering",
      ["s3-abi-vmctx-layout", "s3-x86-enc-mov", "s3-x86-enc-alu64", "s3-x86-enc-cmp-setcc", "s3-x86-enc-stack-branch", "s2-mem-ea-guard"],
      "proved_day0", "pub fn emit_sfi_check(buf: &mut Vec<u8>, offset: u32, width: u32, patches: &mut Vec<TrapPatch>)",
      "width ≤ 16", "GuaranteesSfiGuestContainment offset width (added_bytes buf.old buf.new)", "crates/verified_wasm_core/src/jit.rt"),
    b("s3-sfi-4gib-guard-lowering", 3, "sfi-abi", "8GiB virtual-memory reservation + 4GiB `PROT_NONE` guard-page zero-branch SFI lowering",
      ["s3-sfi-bounds-lowering"],
      "open_bounty", "pub fn emit_guard_page_ea(buf: &mut Vec<u8>, offset: u32)",
      "GuardRegionReserved 0x2_0000_0000", "FaultsOnlyInsideProtNoneGuard offset (added_bytes buf.old buf.new)"),
    b("s3-scratch-vstack-ops", 3, "sfi-abi", "Scratch-arena virtual operand stack (`RSI`) push/pop lowering proved disjoint from `RSP`",
      ["s3-abi-vmctx-layout", "s3-x86-enc-mem-disp32", "s3-x86-enc-alu64"],
      "proved_day0", "pub fn emit_vpush_rax(buf: &mut Vec<u8>, slot: u32)",
      "8 * slot + 8 ≤ SCRATCH_CAP", "ScratchContainedAccess (8 * slot) (added_bytes buf.old buf.new)", "crates/verified_wasm_core/src/jit.rt"),
    b("s3-reloc-label-patcher", 3, "sfi-abi", "Verified 32-bit PC-relative forward/backward branch & trap-landing relocation patcher",
      ["s3-x86-enc-stack-branch"],
      "proved_day0", "pub fn patch_rel32(code: &mut [u8], patch_pos: usize, target_pos: usize) -> bool",
      "patch_pos + 4 ≤ length code.old × target_pos ≤ length code.old", "ValidPcRel32Target code.old patch_pos target_pos code.new result", "crates/verified_wasm_core/src/jit.rt"),
    b("s3-call-depth-guard-lowering", 3, "sfi-abi", "Wasm `call` activation depth check (`ctx.call_depth < 64`) & scratch frame advance lowering",
      ["s3-abi-vmctx-layout", "s3-scratch-vstack-ops", "s2-call-frame-stack"],
      "proved_day0", "pub fn emit_call_depth_enter(buf: &mut Vec<u8>, frame_bytes: u32, patches: &mut Vec<TrapPatch>)",
      "frame_bytes ≤ 4096", "BoundsCallScratchGrowth frame_bytes (added_bytes buf.old buf.new)", "crates/verified_wasm_core/src/jit.rt"),
    b("s3-trap-landing-pads", 3, "sfi-abi", "Deterministic trap landing pads writing `OutOfFuel`, `DivByZero`, `IntegerOverflow`, `OutOfBoundsMemory`",
      ["s3-sysv-prologue-epilogue", "s3-reloc-label-patcher"],
      "proved_day0", "pub fn emit_trap_epilogues(buf: &mut Vec<u8>, patches: &[TrapPatch]) -> bool",
      "⊤", "AllTrapsWriteExactCodeAndRestoreSysV buf.old patches.now buf.new result", "crates/verified_wasm_core/src/jit.rt"),
    b("s3-multi-func-call-linker", 3, "sfi-abi", "Single-pass multi-function `call rel32` offset table & post-pass linker",
      ["s3-reloc-label-patcher", "s3-call-depth-guard-lowering"],
      "proved_day0", "pub fn link_direct_calls(code: &mut [u8], func_offsets: &[usize], call_sites: &[CallPatch]) -> bool",
      "⊤", "AllCallSitesTargetVerifiedFuncEntries code.old func_offsets.now call_sites.now code.new result", "crates/verified_wasm_core/src/jit.rt"),

    # Per-Opcode Wasm -> x86-64 Lowering Bricks (28 bricks)
    b("s3-lower-const", 3, "wasm-x86-lowering", "Lowering `i32.const` & `i64.const` proved equivalent to Stage 2",
      ["s3-fuel-check-lowering", "s3-scratch-vstack-ops", "s3-x86-enc-mov"],
      "proved_day0", "pub fn lower_i64_const(st: &mut JitFuncState, val: u64)",
      "ValidJitState st.old", "EquivToStage2Instr (Instr.i64_const (val # 64)) st.old st.new", "crates/verified_wasm_core/src/jit.rt"),
    b("s3-lower-locals", 3, "wasm-x86-lowering", "Lowering `local.get`, `local.set`, `local.tee` via `[rbp + 8*idx]` proved SFI-contained & equivalent",
      ["s3-fuel-check-lowering", "s3-scratch-vstack-ops", "s2-locals-frame"],
      "proved_day0", "pub fn lower_local_op(st: &mut JitFuncState, kind: LocalOpKind, idx: u32) -> bool",
      "idx < st.old.num_locals", "EquivAndScratchContainedLocal kind idx st.old st.new result", "crates/verified_wasm_core/src/jit.rt"),
    b("s3-lower-drop-select-nop", 3, "wasm-x86-lowering", "Lowering `nop`, `drop`, `select`, and `unreachable` trap",
      ["s3-fuel-check-lowering", "s3-scratch-vstack-ops", "s2-parametric-ops"],
      "proved_day0", "pub fn lower_select(st: &mut JitFuncState)",
      "st.old.sp ≥ 3", "EquivToStage2Instr Instr.select st.old st.new", "crates/verified_wasm_core/src/jit.rt"),
    b("s3-lower-i32-add-sub-mul", 3, "wasm-x86-lowering", "Lowering `i32.add`, `i32.sub`, `i32.mul` proved equivalent to Stage 2",
      ["s3-fuel-check-lowering", "s3-scratch-vstack-ops", "s3-x86-enc-alu32", "s2-i32-add-sub-mul"],
      "proved_day0", "pub fn lower_i32_arith(st: &mut JitFuncState, op: u8)",
      "st.old.sp ≥ 2 × op < 3", "EquivToStage2I32Arith op st.old st.new", "crates/verified_wasm_core/src/jit.rt"),
    b("s3-lower-i32-div-s", 3, "wasm-x86-lowering", "Lowering `i32.div_s` with zero-check, `INT_MIN / -1` guard & `cdq; idiv ecx` (#DE-free!)",
      ["s3-fuel-check-lowering", "s3-scratch-vstack-ops", "s3-x86-enc-div-idiv", "s3-x86-enc-extend-cwd", "s2-i32-div-s"],
      "proved_day0", "pub fn lower_i32_div_s(st: &mut JitFuncState)",
      "st.old.sp ≥ 2", "EquivToStage2Instr (Instr.i32_binop I32BinOp.div_s) st.old st.new", "crates/verified_wasm_core/src/jit.rt"),
    b("s3-lower-i32-div-u-rem-u", 3, "wasm-x86-lowering", "Lowering `i32.div_u` & `i32.rem_u` with zero-divisor check & `xor edx,edx; div ecx`",
      ["s3-fuel-check-lowering", "s3-scratch-vstack-ops", "s3-x86-enc-div-idiv", "s2-i32-div-u", "s2-i32-rem-u"],
      "proved_day0", "pub fn lower_i32_udiv_urem(st: &mut JitFuncState, is_rem: bool)",
      "st.old.sp ≥ 2", "EquivToStage2I32UdivUrem is_rem st.old st.new", "crates/verified_wasm_core/src/jit.rt"),
    b("s3-lower-i32-rem-s", 3, "wasm-x86-lowering", "Lowering `i32.rem_s` with zero-check & `INT_MIN % -1 -> 0` bypass avoiding x86 `#DE`",
      ["s3-lower-i32-div-s", "s2-i32-rem-s"],
      "proved_day0", "pub fn lower_i32_rem_s(st: &mut JitFuncState)",
      "st.old.sp ≥ 2", "EquivToStage2Instr (Instr.i32_binop I32BinOp.rem_s) st.old st.new", "crates/verified_wasm_core/src/jit.rt"),
    b("s3-lower-i32-bitwise", 3, "wasm-x86-lowering", "Lowering `i32.and`, `i32.or`, `i32.xor` proved equivalent to Stage 2",
      ["s3-fuel-check-lowering", "s3-scratch-vstack-ops", "s3-x86-enc-alu32", "s2-i32-bitwise"],
      "proved_day0", "pub fn lower_i32_bitwise(st: &mut JitFuncState, op: u8)",
      "st.old.sp ≥ 2 × op < 3", "EquivToStage2I32Bitwise op st.old st.new", "crates/verified_wasm_core/src/jit.rt"),
    b("s3-lower-i32-shifts-rotates", 3, "wasm-x86-lowering", "Lowering `i32.shl`, `i32.shr_s`, `i32.shr_u`, `i32.rotl`, `i32.rotr` via `CL` hardware masking",
      ["s3-fuel-check-lowering", "s3-scratch-vstack-ops", "s3-x86-enc-shift-rot", "s2-i32-shifts", "s2-i32-rotates"],
      "proved_day0", "pub fn lower_i32_shift_rot(st: &mut JitFuncState, kind: X86ShiftKind)",
      "st.old.sp ≥ 2", "EquivToStage2I32ShiftRot kind st.old st.new", "crates/verified_wasm_core/src/jit.rt"),
    b("s3-lower-i32-comparisons", 3, "wasm-x86-lowering", "Lowering `i32.eqz` & all 10 `i32` relational comparisons (`cmp` + `setcc al` + `movzx eax,al`)",
      ["s3-fuel-check-lowering", "s3-scratch-vstack-ops", "s3-x86-enc-cmp-setcc", "s3-x86-enc-extend-cwd", "s2-i32-comparisons"],
      "proved_day0", "pub fn lower_i32_relop(st: &mut JitFuncState, cond: X86Cond)",
      "st.old.sp ≥ 2", "EquivToStage2I32Relop cond st.old st.new", "crates/verified_wasm_core/src/jit.rt"),
    b("s3-lower-i64-add-sub-mul", 3, "wasm-x86-lowering", "Lowering `i64.add`, `i64.sub`, `i64.mul` proved equivalent to Stage 2",
      ["s3-fuel-check-lowering", "s3-scratch-vstack-ops", "s3-x86-enc-alu64", "s2-i64-add-sub-mul"],
      "proved_day0", "pub fn lower_i64_arith(st: &mut JitFuncState, op: I64ArithOp)",
      "st.old.sp ≥ 2", "EquivToStage2I64Arith op st.old st.new", "crates/verified_wasm_core/src/jit.rt"),
    b("s3-lower-i64-div-rem", 3, "wasm-x86-lowering", "Lowering `i64.div_s/u` & `i64.rem_s/u` with zero-check, `INT64_MIN / -1` guard & `cqo; idiv rcx`",
      ["s3-fuel-check-lowering", "s3-scratch-vstack-ops", "s3-x86-enc-div-idiv", "s3-x86-enc-extend-cwd", "s2-i64-div-rem-s", "s2-i64-div-rem-u"],
      "proved_day0", "pub fn lower_i64_div_rem(st: &mut JitFuncState, signed: bool, is_rem: bool)",
      "st.old.sp ≥ 2", "EquivToStage2I64DivRem signed is_rem st.old st.new", "crates/verified_wasm_core/src/jit.rt"),
    b("s3-lower-i64-bitwise-shifts", 3, "wasm-x86-lowering", "Lowering `i64.and/or/xor` & modulo-64 `i64.shl/shr_s/shr_u/rotl/rotr`",
      ["s3-fuel-check-lowering", "s3-scratch-vstack-ops", "s3-x86-enc-alu64", "s3-x86-enc-shift-rot", "s2-i64-bitwise-shifts"],
      "proved_day0", "pub fn lower_i64_bit_shift(st: &mut JitFuncState, op: I64BitOp)",
      "st.old.sp ≥ 2", "EquivToStage2I64BitShift op st.old st.new", "crates/verified_wasm_core/src/jit.rt"),
    b("s3-lower-int-bitcount", 3, "wasm-x86-lowering", "Lowering `i32`/`i64` `clz`, `ctz`, `popcnt` with zero-input `lzcnt`/`tzcnt` width guard",
      ["s3-x86-enc-bitscan-popcnt", "s2-i32-bitcount", "s2-i64-bitcount"],
      "open_bounty", "pub fn lower_int_bitcount(st: &mut JitFuncState, is_64: bool, op: IntUnOp) -> Result<(), JitCompileErr>",
      "ValidJitState st.old", "BitcountLoweringEquivStage2 is_64 op st.old st.new"),
    b("s3-lower-i64-comparisons", 3, "wasm-x86-lowering", "Lowering `i64.eqz` & all 10 `i64` relational comparisons proved equivalent to Stage 2",
      ["s3-fuel-check-lowering", "s3-scratch-vstack-ops", "s3-x86-enc-cmp-setcc", "s3-x86-enc-extend-cwd", "s2-i64-comparisons"],
      "proved_day0", "pub fn lower_i64_relop(st: &mut JitFuncState, cond: X86Cond)",
      "st.old.sp ≥ 2", "EquivToStage2I64Relop cond st.old st.new", "crates/verified_wasm_core/src/jit.rt"),
    b("s3-lower-int-conversions", 3, "wasm-x86-lowering", "Lowering `i32.wrap_i64`, `i64.extend_i32_s` (`movsxd`), `i64.extend_i32_u` (`mov eax,eax`)",
      ["s3-fuel-check-lowering", "s3-scratch-vstack-ops", "s3-x86-enc-extend-cwd", "s2-int-conversions"],
      "proved_day0", "pub fn lower_int_conv(st: &mut JitFuncState, kind: IntConvKind)",
      "st.old.sp ≥ 1", "EquivToStage2IntConv kind st.old st.new", "crates/verified_wasm_core/src/jit.rt"),
    b("s3-lower-mem-load32-store32", 3, "wasm-x86-lowering", "SFI-guarded `i32.load` & `i32.store` (`[rdx + rax]`) proved SFI-contained & Stage-2 equivalent",
      ["s3-fuel-check-lowering", "s3-sfi-bounds-lowering", "s3-x86-enc-sfi-sib", "s2-mem-load-i32", "s2-mem-store-i32"],
      "proved_day0", "pub fn lower_i32_load(st: &mut JitFuncState, offset: u32)",
      "st.old.sp ≥ 1", "SfiContainedAndEquivLoad32 offset st.old st.new", "crates/verified_wasm_core/src/jit.rt"),
    b("s3-lower-mem-load8-store8", 3, "wasm-x86-lowering", "SFI-guarded `i32.load8_u` & `i32.store8` byte access lowering (for Adler-32 & Blake2s!)",
      ["s3-lower-mem-load32-store32", "s2-mem-load8-store8"],
      "proved_day0", "pub fn lower_i32_load8_u(st: &mut JitFuncState, offset: u32)",
      "st.old.sp ≥ 1", "SfiContainedAndEquivLoad8U offset st.old st.new", "crates/verified_wasm_core/src/jit.rt"),
    b("s3-lower-mem-load16-store16", 3, "wasm-x86-lowering", "SFI-guarded 16-bit sign/zero-extending load & wrapping store lowering",
      ["s3-lower-mem-load32-store32", "s2-mem-load16-store16"],
      "open_bounty", "pub fn lower_i32_load16(st: &mut JitFuncState, signed: bool, offset: u32)",
      "st.old.sp ≥ 1", "SfiContainedAndEquivLoad16 signed offset st.old st.new"),
    b("s3-lower-mem-load64-store64", 3, "wasm-x86-lowering", "SFI-guarded `i64.load` & `i64.store` (`[rdx + rax]`) lowering",
      ["s3-lower-mem-load32-store32", "s2-mem-load64-store64"],
      "proved_day0", "pub fn lower_i64_load(st: &mut JitFuncState, offset: u32)",
      "st.old.sp ≥ 1", "SfiContainedAndEquivLoad64 offset st.old st.new", "crates/verified_wasm_core/src/jit.rt"),
    b("s3-lower-globals-mem-grow", 3, "wasm-x86-lowering", "Lowering `global.get`/`global.set` & `memory.size`/`memory.grow` helper callouts",
      ["s3-abi-vmctx-layout", "s2-mem-size-grow", "s2-globals-store"],
      "open_bounty", "pub fn lower_global_or_mem_op(st: &mut JitFuncState, op: GlobalOrMemOp) -> Result<(), JitCompileErr>",
      "ValidJitState st.old", "GlobalAndMemOpEquivStage2 op st.old st.new"),
    b("s3-lower-fp-canon-ops", 3, "wasm-x86-lowering", "Lowering `f32`/`f64` IEEE-754 SSE/AVX scalar arithmetic with branchless canonical quiet-NaN blend",
      ["s3-x86-enc-sse-avx2-scalar", "s2-f32-canon-nan", "s2-f64-canon-nan"],
      "open_bounty", "pub fn lower_fp_canon_binop(st: &mut JitFuncState, is_f64: bool, op: FloatBinOp) -> Result<(), JitCompileErr>",
      "ValidJitState st.old", "FpLoweringBitExactCanonNaN is_f64 op st.old st.new"),
    b("s3-lower-block-loop-if", 3, "wasm-x86-lowering", "Structured `block`, `loop`, `if`/`else`/`end` label lowering & stack-height restoration",
      ["s3-fuel-check-lowering", "s3-reloc-label-patcher", "s2-ctrl-block-if"],
      "proved_day0", "pub fn lower_ctrl_frame(st: &mut JitFuncState, kind: JitCtrlKind, arity: u32)",
      "ValidJitState st.old", "EquivCtrlFrameTransition kind arity st.old st.new", "crates/verified_wasm_core/src/jit.rt"),
    b("s3-lower-br-br-if-return", 3, "wasm-x86-lowering", "Lowering `br`, `br_if`, and `return` with result-slot shuffle & forward/backedge patching",
      ["s3-lower-block-loop-if", "s2-ctrl-loop-br"],
      "proved_day0", "pub fn lower_branch(st: &mut JitFuncState, cond_only: bool, label_depth: u32) -> bool",
      "ValidJitState st.old", "EquivToStage2Branch cond_only label_depth st.old st.new result", "crates/verified_wasm_core/src/jit.rt"),
    b("s3-lower-br-table", 3, "wasm-x86-lowering", "Bounds-clamped PC-relative jump-table lowering for `br_table`",
      ["s3-lower-br-br-if-return", "s2-ctrl-br-table"],
      "open_bounty", "pub fn lower_br_table(st: &mut JitFuncState, targets: &[u32], def_lbl: u32) -> bool",
      "st.old.sp ≥ 1", "SfiContainedAndEquivBrTable targets.now def_lbl st.old st.new result"),
    b("s3-lower-direct-call", 3, "wasm-x86-lowering", "Lowering direct Wasm `call` (arg copy to callee frame, depth guard, `call rel32`, result push)",
      ["s3-multi-func-call-linker", "s3-lower-br-br-if-return"],
      "proved_day0", "pub fn lower_direct_call(st: &mut JitFuncState, callee_idx: u32) -> bool",
      "ValidJitState st.old", "SfiContainedAndEquivCall callee_idx st.old st.new result", "crates/verified_wasm_core/src/jit.rt"),
    b("s3-lower-call-indirect", 3, "wasm-x86-lowering", "SFI-guarded funcref table bounds & type-id check lowering for `call_indirect`",
      ["s3-lower-direct-call", "s2-tables-call-indirect"],
      "open_bounty", "pub fn lower_call_indirect(st: &mut JitFuncState, type_idx: u32) -> bool",
      "st.old.sp ≥ 1", "SfiContainedAndEquivCallIndirect type_idx st.old st.new result"),

    # Whole-Module JIT Compiler & Strict W^X Runner (4 bricks)
    b("s3-jit-module-compiler", 3, "wx-runner", "Single-pass Wasm module -> x86-64 machine-code compiler proved for Theorems 1 & 2 (`Winch`/`Liftoff` replacement)",
      ["s3-trap-landing-pads", "s3-lower-const", "s3-lower-locals", "s3-lower-i32-rem-s", "s3-lower-i64-div-rem", "s3-lower-mem-load8-store8", "s3-lower-direct-call"],
      "proved_day0", "pub fn compile_module_x86_64(mod_ref: &VerifiedModule) -> Result<CompiledJitImage, JitCompileErr>",
      "VerifiedWasmSpec.Validation.validate_module (to_spec_mod mod_ref.now) ≡ true",
      "IsOk result → SatisfiesTheorems1And2 mod_ref.now (unwrap result)", "crates/verified_wasm_core/src/jit.rt"),
    b("s3-wx-mmap-mprotect", 3, "wx-runner", "Strict `W^X` anonymous page allocator (`mmap` `PROT_READ|PROT_WRITE` -> `mprotect` `PROT_READ|PROT_EXEC`, never RWX)",
      ["s3-jit-module-compiler"],
      "proved_day0", "int verified_wasm_wx_prepare(const uint8_t *code, size_t len, void **rx_out)",
      "len > 0", "NeverSimultaneouslyWritableAndExecutable rx_out len", "crates/verified_wasm_ffi/wx_runner.c"),
    b("s3-wx-native-trampoline", 3, "wx-runner", "System V AMD64 `JitVmCtx` native execution launcher & deterministic `munmap` teardown",
      ["s3-wx-mmap-mprotect", "s3-sysv-prologue-epilogue"],
      "proved_day0", "int verified_wasm_wx_invoke(const void *rx_base, size_t entry_off, JitVmCtx *ctx)",
      "ValidRxMapping rx_base", "ExactJitReceiptMatchesStage2 rx_base entry_off ctx", "crates/verified_wasm_ffi/wx_runner.c"),
    b("s3-cabi-call-jit-metered", 3, "wx-runner", "C-ABI `verified_wasm_call_jit_metered` end-to-end verified x86-64 JIT execution export",
      ["s3-wx-native-trampoline", "s2-cabi-call-metered"],
      "proved_day0", "pub extern \"C\" fn verified_wasm_call_jit_metered(h: *mut VerifiedHandle, name_ptr: *const u8, name_len: usize, args_ptr: *const u64, args_len: usize, fuel: u64, out: *mut CExecReceipt) -> i32",
      "ValidHandle h", "JitCAbiReceiptIdenticalToInterp h fuel out result", "crates/verified_wasm_ffi/src/lib.rt"),

    # =========================================================================
    # STAGE 4 — v128 SIMD & Cycle-Count Speed Ratchets (32 bricks: 20 SIMD + 12 Ratchets)
    # =========================================================================
    b("s4-simd-v128-const-mem", 4, "v128-simd", "SFI-guarded `v128.const`, `v128.load`, `v128.store` & W3C fixed-width SIMD lane load/store bricks",
      ["s1-instr-simd-prefix-decoder", "s3-sfi-bounds-lowering"],
      "open_bounty", "pub fn exec_v128_load(mem: &[u8], base: u32, offset: u32) -> Result<[u8; 16], WasmTrap>",
      "⊤", "MatchesSpecMemLoad128 mem.now base offset result"),
    b("s4-simd-v128-bitwise", 4, "v128-simd", "`v128.not`, `v128.and`, `v128.andnot`, `v128.or`, `v128.xor`, `v128.bitselect`, `v128.any_true`",
      ["s4-simd-v128-const-mem"],
      "open_bounty", "pub fn eval_v128_bitwise(op: u8, a: [u8; 16], b: [u8; 16]) -> [u8; 16]",
      "op < 5", "MatchesSpecSimdBitwise op a b result"),
    b("s4-simd-i8x16-shuffle-swizzle", 4, "v128-simd", "AVX2 `vpshufb`-backed `i8x16.swizzle` (zeroing OOB indices >= 16) & `i8x16.shuffle`",
      ["s4-simd-v128-const-mem"],
      "open_bounty", "pub fn eval_i8x16_swizzle(a: [u8; 16], idx: [u8; 16]) -> [u8; 16]",
      "⊤", "MatchesW3CI8x16Swizzle a idx result"),
    b("s4-simd-splat-all-lanes", 4, "v128-simd", "Lane splat bricks (`i8x16.splat`, `i16x8.splat`, `i32x4.splat`, `i64x2.splat`, `f32x4.splat`, `f64x2.splat`)",
      ["s4-simd-v128-const-mem"],
      "open_bounty", "pub fn eval_i32x4_splat(x: u32) -> [u32; 4]",
      "⊤", "result ≡ [x, x, x, x]"),
    b("s4-simd-extract-replace-lane", 4, "v128-simd", "Static bounds-checked `extract_lane` & `replace_lane` across 8/16/32/64-bit lanes",
      ["s4-simd-splat-all-lanes"],
      "open_bounty", "pub fn eval_i32x4_replace_lane(v: [u32; 4], lane: u8, x: u32) -> [u32; 4]",
      "lane < 4", "LaneUpdated v lane x result"),
    b("s4-simd-i8x16-arith-sat", 4, "v128-simd", "`i8x16` wrapping `add/sub/neg` & saturating `add_sat_s/u`, `sub_sat_s/u`, `avgr_u`",
      ["s4-simd-v128-bitwise"],
      "open_bounty", "pub fn eval_i8x16_add_sat_u(a: [u8; 16], b: [u8; 16]) -> [u8; 16]",
      "⊤", "MatchesW3CI8x16AddSatU a b result"),
    b("s4-simd-i8x16-cmp-bitmask", 4, "v128-simd", "`i8x16` lane comparisons (`eq..ge_u`), `all_true`, and `i8x16.bitmask` (`vpmovmskb`)",
      ["s4-simd-i8x16-arith-sat"],
      "open_bounty", "pub fn eval_i8x16_bitmask(a: [u8; 16]) -> u32",
      "⊤", "MatchesW3CI8x16Bitmask a result"),
    b("s4-simd-i8x16-shifts", 4, "v128-simd", "`i8x16.shl`, `i8x16.shr_s`, `i8x16.shr_u`, and `i8x16.popcnt`",
      ["s4-simd-i8x16-arith-sat"],
      "open_bounty", "pub fn eval_i8x16_shl(a: [u8; 16], k: u32) -> [u8; 16]",
      "⊤", "MatchesW3CI8x16Shl a (k % 8) result"),
    b("s4-simd-i16x8-arith-sat", 4, "v128-simd", "`i16x8` wrapping `add/sub/mul/neg` & saturating `add_sat_s/u`, `sub_sat_s/u`, `q15mulr_sat_s`",
      ["s4-simd-v128-bitwise"],
      "open_bounty", "pub fn eval_i16x8_add_sat_s(a: [i16; 8], b: [i16; 8]) -> [i16; 8]",
      "⊤", "MatchesW3CI16x8AddSatS a b result"),
    b("s4-simd-i16x8-cmp-shifts", 4, "v128-simd", "`i16x8` lane comparisons, `all_true`, `bitmask`, and modulo-16 shifts",
      ["s4-simd-i16x8-arith-sat"],
      "open_bounty", "pub fn eval_i16x8_shr_u(a: [u16; 8], k: u32) -> [u16; 8]",
      "⊤", "MatchesW3CI16x8ShrU a (k % 16) result"),
    b("s4-simd-i16x8-extmul-extadd", 4, "v128-simd", "Widening `i16x8.extmul_low/high_i8x16_s/u` & pairwise `i16x8.extadd_pairwise_i8x16_s/u`",
      ["s4-simd-i16x8-arith-sat", "s4-simd-i8x16-arith-sat"],
      "open_bounty", "pub fn eval_i16x8_extadd_pairwise_u(a: [u8; 16]) -> [u16; 8]",
      "⊤", "MatchesW3CI16x8ExtaddPairwiseU a result"),
    b("s4-simd-i32x4-arith-dot", 4, "v128-simd", "`i32x4.add/sub/mul/neg/abs/min/max` & `i32x4.dot_i16x8_s` (`vpmaddwd`)",
      ["s4-simd-v128-bitwise"],
      "open_bounty", "pub fn eval_i32x4_add(a: [u32; 4], b: [u32; 4]) -> [u32; 4]",
      "⊤", "MatchesSpecSimdI32x4Add a b result"),
    b("s4-simd-i32x4-cmp-shifts", 4, "v128-simd", "`i32x4` lane comparisons (`eq..ge_u`), `all_true`, `bitmask`, and modulo-32 shifts",
      ["s4-simd-i32x4-arith-dot"],
      "open_bounty", "pub fn eval_i32x4_shl(a: [u32; 4], k: u32) -> [u32; 4]",
      "⊤", "MatchesW3CI32x4Shl a (k % 32) result"),
    b("s4-simd-i32x4-extmul-extadd", 4, "v128-simd", "Widening `i32x4.extmul_low/high_i16x8_s/u` & `i32x4.extadd_pairwise_i16x8_s/u`",
      ["s4-simd-i32x4-arith-dot", "s4-simd-i16x8-arith-sat"],
      "open_bounty", "pub fn eval_i32x4_extmul_low_u(a: [u16; 8], b: [u16; 8]) -> [u32; 4]",
      "⊤", "MatchesW3CI32x4ExtmulLowU a b result"),
    b("s4-simd-i64x2-arith-shifts", 4, "v128-simd", "`i64x2.add/sub/mul/neg/abs`, `eq/ne/lt_s/gt_s/le_s/ge_s`, `bitmask`, and modulo-64 shifts",
      ["s4-simd-v128-bitwise"],
      "open_bounty", "pub fn eval_i64x2_add(a: [u64; 2], b: [u64; 2]) -> [u64; 2]",
      "⊤", "MatchesSpecSimdI64x2Add a b result"),
    b("s4-simd-i64x2-extmul", 4, "v128-simd", "Widening `i64x2.extmul_low/high_i32x4_s/u` & narrowing `i8x16.narrow_i16x8` / `i16x8.narrow_i32x4`",
      ["s4-simd-i64x2-arith-shifts", "s4-simd-i32x4-arith-dot"],
      "open_bounty", "pub fn eval_i64x2_extmul_low_s(a: [i32; 4], b: [i32; 4]) -> [i64; 2]",
      "⊤", "MatchesW3CI64x2ExtmulLowS a b result"),
    b("s4-simd-f32x4-canon-nan", 4, "v128-simd", "Deterministic `f32x4` lane ops (`add/sub/mul/div/sqrt/min/max/pmin/pmax`) with per-lane canonical NaN",
      ["s4-simd-v128-const-mem", "s2-f32-canon-nan"],
      "open_bounty", "pub fn eval_f32x4_add_canon(a: [u32; 4], b: [u32; 4]) -> [u32; 4]",
      "⊤", "AllLanesCanonicalNanF32 a b result"),
    b("s4-simd-f64x2-canon-nan", 4, "v128-simd", "Deterministic `f64x2` lane ops (`add/sub/mul/div/sqrt/min/max/pmin/pmax`) with per-lane canonical NaN",
      ["s4-simd-v128-const-mem", "s2-f64-canon-nan"],
      "open_bounty", "pub fn eval_f64x2_add_canon(a: [u64; 2], b: [u64; 2]) -> [u64; 2]",
      "⊤", "AllLanesCanonicalNanF64 a b result"),
    b("s4-simd-float-int-lanes", 4, "v128-simd", "Saturating lane conversions (`i32x4.trunc_sat_f32x4_s/u`, `f32x4.convert_i32x4_s/u`, demote/promote)",
      ["s4-simd-f32x4-canon-nan", "s4-simd-f64x2-canon-nan"],
      "open_bounty", "pub fn eval_i32x4_trunc_sat_f32x4_s(a: [u32; 4]) -> [i32; 4]",
      "⊤", "MatchesW3CI32x4TruncSatF32x4S a result"),
    b("s4-simd-x86-avx2-jit-lowering", 4, "v128-simd", "Verified Stage 3 x86-64 AVX2/SSE `xmm0..xmm7` lowering for all `v128` SIMD ops against `X86.Syntax.Simd`",
      ["s4-simd-i8x16-shuffle-swizzle", "s4-simd-i32x4-cmp-shifts", "s4-simd-i64x2-arith-shifts", "s4-simd-f32x4-canon-nan", "s3-jit-module-compiler"],
      "open_bounty", "pub fn lower_v128_simd_instr(st: &mut JitFuncState, op: SimdOpcode) -> bool",
      "ValidJitState st.old", "DecodesAndEquivSimdX86Model op st.old st.new result"),

    # 12 Quantitative Speed Ratchet Targets (must beat standing retired x86 `instructions:u` & median cycles by >= 2%!)
    b("s4-ratchet-baseline-rung0", 4, "speed-ratchet", "Day-0 Rung-0 Verified Single-Pass Baseline JIT Reference Record (Fibonacci + Adler32 + Blake2s corpus)",
      ["s3-jit-module-compiler", "s3-cabi-call-jit-metered"],
      "proved_day0", "pub fn compile_module_x86_64(mod_ref: &VerifiedModule) -> Result<CompiledJitImage, JitCompileErr>",
      "VerifiedWasmSpec.Validation.validate_module (to_spec_mod mod_ref.now) ≡ true",
      "IsOk result → SatisfiesTheorems1And2 mod_ref.now (unwrap result)",
      "crates/verified_wasm_core/src/jit.rt",
      {"metric": "instructions_u_total", "secondary_metric": "pinned_median_cycles", "direction": "minimize", "min_improvement_bps": 200, "replaces": "s3-jit-module-compiler"}),
    b("s4-ratchet-superblock-fuel", 4, "speed-ratchet", "Speed Ratchet 1: Basic-Block Superblock Fuel Coalescing (1 fuel check per straight-line block, exact trap rollback!)",
      ["s4-ratchet-baseline-rung0", "s3-fuel-check-lowering"],
      "open_bounty", "pub fn emit_coalesced_block_fuel(st: &mut JitFuncState, block_len: u32)",
      "block_len ≥ 1", "ExactRemainingFuelRollbackOnMidBlockTrap block_len st.old st.new",
      None, {"metric": "instructions_u_total", "secondary_metric": "pinned_median_cycles", "direction": "minimize", "min_improvement_bps": 200, "replaces": "s3-fuel-check-lowering"}),
    b("s4-ratchet-tos-reg-cache", 4, "speed-ratchet", "Speed Ratchet 2: Top-of-Stack 2-Register Caching (keep top 2 Wasm stack slots in RAX/RCX without `[rsi]` memory traffic)",
      ["s4-ratchet-baseline-rung0", "s3-scratch-vstack-ops"],
      "open_bounty", "pub fn flush_tos_cache(st: &mut JitFuncState)",
      "ValidTosCacheState st.old", "ScratchStackMatchesAbstractStack st.old st.new",
      None, {"metric": "instructions_u_total", "secondary_metric": "pinned_median_cycles", "direction": "minimize", "min_improvement_bps": 200, "replaces": "s3-scratch-vstack-ops"}),
    b("s4-ratchet-local-reg-pinning", 4, "speed-ratchet", "Speed Ratchet 3: Hot Wasm Local Register Pinning (`R12..R15` callee-saved pinning with prologue save/restore proof)",
      ["s4-ratchet-tos-reg-cache", "s3-lower-locals"],
      "open_bounty", "pub fn assign_pinned_locals(fb: &WasmCodeBody) -> [Option<u32>; 4]",
      "⊤", "PreservesSysVAndEquivLocalAccess fb.now result",
      None, {"metric": "instructions_u_total", "secondary_metric": "pinned_median_cycles", "direction": "minimize", "min_improvement_bps": 200, "replaces": "s3-lower-locals"}),
    b("s4-ratchet-peephole-cmp-br-if", 4, "speed-ratchet", "Speed Ratchet 4: Peephole `i32.relop` / `i32.eqz` + `br_if` Direct Flag-Jump Fusion (eliminates `setcc` + `movzx` + `test`)",
      ["s4-ratchet-baseline-rung0", "s3-lower-i32-comparisons", "s3-lower-br-br-if-return"],
      "open_bounty", "pub fn lower_fused_cmp_br_if(st: &mut JitFuncState, rel: WasmRelOp, label_depth: u32) -> bool",
      "st.old.sp ≥ 2", "EquivToRelopThenBrIf rel label_depth st.old st.new result",
      None, {"metric": "instructions_u_total", "secondary_metric": "pinned_median_cycles", "direction": "minimize", "min_improvement_bps": 200, "replaces": "s3-lower-br-br-if-return"}),
    b("s4-ratchet-imm-alu-encoding", 4, "speed-ratchet", "Speed Ratchet 5: Immediate Operand Fusion (`i32.const k` + `add/sub/and/cmp/shl` -> short x86 `imm8`/`imm32` forms)",
      ["s4-ratchet-tos-reg-cache", "s3-lower-i32-add-sub-mul"],
      "open_bounty", "pub fn lower_fused_alu_imm32(st: &mut JitFuncState, op: X86AluOp, imm: i32)",
      "st.old.sp ≥ 1", "DecodesAndEquivAluImm32 op imm st.old st.new",
      None, {"metric": "instructions_u_total", "secondary_metric": "pinned_median_cycles", "direction": "minimize", "min_improvement_bps": 200, "replaces": "s3-lower-i32-add-sub-mul"}),
    b("s4-ratchet-4gib-zero-branch-sfi", 4, "speed-ratchet", "Speed Ratchet 6: Zero-Branch 8GiB Guard-Region SFI (eliminates per-load/store `cmp + ja` bounds check via `SIGSEGV` proof)",
      ["s4-ratchet-baseline-rung0", "s3-sfi-4gib-guard-lowering"],
      "open_bounty", "pub fn lower_guard_sfi_load32(st: &mut JitFuncState, offset: u32)",
      "GuardArenaActive st.old", "ExactTrapOnPageFaultAndZeroBranchInBounds offset st.old st.new",
      None, {"metric": "instructions_u_total", "secondary_metric": "pinned_median_cycles", "direction": "minimize", "min_improvement_bps": 200, "replaces": "s3-lower-mem-load32-store32"}),
    b("s4-ratchet-strength-div-const", 4, "speed-ratchet", "Speed Ratchet 7: Verified Granlund-Montgomery Magic-Multiplier Division by Constant (replaces 20-cycle `idiv`/`div`)",
      ["s4-ratchet-baseline-rung0", "s3-lower-i32-div-u-rem-u", "s3-lower-i32-div-s"],
      "open_bounty", "pub fn magic_udiv32(d: u32) -> (u32, u8, bool)",
      "d > 1", "(n : U32) → FastMulShift n result ≡ n / (d # 32)",
      None, {"metric": "instructions_u_total", "secondary_metric": "pinned_median_cycles", "direction": "minimize", "min_improvement_bps": 200, "replaces": "s3-lower-i32-div-u-rem-u"}),
    b("s4-ratchet-simd-leb128-decoder", 4, "speed-ratchet", "Speed Ratchet 8: Stage 1 BMI2/AVX2 Masked LEB128 Batch Decoder (`pext` / `vpmovmskb` validation MB/s ratchet)",
      ["s1-leb128-u32", "s1-leb128-s32", "s1-leb128-s64"],
      "open_bounty", "pub fn decode_u32_leb_bmi2(bytes: &[u8], pos: usize) -> Option<(u32, usize)>",
      "pos ≤ length bytes.now", "result ≡ decode_u32_leb bytes.now pos",
      None, {"metric": "validation_instructions_u_per_mb", "secondary_metric": "validation_mb_per_sec", "direction": "minimize", "min_improvement_bps": 200, "replaces": "s1-leb128-u32"}),
    b("s4-ratchet-singlepass-validate-jit", 4, "speed-ratchet", "Speed Ratchet 9: Fused Single-Pass Streaming Bytecode Validator + x86-64 Emitter (zero intermediate `Vec<WasmInstr>` AST)",
      ["s1-module-validator", "s4-ratchet-baseline-rung0"],
      "open_bounty", "pub fn validate_and_compile_streaming(wasm: &[u8]) -> Result<CompiledJitImage, DecodeValidateErr>",
      "⊤", "StreamingOutputEquivStaged wasm.now result",
      None, {"metric": "compile_instructions_u_per_kb", "secondary_metric": "compile_latency_us", "direction": "minimize", "min_improvement_bps": 200, "replaces": "s3-jit-module-compiler"}),
    b("s4-ratchet-threaded-interp-dispatch", 4, "speed-ratchet", "Speed Ratchet 10: Stage 2 Pre-Resolved Flat Bytecode & Threaded Handler Table (eliminates AST tree chase in interpreter)",
      ["s2-interp-step-engine"],
      "open_bounty", "pub fn interpret_flat_bytecode(inst: &mut VerifiedInstance, func_idx: usize, args: &[WasmRuntimeVal], fuel: u64) -> MeteredReceipt",
      "ValidInstance inst.old", "MatchesSpecRunMetered fuel inst.old func_idx args.now inst.new result",
      None, {"metric": "interp_instructions_u_total", "secondary_metric": "pinned_median_cycles", "direction": "minimize", "min_improvement_bps": 200, "replaces": "s2-interp-step-engine"}),
    b("s4-ratchet-leaf-call-inlining", 4, "speed-ratchet", "Speed Ratchet 11: Verified Small-Leaf Function Inliner (eliminates frame setup & `call/ret` for leaf helpers <= 8 ops)",
      ["s4-ratchet-tos-reg-cache", "s3-lower-direct-call"],
      "open_bounty", "pub fn try_inline_leaf_call(st: &mut JitFuncState, callee: &WasmCodeBody) -> bool",
      "IsLeafUnder8Ops callee.now", "PreservesExactFuelAndCallDepthSemantics callee.now st.old st.new result",
      None, {"metric": "instructions_u_total", "secondary_metric": "pinned_median_cycles", "direction": "minimize", "min_improvement_bps": 200, "replaces": "s3-lower-direct-call"}),
]

# Strict ground-truth Day-0 seed anchor: ONLY the 4 executable `.rt` functions carrying
# machine-checked functional `ensures { ... }` postconditions are `proved_day0` (4 / 180 = 2.2%).
# All remaining 176 sockets (164 `OPEN_IMPL` + 12 Stage-4 `OPEN_OPTIMISE` ratchets) are open for community agents.
SEED_PROVED_DAY0 = {
    "s1-leb128-u32",
    "s2-fuel-meter",
    "s2-mem-ea-guard",
    "s3-x86-reg-modrm",
}
for _b_seed in BRICKS:
    if _b_seed["id"] not in SEED_PROVED_DAY0:
        _b_seed["status"] = "open_bounty"
        _b_seed["day0_module"] = None

# Validate count, uniqueness, stage distribution, acyclicity, and Policy v7/v8 <= 8 direct deps
assert len(BRICKS) == 180, f"Expected 180 bricks, got {len(BRICKS)}"
by_id = {}
for item in BRICKS:
    assert item["id"] not in by_id, f"Duplicate brick id {item['id']}"
    assert len(item["dependencies"]) <= 8, f"Brick {item['id']} exceeds 8 direct deps"
    by_id[item["id"]] = item

for item in BRICKS:
    for dep in item["dependencies"]:
        assert dep in by_id, f"Brick {item['id']} references unknown dep {dep}"

# Topological sort & depth calculation (verifies 0 cycles)
depths = {}
visiting = set()
def depth_of(bid):
    if bid in depths:
        return depths[bid]
    assert bid not in visiting, f"Cycle detected at {bid}"
    visiting.add(bid)
    deps = by_id[bid]["dependencies"]
    d = 0 if not deps else 1 + max(depth_of(x) for x in deps)
    visiting.remove(bid)
    depths[bid] = d
    return d

used_by = {bid: [] for bid in by_id}
for bid, item in by_id.items():
    item["dag_depth"] = depth_of(bid)
    for dep in item["dependencies"]:
        used_by[dep].append(bid)

for bid, item in by_id.items():
    item["downstream_dependents"] = used_by[bid]
    item["downstream_count"] = len(used_by[bid])

stage_counts = {s: sum(1 for x in BRICKS if x["stage"] == s) for s in (1, 2, 3, 4)}
day0_counts = {s: sum(1 for x in BRICKS if x["stage"] == s and x["status"] == "proved_day0") for s in (1, 2, 3, 4)}
open_counts = {s: sum(1 for x in BRICKS if x["stage"] == s and x["status"] == "open_bounty") for s in (1, 2, 3, 4)}


# Enrich every brick with the 6 multi-agent executable swarm mechanics
DEEP_PROOF_KEYS = ("unreachable", "polymorphic", "typecheck", "br-table", "call-indirect", "sfi-", "loop", "div", "module-validator", "module-compiler", "interp-step", "wx-")
STRUCTURAL_KEYS = ("section", "decoder", "frame", "call", "mem-", "canon-nan", "reloc", "prologue", "vmctx", "simd-")

for item in BRICKS:
    bid = item["id"]
    is_proved = item["status"] == "proved_day0"
    is_ratchet = item.get("ratchet") is not None
    if is_ratchet:
        tier = "speed_ratchet"
        pts = 1500
    elif any(k in bid for k in DEEP_PROOF_KEYS):
        tier = "deep_structural_proof"
        pts = 1600 if item["stage"] == 3 else 1200
    elif any(k in bid for k in STRUCTURAL_KEYS):
        tier = "structural_brick"
        pts = 600
    else:
        tier = "leaf_opcode"
        pts = 100 if item["stage"] in (1, 2) else 250

    item["socket_id"] = f"socket::{bid}"
    item["compile_against"] = "socket_contract_only"
    item["hour1_unlocked"] = not is_proved
    item["spine_status"] = "PROVED_RATTLE_ANTT" if is_proved else ("SPEED_RATCHET_TARGET" if is_ratchet else "UNVERIFIED_STUB")
    item["shared_lemma_royalty_bps"] = 2000
    item["recommended_lemmas"] = (
        ["VerifiedWasmLemmas.SfiBounds", "VerifiedWasmLemmas.X86Frame"] if item["stage"] in (3, 4)
        else (["VerifiedWasmLemmas.FuelMonotone"] if item["stage"] == 2 else ["VerifiedWasmLemmas.Leb128Bits"])
    )
    item["refutation_bounty_eligible"] = (not is_proved) and (not is_ratchet)
    item["inFlightPRs"] = []
    item["bounty_tier"] = tier
    item["base_points"] = pts
    item["aging_multiplier_schedule"] = {"0h": 1.0, "48h": 1.25, "96h": 1.5, "168h": 2.0}
    item["ci_envelope"] = {
        "max_hot_path_allocs": 0,
        "max_brick_loc": 400,
        "max_binary_delta_kb": 32,
        "max_antt_check_sec": 30.0,
        "clean_code_supersede_enabled": True,
    }
    opt_entry = {
        "status": "OPEN_OPTIMISE" if (is_proved or is_ratchet) else "LOCKED_UNTIL_IMPL",
        "kind": "architectural_ratchet" if is_ratchet else "socket_ratchet",
        "stage_id": "wasm-core20-x86-64-universal-9w-v2",
        "current_rung": 0,
        "min_improvement_bps": 200,
        "min_step_delta": OPTIMISE_MIN_STEP_DELTA,
        "min_step_delta_ir": OPTIMISE_MIN_STEP_DELTA_IR,
        "max_workload_regression_bps": MAX_WORKLOAD_REGRESSION_BPS,
        "metric": "cg_universal_score",
        "formula": "(mean_9 + worst_9) // 2",
        "sub_focus_metric": item["ratchet"]["metric"] if is_ratchet else "cg_universal_score",
        "standing_score": DAY0_UNIVERSAL_SCORE,
        "standing_ir": DAY0_CACHEGRIND_BASELINE_IR,
        "stretch_targets": {
            "step_2pct_1x": STEP_TARGET_IR,
            "leap_6pct_2x": LEAP_TARGET_IR,
            "architectural_15pct_4x": ARCH_TARGET_IR,
        },
        "stretch_targets_ir": {
            "step_2pct_1x": STEP_TARGET_IR,
            "leap_6pct_2x": LEAP_TARGET_IR,
            "architectural_15pct_4x": ARCH_TARGET_IR,
        },
        "rung_history": [],
    }
    if is_ratchet and "replaces" in item["ratchet"]:
        opt_entry["replaces"] = item["ratchet"]["replaces"]
    item["lifecycle"] = {
        "active_layer": "optimise" if (is_proved or is_ratchet) else "impl",
        "def": {
            "status": "sealed_day0",
            "author": "day0-spec",
            "contract_immutable": True,
            "refutation_eligible": item["refutation_bounty_eligible"],
        },
        "impl": (
            {"status": "proved_day0", "author": "day0-core", "module": item["day0_module"]}
            if is_proved
            else (
                {"status": "architectural_ratchet", "author": None, "module": None}
                if is_ratchet
                else {"status": "OPEN_IMPL", "author": None, "module": None}
            )
        ),
        "optimise": opt_entry,
    }
    item["royalty_chain"] = {
        "cross_layer_royalty_bps": 2000,
        "def_author": "day0-spec",
        "impl_author": "day0-core" if is_proved else None,
        "lemma_modules": list(item["recommended_lemmas"]),
        "optimise_rung_authors": [],
    }

open_impl_count = sum(1 for x in BRICKS if x["spine_status"] == "UNVERIFIED_STUB")
open_arch_ratchets = sum(1 for x in BRICKS if x["spine_status"] == "SPEED_RATCHET_TARGET")
proved_day0_total = sum(day0_counts.values())

manifest = {
    "schema": "verified-wasm-bricks-v1",
    "initiative": "VerifiedWasm",
    "domain": "https://verifiedwasm.org",
    "platform": "https://pnp.fun",
    "repository": "MuncleUscles/verified-wasm",
    "upstream_reuse_royalty_bps": 2000,
    "ratchet_min_improvement_bps": 200,
    "ratchet_min_step_delta": OPTIMISE_MIN_STEP_DELTA,
    "ratchet_min_step_delta_ir": OPTIMISE_MIN_STEP_DELTA_IR,
    "max_workload_regression_bps": MAX_WORKLOAD_REGRESSION_BPS,
    "root_spec_package": "VerifiedWasmSpec",
    "x86_model_package": "X86",
    "universal_ratchet_stage2": {
        "stage_id": "wasm-core20-x86-64-universal-9w-v2",
        "metric": "cg_universal_score",
        "formula": "(mean_9 + worst_9) // 2",
        "virtual_cycles_formula": "ir + 5 * l1_misses + 50 * ll_misses + 10 * branch_mispreds",
        "differential": "(K=5 - K=1) // 4",
        "canonical_salt": "0x202612195741534D",
        "day0_universal_score": DAY0_UNIVERSAL_SCORE,
        "day0_mean_9": DAY0_MEAN_9,
        "day0_mean_8": DAY0_MEAN_9,
        "day0_worst_9": DAY0_WORST_9,
        "day0_worst_8": DAY0_WORST_9,
        "day0_worst_workload": DAY0_WORST_WORKLOAD,
        "day0_bottleneck_queue": list(DAY0_WORKLOAD_SCORES.keys()),
        "min_step_delta": OPTIMISE_MIN_STEP_DELTA,
        "max_workload_regression_bps": MAX_WORKLOAD_REGRESSION_BPS,
        "stretch_targets": {
            "step_2pct_1x": STEP_TARGET_IR,
            "leap_6pct_2x": LEAP_TARGET_IR,
            "architectural_15pct_4x": ARCH_TARGET_IR,
        },
        "boss_markers": DAY0_BOSS_MARKERS,
        "day0_workload_scores": DAY0_WORKLOAD_SCORES,
    },
    "lifecycle_layers": {
        "model": "def-impl-optimise-v2",
        "stage_id": "wasm-core20-x86-64-universal-9w-v2",
        "metric": "cg_universal_score",
        "formula": "(mean_9 + worst_9) // 2",
        "differential": "(K=5 - K=1) // 4",
        "cross_layer_royalty_bps": 2000,
        "auto_promote_impl_to_optimise": True,
        "anti_split_pr_micro_farming": True,
        "day0_universal_score": DAY0_UNIVERSAL_SCORE,
        "day0_mean_9": DAY0_MEAN_9,
        "day0_mean_8": DAY0_MEAN_9,
        "day0_worst_9": DAY0_WORST_9,
        "day0_worst_8": DAY0_WORST_9,
        "day0_worst_workload": DAY0_WORST_WORKLOAD,
        "day0_cachegrind_baseline_ir": DAY0_CACHEGRIND_BASELINE_IR,
        "min_step_delta": OPTIMISE_MIN_STEP_DELTA,
        "min_step_delta_ir": OPTIMISE_MIN_STEP_DELTA_IR,
        "max_workload_regression_bps": MAX_WORKLOAD_REGRESSION_BPS,
        "boss_markers": DAY0_BOSS_MARKERS,
        "stretch_jump_multipliers": [
            {
                "tier": "step",
                "label": "Step (-2%)",
                "min_improvement_bps": 200,
                "factor": 0.98,
                "formula": "new_score <= min(floor(0.98 * S), S - min_step_delta)",
                "starter_target_score": STEP_TARGET_IR,
                "starter_target_ir": STEP_TARGET_IR,
                "point_multiplier": 1.0,
            },
            {
                "tier": "leap",
                "label": "Leap (-6%)",
                "min_improvement_bps": 600,
                "factor": 0.94,
                "formula": "new_score <= min(floor(0.94 * S), S - min_step_delta)",
                "starter_target_score": LEAP_TARGET_IR,
                "starter_target_ir": LEAP_TARGET_IR,
                "point_multiplier": 2.0,
            },
            {
                "tier": "architectural",
                "label": "Architectural (-15%)",
                "min_improvement_bps": 1500,
                "factor": 0.85,
                "formula": "new_score <= min(floor(0.85 * S), S - min_step_delta)",
                "starter_target_score": ARCH_TARGET_IR,
                "starter_target_ir": ARCH_TARGET_IR,
                "point_multiplier": 4.0,
            },
        ],
        "layers": {
            "1_def": {
                "id": "def",
                "label": "1. Build Def",
                "role": "Frozen W3C socket contract (requires/ensures sound-anchored to VerifiedWasmSpec) + UNVERIFIED_STUB fallback + isolated .wast vs wasmtime differential probe",
                "submission_mode": "python3 verifier/verify_submission.py --mode def --def-manifest proposals/<brick-id>/def.json",
                "proposals_dir": "proposals/",
                "schema": "proposals/schema.json",
                "sealed_day0_count": len(BRICKS),
                "open_extension_domains": [
                    "tail-call",
                    "multi-memory",
                    "extended-const",
                    "exception-handling",
                    "gc",
                    "relaxed-simd",
                    "threads",
                    "memory64",
                ],
                "downstream_royalty_bps": 2000,
            },
            "2_impl": {
                "id": "impl",
                "label": "2. Build Impl",
                "role": "First zero-axiom Rattle + Dual-Kernel AnTT proof dissolving UNVERIFIED_STUB within CI envelopes (0 hot allocs, <= 400 LOC, <= 32 KiB .so delta, < 30s check)",
                "submission_mode": "python3 verifier/verify_submission.py --mode full --metric-backend cachegrind --fuzz-count 10000",
                "proved_day0_count": proved_day0_total,
                "open_impl_bounties": open_impl_count,
                "auto_unlocks_layer3_optimise": True,
                "downstream_royalty_bps": 2000,
            },
            "3_optimise": {
                "id": "optimise",
                "label": "3. Optimise",
                "role": "Universal 9-workload (K=5 - K=1) // 4 Cachegrind virtual-cycle (mean_9 + worst_9) // 2 speed ratchet on every proved socket + Stage-4 architectural ratchets with 1.0x / 2.0x / 4.0x jump multipliers",
                "submission_mode": "python3 verifier/verify_submission.py --mode optimise --target-brick <brick-id> --metric-backend cachegrind --fuzz-count 10000",
                "unlocked_socket_ratchets": proved_day0_total,
                "open_architectural_ratchets": open_arch_ratchets,
                "total_open_optimise_targets": proved_day0_total + open_arch_ratchets,
                "locked_until_impl_count": open_impl_count,
                "min_improvement_bps": 200,
                "min_step_delta_ir": OPTIMISE_MIN_STEP_DELTA_IR,
                "upstream_royalty_bps": 2000,
            },
        },
    },
    "swarm_mechanics": {
        "three_layer_lifecycle": {
            "enabled": True,
            "pipeline": ["1. Build Def", "2. Build Impl", "3. Optimise"],
            "auto_promote_impl_to_optimise": True,
            "cross_layer_royalty_bps": 2000,
            "jump_multipliers": {"step_2pct": 1.0, "leap_6pct": 2.0, "architectural_15pct": 4.0},
        },
        "contract_only_sockets": {"enabled": True, "hour1_parallel_unlocked_bricks": sum(1 for x in BRICKS if x["hour1_unlocked"])},
        "ship_of_theseus_spine": {
            "enabled": True,
            "day0_spectest_pass_rate": "100%",
            "proved_rattle_antt_bricks": proved_day0_total,
            "unverified_stub_sockets": open_impl_count,
            "speed_ratchet_targets": open_arch_ratchets,
            "verified_binary_pct": round(100.0 * proved_day0_total / len(BRICKS), 1),
        },
        "shared_lemma_royalties": {"package": "VerifiedWasmLemmas", "manifest": "lemmas/manifest.json", "royalty_bps": 2000},
        "spec_bug_refutations": {"enabled": True, "credit_pct": 100, "witness_module": "VerifiedWasmSockets.Refutation"},
        "claim_radar_and_tiered_bounties": {"min_points": 100, "max_points": 1600, "aging_schedule": {"0h": 1.0, "48h": 1.25, "96h": 1.5, "168h": 2.0}},
        "non_functional_envelopes": {"max_hot_path_allocs": 0, "max_brick_loc": 400, "max_binary_delta_kb": 32, "max_antt_check_sec": 30.0},
    },
    "summary": {
        "total_bricks": len(BRICKS),
        "proved_day0_bricks": proved_day0_total,
        "open_bounty_bricks": sum(open_counts.values()),
        "max_dag_depth": max(depths.values()),
        "total_dependency_edges": sum(len(x["dependencies"]) for x in BRICKS),
        "layers": {
            "def_sealed_day0": len(BRICKS),
            "def_open_extension_lane": True,
            "impl_proved_day0": proved_day0_total,
            "impl_open_bounty": open_impl_count,
            "optimise_open_socket_ratchets": proved_day0_total,
            "optimise_open_arch_ratchets": open_arch_ratchets,
            "optimise_total_open": proved_day0_total + open_arch_ratchets,
            "optimise_locked_until_impl": open_impl_count,
        },
        "stages": {
            str(s): {
                "name": STAGE_NAMES[s],
                "total": stage_counts[s],
                "proved_day0": day0_counts[s],
                "open_bounty": open_counts[s],
            }
            for s in (1, 2, 3, 4)
        },
    },
    "bricks": BRICKS,
}

out_path = ROOT / "bricks" / "manifest.json"
out_path.write_text(json.dumps(manifest, indent=2) + "\n")
print("Generated", out_path, "sha256=", hashlib.sha256(out_path.read_bytes()).hexdigest()[:16])
print("Summary:", json.dumps(manifest["summary"], indent=2))

# Emit frozen machine-checked AnTT typed socket interfaces only when `--emit-sockets` is explicitly requested
if "--emit-sockets" in sys.argv:
    sockets_dir = ROOT / "bricks" / "sockets" / "src"
    sockets_dir.mkdir(parents=True, exist_ok=True)
    (ROOT / "bricks" / "sockets" / "antt-project.json").write_text(json.dumps({
        "name": "VerifiedWasmSockets",
        "mounts": {
            "VerifiedWasmSpec": "../spec",
            "X86": "../compiler/backend/refinement/model/source/x86",
            "native": "../antt/lib/native",
            "std": "../antt/lib",
        },
        "native-extensions": ["nat", "char", "string"],
    }, indent=2) + "\n")
    (ROOT / "bricks" / "sockets" / "BUILD.bazel").write_text("""load("@rattle//bazel:antt.bzl", "antt_library")

    antt_library(
        name = "sockets",
        folder = "sockets",
        jobs = 4,
        visibility = ["//visibility:public"],
        deps = [
            "//spec",
            "@rattle//compiler/backend/refinement/model/source:x86",
        ],
    )
    """)

    (sockets_dir / "Lib.antt").write_text("pub mod Sockets\npub mod Refutation\n")
    (sockets_dir / "Sockets.antt").write_text("""-- Frozen AnTT Typed Socket Interfaces for the 180-Brick VerifiedWasm Compositional DAG.
    -- Downstream bricks on pnp.fun compose purely through these immutable socket contracts,
    -- unlocking all open sockets in parallel on Hour 1 and attributing 20% upstream royalties.
    use X86.Base.Bits
    from X86.Base.Bits use Byte
    from X86.Base.Table use get
    from X86.Init use List, Nat, Option, [], mulNat, some, true, ◌*◌, ◌<◌, ◌∷◌, ◌≡◌
    from X86.State.Regs use Gpr
    from X86.Syntax.Instr use Instr
    from VerifiedWasmSpec.Semantics use
        ExecOutcome, Result, Store, WasmVal, eval_f32_binop, eval_i32_binop, eval_i64_binop,
        eval_simd_binop, mem_load_bytes, run_metered
    from VerifiedWasmSpec.Syntax use
        FloatBinOp, I32BinOp, I64BinOp, Instr as WasmInstr, MemArg, SimdOp, U32, U64, V128, WasmModule
    from VerifiedWasmSpec.Validation use
        EngineConfig, StackState, ValCtx, check_instr, decode_uleb32, validate_module,
        validate_module_cfg
    from VerifiedWasmSpec.X86JitSpec use
        EncodesX86Seq, JitMachineRun, RegTable, SandboxRegions, Theorem1_SandboxContainment,
        Theorem2_SemanticEquivalence, ValidSandbox, X86Dispatches, sfi_ea64

    -- Stage 1 Granular Sockets (LEB128, Opcode Typechecker & Full Binary Module Validator)
    pub record Stage1Leb128Socket : Type 0 where
      pub decode : List Byte → Option (Nat × List Byte)
      pub exact_uleb32 : (raw : List Byte) → decode raw ≡ decode_uleb32 raw

    pub record Stage1OpcodeTypecheckSocket : Type 0 where
      pub check : ValCtx → WasmInstr → StackState → Option StackState
      pub exact_typing : (ctx : ValCtx) (ins : WasmInstr) (st : StackState) → check ctx ins st ≡ check_instr ctx ins st

    pub record Stage1ValidatorSocket : Type 0 where
      pub decode_and_validate : EngineConfig → List Byte → Option WasmModule
      pub sound_wrt_spec :
          (cfg : EngineConfig) (raw : List Byte) (m : WasmModule)
          → decode_and_validate cfg raw ≡ some m
          → validate_module_cfg cfg m ≡ true

    -- Stage 2 Granular Sockets (32/64-bit Integer ALU, IEEE-754 Canonical-NaN Float ALU, SFI Memory & Interpreter)
    pub record Stage2Alu32Socket (op : I32BinOp) : Type 0 where
      pub eval : U32 → U32 → Result U32
      pub exact_w3c : (a b : U32) → eval a b ≡ eval_i32_binop op a b

    pub record Stage2Alu64Socket (op : I64BinOp) : Type 0 where
      pub eval : U64 → U64 → Result U64
      pub exact_w3c : (a b : U64) → eval a b ≡ eval_i64_binop op a b

    pub record Stage2Float32Socket (op : FloatBinOp) : Type 0 where
      pub eval : U32 → U32 → U32
      pub exact_ieee_canon_nan : (a b : U32) → eval a b ≡ eval_f32_binop op a b

    pub record Stage2MemoryLoadSocket : Type 0 where
      pub load : List Byte → U32 → MemArg → (width : Nat) → Result (List Byte)
      pub exact_bounds :
          (mem : List Byte) (base : U32) (arg : MemArg) (w : Nat)
          → load mem base arg w ≡ mem_load_bytes mem base arg w

    pub record Stage2InterpreterSocket : Type 0 where
      pub exec_export : (fuel : Nat) → WasmModule → (func_idx : Nat) → (args : List WasmVal) → Store → ExecOutcome
      pub exact_spec_refinement :
          (fuel : Nat) (m : WasmModule) (func_idx : Nat) (args : List WasmVal) (st : Store)
          → validate_module m ≡ true
          → exec_export fuel m func_idx args st ≡ run_metered fuel m func_idx args st

    -- Stage 3 Per-Opcode x86-64 Lowering Sockets:
    -- Directly bridge emitted bytes -> `X86.Decode.Decoder.decode` -> `X86.Insn.Instr.dispatch` -> W3C `Semantics.antt`!
    pub record Stage3RegAlu64Socket (op : I64BinOp) : Type 0 where
      pub emitted_bytes : List Byte
      pub step_len : U64
      pub x86_instr : Instr
      pub decodes_universally : EncodesX86Seq emitted_bytes [ x86_instr ]
      pub executes_on_x86_model :
          X86Dispatches x86_instr step_len (λ r t.
            Result.ok (get t.gpr Gpr.rax) ≡ eval_i64_binop op (get r.gpr Gpr.rax) (get r.gpr Gpr.rcx))

    pub record Stage3RegAlu32Socket (op : I32BinOp) : Type 0 where
      pub emitted_bytes : List Byte
      pub step_len : U64
      pub x86_instr : Instr
      pub decodes_universally : EncodesX86Seq emitted_bytes [ x86_instr ]
      pub executes_and_zero_extends_on_x86_model :
          X86Dispatches x86_instr step_len (λ r t.
            (out32 : U32)
            × (eval_i32_binop op (Bits.zext 32 (get r.gpr Gpr.rax)) (Bits.zext 32 (get r.gpr Gpr.rcx)) ≡ Result.ok out32)
            × (get t.gpr Gpr.rax ≡ Bits.zext 64 out32))

    pub record Stage3SfiAddrSocket : Type 0 where
      pub emitted_bytes : List Byte
      pub step_len : U64
      pub x86_instr : Instr
      pub decodes_universally : EncodesX86Seq emitted_bytes [ x86_instr ]
      pub executes_sfi_ea64_on_x86_model :
          X86Dispatches x86_instr step_len (λ r t.
            (base32 off32 : U32)
            → get r.gpr Gpr.rax ≡ Bits.zext 64 base32
            → get r.gpr Gpr.rdx ≡ Bits.zext 64 off32
            → get t.gpr Gpr.rax ≡ sfi_ea64 base32 off32)

    -- Stage 3 Whole-Function Baseline JIT Socket (Consistent, Non-Vacuous Execution Binding)
    pub record Stage3BaselineJitSocket : Type 0 where
      pub compile_func : WasmModule → (func_idx : Nat) → Option (List Byte)
      pub trace_x86 : WasmModule → (func_idx : Nat) → List Instr
      pub run_compiled :
          WasmModule → (func_idx : Nat) → SandboxRegions → (fuel : Nat) → List WasmVal → Store → RegTable → JitMachineRun
      pub init_regs_bound :
          (m : WasmModule) (idx : Nat) (sb : SandboxRegions) (fuel : Nat) (args : List WasmVal) (st : Store) (iregs : RegTable)
          → (run_compiled m idx sb fuel args st iregs).init_regs ≡ iregs
      pub containment :
          (m : WasmModule) (idx : Nat) (sb : SandboxRegions) (bytes : List Byte)
          (fuel : Nat) (args : List WasmVal) (st : Store) (iregs : RegTable)
          → validate_module m ≡ true → ValidSandbox sb → compile_func m idx ≡ some bytes
          → Theorem1_SandboxContainment sb bytes (trace_x86 m idx) (run_compiled m idx sb fuel args st iregs)
      pub equivalence :
          (m : WasmModule) (idx : Nat) (sb : SandboxRegions) (bytes : List Byte)
          (fuel : Nat) (args : List WasmVal) (st : Store) (iregs : RegTable)
          → validate_module m ≡ true → ValidSandbox sb → compile_func m idx ≡ some bytes
          → Theorem2_SemanticEquivalence m idx fuel args st (run_compiled m idx sb fuel args st iregs)

    -- Stage 4 Sockets: v128 SIMD Lane Equivalence & >= 2% (200 bps) Retired-Instruction Speed Ratchet
    pub record Stage4SimdLaneSocket (op : SimdOp) : Type 0 where
      pub eval : V128 → V128 → V128
      pub exact_lanes : (a b : V128) → eval a b ≡ eval_simd_binop op a b

    pub record Stage4RatchetSocket (A B : Type 0) : Type 0 where
      pub baseline : A → B
      pub candidate : A → B
      pub semantic_equiv : (x : A) → candidate x ≡ baseline x
      pub baseline_ir : Nat
      pub candidate_ir : Nat
      pub min_2pct_improvement : candidate_ir * 10000 < baseline_ir * 9801
    """)


(ROOT / "bricks" / "README.md").write_text(
    f"# VerifiedWasm 180-Brick Compositional Swarm DAG (3-Layer `Def -> Impl -> Optimise` Lifecycle)\n\n"
    f"- **Manifest:** `bricks/manifest.json` (`{manifest['summary']['total_bricks']}` bricks across 4 stages, `{manifest['summary']['total_dependency_edges']}` DAG edges, max depth `{manifest['summary']['max_dag_depth']}`)\n"
    f"- **Layer 1 (`Build Def`):** `{manifest['summary']['layers']['def_sealed_day0']}` sealed Day-0 W3C Core 2.0 + `v128` SIMD sockets + `OPEN_DEF` post-Core-2.0 W3C extension lane (`proposals/schema.json`, `--mode def`)\n"
    f"- **Layer 2 (`Build Impl`):** `{manifest['summary']['proved_day0_bricks']}` Day-0 proved bricks + `{manifest['summary']['layers']['impl_open_bounty']}` open `UNVERIFIED_STUB` bounties (auto-promoting `IMPL -> OPTIMISE` upon proof)\n"
    f"- **Layer 3 (`Optimise` · Stage-2 Universal Ratchet `wasm-core20-x86-64-universal-9w-v2`):** `{manifest['summary']['layers']['optimise_total_open']}` live open speed ratchets (`{manifest['summary']['layers']['optimise_open_socket_ratchets']}` proved-socket ratchets + `{manifest['summary']['layers']['optimise_open_arch_ratchets']}` Stage-4 architectural ratchets) scored on 9-workload `(K=5 - K=1) // 4` Valgrind Cachegrind 13-counter virtual cycles `cg_universal_score = (mean_9 + worst_9) // 2` (`Day-0 S = {DAY0_UNIVERSAL_SCORE:,}`, `mean_9 = {DAY0_MEAN_9:,}`, `worst_9 = {DAY0_WORST_9:,}` on `{DAY0_WORST_WORKLOAD}`, `min_step_delta = {OPTIMISE_MIN_STEP_DELTA}`, per-workload regression cap `<= +20%`):\n"
    f"  - **`Step (-2% -> 1.0x)`**: `<= {STEP_TARGET_IR:,}`\n"
    f"  - **`Leap (-6% -> 2.0x)`**: `<= {LEAP_TARGET_IR:,}`\n"
    f"  - **`Architectural (-15% -> 4.0x)`**: `<= {ARCH_TARGET_IR:,}`\n"
    f"  - **Boss Lines (`cg_universal_score`):** `Cranelift (9-wl) = {DAY0_BOSS_MARKERS['wasmtime_cranelift']:,}` · `wasmi = {DAY0_BOSS_MARKERS['wasmi']:,}` · `Winch = {DAY0_BOSS_MARKERS['wasmtime_winch']:,}` · `Cranelift (exec_mean8) = {DAY0_BOSS_MARKERS['wasmtime_cranelift_exec_mean8']:,}`\n"
    f"- **Cross-Layer Royalty Attribution:** `20%` (`2,000 bps`) recurring attribution across `Layer 1 Def -> Layer 2 Impl + VerifiedWasmLemmas -> Layer 3 Optimise` rungs\n"
    f"- **Frozen Socket Interfaces:** `bricks/sockets/src/Sockets.antt` (machine-checked against `VerifiedWasmSpec` & `X86`)\n"
)
