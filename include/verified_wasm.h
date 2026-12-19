/*
 * VerifiedWasm (`verifiedwasm.org`) — Pure Standard W3C WebAssembly C-ABI (`libverified_wasm.so`)
 * Formally Verified in Anthropic's Rattle + AnTT (`x86-model`).
 */
#ifndef VERIFIED_WASM_H
#define VERIFIED_WASM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef uint64_t verified_wasm_handle_t;

typedef struct {
    uint32_t wasm_floats_enabled; /* 1 = allow f32/f64, 0 = reject any float type/opcode */
    uint32_t max_memory_pages;    /* W3C 64KiB page cap (<= 65536) */
} verified_wasm_config_t;

typedef struct {
    uint32_t trap_code;      /* 0=None, 1=Unreachable, 2=OutOfFuel, 3=OOBMemory, 4=DivByZero, 5=IntOverflow, 6=CallStackExhausted */
    uint32_t has_value;      /* 1 if function returned a value, 0 otherwise */
    uint64_t value_bits;     /* Raw 32-bit (zero-extended) or 64-bit return value bits */
    uint32_t result_type;    /* 0=I32, 1=I64, 2=F32, 3=F64 */
    uint32_t _pad;
    uint64_t fuel_remaining; /* Exact remaining deterministic fuel */
    uint64_t fuel_consumed;  /* Exact consumed deterministic fuel */
} verified_wasm_receipt_t;

/* Stage 1: Validate a `.wasm` binary buffer. Returns 0 on valid proved module, < 0 on rejection (< -1000 = open Ship-of-Theseus stub socket). */
int32_t verified_wasm_validate(
    const uint8_t *wasm_ptr,
    size_t wasm_len,
    const verified_wasm_config_t *cfg_ptr
);

/* Stage 2 + 3: Instantiate module (allocates deterministic linear memory, applies data segments, compiles & W^X-maps verified x86-64 JIT). */
verified_wasm_handle_t verified_wasm_instantiate(
    const uint8_t *wasm_ptr,
    size_t wasm_len,
    const verified_wasm_config_t *cfg_ptr,
    int32_t *out_err
);

/* Stage 2: Execute exported function on the Verified Deterministic Fuel-Metered Interpreter. */
int32_t verified_wasm_call_metered(
    verified_wasm_handle_t handle,
    const uint8_t *export_name_ptr,
    size_t export_name_len,
    const uint64_t *args_ptr,
    size_t args_len,
    uint64_t initial_fuel,
    verified_wasm_receipt_t *out_receipt
);

/* Stage 3: Execute exported function natively on the Verified Single-Pass x86-64 Baseline JIT (strict W^X `r-xp`). */
int32_t verified_wasm_call_jit_metered(
    verified_wasm_handle_t handle,
    const uint8_t *export_name_ptr,
    size_t export_name_len,
    const uint64_t *args_ptr,
    size_t args_len,
    uint64_t initial_fuel,
    verified_wasm_receipt_t *out_receipt
);

/* Guest linear-memory read/write/length inspection. */
size_t verified_wasm_memory_len(verified_wasm_handle_t handle);

int32_t verified_wasm_read_memory(
    verified_wasm_handle_t handle,
    uint32_t offset,
    uint8_t *dst_ptr,
    size_t len
);

int32_t verified_wasm_write_memory(
    verified_wasm_handle_t handle,
    uint32_t offset,
    const uint8_t *src_ptr,
    size_t len
);

/* Inspect compiled x86-64 JIT machine-code byte length and copy bytes out for disassembler/model audit. */
size_t verified_wasm_jit_code_len(verified_wasm_handle_t handle);

int32_t verified_wasm_copy_jit_code(
    verified_wasm_handle_t handle,
    uint8_t *dst_ptr,
    size_t max_len
);

/* Runtime `/proc/self/maps` W^X self-audit: verifies live JIT pages are strictly `r-xp` and NEVER writable+executable. */
int32_t verified_wasm_wx_self_test(void);

/* Destroy instance and unmap W^X JIT pages. */
int32_t verified_wasm_destroy(verified_wasm_handle_t handle);

#ifdef __cplusplus
}
#endif

#endif /* VERIFIED_WASM_H */
