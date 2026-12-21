/*
 * VerifiedWasm (`verifiedwasm.org`) — Pure Standard W3C WebAssembly C-ABI (`libverified_wasm.so`)
 * Formally Verified in Anthropic's Rattle + AnTT (`x86-model`) with Zero Axioms.
 *
 * Zero-Docker C11 / C++ Quickstart on x86-64 Linux:
 *   curl -fsSLO https://github.com/MuncleUscles/verified-wasm/releases/download/ffi-latest/libverified_wasm-x86_64-linux.so
 *   curl -fsSLO https://github.com/MuncleUscles/verified-wasm/releases/download/ffi-latest/libverified_wasm-x86_64-linux.so.sha256
 *   sha256sum --check --strict libverified_wasm-x86_64-linux.so.sha256
 *   ln -sf libverified_wasm-x86_64-linux.so libverified_wasm.so
 *   cc -std=c11 -O3 app.c -Iinclude -L. -lverified_wasm -Wl,-rpath,'$ORIGIN' -o app
 */
#ifndef VERIFIED_WASM_H
#define VERIFIED_WASM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* W3C Trap Codes returned in `verified_wasm_receipt_t.trap_code`. */
#define VERIFIED_WASM_TRAP_NONE                 0u
#define VERIFIED_WASM_TRAP_UNREACHABLE          1u
#define VERIFIED_WASM_TRAP_OUT_OF_FUEL          2u
#define VERIFIED_WASM_TRAP_OOB_MEMORY           3u
#define VERIFIED_WASM_TRAP_DIV_BY_ZERO          4u
#define VERIFIED_WASM_TRAP_INT_OVERFLOW         5u
#define VERIFIED_WASM_TRAP_CALL_STACK_EXHAUSTED 6u
#define VERIFIED_WASM_TRAP_INDIRECT_CALL_FAULT  7u
#define VERIFIED_WASM_TRAP_UNVERIFIED_STUB      9u

/* W3C Value Type Tags returned in `verified_wasm_receipt_t.result_type`. */
#define VERIFIED_WASM_VALTYPE_I32 0u
#define VERIFIED_WASM_VALTYPE_I64 1u
#define VERIFIED_WASM_VALTYPE_F32 2u
#define VERIFIED_WASM_VALTYPE_F64 3u

/* Stage-1 Validation & Runtime Error Codes (`rc < 0`; `rc <= -1000` = open Ship-of-Theseus stub socket `-(rc + 1000)`). */
#define VERIFIED_WASM_OK                        0
#define VERIFIED_WASM_ERR_UNEXPECTED_EOF       (-1)
#define VERIFIED_WASM_ERR_BAD_MAGIC_OR_VERSION (-2)
#define VERIFIED_WASM_ERR_OVERLONG_LEB128      (-3)
#define VERIFIED_WASM_ERR_SECTION_ORDER        (-4)
#define VERIFIED_WASM_ERR_INVALID_TYPE_OR_OP   (-5)
#define VERIFIED_WASM_ERR_MEMORY_LIMIT         (-6)
#define VERIFIED_WASM_ERR_FLOATS_DISABLED      (-7)
#define VERIFIED_WASM_ERR_ALIGNMENT            (-8)
#define VERIFIED_WASM_ERR_TYPE_MISMATCH        (-9)
#define VERIFIED_WASM_ERR_STACK_UNDERFLOW      (-10)
#define VERIFIED_WASM_ERR_CONTROL_MISMATCH     (-11)
#define VERIFIED_WASM_ERR_UNKNOWN_INDEX        (-12)
#define VERIFIED_WASM_ERR_DUPLICATE_EXPORT     (-13)
#define VERIFIED_WASM_ERR_INVALID_UTF8         (-14)
#define VERIFIED_WASM_ERR_CODE_COUNT_MISMATCH  (-15)
#define VERIFIED_WASM_ERR_TOO_MANY_LOCALS      (-16)
#define VERIFIED_WASM_ERR_STUB_SOCKET_BASE     (-1000)

typedef uint64_t verified_wasm_handle_t;

typedef struct {
    uint32_t wasm_floats_enabled; /* 1 = allow f32/f64, 0 = reject any float type/opcode */
    uint32_t max_memory_pages;    /* W3C 64KiB page cap (<= 65536) */
} verified_wasm_config_t;

typedef struct {
    uint32_t trap_code;      /* VERIFIED_WASM_TRAP_* (0 = normal completion) */
    uint32_t has_value;      /* 1 if function returned a value, 0 otherwise */
    uint64_t value_bits;     /* Raw 32-bit (zero-extended) or 64-bit return value bits */
    uint32_t result_type;    /* VERIFIED_WASM_VALTYPE_* (0=I32, 1=I64, 2=F32, 3=F64) */
    uint32_t _pad;
    uint64_t fuel_remaining; /* Exact remaining deterministic fuel */
    uint64_t fuel_consumed;  /* Exact consumed deterministic fuel */
} verified_wasm_receipt_t;

/* Stage 1: Validate a `.wasm` binary buffer. Returns 0 on valid proved module, < 0 on rejection (<= -1000 = open Ship-of-Theseus stub socket). */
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
