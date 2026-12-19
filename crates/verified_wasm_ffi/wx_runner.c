/*
 * VerifiedWasm Strict W^X Native x86-64 Code Runner, Demand-Paged Guarded Arena & C-ABI Helpers.
 * Enforces `W^X` hardware invariant:
 *   1. `mmap(NULL, map_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)`
 *   2. `memcpy(rw_ptr, jit_bytes, code_len)`
 *   3. `mprotect(rw_ptr, map_len, PROT_READ | PROT_EXEC)` (NEVER `PROT_WRITE | PROT_EXEC`!)
 * Guest linear memory (up to full W3C 65,536 pages = 4 GiB) and JIT scratch frames use
 * demand-paged anonymous `mmap` (`MAP_NORESERVE`) followed by a 64 KiB `PROT_NONE` hardware guard page.
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#ifndef MAP_NORESERVE
#define MAP_NORESERVE 0
#endif

typedef struct {
    uint8_t  *mem_base;         /* +0  */
    uint64_t  mem_len;          /* +8  */
    uint64_t *scratch_base;     /* +16 */
    uint64_t  fuel;             /* +24 */
    uint64_t  call_depth;       /* +32 */
    uint64_t  ret_val;          /* +40 */
    uint64_t  trap_code;        /* +48 */
    uint64_t *globals_base;     /* +56 */
    uint64_t  scratch_byte_cap; /* +64 */
    uint64_t  mem_cap_pages;    /* +72 */
} jit_vm_ctx_t;

typedef struct {
    uint32_t trap_code;
    uint32_t has_value;
    uint64_t value_bits;
    uint32_t result_type;
    uint32_t _pad;
    uint64_t fuel_remaining;
    uint64_t fuel_consumed;
} c_receipt_t;

static size_t round_page_len(size_t n) {
    long ps = sysconf(_SC_PAGESIZE);
    size_t page = (ps > 0) ? (size_t)ps : 4096u;
    size_t rem = n % page;
    return rem == 0 ? (n == 0 ? page : n) : (n + (page - rem));
}

uintptr_t vw_arena_map_guarded(size_t rw_bytes, size_t *out_map_len) {
    if (!out_map_len) {
        return 0;
    }
    size_t guard_bytes = 65536u;
    size_t rw_aligned = (rw_bytes == 0) ? 0 : round_page_len(rw_bytes);
    size_t total_len = rw_aligned + guard_bytes;
    void *p = mmap(
        NULL,
        total_len,
        PROT_NONE,
        MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE,
        -1,
        0
    );
    if (p == MAP_FAILED) {
        return 0;
    }
    if (rw_aligned > 0) {
        if (mprotect(p, rw_aligned, PROT_READ | PROT_WRITE) != 0) {
            munmap(p, total_len);
            return 0;
        }
    }
    *out_map_len = total_len;
    return (uintptr_t)p;
}

int32_t vw_arena_unmap(uintptr_t addr, size_t map_len) {
    if (addr == 0 || map_len == 0) {
        return 0;
    }
    return munmap((void *)addr, map_len) == 0 ? 0 : -1;
}

void vw_arena_write_u64(uintptr_t base_addr, size_t slot_idx, uint64_t val) {
    if (base_addr != 0) {
        ((uint64_t *)base_addr)[slot_idx] = val;
    }
}

int32_t vw_arena_copy(uintptr_t dst_addr, uintptr_t src_addr, size_t len) {
    if (len == 0) {
        return 0;
    }
    if (dst_addr == 0 || src_addr == 0) {
        return -1;
    }
    memcpy((void *)dst_addr, (const void *)src_addr, len);
    return 0;
}

uintptr_t vw_wx_map_rx(const uint8_t *code_ptr, size_t code_len, size_t *out_map_len) {
    if (!code_ptr || code_len == 0 || !out_map_len) {
        return 0;
    }
    size_t map_len = round_page_len(code_len);
    void *p = mmap(NULL, map_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        return 0;
    }
    memcpy(p, code_ptr, code_len);
    if (mprotect(p, map_len, PROT_READ | PROT_EXEC) != 0) {
        munmap(p, map_len);
        return 0;
    }
    __builtin___clear_cache((char *)p, (char *)p + code_len);
    *out_map_len = map_len;
    return (uintptr_t)p;
}

int32_t vw_wx_unmap(uintptr_t rx_addr, size_t map_len) {
    if (rx_addr == 0 || map_len == 0) {
        return 0;
    }
    return munmap((void *)rx_addr, map_len) == 0 ? 0 : -1;
}

uint32_t vw_wx_invoke(
    uintptr_t rx_addr,
    uint32_t entry_offset,
    uintptr_t mem_base_addr,
    uint64_t mem_len,
    uint64_t mem_cap_pages,
    uintptr_t scratch_base_addr,
    uint64_t scratch_byte_cap,
    uint64_t *globals_base,
    uint64_t initial_fuel,
    uint64_t *out_ret_val,
    uint64_t *out_rem_fuel,
    uint64_t *out_new_mem_len
) {
    jit_vm_ctx_t ctx;
    ctx.mem_base = (uint8_t *)mem_base_addr;
    ctx.mem_len = mem_len;
    ctx.scratch_base = (uint64_t *)scratch_base_addr;
    ctx.fuel = initial_fuel;
    ctx.call_depth = 0;
    ctx.ret_val = 0;
    ctx.trap_code = 0;
    ctx.globals_base = globals_base;
    ctx.scratch_byte_cap = scratch_byte_cap;
    ctx.mem_cap_pages = mem_cap_pages;

    typedef uint32_t (*jit_entry_fn_t)(jit_vm_ctx_t *);
    jit_entry_fn_t fn = (jit_entry_fn_t)(rx_addr + (uintptr_t)entry_offset);
    uint32_t trap = fn(&ctx);

    *out_ret_val = ctx.ret_val;
    *out_rem_fuel = ctx.fuel;
    *out_new_mem_len = ctx.mem_len;
    return trap;
}

int32_t vw_wx_audit_proc_maps(void) {
    /* Map `mov eax, 42; ret` (`B8 2A 00 00 00 C3`), audit `/proc/self/maps` permissions == `r-xp`, execute, unmap. */
    static const uint8_t probe[6] = { 0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3 };
    size_t map_len = 0;
    uintptr_t addr = vw_wx_map_rx(probe, sizeof(probe), &map_len);
    if (addr == 0) {
        return -1;
    }
    FILE *f = fopen("/proc/self/maps", "r");
    int found_rx_only = 0;
    int found_wx_violation = 0;
    if (f) {
        char line[512];
        while (fgets(line, sizeof(line), f)) {
            unsigned long lo = 0, hi = 0;
            char perms[8] = {0};
            if (sscanf(line, "%lx-%lx %7s", &lo, &hi, perms) == 3) {
                if ((uintptr_t)lo <= addr && addr < (uintptr_t)hi) {
                    if (strchr(perms, 'w') && strchr(perms, 'x')) {
                        found_wx_violation = 1;
                    } else if (strchr(perms, 'r') && strchr(perms, 'x') && !strchr(perms, 'w')) {
                        found_rx_only = 1;
                    }
                }
            }
        }
        fclose(f);
    }
    typedef uint32_t (*probe_fn_t)(void);
    uint32_t val = ((probe_fn_t)addr)();
    vw_wx_unmap(addr, map_len);
    if (found_wx_violation || !found_rx_only || val != 42u) {
        return -2;
    }
    return 0;
}

int32_t vw_c_read_config(uintptr_t cfg_addr, uint32_t *out_floats, uint32_t *out_max_pages) {
    if (cfg_addr == 0) {
        *out_floats = 1;
        *out_max_pages = 256;
        return 0;
    }
    const uint32_t *p = (const uint32_t *)cfg_addr;
    *out_floats = p[0];
    *out_max_pages = p[1];
    return 0;
}

int32_t vw_c_copy_in_u8(uintptr_t src_addr, uint8_t *dst_ptr, size_t len) {
    if (len == 0) return 0;
    if (src_addr == 0 || !dst_ptr) return -1;
    memcpy(dst_ptr, (const void *)src_addr, len);
    return 0;
}

int32_t vw_c_copy_out_u8(const uint8_t *src_ptr, uintptr_t dst_addr, size_t len) {
    if (len == 0) return 0;
    if (!src_ptr || dst_addr == 0) return -1;
    memcpy((void *)dst_addr, src_ptr, len);
    return 0;
}

int32_t vw_c_copy_in_u64(uintptr_t src_addr, uint64_t *dst_ptr, size_t count) {
    if (count == 0) return 0;
    if (src_addr == 0 || !dst_ptr) return -1;
    memcpy(dst_ptr, (const void *)src_addr, count * sizeof(uint64_t));
    return 0;
}

void vw_c_write_i32(uintptr_t out_addr, int32_t v) {
    if (out_addr != 0) {
        *((int32_t *)out_addr) = v;
    }
}

int32_t vw_c_write_receipt(
    uintptr_t out_addr,
    uint32_t trap_code,
    uint32_t has_value,
    uint64_t value_bits,
    uint32_t result_type,
    uint64_t fuel_remaining,
    uint64_t fuel_consumed
) {
    if (out_addr == 0) return -1;
    c_receipt_t *r = (c_receipt_t *)out_addr;
    r->trap_code = trap_code;
    r->has_value = has_value;
    r->value_bits = value_bits;
    r->result_type = result_type;
    r->_pad = 0;
    r->fuel_remaining = fuel_remaining;
    r->fuel_consumed = fuel_consumed;
    return 0;
}
