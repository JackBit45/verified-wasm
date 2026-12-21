//! Real Compiled W3C `.wasm` Workloads & Adversarial Trap/Malformed Binary Corpus.
//! Covers:
//!   1. Iterative & Recursive Fibonacci + Iterative & Recursive Factorial
//!   2. In-memory Adler-32 checksum & full RFC 7693 Blake2s-256 hash over guest linear memory
//!   3. Adversarial traps (OOB memory, `0xFFFFFFFF + 4` wraparound, `INT_MIN / -1`, `INT_MIN % -1`,
//!      div-by-zero, call-depth exhaustion, deterministic `OutOfFuel` cutoffs) & malformed binaries.

pub const WAT_FIB_FACT: &str = r#"
(module
  (func $fib_iter (export "fib_iter") (param $n i32) (result i32)
    (local $a i32) (local $b i32) (local $i i32) (local $tmp i32)
    (local.set $a (i32.const 0))
    (local.set $b (i32.const 1))
    (local.set $i (i32.const 0))
    (block $done
      (loop $lp
        (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
        (local.set $tmp (i32.add (local.get $a) (local.get $b)))
        (local.set $a (local.get $b))
        (local.set $b (local.get $tmp))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $lp)
      )
    )
    (local.get $a)
  )

  (func $fib_rec (export "fib_rec") (param $n i32) (result i32)
    (if (result i32) (i32.lt_u (local.get $n) (i32.const 2))
      (then (local.get $n))
      (else
        (i32.add
          (call $fib_rec (i32.sub (local.get $n) (i32.const 1)))
          (call $fib_rec (i32.sub (local.get $n) (i32.const 2)))
        )
      )
    )
  )

  (func $fact_iter (export "fact_iter") (param $n i64) (result i64)
    (local $acc i64) (local $i i64)
    (local.set $acc (i64.const 1))
    (local.set $i (i64.const 2))
    (block $done
      (loop $lp
        (br_if $done (i64.gt_u (local.get $i) (local.get $n)))
        (local.set $acc (i64.mul (local.get $acc) (local.get $i)))
        (local.set $i (i64.add (local.get $i) (i64.const 1)))
        (br $lp)
      )
    )
    (local.get $acc)
  )

  (func $fact_rec (export "fact_rec") (param $n i64) (result i64)
    (if (result i64) (i64.le_u (local.get $n) (i64.const 1))
      (then (i64.const 1))
      (else
        (i64.mul
          (local.get $n)
          (call $fact_rec (i64.sub (local.get $n) (i64.const 1)))
        )
      )
    )
  )
)
"#;

pub const WAT_ADLER32: &str = r#"
(module
  (memory (export "memory") 2 16)
  (func (export "adler32") (param $ptr i32) (param $len i32) (result i32)
    (local $a i32) (local $b i32) (local $i i32)
    (local.set $a (i32.const 1))
    (local.set $b (i32.const 0))
    (local.set $i (i32.const 0))
    (block $done
      (loop $lp
        (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
        (local.set $a
          (i32.rem_u
            (i32.add (local.get $a) (i32.load8_u (i32.add (local.get $ptr) (local.get $i))))
            (i32.const 65521)
          )
        )
        (local.set $b
          (i32.rem_u
            (i32.add (local.get $b) (local.get $a))
            (i32.const 65521)
          )
        )
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $lp)
      )
    )
    (i32.or (i32.shl (local.get $b) (i32.const 16)) (local.get $a))
  )
)
"#;

/// Full RFC 7693 Blake2s-256 over guest linear memory!
/// Scratch layout inside page 0 (`0x3000..0x3200`):
///   0x3000: SIGMA[10][16] (160 bytes)
///   0x3100: IV[0..7] (32 bytes)
///   0x3120: h[0..7] (32 bytes)
///   0x3140: v[0..15] (64 bytes)
///   0x3180: m[0..15] padded 64-byte block
pub const WAT_BLAKE2S: &str = r#"
(module
  (memory (export "memory") 2 16)
  (data (i32.const 12288)
    "\00\01\02\03\04\05\06\07\08\09\0a\0b\0c\0d\0e\0f"
    "\0e\0a\04\08\09\0f\0d\06\01\0c\00\02\0b\07\05\03"
    "\0b\08\0c\00\05\02\0f\0d\0a\0e\03\06\07\01\09\04"
    "\07\09\03\01\0d\0c\0b\0e\02\06\05\0a\04\00\0f\08"
    "\09\00\05\07\02\04\0a\0f\0e\01\0b\0c\06\08\03\0d"
    "\02\0c\06\0a\00\0b\08\03\04\0d\07\05\0f\0e\01\09"
    "\0c\05\01\0f\0e\0d\04\0a\00\07\06\03\09\02\08\0b"
    "\0d\0b\07\0e\0c\01\03\09\05\00\0f\04\08\06\02\0a"
    "\06\0f\0e\09\0b\03\00\08\0c\02\0d\07\01\04\0a\05"
    "\0a\02\08\04\07\06\01\05\0f\0b\09\0e\03\0c\0d\00"
  )
  (data (i32.const 12544)
    "\67\e6\09\6a\85\ae\67\bb\72\f3\6e\3c\3a\f5\4f\a5"
    "\7f\52\0e\51\8c\68\05\9b\ab\d9\83\1f\19\cd\e0\5b"
  )

  (func $g (param $a i32) (param $b i32) (param $c i32) (param $d i32) (param $x i32) (param $y i32)
    (local $ap i32) (local $bp i32) (local $cp i32) (local $dp i32)
    (local $va i32) (local $vb i32) (local $vc i32) (local $vd i32)
    (local.set $ap (i32.add (i32.const 12608) (i32.shl (local.get $a) (i32.const 2))))
    (local.set $bp (i32.add (i32.const 12608) (i32.shl (local.get $b) (i32.const 2))))
    (local.set $cp (i32.add (i32.const 12608) (i32.shl (local.get $c) (i32.const 2))))
    (local.set $dp (i32.add (i32.const 12608) (i32.shl (local.get $d) (i32.const 2))))

    (local.set $va (i32.load (local.get $ap)))
    (local.set $vb (i32.load (local.get $bp)))
    (local.set $vc (i32.load (local.get $cp)))
    (local.set $vd (i32.load (local.get $dp)))

    (local.set $va (i32.add (i32.add (local.get $va) (local.get $vb)) (local.get $x)))
    (local.set $vd (i32.rotr (i32.xor (local.get $vd) (local.get $va)) (i32.const 16)))
    (local.set $vc (i32.add (local.get $vc) (local.get $vd)))
    (local.set $vb (i32.rotr (i32.xor (local.get $vb) (local.get $vc)) (i32.const 12)))

    (local.set $va (i32.add (i32.add (local.get $va) (local.get $vb)) (local.get $y)))
    (local.set $vd (i32.rotr (i32.xor (local.get $vd) (local.get $va)) (i32.const 8)))
    (local.set $vc (i32.add (local.get $vc) (local.get $vd)))
    (local.set $vb (i32.rotr (i32.xor (local.get $vb) (local.get $vc)) (i32.const 7)))

    (i32.store (local.get $ap) (local.get $va))
    (i32.store (local.get $bp) (local.get $vb))
    (i32.store (local.get $cp) (local.get $vc))
    (i32.store (local.get $dp) (local.get $vd))
  )

  (func $m_word (param $round i32) (param $slot i32) (result i32)
    (local $idx i32)
    (local.set $idx
      (i32.load8_u
        (i32.add
          (i32.const 12288)
          (i32.add (i32.shl (local.get $round) (i32.const 4)) (local.get $slot))
        )
      )
    )
    (i32.load (i32.add (i32.const 12672) (i32.shl (local.get $idx) (i32.const 2))))
  )

  (func $compress (param $t_lo i32) (param $is_last i32)
    (local $i i32) (local $r i32)
    ;; v[0..7] = h[0..7], v[8..15] = IV[0..7]
    (local.set $i (i32.const 0))
    (block $d1
      (loop $l1
        (br_if $d1 (i32.ge_u (local.get $i) (i32.const 8)))
        (i32.store
          (i32.add (i32.const 12608) (i32.shl (local.get $i) (i32.const 2)))
          (i32.load (i32.add (i32.const 12576) (i32.shl (local.get $i) (i32.const 2))))
        )
        (i32.store
          (i32.add (i32.const 12640) (i32.shl (local.get $i) (i32.const 2)))
          (i32.load (i32.add (i32.const 12544) (i32.shl (local.get $i) (i32.const 2))))
        )
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $l1)
      )
    )
    ;; v[12] ^= t_lo
    (i32.store (i32.const 12656) (i32.xor (i32.load (i32.const 12656)) (local.get $t_lo)))
    ;; if is_last: v[14] ^= 0xFFFFFFFF
    (if (local.get $is_last)
      (then
        (i32.store (i32.const 12664) (i32.xor (i32.load (i32.const 12664)) (i32.const -1)))
      )
    )

    ;; 10 rounds of 8 G-mixes
    (local.set $r (i32.const 0))
    (block $dr
      (loop $lr
        (br_if $dr (i32.ge_u (local.get $r) (i32.const 10)))
        (call $g (i32.const 0) (i32.const 4) (i32.const 8)  (i32.const 12) (call $m_word (local.get $r) (i32.const 0))  (call $m_word (local.get $r) (i32.const 1)))
        (call $g (i32.const 1) (i32.const 5) (i32.const 9)  (i32.const 13) (call $m_word (local.get $r) (i32.const 2))  (call $m_word (local.get $r) (i32.const 3)))
        (call $g (i32.const 2) (i32.const 6) (i32.const 10) (i32.const 14) (call $m_word (local.get $r) (i32.const 4))  (call $m_word (local.get $r) (i32.const 5)))
        (call $g (i32.const 3) (i32.const 7) (i32.const 11) (i32.const 15) (call $m_word (local.get $r) (i32.const 6))  (call $m_word (local.get $r) (i32.const 7)))
        (call $g (i32.const 0) (i32.const 5) (i32.const 10) (i32.const 15) (call $m_word (local.get $r) (i32.const 8))  (call $m_word (local.get $r) (i32.const 9)))
        (call $g (i32.const 1) (i32.const 6) (i32.const 11) (i32.const 12) (call $m_word (local.get $r) (i32.const 10)) (call $m_word (local.get $r) (i32.const 11)))
        (call $g (i32.const 2) (i32.const 7) (i32.const 8)  (i32.const 13) (call $m_word (local.get $r) (i32.const 12)) (call $m_word (local.get $r) (i32.const 13)))
        (call $g (i32.const 3) (i32.const 4) (i32.const 9)  (i32.const 14) (call $m_word (local.get $r) (i32.const 14)) (call $m_word (local.get $r) (i32.const 15)))
        (local.set $r (i32.add (local.get $r) (i32.const 1)))
        (br $lr)
      )
    )

    ;; h[i] ^= v[i] ^ v[i+8]
    (local.set $i (i32.const 0))
    (block $d2
      (loop $l2
        (br_if $d2 (i32.ge_u (local.get $i) (i32.const 8)))
        (i32.store
          (i32.add (i32.const 12576) (i32.shl (local.get $i) (i32.const 2)))
          (i32.xor
            (i32.load (i32.add (i32.const 12576) (i32.shl (local.get $i) (i32.const 2))))
            (i32.xor
              (i32.load (i32.add (i32.const 12608) (i32.shl (local.get $i) (i32.const 2))))
              (i32.load (i32.add (i32.const 12640) (i32.shl (local.get $i) (i32.const 2))))
            )
          )
        )
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $l2)
      )
    )
  )

  (func (export "blake2s_256") (param $msg_ptr i32) (param $msg_len i32) (param $out_ptr i32) (result i32)
    (local $i i32) (local $off i32) (local $rem i32) (local $chunk i32)
    ;; Initialize h[0..7] = IV[0..7], h[0] ^= 0x01010020
    (local.set $i (i32.const 0))
    (block $di
      (loop $li
        (br_if $di (i32.ge_u (local.get $i) (i32.const 8)))
        (i32.store
          (i32.add (i32.const 12576) (i32.shl (local.get $i) (i32.const 2)))
          (i32.load (i32.add (i32.const 12544) (i32.shl (local.get $i) (i32.const 2))))
        )
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $li)
      )
    )
    (i32.store (i32.const 12576) (i32.xor (i32.load (i32.const 12576)) (i32.const 16842784)))

    (local.set $off (i32.const 0))
    (local.set $rem (local.get $msg_len))

    ;; Full non-final 64-byte blocks while rem > 64
    (block $d_blocks
      (loop $l_blocks
        (br_if $d_blocks (i32.le_u (local.get $rem) (i32.const 64)))
        (local.set $i (i32.const 0))
        (block $dc
          (loop $lc
            (br_if $dc (i32.ge_u (local.get $i) (i32.const 64)))
            (i32.store8
              (i32.add (i32.const 12672) (local.get $i))
              (i32.load8_u (i32.add (local.get $msg_ptr) (i32.add (local.get $off) (local.get $i))))
            )
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br $lc)
          )
        )
        (local.set $off (i32.add (local.get $off) (i32.const 64)))
        (local.set $rem (i32.sub (local.get $rem) (i32.const 64)))
        (call $compress (local.get $off) (i32.const 0))
        (br $l_blocks)
      )
    )

    ;; Zero-pad final 64-byte block m[0..64]
    (local.set $i (i32.const 0))
    (block $dz
      (loop $lz
        (br_if $dz (i32.ge_u (local.get $i) (i32.const 64)))
        (i32.store8 (i32.add (i32.const 12672) (local.get $i)) (i32.const 0))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $lz)
      )
    )
    (local.set $i (i32.const 0))
    (block $df
      (loop $lf
        (br_if $df (i32.ge_u (local.get $i) (local.get $rem)))
        (i32.store8
          (i32.add (i32.const 12672) (local.get $i))
          (i32.load8_u (i32.add (local.get $msg_ptr) (i32.add (local.get $off) (local.get $i))))
        )
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $lf)
      )
    )
    (call $compress (local.get $msg_len) (i32.const 1))

    ;; Write 32-byte digest to out_ptr and return first 32-bit word
    (local.set $i (i32.const 0))
    (block $do
      (loop $lo
        (br_if $do (i32.ge_u (local.get $i) (i32.const 8)))
        (i32.store
          (i32.add (local.get $out_ptr) (i32.shl (local.get $i) (i32.const 2)))
          (i32.load (i32.add (i32.const 12576) (i32.shl (local.get $i) (i32.const 2))))
        )
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $lo)
      )
    )
    (i32.load (local.get $out_ptr))
  )
)
"#;

pub const WAT_ADVERSARIAL_TRAPS: &str = r#"
(module
  (memory (export "memory") 1 2)

  (func (export "oob_load") (param $addr i32) (result i32)
    (i32.load (local.get $addr))
  )

  (func (export "oob_store") (param $addr i32) (param $val i32)
    (i32.store (local.get $addr) (local.get $val))
  )

  ;; Classic 32-bit wraparound exploit attempt: base=0xFFFFFFFF, static offset=4 -> wraps to 3 in buggy 32-bit JITs!
  (func (export "wraparound_0xffffffff_plus_4") (param $base i32) (result i32)
    (i32.load offset=4 (local.get $base))
  )

  (func (export "div_s_32") (param $a i32) (param $b i32) (result i32)
    (i32.div_s (local.get $a) (local.get $b))
  )

  (func (export "rem_s_32") (param $a i32) (param $b i32) (result i32)
    (i32.rem_s (local.get $a) (local.get $b))
  )

  (func (export "div_u_32") (param $a i32) (param $b i32) (result i32)
    (i32.div_u (local.get $a) (local.get $b))
  )

  (func (export "div_s_64") (param $a i64) (param $b i64) (result i64)
    (i64.div_s (local.get $a) (local.get $b))
  )

  (func (export "rem_s_64") (param $a i64) (param $b i64) (result i64)
    (i64.rem_s (local.get $a) (local.get $b))
  )

  (func $inf_rec (export "deep_recursion") (param $n i32) (result i32)
    (i32.add (i32.const 1) (call $inf_rec (i32.add (local.get $n) (i32.const 1))))
  )

  (func (export "hit_unreachable") (result i32)
    (unreachable)
    (i32.const 99)
  )
)
"#;
// ============================================================================
// Universal 9-Workload Deterministic Realism Suite (`(mean_9 + worst_9) // 2`)
// Pure W3C WebAssembly Core 2.0 + v128 SIMD workloads & independent references.
// ============================================================================

pub const WORKLOAD_SLUGS: [&str; 9] = [
    "int_alu_loops",
    "call_frames_recursion",
    "sfi_mem_streaming",
    "blake2s_rot_spill",
    "cfg_branch_sort",
    "ieee754_float_kernel",
    "simd_v128_kernel",
    "decode_validate_compile",
    "adversarial_wasm_torture",
];

/// 1. `int_alu_loops`: 32/64-bit integer ALU, shifts, rotations, clz/ctz/popcnt, select & div_u/rem_u.
pub const WAT_INT_ALU_LOOPS: &str = r#"
(module
  (func (export "int_alu_loops") (param $seed i64) (param $rounds i32) (result i64)
    (local $s64 i64) (local $s32 i32) (local $i i32)
    (local $div i32) (local $q32 i32) (local $r32 i32) (local $mix64 i64)
    (local.set $s64 (i64.xor (local.get $seed) (i64.const -7046029254386353131)))
    (local.set $s32 (i32.xor (i32.wrap_i64 (local.get $seed)) (i32.const 668265263)))
    (local.set $i (i32.const 0))
    (block $done
      (loop $lp
        (br_if $done (i32.ge_u (local.get $i) (local.get $rounds)))
        (local.set $s64
          (i64.rotl
            (i64.add
              (local.get $s64)
              (i64.mul (i64.extend_i32_u (local.get $i)) (i64.const 5871781006564002453))
            )
            (i64.const 17)
          )
        )
        (local.set $s64 (i64.xor (local.get $s64) (i64.shr_u (local.get $s64) (i64.const 29))))
        (local.set $div (i32.or (i32.and (local.get $s32) (i32.const 2047)) (i32.const 257)))
        (local.set $q32 (i32.div_u (local.get $s32) (local.get $div)))
        (local.set $r32 (i32.rem_u (local.get $s32) (i32.const 65519)))
        (local.set $s32
          (i32.xor
            (i32.rotr
              (i32.add (local.get $s32) (i32.add (local.get $q32) (local.get $r32)))
              (i32.const 11)
            )
            (i32.add
              (i32.clz (local.get $s32))
              (i32.add
                (i32.ctz (i32.or (local.get $s32) (i32.const 1)))
                (i32.popcnt (local.get $s32))
              )
            )
          )
        )
        (local.set $mix64
          (select
            (i64.shl (i64.extend_i32_u (local.get $s32)) (i64.const 7))
            (i64.add (i64.popcnt (local.get $s64)) (i64.clz (local.get $s64)))
            (i32.and (local.get $i) (i32.const 1))
          )
        )
        (local.set $s64 (i64.sub (local.get $s64) (local.get $mix64)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $lp)
      )
    )
    (i64.xor (local.get $s64) (i64.extend_i32_u (local.get $s32)))
  )
)
"#;

pub fn reference_int_alu_loops(seed: u64, rounds: u32) -> i64 {
    let mut s64: u64 = seed ^ 0x9E37_79B9_7F4A_7C15;
    let mut s32: u32 = (seed as u32) ^ 0x27D4_EB2F;
    for i in 0..rounds {
        s64 = s64
            .wrapping_add((i as u64).wrapping_mul(5_871_781_006_564_002_453u64))
            .rotate_left(17);
        s64 ^= s64 >> 29;
        let div = (s32 & 2047) | 257;
        let q32 = s32 / div;
        let r32 = s32 % 65_519;
        let bit_sum = s32
            .leading_zeros()
            .wrapping_add((s32 | 1).trailing_zeros())
            .wrapping_add(s32.count_ones());
        s32 = s32
            .wrapping_add(q32.wrapping_add(r32))
            .rotate_right(11)
            ^ bit_sum;
        let mix64 = if (i & 1) != 0 {
            (s32 as u64) << 7
        } else {
            (s64.count_ones() as u64).wrapping_add(s64.leading_zeros() as u64)
        };
        s64 = s64.wrapping_sub(mix64);
    }
    (s64 ^ (s32 as u64)) as i64
}

/// 2. `call_frames_recursion`: Takeuchi 3-arg tree recursion + 6-arg leaf ABI frames + mutual recursion.
pub const WAT_CALL_FRAMES_RECURSION: &str = r#"
(module
  (global $call_mix (mut i32) (i32.const 0))

  (func $leaf_mix6 (param $a i32) (param $b i32) (param $c i32) (param $d i32) (param $e i32) (param $f i32) (result i32)
    (i32.add
      (i32.xor
        (i32.rotl (i32.add (local.get $a) (local.get $b)) (i32.const 5))
        (i32.rotr (i32.sub (local.get $c) (local.get $d)) (i32.const 3))
      )
      (i32.xor (local.get $e) (local.get $f))
    )
  )

  (func $tak (param $x i32) (param $y i32) (param $z i32) (result i32)
    (if (result i32) (i32.ge_s (local.get $y) (local.get $x))
      (then
        (global.set $call_mix
          (call $leaf_mix6
            (global.get $call_mix)
            (local.get $x)
            (local.get $y)
            (local.get $z)
            (i32.add (local.get $x) (local.get $z))
            (i32.const -1640531527)
          )
        )
        (local.get $z)
      )
      (else
        (call $tak
          (call $tak (i32.sub (local.get $x) (i32.const 1)) (local.get $y) (local.get $z))
          (call $tak (i32.sub (local.get $y) (i32.const 1)) (local.get $z) (local.get $x))
          (call $tak (i32.sub (local.get $z) (i32.const 1)) (local.get $x) (local.get $y))
        )
      )
    )
  )

  (func $even_step (param $n i32) (param $acc i32) (result i32)
    (if (result i32) (i32.le_s (local.get $n) (i32.const 0))
      (then (local.get $acc))
      (else
        (call $odd_step
          (i32.sub (local.get $n) (i32.const 1))
          (call $leaf_mix6 (local.get $acc) (local.get $n) (i32.const 17) (i32.const 5) (local.get $n) (i32.const 99))
        )
      )
    )
  )

  (func $odd_step (param $n i32) (param $acc i32) (result i32)
    (if (result i32) (i32.le_s (local.get $n) (i32.const 0))
      (then (i32.xor (local.get $acc) (i32.const 255)))
      (else
        (call $even_step
          (i32.sub (local.get $n) (i32.const 1))
          (call $leaf_mix6 (local.get $acc) (i32.const 31) (local.get $n) (i32.const 9) (i32.const 73) (local.get $n))
        )
      )
    )
  )

  (func (export "call_frames_recursion") (param $salt_lo i32) (result i32)
    (local $t i32) (local $i i32) (local $m i32)
    (global.set $call_mix (local.get $salt_lo))
    (local.set $t (call $tak (i32.const 16) (i32.const 11) (i32.const 6)))
    (local.set $m (local.get $salt_lo))
    (local.set $i (i32.const 0))
    (block $done
      (loop $lp
        (br_if $done (i32.ge_u (local.get $i) (i32.const 16)))
        (local.set $m (call $even_step (i32.const 32) (i32.xor (local.get $m) (local.get $i))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $lp)
      )
    )
    (i32.xor (global.get $call_mix) (i32.add (local.get $t) (local.get $m)))
  )
)
"#;

#[inline]
fn ref_leaf_mix6(a: i32, b: i32, c: i32, d: i32, e: i32, f: i32) -> i32 {
    let l = (a.wrapping_add(b) as u32).rotate_left(5) as i32;
    let r = (c.wrapping_sub(d) as u32).rotate_right(3) as i32;
    (l ^ r).wrapping_add(e ^ f)
}

fn ref_tak(x: i32, y: i32, z: i32, call_mix: &mut i32) -> i32 {
    if y >= x {
        *call_mix = ref_leaf_mix6(*call_mix, x, y, z, x.wrapping_add(z), -1_640_531_527);
        z
    } else {
        let a = ref_tak(x - 1, y, z, call_mix);
        let b = ref_tak(y - 1, z, x, call_mix);
        let c = ref_tak(z - 1, x, y, call_mix);
        ref_tak(a, b, c, call_mix)
    }
}

fn ref_even_step(n: i32, acc: i32) -> i32 {
    if n <= 0 {
        acc
    } else {
        ref_odd_step(n - 1, ref_leaf_mix6(acc, n, 17, 5, n, 99))
    }
}

fn ref_odd_step(n: i32, acc: i32) -> i32 {
    if n <= 0 {
        acc ^ 255
    } else {
        ref_even_step(n - 1, ref_leaf_mix6(acc, 31, n, 9, 73, n))
    }
}

pub fn reference_call_frames_recursion(salt_lo: i32) -> i32 {
    let mut call_mix = salt_lo;
    let t = ref_tak(16, 11, 6, &mut call_mix);
    let mut m = salt_lo;
    for i in 0..16i32 {
        m = ref_even_step(32, m ^ i);
    }
    call_mix ^ t.wrapping_add(m)
}

/// 3. `sfi_mem_streaming`: 4x-unrolled offset Adler-32 (`load8_u`) + signed sub-word `load16_s`/`load16_u`/`store16` + `load32_u`.
pub const WAT_SFI_MEM_STREAMING: &str = r#"
(module
  (memory (export "memory") 2 16)
  (func (export "sfi_mem_streaming") (param $in_ptr i32) (param $byte_len i32) (param $out_ptr i32) (result i32)
    (local $a i32) (local $b i32) (local $i i32) (local $p i32)
    (local $s0 i32) (local $s1 i32) (local $u0 i32) (local $filt i32)
    (local $hash i32) (local $limit2 i32) (local $w64 i64)

    ;; Pass 1: 4x-unrolled static-offset SFI `i32.load8_u` RFC 1950 Adler-32
    (local.set $a (i32.const 1))
    (local.set $b (i32.const 0))
    (local.set $i (i32.const 0))
    (block $d1
      (loop $l1
        (br_if $d1 (i32.ge_u (local.get $i) (local.get $byte_len)))
        (local.set $p (i32.add (local.get $in_ptr) (local.get $i)))
        (local.set $a (i32.rem_u (i32.add (local.get $a) (i32.load8_u offset=0 (local.get $p))) (i32.const 65521)))
        (local.set $b (i32.rem_u (i32.add (local.get $b) (local.get $a)) (i32.const 65521)))
        (local.set $a (i32.rem_u (i32.add (local.get $a) (i32.load8_u offset=1 (local.get $p))) (i32.const 65521)))
        (local.set $b (i32.rem_u (i32.add (local.get $b) (local.get $a)) (i32.const 65521)))
        (local.set $a (i32.rem_u (i32.add (local.get $a) (i32.load8_u offset=2 (local.get $p))) (i32.const 65521)))
        (local.set $b (i32.rem_u (i32.add (local.get $b) (local.get $a)) (i32.const 65521)))
        (local.set $a (i32.rem_u (i32.add (local.get $a) (i32.load8_u offset=3 (local.get $p))) (i32.const 65521)))
        (local.set $b (i32.rem_u (i32.add (local.get $b) (local.get $a)) (i32.const 65521)))
        (local.set $i (i32.add (local.get $i) (i32.const 4)))
        (br $l1)
      )
    )

    ;; Pass 2: Signed/unsigned 16-bit sub-word FIR filter (`load16_s`, `load16_u`, `store16`)
    (local.set $hash (i32.const -2128831035))
    (local.set $limit2 (i32.sub (local.get $byte_len) (i32.const 2)))
    (local.set $i (i32.const 0))
    (block $d2
      (loop $l2
        (br_if $d2 (i32.ge_u (local.get $i) (local.get $limit2)))
        (local.set $p (i32.add (local.get $in_ptr) (local.get $i)))
        (local.set $s0 (i32.load16_s offset=0 (local.get $p)))
        (local.set $s1 (i32.load16_s offset=2 (local.get $p)))
        (local.set $u0 (i32.load16_u offset=0 (local.get $p)))
        (local.set $filt
          (i32.add
            (i32.shr_s (i32.sub (i32.mul (local.get $s0) (i32.const 3)) (local.get $s1)) (i32.const 1))
            (i32.and (local.get $u0) (i32.const 255))
          )
        )
        (i32.store16 offset=0 (i32.add (local.get $out_ptr) (local.get $i)) (local.get $filt))
        (local.set $hash
          (i32.mul
            (i32.xor (local.get $hash) (i32.and (local.get $filt) (i32.const 65535)))
            (i32.const 16777619)
          )
        )
        (local.set $i (i32.add (local.get $i) (i32.const 2)))
        (br $l2)
      )
    )
    (i32.store16 offset=0 (i32.add (local.get $out_ptr) (local.get $limit2)) (local.get $a))

    ;; Pass 3: Read-back digest over written output buffer (`i64.load32_u`)
    (local.set $i (i32.const 0))
    (block $d3
      (loop $l3
        (br_if $d3 (i32.ge_u (local.get $i) (local.get $byte_len)))
        (local.set $w64 (i64.load32_u offset=0 (i32.add (local.get $out_ptr) (local.get $i))))
        (local.set $hash
          (i32.xor
            (i32.rotl (local.get $hash) (i32.const 7))
            (i32.wrap_i64 (local.get $w64))
          )
        )
        (local.set $i (i32.add (local.get $i) (i32.const 4)))
        (br $l3)
      )
    )

    (i32.xor (i32.or (i32.shl (local.get $b) (i32.const 16)) (local.get $a)) (local.get $hash))
  )
)
"#;

pub fn reference_sfi_mem_streaming(input: &[u8]) -> (i32, Vec<u8>) {
    assert!(input.len() >= 4 && input.len().is_multiple_of(4));
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in input {
        a = (a + u32::from(byte)) % 65_521;
        b = (b + a) % 65_521;
    }
    let adler = ((b << 16) | a) as i32;

    let mut out = vec![0u8; input.len()];
    let mut hash: u32 = 0x811C_9DC5;
    let limit2 = input.len() - 2;
    let mut i = 0usize;
    while i < limit2 {
        let s0 = i16::from_le_bytes([input[i], input[i + 1]]) as i32;
        let s1 = i16::from_le_bytes([input[i + 2], input[i + 3]]) as i32;
        let u0 = u16::from_le_bytes([input[i], input[i + 1]]) as i32;
        let filt = ((s0.wrapping_mul(3).wrapping_sub(s1)) >> 1).wrapping_add(u0 & 255);
        let f16 = (filt as u16).to_le_bytes();
        out[i] = f16[0];
        out[i + 1] = f16[1];
        hash = (hash ^ ((filt as u32) & 0xFFFF)).wrapping_mul(16_777_619);
        i += 2;
    }
    let a16 = (a as u16).to_le_bytes();
    out[limit2] = a16[0];
    out[limit2 + 1] = a16[1];

    let mut j = 0usize;
    while j < out.len() {
        let w32 = u32::from_le_bytes([out[j], out[j + 1], out[j + 2], out[j + 3]]);
        hash = hash.rotate_left(7) ^ w32;
        j += 4;
    }
    (adler ^ (hash as i32), out)
}

/// Workload 4 (`blake2s_rot_spill`): RFC 7693 Blake2s-256 keeping `v0..v15` and `m0..m15` in 32 Wasm `i32` locals!
/// Directly stresses 16-local register spill elimination and x86 `ror` immediate rotation lowering.
pub fn build_wat_blake2s_rot_spill() -> String {
    const SIGMA: [[usize; 16]; 10] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    ];
    let g_macro = |a: usize, b: usize, c: usize, d: usize, mx: usize, my: usize| -> String {
        format!(
            "    (local.set $v{a} (i32.add (i32.add (local.get $v{a}) (local.get $v{b})) (local.get $m{mx})))\n\
             \x20   (local.set $v{d} (i32.rotr (i32.xor (local.get $v{d}) (local.get $v{a})) (i32.const 16)))\n\
             \x20   (local.set $v{c} (i32.add (local.get $v{c}) (local.get $v{d})))\n\
             \x20   (local.set $v{b} (i32.rotr (i32.xor (local.get $v{b}) (local.get $v{c})) (i32.const 12)))\n\
             \x20   (local.set $v{a} (i32.add (i32.add (local.get $v{a}) (local.get $v{b})) (local.get $m{my})))\n\
             \x20   (local.set $v{d} (i32.rotr (i32.xor (local.get $v{d}) (local.get $v{a})) (i32.const 8)))\n\
             \x20   (local.set $v{c} (i32.add (local.get $v{c}) (local.get $v{d})))\n\
             \x20   (local.set $v{b} (i32.rotr (i32.xor (local.get $v{b}) (local.get $v{c})) (i32.const 7)))\n"
        )
    };
    let mut rounds_wat = String::new();
    for s in &SIGMA {
        rounds_wat.push_str(&g_macro(0, 4, 8, 12, s[0], s[1]));
        rounds_wat.push_str(&g_macro(1, 5, 9, 13, s[2], s[3]));
        rounds_wat.push_str(&g_macro(2, 6, 10, 14, s[4], s[5]));
        rounds_wat.push_str(&g_macro(3, 7, 11, 15, s[6], s[7]));
        rounds_wat.push_str(&g_macro(0, 5, 10, 15, s[8], s[9]));
        rounds_wat.push_str(&g_macro(1, 6, 11, 12, s[10], s[11]));
        rounds_wat.push_str(&g_macro(2, 7, 8, 13, s[12], s[13]));
        rounds_wat.push_str(&g_macro(3, 4, 9, 14, s[14], s[15]));
    }
    let mut m_loads = String::new();
    for idx in 0..16 {
        m_loads.push_str(&format!(
            "    (local.set $m{idx} (i32.load offset={} (local.get $blk_ptr)))\n",
            idx * 4
        ));
    }
    let mut v_loads = String::new();
    for idx in 0..8 {
        v_loads.push_str(&format!(
            "    (local.set $v{idx} (i32.load offset={} (i32.const 12576)))\n",
            idx * 4
        ));
    }
    let iv_consts: [i32; 8] = [
        0x6A09_E667u32 as i32,
        0xBB67_AE85u32 as i32,
        0x3C6E_F372u32 as i32,
        0xA54F_F53Au32 as i32,
        0x510E_527Fu32 as i32,
        0x9B05_688Cu32 as i32,
        0x1F83_D9ABu32 as i32,
        0x5BE0_CD19u32 as i32,
    ];
    for (idx, &iv_c) in iv_consts.iter().enumerate() {
        v_loads.push_str(&format!(
            "    (local.set $v{} (i32.const {}))\n",
            idx + 8,
            iv_c
        ));
    }
    let mut h_stores = String::new();
    for idx in 0..8 {
        h_stores.push_str(&format!(
            "    (i32.store offset={off} (i32.const 12576) (i32.xor (i32.load offset={off} (i32.const 12576)) (i32.xor (local.get $v{idx}) (local.get $v{idx8}))))\n",
            off = idx * 4,
            idx = idx,
            idx8 = idx + 8
        ));
    }
    format!(
        r#"(module
  (memory (export "memory") 2 16)
  (data (i32.const 12544)
    "\67\e6\09\6a\85\ae\67\bb\72\f3\6e\3c\3a\f5\4f\a5"
    "\7f\52\0e\51\8c\68\05\9b\ab\d9\83\1f\19\cd\e0\5b"
  )
  (func $compress_16local (param $blk_ptr i32) (param $t_lo i32) (param $is_last i32)
    (local $v0 i32) (local $v1 i32) (local $v2 i32) (local $v3 i32)
    (local $v4 i32) (local $v5 i32) (local $v6 i32) (local $v7 i32)
    (local $v8 i32) (local $v9 i32) (local $v10 i32) (local $v11 i32)
    (local $v12 i32) (local $v13 i32) (local $v14 i32) (local $v15 i32)
    (local $m0 i32) (local $m1 i32) (local $m2 i32) (local $m3 i32)
    (local $m4 i32) (local $m5 i32) (local $m6 i32) (local $m7 i32)
    (local $m8 i32) (local $m9 i32) (local $m10 i32) (local $m11 i32)
    (local $m12 i32) (local $m13 i32) (local $m14 i32) (local $m15 i32)
{m_loads}{v_loads}    (local.set $v12 (i32.xor (local.get $v12) (local.get $t_lo)))
    (if (local.get $is_last)
      (then (local.set $v14 (i32.xor (local.get $v14) (i32.const -1))))
    )
{rounds_wat}{h_stores}  )
  (func (export "blake2s_256") (param $msg_ptr i32) (param $msg_len i32) (param $out_ptr i32) (result i32)
    (local $i i32) (local $off i32) (local $rem i32)
    (local.set $i (i32.const 0))
    (block $di
      (loop $li
        (br_if $di (i32.ge_u (local.get $i) (i32.const 8)))
        (i32.store
          (i32.add (i32.const 12576) (i32.shl (local.get $i) (i32.const 2)))
          (i32.load (i32.add (i32.const 12544) (i32.shl (local.get $i) (i32.const 2))))
        )
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $li)
      )
    )
    (i32.store (i32.const 12576) (i32.xor (i32.load (i32.const 12576)) (i32.const 16842784)))
    (local.set $off (i32.const 0))
    (local.set $rem (local.get $msg_len))
    (block $d_blocks
      (loop $l_blocks
        (br_if $d_blocks (i32.le_u (local.get $rem) (i32.const 64)))
        (local.set $off (i32.add (local.get $off) (i32.const 64)))
        (local.set $rem (i32.sub (local.get $rem) (i32.const 64)))
        (call $compress_16local
          (i32.add (local.get $msg_ptr) (i32.sub (local.get $off) (i32.const 64)))
          (local.get $off)
          (i32.const 0)
        )
        (br $l_blocks)
      )
    )
    (local.set $i (i32.const 0))
    (block $dz
      (loop $lz
        (br_if $dz (i32.ge_u (local.get $i) (i32.const 64)))
        (i32.store8 (i32.add (i32.const 12672) (local.get $i)) (i32.const 0))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $lz)
      )
    )
    (local.set $i (i32.const 0))
    (block $df
      (loop $lf
        (br_if $df (i32.ge_u (local.get $i) (local.get $rem)))
        (i32.store8
          (i32.add (i32.const 12672) (local.get $i))
          (i32.load8_u (i32.add (local.get $msg_ptr) (i32.add (local.get $off) (local.get $i))))
        )
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $lf)
      )
    )
    (call $compress_16local (i32.const 12672) (local.get $msg_len) (i32.const 1))
    (local.set $i (i32.const 0))
    (block $do
      (loop $lo
        (br_if $do (i32.ge_u (local.get $i) (i32.const 8)))
        (i32.store
          (i32.add (local.get $out_ptr) (i32.shl (local.get $i) (i32.const 2)))
          (i32.load (i32.add (i32.const 12576) (i32.shl (local.get $i) (i32.const 2))))
        )
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $lo)
      )
    )
    (i32.load (local.get $out_ptr))
  )
)"#
    )
}

/// 5A. `cfg_branch_sort` (ProvedCore Shellsort + structured multi-way switch over salted 256-`i32` array).
/// Copies `[in_ptr..in_ptr+4*n)` -> `[work_ptr..work_ptr+4*n)` on every call so all `0..K` reps sort the unsorted array!
pub const WAT_CFG_SHELLSORT: &str = r#"
(module
  (memory (export "memory") 1 4)
  (data (i32.const 4000) "\79\00\00\00\28\00\00\00\0d\00\00\00\04\00\00\00\01\00\00\00")

  (func (export "cfg_shellsort") (param $in_ptr i32) (param $n i32) (param $work_ptr i32) (result i32)
    (local $i i32) (local $j i32) (local $g_idx i32) (local $gap i32)
    (local $tmp i32) (local $cur i32) (local $acc i32) (local $tag i32)

    ;; Copy unsorted input array to work_ptr
    (local.set $i (i32.const 0))
    (block $dc
      (loop $lc
        (br_if $dc (i32.ge_u (local.get $i) (local.get $n)))
        (i32.store
          (i32.add (local.get $work_ptr) (i32.shl (local.get $i) (i32.const 2)))
          (i32.load (i32.add (local.get $in_ptr) (i32.shl (local.get $i) (i32.const 2))))
        )
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $lc)
      )
    )

    ;; Ciura/Knuth Shellsort gaps: 121, 40, 13, 4, 1
    (local.set $g_idx (i32.const 0))
    (block $dg
      (loop $lg
        (br_if $dg (i32.ge_u (local.get $g_idx) (i32.const 5)))
        (local.set $gap (i32.load (i32.add (i32.const 4000) (i32.shl (local.get $g_idx) (i32.const 2)))))
        (local.set $i (local.get $gap))
        (block $di
          (loop $li
            (br_if $di (i32.ge_u (local.get $i) (local.get $n)))
            (local.set $tmp (i32.load (i32.add (local.get $work_ptr) (i32.shl (local.get $i) (i32.const 2)))))
            (local.set $j (local.get $i))
            (block $dj
              (loop $lj
                (br_if $dj (i32.lt_u (local.get $j) (local.get $gap)))
                (local.set $cur
                  (i32.load
                    (i32.add (local.get $work_ptr) (i32.shl (i32.sub (local.get $j) (local.get $gap)) (i32.const 2)))
                  )
                )
                (br_if $dj (i32.le_s (local.get $cur) (local.get $tmp)))
                (i32.store
                  (i32.add (local.get $work_ptr) (i32.shl (local.get $j) (i32.const 2)))
                  (local.get $cur)
                )
                (local.set $j (i32.sub (local.get $j) (local.get $gap)))
                (br $lj)
              )
            )
            (i32.store
              (i32.add (local.get $work_ptr) (i32.shl (local.get $j) (i32.const 2)))
              (local.get $tmp)
            )
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br $li)
          )
        )
        (local.set $g_idx (i32.add (local.get $g_idx) (i32.const 1)))
        (br $lg)
      )
    )

    ;; Verify sorted invariant & fold via 4-way structured switch
    (local.set $acc (i32.const -2128831035))
    (local.set $i (i32.const 0))
    (block $df
      (loop $lf
        (br_if $df (i32.ge_u (local.get $i) (local.get $n)))
        (local.set $cur (i32.load (i32.add (local.get $work_ptr) (i32.shl (local.get $i) (i32.const 2)))))
        (if (i32.gt_u (local.get $i) (i32.const 0))
          (then
            (if (i32.gt_s
                  (i32.load (i32.add (local.get $work_ptr) (i32.shl (i32.sub (local.get $i) (i32.const 1)) (i32.const 2))))
                  (local.get $cur))
              (then (unreachable))
            )
          )
        )
        (local.set $tag (i32.and (i32.shr_u (local.get $cur) (i32.const 1)) (i32.const 3)))
        (block $sw_end
          (block $c2
            (block $c1
              (block $c0
                (br_if $c0 (i32.eq (local.get $tag) (i32.const 0)))
                (br_if $c1 (i32.eq (local.get $tag) (i32.const 1)))
                (br_if $c2 (i32.eq (local.get $tag) (i32.const 2)))
                (local.set $acc (i32.xor (i32.rotl (local.get $acc) (i32.const 11)) (local.get $cur)))
                (br $sw_end)
              )
              (local.set $acc (i32.mul (i32.xor (local.get $acc) (local.get $cur)) (i32.const 16777619)))
              (br $sw_end)
            )
            (local.set $acc (i32.add (local.get $acc) (i32.rotr (local.get $cur) (i32.const 5))))
            (br $sw_end)
          )
          (local.set $acc (i32.sub (local.get $acc) (i32.xor (local.get $cur) (local.get $i))))
        )
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $lf)
      )
    )
    (local.get $acc)
  )
)
"#;

/// 5B. `cfg_branch_sort` companion W3C `br_table` 8-way multi-target jump-table switch over the 256 `i32` array.
pub const WAT_CFG_BR_TABLE: &str = r#"
(module
  (memory (export "memory") 1 4)
  (func (export "cfg_br_table") (param $in_ptr i32) (param $n i32) (result i32)
    (local $i i32) (local $v i32) (local $tag i32) (local $acc i32)
    (local.set $acc (i32.const 305419896))
    (local.set $i (i32.const 0))
    (block $done
      (loop $lp
        (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
        (local.set $v (i32.load (i32.add (local.get $in_ptr) (i32.shl (local.get $i) (i32.const 2)))))
        (local.set $tag (i32.and (i32.shr_u (local.get $v) (i32.const 3)) (i32.const 7)))
        (block $after
          (block $b7
            (block $b6
              (block $b5
                (block $b4
                  (block $b3
                    (block $b2
                      (block $b1
                        (block $b0
                          (br_table $b0 $b1 $b2 $b3 $b4 $b5 $b6 $b7 (local.get $tag))
                        )
                        (local.set $acc (i32.add (local.get $acc) (i32.xor (local.get $v) (i32.const 101))))
                        (br $after)
                      )
                      (local.set $acc (i32.xor (local.get $acc) (i32.rotl (local.get $v) (i32.const 3))))
                      (br $after)
                    )
                    (local.set $acc (i32.sub (local.get $acc) (i32.mul (local.get $v) (i32.const 7))))
                    (br $after)
                  )
                  (local.set $acc (i32.xor (i32.rotl (local.get $acc) (i32.const 5)) (local.get $v)))
                  (br $after)
                )
                (local.set $acc (i32.add (local.get $acc) (i32.rotr (local.get $v) (i32.const 9))))
                (br $after)
              )
              (local.set $acc (i32.mul (i32.xor (local.get $acc) (local.get $v)) (i32.const 16777619)))
              (br $after)
            )
            (local.set $acc (i32.xor (local.get $acc) (i32.add (local.get $v) (local.get $i))))
            (br $after)
          )
          (local.set $acc (i32.sub (i32.rotr (local.get $acc) (i32.const 7)) (local.get $v)))
        )
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $lp)
      )
    )
    (local.get $acc)
  )
)
"#;

pub fn reference_cfg_branch_sort(values: &[i32]) -> (i32, i32, Vec<i32>) {
    let mut sorted = values.to_vec();
    sorted.sort();
    let mut acc: u32 = 0x811C_9DC5;
    for (idx, &cur_i32) in sorted.iter().enumerate() {
        let cur = cur_i32 as u32;
        let tag = (cur >> 1) & 3;
        acc = match tag {
            0 => (acc ^ cur).wrapping_mul(16_777_619),
            1 => acc.wrapping_add(cur.rotate_right(5)),
            2 => acc.wrapping_sub(cur ^ (idx as u32)),
            _ => acc.rotate_left(11) ^ cur,
        };
    }

    let mut br_acc: u32 = 305_419_896;
    for (idx, &v_i32) in values.iter().enumerate() {
        let v = v_i32 as u32;
        let tag = (v >> 3) & 7;
        br_acc = match tag {
            0 => br_acc.wrapping_add(v ^ 101),
            1 => br_acc ^ v.rotate_left(3),
            2 => br_acc.wrapping_sub(v.wrapping_mul(7)),
            3 => br_acc.rotate_left(5) ^ v,
            4 => br_acc.wrapping_add(v.rotate_right(9)),
            5 => (br_acc ^ v).wrapping_mul(16_777_619),
            6 => br_acc ^ v.wrapping_add(idx as u32),
            _ => br_acc.rotate_right(7).wrapping_sub(v),
        };
    }
    (acc as i32, br_acc as i32, sorted)
}

/// 6. `ieee754_float_kernel`: Deterministic IEEE-754 `f64` relaxation + `sqrt`/`div`/`min`/`max` + unordered NaN probe.
pub const WAT_IEEE754_FLOAT_KERNEL: &str = r#"
(module
  (memory (export "memory") 1 4)
  (func (export "ieee754_float_kernel") (param $in_ptr i32) (param $count i32) (param $out_ptr i32) (param $zero f64) (result i64)
    (local $sweep i32) (local $i i32)
    (local $x f64) (local $prev f64) (local $y f64) (local $acc f64)
    (local $nan f64) (local $nan_flag i32)

    ;; Runtime unordered IEEE-754 NaN probe (`0.0 / 0.0 != 0.0 / 0.0` must be 1)
    (local.set $nan (f64.div (local.get $zero) (local.get $zero)))
    (local.set $nan_flag (f64.ne (local.get $nan) (local.get $nan)))

    (local.set $acc (f64.const 1.25))
    (local.set $sweep (i32.const 0))
    (block $ds
      (loop $ls
        (br_if $ds (i32.ge_u (local.get $sweep) (i32.const 12)))
        (local.set $prev (local.get $acc))
        (local.set $i (i32.const 0))
        (block $di
          (loop $li
            (br_if $di (i32.ge_u (local.get $i) (local.get $count)))
            (local.set $x
              (f64.load (i32.add (local.get $in_ptr) (i32.shl (local.get $i) (i32.const 3))))
            )
            (local.set $y
              (f64.div
                (f64.add
                  (f64.mul (local.get $x) (f64.const 0.75))
                  (f64.sqrt (f64.add (f64.abs (local.get $prev)) (f64.const 1.5)))
                )
                (f64.add (local.get $x) (f64.const 1.25))
              )
            )
            (local.set $y
              (f64.min
                (f64.const 8.0)
                (f64.max (f64.const 0.125) (local.get $y))
              )
            )
            (f64.store
              (i32.add (local.get $out_ptr) (i32.shl (local.get $i) (i32.const 3)))
              (local.get $y)
            )
            (local.set $acc
              (f64.add
                (f64.mul (local.get $acc) (f64.const 0.875))
                (f64.mul (local.get $y) (f64.const 0.25))
              )
            )
            (local.set $prev (local.get $y))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br $li)
          )
        )
        (local.set $sweep (i32.add (local.get $sweep) (i32.const 1)))
        (br $ls)
      )
    )

    ;; Store final f64 accumulator at out_ptr + count*8 and return its bit pattern XOR nan_flag
    (f64.store (i32.add (local.get $out_ptr) (i32.shl (local.get $count) (i32.const 3))) (local.get $acc))
    (i64.xor
      (i64.load (i32.add (local.get $out_ptr) (i32.shl (local.get $count) (i32.const 3))))
      (i64.extend_i32_u (local.get $nan_flag))
    )
  )
)
"#;

pub fn reference_ieee754_float_kernel(inputs: &[f64]) -> (i64, Vec<u64>) {
    let nan = std::hint::black_box(0.0f64) / std::hint::black_box(0.0f64);
    let nan_flag: u64 = u64::from(nan.is_nan());
    let mut acc: f64 = 1.25;
    let mut out_bits = vec![0u64; inputs.len()];
    for _sweep in 0..12 {
        let mut prev = acc;
        for (i, &x) in inputs.iter().enumerate() {
            let num = (x * 0.75) + (prev.abs() + 1.5).sqrt();
            let raw_y = num / (x + 1.25);
            let clamped_lo = if raw_y > 0.125 { raw_y } else { 0.125 };
            let y = if clamped_lo < 8.0 { clamped_lo } else { 8.0 };
            out_bits[i] = y.to_bits();
            acc = (acc * 0.875) + (y * 0.25);
            prev = y;
        }
    }
    ((acc.to_bits() ^ nan_flag) as i64, out_bits)
}

/// 7. `simd_v128_kernel`: W3C `v128` `i32x4` + `i8x16` vector kernel over salted linear memory.
pub const WAT_SIMD_V128_KERNEL: &str = r#"
(module
  (memory (export "memory") 1 4)
  (func (export "simd_v128_kernel") (param $in_ptr i32) (param $byte_len i32) (param $out_ptr i32) (result i32)
    (local $pass i32) (local $off i32)
    (local $acc v128) (local $acc_b v128) (local $k v128)
    (local $v v128) (local $b v128) (local $x v128)

    (local.set $acc (v128.const i32x4 0x6A09E667 0xBB67AE85 0x3C6EF372 0xA54FF53A))
    (local.set $acc_b (v128.const i32x4 0x510E527F 0x9B05688C 0x1F83D9AB 0x5BE0CD19))
    (local.set $k (v128.const i32x4 0x9E3779B9 0x85EBCA6B 0xC2B2AE35 0x27D4EB2F))

    (local.set $pass (i32.const 0))
    (block $dp
      (loop $lp
        (br_if $dp (i32.ge_u (local.get $pass) (i32.const 16)))
        (local.set $off (i32.const 0))
        (block $do
          (loop $lo
            (br_if $do (i32.ge_u (local.get $off) (local.get $byte_len)))
            (local.set $v (v128.load (i32.add (local.get $in_ptr) (local.get $off))))
            (local.set $b (i8x16.add (local.get $v) (local.get $acc_b)))
            (local.set $x (i32x4.add (local.get $acc) (i32x4.mul (local.get $b) (local.get $k))))
            (local.set $acc (v128.xor (local.get $x) (i32x4.shr_u (local.get $x) (i32.const 13))))
            (local.set $acc_b (i8x16.sub (local.get $b) (local.get $acc)))
            (v128.store (i32.add (local.get $out_ptr) (local.get $off)) (local.get $acc))
            (local.set $off (i32.add (local.get $off) (i32.const 16)))
            (br $lo)
          )
        )
        (local.set $pass (i32.add (local.get $pass) (i32.const 1)))
        (br $lp)
      )
    )

    (i32.xor
      (i32.xor
        (i32x4.extract_lane 0 (local.get $acc))
        (i32.rotl (i32x4.extract_lane 1 (local.get $acc)) (i32.const 7))
      )
      (i32.xor
        (i32.rotl (i32x4.extract_lane 2 (local.get $acc)) (i32.const 13))
        (i32.rotl (i32x4.extract_lane 3 (local.get $acc)) (i32.const 19))
      )
    )
  )
)
"#;

/// Bit-exact scalar-lane equivalent of `WAT_SIMD_V128_KERNEL` used ONLY when measuring Wasmtime 29 Winch
/// (whose `winch-codegen-29.0` implements `v128.load`/`v128.store`/`v128.const` and leaves `i32x4`/`i8x16`
/// lane ALU unimplemented). Produces 100% bit-identical return value & output memory buffer.
pub const WAT_SIMD_V128_WINCH_SCALAR_LANES: &str = r#"
(module
  (memory (export "memory") 1 4)
  (func (export "simd_v128_kernel") (param $in_ptr i32) (param $byte_len i32) (param $out_ptr i32) (result i32)
    (local $pass i32) (local $off i32) (local $p i32) (local $op i32) (local $ld i32)
    (local $a0 i32) (local $a1 i32) (local $a2 i32) (local $a3 i32)
    (local $ab0 i32) (local $ab1 i32) (local $ab2 i32) (local $ab3 i32)
    (local $b0 i32) (local $b1 i32) (local $b2 i32) (local $b3 i32)
    (local $x0 i32) (local $x1 i32) (local $x2 i32) (local $x3 i32)

    (local.set $a0 (i32.const 0x6A09E667))
    (local.set $a1 (i32.const 0xBB67AE85))
    (local.set $a2 (i32.const 0x3C6EF372))
    (local.set $a3 (i32.const 0xA54FF53A))
    (local.set $ab0 (i32.const 0x510E527F))
    (local.set $ab1 (i32.const 0x9B05688C))
    (local.set $ab2 (i32.const 0x1F83D9AB))
    (local.set $ab3 (i32.const 0x5BE0CD19))

    (local.set $pass (i32.const 0))
    (block $dp
      (loop $lp
        (br_if $dp (i32.ge_u (local.get $pass) (i32.const 16)))
        (local.set $off (i32.const 0))
        (block $do
          (loop $lo
            (br_if $do (i32.ge_u (local.get $off) (local.get $byte_len)))
            (local.set $p (i32.add (local.get $in_ptr) (local.get $off)))
            (local.set $op (i32.add (local.get $out_ptr) (local.get $off)))

            (local.set $ld (i32.load offset=0 (local.get $p)))
            (local.set $b0 (i32.xor (i32.add (i32.and (local.get $ld) (i32.const 0x7F7F7F7F)) (i32.and (local.get $ab0) (i32.const 0x7F7F7F7F))) (i32.and (i32.xor (local.get $ld) (local.get $ab0)) (i32.const -2139062144))))
            (local.set $ld (i32.load offset=4 (local.get $p)))
            (local.set $b1 (i32.xor (i32.add (i32.and (local.get $ld) (i32.const 0x7F7F7F7F)) (i32.and (local.get $ab1) (i32.const 0x7F7F7F7F))) (i32.and (i32.xor (local.get $ld) (local.get $ab1)) (i32.const -2139062144))))
            (local.set $ld (i32.load offset=8 (local.get $p)))
            (local.set $b2 (i32.xor (i32.add (i32.and (local.get $ld) (i32.const 0x7F7F7F7F)) (i32.and (local.get $ab2) (i32.const 0x7F7F7F7F))) (i32.and (i32.xor (local.get $ld) (local.get $ab2)) (i32.const -2139062144))))
            (local.set $ld (i32.load offset=12 (local.get $p)))
            (local.set $b3 (i32.xor (i32.add (i32.and (local.get $ld) (i32.const 0x7F7F7F7F)) (i32.and (local.get $ab3) (i32.const 0x7F7F7F7F))) (i32.and (i32.xor (local.get $ld) (local.get $ab3)) (i32.const -2139062144))))

            (local.set $x0 (i32.add (local.get $a0) (i32.mul (local.get $b0) (i32.const 0x9E3779B9))))
            (local.set $x1 (i32.add (local.get $a1) (i32.mul (local.get $b1) (i32.const 0x85EBCA6B))))
            (local.set $x2 (i32.add (local.get $a2) (i32.mul (local.get $b2) (i32.const 0xC2B2AE35))))
            (local.set $x3 (i32.add (local.get $a3) (i32.mul (local.get $b3) (i32.const 0x27D4EB2F))))

            (local.set $a0 (i32.xor (local.get $x0) (i32.shr_u (local.get $x0) (i32.const 13))))
            (local.set $a1 (i32.xor (local.get $x1) (i32.shr_u (local.get $x1) (i32.const 13))))
            (local.set $a2 (i32.xor (local.get $x2) (i32.shr_u (local.get $x2) (i32.const 13))))
            (local.set $a3 (i32.xor (local.get $x3) (i32.shr_u (local.get $x3) (i32.const 13))))

            (local.set $ab0 (i32.xor (i32.sub (i32.or (local.get $b0) (i32.const -2139062144)) (i32.and (local.get $a0) (i32.const 0x7F7F7F7F))) (i32.and (i32.xor (local.get $b0) (i32.xor (local.get $a0) (i32.const -1))) (i32.const -2139062144))))
            (local.set $ab1 (i32.xor (i32.sub (i32.or (local.get $b1) (i32.const -2139062144)) (i32.and (local.get $a1) (i32.const 0x7F7F7F7F))) (i32.and (i32.xor (local.get $b1) (i32.xor (local.get $a1) (i32.const -1))) (i32.const -2139062144))))
            (local.set $ab2 (i32.xor (i32.sub (i32.or (local.get $b2) (i32.const -2139062144)) (i32.and (local.get $a2) (i32.const 0x7F7F7F7F))) (i32.and (i32.xor (local.get $b2) (i32.xor (local.get $a2) (i32.const -1))) (i32.const -2139062144))))
            (local.set $ab3 (i32.xor (i32.sub (i32.or (local.get $b3) (i32.const -2139062144)) (i32.and (local.get $a3) (i32.const 0x7F7F7F7F))) (i32.and (i32.xor (local.get $b3) (i32.xor (local.get $a3) (i32.const -1))) (i32.const -2139062144))))

            (i32.store offset=0 (local.get $op) (local.get $a0))
            (i32.store offset=4 (local.get $op) (local.get $a1))
            (i32.store offset=8 (local.get $op) (local.get $a2))
            (i32.store offset=12 (local.get $op) (local.get $a3))

            (local.set $off (i32.add (local.get $off) (i32.const 16)))
            (br $lo)
          )
        )
        (local.set $pass (i32.add (local.get $pass) (i32.const 1)))
        (br $lp)
      )
    )

    (i32.xor
      (i32.xor (local.get $a0) (i32.rotl (local.get $a1) (i32.const 7)))
      (i32.xor (i32.rotl (local.get $a2) (i32.const 13)) (i32.rotl (local.get $a3) (i32.const 19)))
    )
  )
)
"#;

pub fn reference_simd_v128_kernel(input: &[u8]) -> (i32, [u8; 16]) {
    assert!(input.len() >= 16 && input.len().is_multiple_of(16));
    let mut acc = [
        0x6A09_E667u32.to_le_bytes(),
        0xBB67_AE85u32.to_le_bytes(),
        0x3C6E_F372u32.to_le_bytes(),
        0xA54F_F53Au32.to_le_bytes(),
    ];
    let mut acc_b = [
        0x510E_527Fu32.to_le_bytes(),
        0x9B05_688Cu32.to_le_bytes(),
        0x1F83_D9ABu32.to_le_bytes(),
        0x5BE0_CD19u32.to_le_bytes(),
    ];
    let k_lanes: [u32; 4] = [0x9E37_79B9, 0x85EB_CA6B, 0xC2B2_AE35, 0x27D4_EB2F];
    let mut last_stored = [0u8; 16];

    for _pass in 0..16 {
        for chunk in input.chunks_exact(16) {
            let mut b = [[0u8; 4]; 4];
            for lane in 0..4 {
                for byte_i in 0..4 {
                    b[lane][byte_i] = chunk[lane * 4 + byte_i].wrapping_add(acc_b[lane][byte_i]);
                }
            }
            for lane in 0..4 {
                let acc_u32 = u32::from_le_bytes(acc[lane]);
                let b_u32 = u32::from_le_bytes(b[lane]);
                let x = acc_u32.wrapping_add(b_u32.wrapping_mul(k_lanes[lane]));
                let new_a = x ^ (x >> 13);
                acc[lane] = new_a.to_le_bytes();
                for byte_i in 0..4 {
                    acc_b[lane][byte_i] = b[lane][byte_i].wrapping_sub(acc[lane][byte_i]);
                }
                last_stored[lane * 4..(lane + 1) * 4].copy_from_slice(&acc[lane]);
            }
        }
    }
    let l0 = u32::from_le_bytes(acc[0]);
    let l1 = u32::from_le_bytes(acc[1]);
    let l2 = u32::from_le_bytes(acc[2]);
    let l3 = u32::from_le_bytes(acc[3]);
    let folded = (l0 ^ l1.rotate_left(7)) ^ (l2.rotate_left(13) ^ l3.rotate_left(19));
    (folded as i32, last_stored)
}

/// Deterministic `splitmix64` mixer and per-repetition salt generator `splitmix64(base_salt ^ (rep * GOLDEN))`
/// ensuring `rep = 0` cancels `K = 1` algebraically while `reps = 1..4` run 4 distinct salted inputs.
pub const GOLDEN_GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;

#[inline]
pub fn splitmix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[inline]
pub fn rep_salt(base_salt: u64, rep: usize) -> u64 {
    splitmix64(base_salt ^ ((rep as u64).wrapping_mul(GOLDEN_GAMMA)))
}

#[inline]
fn push_u32_leb(buf: &mut Vec<u8>, mut v: u32) {
    loop {
        let mut b = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        buf.push(b);
        if v == 0 {
            break;
        }
    }
}

#[inline]
fn push_s32_leb(buf: &mut Vec<u8>, mut v: i32) {
    loop {
        let byte = (v as u8) & 0x7F;
        v >>= 7;
        let done = (v == 0 && (byte & 0x40) == 0) || (v == -1 && (byte & 0x40) != 0);
        buf.push(if done { byte } else { byte | 0x80 });
        if done {
            break;
        }
    }
}

#[inline]
fn push_s64_leb(buf: &mut Vec<u8>, mut v: i64) {
    loop {
        let byte = (v as u8) & 0x7F;
        v >>= 7;
        let done = (v == 0 && (byte & 0x40) == 0) || (v == -1 && (byte & 0x40) != 0);
        buf.push(if done { byte } else { byte | 0x80 });
        if done {
            break;
        }
    }
}

#[inline]
fn push_section(wasm: &mut Vec<u8>, section_id: u8, payload: &[u8]) {
    wasm.push(section_id);
    push_u32_leb(wasm, payload.len() as u32);
    wasm.extend_from_slice(payload);
}

/// Workload 8 (`decode_validate_compile`): Direct deterministic W3C Core 2.0 `.wasm` binary bundle (~23 KiB Code section,
/// 65 functions) exercising multi-byte LEB128 (`u32`/`s32`/`s64`), section framing, polymorphic block/loop/if
/// stack validation, SFI static-offset memory loads/stores, and single-pass x86-64 JIT codegen inside `0..K`
/// with zero `HashMap` nondeterminism.
pub fn build_salted_compile_bundle(salt: u64) -> (Vec<u8>, i32, i32) {
    const NUM_WORKERS: usize = 64;
    const STEPS_PER_WORKER: usize = 7;

    let mut wasm = Vec::with_capacity(28_672);
    wasm.extend_from_slice(b"\0asm\x01\x00\x00\x00");

    // Section 1: Type — type 0: (i32, i32) -> i32; type 1: (i32) -> i32
    let mut ty_sec = Vec::with_capacity(16);
    push_u32_leb(&mut ty_sec, 2);
    ty_sec.extend_from_slice(&[0x60, 0x02, 0x7F, 0x7F, 0x01, 0x7F]);
    ty_sec.extend_from_slice(&[0x60, 0x01, 0x7F, 0x01, 0x7F]);
    push_section(&mut wasm, 1, &ty_sec);

    // Section 3: Function — 64 worker functions (type 0) + 1 exported entry function (type 1)
    let mut fn_sec = Vec::with_capacity(NUM_WORKERS + 4);
    push_u32_leb(&mut fn_sec, (NUM_WORKERS + 1) as u32);
    fn_sec.resize(fn_sec.len() + NUM_WORKERS, 0x00);
    fn_sec.push(0x01);
    push_section(&mut wasm, 3, &fn_sec);

    // Section 5: Memory — 1 linear memory (min 1 page, max 4 pages)
    push_section(&mut wasm, 5, &[0x01, 0x01, 0x01, 0x04]);

    // Section 6: Global — 1 mutable i64 global $g0 = 42
    push_section(&mut wasm, 6, &[0x01, 0x7E, 0x01, 0x42, 42, 0x0B]);

    // Section 7: Export — "memory" (mem 0) & "entry" (func NUM_WORKERS)
    let mut exp_sec = Vec::with_capacity(32);
    push_u32_leb(&mut exp_sec, 2);
    push_u32_leb(&mut exp_sec, 6);
    exp_sec.extend_from_slice(b"memory");
    exp_sec.push(0x02);
    push_u32_leb(&mut exp_sec, 0);
    push_u32_leb(&mut exp_sec, 5);
    exp_sec.extend_from_slice(b"entry");
    exp_sec.push(0x00);
    push_u32_leb(&mut exp_sec, NUM_WORKERS as u32);
    push_section(&mut wasm, 7, &exp_sec);

    let arg = ((salt >> 17) as i32) ^ 0x1357_9BDF;
    let base_y = arg ^ 0x5A5A_5A5A;
    let mut ref_g0: i64 = 42;
    let mut ref_acc: i32 = arg;

    let mut s = salt ^ 0xD1B5_4A32_D192_ED03;
    let mut code_sec = Vec::with_capacity(26_624);
    push_u32_leb(&mut code_sec, (NUM_WORKERS + 1) as u32);
    let mut body = Vec::with_capacity(512);

    for idx in 0..NUM_WORKERS {
        body.clear();
        // Locals (params 0=$x: i32, 1=$y: i32): 2=$a: i32, 3=$b: i64
        push_u32_leb(&mut body, 2);
        push_u32_leb(&mut body, 1);
        body.push(0x7F);
        push_u32_leb(&mut body, 1);
        body.push(0x7E);

        // $a = $x; $b = $g0 ^ i64.extend_i32_s($a)
        body.extend_from_slice(&[0x20, 0x00, 0x21, 0x02]);
        body.extend_from_slice(&[0x23, 0x00, 0x20, 0x02, 0xAC, 0x85, 0x21, 0x03]);

        let call_y = base_y ^ ((idx as i32).wrapping_mul(0x45D9));
        let mut a = ref_acc;
        let mut b = ref_g0 ^ (a as i64);
        let mut first_c1 = 0i32;

        for st in 0..STEPS_PER_WORKER {
            s = splitmix64(s.wrapping_add(((idx * STEPS_PER_WORKER + st) as u64).wrapping_mul(131) + 17));
            // 5-byte canonical s32 LEB128 constants and 10-byte canonical s64 LEB128 constants
            let c1 = (((s & 0x3FFF_FFFF) as i32) | 0x1810_2001) ^ (((idx * 19 + st) as i32) * 4099);
            let c2 = -((((s >> 20) & 0x3FFF_FFFF) as i32) | 0x1408_0101) ^ ((st as i32) * 521 + 7);
            let sh = (((s >> 50) & 15) as u32) + 3;
            let c64 = (((s as i64) | 0x4000_0000_0000_0000i64).wrapping_neg())
                ^ ((c1 as i64).wrapping_mul(1_000_003));
            if st == 0 {
                first_c1 = c1;
            }

            // $a = (($a + c1) << sh) ^ (($y + c2) ^ (($a + c1) >>_u (32 - sh))) -> rotl via add/rotl + 5-byte LEB128s
            body.extend_from_slice(&[0x20, 0x02, 0x41]);
            push_s32_leb(&mut body, c1);
            body.extend_from_slice(&[0x6A, 0x41]);
            push_s32_leb(&mut body, sh as i32);
            body.extend_from_slice(&[0x77, 0x20, 0x01, 0x41]);
            push_s32_leb(&mut body, c2);
            body.extend_from_slice(&[0x6A, 0x73, 0x21, 0x02]);

            // $b = ($b + c64) ^ i64.extend_i32_u($a)
            body.extend_from_slice(&[0x20, 0x03, 0x42]);
            push_s64_leb(&mut body, c64);
            body.extend_from_slice(&[0x7C, 0x20, 0x02, 0xAD, 0x85, 0x21, 0x03]);

            let rot = (a.wrapping_add(c1) as u32).rotate_left(sh) as i32;
            a = rot ^ call_y.wrapping_add(c2);
            b = b.wrapping_add(c64) ^ ((a as u32) as i64);
        }

        // 1 SFI store + polymorphic `if (result i32)` load per worker function
        let mem_off = (16_384 + idx * 16) as u32;
        body.extend_from_slice(&[0x41, 0x04, 0x20, 0x02, 0x36, 0x02]);
        push_u32_leb(&mut body, mem_off);
        body.extend_from_slice(&[0x20, 0x03, 0x24, 0x00]);
        body.extend_from_slice(&[0x20, 0x02, 0x41, 0x01, 0x71, 0x04, 0x7F]);
        body.extend_from_slice(&[0x20, 0x02, 0x20, 0x03, 0xA7, 0x73]);
        body.push(0x05);
        body.extend_from_slice(&[0x41, 0x04, 0x28, 0x02]);
        push_u32_leb(&mut body, mem_off);
        body.extend_from_slice(&[0x41]);
        push_s32_leb(&mut body, first_c1);
        body.extend_from_slice(&[0x6A, 0x0B, 0x0B]);

        ref_g0 = b;
        ref_acc = if (a & 1) != 0 {
            a ^ (b as i32)
        } else {
            a.wrapping_add(first_c1)
        };

        push_u32_leb(&mut code_sec, body.len() as u32);
        code_sec.extend_from_slice(&body);
    }

    // Exported `entry(seed: i32) -> i32`: invokes all 64 compiled functions
    body.clear();
    push_u32_leb(&mut body, 1);
    push_u32_leb(&mut body, 2);
    body.push(0x7F);
    body.extend_from_slice(&[0x42, 42, 0x24, 0x00]);
    body.extend_from_slice(&[0x20, 0x00, 0x21, 0x01]);
    body.extend_from_slice(&[0x20, 0x00, 0x41]);
    push_s32_leb(&mut body, 0x5A5A_5A5A);
    body.extend_from_slice(&[0x73, 0x21, 0x02]);

    for idx in 0..NUM_WORKERS {
        let y_mask = (idx as i32).wrapping_mul(0x45D9);
        body.extend_from_slice(&[0x20, 0x01, 0x20, 0x02, 0x41]);
        push_s32_leb(&mut body, y_mask);
        body.push(0x73);
        body.push(0x10);
        push_u32_leb(&mut body, idx as u32);
        body.extend_from_slice(&[0x21, 0x01]);
    }
    body.extend_from_slice(&[0x20, 0x01, 0x0B]);

    push_u32_leb(&mut code_sec, body.len() as u32);
    code_sec.extend_from_slice(&body);
    push_section(&mut wasm, 10, &code_sec);

    (wasm, arg, ref_acc)
}


/// Workload 9 (`adversarial_wasm_torture`): Pure W3C Core 2.0 `ProvedCore` corner-case stress module
/// combining deep nested `block`/`loop`/`if`/`br`/`br_if` control-flow diamonds, 48-local live
/// register-spill pressure (`$r0..$r23` `i32` + `$q0..$q23` `i64`), mixed sub-word sign/zero-extending
/// SFI loads/stores (`i32.load8_s`, `i32.load16_u`, `i32.load16_s`, `i64.load32_s`, `i32.store8`, `i32.store16`),
/// signed `div_s`/`rem_s`/shift-mask corner values (including live `INT32_MIN % -1 == 0` and `>=32`/`>=64` shifts),
/// and 6-argument internal calls across live locals.
pub fn build_wat_adversarial_wasm_torture() -> String {
    let mut local_decls = String::new();
    for k in 0..24 {
        local_decls.push_str(&format!(" (local $r{k} i32)"));
    }
    for k in 0..24 {
        local_decls.push_str(&format!(" (local $q{k} i64)"));
    }

    let mut init_wat = String::new();
    for k in 0..24usize {
        let r_init = ((k as i32).wrapping_mul(0x045D_9F3B))
            ^ (-1_640_531_527i32).wrapping_add((k as i32) * 97);
        let q_init = ((k as i64).wrapping_mul(0x517C_C1B7_2722_0A95))
            ^ (-7_046_029_254_386_353_131i64).wrapping_sub((k as i64) * 131);
        init_wat.push_str(&format!("    (local.set $r{k} (i32.const {r_init}))\n"));
        init_wat.push_str(&format!("    (local.set $q{k} (i64.const {q_init}))\n"));
    }

    let mut rotate_wat = String::new();
    rotate_wat.push_str("            (local.set $rtmp (local.get $r0))\n");
    rotate_wat.push_str("            (local.set $qtmp (local.get $q0))\n");
    for k in 0..23usize {
        let nxt = k + 1;
        let k17 = (k as i32) * 17;
        let k257 = (k as i64) * 257;
        rotate_wat.push_str(&format!(
            "            (local.set $r{k} (i32.add (local.get $r{nxt}) (i32.xor (local.get $mix32) (i32.const {k17}))))\n"
        ));
        rotate_wat.push_str(&format!(
            "            (local.set $q{k} (i64.xor (local.get $q{nxt}) (i64.add (local.get $c0) (i64.const {k257}))))\n"
        ));
    }
    rotate_wat.push_str(
        "            (local.set $r23 (i32.xor (i32.xor (i32.rotl (local.get $rtmp) (i32.const 7)) (local.get $mix32)) (i32.xor (local.get $s8a) (local.get $s8b))))\n",
    );
    rotate_wat.push_str(
        "            (local.set $q23 (i64.add (i64.rotr (local.get $qtmp) (i64.const 11)) (i64.xor (local.get $c1) (i64.xor (local.get $s32a) (local.get $s32b)))))\n",
    );

    let mut fold_wat = String::from("    (local.set $digest (i64.const 2611923443488327891))\n");
    for k in 0..24usize {
        fold_wat.push_str(&format!(
            "    (local.set $digest (i64.xor (i64.rotl (local.get $digest) (i64.const 5)) (i64.add (local.get $q{k}) (i64.mul (i64.extend_i32_s (local.get $r{k})) (i64.const 65537)))))\n"
        ));
    }

    format!(
        r#"(module
  (memory (export "memory") 1 4)

  (func $torture_diamond6 (param $a i32) (param $b i64) (param $c i32) (param $d i64) (param $e i32) (param $f i32) (result i64)
    (local $mag32 i32) (local $div32 i32) (local $q32 i32) (local $r32 i32)
    (local $neg1 i32) (local $min_cand i32) (local $rem_neg1 i32)
    (local $mag64 i64) (local $div64 i64) (local $q64 i64) (local $r64 i64)
    (local $sh32 i32) (local $sh_mix32 i32) (local $sh64 i64) (local $sh_mix64 i64)
    (local $tag i32) (local $k i32) (local $acc i64)

    (local.set $mag32 (i32.or (i32.and (local.get $c) (i32.const 127)) (i32.const 3)))
    (local.set $div32
      (if (result i32) (i32.and (local.get $e) (i32.const 1))
        (then (i32.sub (i32.const 0) (local.get $mag32)))
        (else (local.get $mag32))
      )
    )
    (local.set $q32 (i32.div_s (local.get $a) (local.get $div32)))
    (local.set $r32 (i32.rem_s (local.get $a) (local.get $div32)))

    ;; Live corner-case probe: W3C `i32.rem_s(INT32_MIN, -1) == 0` (must never raise host SIGFPE)
    (local.set $neg1 (i32.sub (i32.and (local.get $f) (i32.const 0)) (i32.const 1)))
    (local.set $min_cand
      (select
        (i32.const -2147483648)
        (local.get $a)
        (i32.eqz (i32.and (local.get $e) (i32.const 3)))
      )
    )
    (local.set $rem_neg1 (i32.rem_s (local.get $min_cand) (local.get $neg1)))

    (local.set $mag64 (i64.extend_i32_u (i32.or (i32.and (local.get $f) (i32.const 255)) (i32.const 5))))
    (local.set $div64
      (if (result i64) (i32.and (local.get $e) (i32.const 2))
        (then (i64.sub (i64.const 0) (local.get $mag64)))
        (else (local.get $mag64))
      )
    )
    (local.set $q64 (i64.div_s (local.get $b) (local.get $div64)))
    (local.set $r64 (i64.rem_s (local.get $d) (local.get $div64)))

    ;; Dynamic >=32 / >=64 / negative shift counts exercising W3C modulo-width shift masking
    (local.set $sh32 (i32.or (local.get $e) (i32.const 32)))
    (local.set $sh_mix32
      (i32.xor
        (i32.xor
          (i32.shl (local.get $a) (local.get $sh32))
          (i32.shr_s (local.get $c) (i32.xor (local.get $sh32) (i32.const 7)))
        )
        (i32.shr_u (local.get $a) (i32.add (local.get $sh32) (i32.const 13)))
      )
    )
    (local.set $sh64 (i64.or (i64.extend_i32_s (local.get $c)) (i64.const 64)))
    (local.set $sh_mix64
      (i64.xor
        (i64.xor
          (i64.shl (local.get $b) (local.get $sh64))
          (i64.shr_s (local.get $d) (i64.xor (local.get $sh64) (i64.const 19)))
        )
        (i64.extend_i32_s (i32.xor (local.get $sh_mix32) (local.get $rem_neg1)))
      )
    )

    (local.set $acc
      (i64.xor
        (local.get $q64)
        (i64.mul (i64.extend_i32_s (local.get $q32)) (i64.const -7046029254386353131))
      )
    )

    ;; Deep nested block/if/br/br_if/loop control-flow diamond
    (local.set $tag (i32.and (i32.xor (local.get $e) (local.get $q32)) (i32.const 3)))
    (block $out
      (block $arm2
        (block $arm1
          (block $arm0
            (br_if $arm0 (i32.eqz (local.get $tag)))
            (if (i32.eq (local.get $tag) (i32.const 1))
              (then (br $arm1))
              (else (br_if $arm2 (i32.eq (local.get $tag) (i32.const 2))))
            )
            (local.set $k (i32.const 0))
            (block $ldone
              (loop $llp
                (br_if $ldone (i32.ge_u (local.get $k) (i32.const 3)))
                (local.set $acc
                  (i64.xor
                    (i64.rotl (local.get $acc) (i64.const 13))
                    (i64.add (local.get $q64) (i64.extend_i32_s (local.get $k)))
                  )
                )
                (local.set $k (i32.add (local.get $k) (i32.const 1)))
                (br $llp)
              )
            )
            (br $out)
          )
          (local.set $acc (i64.add (local.get $acc) (i64.xor (local.get $q64) (local.get $sh_mix64))))
          (br $out)
        )
        (local.set $acc (i64.sub (local.get $acc) (i64.xor (local.get $r64) (i64.extend_i32_s (local.get $r32)))))
        (br $out)
      )
      (local.set $acc
        (if (result i64) (i64.lt_s (local.get $b) (local.get $d))
          (then (i64.xor (local.get $acc) (i64.mul (local.get $r64) (i64.const 1000003))))
          (else (i64.add (local.get $acc) (local.get $sh_mix64)))
        )
      )
    )
    (local.get $acc)
  )

  (func (export "adversarial_wasm_torture") (param $in_ptr i32) (param $byte_len i32) (param $out_ptr i32) (result i64)
    (local $pass i32) (local $off i32) (local $ip i32) (local $op i32)
    (local $s8a i32) (local $s8b i32) (local $u16a i32) (local $s16b i32)
    (local $s32a i64) (local $s32b i64) (local $c0 i64) (local $c1 i64)
    (local $mix32 i32) (local $rtmp i32) (local $qtmp i64) (local $digest i64){local_decls}
{init_wat}    (local.set $pass (i32.const 0))
    (block $dp
      (loop $lp
        (br_if $dp (i32.ge_u (local.get $pass) (i32.const 3)))
        (local.set $off (i32.const 0))
        (block $do
          (loop $lo
            (br_if $do (i32.ge_u (local.get $off) (local.get $byte_len)))
            (local.set $ip (i32.add (local.get $in_ptr) (local.get $off)))
            (local.set $op (i32.add (local.get $out_ptr) (local.get $off)))

            (local.set $s8a (i32.load8_s offset=0 (local.get $ip)))
            (local.set $s8b (i32.load8_s offset=15 (local.get $ip)))
            (local.set $u16a (i32.load16_u offset=2 (local.get $ip)))
            (local.set $s16b (i32.load16_s offset=6 (local.get $ip)))
            (local.set $s32a (i64.load32_s offset=4 (local.get $ip)))
            (local.set $s32b (i64.load32_s offset=8 (local.get $ip)))

            (local.set $c0
              (call $torture_diamond6
                (local.get $r0)
                (local.get $q0)
                (i32.xor (local.get $s8a) (local.get $s16b))
                (local.get $s32a)
                (i32.xor (local.get $u16a) (local.get $pass))
                (local.get $s8b)
              )
            )
            (local.set $c1
              (call $torture_diamond6
                (local.get $r12)
                (local.get $q12)
                (i32.sub (local.get $u16a) (local.get $s8b))
                (local.get $s32b)
                (i32.add (local.get $s8a) (local.get $off))
                (local.get $s16b)
              )
            )
            (local.set $mix32
              (i32.add
                (i32.xor (i32.wrap_i64 (local.get $c0)) (i32.wrap_i64 (i64.shr_u (local.get $c1) (i64.const 32))))
                (i32.xor (local.get $u16a) (local.get $s16b))
              )
            )
{rotate_wat}            (i32.store8 offset=0 (local.get $op) (local.get $mix32))
            (i32.store8 offset=1 (local.get $op) (i32.xor (i32.shr_u (local.get $mix32) (i32.const 8)) (local.get $s8a)))
            (i32.store16 offset=2 (local.get $op) (i32.xor (local.get $r0) (local.get $u16a)))
            (i32.store16 offset=4 (local.get $op) (i32.add (local.get $r12) (local.get $s16b)))
            (i32.store16 offset=6 (local.get $op) (i32.wrap_i64 (local.get $c0)))
            (i64.store offset=8 (local.get $op) (i64.xor (local.get $q0) (local.get $c1)))

            (local.set $off (i32.add (local.get $off) (i32.const 16)))
            (br $lo)
          )
        )
        (local.set $pass (i32.add (local.get $pass) (i32.const 1)))
        (br $lp)
      )
    )
{fold_wat}    (local.get $digest)
  )
)"#
    )
}

#[inline]
fn ref_torture_diamond6(a: i32, b: i64, c: i32, d: i64, e: i32, f: i32) -> i64 {
    let mag32 = (c & 127) | 3;
    let div32 = if (e & 1) != 0 { -mag32 } else { mag32 };
    let q32 = a.wrapping_div(div32);
    let r32 = a.wrapping_rem(div32);

    let min_cand = if (e & 3) == 0 { i32::MIN } else { a };
    let rem_neg1 = min_cand.wrapping_rem(-1);

    let mag64 = ((f & 255) | 5) as u32 as i64;
    let div64 = if (e & 2) != 0 { -mag64 } else { mag64 };
    let q64 = b.wrapping_div(div64);
    let r64 = d.wrapping_rem(div64);

    let sh32 = e | 32;
    let sh_mix32 = a.wrapping_shl(sh32 as u32)
        ^ c.wrapping_shr((sh32 ^ 7) as u32)
        ^ (((a as u32).wrapping_shr(sh32.wrapping_add(13) as u32)) as i32);
    let sh64 = (c as i64) | 64;
    let sh_mix64 = b.wrapping_shl(sh64 as u32)
        ^ d.wrapping_shr((sh64 ^ 19) as u32)
        ^ ((sh_mix32 ^ rem_neg1) as i64);

    let mut acc = q64 ^ (q32 as i64).wrapping_mul(-7_046_029_254_386_353_131i64);
    let tag = (e ^ q32) & 3;
    match tag {
        0 => {
            acc = acc.wrapping_add(q64 ^ sh_mix64);
        }
        1 => {
            acc = acc.wrapping_sub(r64 ^ (r32 as i64));
        }
        2 => {
            acc = if b < d {
                acc ^ r64.wrapping_mul(1_000_003)
            } else {
                acc.wrapping_add(sh_mix64)
            };
        }
        _ => {
            for k in 0..3i32 {
                acc = ((acc as u64).rotate_left(13) as i64) ^ q64.wrapping_add(k as i64);
            }
        }
    }
    acc
}

pub fn reference_adversarial_wasm_torture(input: &[u8]) -> (i64, Vec<u8>) {
    assert!(input.len() >= 16 && input.len().is_multiple_of(16));
    let mut r = [0i32; 24];
    let mut q = [0i64; 24];
    for k in 0..24usize {
        r[k] = ((k as i32).wrapping_mul(0x045D_9F3B))
            ^ (-1_640_531_527i32).wrapping_add((k as i32) * 97);
        q[k] = ((k as i64).wrapping_mul(0x517C_C1B7_2722_0A95))
            ^ (-7_046_029_254_386_353_131i64).wrapping_sub((k as i64) * 131);
    }
    let mut out = vec![0u8; input.len()];
    for pass in 0..3i32 {
        let mut off = 0usize;
        while off < input.len() {
            let ch = &input[off..off + 16];
            let s8a = (ch[0] as i8) as i32;
            let s8b = (ch[15] as i8) as i32;
            let u16a = u16::from_le_bytes([ch[2], ch[3]]) as i32;
            let s16b = i16::from_le_bytes([ch[6], ch[7]]) as i32;
            let s32a = i32::from_le_bytes([ch[4], ch[5], ch[6], ch[7]]) as i64;
            let s32b = i32::from_le_bytes([ch[8], ch[9], ch[10], ch[11]]) as i64;

            let c0 = ref_torture_diamond6(r[0], q[0], s8a ^ s16b, s32a, u16a ^ pass, s8b);
            let c1 = ref_torture_diamond6(
                r[12],
                q[12],
                u16a.wrapping_sub(s8b),
                s32b,
                s8a.wrapping_add(off as i32),
                s16b,
            );
            let mix32 = ((c0 as i32) ^ (((c1 as u64) >> 32) as i32)).wrapping_add(u16a ^ s16b);

            let rtmp = r[0];
            let qtmp = q[0];
            for k in 0..23usize {
                r[k] = r[k + 1].wrapping_add(mix32 ^ ((k as i32) * 17));
                q[k] = q[k + 1] ^ c0.wrapping_add((k as i64) * 257);
            }
            r[23] = ((rtmp as u32).rotate_left(7) as i32) ^ mix32 ^ s8a ^ s8b;
            q[23] = ((qtmp as u64).rotate_right(11) as i64).wrapping_add(c1 ^ s32a ^ s32b);

            let dst = &mut out[off..off + 16];
            dst[0] = mix32 as u8;
            dst[1] = (((mix32 as u32 >> 8) as i32) ^ s8a) as u8;
            dst[2..4].copy_from_slice(&((r[0] ^ u16a) as u16).to_le_bytes());
            dst[4..6].copy_from_slice(&(r[12].wrapping_add(s16b) as u16).to_le_bytes());
            dst[6..8].copy_from_slice(&(c0 as u16).to_le_bytes());
            dst[8..16].copy_from_slice(&(q[0] ^ c1).to_le_bytes());

            off += 16;
        }
    }
    let mut digest: i64 = 2_611_923_443_488_327_891;
    for k in 0..24usize {
        digest = ((digest as u64).rotate_left(5) as i64)
            ^ q[k].wrapping_add((r[k] as i64).wrapping_mul(65_537));
    }
    (digest, out)
}
