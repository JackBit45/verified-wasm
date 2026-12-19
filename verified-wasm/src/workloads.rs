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
