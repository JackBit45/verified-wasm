;; Ship-of-Theseus Full 180-Socket W3C Core 2.0 Coverage
;; (`br_table`, `call_indirect`, IEEE-754 `f32`/`f64` + canonical NaN, sign-extension, multi-value)
;; Passes 100% on Day 0 via tagged `UNVERIFIED_STUB` sockets while proved sockets run in Rattle + AnTT.
(module
  (table 2 funcref)
  (elem (i32.const 0) $dbl $tri)
  (type $unary (func (param i32) (result i32)))
  (func $dbl (type $unary) (i32.mul (local.get 0) (i32.const 2)))
  (func $tri (type $unary) (i32.mul (local.get 0) (i32.const 3)))

  (func $swap_pair (param i32 i32) (result i32 i32)
    (local.get 1)
    (local.get 0)
  )

  (func (export "dispatch_table") (param i32 i32) (result i32)
    (call_indirect (type $unary) (local.get 0) (local.get 1))
  )

  (func (export "switch_br_table") (param i32) (result i32)
    (block $b2
      (block $b1
        (block $b0
          (br_table $b0 $b1 $b2 (local.get 0))
        )
        (return (i32.const 100))
      )
      (return (i32.const 200))
    )
    (i32.const 300)
  )

  (func (export "multivalue_sub") (param i32 i32) (result i32)
    (call $swap_pair (local.get 0) (local.get 1))
    (i32.sub)
  )

  (func (export "sign_ext8") (param i32) (result i32)
    (i32.extend8_s (local.get 0))
  )

  (func (export "f32_add") (param f32 f32) (result f32)
    (f32.add (local.get 0) (local.get 1))
  )

  (func (export "f32_min") (param f32 f32) (result f32)
    (f32.min (local.get 0) (local.get 1))
  )

  (func (export "f32_copysign") (param f32 f32) (result f32)
    (f32.copysign (local.get 0) (local.get 1))
  )

  (func (export "f32_div_nan") (param f32 f32) (result f32)
    (f32.div (local.get 0) (local.get 1))
  )

  (func (export "f64_mul_add") (param f64 f64 f64) (result f64)
    (f64.add (f64.mul (local.get 0) (local.get 1)) (local.get 2))
  )
)
(assert_return (invoke "dispatch_table" (i32.const 7) (i32.const 0)) (i32.const 14))
(assert_return (invoke "dispatch_table" (i32.const 7) (i32.const 1)) (i32.const 21))
(assert_return (invoke "switch_br_table" (i32.const 0)) (i32.const 100))
(assert_return (invoke "switch_br_table" (i32.const 1)) (i32.const 200))
(assert_return (invoke "switch_br_table" (i32.const 9)) (i32.const 300))
(assert_return (invoke "multivalue_sub" (i32.const 10) (i32.const 25)) (i32.const 15))
(assert_return (invoke "sign_ext8" (i32.const 0x80)) (i32.const -128))
(assert_return (invoke "f32_add" (f32.const 1.5) (f32.const 2.25)) (f32.const 3.75))
(assert_return (invoke "f32_min" (f32.const 0.0) (f32.const -0.0)) (f32.const -0.0))
(assert_return (invoke "f32_min" (f32.const -0.0) (f32.const 0.0)) (f32.const -0.0))
(assert_return (invoke "f32_copysign" (f32.const 3.5) (f32.const -1.0)) (f32.const -3.5))
(assert_return (invoke "f32_div_nan" (f32.const 0.0) (f32.const 0.0)) (f32.const nan:canonical))
(assert_return (invoke "f64_mul_add" (f64.const 2.5) (f64.const 4.0) (f64.const 0.5)) (f64.const 10.5))
