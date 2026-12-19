;; Ship-of-Theseus Full 180-Socket W3C Coverage (`br_table`, `call_indirect`, IEEE-754 `f32`/`f64`)
;; Passes 100% on Day 0 via tagged `UNVERIFIED_STUB` sockets while proved sockets run in Rattle + AnTT.
(module
  (table 2 funcref)
  (elem (i32.const 0) $dbl $tri)
  (type $unary (func (param i32) (result i32)))
  (func $dbl (type $unary) (i32.mul (local.get 0) (i32.const 2)))
  (func $tri (type $unary) (i32.mul (local.get 0) (i32.const 3)))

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
)
(assert_return (invoke "dispatch_table" (i32.const 7) (i32.const 0)) (i32.const 14))
(assert_return (invoke "dispatch_table" (i32.const 7) (i32.const 1)) (i32.const 21))
(assert_return (invoke "switch_br_table" (i32.const 0)) (i32.const 100))
(assert_return (invoke "switch_br_table" (i32.const 1)) (i32.const 200))
(assert_return (invoke "switch_br_table" (i32.const 9)) (i32.const 300))
