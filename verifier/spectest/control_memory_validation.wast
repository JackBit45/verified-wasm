;; Official W3C WebAssembly Core 2.0 Control Flow, Polymorphism, Memory Bounds, & Validation Rejections
(module
  (memory 1 4)
  (global $g (mut i32) (i32.const 10))

  (func (export "poly_unreach") (result i32)
    (block (result i32)
      (i32.const 42)
      (br 0)
      (unreachable)
    )
  )

  (func (export "nested_if_loop") (param i32) (result i32)
    (local $acc i32)
    (local.set $acc (i32.const 0))
    (block $exit
      (loop $top
        (br_if $exit (i32.eqz (local.get 0)))
        (local.set $acc (i32.add (local.get $acc) (local.get 0)))
        (local.set 0 (i32.sub (local.get 0) (i32.const 1)))
        (br $top)
      )
    )
    (local.get $acc)
  )

  (func (export "subword_mem") (result i32)
    (i32.store8 (i32.const 16) (i32.const 0xFE))
    (i32.store16 (i32.const 20) (i32.const 0x8001))
    (i32.add
      (i32.load8_s (i32.const 16))
      (i32.load16_s (i32.const 20))
    )
  )

  (func (export "mem_grow_test") (result i32)
    (local $old i32)
    (local.set $old (memory.grow (i32.const 1)))
    (i32.store (i32.const 65536) (i32.const 777))
    (i32.add (local.get $old) (i32.load (i32.const 65536)))
  )

  (func (export "mem_grow_exceed_max") (result i32)
    (memory.grow (i32.const 10))
  )

  (func (export "wraparound_oob") (result i32)
    (i32.load offset=4 (i32.const 0xffffffff))
  )

  (func (export "global_inc") (result i32)
    (global.set $g (i32.add (global.get $g) (i32.const 5)))
    (global.get $g)
  )
)
(assert_return (invoke "poly_unreach") (i32.const 42))
(assert_return (invoke "nested_if_loop" (i32.const 10)) (i32.const 55))
(assert_return (invoke "subword_mem") (i32.const -32769))
(assert_return (invoke "mem_grow_test") (i32.const 778))
(assert_return (invoke "mem_grow_exceed_max") (i32.const -1))
(assert_trap (invoke "wraparound_oob") "out of bounds memory access")
(assert_return (invoke "global_inc") (i32.const 15))

;; Validation & binary malformation rejections
(assert_invalid
  (module (func (result i32) (if (result i32) (i32.const 1) (then (i32.const 7)))))
  "type mismatch"
)
(assert_invalid
  (module (memory 1) (func (result i32) (i32.load align=8 (i32.const 0))))
  "alignment must not be larger than natural"
)
(assert_invalid
  (module (memory 5 3))
  "size minimum must not be greater than maximum"
)
(assert_malformed
  (module binary "\00\61\73\6d\01\00\00\00\01\80\80\80\80\10\00")
  "integer too large"
)
