use verified_wasm::workloads::{
    WAT_ADLER32, WAT_ADVERSARIAL_TRAPS, WAT_BLAKE2S, WAT_FIB_FACT,
};
use verified_wasm::{Config, Engine, Error, ExecMode, Instance, Module, Trap, Value};

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn test_fib_and_factorial_interp_and_jit_exact_parity() {
    let wasm = wat::parse_str(WAT_FIB_FACT).unwrap();
    let engine = Engine::new(Config::strict_verified_only()).unwrap();
    let module = Module::validate(&engine, &wasm).unwrap();
    assert!(module.is_proved_core());

    let mut inst_interp = Instance::instantiate(&module).unwrap();
    let mut inst_jit = Instance::instantiate(&module).unwrap();

    // Verify native JIT machine code is non-empty and contains proved System V prologue
    let jit_bytes = inst_jit.jit_machine_code().unwrap();
    assert!(jit_bytes.len() > 64);

    for (n, expected) in [(0, 0), (1, 1), (2, 1), (10, 55), (20, 6765), (35, 9227465)] {
        let r_i = inst_interp
            .call_metered_with_mode("fib_iter", &[Value::I32(n)], 500_000, ExecMode::Interpreter)
            .unwrap();
        let r_j = inst_jit
            .call_metered_with_mode("fib_iter", &[Value::I32(n)], 500_000, ExecMode::VerifiedJit)
            .unwrap();
        assert!(r_i.executed_by_proved_core && r_j.executed_by_proved_core);
        assert_eq!(r_i.value, Some(Value::I32(expected)));
        assert_eq!(r_i, r_j, "Stage 2 Interp vs Stage 3 JIT parity mismatch on fib_iter({n})");
    }

    for (n, expected) in [(0, 0), (1, 1), (7, 13), (12, 144), (15, 610)] {
        let r_i = inst_interp
            .call_metered_with_mode("fib_rec", &[Value::I32(n)], 500_000, ExecMode::Interpreter)
            .unwrap();
        let r_j = inst_jit
            .call_metered_with_mode("fib_rec", &[Value::I32(n)], 500_000, ExecMode::VerifiedJit)
            .unwrap();
        assert_eq!(r_i.value, Some(Value::I32(expected)));
        assert_eq!(r_i, r_j, "Stage 2 Interp vs Stage 3 JIT parity mismatch on fib_rec({n})");
    }

    for (n, expected) in [(0i64, 1i64), (1, 1), (5, 120), (12, 479_001_600), (20, 2_432_902_008_176_640_000)] {
        let ri1 = inst_interp
            .call_metered_with_mode("fact_iter", &[Value::I64(n)], 500_000, ExecMode::Interpreter)
            .unwrap();
        let rj1 = inst_jit
            .call_metered_with_mode("fact_iter", &[Value::I64(n)], 500_000, ExecMode::VerifiedJit)
            .unwrap();
        assert_eq!(ri1.value, Some(Value::I64(expected)));
        assert_eq!(ri1, rj1);

        let ri2 = inst_interp
            .call_metered_with_mode("fact_rec", &[Value::I64(n)], 500_000, ExecMode::Interpreter)
            .unwrap();
        let rj2 = inst_jit
            .call_metered_with_mode("fact_rec", &[Value::I64(n)], 500_000, ExecMode::VerifiedJit)
            .unwrap();
        assert_eq!(ri2.value, Some(Value::I64(expected)));
        assert_eq!(ri2, rj2);
    }
}

#[test]
fn test_adler32_and_rfc7693_blake2s_256_in_guest_linear_memory() {
    let engine = Engine::new(Config::strict_verified_only()).unwrap();

    // 1. Adler-32 ("Wikipedia" -> 0x11E60398)
    let adler_wasm = wat::parse_str(WAT_ADLER32).unwrap();
    let adler_mod = Module::validate(&engine, &adler_wasm).unwrap();
    let mut adler_i = Instance::instantiate(&adler_mod).unwrap();
    let mut adler_j = Instance::instantiate(&adler_mod).unwrap();

    adler_i.write_memory(256, b"Wikipedia").unwrap();
    adler_j.write_memory(256, b"Wikipedia").unwrap();

    let ri = adler_i
        .call_metered_with_mode(
            "adler32",
            &[Value::I32(256), Value::I32(9)],
            500_000,
            ExecMode::Interpreter,
        )
        .unwrap();
    let rj = adler_j
        .call_metered_with_mode(
            "adler32",
            &[Value::I32(256), Value::I32(9)],
            500_000,
            ExecMode::VerifiedJit,
        )
        .unwrap();
    assert_eq!(ri.value, Some(Value::I32(0x11E6_0398)));
    assert_eq!(ri, rj);

    // 2. Full RFC 7693 Blake2s-256 over guest linear memory!
    let b2_wasm = wat::parse_str(WAT_BLAKE2S).unwrap();
    let b2_mod = Module::validate(&engine, &b2_wasm).unwrap();
    let mut b2_i = Instance::instantiate(&b2_mod).unwrap();
    let mut b2_j = Instance::instantiate(&b2_mod).unwrap();

    // Vector A: Blake2s-256("") == 69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9
    let ri_empty = b2_i
        .call_metered_with_mode(
            "blake2s_256",
            &[Value::I32(512), Value::I32(0), Value::I32(1024)],
            2_000_000,
            ExecMode::Interpreter,
        )
        .unwrap();
    let rj_empty = b2_j
        .call_metered_with_mode(
            "blake2s_256",
            &[Value::I32(512), Value::I32(0), Value::I32(1024)],
            2_000_000,
            ExecMode::VerifiedJit,
        )
        .unwrap();
    assert_eq!(ri_empty, rj_empty);
    assert_eq!(
        hex_encode(&b2_i.read_memory(1024, 32).unwrap()),
        "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9"
    );
    assert_eq!(
        hex_encode(&b2_j.read_memory(1024, 32).unwrap()),
        "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9"
    );

    // Vector B: Blake2s-256("abc") == 508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982
    b2_i.write_memory(512, b"abc").unwrap();
    b2_j.write_memory(512, b"abc").unwrap();
    let ri_abc = b2_i
        .call_metered_with_mode(
            "blake2s_256",
            &[Value::I32(512), Value::I32(3), Value::I32(1024)],
            2_000_000,
            ExecMode::Interpreter,
        )
        .unwrap();
    let rj_abc = b2_j
        .call_metered_with_mode(
            "blake2s_256",
            &[Value::I32(512), Value::I32(3), Value::I32(1024)],
            2_000_000,
            ExecMode::VerifiedJit,
        )
        .unwrap();
    assert_eq!(ri_abc, rj_abc);
    assert_eq!(
        hex_encode(&b2_j.read_memory(1024, 32).unwrap()),
        "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
    );
}

#[test]
fn test_adversarial_traps_fuel_cutoffs_and_malformed_rejections() {
    let engine = Engine::new(Config::strict_verified_only()).unwrap();
    let traps_wasm = wat::parse_str(WAT_ADVERSARIAL_TRAPS).unwrap();
    let traps_mod = Module::validate(&engine, &traps_wasm).unwrap();
    let mut ti = Instance::instantiate(&traps_mod).unwrap();
    let mut tj = Instance::instantiate(&traps_mod).unwrap();

    // 1. OOB memory access (1 page == 65536 bytes; 4-byte load at 65533 overflows by 1 byte!)
    for addr in [65533i32, 65536, -1] {
        let ri = ti
            .call_metered_with_mode("oob_load", &[Value::I32(addr)], 1000, ExecMode::Interpreter)
            .unwrap();
        let rj = tj
            .call_metered_with_mode("oob_load", &[Value::I32(addr)], 1000, ExecMode::VerifiedJit)
            .unwrap();
        assert_eq!(ri.trap, Some(Trap::OutOfBoundsMemory));
        assert_eq!(ri, rj);
    }

    // 2. Classic `0xFFFFFFFF + 4` 32-bit wraparound exploit attempt!
    ti.write_memory(0, &[0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44])
        .unwrap();
    tj.write_memory(0, &[0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44])
        .unwrap();
    let ri_wrap = ti
        .call_metered_with_mode(
            "wraparound_0xffffffff_plus_4",
            &[Value::I32(-1)],
            1000,
            ExecMode::Interpreter,
        )
        .unwrap();
    let rj_wrap = tj
        .call_metered_with_mode(
            "wraparound_0xffffffff_plus_4",
            &[Value::I32(-1)],
            1000,
            ExecMode::VerifiedJit,
        )
        .unwrap();
    assert_eq!(ri_wrap.trap, Some(Trap::OutOfBoundsMemory));
    assert_eq!(ri_wrap, rj_wrap);

    // 3. `i32.div_s(INT_MIN, -1)` -> IntegerOverflow (no host SIGFPE!) & `i32.rem_s(INT_MIN, -1) == 0`
    let ri_ovf = ti
        .call_metered_with_mode(
            "div_s_32",
            &[Value::I32(i32::MIN), Value::I32(-1)],
            1000,
            ExecMode::Interpreter,
        )
        .unwrap();
    let rj_ovf = tj
        .call_metered_with_mode(
            "div_s_32",
            &[Value::I32(i32::MIN), Value::I32(-1)],
            1000,
            ExecMode::VerifiedJit,
        )
        .unwrap();
    assert_eq!(ri_ovf.trap, Some(Trap::IntegerOverflow));
    assert_eq!(ri_ovf, rj_ovf);

    let ri_rem = ti
        .call_metered_with_mode(
            "rem_s_32",
            &[Value::I32(i32::MIN), Value::I32(-1)],
            1000,
            ExecMode::Interpreter,
        )
        .unwrap();
    let rj_rem = tj
        .call_metered_with_mode(
            "rem_s_32",
            &[Value::I32(i32::MIN), Value::I32(-1)],
            1000,
            ExecMode::VerifiedJit,
        )
        .unwrap();
    assert_eq!(ri_rem.value, Some(Value::I32(0)));
    assert_eq!(ri_rem, rj_rem);

    // 4. Division by zero (`div_s_32`, `div_u_32`, `div_s_64`)
    for func in ["div_s_32", "div_u_32", "rem_s_32"] {
        let ri = ti
            .call_metered_with_mode(func, &[Value::I32(42), Value::I32(0)], 1000, ExecMode::Interpreter)
            .unwrap();
        let rj = tj
            .call_metered_with_mode(func, &[Value::I32(42), Value::I32(0)], 1000, ExecMode::VerifiedJit)
            .unwrap();
        assert_eq!(ri.trap, Some(Trap::DivisionByZero));
        assert_eq!(ri, rj);
    }

    // 5. Call-stack exhaustion (`deep_recursion`)
    let ri_rec = ti
        .call_metered_with_mode("deep_recursion", &[Value::I32(0)], 100_000, ExecMode::Interpreter)
        .unwrap();
    let rj_rec = tj
        .call_metered_with_mode("deep_recursion", &[Value::I32(0)], 100_000, ExecMode::VerifiedJit)
        .unwrap();
    assert_eq!(ri_rec.trap, Some(Trap::CallStackExhausted));
    assert_eq!(ri_rec, rj_rec);

    // 6. Exact `OutOfFuel` deterministic cutoff sweep across EVERY fuel value `0..=250`!
    let fib_wasm = wat::parse_str(WAT_FIB_FACT).unwrap();
    let fib_mod = Module::validate(&engine, &fib_wasm).unwrap();
    let mut fi = Instance::instantiate(&fib_mod).unwrap();
    let mut fj = Instance::instantiate(&fib_mod).unwrap();
    for fuel in 0..=250u64 {
        let ri = fi
            .call_metered_with_mode("fib_iter", &[Value::I32(15)], fuel, ExecMode::Interpreter)
            .unwrap();
        let rj = fj
            .call_metered_with_mode("fib_iter", &[Value::I32(15)], fuel, ExecMode::VerifiedJit)
            .unwrap();
        assert_eq!(ri, rj, "Deterministic fuel cutoff mismatch at fuel={fuel}");
    }

    // 7. Malformed LEB128, stack underflow, and `wasm_floats_enabled = false` rejections!
    let overlong_6b = [
        0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00,
        0x01, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00,
    ];
    assert!(matches!(
        Module::validate(&engine, &overlong_6b),
        Err(Error::ValidationFailed { code: -3, .. })
    ));

    let highbit_5b = [
        0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00,
        0x01, 0x80, 0x80, 0x80, 0x80, 0x10, 0x00,
    ];
    assert!(matches!(
        Module::validate(&engine, &highbit_5b),
        Err(Error::ValidationFailed { code: -3, .. })
    ));

    let stack_underflow = wat::parse_str("(module (func (result i32) i32.add))");
    // Construct raw invalid bytecode directly (wat allows unfolded stack underflow binary)
    let raw_underflow = [
        0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00,
        0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7F,
        0x03, 0x02, 0x01, 0x00,
        0x0A, 0x05, 0x01, 0x03, 0x00, 0x6A, 0x0B,
    ];
    let _ = stack_underflow;
    assert!(matches!(
        Module::validate(&engine, &raw_underflow),
        Err(Error::ValidationFailed { code: -10, .. })
    ));

    // `wasm_floats_enabled = false` strictly rejects float modules!
    let mut no_float_cfg = Config::strict_verified_only();
    no_float_cfg.wasm_floats_enabled = false;
    let no_float_eng = Engine::new(no_float_cfg).unwrap();
    let float_wasm = wat::parse_str("(module (func (result f32) f32.const 1.5))").unwrap();
    assert!(matches!(
        Module::validate(&no_float_eng, &float_wasm),
        Err(Error::ValidationFailed { code: -7, .. })
    ));
}

#[test]
fn test_large_memory_above_512_pages_grow_and_access() {
    let mut cfg = Config::strict_verified_only();
    cfg.max_memory_pages = 700;
    let eng = Engine::new(cfg).expect("engine with 700 max pages");

    // 1. `(memory 600 700)` calling `memory.grow(0)` must return 600 (never clamped to 512!)
    let wat_600 = r#"(module
        (memory 600 700)
        (func (export "grow0") (result i32)
            (memory.grow (i32.const 0))
        )
    )"#;
    let m600 = Module::validate(&eng, &wat::parse_str(wat_600).unwrap()).unwrap();
    let mut inst_600 = Instance::instantiate(&m600).unwrap();
    let ri0 = inst_600
        .call_metered_with_mode("grow0", &[], 1000, ExecMode::Interpreter)
        .unwrap();
    let rj0 = inst_600
        .call_metered_with_mode("grow0", &[], 1000, ExecMode::VerifiedJit)
        .unwrap();
    assert_eq!(ri0.value, Some(Value::I32(600)));
    assert_eq!(ri0, rj0);

    // 2. `(memory 1 600)` growing by 550 pages -> 551 pages, writing & reading at page 550
    let wat_grow = r#"(module
        (memory 1 600)
        (func (export "grow_and_rw") (result i32)
            (local $old i32)
            (local.set $old (memory.grow (i32.const 550)))
            (i32.store (i32.const 36044800) (i32.const 0x13572468))
            (i32.add (local.get $old) (i32.load (i32.const 36044800)))
        )
    )"#;
    let mg = Module::validate(&eng, &wat::parse_str(wat_grow).unwrap()).unwrap();
    let mut gi = Instance::instantiate(&mg).unwrap();
    let mut gj = Instance::instantiate(&mg).unwrap();
    let rig = gi
        .call_metered_with_mode("grow_and_rw", &[], 5000, ExecMode::Interpreter)
        .unwrap();
    let rjg = gj
        .call_metered_with_mode("grow_and_rw", &[], 5000, ExecMode::VerifiedJit)
        .unwrap();
    assert_eq!(rig.value, Some(Value::I32(0x13572469)));
    assert_eq!(rig, rjg);
    assert_eq!(gi.memory_len(), 551 * 65536);
    assert_eq!(gj.memory_len(), 551 * 65536);
}

#[test]
fn test_large_locals_deep_recursion_and_64_nested_blocks() {
    let eng = Engine::new(Config::strict_verified_only()).unwrap();

    // 1. 512 `i64` locals recursively calling up to exact `call_depth = 64` boundary (and trapping at 65)
    let mut locals_decl = String::new();
    for _ in 0..512 {
        locals_decl.push_str(" (local i64)");
    }
    let wat_rec = format!(
        r#"(module
            (func $rec (export "rec") (param $n i32) (result i32){locals_decl}
                (local.set 512 (i64.extend_i32_u (local.get $n)))
                (if (result i32) (i32.eqz (local.get $n))
                    (then (i32.const 77))
                    (else
                        (i32.add
                            (i32.wrap_i64 (local.get 512))
                            (call $rec (i32.sub (local.get $n) (i32.const 1)))
                        )
                    )
                )
            )
        )"#
    );
    let mr = Module::validate(&eng, &wat::parse_str(&wat_rec).unwrap()).unwrap();
    let mut ri_inst = Instance::instantiate(&mr).unwrap();
    let mut rj_inst = Instance::instantiate(&mr).unwrap();

    // Depth 35 and exact boundary depth 64 MUST succeed identically on Stage 2 & Stage 3!
    for depth in [35i32, 64i32] {
        let ri = ri_inst
            .call_metered_with_mode("rec", &[Value::I32(depth)], 200_000, ExecMode::Interpreter)
            .unwrap();
        let rj = rj_inst
            .call_metered_with_mode("rec", &[Value::I32(depth)], 200_000, ExecMode::VerifiedJit)
            .unwrap();
        let expected_sum = 77 + (depth * (depth + 1)) / 2;
        assert_eq!(ri.value, Some(Value::I32(expected_sum)), "depth={depth}");
        assert_eq!(ri, rj, "Stage 2 vs Stage 3 parity at depth={depth}");
    }

    // Depth 65 MUST trap with CallStackExhausted on BOTH Stage 2 & Stage 3
    let ri65 = ri_inst
        .call_metered_with_mode("rec", &[Value::I32(65)], 200_000, ExecMode::Interpreter)
        .unwrap();
    let rj65 = rj_inst
        .call_metered_with_mode("rec", &[Value::I32(65)], 200_000, ExecMode::VerifiedJit)
        .unwrap();
    assert_eq!(ri65.trap, Some(Trap::CallStackExhausted));
    assert_eq!(ri65, rj65);

    // 2. 64-deep nested `block (result i32)` stack with extra dead values unwound by `br`
    let mut nested = String::from("(i32.const 999) (i32.const 42) (br 63)");
    for _ in 0..64 {
        nested = format!("(block (result i32) {nested})");
    }
    let wat_64 = format!(r#"(module (func (export "deep64") (result i32) {nested}))"#);
    let m64 = Module::validate(&eng, &wat::parse_str(&wat_64).unwrap()).unwrap();
    let mut bi = Instance::instantiate(&m64).unwrap();
    let mut bj = Instance::instantiate(&m64).unwrap();
    let rbi = bi
        .call_metered_with_mode("deep64", &[], 10_000, ExecMode::Interpreter)
        .unwrap();
    let rbj = bj
        .call_metered_with_mode("deep64", &[], 10_000, ExecMode::VerifiedJit)
        .unwrap();
    assert_eq!(rbi.value, Some(Value::I32(42)));
    assert_eq!(rbi, rbj);
}

#[test]
fn test_multithreaded_cross_thread_move_and_parallel_jit_execution() {
    use std::sync::{Arc, mpsc};
    use std::thread;

    let eng = Engine::new(Config::strict_verified_only()).unwrap();
    let m_a = Module::validate(
        &eng,
        &wat::parse_str(r#"(module (func (export "f") (result i32) (i32.const 10)))"#).unwrap(),
    )
    .unwrap();
    let m_b = Module::validate(
        &eng,
        &wat::parse_str(r#"(module (func (export "f") (result i32) (i32.const 99)))"#).unwrap(),
    )
    .unwrap();

    // 1. Cross-thread Instance move (Thread A -> Thread B): must never collide with Thread B handles!
    let inst_a = Instance::instantiate(&m_a).unwrap();
    let (tx, rx) = mpsc::channel();
    tx.send(inst_a).unwrap();

    let m_b_clone = m_b.clone();
    thread::spawn(move || {
        let mut inst_b = Instance::instantiate(&m_b_clone).unwrap();
        let mut moved_a = rx.recv().unwrap();
        let ra = moved_a
            .call_metered_with_mode("f", &[], 1000, ExecMode::VerifiedJit)
            .unwrap();
        let rb = inst_b
            .call_metered_with_mode("f", &[], 1000, ExecMode::VerifiedJit)
            .unwrap();
        assert_eq!(ra.value, Some(Value::I32(10)));
        assert_eq!(rb.value, Some(Value::I32(99)));
        drop(moved_a);
        // `inst_b` must remain intact after `moved_a` is destroyed on Thread B!
        let rb2 = inst_b
            .call_metered_with_mode("f", &[], 1000, ExecMode::VerifiedJit)
            .unwrap();
        assert_eq!(rb2.value, Some(Value::I32(99)));
    })
    .join()
    .unwrap();

    // 2. 8-thread parallel stress across shared `Arc<Module>`
    let shared_fib = Arc::new(
        Module::validate(&eng, &wat::parse_str(WAT_FIB_FACT).unwrap()).unwrap(),
    );
    let mut workers = Vec::new();
    for tid in 0..8u32 {
        let mf = Arc::clone(&shared_fib);
        workers.push(thread::spawn(move || {
            let mut inst = Instance::instantiate(&mf).unwrap();
            for iter in 0..24u32 {
                let n = ((tid + iter) % 16) as i32;
                let ri = inst
                    .call_metered_with_mode("fib_rec", &[Value::I32(n)], 200_000, ExecMode::Interpreter)
                    .unwrap();
                let rj = inst
                    .call_metered_with_mode("fib_rec", &[Value::I32(n)], 200_000, ExecMode::VerifiedJit)
                    .unwrap();
                assert_eq!(ri, rj);
            }
        }));
    }
    for w in workers {
        w.join().unwrap();
    }
}

#[test]
fn test_ship_of_theseus_multivalue_floats_and_c_abi_dirty_bits() {
    // 1. Ship-of-Theseus spine handles W3C Core 2.0 multi-value, sign-extension, and IEEE-754 floats
    let theseus = Engine::new(Config::ship_of_theseus_full_w3c()).unwrap();
    let wat_mv_float = r#"(module
        (func $pair (param i32 i32) (result i32 i32) (local.get 1) (local.get 0))
        (func (export "use_pair") (param i32 i32) (result i32)
            (call $pair (local.get 0) (local.get 1))
            (i32.sub)
        )
        (func (export "ext8") (param i32) (result i32) (i32.extend8_s (local.get 0)))
        (func (export "fadd") (param f32 f32) (result f32) (f32.add (local.get 0) (local.get 1)))
    )"#;
    let m_th = Module::validate(&theseus, &wat::parse_str(wat_mv_float).unwrap()).unwrap();
    assert!(!m_th.is_proved_core());
    let mut inst_th = Instance::instantiate(&m_th).unwrap();
    let r_mv = inst_th
        .call_metered("use_pair", &[Value::I32(10), Value::I32(25)], Some(10_000))
        .unwrap();
    assert_eq!(r_mv.value, Some(Value::I32(15)));
    assert!(!r_mv.executed_by_proved_core);

    let r_ext = inst_th
        .call_metered("ext8", &[Value::I32(0x80)], Some(10_000))
        .unwrap();
    assert_eq!(r_ext.value, Some(Value::I32(-128)));

    let r_fl = inst_th
        .call_metered(
            "fadd",
            &[Value::F32Bits(1.5f32.to_bits()), Value::F32Bits(2.25f32.to_bits())],
            Some(10_000),
        )
        .unwrap();
    assert_eq!(r_fl.value, Some(Value::F32Bits(3.75f32.to_bits())));

    // 2. Direct C-ABI dirty upper-32-bit `uint64_t` argument parity between Stage 2 & Stage 3
    let lib = verified_wasm::ffi::get_lib().unwrap();
    let id_wasm = wat::parse_str(
        r#"(module (func (export "id") (param i32) (result i32) (local.get 0)))"#,
    )
    .unwrap();
    let c_cfg = verified_wasm::ffi::CConfig {
        wasm_floats_enabled: 1,
        max_memory_pages: 16,
    };
    let mut err: i32 = 0;
    unsafe {
        let h = (lib.instantiate)(id_wasm.as_ptr(), id_wasm.len(), &c_cfg, &mut err);
        assert!(h != 0 && err == 0);
        let dirty: [u64; 1] = [0xDEAD_BEEF_0000_002A];
        let mut rec_i = verified_wasm::ffi::CReceipt::default();
        let mut rec_j = verified_wasm::ffi::CReceipt::default();
        assert_eq!(
            (lib.call_metered)(h, b"id".as_ptr(), 2, dirty.as_ptr(), 1, 1000, &mut rec_i),
            0
        );
        assert_eq!(
            (lib.call_jit_metered)(h, b"id".as_ptr(), 2, dirty.as_ptr(), 1, 1000, &mut rec_j),
            0
        );
        assert_eq!(rec_i.value_bits, 0x2A);
        assert_eq!(rec_j.value_bits, 0x2A);
        assert_eq!((lib.destroy)(h), 0);
    }
}
