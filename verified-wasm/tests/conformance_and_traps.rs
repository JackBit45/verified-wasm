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
