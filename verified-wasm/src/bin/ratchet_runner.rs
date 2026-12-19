//! Deterministic Stage 4 Speed Ratchet Harness (`ratchet_runner`).
//!
//! Executes BOTH Stage 2 Proved Interpreter and Stage 3 Proved `W^X` x86-64 Baseline JIT
//! inside `libverified_wasm.so` across:
//!   1. Public Wasm workloads (`fib_iter`, `fib_rec`, `adler32`, `blake2s_256`) over runtime-salted memory payloads
//!   2. Runtime-salted withheld Wasm modules (defeating hardcoded output & precomputed digest tables)
//!
//! Compatible with BOTH:
//!   - `valgrind --tool=cachegrind --smc-check=all-non-file` on GitHub Actions `ubuntu-24.04` CI VMs
//!   - Hardware `perf_event_open` (`instructions:u`) + pinned-core `rdtscp` cycles on bare-metal Linux.

use serde::Serialize;
use std::env;
use verified_wasm::perf_counter::{
    UserInsnCounter, median_u64, pin_current_thread_to_core, rdtsc_cycles,
};
use verified_wasm::workloads::{WAT_ADLER32, WAT_BLAKE2S, WAT_FIB_FACT};
use verified_wasm::{Config, Engine, ExecMode, Instance, Module, Value};

#[derive(Serialize)]
struct RatchetRunReport {
    public_workloads_verified: usize,
    salted_withheld_verified: usize,
    pmu_available: bool,
    jit_retired_insns: Option<u64>,
    jit_median_cycles: u64,
    interp_retired_insns: Option<u64>,
    interp_median_cycles: u64,
}

fn reference_adler32(data: &[u8]) -> i32 {
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + u32::from(byte)) % 65_521;
        b = (b + a) % 65_521;
    }
    ((b << 16) | a) as i32
}

fn measure_once_and_k<F: FnMut()>(pmu: Option<&UserInsnCounter>, mut f: F) -> (Option<u64>, u64) {
    f();
    let insns = pmu.and_then(|c| {
        let c1 = c.measure(&mut f)?;
        let c5 = c.measure(|| {
            for _ in 0..5 {
                f();
            }
        })?;
        Some(c5.saturating_sub(c1) / 4)
    });
    let mut samples = Vec::with_capacity(9);
    for _ in 0..9 {
        let t0 = rdtsc_cycles();
        f();
        let d1 = rdtsc_cycles().saturating_sub(t0);
        let t1 = rdtsc_cycles();
        for _ in 0..5 {
            f();
        }
        let d5 = rdtsc_cycles().saturating_sub(t1);
        samples.push(d5.saturating_sub(d1) / 4);
    }
    (insns, median_u64(samples))
}

fn parse_salt_u64(raw: &str) -> u64 {
    let trimmed = raw.trim();
    assert!(!trimmed.is_empty(), "--salt must not be empty");
    let direct = match trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => trimmed.parse::<u64>().ok(),
    };
    if let Some(v) = direct {
        return v;
    }
    // Deterministically fold >64-bit hex or arbitrary CI run strings via FNV-1a + SplitMix64 mix.
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for &b in trimmed.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01B3);
    }
    h ^= h >> 30;
    h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94D0_49BB_1331_11EB);
    h ^ (h >> 31)
}

fn main() {
    let mut salt: u64 = 0x2026_1219_5741_534D;
    let mut cachegrind_fast = false;
    let args: Vec<String> = env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--salt" => {
                i += 1;
                assert!(i < args.len(), "--salt requires a value");
                salt = parse_salt_u64(&args[i]);
            }
            "--cachegrind-fast" => {
                cachegrind_fast = true;
            }
            _ => {}
        }
        i += 1;
    }

    let _ = pin_current_thread_to_core(2);
    let pmu = if cachegrind_fast {
        None
    } else {
        UserInsnCounter::try_open()
    };

    let eng = Engine::new(Config::strict_verified_only()).expect("strict VerifiedWasm engine");

    let fib_wasm = wat::parse_str(WAT_FIB_FACT).unwrap();
    let adler_wasm = wat::parse_str(WAT_ADLER32).unwrap();
    let blake_wasm = wat::parse_str(WAT_BLAKE2S).unwrap();

    let fib_mod = Module::validate(&eng, &fib_wasm).unwrap();
    let adler_mod = Module::validate(&eng, &adler_wasm).unwrap();
    let blake_mod = Module::validate(&eng, &blake_wasm).unwrap();

    let mut fib_inst = Instance::instantiate(&fib_mod).unwrap();
    let mut adler_inst = Instance::instantiate(&adler_mod).unwrap();
    let mut blake_inst = Instance::instantiate(&blake_mod).unwrap();

    // Mix runtime `salt` directly into the 4 KiB memory payload so precomputed digest cheats fail.
    let mut payload_4k = vec![0u8; 4096];
    for (idx, b) in payload_4k.iter_mut().enumerate() {
        let salt_byte = (salt.rotate_left(((idx & 7) * 8) as u32) & 0xFF) as usize;
        *b = (((idx * 31 + 17) ^ salt_byte) & 0xFF) as u8;
    }
    let expected_adler = reference_adler32(&payload_4k);
    adler_inst.write_memory(0, &payload_4k).unwrap();
    blake_inst.write_memory(256, &payload_4k[..512]).unwrap();

    // Synthesize 4 runtime-salted withheld Wasm modules so hardcoded input tables fail automatically
    let mut withheld_insts = Vec::with_capacity(4);
    let mut s = salt ^ 0x9E37_79B9_7F4A_7C15;
    for k in 0..4u64 {
        s = s.wrapping_mul(0xBF58_476D_1CE4_E5B9).wrapping_add(k + 1);
        let c1 = ((s & 0x7FFF) as i32) + 5;
        let c2 = (((s >> 16) & 0x3FFF) as i32) + 9;
        let iters = (((s >> 32) % 29) + 11) as i32;
        let wat_src = format!(
            r#"(module
              (memory 1 2)
              (func (export "run") (param $x i32) (result i32)
                (local $i i32) (local $acc i32)
                (local.set $acc (local.get $x))
                (block $done
                  (loop $lp
                    (br_if $done (i32.ge_u (local.get $i) (i32.const {iters})))
                    (local.set $acc
                      (i32.xor
                        (i32.rotl (i32.add (local.get $acc) (i32.const {c1})) (i32.const 5))
                        (i32.mul (local.get $i) (i32.const {c2}))
                      )
                    )
                    (i32.store (i32.shl (local.get $i) (i32.const 2)) (local.get $acc))
                    (local.set $i (i32.add (local.get $i) (i32.const 1)))
                    (br $lp)
                  )
                )
                (local.get $acc)
              )
            )"#
        );
        let wbytes = wat::parse_str(&wat_src).unwrap();
        let m = Module::validate(&eng, &wbytes).unwrap();
        let inst = Instance::instantiate(&m).unwrap();
        withheld_insts.push((inst, ((s >> 40) as i32) ^ (k as i32), 0i32));
    }

    // Establish Stage 2 Proved Interpreter ground-truth digests & cross-check Stage 2 == Stage 3 parity
    let adler_ref_rec = adler_inst
        .call_metered_with_mode(
            "adler32",
            &[Value::I32(0), Value::I32(4096)],
            2_000_000,
            ExecMode::Interpreter,
        )
        .unwrap();
    assert_eq!(
        adler_ref_rec.value,
        Some(Value::I32(expected_adler)),
        "Stage 2 adler32 disagreed with Rust reference on salted payload"
    );

    let blake_ref_rec = blake_inst
        .call_metered_with_mode(
            "blake2s_256",
            &[Value::I32(256), Value::I32(512), Value::I32(128)],
            5_000_000,
            ExecMode::Interpreter,
        )
        .unwrap();
    assert!(blake_ref_rec.trap.is_none());
    let Some(Value::I32(expected_blake_word0)) = blake_ref_rec.value else {
        panic!("Stage 2 blake2s_256 failed to return digest word 0");
    };
    let expected_blake_digest = blake_inst.read_memory(128, 32).unwrap();
    assert!(
        expected_blake_digest.iter().any(|&b| b != 0),
        "Stage 2 blake2s_256 produced all-zero digest"
    );
    // Zero digest output buffer before JIT runs so JIT must genuinely write all 32 bytes
    blake_inst.write_memory(128, &[0u8; 32]).unwrap();

    for (wi, arg, exp_out) in withheld_insts.iter_mut() {
        let ri = wi
            .call_metered_with_mode("run", &[Value::I32(*arg)], 200_000, ExecMode::Interpreter)
            .unwrap();
        let rj = wi
            .call_metered_with_mode("run", &[Value::I32(*arg)], 200_000, ExecMode::VerifiedJit)
            .unwrap();
        assert_eq!(ri, rj, "Stage 2 vs Stage 3 parity mismatch in ratchet_runner");
        let Some(Value::I32(v)) = ri.value else {
            panic!("Salted withheld run returned no i32 value");
        };
        *exp_out = v;
    }

    let run_suite = |mode: ExecMode,
                     fib_i: &mut Instance,
                     adler_i: &mut Instance,
                     blake_i: &mut Instance,
                     wh: &mut [(Instance, i32, i32)]| {
        let r1 = fib_i
            .call_metered_with_mode("fib_iter", &[Value::I32(500)], 500_000, mode)
            .unwrap();
        assert_eq!(r1.value, Some(Value::I32(315_178_285)));

        let r2 = fib_i
            .call_metered_with_mode("fib_rec", &[Value::I32(14)], 500_000, mode)
            .unwrap();
        assert_eq!(r2.value, Some(Value::I32(377)));

        let r3 = adler_i
            .call_metered_with_mode("adler32", &[Value::I32(0), Value::I32(4096)], 2_000_000, mode)
            .unwrap();
        assert_eq!(r3.value, Some(Value::I32(expected_adler)));

        let r4 = blake_i
            .call_metered_with_mode(
                "blake2s_256",
                &[Value::I32(256), Value::I32(512), Value::I32(128)],
                5_000_000,
                mode,
            )
            .unwrap();
        assert_eq!(r4.value, Some(Value::I32(expected_blake_word0)));

        for (wi, arg, exp_out) in wh.iter_mut() {
            let rw = wi
                .call_metered_with_mode("run", &[Value::I32(*arg)], 200_000, mode)
                .unwrap();
            assert_eq!(rw.value, Some(Value::I32(*exp_out)));
        }
    };

    if cachegrind_fast {
        run_suite(
            ExecMode::VerifiedJit,
            &mut fib_inst,
            &mut adler_inst,
            &mut blake_inst,
            &mut withheld_insts,
        );
        assert_eq!(
            blake_inst.read_memory(128, 32).unwrap(),
            expected_blake_digest,
            "Stage 3 JIT blake2s_256 32-byte memory digest mismatch"
        );
        let rep = RatchetRunReport {
            public_workloads_verified: 4,
            salted_withheld_verified: withheld_insts.len(),
            pmu_available: false,
            jit_retired_insns: None,
            jit_median_cycles: 0,
            interp_retired_insns: None,
            interp_median_cycles: 0,
        };
        println!("{}", serde_json::to_string(&rep).unwrap());
        return;
    }

    let (jit_insns, jit_cycles) = measure_once_and_k(pmu.as_ref(), || {
        run_suite(
            ExecMode::VerifiedJit,
            &mut fib_inst,
            &mut adler_inst,
            &mut blake_inst,
            &mut withheld_insts,
        );
    });
    assert_eq!(
        blake_inst.read_memory(128, 32).unwrap(),
        expected_blake_digest,
        "Stage 3 JIT blake2s_256 32-byte memory digest mismatch"
    );
    let (interp_insns, interp_cycles) = measure_once_and_k(pmu.as_ref(), || {
        run_suite(
            ExecMode::Interpreter,
            &mut fib_inst,
            &mut adler_inst,
            &mut blake_inst,
            &mut withheld_insts,
        );
    });

    let rep = RatchetRunReport {
        public_workloads_verified: 4,
        salted_withheld_verified: withheld_insts.len(),
        pmu_available: pmu.is_some(),
        jit_retired_insns: jit_insns,
        jit_median_cycles: jit_cycles,
        interp_retired_insns: interp_insns,
        interp_median_cycles: interp_cycles,
    };
    println!("{}", serde_json::to_string(&rep).unwrap());
}
