//! Deterministic Stage 4 Speed Ratchet Harness (`ratchet_runner`).
//!
//! Executes BOTH Stage 2 Proved Interpreter and Stage 3 Proved `W^X` x86-64 Baseline JIT
//! inside `libverified_wasm.so` across:
//!   1. Public Wasm workloads (`fib_iter`, `fib_rec`, `adler32`, `blake2s_256`) over runtime-salted memory payloads
//!   2. Runtime-salted withheld Wasm modules (defeating hardcoded output & precomputed digest tables)
//!
//! Verifies BOTH Stage 2 and Stage 3 outputs & linear-memory digests against independent pure-Rust
//! RFC 1950 Adler-32, RFC 7693 Blake2s-256, and withheld-loop reference implementations (never trusting
//! Stage 2 as a self-referential oracle for Stage 3).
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

const BLAKE2S_IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const BLAKE2S_SIGMA: [[usize; 16]; 10] = [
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

#[inline]
fn blake2s_g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(12);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(8);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(7);
}

fn blake2s_compress(h: &mut [u32; 8], block: &[u8; 64], t0: u32, is_last: bool) {
    let mut m = [0u32; 16];
    for (idx, word) in m.iter_mut().enumerate() {
        let base = idx * 4;
        *word = u32::from_le_bytes([
            block[base],
            block[base + 1],
            block[base + 2],
            block[base + 3],
        ]);
    }
    let mut v = [0u32; 16];
    v[..8].copy_from_slice(h);
    v[8..16].copy_from_slice(&BLAKE2S_IV);
    v[12] ^= t0;
    if is_last {
        v[14] ^= 0xFFFF_FFFF;
    }
    for s in &BLAKE2S_SIGMA {
        blake2s_g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        blake2s_g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        blake2s_g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        blake2s_g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        blake2s_g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        blake2s_g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        blake2s_g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        blake2s_g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

fn reference_blake2s_256(data: &[u8]) -> [u8; 32] {
    let mut h = BLAKE2S_IV;
    h[0] ^= 0x0101_0020;
    let mut off = 0usize;
    let mut rem = data.len();
    while rem > 64 {
        let mut blk = [0u8; 64];
        blk.copy_from_slice(&data[off..off + 64]);
        off += 64;
        rem -= 64;
        blake2s_compress(&mut h, &blk, off as u32, false);
    }
    let mut final_blk = [0u8; 64];
    final_blk[..rem].copy_from_slice(&data[off..off + rem]);
    blake2s_compress(&mut h, &final_blk, data.len() as u32, true);
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

fn reference_withheld_loop(arg: i32, c1: i32, c2: i32, iters: i32) -> (i32, Vec<u8>) {
    let mut acc = arg;
    let byte_len = (iters as usize) * 4;
    let mut mem = vec![0u8; byte_len];
    for i in 0..iters {
        acc = (acc.wrapping_add(c1)).rotate_left(5) ^ i.wrapping_mul(c2);
        let base = (i as usize) * 4;
        mem[base..base + 4].copy_from_slice(&acc.to_le_bytes());
    }
    (acc, mem)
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

struct WithheldCase {
    inst: Instance,
    arg: i32,
    expected_out: i32,
    expected_mem: Vec<u8>,
}

fn main() {
    // Self-check pure-Rust RFC 7693 Blake2s-256 reference against empty & "abc" RFC vectors
    assert_eq!(
        u32::from_le_bytes(reference_blake2s_256(b"")[..4].try_into().unwrap()),
        0x307A_2169
    );
    assert_eq!(
        u32::from_le_bytes(reference_blake2s_256(b"abc")[..4].try_into().unwrap()),
        0x8C5E_8C50
    );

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
    let expected_blake_digest = reference_blake2s_256(&payload_4k[..512]);
    let expected_blake_word0 = i32::from_le_bytes([
        expected_blake_digest[0],
        expected_blake_digest[1],
        expected_blake_digest[2],
        expected_blake_digest[3],
    ]);

    adler_inst.write_memory(0, &payload_4k).unwrap();
    blake_inst.write_memory(256, &payload_4k[..512]).unwrap();

    // Synthesize 4 runtime-salted withheld Wasm modules with deterministic loop counts
    // (`iters = 23 + k*4`) and salted constants `c1`, `c2`, `arg`, verified against pure-Rust reference.
    let mut withheld_insts = Vec::with_capacity(4);
    let mut s = salt ^ 0x9E37_79B9_7F4A_7C15;
    for k in 0..4u64 {
        s = s.wrapping_mul(0xBF58_476D_1CE4_E5B9).wrapping_add(k + 1);
        let c1 = ((s & 0x3FFF) as i32) + 10_000;
        let c2 = (((s >> 16) & 0x3FFF) as i32) + 10_000;
        let iters = 23 + (k as i32) * 4;
        let arg = ((s >> 40) as i32) ^ (k as i32);
        let (expected_out, expected_mem) = reference_withheld_loop(arg, c1, c2, iters);
        let wat_src = format!(
            r#"(module
              (memory (export "memory") 1 2)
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
        withheld_insts.push(WithheldCase {
            inst,
            arg,
            expected_out,
            expected_mem,
        });
    }

    // Verify Stage 2 Proved Interpreter directly against independent pure-Rust references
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

    blake_inst.write_memory(128, &[0u8; 32]).unwrap();
    let blake_ref_rec = blake_inst
        .call_metered_with_mode(
            "blake2s_256",
            &[Value::I32(256), Value::I32(512), Value::I32(128)],
            5_000_000,
            ExecMode::Interpreter,
        )
        .unwrap();
    assert!(blake_ref_rec.trap.is_none());
    assert_eq!(
        blake_ref_rec.value,
        Some(Value::I32(expected_blake_word0)),
        "Stage 2 blake2s_256 return word disagreed with RFC 7693 reference"
    );
    assert_eq!(
        blake_inst.read_memory(128, 32).unwrap().as_slice(),
        &expected_blake_digest,
        "Stage 2 blake2s_256 32-byte digest disagreed with RFC 7693 reference"
    );
    blake_inst.write_memory(128, &[0u8; 32]).unwrap();

    for wc in &mut withheld_insts {
        let mlen = wc.expected_mem.len();
        wc.inst.write_memory(0, &vec![0u8; mlen]).unwrap();
        let ri = wc
            .inst
            .call_metered_with_mode("run", &[Value::I32(wc.arg)], 200_000, ExecMode::Interpreter)
            .unwrap();
        assert_eq!(ri.value, Some(Value::I32(wc.expected_out)));
        assert_eq!(wc.inst.read_memory(0, mlen).unwrap(), wc.expected_mem);

        wc.inst.write_memory(0, &vec![0u8; mlen]).unwrap();
        let rj = wc
            .inst
            .call_metered_with_mode("run", &[Value::I32(wc.arg)], 200_000, ExecMode::VerifiedJit)
            .unwrap();
        assert_eq!(ri, rj, "Stage 2 vs Stage 3 parity mismatch in ratchet_runner");
        assert_eq!(wc.inst.read_memory(0, mlen).unwrap(), wc.expected_mem);
    }

    let run_suite = |mode: ExecMode,
                     fib_i: &mut Instance,
                     adler_i: &mut Instance,
                     blake_i: &mut Instance,
                     wh: &mut [WithheldCase]| {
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

        blake_i.write_memory(128, &[0u8; 32]).unwrap();
        let r4 = blake_i
            .call_metered_with_mode(
                "blake2s_256",
                &[Value::I32(256), Value::I32(512), Value::I32(128)],
                5_000_000,
                mode,
            )
            .unwrap();
        assert_eq!(r4.value, Some(Value::I32(expected_blake_word0)));
        assert_eq!(
            blake_i.read_memory(128, 32).unwrap().as_slice(),
            &expected_blake_digest,
            "blake2s_256 32-byte memory digest mismatch against RFC 7693 reference"
        );

        for wc in wh.iter_mut() {
            let rw = wc
                .inst
                .call_metered_with_mode("run", &[Value::I32(wc.arg)], 200_000, mode)
                .unwrap();
            assert_eq!(rw.value, Some(Value::I32(wc.expected_out)));
        }
    };

    if cachegrind_fast {
        // Execute 5 VerifiedJit suite passes so JIT execution dominates deterministic Cachegrind Ir.
        for _ in 0..5 {
            run_suite(
                ExecMode::VerifiedJit,
                &mut fib_inst,
                &mut adler_inst,
                &mut blake_inst,
                &mut withheld_insts,
            );
        }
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
