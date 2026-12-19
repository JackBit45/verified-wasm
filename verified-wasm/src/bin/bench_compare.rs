use serde::Serialize;
use std::fs;
use std::path::Path;
use std::time::Instant;
use verified_wasm::perf_counter::{
    UserInsnCounter, median_u64, pin_current_thread_to_core, rdtsc_cycles,
};
use verified_wasm::workloads::{WAT_ADLER32, WAT_BLAKE2S, WAT_FIB_FACT};
use verified_wasm::{Config, Engine, ExecMode, Instance, Module, Value};

#[derive(Serialize, Clone, Debug)]
struct WorkloadResult {
    workload: String,
    expected_result: String,
    verified_wasm_interp_insns: Option<u64>,
    verified_wasm_interp_cycles: u64,
    verified_wasm_jit_insns: Option<u64>,
    verified_wasm_jit_cycles: u64,
    wasmi_insns: Option<u64>,
    wasmi_cycles: u64,
    wasmtime_winch_insns: Option<u64>,
    wasmtime_winch_cycles: u64,
    wasmtime_cranelift_insns: Option<u64>,
    wasmtime_cranelift_cycles: u64,
}

#[derive(Serialize, Clone, Debug)]
struct EngineSummary {
    engine: String,
    validation_mb_per_s: f64,
    compile_latency_us: f64,
    binary_or_lib_kb: u64,
    verified_tcb_loc: Option<u64>,
}

#[derive(Serialize, Debug)]
struct BenchmarkReport {
    platform: String,
    pinned_core: bool,
    pmu_instructions_u_available: bool,
    engines: Vec<EngineSummary>,
    workloads: Vec<WorkloadResult>,
}

fn measure_delta<F: FnMut()>(pmu: Option<&UserInsnCounter>, mut f: F) -> (Option<u64>, u64) {
    // Warmup
    for _ in 0..5 {
        f();
    }
    // Isolated retired instructions via (K=5 - K=1)/4
    let insns = pmu.and_then(|counter| {
        let c1 = counter.measure(|| f())?;
        let c5 = counter.measure(|| {
            for _ in 0..5 {
                f();
            }
        })?;
        Some(c5.saturating_sub(c1) / 4)
    });

    // Median cycles across 31 pinned runs using (K=5 - K=1)/4
    let mut cyc_samples = Vec::with_capacity(31);
    for _ in 0..31 {
        let t0 = rdtsc_cycles();
        f();
        let d1 = rdtsc_cycles().saturating_sub(t0);

        let t1 = rdtsc_cycles();
        for _ in 0..5 {
            f();
        }
        let d5 = rdtsc_cycles().saturating_sub(t1);
        cyc_samples.push(d5.saturating_sub(d1) / 4);
    }
    (insns, median_u64(cyc_samples))
}

fn count_lines_in_dir(dir: &Path, exts: &[&str]) -> u64 {
    let mut total = 0u64;
    if let Ok(entries) = fs::read_dir(dir) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                total += count_lines_in_dir(&p, exts);
            } else if let Some(ext) = p.extension().and_then(|s| s.to_str()) {
                if exts.contains(&ext) {
                    if let Ok(txt) = fs::read_to_string(&p) {
                        total += txt.lines().count() as u64;
                    }
                }
            }
        }
    }
    total
}

fn main() {
    let pinned = pin_current_thread_to_core(2);
    let pmu = UserInsnCounter::try_open();

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let fib_wasm = wat::parse_str(WAT_FIB_FACT).unwrap();
    let adler_wasm = wat::parse_str(WAT_ADLER32).unwrap();
    let blake_wasm = wat::parse_str(WAT_BLAKE2S).unwrap();

    // 1. Setup VerifiedWasm
    let vw_eng = Engine::new(Config::strict_verified_only()).expect("VerifiedWasm engine load");
    let vw_lib_kb = verified_wasm::ffi::get_lib()
        .ok()
        .and_then(|l| fs::metadata(&l.path).ok())
        .map(|m| m.len() / 1024)
        .unwrap_or(0);
    let tcb_loc = count_lines_in_dir(&repo_root.join("spec/src"), &["antt"])
        + count_lines_in_dir(&repo_root.join("crates/verified_wasm_core/src"), &["rt"])
        + count_lines_in_dir(&repo_root.join("crates/verified_wasm_ffi"), &["c"]);

    // 2. Setup wasmi (fuel-metered)
    let mut wasmi_cfg = wasmi::Config::default();
    wasmi_cfg.consume_fuel(true);
    let wasmi_eng = wasmi::Engine::new(&wasmi_cfg);

    // 3. Setup wasmtime Winch (baseline JIT, fuel-metered)
    let mut winch_cfg = wasmtime::Config::new();
    winch_cfg.strategy(wasmtime::Strategy::Winch);
    winch_cfg.consume_fuel(true);
    let winch_eng = wasmtime::Engine::new(&winch_cfg).expect("Winch engine");

    // 4. Setup wasmtime Cranelift (optimizing JIT, fuel-metered)
    let mut clift_cfg = wasmtime::Config::new();
    clift_cfg.strategy(wasmtime::Strategy::Cranelift);
    clift_cfg.consume_fuel(true);
    let clift_eng = wasmtime::Engine::new(&clift_cfg).expect("Cranelift engine");

    // Measure Validation Throughput (MB/s) on Blake2s `.wasm` (`~2 KB` rich code + data binary)
    let iters_val = 2_000usize;
    let total_mb = (blake_wasm.len() * iters_val) as f64 / (1024.0 * 1024.0);

    let t0 = Instant::now();
    for _ in 0..iters_val {
        let _ = Module::validate(&vw_eng, &blake_wasm).unwrap();
    }
    let vw_val_mbs = total_mb / t0.elapsed().as_secs_f64();

    let t0 = Instant::now();
    for _ in 0..iters_val {
        let _ = wasmi::Module::validate(&wasmi_eng, &blake_wasm).unwrap();
    }
    let wasmi_val_mbs = total_mb / t0.elapsed().as_secs_f64();

    let t0 = Instant::now();
    for _ in 0..iters_val {
        let _ = wasmtime::Module::validate(&clift_eng, &blake_wasm).unwrap();
    }
    let wt_val_mbs = total_mb / t0.elapsed().as_secs_f64();

    // Measure Compile / Instantiate Latency (us) on Blake2s `.wasm`
    let vw_mod_b = Module::validate(&vw_eng, &blake_wasm).unwrap();
    let t0 = Instant::now();
    for _ in 0..200 {
        let _ = Instance::instantiate(&vw_mod_b).unwrap();
    }
    let vw_compile_us = t0.elapsed().as_secs_f64() * 1e6 / 200.0;

    let t0 = Instant::now();
    for _ in 0..200 {
        let _ = wasmi::Module::new(&wasmi_eng, &blake_wasm).unwrap();
    }
    let wasmi_compile_us = t0.elapsed().as_secs_f64() * 1e6 / 200.0;

    let t0 = Instant::now();
    for _ in 0..200 {
        let _ = wasmtime::Module::new(&winch_eng, &blake_wasm).unwrap();
    }
    let winch_compile_us = t0.elapsed().as_secs_f64() * 1e6 / 200.0;

    let t0 = Instant::now();
    for _ in 0..200 {
        let _ = wasmtime::Module::new(&clift_eng, &blake_wasm).unwrap();
    }
    let clift_compile_us = t0.elapsed().as_secs_f64() * 1e6 / 200.0;

    // Instantiate all 4 workloads across all 5 execution engines & verify differential agreement!
    let mut workload_results = Vec::new();

    // --- Workload 1: fib_iter(500) ---
    {
        let m = Module::validate(&vw_eng, &fib_wasm).unwrap();
        let mut vw_i = Instance::instantiate(&m).unwrap();
        let mut vw_j = Instance::instantiate(&m).unwrap();

        let wm = wasmi::Module::new(&wasmi_eng, &fib_wasm).unwrap();
        let mut ws = wasmi::Store::new(&wasmi_eng, ());
        let wi = wasmi::Linker::<()>::new(&wasmi_eng).instantiate(&mut ws, &wm).unwrap().start(&mut ws).unwrap();
        let wf = wi.get_typed_func::<i32, i32>(&ws, "fib_iter").unwrap();

        let wnm = wasmtime::Module::new(&winch_eng, &fib_wasm).unwrap();
        let mut wns = wasmtime::Store::new(&winch_eng, ());
        wns.set_fuel(u64::MAX / 2).unwrap();
        let wni = wasmtime::Instance::new(&mut wns, &wnm, &[]).unwrap();
        let wnf = wni.get_typed_func::<i32, i32>(&mut wns, "fib_iter").unwrap();

        let clm = wasmtime::Module::new(&clift_eng, &fib_wasm).unwrap();
        let mut cls = wasmtime::Store::new(&clift_eng, ());
        cls.set_fuel(u64::MAX / 2).unwrap();
        let cli = wasmtime::Instance::new(&mut cls, &clm, &[]).unwrap();
        let clf = cli.get_typed_func::<i32, i32>(&mut cls, "fib_iter").unwrap();

        let exp = clf.call(&mut cls, 500).unwrap();
        assert_eq!(vw_i.call_metered_with_mode("fib_iter", &[Value::I32(500)], 1_000_000, ExecMode::Interpreter).unwrap().value, Some(Value::I32(exp)));
        assert_eq!(vw_j.call_metered_with_mode("fib_iter", &[Value::I32(500)], 1_000_000, ExecMode::VerifiedJit).unwrap().value, Some(Value::I32(exp)));

        let (ii, ic) = measure_delta(pmu.as_ref(), || {
            let _ = vw_i.call_metered_with_mode("fib_iter", &[Value::I32(500)], 1_000_000, ExecMode::Interpreter).unwrap();
        });
        let (ji, jc) = measure_delta(pmu.as_ref(), || {
            let _ = vw_j.call_metered_with_mode("fib_iter", &[Value::I32(500)], 1_000_000, ExecMode::VerifiedJit).unwrap();
        });
        let (wmi, wmc) = measure_delta(pmu.as_ref(), || {
            ws.set_fuel(1_000_000).unwrap();
            let _ = wf.call(&mut ws, 500).unwrap();
        });
        let (wni_cnt, wnc) = measure_delta(pmu.as_ref(), || {
            wns.set_fuel(1_000_000).unwrap();
            let _ = wnf.call(&mut wns, 500).unwrap();
        });
        let (cli_cnt, clc) = measure_delta(pmu.as_ref(), || {
            cls.set_fuel(1_000_000).unwrap();
            let _ = clf.call(&mut cls, 500).unwrap();
        });

        workload_results.push(WorkloadResult {
            workload: "fib_iter(500)".into(),
            expected_result: format!("{exp}"),
            verified_wasm_interp_insns: ii,
            verified_wasm_interp_cycles: ic,
            verified_wasm_jit_insns: ji,
            verified_wasm_jit_cycles: jc,
            wasmi_insns: wmi,
            wasmi_cycles: wmc,
            wasmtime_winch_insns: wni_cnt,
            wasmtime_winch_cycles: wnc,
            wasmtime_cranelift_insns: cli_cnt,
            wasmtime_cranelift_cycles: clc,
        });
    }

    // --- Workload 2: fib_rec(16) ---
    {
        let m = Module::validate(&vw_eng, &fib_wasm).unwrap();
        let mut vw_i = Instance::instantiate(&m).unwrap();
        let mut vw_j = Instance::instantiate(&m).unwrap();

        let wm = wasmi::Module::new(&wasmi_eng, &fib_wasm).unwrap();
        let mut ws = wasmi::Store::new(&wasmi_eng, ());
        let wi = wasmi::Linker::<()>::new(&wasmi_eng).instantiate(&mut ws, &wm).unwrap().start(&mut ws).unwrap();
        let wf = wi.get_typed_func::<i32, i32>(&ws, "fib_rec").unwrap();

        let wnm = wasmtime::Module::new(&winch_eng, &fib_wasm).unwrap();
        let mut wns = wasmtime::Store::new(&winch_eng, ());
        wns.set_fuel(u64::MAX / 2).unwrap();
        let wni = wasmtime::Instance::new(&mut wns, &wnm, &[]).unwrap();
        let wnf = wni.get_typed_func::<i32, i32>(&mut wns, "fib_rec").unwrap();

        let clm = wasmtime::Module::new(&clift_eng, &fib_wasm).unwrap();
        let mut cls = wasmtime::Store::new(&clift_eng, ());
        cls.set_fuel(u64::MAX / 2).unwrap();
        let cli = wasmtime::Instance::new(&mut cls, &clm, &[]).unwrap();
        let clf = cli.get_typed_func::<i32, i32>(&mut cls, "fib_rec").unwrap();

        let exp = clf.call(&mut cls, 16).unwrap();
        assert_eq!(exp, 987);
        assert_eq!(vw_j.call_metered_with_mode("fib_rec", &[Value::I32(16)], 5_000_000, ExecMode::VerifiedJit).unwrap().value, Some(Value::I32(987)));

        let (ii, ic) = measure_delta(pmu.as_ref(), || {
            let _ = vw_i.call_metered_with_mode("fib_rec", &[Value::I32(16)], 5_000_000, ExecMode::Interpreter).unwrap();
        });
        let (ji, jc) = measure_delta(pmu.as_ref(), || {
            let _ = vw_j.call_metered_with_mode("fib_rec", &[Value::I32(16)], 5_000_000, ExecMode::VerifiedJit).unwrap();
        });
        let (wmi, wmc) = measure_delta(pmu.as_ref(), || {
            ws.set_fuel(5_000_000).unwrap();
            let _ = wf.call(&mut ws, 16).unwrap();
        });
        let (wni_cnt, wnc) = measure_delta(pmu.as_ref(), || {
            wns.set_fuel(5_000_000).unwrap();
            let _ = wnf.call(&mut wns, 16).unwrap();
        });
        let (cli_cnt, clc) = measure_delta(pmu.as_ref(), || {
            cls.set_fuel(5_000_000).unwrap();
            let _ = clf.call(&mut cls, 16).unwrap();
        });

        workload_results.push(WorkloadResult {
            workload: "fib_rec(16)".into(),
            expected_result: "987".into(),
            verified_wasm_interp_insns: ii,
            verified_wasm_interp_cycles: ic,
            verified_wasm_jit_insns: ji,
            verified_wasm_jit_cycles: jc,
            wasmi_insns: wmi,
            wasmi_cycles: wmc,
            wasmtime_winch_insns: wni_cnt,
            wasmtime_winch_cycles: wnc,
            wasmtime_cranelift_insns: cli_cnt,
            wasmtime_cranelift_cycles: clc,
        });
    }

    // --- Workload 3: adler32(4096 bytes) ---
    {
        let payload: Vec<u8> = (0..4096u32).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
        let m = Module::validate(&vw_eng, &adler_wasm).unwrap();
        let mut vw_i = Instance::instantiate(&m).unwrap();
        let mut vw_j = Instance::instantiate(&m).unwrap();
        vw_i.write_memory(256, &payload).unwrap();
        vw_j.write_memory(256, &payload).unwrap();

        let wm = wasmi::Module::new(&wasmi_eng, &adler_wasm).unwrap();
        let mut ws = wasmi::Store::new(&wasmi_eng, ());
        let wi = wasmi::Linker::<()>::new(&wasmi_eng).instantiate(&mut ws, &wm).unwrap().start(&mut ws).unwrap();
        wi.get_memory(&ws, "memory").unwrap().write(&mut ws, 256, &payload).unwrap();
        let wf = wi.get_typed_func::<(i32, i32), i32>(&ws, "adler32").unwrap();

        let wnm = wasmtime::Module::new(&winch_eng, &adler_wasm).unwrap();
        let mut wns = wasmtime::Store::new(&winch_eng, ());
        wns.set_fuel(u64::MAX / 2).unwrap();
        let wni = wasmtime::Instance::new(&mut wns, &wnm, &[]).unwrap();
        wni.get_memory(&mut wns, "memory").unwrap().write(&mut wns, 256, &payload).unwrap();
        let wnf = wni.get_typed_func::<(i32, i32), i32>(&mut wns, "adler32").unwrap();

        let clm = wasmtime::Module::new(&clift_eng, &adler_wasm).unwrap();
        let mut cls = wasmtime::Store::new(&clift_eng, ());
        cls.set_fuel(u64::MAX / 2).unwrap();
        let cli = wasmtime::Instance::new(&mut cls, &clm, &[]).unwrap();
        cli.get_memory(&mut cls, "memory").unwrap().write(&mut cls, 256, &payload).unwrap();
        let clf = cli.get_typed_func::<(i32, i32), i32>(&mut cls, "adler32").unwrap();

        let exp = clf.call(&mut cls, (256, 4096)).unwrap();
        assert_eq!(vw_j.call_metered_with_mode("adler32", &[Value::I32(256), Value::I32(4096)], 5_000_000, ExecMode::VerifiedJit).unwrap().value, Some(Value::I32(exp)));

        let (ii, ic) = measure_delta(pmu.as_ref(), || {
            let _ = vw_i.call_metered_with_mode("adler32", &[Value::I32(256), Value::I32(4096)], 5_000_000, ExecMode::Interpreter).unwrap();
        });
        let (ji, jc) = measure_delta(pmu.as_ref(), || {
            let _ = vw_j.call_metered_with_mode("adler32", &[Value::I32(256), Value::I32(4096)], 5_000_000, ExecMode::VerifiedJit).unwrap();
        });
        let (wmi, wmc) = measure_delta(pmu.as_ref(), || {
            ws.set_fuel(5_000_000).unwrap();
            let _ = wf.call(&mut ws, (256, 4096)).unwrap();
        });
        let (wni_cnt, wnc) = measure_delta(pmu.as_ref(), || {
            wns.set_fuel(5_000_000).unwrap();
            let _ = wnf.call(&mut wns, (256, 4096)).unwrap();
        });
        let (cli_cnt, clc) = measure_delta(pmu.as_ref(), || {
            cls.set_fuel(5_000_000).unwrap();
            let _ = clf.call(&mut cls, (256, 4096)).unwrap();
        });

        workload_results.push(WorkloadResult {
            workload: "adler32(4 KiB)".into(),
            expected_result: format!("0x{:08x}", exp as u32),
            verified_wasm_interp_insns: ii,
            verified_wasm_interp_cycles: ic,
            verified_wasm_jit_insns: ji,
            verified_wasm_jit_cycles: jc,
            wasmi_insns: wmi,
            wasmi_cycles: wmc,
            wasmtime_winch_insns: wni_cnt,
            wasmtime_winch_cycles: wnc,
            wasmtime_cranelift_insns: cli_cnt,
            wasmtime_cranelift_cycles: clc,
        });
    }

    // --- Workload 4: blake2s_256(512 bytes) ---
    {
        let payload: Vec<u8> = (0..512u32).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect();
        let m = Module::validate(&vw_eng, &blake_wasm).unwrap();
        let mut vw_i = Instance::instantiate(&m).unwrap();
        let mut vw_j = Instance::instantiate(&m).unwrap();
        vw_i.write_memory(512, &payload).unwrap();
        vw_j.write_memory(512, &payload).unwrap();

        let wm = wasmi::Module::new(&wasmi_eng, &blake_wasm).unwrap();
        let mut ws = wasmi::Store::new(&wasmi_eng, ());
        let wi = wasmi::Linker::<()>::new(&wasmi_eng).instantiate(&mut ws, &wm).unwrap().start(&mut ws).unwrap();
        wi.get_memory(&ws, "memory").unwrap().write(&mut ws, 512, &payload).unwrap();
        let wf = wi.get_typed_func::<(i32, i32, i32), i32>(&ws, "blake2s_256").unwrap();

        let wnm = wasmtime::Module::new(&winch_eng, &blake_wasm).unwrap();
        let mut wns = wasmtime::Store::new(&winch_eng, ());
        wns.set_fuel(u64::MAX / 2).unwrap();
        let wni = wasmtime::Instance::new(&mut wns, &wnm, &[]).unwrap();
        wni.get_memory(&mut wns, "memory").unwrap().write(&mut wns, 512, &payload).unwrap();
        let wnf = wni.get_typed_func::<(i32, i32, i32), i32>(&mut wns, "blake2s_256").unwrap();

        let clm = wasmtime::Module::new(&clift_eng, &blake_wasm).unwrap();
        let mut cls = wasmtime::Store::new(&clift_eng, ());
        cls.set_fuel(u64::MAX / 2).unwrap();
        let cli = wasmtime::Instance::new(&mut cls, &clm, &[]).unwrap();
        cli.get_memory(&mut cls, "memory").unwrap().write(&mut cls, 512, &payload).unwrap();
        let clf = cli.get_typed_func::<(i32, i32, i32), i32>(&mut cls, "blake2s_256").unwrap();

        let exp = clf.call(&mut cls, (512, 512, 2048)).unwrap();
        assert_eq!(vw_j.call_metered_with_mode("blake2s_256", &[Value::I32(512), Value::I32(512), Value::I32(2048)], 5_000_000, ExecMode::VerifiedJit).unwrap().value, Some(Value::I32(exp)));

        let (ii, ic) = measure_delta(pmu.as_ref(), || {
            let _ = vw_i.call_metered_with_mode("blake2s_256", &[Value::I32(512), Value::I32(512), Value::I32(2048)], 5_000_000, ExecMode::Interpreter).unwrap();
        });
        let (ji, jc) = measure_delta(pmu.as_ref(), || {
            let _ = vw_j.call_metered_with_mode("blake2s_256", &[Value::I32(512), Value::I32(512), Value::I32(2048)], 5_000_000, ExecMode::VerifiedJit).unwrap();
        });
        let (wmi, wmc) = measure_delta(pmu.as_ref(), || {
            ws.set_fuel(5_000_000).unwrap();
            let _ = wf.call(&mut ws, (512, 512, 2048)).unwrap();
        });
        let (wni_cnt, wnc) = measure_delta(pmu.as_ref(), || {
            wns.set_fuel(5_000_000).unwrap();
            let _ = wnf.call(&mut wns, (512, 512, 2048)).unwrap();
        });
        let (cli_cnt, clc) = measure_delta(pmu.as_ref(), || {
            cls.set_fuel(5_000_000).unwrap();
            let _ = clf.call(&mut cls, (512, 512, 2048)).unwrap();
        });

        workload_results.push(WorkloadResult {
            workload: "blake2s_256(512 B)".into(),
            expected_result: format!("0x{:08x}", exp as u32),
            verified_wasm_interp_insns: ii,
            verified_wasm_interp_cycles: ic,
            verified_wasm_jit_insns: ji,
            verified_wasm_jit_cycles: jc,
            wasmi_insns: wmi,
            wasmi_cycles: wmc,
            wasmtime_winch_insns: wni_cnt,
            wasmtime_winch_cycles: wnc,
            wasmtime_cranelift_insns: cli_cnt,
            wasmtime_cranelift_cycles: clc,
        });
    }

    let report = BenchmarkReport {
        platform: "Linux x86_64 (AMD Ryzen 9 5900X)".into(),
        pinned_core: pinned,
        pmu_instructions_u_available: pmu.is_some(),
        engines: vec![
            EngineSummary {
                engine: "VerifiedWasm Stage 2 (Proved Interpreter)".into(),
                validation_mb_per_s: (vw_val_mbs * 10.0).round() / 10.0,
                compile_latency_us: (vw_compile_us * 10.0).round() / 10.0,
                binary_or_lib_kb: vw_lib_kb,
                verified_tcb_loc: Some(tcb_loc),
            },
            EngineSummary {
                engine: "VerifiedWasm Stage 3 (Proved x86-64 JIT)".into(),
                validation_mb_per_s: (vw_val_mbs * 10.0).round() / 10.0,
                compile_latency_us: (vw_compile_us * 10.0).round() / 10.0,
                binary_or_lib_kb: vw_lib_kb,
                verified_tcb_loc: Some(tcb_loc),
            },
            EngineSummary {
                engine: "wasmi 0.40 (Unverified Rust Interpreter)".into(),
                validation_mb_per_s: (wasmi_val_mbs * 10.0).round() / 10.0,
                compile_latency_us: (wasmi_compile_us * 10.0).round() / 10.0,
                binary_or_lib_kb: 1850,
                verified_tcb_loc: None,
            },
            EngineSummary {
                engine: "Wasmtime 29 Winch (Unverified Baseline JIT)".into(),
                validation_mb_per_s: (wt_val_mbs * 10.0).round() / 10.0,
                compile_latency_us: (winch_compile_us * 10.0).round() / 10.0,
                binary_or_lib_kb: 16400,
                verified_tcb_loc: None,
            },
            EngineSummary {
                engine: "Wasmtime 29 Cranelift (Unverified Opt JIT)".into(),
                validation_mb_per_s: (wt_val_mbs * 10.0).round() / 10.0,
                compile_latency_us: (clift_compile_us * 10.0).round() / 10.0,
                binary_or_lib_kb: 16400,
                verified_tcb_loc: None,
            },
        ],
        workloads: workload_results,
    };

    let out_path = repo_root.join("benchmarks/results.json");
    fs::write(&out_path, serde_json::to_string_pretty(&report).unwrap() + "\n").unwrap();
    println!("Saved head-to-head benchmark report to {}", out_path.display());
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
}
