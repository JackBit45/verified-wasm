//! `verified-wasm` (`verifiedwasm.org`) — W3C WebAssembly Subset Rust/C Embedding Crate.
//!
//! Embeds `libverified_wasm.so` (a WebAssembly subset runtime and single-pass `x86-64-v3` baseline
//! JIT compiled with Anthropic's Rattle + AnTT research preview, where **4 of 180 sockets (2.2%)**
//! currently carry functional `ensures` proofs and 108 sockets execute unproved Rattle seed code),
//! with deterministic fuel metering, bounded 64 KiB memory limits, `wasm_floats_enabled` gating,
//! and an opt-in `wasmi 0.45` fallback spine (`ship_of_theseus_stubs: true`) for uncovered Wasm features.
//!
//! **Research Preview Caveat:** Rattle and AnTT (`https://github.com/anthropics/rattle`) are an
//! unmaintained, unaudited research preview with known soundness gaps; Anthropic explicitly warns
//! not to use Rattle for production deployment or for verifying untrusted or malicious code.

pub mod ffi;
pub mod perf_counter;
pub mod theseus_spine;
pub mod workloads;

/// Compile-time SHA-256-verified fallback path to `$OUT_DIR/libverified_wasm.so`
/// populated by `verified-wasm/build.rs` when building outside a Bazel/Rattle checkout.
pub const PREBUILT_SO_PATH: Option<&str> = option_env!("VERIFIED_WASM_PREBUILT_SO_PATH");

use ffi::{CConfig, CReceipt, get_lib};
use serde::{Deserialize, Serialize};
use theseus_spine::stub_code_to_socket_id;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecMode {
    /// Stage 2: Rattle Seed Deterministic Fuel-Metered Interpreter (4/180 sockets functionally proved today).
    Interpreter,
    /// Stage 3: Rattle Seed Single-Pass x86-64 Baseline JIT (strict `W^X`; 4/180 sockets functionally proved today).
    VerifiedJit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    pub default_fuel_limit: u64,
    pub max_memory_pages: u32,
    pub wasm_floats_enabled: bool,
    pub exec_mode: ExecMode,
    /// When `false` (default), executes strictly inside `libverified_wasm.so` (the Rattle seed core,
    /// where 4/180 sockets carry functional `ensures` proofs today and uncovered Wasm features return
    /// `Error::UnverifiedSocketDisabled` with zero `wasmi 0.45` fallback).
    /// When `true`, routes uncovered Wasm features (`rc <= -1000` or `trap_code == 9`) to `wasmi 0.45`.
    pub ship_of_theseus_stubs: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self::rattle_seed_core_no_wasmi()
    }
}

impl Config {
    /// Executes strictly inside `libverified_wasm.so` (Rattle seed interpreter/JIT core, 4/180 sockets
    /// functionally proved today + 108 unproved Rattle seed sockets) with zero `wasmi 0.45` fallback.
    pub fn rattle_seed_core_no_wasmi() -> Self {
        Self {
            default_fuel_limit: 10_000_000,
            max_memory_pages: 256,
            wasm_floats_enabled: true,
            exec_mode: ExecMode::VerifiedJit,
            ship_of_theseus_stubs: false,
        }
    }

    /// Enables the Ship-of-Theseus `wasmi 0.45` fallback (`ship_of_theseus_stubs: true`) for Wasm
    /// features not yet covered by the Rattle seed core, tagging `ExecReceipt::unverified_stub_socket`.
    pub fn theseus_with_wasmi_fallback() -> Self {
        Self {
            ship_of_theseus_stubs: true,
            ..Self::rattle_seed_core_no_wasmi()
        }
    }

    #[deprecated(
        note = "Executes the Rattle seed core without wasmi fallback (only 4/180 sockets have functional ensures proofs today); use Config::rattle_seed_core_no_wasmi()"
    )]
    pub fn strict_verified_only() -> Self {
        Self::rattle_seed_core_no_wasmi()
    }

    pub fn ship_of_theseus_full_w3c() -> Self {
        Self::theseus_with_wasmi_fallback()
    }

    fn to_c_config(self) -> CConfig {
        CConfig {
            wasm_floats_enabled: if self.wasm_floats_enabled { 1 } else { 0 },
            max_memory_pages: self.max_memory_pages,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Value {
    I32(i32),
    I64(i64),
    F32Bits(u32),
    F64Bits(u64),
}

impl Value {
    pub fn to_raw_bits(self) -> u64 {
        match self {
            Value::I32(v) => (v as u32) as u64,
            Value::I64(v) => v as u64,
            Value::F32Bits(b) => b as u64,
            Value::F64Bits(b) => b,
        }
    }

    pub fn as_i32(self) -> Option<i32> {
        match self {
            Value::I32(v) => Some(v),
            _ => None,
        }
    }

    pub fn as_i64(self) -> Option<i64> {
        match self {
            Value::I64(v) => Some(v),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Trap {
    Unreachable,
    OutOfFuel,
    OutOfBoundsMemory,
    DivisionByZero,
    IntegerOverflow,
    CallStackExhausted,
    IndirectCallFault,
    InvalidModule,
}

impl Trap {
    fn from_code(code: u32) -> Option<Self> {
        match code {
            0 => None,
            1 => Some(Trap::Unreachable),
            2 => Some(Trap::OutOfFuel),
            3 => Some(Trap::OutOfBoundsMemory),
            4 => Some(Trap::DivisionByZero),
            5 => Some(Trap::IntegerOverflow),
            6 => Some(Trap::CallStackExhausted),
            7 => Some(Trap::IndirectCallFault),
            _ => Some(Trap::InvalidModule),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    LibraryLoad(String),
    ValidationFailed { code: i32, reason: &'static str },
    UnverifiedSocketDisabled { socket_id: &'static str, code: i32 },
    InstantiationFailed(i32),
    ExportNotFound(String),
    MemoryAccessOutOfBounds { offset: u32, len: usize },
    StubError(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}

fn decode_err_reason(rc: i32) -> &'static str {
    match rc {
        -1 => "unexpected EOF",
        -2 => "bad Wasm magic or version",
        -3 => "overlong or non-canonical LEB128",
        -4 => "invalid section ordering or payload bounds",
        -5 => "invalid Wasm type byte or opcode",
        -6 => "invalid memory limits (> max_memory_pages or > 65536)",
        -7 => "floating-point disabled by wasm_floats_enabled=false",
        -8 => "natural memory alignment violation",
        -9 => "operand or frame type mismatch",
        -10 => "operand stack underflow",
        -11 => "structured control-flow frame mismatch",
        -12 => "unknown function/local/global/memory/label index",
        -13 => "duplicate export name",
        -14 => "invalid UTF-8 section/export name",
        -15 => "function/code count mismatch",
        -16 => "exceeded local count limit",
        _ => "validation error",
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecReceipt {
    pub value: Option<Value>,
    pub trap: Option<Trap>,
    pub fuel_remaining: u64,
    pub fuel_consumed: u64,
    pub executed_by_proved_core: bool,
    pub unverified_stub_socket: Option<&'static str>,
}

#[derive(Clone)]
pub struct Engine {
    config: Config,
}

impl Engine {
    pub fn new(config: Config) -> Result<Self, Error> {
        let _ = get_lib().map_err(Error::LibraryLoad)?;
        Ok(Self { config })
    }

    pub fn config(&self) -> Config {
        self.config
    }
}

#[derive(Clone)]
pub struct Module {
    engine: Engine,
    wasm_bytes: Vec<u8>,
    stub_socket: Option<&'static str>,
}

impl Module {
    pub fn validate(engine: &Engine, wasm_bytes: &[u8]) -> Result<Self, Error> {
        let lib = get_lib().map_err(Error::LibraryLoad)?;
        let c_cfg = engine.config.to_c_config();
        let rc = unsafe {
            (lib.validate)(
                wasm_bytes.as_ptr(),
                wasm_bytes.len(),
                &c_cfg as *const CConfig,
            )
        };
        if rc == 0 {
            return Ok(Self {
                engine: engine.clone(),
                wasm_bytes: wasm_bytes.to_vec(),
                stub_socket: None,
            });
        }
        if rc <= -1000 {
            let stub_num = (-(rc + 1000)) as u16;
            let sock = stub_code_to_socket_id(stub_num);
            if engine.config.ship_of_theseus_stubs {
                // Validate syntax & types (including W3C Core 2.0 `v128` SIMD) using deterministic reference stub validator
                let w_eng = build_wasmi_engine(engine.config);
                wasmi::Module::validate(&w_eng, wasm_bytes)
                    .map_err(|e| Error::StubError(e.to_string()))?;
                return Ok(Self {
                    engine: engine.clone(),
                    wasm_bytes: wasm_bytes.to_vec(),
                    stub_socket: Some(sock),
                });
            }
            return Err(Error::UnverifiedSocketDisabled {
                socket_id: sock,
                code: rc,
            });
        }
        Err(Error::ValidationFailed {
            code: rc,
            reason: decode_err_reason(rc),
        })
    }

    pub fn is_proved_core(&self) -> bool {
        self.stub_socket.is_none()
    }

    pub fn unverified_stub_socket(&self) -> Option<&'static str> {
        self.stub_socket
    }
}

fn build_wasmi_engine(config: Config) -> wasmi::Engine {
    let mut w_cfg = wasmi::Config::default();
    w_cfg.consume_fuel(true);
    w_cfg.floats(config.wasm_floats_enabled);
    w_cfg.wasm_simd(true);
    wasmi::Engine::new(&w_cfg)
}

struct UnverifiedStubState {
    socket_id: &'static str,
    store: wasmi::Store<()>,
    instance: wasmi::Instance,
}

fn instantiate_wasmi_stub(
    config: Config,
    wasm_bytes: &[u8],
    socket_id: &'static str,
) -> Result<Box<UnverifiedStubState>, Error> {
    let w_eng = build_wasmi_engine(config);
    let w_mod = wasmi::Module::new(&w_eng, wasm_bytes).map_err(|e| Error::StubError(e.to_string()))?;
    let mut store = wasmi::Store::new(&w_eng, ());
    let _ = store.set_fuel(config.default_fuel_limit);
    let linker = wasmi::Linker::<()>::new(&w_eng);
    let instance = linker
        .instantiate(&mut store, &w_mod)
        .map_err(|e| Error::StubError(e.to_string()))?
        .start(&mut store)
        .map_err(|e| Error::StubError(e.to_string()))?;
    Ok(Box::new(UnverifiedStubState {
        socket_id,
        store,
        instance,
    }))
}

fn exec_wasmi_stub(
    stub: &mut UnverifiedStubState,
    export_name: &str,
    args: &[Value],
    fuel: u64,
) -> Result<ExecReceipt, Error> {
    let socket_id = stub.socket_id;
    let func = stub
        .instance
        .get_func(&stub.store, export_name)
        .ok_or_else(|| Error::ExportNotFound(export_name.to_string()))?;
    let _ = stub.store.set_fuel(fuel);
    let w_args: Vec<wasmi::Val> = args
        .iter()
        .map(|v| match *v {
            Value::I32(x) => wasmi::Val::I32(x),
            Value::I64(x) => wasmi::Val::I64(x),
            Value::F32Bits(b) => wasmi::Val::F32(wasmi::core::F32::from_bits(b)),
            Value::F64Bits(b) => wasmi::Val::F64(wasmi::core::F64::from_bits(b)),
        })
        .collect();
    let res_len = func.ty(&stub.store).results().len();
    let mut w_res = vec![wasmi::Val::I32(0); res_len];
    let call_res = func.call(&mut stub.store, &w_args, &mut w_res);
    let rem = stub.store.get_fuel().unwrap_or(0);
    match call_res {
        Ok(()) => {
            let val = w_res.first().map(|v| match v {
                wasmi::Val::I32(x) => Value::I32(*x),
                wasmi::Val::I64(x) => Value::I64(*x),
                wasmi::Val::F32(f) => Value::F32Bits(f.to_bits()),
                wasmi::Val::F64(f) => Value::F64Bits(f.to_bits()),
                _ => Value::I32(0),
            });
            Ok(ExecReceipt {
                value: val,
                trap: None,
                fuel_remaining: rem,
                fuel_consumed: fuel.saturating_sub(rem),
                executed_by_proved_core: false,
                unverified_stub_socket: Some(socket_id),
            })
        }
        Err(err) => {
            let trap = match err.as_trap_code() {
                Some(wasmi::core::TrapCode::OutOfFuel) => Trap::OutOfFuel,
                Some(wasmi::core::TrapCode::MemoryOutOfBounds) => Trap::OutOfBoundsMemory,
                Some(wasmi::core::TrapCode::IntegerDivisionByZero) => Trap::DivisionByZero,
                Some(wasmi::core::TrapCode::IntegerOverflow) => Trap::IntegerOverflow,
                Some(wasmi::core::TrapCode::StackOverflow) => Trap::CallStackExhausted,
                Some(wasmi::core::TrapCode::BadSignature)
                | Some(wasmi::core::TrapCode::TableOutOfBounds) => Trap::IndirectCallFault,
                _ => Trap::Unreachable,
            };
            Ok(ExecReceipt {
                value: None,
                trap: Some(trap),
                fuel_remaining: rem,
                fuel_consumed: fuel.saturating_sub(rem),
                executed_by_proved_core: false,
                unverified_stub_socket: Some(socket_id),
            })
        }
    }
}

enum InstanceInner {
    ProvedCore {
        handle: u64,
        wasm_bytes: Vec<u8>,
    },
    UnverifiedStub(Box<UnverifiedStubState>),
}

pub struct Instance {
    config: Config,
    inner: InstanceInner,
}

impl Instance {
    pub fn instantiate(module: &Module) -> Result<Self, Error> {
        if let Some(socket_id) = module.stub_socket {
            let stub = instantiate_wasmi_stub(module.engine.config, &module.wasm_bytes, socket_id)?;
            return Ok(Self {
                config: module.engine.config,
                inner: InstanceInner::UnverifiedStub(stub),
            });
        }

        let lib = get_lib().map_err(Error::LibraryLoad)?;
        let c_cfg = module.engine.config.to_c_config();
        let mut err_code: i32 = 0;
        let handle = unsafe {
            (lib.instantiate)(
                module.wasm_bytes.as_ptr(),
                module.wasm_bytes.len(),
                &c_cfg as *const CConfig,
                &mut err_code as *mut i32,
            )
        };
        if handle == 0 {
            if err_code <= -1000 {
                let sock = stub_code_to_socket_id((-(err_code + 1000)) as u16);
                if module.engine.config.ship_of_theseus_stubs {
                    let stub = instantiate_wasmi_stub(module.engine.config, &module.wasm_bytes, sock)?;
                    return Ok(Self {
                        config: module.engine.config,
                        inner: InstanceInner::UnverifiedStub(stub),
                    });
                }
                return Err(Error::UnverifiedSocketDisabled {
                    socket_id: sock,
                    code: err_code,
                });
            }
            return Err(Error::InstantiationFailed(err_code));
        }
        Ok(Self {
            config: module.engine.config,
            inner: InstanceInner::ProvedCore {
                handle,
                wasm_bytes: module.wasm_bytes.clone(),
            },
        })
    }

    pub fn jit_machine_code(&self) -> Result<Vec<u8>, Error> {
        match &self.inner {
            InstanceInner::ProvedCore { handle, .. } => {
                let lib = get_lib().map_err(Error::LibraryLoad)?;
                let len = unsafe { (lib.jit_code_len)(*handle) };
                let mut buf = vec![0u8; len];
                if len > 0 {
                    let rc = unsafe { (lib.copy_jit_code)(*handle, buf.as_mut_ptr(), len) };
                    if rc < 0 {
                        return Err(Error::InstantiationFailed(rc));
                    }
                }
                Ok(buf)
            }
            InstanceInner::UnverifiedStub(_) => Ok(Vec::new()),
        }
    }

    fn resolve_stub_memory(stub: &UnverifiedStubState) -> Option<wasmi::Memory> {
        stub.instance
            .get_memory(&stub.store, "memory")
            .or_else(|| stub.instance.exports(&stub.store).find_map(|e| e.into_memory()))
    }

    pub fn memory_len(&self) -> usize {
        match &self.inner {
            InstanceInner::ProvedCore { handle, .. } => {
                if let Ok(lib) = get_lib() {
                    unsafe { (lib.memory_len)(*handle) }
                } else {
                    0
                }
            }
            InstanceInner::UnverifiedStub(stub) => Self::resolve_stub_memory(stub)
                .map(|m| m.data_size(&stub.store))
                .unwrap_or(0),
        }
    }

    pub fn read_memory(&self, offset: u32, len: usize) -> Result<Vec<u8>, Error> {
        match &self.inner {
            InstanceInner::ProvedCore { handle, .. } => {
                let lib = get_lib().map_err(Error::LibraryLoad)?;
                let mut out = vec![0u8; len];
                let rc = unsafe {
                    (lib.read_memory)(*handle, offset, out.as_mut_ptr(), len)
                };
                if rc != 0 {
                    return Err(Error::MemoryAccessOutOfBounds { offset, len });
                }
                Ok(out)
            }
            InstanceInner::UnverifiedStub(stub) => {
                let mem = Self::resolve_stub_memory(stub)
                    .ok_or(Error::MemoryAccessOutOfBounds { offset, len })?;
                let mut out = vec![0u8; len];
                mem.read(&stub.store, offset as usize, &mut out)
                    .map_err(|_| Error::MemoryAccessOutOfBounds { offset, len })?;
                Ok(out)
            }
        }
    }

    pub fn write_memory(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Error> {
        match &mut self.inner {
            InstanceInner::ProvedCore { handle, .. } => {
                let lib = get_lib().map_err(Error::LibraryLoad)?;
                let rc = unsafe {
                    (lib.write_memory)(*handle, offset, bytes.as_ptr(), bytes.len())
                };
                if rc != 0 {
                    return Err(Error::MemoryAccessOutOfBounds {
                        offset,
                        len: bytes.len(),
                    });
                }
                Ok(())
            }
            InstanceInner::UnverifiedStub(stub) => {
                let mem = Self::resolve_stub_memory(stub).ok_or(Error::MemoryAccessOutOfBounds {
                    offset,
                    len: bytes.len(),
                })?;
                mem.write(&mut stub.store, offset as usize, bytes)
                    .map_err(|_| Error::MemoryAccessOutOfBounds {
                        offset,
                        len: bytes.len(),
                    })
            }
        }
    }

    pub fn call_metered(
        &mut self,
        export_name: &str,
        args: &[Value],
        fuel_override: Option<u64>,
    ) -> Result<ExecReceipt, Error> {
        let fuel = fuel_override.unwrap_or(self.config.default_fuel_limit);
        self.call_metered_with_mode(export_name, args, fuel, self.config.exec_mode)
    }

    pub fn call_metered_with_mode(
        &mut self,
        export_name: &str,
        args: &[Value],
        fuel: u64,
        mode: ExecMode,
    ) -> Result<ExecReceipt, Error> {
        struct DeferredStubFallback {
            sock: &'static str,
            wasm_bytes: Vec<u8>,
            mem_snap: Option<Vec<u8>>,
            old_handle: u64,
        }
        let fallback_req: Option<DeferredStubFallback> = match &mut self.inner {
            InstanceInner::ProvedCore { handle, wasm_bytes } => {
                let lib = get_lib().map_err(Error::LibraryLoad)?;
                let raw_args: Vec<u64> = args.iter().map(|v| v.to_raw_bits()).collect();
                let mut c_rec = CReceipt::default();
                // Snapshot pre-call guest memory before Interpreter execution when Theseus
                // fallback is enabled so an aborted mid-function `TrapCode::UnverifiedStubSocket`
                // rolls back cleanly without double-applying pre-stub stores in `wasmi`.
                let pre_interp_snap = if self.config.ship_of_theseus_stubs && mode == ExecMode::Interpreter {
                    let mlen = unsafe { (lib.memory_len)(*handle) };
                    if mlen > 0 {
                        let mut buf = vec![0u8; mlen];
                        let r = unsafe { (lib.read_memory)(*handle, 0, buf.as_mut_ptr(), mlen) };
                        if r == 0 { Some(buf) } else { None }
                    } else {
                        None
                    }
                } else {
                    None
                };
                let call_fn = match mode {
                    ExecMode::Interpreter => lib.call_metered,
                    ExecMode::VerifiedJit => lib.call_jit_metered,
                };
                let rc = unsafe {
                    call_fn(
                        *handle,
                        export_name.as_bytes().as_ptr(),
                        export_name.len(),
                        raw_args.as_ptr(),
                        raw_args.len(),
                        fuel,
                        &mut c_rec as *mut CReceipt,
                    )
                };
                if rc == -5 {
                    return Err(Error::ExportNotFound(export_name.to_string()));
                }
                if rc <= -1000 || (rc == 0 && c_rec.trap_code == 9) {
                    let eff_code = if rc <= -1000 { rc } else { -1200 };
                    let sock = stub_code_to_socket_id((-(eff_code + 1000)) as u16);
                    if !self.config.ship_of_theseus_stubs {
                        return Err(Error::UnverifiedSocketDisabled {
                            socket_id: sock,
                            code: eff_code,
                        });
                    }
                    let snap = if pre_interp_snap.is_some() || mode == ExecMode::Interpreter {
                        pre_interp_snap
                    } else {
                        let mlen = unsafe { (lib.memory_len)(*handle) };
                        if mlen > 0 {
                            let mut buf = vec![0u8; mlen];
                            let r = unsafe { (lib.read_memory)(*handle, 0, buf.as_mut_ptr(), mlen) };
                            if r == 0 { Some(buf) } else { None }
                        } else {
                            None
                        }
                    };
                    let old_h = *handle;
                    *handle = 0;
                    Some(DeferredStubFallback { sock, wasm_bytes: wasm_bytes.clone(), mem_snap: snap, old_handle: old_h })
                } else {
                    if rc != 0 {
                        return Err(Error::InstantiationFailed(rc));
                    }
                    let trap = Trap::from_code(c_rec.trap_code);
                    let value = if trap.is_none() && c_rec.has_value != 0 {
                        Some(match c_rec.result_type {
                            0 => Value::I32((c_rec.value_bits as u32) as i32),
                            1 => Value::I64(c_rec.value_bits as i64),
                            2 => Value::F32Bits(c_rec.value_bits as u32),
                            _ => Value::F64Bits(c_rec.value_bits),
                        })
                    } else {
                        None
                    };
                    return Ok(ExecReceipt {
                        value,
                        trap,
                        fuel_remaining: c_rec.fuel_remaining,
                        fuel_consumed: c_rec.fuel_consumed,
                        executed_by_proved_core: true,
                        unverified_stub_socket: None,
                    });
                }
            }
            InstanceInner::UnverifiedStub(stub) => {
                return exec_wasmi_stub(stub, export_name, args, fuel);
            }
        };

        if let Some(DeferredStubFallback { sock, wasm_bytes, mem_snap: snap, old_handle: old_h }) = fallback_req {
            if old_h != 0 {
                if let Ok(lib) = get_lib() {
                    unsafe {
                        let _ = (lib.destroy)(old_h);
                    }
                }
            }
            let mut stub = instantiate_wasmi_stub(self.config, &wasm_bytes, sock)?;
            if let Some(mem_bytes) = snap {
                if let Some(mem) = Self::resolve_stub_memory(&stub) {
                    let cur_sz = mem.data_size(&stub.store);
                    if mem_bytes.len() > cur_sz {
                        let extra_pages = (mem_bytes.len() - cur_sz).div_ceil(65536) as u64;
                        let _ = mem.grow(&mut stub.store, extra_pages);
                    }
                    let write_len = mem_bytes.len().min(mem.data_size(&stub.store));
                    let _ = mem.write(&mut stub.store, 0, &mem_bytes[..write_len]);
                }
            }
            let res = exec_wasmi_stub(&mut stub, export_name, args, fuel);
            self.inner = InstanceInner::UnverifiedStub(stub);
            return res;
        }
        unreachable!()
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        if let InstanceInner::ProvedCore { handle, .. } = self.inner {
            if let Ok(lib) = get_lib() {
                unsafe {
                    let _ = (lib.destroy)(handle);
                }
            }
        }
    }
}
