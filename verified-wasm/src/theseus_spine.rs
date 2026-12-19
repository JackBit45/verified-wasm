//! Ship-of-Theseus Executable Spine (`UNVERIFIED_STUB` Registry).
//!
//! All 180 sockets are wired into a working runtime on Day 0:
//! - The 113 Day-0 Proved Vertical-Slice bricks execute inside `libverified_wasm.so`
//!   (Rattle + AnTT verified Stage 1 Validator, Stage 2 Interpreter, and Stage 3 x86-64 JIT).
//! - Open bounty sockets (`UNVERIFIED_STUB`) execute ONLY when `Config::ship_of_theseus_stubs == true`,
//!   transparently tagging `ExecReceipt::unverified_stub_socket` with the exact `socket::s*` ID
//!   so W3C `spectest` stays 100% green on Day 0 while every accepted agent PR dissolves one stub.

pub fn stub_code_to_socket_id(stub_id: u16) -> &'static str {
    match stub_id {
        102 => "socket::s1-import-section",
        104 => "socket::s1-table-section",
        108 => "socket::s1-start-section",
        109 => "socket::s1-element-section",
        111 => "socket::s1-datacount-section",
        112 => "socket::s1-datacount-section",
        135 => "socket::s1-typecheck-br-table-indirect",
        136 => "socket::s2-ctrl-br-table",
        200 => "socket::s2-interp-unverified-stub",
        220 => "socket::s2-sign-ext-ops",
        224 => "socket::s2-f32-canon-nan",
        225 => "socket::s2-f64-canon-nan",
        236 => "socket::s2-tables-call-indirect",
        300 => "socket::s3-jit-unverified-stub",
        401 => "socket::s4-simd-v128-const-mem",
        _ => "socket::open-bounty-stub",
    }
}
