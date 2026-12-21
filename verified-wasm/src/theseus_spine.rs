//! Ship-of-Theseus Executable Spine (`UNVERIFIED_STUB` Registry).
//!
//! All 180 sockets in `bricks/manifest.json` map onto a concrete runtime execution path today:
//! - 4 of 180 sockets (`2.2%`) are functionally proved in Rattle + AnTT (`s1-leb128-u32`,
//!   `s2-fuel-meter`, `s2-mem-ea-guard`, `s3-x86-reg-modrm`), alongside 108 unproved Rattle seed
//!   sockets compiled into `libverified_wasm.so` and 12 Stage-4 speed ratchets.
//! - The remaining 56 of 164 open `UNVERIFIED_STUB` sockets route to `wasmi 0.45` ONLY when
//!   `Config::ship_of_theseus_stubs == true` (`Config::theseus_with_wasmi_fallback()`), tagging
//!   `ExecReceipt::unverified_stub_socket` with the exact `socket::s*` ID.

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
