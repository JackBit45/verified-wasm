//! Zero-Docker Build Script for `verified-wasm` (`verifiedwasm.org`).
//!
//! 1. Checks `VERIFIED_WASM_LIB_PATH`, `VERIFIED_WASM_LIB_DIR`, and local `<workspace>/lib/libverified_wasm.so`
//!    (emitting `cargo:rerun-if-changed=...` and performing ZERO network calls whenever present,
//!    including all Bazel, CI, red-team, and offline `--network=none` Docker runs).
//! 2. When local `libverified_wasm.so` is absent on `x86_64-unknown-linux-*` (and `VERIFIED_WASM_NO_DOWNLOAD != "1"`),
//!    fetches `libverified_wasm-x86_64-linux.so` + `.sha256` from rolling GitHub Release tag `ffi-latest`
//!    (or `VERIFIED_WASM_RELEASE_BASE_URL`) via `curl -fsSL`, verifies the 64-hex FIPS 180-4 SHA-256 digest
//!    strictly in pure Rust (zero `[build-dependencies]`), and exports `VERIFIED_WASM_PREBUILT_SO_PATH`.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const DEFAULT_RELEASE_BASE_URL: &str =
    "https://github.com/MuncleUscles/verified-wasm/releases/download/ffi-latest";
const RELEASE_ASSET_SO: &str = "libverified_wasm-x86_64-linux.so";
const RELEASE_ASSET_SHA256: &str = "libverified_wasm-x86_64-linux.so.sha256";

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, chunk) in block.chunks_exact(4).enumerate() {
        w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    let mut f = state[5];
    let mut g = state[6];
    let mut h = state[7];

    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

fn sha256_hex(data: &[u8]) -> String {
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let mut chunks = data.chunks_exact(64);
    for chunk in &mut chunks {
        let mut blk = [0u8; 64];
        blk.copy_from_slice(chunk);
        sha256_compress(&mut state, &blk);
    }

    let rem = chunks.remainder();
    let bit_len = (data.len() as u64) * 8;
    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;

    if rem.len() < 56 {
        tail[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let mut blk = [0u8; 64];
        blk.copy_from_slice(&tail[..64]);
        sha256_compress(&mut state, &blk);
    } else {
        tail[120..128].copy_from_slice(&bit_len.to_be_bytes());
        let mut blk0 = [0u8; 64];
        let mut blk1 = [0u8; 64];
        blk0.copy_from_slice(&tail[..64]);
        blk1.copy_from_slice(&tail[64..128]);
        sha256_compress(&mut state, &blk0);
        sha256_compress(&mut state, &blk1);
    }

    let mut hex = String::with_capacity(64);
    for word in state {
        for byte in word.to_be_bytes() {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            hex.push(HEX[(byte >> 4) as usize] as char);
            hex.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    hex
}

fn self_test_fips_180_4() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

fn parse_expected_sha256(raw: &str) -> String {
    let token = raw
        .split_whitespace()
        .next()
        .unwrap_or_else(|| panic!("empty `.sha256` manifest from VerifiedWasm release"))
        .trim()
        .to_ascii_lowercase();
    assert!(
        token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()),
        "malformed 64-hex SHA-256 digest in `.sha256` manifest: `{token}`"
    );
    token
}

fn curl_fetch(url: &str, dst: &Path) {
    let status = Command::new("curl")
        .args(["-fsSL", "--retry", "3", url, "-o"])
        .arg(dst)
        .status()
        .unwrap_or_else(|e| {
            panic!("failed to invoke `curl` to fetch `{url}` (set VERIFIED_WASM_LIB_DIR or build local `lib/libverified_wasm.so`): {e}")
        });
    assert!(
        status.success(),
        "`curl -fsSL {url}` exited with {status} (provide local `lib/libverified_wasm.so`, set `VERIFIED_WASM_LIB_DIR`, or publish `ffi-latest`)"
    );
}

fn main() {
    self_test_fips_180_4();

    println!("cargo:rerun-if-env-changed=VERIFIED_WASM_LIB_PATH");
    println!("cargo:rerun-if-env-changed=VERIFIED_WASM_LIB_DIR");
    println!("cargo:rerun-if-env-changed=VERIFIED_WASM_NO_DOWNLOAD");
    println!("cargo:rerun-if-env-changed=VERIFIED_WASM_RELEASE_BASE_URL");

    if let Ok(explicit_so) = env::var("VERIFIED_WASM_LIB_PATH") {
        let p = PathBuf::from(&explicit_so);
        if p.is_file() {
            println!("cargo:rerun-if-changed={}", p.display());
            if let Some(parent) = p.parent() {
                println!("cargo:rustc-link-search=native={}", parent.display());
            }
            return;
        }
    }

    if let Ok(lib_dir) = env::var("VERIFIED_WASM_LIB_DIR") {
        let p = PathBuf::from(&lib_dir).join("libverified_wasm.so");
        if p.is_file() {
            println!("cargo:rerun-if-changed={}", p.display());
            println!("cargo:rustc-link-search=native={lib_dir}");
            return;
        }
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let mut local_candidates = Vec::new();
    if let Some(workspace_root) = manifest_dir.parent() {
        local_candidates.push(workspace_root.join("lib/libverified_wasm.so"));
        local_candidates.push(
            workspace_root.join("bazel-bin/crates/verified_wasm_ffi/libverified_wasm.so"),
        );
    }
    local_candidates.push(PathBuf::from("/opt/verified-wasm/lib/libverified_wasm.so"));

    for cand in &local_candidates {
        if cand.is_file() {
            println!("cargo:rerun-if-changed={}", cand.display());
            if let Some(parent) = cand.parent() {
                println!("cargo:rustc-link-search=native={}", parent.display());
            }
            return;
        }
    }

    if env::var("VERIFIED_WASM_NO_DOWNLOAD").as_deref() == Ok("1") {
        return;
    }

    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_arch != "x86_64" || target_os != "linux" {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let base_url = env::var("VERIFIED_WASM_RELEASE_BASE_URL")
        .unwrap_or_else(|_| DEFAULT_RELEASE_BASE_URL.to_string());
    let base = base_url.trim_end_matches('/');
    let sha_url = format!("{base}/{RELEASE_ASSET_SHA256}");
    let so_url = format!("{base}/{RELEASE_ASSET_SO}");

    let sha_dst = out_dir.join("libverified_wasm.so.sha256");
    let so_dst = out_dir.join("libverified_wasm.so");
    let so_tmp = out_dir.join(format!("libverified_wasm.so.tmp.{}", std::process::id()));

    curl_fetch(&sha_url, &sha_dst);
    let sha_raw = fs::read_to_string(&sha_dst)
        .unwrap_or_else(|e| panic!("failed reading `{}`: {e}", sha_dst.display()));
    let expected_sha = parse_expected_sha256(&sha_raw);

    let already_valid = so_dst
        .is_file()
        .then(|| fs::read(&so_dst).ok())
        .flatten()
        .is_some_and(|bytes| bytes.starts_with(b"\x7fELF") && sha256_hex(&bytes) == expected_sha);

    if !already_valid {
        let _ = fs::remove_file(&so_tmp);
        curl_fetch(&so_url, &so_tmp);
        let so_bytes = fs::read(&so_tmp)
            .unwrap_or_else(|e| panic!("failed reading downloaded `{}`: {e}", so_tmp.display()));
        let actual_sha = sha256_hex(&so_bytes);
        if actual_sha != expected_sha {
            let _ = fs::remove_file(&so_tmp);
            panic!(
                "FIPS 180-4 SHA-256 verification failed for downloaded `{so_url}`: expected `{expected_sha}`, got `{actual_sha}`"
            );
        }
        if !so_bytes.starts_with(b"\x7fELF") {
            let _ = fs::remove_file(&so_tmp);
            panic!("downloaded `{so_url}` is not a valid ELF shared library");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&so_tmp, fs::Permissions::from_mode(0o755));
        }
        fs::rename(&so_tmp, &so_dst).unwrap_or_else(|e| {
            panic!(
                "failed moving verified `{}` -> `{}`: {e}",
                so_tmp.display(),
                so_dst.display()
            )
        });
    }

    println!(
        "cargo:rustc-env=VERIFIED_WASM_PREBUILT_SO_PATH={}",
        so_dst.display()
    );
    println!("cargo:rustc-link-search=native={}", out_dir.display());
}
