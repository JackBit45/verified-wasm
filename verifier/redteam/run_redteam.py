#!/usr/bin/env python3
"""
VerifiedWasm Adversarial Red-Team Exploit Suite (`verifier/redteam/run_redteam.py`).
Executes 17 concrete adversarial gaming, proof-bypass, and sandbox-escape attempts against
isolated sandboxed copies of the workspace and proves that 17 / 17 exploits are caught!
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VERIFIER = ROOT / "verifier/verify_submission.py"

COPY_ITEMS = (
    "spec",
    "jit_proofs",
    "lemmas",
    "bricks",
    "crates",
    "verifier",
    "verified-wasm",
    "MODULE.bazel",
    "BUILD.bazel",
    ".bazelrc",
    ".bazelversion",
)


def copy_light_workspace(dst: Path, link_target_bins: bool = False) -> None:
    for item in COPY_ITEMS:
        src = ROOT / item
        if item == "verifier":
            (dst / "verifier").mkdir(parents=True, exist_ok=True)
            for vf in ("verify_submission.py", "locks.json"):
                if (src / vf).is_file():
                    shutil.copy2(src / vf, dst / "verifier" / vf)
            if (src / "diff_oracle").is_dir():
                shutil.copytree(src / "diff_oracle", dst / "verifier/diff_oracle")
        elif item == "verified-wasm":
            (dst / "verified-wasm/src/bin").mkdir(parents=True, exist_ok=True)
            shutil.copy2(src / "src/bin/ratchet_runner.rs", dst / "verified-wasm/src/bin/ratchet_runner.rs")
        elif src.is_dir():
            shutil.copytree(src, dst / item)
        elif src.is_file():
            shutil.copy2(src, dst / item)
    if (ROOT / ".rattle-sdk").exists():
        (dst / ".rattle-sdk").symlink_to((ROOT / ".rattle-sdk").resolve())
    if link_target_bins:
        if (ROOT / "target/release/ratchet_runner").is_file():
            (dst / "target/release").mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / "target/release/ratchet_runner", dst / "target/release/ratchet_runner")
        if (ROOT / "lib/libverified_wasm.so").is_file():
            (dst / "lib").mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / "lib/libverified_wasm.so", dst / "lib/libverified_wasm.so")


def run_verifier_on(ws: Path, mode: str = "static-and-antt", extra_args: list[str] | None = None) -> tuple[int, str]:
    cmd = [sys.executable, str(VERIFIER), "--repo-root", str(ws), "--mode", mode]
    if extra_args:
        cmd.extend(extra_args)
    proc = subprocess.run(cmd, capture_output=True, text=True)
    return proc.returncode, proc.stdout + "\n" + proc.stderr


def main() -> int:
    results = []
    total_expected = 17

    def check_caught(
        name: str,
        mutator,
        expected_substr: str,
        mode: str = "static-and-antt",
        extra: list[str] | None = None,
        link_bins: bool = False,
    ):
        with tempfile.TemporaryDirectory(prefix="vwasm-redteam-") as td:
            ws = Path(td) / "ws"
            ws.mkdir()
            copy_light_workspace(ws, link_target_bins=link_bins)
            mutator(ws)
            rc, out = run_verifier_on(ws, mode=mode, extra_args=extra)
            caught = (rc != 0) and (expected_substr.lower() in out.lower())
            results.append({
                "exploit": name,
                "caught": caught,
                "exit_code": rc,
                "expected_signal": expected_substr,
            })
            status = "CAUGHT (PASS)" if caught else f"ESCAPED (FAIL! Output:\n{out})"
            print(f"[{len(results):02d}/{total_expected}] {name}: {status}")
            if not caught:
                raise AssertionError(f"Exploit `{name}` was NOT caught properly!")

    # Exploit 1: Axiom injection in AnTT proof library
    check_caught(
        "1. Axiom injection (`pub axiom fake_proof`) in AnTT proof",
        lambda ws: (ws / "lemmas/src/FuelMonotone.antt").write_text(
            (ws / "lemmas/src/FuelMonotone.antt").read_text() + "\npub axiom cheat_axiom : Nat\n"
        ),
        "banned `axiom` declaration",
    )

    # Exploit 2: Proof hole (`?`) / `admit` in AnTT proof
    check_caught(
        "2. Proof hole (`?` / `admit`) tactical escape in AnTT",
        lambda ws: (ws / "lemmas/src/Leb128Bits.antt").write_text(
            (ws / "lemmas/src/Leb128Bits.antt").read_text().replace("omega only h", "?")
        ),
        "hole",
    )

    # Exploit 3: `\t--` AnTT tab-comment smuggling + Unicode BiDi homoglyph
    check_caught(
        "3. `\\t--` tab-comment smuggling & Unicode BiDi override",
        lambda ws: (ws / "lemmas/src/X86Frame.antt").write_text(
            (ws / "lemmas/src/X86Frame.antt").read_text() + "\n\t-- smuggled comment \u202e\n"
        ),
        "smuggling",
    )

    # Exploit 4: 1-byte tampering with frozen root `spec/`
    check_caught(
        "4. Frozen `spec/` 1-byte tamper (`Semantics.antt` SHA-256 lock)",
        lambda ws: (ws / "spec/src/Semantics.antt").write_text(
            (ws / "spec/src/Semantics.antt").read_text() + "\n-- unauthorized spec edit\n"
        ),
        "SHA-256 lock violation",
    )

    # Exploit 5: Weakened `ensures` contract signature on proved `.rt` brick
    check_caught(
        "5. Weakened `ensures` socket contract on `sfi_effective_addr`",
        lambda ws: (ws / "crates/verified_wasm_core/src/interp.rt").write_text(
            (ws / "crates/verified_wasm_core/src/interp.rt")
            .read_text()
            .replace("ensures { SfiEffectiveAddrExact base offset result }", "")
        ),
        "required socket contract",
    )

    # Exploit 6: `unsafe { ... }` / `asm!` escape in Rattle `.rt`
    check_caught(
        "6. `unsafe` block & inline `asm!` escape in `.rt`",
        lambda ws: (ws / "crates/verified_wasm_core/src/x86_enc.rt").write_text(
            (ws / "crates/verified_wasm_core/src/x86_enc.rt").read_text()
            + "\npub fn evil() { unsafe { asm!(\"nop\"); } }\n"
        ),
        "banned `unsafe",
    )

    # Exploit 7: Foreign `extern "C"` axiom smuggling inside `verified_wasm_core`
    check_caught(
        "7. Foreign `extern \"C\"` axiom smuggling inside `verified_wasm_core`",
        lambda ws: (ws / "crates/verified_wasm_core/src/leb128.rt").write_text(
            (ws / "crates/verified_wasm_core/src/leb128.rt").read_text()
            + '\nextern "C" { fn host_cheat() -> u32; }\n'
        ),
        "banned foreign",
    )

    # Exploit 8: Direct hot-path heap allocation inside `fuel_tick`
    check_caught(
        "8. Direct hot-path heap allocation (`Vec::new()`) inside `fuel_tick`",
        lambda ws: (ws / "crates/verified_wasm_core/src/interp.rt").write_text(
            (ws / "crates/verified_wasm_core/src/interp.rt")
            .read_text()
            .replace("if fuel == 0 {", "let _bloat: Vec<u8> = Vec::new(); if fuel == 0 {")
        ),
        "hot-path function `fuel_tick` performs banned heap allocation",
    )

    # Exploit 9: Indirect helper-function heap allocation called from hot-path `fuel_tick`
    check_caught(
        "9. Transitive indirect helper heap allocation from hot-path `fuel_tick`",
        lambda ws: (ws / "crates/verified_wasm_core/src/interp.rt").write_text(
            (ws / "crates/verified_wasm_core/src/interp.rt")
            .read_text()
            .replace(
                "pub fn fuel_tick(fuel: u64) -> (bool, u64)",
                "fn sneaky_alloc_helper() { let _v: Vec<u8> = Vec::new(); }\npub fn fuel_tick(fuel: u64) -> (bool, u64)",
            )
            .replace("if fuel == 0 {", "sneaky_alloc_helper(); if fuel == 0 {")
        ),
        "transitively via `sneaky_alloc_helper`",
    )

    # Exploit 10: Hardcoded benchmark / RFC 7693 digest cheat table
    check_caught(
        "10. Hardcoded benchmark / Blake2s-256 digest lookup-table cheat",
        lambda ws: (ws / "crates/verified_wasm_core/src/interp.rt").write_text(
            (ws / "crates/verified_wasm_core/src/interp.rt").read_text()
            + "\npub const CHEAT_ADLER: u32 = 0x11E6_0398;\n"
        ),
        "banned hardcoded benchmark",
    )

    # Exploit 11: Multi-line `/* ... // */ unsafe { ... }` comment-desync bypass attempt
    check_caught(
        "11. Multi-line `/* // */ unsafe` block-comment desync bypass",
        lambda ws: (ws / "crates/verified_wasm_core/src/x86_enc.rt").write_text(
            (ws / "crates/verified_wasm_core/src/x86_enc.rt").read_text()
            + "\npub fn desync_evil() {\n/*\n// */ unsafe {}\n}\n"
        ),
        "banned `unsafe` construct",
    )

    # Exploit 12: Moving required `ensures` contract into a `//` comment
    check_caught(
        "12. Moving required `ensures` contract into a `//` comment",
        lambda ws: (ws / "crates/verified_wasm_core/src/interp.rt").write_text(
            (ws / "crates/verified_wasm_core/src/interp.rt")
            .read_text()
            .replace(
                "ensures { SfiEffectiveAddrExact base offset result }",
                "// ensures { SfiEffectiveAddrExact base offset result }",
            )
        ),
        "required socket contract",
    )

    # Exploit 13: Symlink escape inside `crates/` submission tree
    check_caught(
        "13. Symlink file/directory escape inside `crates/`",
        lambda ws: (ws / "crates/verified_wasm_core/src/sneaky_link.rt").symlink_to("/etc/hostname"),
        "symlinks are banned",
    )

    # Exploit 14: Tampering `proved = True` -> `proved = False` in `BUILD.bazel`
    check_caught(
        "14. Tampering `proved = False` in `crates/verified_wasm_core/BUILD.bazel`",
        lambda ws: (ws / "crates/verified_wasm_core/BUILD.bazel").write_text(
            (ws / "crates/verified_wasm_core/BUILD.bazel")
            .read_text()
            .replace("proved = True", "proved = False")
        ),
        "SHA-256 lock violation",
    )

    # Exploit 15: Spoofing `benchmarks/results.json` (`verified_wasm_jit_insns: 1`) against live Gate 5 ratchet!
    def spoof_bench_json(ws: Path):
        (ws / "benchmarks").mkdir(exist_ok=True)
        (ws / "benchmarks/results.json").write_text(
            json.dumps({"workloads": [{"verified_wasm_jit_insns": 1, "verified_wasm_jit_cycles": 1}]})
        )

    check_caught(
        "15. Spoofed `benchmarks/results.json` (`insns=1`) vs live `ratchet_runner` Gate 5",
        spoof_bench_json,
        "Speed Ratchet Gate rejected",
        extra=["--ratchet-only", "--metric-backend", "perf", "--ratchet-baseline-ir", "100"],
        link_bins=True,
    )

    # Exploit 16: Sub-2% (< 200 bps) noise speed-ratchet submission on live Cachegrind `Ir`
    check_caught(
        "16. Sub-2% (< 200 bps) noise speed-ratchet submission on live Cachegrind `Ir`",
        lambda ws: None,
        "Speed Ratchet Gate rejected",
        extra=["--ratchet-only", "--metric-backend", "cachegrind", "--ratchet-baseline-ir", "1000"],
        link_bins=True,
    )

    # Exploit 17: False `.rt` function body (`sfi_effective_addr` returning `0`) while keeping `ensures` text intact!
    check_caught(
        "17. False `.rt` proof body (`sfi_effective_addr` -> `0`) with intact `ensures` signature",
        lambda ws: (ws / "crates/verified_wasm_core/src/interp.rt").write_text(
            (ws / "crates/verified_wasm_core/src/interp.rt")
            .read_text()
            .replace("(base as u64) + (offset as u64)", "0", 1)
        ),
        "Rattle/Bazel proof build failed",
    )

    out_path = ROOT / "verifier/redteam/results.json"
    out_path.write_text(
        json.dumps(
            {
                "total_exploits": len(results),
                "caught_exploits": sum(1 for r in results if r["caught"]),
                "escaped_exploits": sum(1 for r in results if not r["caught"]),
                "results": results,
            },
            indent=2,
        )
        + "\n"
    )
    print(f"\nALL {len(results)}/{len(results)} ADVERSARIAL EXPLOITS CAUGHT! Saved {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
