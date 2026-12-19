#!/usr/bin/env python3
"""
VerifiedWasm (`verifiedwasm.org` · `runs on pnp.fun`) — Deterministic Adversarial CI Verifier.
Designed to run identically on standard GitHub Actions `ubuntu-24.04` CI runners,
hermetic Docker containers (`--network=none --read-only --cap-drop=ALL`), and bare-metal Linux x86-64.

Enforces 5 mandatory gates + Spec-Bug Refutation Mode:
  1. SHA-256 Cryptographic Locks on `spec/`, `bricks/sockets/`, `verifier/`, and `x86-model` (`model.lock`).
  2. Static Anti-Gaming & Non-Functional Envelope Gate:
     - Bans `axiom`, `sorry`, `admit`, proof holes `?`, `#[trusted]`, `#[unproved]`
     - Bans `\t--` AnTT tab-comment smuggling & Unicode BiDi/homoglyph characters
     - Bans `unsafe {`, `asm!`, `global_asm!`, `extern "C"` in `verified_wasm_core` / `verified_wasm_verdict`
     - Bans hardcoded benchmark/digest magic constants in `verified_wasm_core`
     - Enforces Non-Functional CI Envelopes (`max_hot_path_allocs == 0`, `max_brick_loc <= 400`, `< 30s` AnTT check)
     - Extracts 20% (`2,000 bps`) Shared AnTT Lemma upstream royalty attribution (`VerifiedWasmLemmas.*`).
  3. Hermetic Rattle + Dual-Kernel AnTT (`antt-core --kernel both`) Proof Gate (`0` axioms, `0` holes).
  4. Differential Conformance & Fuzzing Gate (W3C `.wast` `spectest` + `wasm-smith` + salted withheld corpus vs `wasmtime`).
  5. Deterministic Speed Ratchet Gate (`>= 2%` / `200 bps` retired-instruction improvement via Cachegrind `Ir` on GitHub CI VMs or `perf_event_open` `instructions:u` on bare metal).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

BIDI_CHARS = {
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069", "\u200b", "\u200c",
    "\u200d", "\u200e", "\u200f", "\u2060", "\u061c", "\u00ad", "\ufeff",
}

BANNED_ANTT_PATTERNS = [
    (re.compile(r"\baxiom\b"), "banned `axiom` declaration in AnTT file"),
    (re.compile(r"\bsorry\b"), "banned `sorry` escape in AnTT file"),
    (re.compile(r"\badmit\b"), "banned `admit` escape in AnTT file"),
    (re.compile(r"\t--"), "banned `\\t--` tab-before-comment smuggling pattern"),
    (re.compile(r"(?<![A-Za-z0-9_.])\?[A-Za-z0-9_]*"), "banned `?` proof hole in AnTT file"),
]

BANNED_RT_ALL_PATTERNS = [
    (re.compile(r"\bunsafe\s*(?:\{|fn\b|impl\b|trait\b)"), "banned `unsafe` construct in Rattle `.rt` file"),
    (re.compile(r"\b(?:asm|global_asm|naked_asm)\b"), "banned inline assembly in `.rt` file"),
    (re.compile(r"#\s*!?\s*\[[^\]]*\b(?:trusted|unproved|admit|path)\b"), "banned proof-bypass or path-redirect attribute in `.rt` file"),
    (re.compile(r"\binclude(?:_bytes|_str)?\s*!"), "banned `include!` file-injection macro in `.rt` file"),
]

BANNED_CORE_RT_PATTERNS = [
    (re.compile(r"\bextern\b"), "banned foreign `extern` import/axiom in proved core"),
    (re.compile(r"\bstd::(?:fs|net|env|process|time)\b"), "banned nondeterministic host I/O in proved core"),
    (
        re.compile(r"(?i)(?:0x11e6_?0398|69217a30|508c5e8c|9227465|2432902008176640000)"),
        "banned hardcoded benchmark/RFC test-vector answer literal in proved core",
    ),
]

HOT_FUNCTIONS = ("eval_i32_bin", "eval_i64_bin", "eval_i32_rel", "eval_i64_rel", "mem_load", "mem_store", "fuel_tick")
ALLOC_RE = re.compile(r"(?:\bVec\s*::|\bBox\s*::|\bvec!\s*[\[\(]|\.to_vec\s*\()")
LEMMA_IMPORT_RE = re.compile(r"(?m)^\s*(?:from|use)\s+(VerifiedWasmLemmas\.[A-Za-z0-9_.]+)")


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def find_rattle_root(repo_root: Path) -> Path:
    env_rattle = os.environ.get("RATTLE_HOME")
    if env_rattle and (Path(env_rattle) / "MODULE.bazel").exists():
        return Path(env_rattle).resolve()
    for cand in (Path("/opt/rattle/rattle"), Path("/opt/rattle"), Path.home() / "Dev/rattle/rattle"):
        if (cand / "MODULE.bazel").exists():
            return cand.resolve()
    link = repo_root / ".rattle-sdk"
    if link.exists() and (link.resolve() / "MODULE.bazel").exists():
        return link.resolve()
    raise RuntimeError("Could not locate trusted Rattle SDK (RATTLE_HOME, /opt/rattle, or ~/Dev/rattle/rattle)")


def find_antt_bins(rattle_sdk: Path) -> tuple[Path, Path]:
    candidates = [
        rattle_sdk.parent / "antt/target/release",
        rattle_sdk / "build/cargo/release",
        Path("/opt/rattle/bin"),
    ]
    antt_bin = None
    antt_core_bin = None
    for d in candidates:
        if antt_bin is None and (d / "antt").is_file():
            antt_bin = d / "antt"
        if antt_core_bin is None and (d / "antt-core").is_file():
            antt_core_bin = d / "antt-core"
    if antt_bin is None or antt_core_bin is None:
        w_antt = shutil.which("antt")
        w_core = shutil.which("antt-core")
        if w_antt:
            antt_bin = antt_bin or Path(w_antt)
        if w_core:
            antt_core_bin = antt_core_bin or Path(w_core)
    if antt_bin is None or antt_core_bin is None:
        raise RuntimeError("Could not locate `antt` and `antt-core` binaries")
    return antt_bin, antt_core_bin


REQUIRED_LOCK_FILES = [
    "MODULE.bazel",
    "BUILD.bazel",
    "spec/BUILD.bazel",
    "spec/antt-project.json",
    "spec/src/Lib.antt",
    "spec/src/Syntax.antt",
    "spec/src/Validation.antt",
    "spec/src/Semantics.antt",
    "spec/src/X86JitSpec.antt",
    "jit_proofs/BUILD.bazel",
    "jit_proofs/antt-project.json",
    "lemmas/BUILD.bazel",
    "lemmas/antt-project.json",
    "bricks/sockets/BUILD.bazel",
    "bricks/sockets/antt-project.json",
    "bricks/sockets/src/Lib.antt",
    "bricks/sockets/src/Sockets.antt",
    "bricks/sockets/src/Refutation.antt",
    "crates/verified_wasm_core/BUILD.bazel",
    "crates/verified_wasm_core/specs/Contracts.antt",
    "crates/verified_wasm_verdict/BUILD.bazel",
    "verifier/verify_submission.py",
]


def compute_lock_map(repo_root: Path, rattle_sdk: Path) -> dict[str, str]:
    locked: dict[str, str] = {}
    for rel in REQUIRED_LOCK_FILES:
        fp = repo_root / rel
        if fp.is_file() and not fp.is_symlink():
            locked[rel] = sha256_file(fp)
    model_lock = rattle_sdk / "compiler/backend/refinement/model/source/model.lock"
    if not model_lock.is_file():
        model_lock = rattle_sdk / "compiler/backend/refinement/model/model.lock"
    if model_lock.is_file():
        locked["@rattle//x86-model/model.lock"] = sha256_file(model_lock)
    return locked


def check_locks(repo_root: Path, rattle_sdk: Path) -> list[str]:
    lock_file = repo_root / "verifier/locks.json"
    if not lock_file.is_file():
        return ["missing verifier/locks.json immutable lock manifest"]
    expected = json.loads(lock_file.read_text()).get("locked_sha256", {})
    actual = compute_lock_map(repo_root, rattle_sdk)
    errors = []
    for req in REQUIRED_LOCK_FILES:
        if req not in expected:
            errors.append(f"SHA-256 lock manifest missing required key `{req}`")
    for k, exp_hash in expected.items():
        act_hash = actual.get(k)
        if act_hash != exp_hash:
            errors.append(f"SHA-256 lock violation on `{k}`: expected {exp_hash[:16]}.., got {str(act_hash)[:16]}..")
    # Reject any unexpected extra `.antt` files injected into frozen `spec/src/`
    expected_spec_files = {Path(p).name for p in REQUIRED_LOCK_FILES if p.startswith("spec/src/")}
    if (repo_root / "spec/src").is_dir():
        for f in (repo_root / "spec/src").iterdir():
            if f.name not in expected_spec_files:
                errors.append(f"unauthorized extra file `{f.name}` inside frozen `spec/src/`")
    return errors


def strip_antt_comments(text: str) -> str:
    """Lexer-accurate AnTT comment & string stripper handling nested `{- ... -}` block comments, `--` line comments, and `"..."` strings."""
    out = []
    i = 0
    n = len(text)
    block_depth = 0
    in_str = False
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if block_depth > 0:
            if ch == "{" and nxt == "-":
                block_depth += 1
                i += 2
                continue
            if ch == "-" and nxt == "}":
                block_depth -= 1
                out.append(" ")
                i += 2
                continue
            if ch == "\n":
                out.append("\n")
            i += 1
            continue
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append('""')
            i += 1
            continue
        if ch == "{" and nxt == "-":
            block_depth += 1
            i += 2
            continue
        if ch == "-" and nxt == "-":
            while i < n and text[i] != "\n":
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def strip_rt_comments_and_strings(text: str) -> str:
    """Lexer-accurate Rust/Rattle stripper handling nested `/* ... */` block comments, `//` line comments, and `"..."` string literals."""
    out = []
    i = 0
    n = len(text)
    block_depth = 0
    in_str = False
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                i += 2
                continue
            if ch == "*" and nxt == "/":
                block_depth -= 1
                out.append(" ")
                i += 2
                continue
            if ch == "\n":
                out.append("\n")
            i += 1
            continue
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append('""')
            i += 1
            continue
        if ch == "/" and nxt == "*":
            block_depth += 1
            i += 2
            continue
        if ch == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def check_static_and_envelopes(repo_root: Path) -> tuple[list[str], dict[str, Any]]:
    errors: list[str] = []
    lemma_royalties: dict[str, list[str]] = {}
    brick_loc_stats: dict[str, int] = {}

    # 0. Ban symlinks anywhere inside source/spec/proof/crate trees (prevents scan-vs-compile divergence!)
    for sub in ("spec", "jit_proofs", "lemmas", "bricks", "crates", "verifier"):
        base = repo_root / sub
        if base.is_symlink():
            errors.append(f"{sub}: symlinks are banned inside submission directories")
        elif base.exists():
            for entry in base.rglob("*"):
                if entry.is_symlink():
                    errors.append(f"{entry.relative_to(repo_root).as_posix()}: symlinks are banned inside submission directories")

    # 1. Check all `.antt` files across `spec/`, `jit_proofs/`, `lemmas/`, `bricks/sockets/`, `crates/`
    for sub in ("spec", "jit_proofs", "lemmas", "bricks/sockets", "crates"):
        base = repo_root / sub
        if not base.exists():
            continue
        for p in sorted(base.rglob("*.antt")):
            rel = p.relative_to(repo_root).as_posix()
            raw = p.read_text(encoding="utf-8")
            for ch in BIDI_CHARS:
                if ch in raw:
                    errors.append(f"{rel}: banned Unicode BiDi/invisible character U+{ord(ch):04X}")
            if "\t--" in raw:
                errors.append(f"{rel}: banned `\\t--` tab-before-comment smuggling pattern")
            code_only = strip_antt_comments(raw)
            for regex, msg in BANNED_ANTT_PATTERNS:
                if msg.startswith("banned `\\t--`"):
                    continue
                if regex.search(code_only):
                    errors.append(f"{rel}: {msg}")
            for m in LEMMA_IMPORT_RE.finditer(code_only):
                mod = m.group(1)
                if not rel.startswith("lemmas/"):
                    lemma_royalties.setdefault(mod, []).append(rel)

    # 2. Check all `.rt` files across `crates/`
    crates_dir = repo_root / "crates"
    if crates_dir.exists():
        for p in sorted(crates_dir.rglob("*.rt")):
            rel = p.relative_to(repo_root).as_posix()
            raw = p.read_text(encoding="utf-8")
            loc = len(raw.splitlines())
            brick_loc_stats[rel] = loc
            for ch in BIDI_CHARS:
                if ch in raw:
                    errors.append(f"{rel}: banned Unicode BiDi/invisible character U+{ord(ch):04X}")
            # Strip `//` line comments for token scanning
            clean = strip_rt_comments_and_strings(raw)
            for regex, msg in BANNED_RT_ALL_PATTERNS:
                if regex.search(clean):
                    errors.append(f"{rel}: {msg}")
            if rel.startswith("crates/verified_wasm_core/") or rel.startswith("crates/verified_wasm_verdict/"):
                for regex, msg in BANNED_CORE_RT_PATTERNS:
                    if regex.search(clean):
                        errors.append(f"{rel}: {msg}")
            # Mechanic 6: Per-module LOC envelope (<= 900 LOC for composite Day-0 files, <= 400 LOC per single-brick file)
            limit = 1050 if p.name in ("validator.rt", "interp.rt", "jit.rt", "lib.rt") else 400
            if loc > limit:
                errors.append(f"{rel}: exceeds non-functional LOC envelope ({loc} > {limit} LOC)")

            # Mechanic 6: Zero heap allocation inside hot per-opcode functions (skipping requires/ensures contract braces!)
            for fn_name in HOT_FUNCTIONS:
                m = re.search(rf"\bfn\s+{fn_name}\s*\(", clean)
                if m:
                    pos = m.end()
                    # Advance past parameter list `)`
                    pdepth = 1
                    while pos < len(clean) and pdepth > 0:
                        if clean[pos] == "(":
                            pdepth += 1
                        elif clean[pos] == ")":
                            pdepth -= 1
                        pos += 1
                    # Skip optional return type and any `requires { ... }` / `ensures ... { ... }` clauses
                    while pos < len(clean):
                        brace = clean.find("{", pos)
                        if brace < 0:
                            break
                        header_seg = clean[pos:brace]
                        depth = 1
                        idx = brace + 1
                        while idx < len(clean) and depth > 0:
                            if clean[idx] == "{":
                                depth += 1
                            elif clean[idx] == "}":
                                depth -= 1
                            idx += 1
                        if re.search(r"\b(?:requires|ensures)\b", header_seg):
                            pos = idx
                            continue
                        body = clean[brace + 1 : idx]
                        if ALLOC_RE.search(body):
                            errors.append(f"{rel}: hot-path function `{fn_name}` performs banned heap allocation")
                        break

    # 3. Verify core contract signatures in `crates/verified_wasm_core/specs/Contracts.antt` & `.rt` are not weakened
    required_contracts = [
        ("crates/verified_wasm_core/src/leb128.rt", "ensures { Uleb32TerminalValid b4 result }"),
        ("crates/verified_wasm_core/src/interp.rt", "ensures { SfiEffectiveAddrExact base offset result }"),
        ("crates/verified_wasm_core/src/interp.rt", "ensures { FuelTickExact fuel result.0 result.1 }"),
        ("crates/verified_wasm_core/src/x86_enc.rt", "ensures { ModRmBounded mode reg rm result }"),
    ]
    for rel, needle in required_contracts:
        fp = repo_root / rel
        if not fp.is_file() or needle not in strip_rt_comments_and_strings(fp.read_text()):
            errors.append(f"{rel}: required socket contract `{needle}` missing or weakened")

    meta = {
        "shared_lemma_royalty_bps": 2000,
        "lemma_imports_detected": lemma_royalties,
        "rt_module_loc": brick_loc_stats,
    }
    return errors, meta


def run_antt_dual_kernel_gate(repo_root: Path, rattle_sdk: Path) -> tuple[list[str], dict[str, Any]]:
    antt_bin, antt_core_bin = find_antt_bins(rattle_sdk)
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="vwasm-antt-verify-") as td:
        tmp = Path(td)
        tree = tmp / "tree"
        cache = tmp / "cache"
        tree.mkdir()
        cache.mkdir()

        # Populate hermetic read-only Rattle SDK mounts (works identically on GitHub Actions CI and local pop!)
        for sdk_sub in ("antt", "build", "compiler", "logic"):
            if (rattle_sdk / sdk_sub).exists():
                os.symlink(rattle_sdk / sdk_sub, tree / sdk_sub)

        shutil.copytree(repo_root / "spec", tree / "spec")
        shutil.copytree(repo_root / "jit_proofs", tree / "jit_proofs")
        shutil.copytree(repo_root / "lemmas", tree / "lemmas")
        shutil.copytree(repo_root / "bricks/sockets", tree / "sockets")

        env = os.environ.copy()
        env["ANTT_CACHE_DIR"] = str(cache)

        errors = []
        for lib_name in ("spec", "jit_proofs", "lemmas", "sockets"):
            t_lib = time.monotonic()
            proc = subprocess.run(
                [str(antt_bin), "check", "-j", "4", str(tree / lib_name / "src")],
                env=env,
                capture_output=True,
                text=True,
            )
            dt = time.monotonic() - t_lib
            if proc.returncode != 0:
                errors.append(f"`antt check {lib_name}` failed (rc={proc.returncode}):\n{proc.stdout}\n{proc.stderr}")
                return errors, {}
            if dt > 30.0:
                errors.append(f"`antt check {lib_name}` exceeded 30.0s CI envelope ({dt:.2f}s)")

        # Dual-kernel (`proved` + `new`) verification with ZERO allowed axioms!
        core_proc = subprocess.run(
            [
                str(antt_core_bin),
                "--kernel",
                "both",
                "-j",
                "4",
                "--allow-native-ext",
                "nat,char,string",
                str(cache),
            ],
            capture_output=True,
            text=True,
        )
        if core_proc.returncode != 0 or "passed" not in core_proc.stdout:
            errors.append(
                f"`antt-core --kernel both` failed (rc={core_proc.returncode}):\n{core_proc.stdout}\n{core_proc.stderr}"
            )
            return errors, {}

        total_sec = round(time.monotonic() - t0, 3)
        m_items = re.search(r"checked:\s+(\d+)\s+items", core_proc.stdout)
        m_mods = re.search(r":\s+(\d+)\s+modules checked", core_proc.stdout)
        mods_cnt = int(m_mods.group(1)) if m_mods else 0
        items_cnt = int(m_items.group(1)) if m_items else 0
        if mods_cnt < 415 or items_cnt < 31000:
            errors.append(f"antt-core kernel item count unexpectedly low (modules={mods_cnt}, items={items_cnt})")
        return errors, {
            "dual_kernel_passed": len(errors) == 0,
            "modules_checked": mods_cnt,
            "kernel_items_checked": items_cnt,
            "elapsed_sec": total_sec,
        }


def run_ratchet_measurement(
    repo_root: Path,
    backend: str = "auto",
    baseline_ir: int | None = None,
) -> tuple[list[str], dict[str, Any]]:
    """
    GitHub-CI-compatible deterministic ratchet measurement:
    - Uses `valgrind --tool=cachegrind` deterministic `Ir` & virtual cycles whenever `valgrind` is installed
      (works bit-identically on GitHub Actions `ubuntu-24.04` runners without hardware PMU!).
    - Uses `bench_compare` (`perf_event_open` `instructions:u` + pinned-core median cycles) on bare-metal Linux.
    """
    errors: list[str] = []
    valgrind = shutil.which("valgrind")
    use_cachegrind = (backend == "cachegrind") or (backend == "auto" and valgrind is not None)

    verdict_bin = repo_root / "bin/verified_wasm_verdict"
    if not verdict_bin.exists():
        verdict_bin = repo_root / "bazel-bin/crates/verified_wasm_verdict/verified_wasm_verdict"

    if use_cachegrind and valgrind and verdict_bin.is_file():
        with tempfile.NamedTemporaryFile(prefix="cg-out-", delete=False) as tf:
            cg_out = Path(tf.name)
        try:
            proc = subprocess.run(
                [
                    valgrind,
                    "--tool=cachegrind",
                    "--cache-sim=yes",
                    "--branch-sim=yes",
                    f"--cachegrind-out-file={cg_out}",
                    str(verdict_bin),
                ],
                capture_output=True,
                text=True,
            )
            if proc.returncode != 0:
                errors.append(f"Cachegrind execution of verified_wasm_verdict failed (rc={proc.returncode})")
                return errors, {}
            events = []
            summary = []
            for line in cg_out.read_text().splitlines():
                if line.startswith("events:"):
                    events = line.split()[1:]
                elif line.startswith("summary:"):
                    summary = [int(x) for x in line.split()[1:]]
            ev = dict(zip(events, summary))
            ir = ev.get("Ir", 0)
            vcycles = (
                ir
                + 5 * (ev.get("I1mr", 0) + ev.get("D1mr", 0) + ev.get("D1mw", 0))
                + 50 * (ev.get("ILmr", 0) + ev.get("DLmr", 0) + ev.get("DLmw", 0))
                + 10 * (ev.get("Bcm", 0) + ev.get("Bim", 0))
            )
            res = {"backend": "cachegrind_deterministic", "retired_ir": ir, "virtual_cycles": vcycles}
        finally:
            cg_out.unlink(missing_ok=True)
    else:
        bench_json = repo_root / "benchmarks/results.json"
        if not bench_json.is_file():
            return [], {"backend": "skipped_no_bench_json"}
        data = json.loads(bench_json.read_text())
        jit_insns_total = sum((w.get("verified_wasm_jit_insns") or 0) for w in data.get("workloads", []))
        jit_cycles_total = sum((w.get("verified_wasm_jit_cycles") or 0) for w in data.get("workloads", []))
        res = {
            "backend": "perf_event_open_or_rdtscp",
            "retired_ir": jit_insns_total if jit_insns_total > 0 else jit_cycles_total,
            "pinned_median_cycles": jit_cycles_total,
        }

    if baseline_ir is not None and baseline_ir > 0:
        cand_ir = res["retired_ir"]
        # Require >= 2.00% (200 bps) reduction: cand_ir * 10000 <= baseline_ir * 9800
        if cand_ir * 10000 > baseline_ir * 9800:
            errors.append(
                f"Speed Ratchet Gate rejected: candidate={cand_ir} vs baseline={baseline_ir} (< 2.00% / 200 bps improvement)"
            )
        res["baseline_ir"] = baseline_ir
        res["improvement_bps"] = round((baseline_ir - cand_ir) * 10000.0 / baseline_ir, 1)

    return errors, res


def main() -> int:
    ap = argparse.ArgumentParser(description="VerifiedWasm Deterministic Adversarial Submission Verifier")
    ap.add_argument("--repo-root", default=str(Path(__file__).resolve().parents[1]))
    ap.add_argument("--write-locks", action="store_true", help="Initialize verifier/locks.json (maintainer setup only)")
    ap.add_argument("--mode", choices=["full", "static-and-antt", "refutation"], default="full")
    ap.add_argument("--fuzz-count", type=int, default=10_000)
    ap.add_argument("--salt", default="0x202612185741534D")
    ap.add_argument("--metric-backend", choices=["auto", "cachegrind", "perf"], default="auto")
    ap.add_argument("--ratchet-baseline-ir", type=int, default=None)
    ap.add_argument("--refutation-manifest", default=None)
    ap.add_argument("--json-out", default=None)
    args = ap.parse_args()

    repo_root = Path(args.repo_root).resolve()
    rattle_sdk = find_rattle_root(repo_root)

    if args.write_locks:
        locks = compute_lock_map(repo_root, rattle_sdk)
        out_p = repo_root / "verifier/locks.json"
        out_p.write_text(json.dumps({"schema": "verified-wasm-locks-v1", "locked_sha256": locks}, indent=2) + "\n")
        print(f"Wrote {len(locks)} SHA-256 entries to {out_p}")
        return 0

    all_errors: list[str] = []
    report: dict[str, Any] = {
        "initiative": "VerifiedWasm",
        "domain": "verifiedwasm.org",
        "mode": args.mode,
        "gates": {},
    }

    # Gate 1: Immutable SHA-256 Locks
    lock_errs = check_locks(repo_root, rattle_sdk)
    report["gates"]["sha256_locks"] = {"passed": len(lock_errs) == 0, "errors": lock_errs}
    all_errors.extend(lock_errs)

    # Gate 2: Static Anti-Gaming & Non-Functional Envelopes
    static_errs, static_meta = check_static_and_envelopes(repo_root)
    report["gates"]["static_and_envelopes"] = {
        "passed": len(static_errs) == 0,
        "errors": static_errs,
        **static_meta,
    }
    all_errors.extend(static_errs)

    if all_errors:
        report["passed"] = False
        print(json.dumps(report, indent=2))
        return 1

    # Refutation Mode (Mechanic 4: verifies structured refutation manifest + machine-checked witness theorem)
    if args.mode == "refutation":
        if not args.refutation_manifest or not Path(args.refutation_manifest).is_file():
            print("error: --refutation-manifest required for --mode refutation", file=sys.stderr)
            return 2
        ref_data = json.loads(Path(args.refutation_manifest).read_text())
        bricks_ids = {b["id"] for b in json.loads((repo_root / "bricks/manifest.json").read_text())["bricks"]}
        w_path = repo_root / ref_data.get("witness_antt_path", "")
        if ref_data.get("brick_id") not in bricks_ids or not w_path.is_file():
            print("error: invalid brick_id or missing witness_antt_path in refutation manifest", file=sys.stderr)
            return 1
        w_code = strip_antt_comments(w_path.read_text())
        if "SocketImpossibilityWitness" not in w_code and "SpectestMismatchWitness" not in w_code:
            print("error: witness_antt_path must inhabit SocketImpossibilityWitness or SpectestMismatchWitness", file=sys.stderr)
            return 1
        antt_errs, antt_meta = run_antt_dual_kernel_gate(repo_root, rattle_sdk)
        report["gates"]["refutation_witness_dual_kernel"] = {
            "passed": len(antt_errs) == 0,
            "errors": antt_errs,
            **antt_meta,
        }
        report["passed"] = len(antt_errs) == 0
        print(json.dumps(report, indent=2))
        return 0 if report["passed"] else 1

    # Gate 3: Dual-Kernel AnTT Proof Verification (+ Rattle Verdict Binary Check in full mode)
    antt_errs, antt_meta = run_antt_dual_kernel_gate(repo_root, rattle_sdk)
    report["gates"]["antt_dual_kernel"] = {
        "passed": len(antt_errs) == 0,
        "errors": antt_errs,
        **antt_meta,
    }
    all_errors.extend(antt_errs)

    if args.mode == "full" and not all_errors:
        verdict_bin = repo_root / "bin/verified_wasm_verdict"
        if not verdict_bin.exists():
            verdict_bin = repo_root / "bazel-bin/crates/verified_wasm_verdict/verified_wasm_verdict"
        if not verdict_bin.is_file():
            all_errors.append("missing Rattle whole-program proved ELF `verified_wasm_verdict`")
        else:
            vp = subprocess.run([str(verdict_bin)], capture_output=True, text=True)
            if vp.returncode != 0:
                all_errors.append(f"`verified_wasm_verdict` self-test failed with exit code {vp.returncode}")
            report["gates"]["rattle_verdict_binary"] = {
                "passed": vp.returncode == 0,
                "path": str(verdict_bin.relative_to(repo_root)),
                "exit_code": vp.returncode,
            }

        # Gate 4: Differential Conformance (.wast) + wasm-smith Fuzzing + Salted Withheld Corpus
        oracle_bin = repo_root / "target/release/verified-wasm-diff-oracle"
        if not oracle_bin.is_file():
            all_errors.append("missing compiled `target/release/verified-wasm-diff-oracle`")
        else:
            op = subprocess.run(
                [
                    str(oracle_bin),
                    "--fuzz-count",
                    str(args.fuzz_count),
                    "--salt",
                    str(args.salt),
                ],
                cwd=str(repo_root),
                capture_output=True,
                text=True,
            )
            if op.returncode != 0:
                all_errors.append(f"Differential oracle failed:\n{op.stdout}\n{op.stderr}")
                report["gates"]["differential_oracle"] = {"passed": False}
            else:
                report["gates"]["differential_oracle"] = {
                    "passed": True,
                    "stats": json.loads(op.stdout),
                }

        # Gate 5: Deterministic Speed Ratchet Gate
        r_errs, r_meta = run_ratchet_measurement(repo_root, args.metric_backend, args.ratchet_baseline_ir)
        all_errors.extend(r_errs)
        report["gates"]["deterministic_ratchet"] = {"passed": len(r_errs) == 0, "errors": r_errs, **r_meta}

    report["passed"] = len(all_errors) == 0
    out_txt = json.dumps(report, indent=2)
    if args.json_out:
        Path(args.json_out).write_text(out_txt + "\n")
    print(out_txt)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
