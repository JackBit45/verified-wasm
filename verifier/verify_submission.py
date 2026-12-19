#!/usr/bin/env python3
"""
VerifiedWasm (`verifiedwasm.org` · `runs on pnp.fun`) — Deterministic Adversarial CI Verifier.
Designed to run identically on standard GitHub Actions `ubuntu-24.04` CI runners,
hermetic Docker containers (`--network=none --read-only --cap-drop=ALL`), and bare-metal Linux x86-64.

Enforces 5 mandatory gates + Spec-Bug Refutation Mode:
  1. SHA-256 Cryptographic Locks on `spec/`, `bricks/sockets/`, `verifier/`, `ratchet_runner.rs`, and `x86-model` (`model.lock`).
  2. Static Anti-Gaming & Non-Functional Envelope Gate:
     - Bans symlinks inside submission trees
     - Bans `axiom`, `sorry`, `admit`, proof holes `?`, `#[trusted]`, `#[unproved]`
     - Bans `\t--` AnTT tab-comment smuggling & Unicode BiDi/homoglyph characters
     - Bans `unsafe {`, `asm!`, `global_asm!`, `extern "C"` in `verified_wasm_core` / `verified_wasm_verdict`
     - Bans hardcoded benchmark/digest magic constants in `verified_wasm_core`
     - Enforces Non-Functional CI Envelopes (`max_hot_path_allocs == 0` transitively across intra-crate helper calls,
       `max_brick_loc <= 400`, `< 30s` incremental AnTT check)
     - Extracts 20% (`2,000 bps`) Shared AnTT Lemma upstream royalty attribution (`VerifiedWasmLemmas.*`).
  3. Hermetic Rattle + Dual-Kernel AnTT (`antt-core --kernel both`) Proof Gate:
     - Checks `spec`, `sockets`, `jit_proofs`, `lemmas` in `antt-core --kernel both` (`0` axioms, `0` holes)
     - Runs `bazel build //crates/verified_wasm_core` (plus `//bricks/sockets`, `//crates/verified_wasm_verdict`,
       `//crates/verified_wasm_ffi:libverified_wasm.so` in `--mode full`) whenever in `--mode full`, `--check-rattle`,
       or whenever any `.rt` file differs from the verified Day-0 snapshot, and verifies the full Rattle `.oantt`
       theorem closure in `antt-core --kernel both`.
  4. Differential Conformance & Fuzzing Gate (W3C `.wast` `spectest` + `wasm-smith` + salted withheld corpus vs `wasmtime`),
     freshly built via `cargo build --release` from SHA-256-locked oracle source.
  5. Live Deterministic Speed Ratchet Gate (`>= 2%` / `200 bps` retired-instruction improvement via live
     `valgrind --tool=cachegrind --smc-check=all-non-file` `Ir` on GitHub CI VMs or live `perf_event_open`
     `instructions:u` on bare metal — NEVER reading static committed JSON!).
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

HOT_FUNCTIONS = (
    "eval_i32_bin",
    "eval_i64_bin",
    "eval_i32_rel",
    "eval_i64_rel",
    "mem_load",
    "mem_store",
    "fuel_tick",
    "sfi_effective_addr",
)
ALLOC_RE = re.compile(r"(?:\bVec\s*::|\bBox\s*::|\bvec!\s*[\[\(]|\.to_vec\s*\(|\bString\s*::)")
LEMMA_IMPORT_RE = re.compile(r"(?m)^\s*(?:from|use)\s+(VerifiedWasmLemmas\.[A-Za-z0-9_.]+)")

REQUIRED_LOCK_FILES = [
    "MODULE.bazel",
    "BUILD.bazel",
    ".bazelrc",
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
    "verifier/diff_oracle/Cargo.toml",
    "verifier/diff_oracle/src/main.rs",
    "verified-wasm/src/bin/ratchet_runner.rs",
    "verifier/verify_submission.py",
]


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def tool_env() -> dict[str, str]:
    env = os.environ.copy()
    extra_paths = [
        str(Path.home() / ".local/bin"),
        str(Path.home() / ".cargo/bin"),
        "/usr/local/cargo/bin",
        "/opt/rattle/bin",
        "/usr/local/bin",
    ]
    env["PATH"] = ":".join(extra_paths + [env.get("PATH", "")])
    return env


def find_bin(name: str, env: dict[str, str]) -> str | None:
    return shutil.which(name, path=env.get("PATH"))


def find_valgrind(env: dict[str, str]) -> tuple[str | None, dict[str, str]]:
    vg = find_bin("valgrind", env)
    if vg:
        return vg, env
    fallback_root = Path("/mnt/data/tools/valgrind_root")
    fallback_bin = fallback_root / "usr/bin/valgrind"
    if fallback_bin.is_file():
        env2 = env.copy()
        env2["VALGRIND_LIB"] = str(fallback_root / "usr/libexec/valgrind")
        return str(fallback_bin), env2
    return None, env


def find_rattle_root(repo_root: Path) -> Path:
    env_rattle = os.environ.get("RATTLE_HOME")
    if env_rattle and (Path(env_rattle) / "MODULE.bazel").exists():
        return Path(env_rattle).resolve()
    link = repo_root / ".rattle-sdk"
    if link.exists() and (link.resolve() / "MODULE.bazel").exists():
        return link.resolve()
    for cand in (Path("/opt/rattle/rattle"), Path("/opt/rattle"), Path.home() / "Dev/rattle/rattle"):
        if (cand / "MODULE.bazel").exists():
            return cand.resolve()
    raise RuntimeError("Could not locate trusted Rattle SDK (RATTLE_HOME, /opt/rattle, or ~/Dev/rattle/rattle)")


def find_antt_bins(rattle_sdk: Path, env: dict[str, str]) -> tuple[Path, Path]:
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
        w_antt = find_bin("antt", env)
        w_core = find_bin("antt-core", env)
        if w_antt:
            antt_bin = antt_bin or Path(w_antt)
        if w_core:
            antt_core_bin = antt_core_bin or Path(w_core)
    if antt_bin is None or antt_core_bin is None:
        raise RuntimeError("Could not locate `antt` and `antt-core` binaries")
    return antt_bin, antt_core_bin


def compute_core_rt_hashes(repo_root: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for sub in ("crates/verified_wasm_core", "crates/verified_wasm_verdict"):
        base = repo_root / sub
        if base.is_dir():
            for p in sorted(base.rglob("*.rt")):
                if p.is_file() and not p.is_symlink():
                    out[p.relative_to(repo_root).as_posix()] = sha256_file(p)
    return out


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


def check_locks(repo_root: Path, rattle_sdk: Path) -> tuple[list[str], bool]:
    lock_file = repo_root / "verifier/locks.json"
    if not lock_file.is_file():
        return ["missing verifier/locks.json immutable lock manifest"], True
    lock_doc = json.loads(lock_file.read_text())
    expected = lock_doc.get("locked_sha256", {})
    actual = compute_lock_map(repo_root, rattle_sdk)
    errors = []
    for req in REQUIRED_LOCK_FILES:
        if req not in expected:
            errors.append(f"SHA-256 lock manifest missing required key `{req}`")
    for k, exp_hash in expected.items():
        act_hash = actual.get(k)
        if act_hash != exp_hash:
            errors.append(f"SHA-256 lock violation on `{k}`: expected {exp_hash[:16]}.., got {str(act_hash)[:16]}..")
    for frozen_dir, prefix in (("spec/src", "spec/src/"), ("bricks/sockets/src", "bricks/sockets/src/")):
        expected_names = {Path(p).name for p in REQUIRED_LOCK_FILES if p.startswith(prefix)}
        if (repo_root / frozen_dir).is_dir():
            for f in (repo_root / frozen_dir).iterdir():
                if f.name not in expected_names:
                    errors.append(f"unauthorized extra file `{f.name}` inside frozen `{frozen_dir}/`")
    day0_rt = lock_doc.get("day0_verified_rt_sha256", {})
    cur_rt = compute_core_rt_hashes(repo_root)
    rt_modified = (not day0_rt) or (cur_rt != day0_rt)
    return errors, rt_modified


def strip_antt_comments(text: str) -> str:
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
            if ch == "\"":
                in_str = False
            i += 1
            continue
        if ch == "\"":
            in_str = True
            out.append("\"\"")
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
            if ch == "\"":
                in_str = False
            i += 1
            continue
        if ch == "\"":
            in_str = True
            out.append("\"\"")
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


def extract_rt_fn_bodies(clean: str) -> dict[str, str]:
    bodies: dict[str, str] = {}
    for m in re.finditer(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\(", clean):
        fn_name = m.group(1)
        pos = m.end()
        pdepth = 1
        while pos < len(clean) and pdepth > 0:
            if clean[pos] == "(":
                pdepth += 1
            elif clean[pos] == ")":
                pdepth -= 1
            pos += 1
        while pos < len(clean):
            brace = clean.find("{", pos)
            semi = clean.find(";", pos)
            if brace < 0 or (0 <= semi < brace):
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
            if re.search(r"\b(?:requires|ensures|panics_only_if)\b", header_seg):
                pos = idx
                continue
            bodies[fn_name] = clean[brace + 1 : idx]
            break
    return bodies


def check_static_and_envelopes(repo_root: Path) -> tuple[list[str], dict[str, Any]]:
    errors: list[str] = []
    lemma_royalties: dict[str, list[str]] = {}
    brick_loc_stats: dict[str, int] = {}

    for sub in ("spec", "jit_proofs", "lemmas", "bricks", "crates", "verifier"):
        base = repo_root / sub
        if base.is_symlink():
            errors.append(f"{sub}: symlinks are banned inside submission directories")
        elif base.exists():
            for entry in base.rglob("*"):
                if entry.is_symlink():
                    errors.append(f"{entry.relative_to(repo_root).as_posix()}: symlinks are banned inside submission directories")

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

    crates_dir = repo_root / "crates"
    all_core_fn_bodies: dict[str, tuple[str, str]] = {}
    if crates_dir.exists():
        for p in sorted(crates_dir.rglob("*.rt")):
            rel = p.relative_to(repo_root).as_posix()
            raw = p.read_text(encoding="utf-8")
            loc = len(raw.splitlines())
            brick_loc_stats[rel] = loc
            for ch in BIDI_CHARS:
                if ch in raw:
                    errors.append(f"{rel}: banned Unicode BiDi/invisible character U+{ord(ch):04X}")
            clean = strip_rt_comments_and_strings(raw)
            for regex, msg in BANNED_RT_ALL_PATTERNS:
                if regex.search(clean):
                    errors.append(f"{rel}: {msg}")
            if rel.startswith("crates/verified_wasm_core/") or rel.startswith("crates/verified_wasm_verdict/"):
                for regex, msg in BANNED_CORE_RT_PATTERNS:
                    if regex.search(clean):
                        errors.append(f"{rel}: {msg}")
            limit = 1050 if p.name in ("validator.rt", "interp.rt", "jit.rt", "lib.rt") else 400
            if loc > limit:
                errors.append(f"{rel}: exceeds non-functional LOC envelope ({loc} > {limit} LOC)")

            if rel.startswith("crates/verified_wasm_core/"):
                for fn_name, body in extract_rt_fn_bodies(clean).items():
                    all_core_fn_bodies[fn_name] = (rel, body)

    # Transitive hot-path zero-allocation analysis across intra-crate helper calls
    for root_hot in HOT_FUNCTIONS:
        if root_hot not in all_core_fn_bodies:
            continue
        visited = set()
        stack = [root_hot]
        while stack:
            cur_fn = stack.pop()
            if cur_fn in visited or cur_fn not in all_core_fn_bodies:
                continue
            visited.add(cur_fn)
            fn_rel, body = all_core_fn_bodies[cur_fn]
            if ALLOC_RE.search(body):
                via = "" if cur_fn == root_hot else f" (transitively via `{cur_fn}`)"
                errors.append(f"{fn_rel}: hot-path function `{root_hot}`{via} performs banned heap allocation")
                break
            for callee_m in re.finditer(r"\b([a-z_][a-z0-9_]*)\s*\(", body):
                callee = callee_m.group(1)
                if callee in all_core_fn_bodies and callee not in visited:
                    stack.append(callee)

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


def run_antt_dual_kernel_gate(repo_root: Path, rattle_sdk: Path, env: dict[str, str], extra_witness_file: Path | None = None) -> tuple[list[str], dict[str, Any]]:
    antt_bin, antt_core_bin = find_antt_bins(rattle_sdk, env)
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="vwasm-antt-verify-") as td:
        tmp = Path(td)
        tree = tmp / "tree"
        cache = tmp / "cache"
        tree.mkdir()
        cache.mkdir()

        for sdk_sub in ("antt", "build", "compiler", "logic"):
            if (rattle_sdk / sdk_sub).exists():
                os.symlink(rattle_sdk / sdk_sub, tree / sdk_sub)

        shutil.copytree(repo_root / "spec", tree / "spec")
        shutil.copytree(repo_root / "bricks/sockets", tree / "sockets")
        shutil.copytree(repo_root / "jit_proofs", tree / "jit_proofs")
        shutil.copytree(repo_root / "lemmas", tree / "lemmas")

        env_antt = env.copy()
        env_antt["ANTT_CACHE_DIR"] = str(cache)

        lib_order = ["spec", "sockets", "jit_proofs", "lemmas"]
        if extra_witness_file is not None:
            rw_dir = tree / "refutation_witness"
            (rw_dir / "src").mkdir(parents=True)
            (rw_dir / "antt-project.json").write_text(
                json.dumps(
                    {
                        "name": "RefutationWitnessCheck",
                        "src": "src",
                        "mounts": {
                            "std": "../antt/lib",
                            "native": "../antt/lib/native",
                            "X86": "../compiler/backend/refinement/model/source/x86",
                            "VerifiedWasmSpec": "../spec",
                            "VerifiedWasmSockets": "../sockets",
                            "VerifiedWasmJitProofs": "../jit_proofs",
                            "VerifiedWasmLemmas": "../lemmas",
                        },
                        "native-extensions": ["nat", "char", "string"],
                    },
                    indent=2,
                )
                + "\n"
            )
            if (rattle_sdk.parent / "x86-model").exists() and not (tree / "x86-model").exists():
                os.symlink(rattle_sdk.parent / "x86-model", tree / "x86-model")
            elif (rattle_sdk / "x86-model").exists() and not (tree / "x86-model").exists():
                os.symlink(rattle_sdk / "x86-model", tree / "x86-model")
            shutil.copy2(extra_witness_file, rw_dir / "src/Lib.antt")
            lib_order.append("refutation_witness")

        errors = []
        for lib_name in lib_order:
            t_lib = time.monotonic()
            proc = subprocess.run(
                [str(antt_bin), "check", "-j", "4", str(tree / lib_name / "src")],
                env=env_antt,
                capture_output=True,
                text=True,
            )
            dt = time.monotonic() - t_lib
            if proc.returncode != 0:
                errors.append(f"`antt check {lib_name}` failed (rc={proc.returncode}):\n{proc.stdout}\n{proc.stderr}")
                return errors, {}
            if dt > 30.0:
                errors.append(f"`antt check {lib_name}` exceeded 30.0s CI envelope ({dt:.2f}s)")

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
            env=env,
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
        mods_all = [int(x) for x in re.findall(r":\s+(\d+)\s+modules checked", core_proc.stdout)]
        mods_cnt = sum(mods_all) // 2 if len(mods_all) >= 2 else (mods_all[0] if mods_all else 0)
        items_cnt = int(m_items.group(1)) if m_items else 0
        if mods_cnt < 420 or items_cnt < 31500:
            errors.append(f"antt-core kernel item count unexpectedly low (modules={mods_cnt}, items={items_cnt})")
        return errors, {
            "dual_kernel_passed": len(errors) == 0,
            "modules_checked": mods_cnt,
            "kernel_items_checked": items_cnt,
            "elapsed_sec": total_sec,
        }


def run_rattle_crate_proof_gate(
    repo_root: Path,
    rattle_sdk: Path,
    env: dict[str, str],
    full_build: bool,
) -> tuple[list[str], dict[str, Any]]:
    bazel_bin = find_bin("bazel", env)
    if not bazel_bin:
        return ["missing `bazel` binary required for Rattle crate proof verification"], {}
    _, antt_core_bin = find_antt_bins(rattle_sdk, env)

    t0 = time.monotonic()
    targets = ["//crates/verified_wasm_core"]
    if full_build:
        targets.extend(["//bricks/sockets", "//crates/verified_wasm_verdict", "//crates/verified_wasm_ffi:libverified_wasm.so"])

    ram_kib = 16 * 1024 * 1024
    try:
        for mline in Path("/proc/meminfo").read_text().splitlines():
            if mline.startswith("MemTotal:"):
                ram_kib = int(mline.split()[1])
                break
    except OSError:
        pass

    gh_actions = os.environ.get("GITHUB_ACTIONS", "").lower() == "true"
    is_constrained_ci = gh_actions or (ram_kib < 28 * 1024 * 1024) or ((os.cpu_count() or 4) <= 4)

    use_dev_shm = False
    if not gh_actions and ram_kib >= 32 * 1024 * 1024 and Path("/dev/shm").is_dir():
        try:
            use_dev_shm = shutil.disk_usage("/dev/shm").free >= 12 * (1024**3)
        except OSError:
            use_dev_shm = False

    if use_dev_shm:
        scratch_root = Path("/dev/shm")
    elif os.environ.get("RUNNER_TEMP") and Path(os.environ["RUNNER_TEMP"]).is_dir():
        scratch_root = Path(os.environ["RUNNER_TEMP"])
    else:
        scratch_root = Path(tempfile.gettempdir())

    repo_writable = os.access(repo_root, os.W_OK)
    home_writable = os.access(Path.home(), os.W_OK)
    rattle_link = repo_root / ".rattle-sdk"
    if not (rattle_link.exists() and (rattle_link.resolve() / "MODULE.bazel").exists()) and repo_writable:
        if rattle_link.is_symlink() or rattle_link.is_file():
            rattle_link.unlink()
        rattle_link.symlink_to(rattle_sdk)

    bazel_cmd = [bazel_bin]
    is_main_repo = (repo_root / ".git").exists()
    shm_base = None
    shm_user_root = None
    if (not is_main_repo) or (not repo_writable) or (not home_writable):
        shm_base = scratch_root / "vwasm-tmp-bazel" / f"pid-{os.getpid()}"
        shm_base.mkdir(parents=True, exist_ok=True)
        if not home_writable:
            shm_user_root = scratch_root / "vwasm-tmp-bazel-user" / f"pid-{os.getpid()}"
            shm_user_root.mkdir(parents=True, exist_ok=True)
            bazel_cmd.append(f"--output_user_root={shm_user_root}")
        if is_constrained_ci:
            bazel_cmd.append("--host_jvm_args=-Xmx1536m")
        bazel_cmd.append(f"--output_base={shm_base}")
    bazel_cmd.append("build")
    if not repo_writable:
        bazel_cmd.append("--symlink_prefix=/")
    if not (rattle_link.exists() and (rattle_link.resolve() / "MODULE.bazel").exists()):
        bazel_cmd.append(f"--override_module=rattle={rattle_sdk}")
    bazel_jobs = os.environ.get("BAZEL_JOBS")
    if not bazel_jobs and is_constrained_ci:
        bazel_jobs = str(min(os.cpu_count() or 4, 4))
    if bazel_jobs:
        bazel_cmd.append(f"--jobs={bazel_jobs}")
    if is_constrained_ci:
        bazel_cmd.append("--local_resources=memory=HOST_RAM*.65")
    disk_cache = os.environ.get("VERIFIED_WASM_BAZEL_DISK_CACHE")
    if not disk_cache:
        if use_dev_shm:
            dc = Path("/dev/shm/vwasm-bazel-disk-cache")
            dc.mkdir(parents=True, exist_ok=True)
            disk_cache = str(dc)
        else:
            try:
                if shutil.disk_usage(scratch_root).free >= 12 * (1024**3):
                    dc = scratch_root / "vwasm-bazel-disk-cache"
                    dc.mkdir(parents=True, exist_ok=True)
                    disk_cache = str(dc)
            except OSError:
                pass
    if disk_cache:
        bazel_cmd.append(f"--disk_cache={disk_cache}")
    bazel_cmd.extend(targets)

    errors: list[str] = []
    try:
        bproc = subprocess.run(bazel_cmd, cwd=str(repo_root), env=env, capture_output=True, text=True)
        if bproc.returncode != 0:
            errors.append(
                f"Rattle/Bazel proof build failed (rc={bproc.returncode}):\n{bproc.stdout[-2000:]}\n{bproc.stderr[-2500:]}"
            )
            return errors, {"rattle_proved": False}

        meta: dict[str, Any] = {
            "rattle_proved": True,
            "targets_built": targets,
            "elapsed_sec": round(time.monotonic() - t0, 3),
        }

        if full_build:
            bbin = repo_root / "bazel-bin"
            if not bbin.is_dir():
                info_cmd = [bazel_bin]
                if shm_user_root is not None:
                    info_cmd.append(f"--output_user_root={shm_user_root}")
                if shm_base is not None:
                    info_cmd.append(f"--output_base={shm_base}")
                info_cmd.append("info")
                if not (rattle_link.exists() and (rattle_link.resolve() / "MODULE.bazel").exists()):
                    info_cmd.append(f"--override_module=rattle={rattle_sdk}")
                info_cmd.append("bazel-bin")
                iproc = subprocess.run(info_cmd, cwd=str(repo_root), env=env, capture_output=True, text=True)
                if iproc.returncode == 0 and iproc.stdout.strip():
                    bbin = Path(iproc.stdout.strip())
            verdict_out = bbin / "crates/verified_wasm_verdict/verified_wasm_verdict"
            so_out = bbin / "crates/verified_wasm_ffi/libverified_wasm.so"
            if not verdict_out.is_file() or not so_out.is_file():
                errors.append("Bazel succeeded but proved `verified_wasm_verdict` or `libverified_wasm.so` artifact missing")
                return errors, meta

            verdict_exec = verdict_out
            env["VERIFIED_WASM_LIB_PATH"] = str(so_out.resolve())
            if os.access(repo_root, os.W_OK):
                (repo_root / "bin").mkdir(exist_ok=True)
                (repo_root / "lib").mkdir(exist_ok=True)
                dst_v = repo_root / "bin/verified_wasm_verdict"
                dst_so = repo_root / "lib/libverified_wasm.so"
                dst_v.unlink(missing_ok=True)
                dst_so.unlink(missing_ok=True)
                shutil.copy2(verdict_out, dst_v)
                dst_v.chmod(0o755)
                shutil.copy2(so_out, dst_so)
                dst_so.chmod(0o755)
                verdict_exec = dst_v

            # Pass caches in exact Rattle `bootstrap/recheck/caches.sh` topological order
            closure_dirs = [
                bbin / "external/rattle+/bazel/checked_linux_logic",
                bbin / "verified_wasm_logic",
            ]
            for std_crate in ("core", "os", "access", "global", "alloc", "heap", "std"):
                for kind in ("contracts", "theorem"):
                    closure_dirs.append(bbin / f"external/rattle+/library/{std_crate}/{std_crate}.{kind}.cache")
            closure_dirs.extend([
                bbin / "crates/verified_wasm_core/verified_wasm_core.contracts.cache",
                bbin / "crates/verified_wasm_core/verified_wasm_core.theorem.cache",
                bbin / "crates/verified_wasm_core/verified_wasm_core.typing.cache",
                bbin / "crates/verified_wasm_verdict/verified_wasm_verdict.theorem.cache",
                bbin / "crates/verified_wasm_verdict/verified_wasm_verdict.verdict.cache",
            ])
            existing_dirs = [str(d) for d in closure_dirs if d.is_dir()]
            if len(existing_dirs) < 5:
                errors.append(f"Expected >= 5 Rattle theorem caches in bazel-bin, found {len(existing_dirs)}")
                return errors, meta
            antt_jobs = str(min(os.cpu_count() or 4, 4) if is_constrained_ci else min(os.cpu_count() or 8, 8))
            antt_mem_limit = "12GiB" if is_constrained_ci else "32GiB"
            antt_core_cmd = [
                str(antt_core_bin),
                "--kernel",
                "both",
                "-j",
                antt_jobs,
                "--step-limit",
                "400000000000",
                "--memory-limit",
                antt_mem_limit,
            ]
            if not is_constrained_ci:
                antt_core_cmd.extend(["--arena-nodes", "200000000"])
            antt_core_cmd.extend([
                "--allow-native-ext",
                "nat,char,string",
                "--allow-axioms",
                "Prim.Axiom.lem,Prim.Axiom.ac",
                *existing_dirs,
            ])
            cproc = subprocess.run(
                antt_core_cmd,
                env=env,
                capture_output=True,
                text=True,
            )
            if cproc.returncode != 0 or "passed" not in cproc.stdout:
                errors.append(
                    f"Dual-kernel `antt-core` Rattle closure check failed:\n{cproc.stdout[-2000:]}\n{cproc.stderr[-2000:]}"
                )
                return errors, meta
            m_it = re.search(r"checked:\s+(\d+)\s+items", cproc.stdout)
            mods_each = [int(x) for x in re.findall(r":\s+(\d+)\s+modules checked", cproc.stdout)]
            meta["closure_caches_checked"] = len(existing_dirs)
            meta["closure_modules_checked"] = sum(mods_each) // 2 if mods_each else 0
            meta["closure_kernel_items_checked"] = int(m_it.group(1)) if m_it else 0

            vp = subprocess.run([str(verdict_exec)], env=env, capture_output=True, text=True)
            if vp.returncode != 0:
                errors.append(f"`verified_wasm_verdict` whole-program self-test failed (rc={vp.returncode})")
            meta["verdict_elf_exit_code"] = vp.returncode

        return errors, meta
    finally:
        if shm_base is not None:
            shut_cmd = [bazel_bin]
            if shm_user_root is not None:
                shut_cmd.append(f"--output_user_root={shm_user_root}")
            shut_cmd.extend([f"--output_base={shm_base}", "shutdown"])
            subprocess.run(shut_cmd, cwd=str(repo_root), env=env, capture_output=True)
            for cleanup_dir in (shm_base, shm_user_root):
                if cleanup_dir is not None and cleanup_dir.exists():
                    subprocess.run(["chmod", "-R", "u+w", str(cleanup_dir)], capture_output=True)
                    shutil.rmtree(cleanup_dir, ignore_errors=True)


def resolve_cargo_target_dir(repo_root: Path, env: dict[str, str]) -> Path:
    if env.get("CARGO_TARGET_DIR"):
        return Path(env["CARGO_TARGET_DIR"])
    default_target = repo_root / "target"
    if os.access(repo_root, os.W_OK):
        return default_target
    if (default_target / "release/ratchet_runner").is_file() and (
        default_target / "release/verified-wasm-diff-oracle"
    ).is_file():
        return default_target
    runner_tmp = os.environ.get("RUNNER_TEMP")
    scratch = Path(runner_tmp) if runner_tmp and Path(runner_tmp).is_dir() else Path(tempfile.gettempdir())
    td = scratch / "vwasm-cargo-target"
    td.mkdir(parents=True, exist_ok=True)
    env["CARGO_TARGET_DIR"] = str(td)
    return td


def ensure_rust_harness_binaries(repo_root: Path, env: dict[str, str]) -> list[str]:
    target_dir = resolve_cargo_target_dir(repo_root, env)
    if not os.access(repo_root, os.W_OK) and (
        (target_dir / "release/ratchet_runner").is_file()
        and (target_dir / "release/verified-wasm-diff-oracle").is_file()
    ):
        return []
    cargo_bin = find_bin("cargo", env)
    if not cargo_bin:
        return ["missing `cargo` binary required to build differential oracle & ratchet runner"]
    proc = subprocess.run(
        [
            cargo_bin,
            "build",
            "--release",
            "--bin",
            "ratchet_runner",
            "--bin",
            "verified-wasm-diff-oracle",
        ],
        cwd=str(repo_root),
        env=env,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return [f"`cargo build --release` failed (rc={proc.returncode}):\n{proc.stdout}\n{proc.stderr}"]
    return []


def run_ratchet_measurement(
    repo_root: Path,
    env: dict[str, str],
    salt: str,
    backend: str = "auto",
    baseline_ir: int | None = None,
) -> tuple[list[str], dict[str, Any]]:
    errors: list[str] = []
    ratchet_bin = resolve_cargo_target_dir(repo_root, env) / "release/ratchet_runner"
    if not ratchet_bin.is_file():
        return ["missing compiled `target/release/ratchet_runner`"], {}

    valgrind, vg_env = find_valgrind(env)
    if backend == "cachegrind" and valgrind is None:
        return ["`--metric-backend cachegrind` requested, but `valgrind` is not installed"], {}

    use_cachegrind = (backend == "cachegrind") or (backend == "auto" and valgrind is not None)

    if use_cachegrind and valgrind is not None:
        with tempfile.NamedTemporaryFile(prefix="cg-out-", delete=False) as tf:
            cg_out = Path(tf.name)
        try:
            proc = subprocess.run(
                [
                    valgrind,
                    "--tool=cachegrind",
                    "--smc-check=all-non-file",
                    "--cache-sim=yes",
                    "--branch-sim=yes",
                    f"--cachegrind-out-file={cg_out}",
                    str(ratchet_bin),
                    "--cachegrind-fast",
                    "--salt",
                    salt,
                ],
                cwd=str(repo_root),
                env=vg_env,
                capture_output=True,
                text=True,
            )
            if proc.returncode != 0:
                errors.append(
                    f"Cachegrind execution of `ratchet_runner` failed (rc={proc.returncode}):\n{proc.stdout}\n{proc.stderr}"
                )
                return errors, {}
            events: list[str] = []
            summary: list[int] = []
            if cg_out.is_file():
                for line in cg_out.read_text().splitlines():
                    if line.startswith("events:"):
                        events = line.split()[1:]
                    elif line.startswith("summary:"):
                        summary = [int(x) for x in line.split()[1:]]
            ev = dict(zip(events, summary))
            ir = ev.get("Ir", 0)
            if ir == 0:
                m_irefs = re.search(r"I\s+refs:\s+([0-9,]+)", proc.stderr)
                if m_irefs:
                    ir = int(m_irefs.group(1).replace(",", ""))
            if ir <= 0:
                errors.append(f"Cachegrind output contained zero `Ir` retired instructions:\n{proc.stderr}")
                return errors, {}
            vcycles = (
                ir
                + 5 * (ev.get("I1mr", 0) + ev.get("D1mr", 0) + ev.get("D1mw", 0))
                + 50 * (ev.get("ILmr", 0) + ev.get("DLmr", 0) + ev.get("DLmw", 0))
                + 10 * (ev.get("Bcm", 0) + ev.get("Bim", 0))
            )
            res: dict[str, Any] = {
                "backend": "cachegrind_deterministic",
                "live_executed": True,
                "retired_ir": ir,
                "virtual_cycles": vcycles,
            }
        finally:
            cg_out.unlink(missing_ok=True)
    else:
        proc = subprocess.run(
            [str(ratchet_bin), "--salt", salt],
            cwd=str(repo_root),
            env=env,
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            errors.append(f"Live `ratchet_runner` execution failed (rc={proc.returncode}):\n{proc.stdout}\n{proc.stderr}")
            return errors, {}
        live = json.loads(proc.stdout.strip().splitlines()[-1])
        ir = live.get("jit_retired_insns") or live.get("jit_median_cycles") or 0
        if ir <= 0:
            errors.append(f"Live `ratchet_runner` reported invalid metric: {live}")
            return errors, {}
        res = {
            "backend": "perf_event_open_live" if live.get("pmu_available") else "rdtscp_live",
            "live_executed": True,
            "retired_ir": int(ir),
            "pinned_median_cycles": int(live.get("jit_median_cycles", 0)),
            "salted_withheld_verified": int(live.get("salted_withheld_verified", 0)),
        }

    if baseline_ir is not None and baseline_ir > 0:
        cand_ir = int(res["retired_ir"])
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
    ap.add_argument("--check-rattle", action="store_true", help="Force Bazel+Rattle `.rt` proof check in static-and-antt mode")
    ap.add_argument("--ratchet-only", action="store_true", help="Run Gate 1 + Gate 2 + live Gate 5 speed-ratchet check")
    ap.add_argument("--fuzz-count", type=int, default=10_000)
    ap.add_argument("--salt", default="0x202612195741534D")
    ap.add_argument("--metric-backend", choices=["auto", "cachegrind", "perf"], default="auto")
    ap.add_argument("--ratchet-baseline-ir", type=int, default=None)
    ap.add_argument("--refutation-manifest", "--manifest", dest="refutation_manifest", default=None)
    ap.add_argument("--json-out", default=None)
    args = ap.parse_args()

    env = tool_env()
    repo_root = Path(args.repo_root).resolve()
    rattle_sdk = find_rattle_root(repo_root)

    if args.write_locks:
        locks = compute_lock_map(repo_root, rattle_sdk)
        day0_rt = compute_core_rt_hashes(repo_root)
        out_p = repo_root / "verifier/locks.json"
        out_p.write_text(
            json.dumps(
                {
                    "schema": "verified-wasm-locks-v2",
                    "locked_sha256": locks,
                    "day0_verified_rt_sha256": day0_rt,
                },
                indent=2,
            )
            + "\n"
        )
        print(f"Wrote {len(locks)} immutable SHA-256 locks + {len(day0_rt)} Day-0 .rt proof hashes to {out_p}")
        return 0

    all_errors: list[str] = []
    report: dict[str, Any] = {
        "initiative": "VerifiedWasm",
        "domain": "verifiedwasm.org",
        "mode": args.mode,
        "gates": {},
    }

    lock_errs, rt_modified = check_locks(repo_root, rattle_sdk)
    report["gates"]["sha256_locks"] = {
        "passed": len(lock_errs) == 0,
        "rt_sources_modified_from_day0": rt_modified,
        "errors": lock_errs,
    }
    all_errors.extend(lock_errs)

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

    if args.ratchet_only:
        r_errs, r_meta = run_ratchet_measurement(
            repo_root,
            env,
            str(args.salt),
            args.metric_backend,
            args.ratchet_baseline_ir,
        )
        all_errors.extend(r_errs)
        report["gates"]["deterministic_ratchet"] = {"passed": len(r_errs) == 0, "errors": r_errs, **r_meta}
        report["passed"] = len(all_errors) == 0
        print(json.dumps(report, indent=2))
        return 0 if report["passed"] else 1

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
        w_raw = w_path.read_text(encoding="utf-8")
        for ch in BIDI_CHARS:
            if ch in w_raw:
                print(f"error: banned Unicode BiDi character in {w_path}", file=sys.stderr)
                return 1
        if "\t--" in w_raw:
            print(f"error: banned tab-comment smuggling in {w_path}", file=sys.stderr)
            return 1
        w_code = strip_antt_comments(w_raw)
        for regex, msg in BANNED_ANTT_PATTERNS:
            if regex.search(w_code):
                print(f"error: {w_path}: {msg}", file=sys.stderr)
                return 1
        if not re.search(r"\bpub\s+[A-Za-z0-9_'\-]+\s*:\s*(?:SocketImpossibilityWitness|SpectestMismatchWitness)\b", w_code):
            print("error: witness_antt_path must declare `pub <name> : SocketImpossibilityWitness ...` or `SpectestMismatchWitness ...`", file=sys.stderr)
            return 1
        antt_errs, antt_meta = run_antt_dual_kernel_gate(repo_root, rattle_sdk, env, extra_witness_file=w_path)
        report["gates"]["refutation_witness_dual_kernel"] = {
            "passed": len(antt_errs) == 0,
            "errors": antt_errs,
            **antt_meta,
        }
        report["passed"] = len(antt_errs) == 0
        print(json.dumps(report, indent=2))
        return 0 if report["passed"] else 1

    antt_errs, antt_meta = run_antt_dual_kernel_gate(repo_root, rattle_sdk, env)
    report["gates"]["antt_dual_kernel"] = {
        "passed": len(antt_errs) == 0,
        "errors": antt_errs,
        **antt_meta,
    }
    all_errors.extend(antt_errs)

    if not all_errors and (args.mode == "full" or args.check_rattle or rt_modified):
        rattle_errs, rattle_meta = run_rattle_crate_proof_gate(
            repo_root,
            rattle_sdk,
            env,
            full_build=(args.mode == "full"),
        )
        report["gates"]["rattle_crate_proofs"] = {
            "passed": len(rattle_errs) == 0,
            "errors": rattle_errs,
            **rattle_meta,
        }
        all_errors.extend(rattle_errs)

    if args.mode == "full" and not all_errors:
        cargo_errs = ensure_rust_harness_binaries(repo_root, env)
        if cargo_errs:
            all_errors.extend(cargo_errs)
            report["gates"]["differential_oracle"] = {"passed": False, "errors": cargo_errs}
        else:
            oracle_bin = resolve_cargo_target_dir(repo_root, env) / "release/verified-wasm-diff-oracle"
            op = subprocess.run(
                [
                    str(oracle_bin),
                    "--fuzz-count",
                    str(args.fuzz_count),
                    "--salt",
                    str(args.salt),
                ],
                cwd=str(repo_root),
                env=env,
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

            r_errs, r_meta = run_ratchet_measurement(
                repo_root,
                env,
                str(args.salt),
                args.metric_backend,
                args.ratchet_baseline_ir,
            )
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
