#!/usr/bin/env python3
"""
VerifiedWasm (`verifiedwasm.org` · `runs on pnp.fun`) — Deterministic Adversarial CI Verifier.
Designed to run identically on standard GitHub Actions `ubuntu-24.04` CI runners,
hermetic Docker containers (`--network=none --read-only --cap-drop=ALL`), and bare-metal Linux x86-64.

Enforces 5 mandatory gates + Spec-Bug Refutation Mode + Instant PR Preflight:
  1. SHA-256 Cryptographic Locks & Frozen Directory Perimeters across `spec/`, `bricks/sockets/`,
     `verifier/`, `verified-wasm/`, `crates/verified_wasm_ffi/`, `crates/verified_wasm_verdict/`,
     `.open-math/`, `.github/workflows/`, `contracts/`, Day-0 `lemmas/` & `jit_proofs/`, and `x86-model`.
  2. Lexer-Sound Static Anti-Gaming, Manifest/Royalty Anti-Farming & Non-Functional Envelope Gate:
     - Bans symlinks, `build.rs`, `.cargo/config*`, `rust-toolchain*`, and extra unproved crates/`BUILD.bazel`
     - Lexer-sound Rust/Rattle & AnTT comment/string/char/raw-string stripping (immune to char-quote & raw-string desync)
     - Bans `axiom`, `sorry`, `admit`, proof holes `?`, `#[trusted]`, `#[unproved]`, `#[unconfined]`, `macro_rules!`, `out_of_memory`
     - Bans `\t--` / `\u00a0--` whitespace-comment smuggling, Unicode BiDi/control chars, non-ASCII homoglyphs, & TCB module shadowing
     - Bans `unsafe`, `asm`, `global_asm`, `extern`, host I/O, and hex/decimal benchmark answer literals in proved core
     - Enforces Non-Functional CI Envelopes (`max_hot_path_allocs == 0` transitively across multi-body call graphs,
       `max_brick_loc <= 400`, anti-minification line-length/semicolon/byte caps, `<= 32 KiB` binary delta, `< 30s` AnTT check)
     - Enforces `bricks/manifest.json` immutable economics, anti-squatting `inFlightPRs` Claim Radar, & genuine socket dissolution
     - Enforces `lemmas/manifest.json` Day-0 authorship lock, anti-tautology export check, & live symbol-verified 20% (`2,000 bps`) royalties.
  3. Hermetic Rattle + Dual-Kernel AnTT (`antt-core --kernel both`) Proof Gate:
     - Checks `spec`, `sockets`, `jit_proofs`, `lemmas` in `antt-core --kernel both` (`0` axioms, `0` holes)
     - Kernel-pins `--mode refutation` `FrozenSocketRefutation` witnesses directly against frozen `VerifiedWasmSockets.Sockets` types
     - Builds Rattle targets under Bazel (`proved = True`) and verifies `.oantt` theorem caches in `antt-core --kernel both`.
  4. Differential Conformance & Fuzzing Gate (W3C `.wast` `spectest` + `wasm-smith` + salted withheld corpus vs `wasmtime`
     with monotonic `ProvedCore` coverage & anti-`OutOfFuel`-saturation enforcement).
  5. Live Deterministic Speed Ratchet Gate (`>= 2%` / `200 bps` retired-instruction improvement via live
     `valgrind --tool=cachegrind --smc-check=all-non-file` `Ir` or live `perf_event_open` `instructions:u` over salted payloads).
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

SQ = "\x27"

BIDI_AND_INVISIBLE_CHARS = {
    "\u0000", "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069", "\u200b", "\u200c",
    "\u200d", "\u200e", "\u200f", "\u2060", "\u061c", "\u00ad", "\ufeff",
}

ALLOWED_CODE_UNICODE = set(
    "ℕℤℚℝ𝔹⊥⊤¬×→←↔⇒⇐⇔↦∷≡≢≤≥≠≈⊎∪∩∈∉⊆⊂∙∘⊗⊕λΠΣ∀∃◌𝓁ℓ⦃⦄⟨⟩⟦⟧⌜⌝⌞⌟⁰¹²³⁴⁵⁶⁷⁸⁹₀₁₂₃₄₅₆₇₈₉ᵇ§—–·"
)

SMUGGLED_DASH_COMMENT_RE = re.compile(r"[\t\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000]--")

BANNED_ANTT_PATTERNS = [
    (re.compile(r"\baxiom\b"), "banned `axiom` declaration in AnTT file"),
    (re.compile(r"\bsorry\b"), "banned `sorry` escape in AnTT file"),
    (re.compile(r"\badmit\b"), "banned `admit` escape in AnTT file"),
    (re.compile(r"(?<![A-Za-z0-9_.])\?[A-Za-z0-9_]*"), "banned `?` proof hole in AnTT file"),
]

TCB_PROTECTED_NAMES = (
    "std|native|Prim|X86|VerifiedWasmSpec|VerifiedWasmSockets|"
    "VerifiedWasmJitProofs|VerifiedWasmLemmas|Rattle|RattleGenerated"
)
BANNED_SHADOW_PATTERNS = [
    (
        re.compile(rf"\bmod\s+(?:{TCB_PROTECTED_NAMES})\b"),
        "banned module declaration shadowing a protected TCB library name",
    ),
    (
        re.compile(
            rf"\bas\s+(?:{TCB_PROTECTED_NAMES}|result|true|false|Some|None|Ok|Err|FrozenSocketRefutation)\b"
        ),
        "banned import `as` alias shadowing a protected TCB library or contract constructor",
    ),
]

BANNED_RT_ALL_PATTERNS = [
    (re.compile(r"\b(?:asm|global_asm|naked_asm)\b"), "banned inline or `asm fn` assembly in `.rt` file"),
    (
        re.compile(
            r"#\s*!?\s*\[[^\]]*\b(?:trusted|unproved|admit|assume|path|link_section|export_name)\b"
        ),
        "banned proof-bypass or symbol-redirect attribute in `.rt` file",
    ),
    (re.compile(r"\binclude(?:_bytes|_str)?\s*!"), "banned `include!` file-injection macro in `.rt` file"),
    (re.compile(r"\bout_of_memory\b"), "banned `out_of_memory` vacuous-abort proof bypass in `.rt` file"),
]

BANNED_CORE_RT_PATTERNS = [
    (re.compile(r"\bunsafe\b"), "banned `unsafe` token in proved core `.rt` file"),
    (
        re.compile(r"#\s*!?\s*\[[^\]]*\b(?:unconfined|no_mangle|link)\b"),
        "banned `#[unconfined]` / FFI symbol attribute in proved core `.rt` file",
    ),
    (re.compile(r"\bmacro_rules\s*!"), "banned `macro_rules!` comment/clause desync risk in proved core"),
    (re.compile(r"\bextern\b"), "banned foreign `extern` import/axiom in proved core"),
    (re.compile(r"\bstd::(?:fs|net|env|process|time|thread)\b"), "banned nondeterministic host I/O in proved core"),
    (
        re.compile(
            r"(?i)\b(?:0x11e6_?0398|300_?286_?872|0x12c9_?31cd|315_?178_?285|"
            r"69217a30|508c5e8c|9227465|2432902008176640000)\b"
        ),
        "banned hardcoded benchmark/RFC test-vector answer literal in proved core",
    ),
]

HOT_FUNCTIONS = (
    "eval_i32_bin",
    "eval_i64_bin",
    "eval_i32_rel",
    "eval_i64_rel",
    "canon_f32_bits",
    "canon_f64_bits",
    "ctz_u32",
    "ctz_u64",
    "mem_load",
    "mem_store",
    "fuel_tick",
    "sfi_effective_addr",
)
ALLOC_RE = re.compile(
    r"(?:\b(?:Vec|Box|String|Rc|Arc|BTreeMap|HashMap)\s*::|"
    r"\b(?:vec|format)!\s*[\[\(]|"
    r"\.(?:to_vec|to_owned|to_string|resize|reserve|extend_from_slice)\s*\(|"
    r"\b(?:std::)?alloc::)"
)

REQUIRED_LOCK_FILES = [
    "MODULE.bazel",
    "MODULE.bazel.lock",
    "BUILD.bazel",
    ".bazelrc",
    ".bazelversion",
    "Cargo.toml",
    "Cargo.lock",
    "spec/BUILD.bazel",
    "spec/antt-project.json",
    "spec/src/Lib.antt",
    "spec/src/Syntax.antt",
    "spec/src/Validation.antt",
    "spec/src/Semantics.antt",
    "spec/src/X86JitSpec.antt",
    "bricks/sockets/BUILD.bazel",
    "bricks/sockets/antt-project.json",
    "bricks/sockets/src/Lib.antt",
    "bricks/sockets/src/Sockets.antt",
    "bricks/sockets/src/Refutation.antt",
    "refutations/schema.json",
    "jit_proofs/BUILD.bazel",
    "jit_proofs/antt-project.json",
    "jit_proofs/src/X86EncoderProofs.antt",
    "jit_proofs/src/LoweringProofs.antt",
    "lemmas/BUILD.bazel",
    "lemmas/antt-project.json",
    "lemmas/src/SfiBounds.antt",
    "lemmas/src/X86Frame.antt",
    "lemmas/src/Leb128Bits.antt",
    "lemmas/src/FuelMonotone.antt",
    "crates/verified_wasm_core/BUILD.bazel",
    "crates/verified_wasm_core/specs/Contracts.antt",
    "crates/verified_wasm_verdict/BUILD.bazel",
    "crates/verified_wasm_verdict/proofs/Lib.antt",
    "crates/verified_wasm_verdict/src/main.rt",
    "crates/verified_wasm_ffi/BUILD.bazel",
    "crates/verified_wasm_ffi/src/lib.rt",
    "crates/verified_wasm_ffi/wx_runner.c",
    "include/verified_wasm.h",
    "verified-wasm/Cargo.toml",
    "verified-wasm/Cargo.lock",
    "verified-wasm/src/lib.rs",
    "verified-wasm/src/ffi.rs",
    "verified-wasm/src/perf_counter.rs",
    "verified-wasm/src/theseus_spine.rs",
    "verified-wasm/src/workloads.rs",
    "verified-wasm/src/bin/ratchet_runner.rs",
    "verified-wasm/src/bin/bench_compare.rs",
    "verified-wasm/src/bin/gen_corpus.rs",
    "verified-wasm/tests/conformance_and_traps.rs",
    "verifier/verify_submission.py",
    "verifier/Dockerfile",
    "verifier/diff_oracle/Cargo.toml",
    "verifier/diff_oracle/src/main.rs",
    "verifier/spectest/control_memory_validation.wast",
    "verifier/spectest/i32.wast",
    "verifier/spectest/i64.wast",
    "verifier/spectest/ship_of_theseus_full_w3c.wast",
    "verifier/redteam/run_redteam.py",
    ".open-math/open.json",
    ".open-math/open-policy.json",
    ".open-math/open-deployment.json",
    "contracts/verified_wasm_merit_rubric.py",
    "scripts/generate_brick_dag.py",
    ".github/workflows/ci.yml",
    ".github/workflows/preflight.yml",
]

REQUIRED_LOCK_SET = set(REQUIRED_LOCK_FILES)

FROZEN_EXACT_DIRS: dict[str, set[str]] = {
    "spec": set(),
    "bricks/sockets": set(),
    "crates/verified_wasm_ffi": set(),
    "crates/verified_wasm_verdict": set(),
    "verified-wasm": set(),
    "verifier/spectest": set(),
    "verifier/diff_oracle": set(),
    ".open-math": {".open-math/wallet-intake.json"},
    ".github/workflows": set(),
    "contracts": set(),
    "include": set(),
}

DEDICATED_STUB_CODE_BY_BRICK: dict[str, int] = {
    "s1-import-section": 102,
    "s1-table-section": 104,
    "s1-start-section": 108,
    "s1-element-section": 109,
    "s1-datacount-section": 112,
    "s1-typecheck-br-table-indirect": 135,
    "s2-ctrl-br-table": 136,
    "s2-tables-call-indirect": 236,
    "s4-simd-v128-const-mem": 401,
}

SOCKET_ENUM_PARAM: dict[str, tuple[str, set[str]] | None] = {
    "Stage1Leb128Socket": None,
    "Stage1OpcodeTypecheckSocket": None,
    "Stage1ValidatorSocket": None,
    "Stage2Float32Socket": ("FloatBinOp", {"add", "sub", "mul", "div", "min", "max", "copysign"}),
    "Stage2MemoryLoadSocket": None,
    "Stage2InterpreterSocket": None,
    "Stage3SfiAddrSocket": None,
    "Stage3BaselineJitSocket": None,
    "Stage4SimdLaneSocket": (
        "SimdOp",
        {
            "v128_and", "v128_or", "v128_xor",
            "i32x4_add", "i32x4_sub", "i32x4_mul",
            "i64x2_add", "i64x2_sub",
        },
    ),
}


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


def extract_immutable_brick_spec(b: dict[str, Any]) -> dict[str, Any]:
    return {
        "stage": b["stage"],
        "category": b["category"],
        "dependencies": b["dependencies"],
        "rattle_signature": b["rattle_signature"],
        "requires": b["requires"],
        "ensures": b["ensures"],
        "socket_id": b["socket_id"],
        "bounty_tier": b["bounty_tier"],
        "base_points": b["base_points"],
        "bounty_points_range": b["bounty_points_range"],
        "upstream_reuse_royalty_bps": b["upstream_reuse_royalty_bps"],
        "shared_lemma_royalty_bps": b["shared_lemma_royalty_bps"],
        "aging_multiplier_schedule": b["aging_multiplier_schedule"],
        "ci_envelope": b["ci_envelope"],
        "day0_proved": b["status"] == "proved_day0",
        "day0_module": b.get("day0_module"),
        "is_ratchet": "ratchet" in b,
    }


def compute_day0_bricks_snapshot(repo_root: Path) -> dict[str, dict[str, Any]]:
    m = json.loads((repo_root / "bricks/manifest.json").read_text(encoding="utf-8"))
    return {b["id"]: extract_immutable_brick_spec(b) for b in m["bricks"]}


def compute_day0_lemmas_snapshot(repo_root: Path) -> dict[str, dict[str, Any]]:
    lm = json.loads((repo_root / "lemmas/manifest.json").read_text(encoding="utf-8"))
    out: dict[str, dict[str, Any]] = {}
    for mod in lm.get("modules", []):
        if mod.get("status") == "proved_day0":
            out[mod["id"]] = {
                "module": mod["module"],
                "path": mod["path"],
                "author": mod["author"],
                "status": mod["status"],
                "exports": mod["exports"],
            }
    return out


def compute_day0_binary_bytes(repo_root: Path) -> dict[str, int]:
    out: dict[str, int] = {}
    for rel in ("bin/verified_wasm_verdict", "lib/libverified_wasm.so"):
        fp = repo_root / rel
        if fp.is_file():
            out[rel] = fp.stat().st_size
    return out


def compute_lock_map(repo_root: Path, rattle_sdk: Path | None) -> dict[str, str]:
    locked: dict[str, str] = {}
    for rel in REQUIRED_LOCK_FILES:
        fp = repo_root / rel
        if fp.is_file() and not fp.is_symlink():
            locked[rel] = sha256_file(fp)
    if rattle_sdk is not None:
        model_lock = rattle_sdk / "compiler/backend/refinement/model/source/model.lock"
        if not model_lock.is_file():
            model_lock = rattle_sdk / "compiler/backend/refinement/model/model.lock"
        if model_lock.is_file():
            locked["@rattle//x86-model/model.lock"] = sha256_file(model_lock)
    return locked


def _is_ignored_cache_artifact(rel: str) -> bool:
    parts = Path(rel).parts
    if "__pycache__" in parts or rel.endswith(".pyc"):
        return True
    if rel.startswith("verifier/diff_oracle/target/") or rel == "verifier/diff_oracle/Cargo.lock":
        return True
    return False


def strip_antt_comments(text: str) -> str:
    """Lexer-sound AnTT comment & string/char stripper (handles nested `{- -}`, `--`, strings, and char quotes)."""
    out: list[str] = []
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
                if nxt == "\n":
                    out.append("\n")
                i += 2
                continue
            if ch == "\"":
                in_str = False
            elif ch == "\n":
                out.append("\n")
            i += 1
            continue
        if ch == SQ and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] in ("_", SQ))):
            if i + 2 < n and nxt == "\\":
                end_q = text.find(SQ, i + 2)
                nl = text.find("\n", i + 2)
                if 0 <= end_q <= i + 14 and (nl < 0 or end_q < nl):
                    out.append(SQ + SQ)
                    i = end_q + 1
                    continue
            elif i + 2 < n and nxt not in (SQ, "\n") and text[i + 2] == SQ:
                out.append(SQ + SQ)
                i += 3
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
    """
    Lexer-sound Rust/Rattle comment, raw-string (`b?r#*"..."#*`), string (`b?"..."`),
    and character-literal (`b?\x27c\x27` vs `\x27lifetime`) stripper.
    """
    out: list[str] = []
    i = 0
    n = len(text)
    block_depth = 0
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

        if ch == "/" and nxt == "*":
            block_depth += 1
            i += 2
            continue
        if ch == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue

        prev_is_ident = i > 0 and (text[i - 1].isalnum() or text[i - 1] == "_")

        if not prev_is_ident and (ch == "r" or (ch == "b" and nxt == "r")):
            j = i + (2 if ch == "b" else 1)
            hashes = 0
            while j < n and text[j] == "#":
                hashes += 1
                j += 1
            if j < n and text[j] == "\"":
                closing = "\"" + ("#" * hashes)
                k = j + 1
                end_idx = text.find(closing, k)
                if end_idx < 0:
                    seg = text[k:]
                    i = n
                else:
                    seg = text[k:end_idx]
                    i = end_idx + len(closing)
                out.append("\"\"" + ("\n" * seg.count("\n")))
                continue

        if ch == "\"" or (not prev_is_ident and ch == "b" and nxt == "\""):
            k = i + (2 if ch == "b" else 1)
            nls = 0
            while k < n:
                c2 = text[k]
                if c2 == "\\" and k + 1 < n:
                    if text[k + 1] == "\n":
                        nls += 1
                    k += 2
                    continue
                if c2 == "\"":
                    k += 1
                    break
                if c2 == "\n":
                    nls += 1
                k += 1
            out.append("\"\"" + ("\n" * nls))
            i = k
            continue

        if ch == SQ or (not prev_is_ident and ch == "b" and nxt == SQ):
            q = i + (1 if ch == "b" else 0)
            if q + 2 < n and text[q + 1] == "\\":
                end_q = text.find(SQ, q + 2)
                nl = text.find("\n", q + 2)
                if 0 <= end_q <= q + 14 and (nl < 0 or end_q < nl):
                    out.append(SQ + SQ)
                    i = end_q + 1
                    continue
            elif q + 2 < n and text[q + 1] not in (SQ, "\n") and text[q + 2] == SQ:
                out.append(SQ + SQ)
                i = q + 3
                continue

        out.append(ch)
        i += 1
    return "".join(out)


def check_locks(
    repo_root: Path,
    rattle_sdk: Path | None,
    require_rattle_lock: bool = True,
) -> tuple[list[str], bool, dict[str, Any]]:
    lock_file = repo_root / "verifier/locks.json"
    if not lock_file.is_file():
        return ["missing verifier/locks.json immutable lock manifest"], True, {}
    lock_doc = json.loads(lock_file.read_text(encoding="utf-8"))
    expected = lock_doc.get("locked_sha256", {})
    actual = compute_lock_map(repo_root, rattle_sdk)
    errors: list[str] = []

    for req in REQUIRED_LOCK_FILES:
        if req not in expected:
            errors.append(f"SHA-256 lock manifest missing required key `{req}`")
    if require_rattle_lock and "@rattle//x86-model/model.lock" not in expected:
        errors.append("SHA-256 lock manifest missing `@rattle//x86-model/model.lock`")

    for k, exp_hash in expected.items():
        if k == "@rattle//x86-model/model.lock" and rattle_sdk is None and not require_rattle_lock:
            continue
        act_hash = actual.get(k)
        if act_hash != exp_hash:
            errors.append(f"SHA-256 lock violation on `{k}`: expected {exp_hash[:16]}.., got {str(act_hash)[:16]}..")

    for frozen_dir, extra_allowed in FROZEN_EXACT_DIRS.items():
        base = repo_root / frozen_dir
        if not base.exists():
            continue
        for entry in sorted(base.rglob("*")):
            if entry.is_symlink():
                rel = entry.relative_to(repo_root).as_posix()
                errors.append(f"{rel}: symlinks are banned inside frozen directory `{frozen_dir}/`")
            elif entry.is_file():
                rel = entry.relative_to(repo_root).as_posix()
                if _is_ignored_cache_artifact(rel):
                    continue
                if rel not in REQUIRED_LOCK_SET and rel not in extra_allowed:
                    errors.append(f"unauthorized extra file `{rel}` inside frozen `{frozen_dir}/`")

    crates_root = repo_root / "crates"
    allowed_crates = {"verified_wasm_core", "verified_wasm_ffi", "verified_wasm_verdict"}
    if crates_root.is_dir():
        for child in sorted(crates_root.iterdir()):
            if child.name not in allowed_crates or not child.is_dir():
                errors.append(f"unauthorized crate or file `crates/{child.name}` inside `crates/`")
    for pkg_dir in ("crates", "lemmas", "jit_proofs", "bricks", "refutations", "spec"):
        base = repo_root / pkg_dir
        if base.is_dir():
            for bf in sorted(base.rglob("BUILD*")):
                if bf.is_file() and bf.name in ("BUILD", "BUILD.bazel"):
                    rel = bf.relative_to(repo_root).as_posix()
                    if rel not in REQUIRED_LOCK_SET:
                        errors.append(f"unauthorized extra Bazel build file `{rel}`")

    skip_top = {".git", "target", ".rattle-sdk", ".cache"}
    for root_entry in sorted(repo_root.iterdir()):
        if root_entry.name in skip_top or root_entry.name.startswith("bazel-"):
            continue
        if root_entry.is_file():
            if root_entry.name in ("build.rs", "rust-toolchain", "rust-toolchain.toml"):
                errors.append(f"banned toolchain/build-script override `{root_entry.name}`")
        elif root_entry.is_dir():
            if root_entry.name == ".cargo":
                errors.append("banned `.cargo/` configuration override directory in submission")
            for sub_f in root_entry.rglob("*"):
                if sub_f.is_file() and sub_f.name in ("build.rs", "rust-toolchain", "rust-toolchain.toml"):
                    errors.append(
                        f"banned Cargo build script or toolchain override `{sub_f.relative_to(repo_root).as_posix()}`"
                    )

    pol_p = repo_root / ".open-math/open-policy.json"
    open_p = repo_root / ".open-math/open.json"
    dep_p = repo_root / ".open-math/open-deployment.json"
    if pol_p.is_file() and open_p.is_file() and dep_p.is_file():
        pol_sha = sha256_file(pol_p)
        open_sha = json.loads(open_p.read_text(encoding="utf-8")).get("policy", {}).get("sha256")
        dep_sha = json.loads(dep_p.read_text(encoding="utf-8")).get("policyHash")
        if open_sha != pol_sha or dep_sha != pol_sha:
            errors.append("`.open-math` policy SHA-256 mismatch across open-policy.json / open.json / open-deployment.json")

    required_lib_exports = [
        ("crates/verified_wasm_core/specs/Lib.antt", ("Contracts",)),
        ("jit_proofs/src/Lib.antt", ("X86EncoderProofs", "LoweringProofs")),
        ("lemmas/src/Lib.antt", ("SfiBounds", "X86Frame", "Leb128Bits", "FuelMonotone")),
    ]
    for rel, req_mods in required_lib_exports:
        fp = repo_root / rel
        if not fp.is_file():
            errors.append(f"missing required AnTT package root `{rel}`")
            continue
        stripped = strip_antt_comments(fp.read_text(encoding="utf-8"))
        for mname in req_mods:
            if not re.search(rf"(?m)^\s*pub\s+mod\s+{re.escape(mname)}\b", stripped):
                errors.append(f"{rel}: required Day-0 module export `pub mod {mname}` missing or commented out")

    day0_rt = lock_doc.get("day0_verified_rt_sha256", {})
    cur_rt = compute_core_rt_hashes(repo_root)
    rt_modified = (not day0_rt) or (cur_rt != day0_rt)
    return errors, rt_modified, lock_doc


def extract_rt_fn_bodies(clean: str) -> dict[str, list[str]]:
    """Extracts ALL function bodies per name (preventing cross-file / cross-impl dummy-function shadowing!)."""
    bodies: dict[str, list[str]] = {}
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
            if re.search(r"\b(?:requires|ensures|panics_only_if|total_if|limited_to)\b", header_seg):
                pos = idx
                continue
            bodies.setdefault(fn_name, []).append(clean[brace + 1 : idx])
            break
    return bodies


def extract_rt_fn_headers_and_bodies(clean: str) -> dict[str, list[tuple[str, str]]]:
    out: dict[str, list[tuple[str, str]]] = {}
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
        hdr_start = pos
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
            if re.search(r"\b(?:requires|ensures|panics_only_if|total_if|limited_to)\b", header_seg):
                pos = idx
                continue
            out.setdefault(fn_name, []).append((clean[hdr_start:brace], clean[brace + 1 : idx]))
            break
    return out


def validate_code_unicode(rel: str, stripped_code: str, errors: list[str]) -> None:
    for ch in stripped_code:
        if ord(ch) >= 128 and ch not in ALLOWED_CODE_UNICODE:
            errors.append(
                f"{rel}: banned non-ASCII confusable/homoglyph character U+{ord(ch):04X} (`{ch}`) in code"
            )
            break


def validate_antt_file_common(rel: str, raw: str, is_locked: bool, errors: list[str]) -> str:
    for ch in BIDI_AND_INVISIBLE_CHARS:
        if ch in raw:
            errors.append(f"{rel}: banned Unicode BiDi/invisible character U+{ord(ch):04X}")
            break
    if SMUGGLED_DASH_COMMENT_RE.search(raw):
        errors.append(f"{rel}: banned tab/Unicode-whitespace-before-`--` comment smuggling pattern")
    lines = raw.splitlines()
    raw_len = len(raw.encode("utf-8"))
    if not is_locked:
        if len(lines) > 400:
            errors.append(f"{rel}: exceeds non-functional AnTT LOC envelope ({len(lines)} > 400 LOC)")
        if raw_len > 24_000:
            errors.append(f"{rel}: exceeds non-functional AnTT byte envelope ({raw_len} > 24000 bytes)")
        max_ll = max((len(line) for line in lines), default=0)
        if max_ll > 320:
            errors.append(f"{rel}: exceeds anti-minification max line length ({max_ll} > 320 chars)")
    code_only = strip_antt_comments(raw)
    validate_code_unicode(rel, code_only, errors)
    for regex, msg in BANNED_ANTT_PATTERNS:
        if regex.search(code_only):
            errors.append(f"{rel}: {msg}")
    for regex, msg in BANNED_SHADOW_PATTERNS:
        if regex.search(code_only):
            errors.append(f"{rel}: {msg}")
    return code_only


def check_lemmas_and_royalties(
    repo_root: Path,
    lock_doc: dict[str, Any],
    antt_code_by_rel: dict[str, str],
    errors: list[str],
) -> dict[str, list[str]]:
    lemma_royalties: dict[str, list[str]] = {}
    lm_path = repo_root / "lemmas/manifest.json"
    if not lm_path.is_file():
        errors.append("missing `lemmas/manifest.json`")
        return lemma_royalties

    try:
        lm = json.loads(lm_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        errors.append(f"lemmas/manifest.json: invalid JSON ({exc})")
        return lemma_royalties

    if lm.get("package") != "VerifiedWasmLemmas" or lm.get("upstream_reuse_royalty_bps") != 2000:
        errors.append("lemmas/manifest.json: immutable `package` or `upstream_reuse_royalty_bps` (2000) tampered")

    day0_lemmas: dict[str, Any] = lock_doc.get("day0_lemmas_immutable", {})
    modules = lm.get("modules", [])
    if not isinstance(modules, list):
        errors.append("lemmas/manifest.json: `modules` must be a list")
        return lemma_royalties

    lib_code = antt_code_by_rel.get("lemmas/src/Lib.antt", "")
    exported_lib_mods = set(re.findall(r"(?m)^\s*pub\s+mod\s+([A-Za-z0-9_\x27-]+)\b", lib_code))
    actual_lemma_files = {
        p.relative_to(repo_root).as_posix()
        for p in sorted((repo_root / "lemmas/src").glob("*.antt"))
        if p.name != "Lib.antt"
    }

    seen_ids: set[str] = set()
    seen_paths: set[str] = set()
    exports_by_module: dict[str, set[str]] = {}

    for entry in modules:
        if not isinstance(entry, dict):
            errors.append("lemmas/manifest.json: each module entry must be an object")
            continue
        lid = str(entry.get("id", ""))
        mname = str(entry.get("module", ""))
        mpath = str(entry.get("path", ""))
        author = str(entry.get("author", ""))
        status = str(entry.get("status", ""))
        exports = entry.get("exports", [])

        if not lid or lid in seen_ids:
            errors.append(f"lemmas/manifest.json: invalid or duplicate lemma id `{lid}`")
            continue
        seen_ids.add(lid)
        seen_paths.add(mpath)

        short_mod = mname.split(".", 1)[1] if "." in mname else ""
        if not mname.startswith("VerifiedWasmLemmas.") or mpath != f"lemmas/src/{short_mod}.antt":
            errors.append(f"lemmas/manifest.json: module `{mname}` must map to `lemmas/src/<Mod>.antt` (got `{mpath}`)")
            continue
        if short_mod not in exported_lib_mods:
            errors.append(f"lemmas/src/Lib.antt: missing `pub mod {short_mod}` for manifest module `{mname}`")
        if mpath not in actual_lemma_files:
            errors.append(f"lemmas/manifest.json: missing lemma source file `{mpath}`")
            continue
        if not re.match(r"^[A-Za-z0-9_.-]{2,64}$", author):
            errors.append(f"lemmas/manifest.json: invalid author handle `{author}` on `{lid}`")
        if not isinstance(exports, list) or len(exports) == 0:
            errors.append(f"lemmas/manifest.json: module `{mname}` must declare non-empty `exports`")
            continue

        if lid in day0_lemmas:
            d0 = day0_lemmas[lid]
            if (
                mname != d0["module"]
                or mpath != d0["path"]
                or author != d0["author"]
                or status != d0["status"]
                or exports != d0["exports"]
            ):
                errors.append(f"lemmas/manifest.json: Day-0 lemma `{lid}` authorship/exports tampered")
        elif author == "day0-core" or status == "proved_day0":
            errors.append(f"lemmas/manifest.json: new lemma `{lid}` cannot impersonate `day0-core` / `proved_day0`")

        mod_code = antt_code_by_rel.get(mpath, "")
        exp_set: set[str] = set()
        for sym in exports:
            if not isinstance(sym, str) or not re.match(r"^[A-Za-z_][A-Za-z0-9_\x27-]*$", sym):
                errors.append(f"lemmas/manifest.json: invalid export symbol `{sym}` in `{mname}`")
                continue
            exp_set.add(sym)
            if not re.search(rf"(?m)^\s*(?:(?:abbrev|unfoldable)\s+)?pub\s+{re.escape(sym)}\b", mod_code):
                errors.append(f"{mpath}: declared export `{sym}` is missing a top-level `pub {sym}` theorem")
            elif lid not in day0_lemmas:
                triv_re = re.compile(
                    rf"(?m)^\s*{re.escape(sym)}(?:\s+[A-Za-z0-9_()\x27{{}}\s]+)?\s*=\s*"
                    r"(?:λ\s+[^.]+\.\s*)?(?:refl|tt)\s*$"
                )
                if triv_re.search(mod_code):
                    errors.append(
                        f"{mpath}: exported lemma `{sym}` is a trivial `refl`/`tt` tautology (royalty-padding rejected)"
                    )
        exports_by_module[mname] = exp_set

    for d0_id in day0_lemmas:
        if d0_id not in seen_ids:
            errors.append(f"lemmas/manifest.json: Day-0 lemma `{d0_id}` was deleted")

    unregistered = actual_lemma_files - seen_paths
    for urel in sorted(unregistered):
        errors.append(f"{urel}: lemma file in `lemmas/src/` must be registered in `lemmas/manifest.json`")

    import_stmt_re = re.compile(
        r"(?m)^\s*(?:from\s+(VerifiedWasmLemmas\.[A-Za-z0-9_\x27-]+)\s+use\s+([^\n]+)|use\s+(VerifiedWasmLemmas\.[A-Za-z0-9_\x27-]+))"
    )
    all_import_lines_re = re.compile(r"(?m)^\s*(?:from\s+\S+\s+use\s+[^\n]+|use\s+\S+)\s*$")

    for rel, code_only in sorted(antt_code_by_rel.items()):
        if rel.startswith("lemmas/"):
            continue
        normalized = re.sub(r"\buse\s*\n\s+", "use ", code_only)
        normalized = re.sub(r",\s*\n\s+", ", ", normalized)
        matches = list(import_stmt_re.finditer(normalized))
        if not matches:
            continue
        body_no_imports = all_import_lines_re.sub("", normalized)

        imports_for_file: dict[str, set[str]] = {}
        for m in matches:
            if m.group(1):
                mod_full = m.group(1)
                use_list_raw = m.group(2)
                known_exports = exports_by_module.get(mod_full, set())
                candidate_tokens = imports_for_file.setdefault(mod_full, set())
                for item in use_list_raw.split(","):
                    tok = item.strip()
                    if not tok:
                        continue
                    if " as " in tok:
                        orig, alias = [x.strip() for x in tok.split(" as ", 1)]
                        if not known_exports or orig in known_exports:
                            candidate_tokens.add(alias)
                    else:
                        if not known_exports or tok in known_exports:
                            candidate_tokens.add(tok)
            else:
                mod_full = m.group(3)
                short_m = mod_full.split(".", 1)[1]
                known_exports = exports_by_module.get(mod_full, set())
                candidate_tokens = imports_for_file.setdefault(mod_full, set())
                for sym in known_exports:
                    candidate_tokens.add(f"{short_m}.{sym}")
                    candidate_tokens.add(f"{mod_full}.{sym}")

        for mod_full, candidate_tokens in sorted(imports_for_file.items()):
            if mod_full not in exports_by_module:
                errors.append(f"{rel}: imports unregistered lemma module `{mod_full}`")
                continue
            used = any(
                re.search(rf"(?<![A-Za-z0-9_\x27.-]){re.escape(tok)}(?![A-Za-z0-9_\x27-])", body_no_imports)
                for tok in candidate_tokens
            )
            if not used:
                errors.append(
                    f"{rel}: dead/unused import of `{mod_full}` (zero exported lemma symbols used in definitions/proofs; royalty-farming rejected)"
                )
            else:
                lemma_royalties.setdefault(mod_full, []).append(rel)

    return lemma_royalties


def check_bricks_manifest(
    repo_root: Path,
    lock_doc: dict[str, Any],
    rt_modified: bool,
    core_fns_with_headers: dict[str, list[tuple[str, str]]],
    all_core_clean_rt: str,
    errors: list[str],
) -> int:
    bm_path = repo_root / "bricks/manifest.json"
    if not bm_path.is_file():
        errors.append("missing `bricks/manifest.json`")
        return 0
    try:
        bm = json.loads(bm_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        errors.append(f"bricks/manifest.json: invalid JSON ({exc})")
        return 0

    if bm.get("upstream_reuse_royalty_bps") != 2000 or bm.get("ratchet_min_improvement_bps") != 200:
        errors.append("bricks/manifest.json: top-level royalty (2000 bps) or ratchet threshold (200 bps) tampered")

    bricks = bm.get("bricks", [])
    if not isinstance(bricks, list) or len(bricks) != 180:
        got_len = len(bricks) if isinstance(bricks, list) else "non-list"
        errors.append(f"bricks/manifest.json: expected exact 180 bricks, got {got_len}")
        return 0

    day0_bricks: dict[str, Any] = lock_doc.get("day0_bricks_immutable", {})
    seen_ids: set[str] = set()
    in_flight_bricks: list[str] = []
    newly_proved_count = 0

    for b in bricks:
        if not isinstance(b, dict) or "id" not in b:
            errors.append("bricks/manifest.json: malformed brick object")
            continue
        bid = b["id"]
        if bid in seen_ids or bid not in day0_bricks:
            errors.append(f"bricks/manifest.json: unknown or duplicate brick id `{bid}`")
            continue
        seen_ids.add(bid)
        exp = day0_bricks[bid]
        cur_immut = extract_immutable_brick_spec(b)
        for field in (
            "stage", "category", "dependencies", "rattle_signature", "requires", "ensures",
            "socket_id", "bounty_tier", "base_points", "bounty_points_range",
            "upstream_reuse_royalty_bps", "shared_lemma_royalty_bps",
            "aging_multiplier_schedule", "ci_envelope", "is_ratchet",
        ):
            if cur_immut.get(field) != exp.get(field):
                errors.append(f"bricks/manifest.json: immutable field `{field}` tampered on brick `{bid}`")
                break

        status = b.get("status")
        spine = b.get("spine_status")
        if exp["day0_proved"]:
            if status != "proved_day0" or spine != "PROVED_RATTLE_ANTT" or b.get("day0_module") != exp["day0_module"]:
                errors.append(f"bricks/manifest.json: Day-0 proved brick `{bid}` status/module tampered")
            if b.get("refutation_bounty_eligible") is not False:
                errors.append(f"bricks/manifest.json: Day-0 proved brick `{bid}` cannot enable refutation bounty")
        else:
            if status not in ("open_bounty", "proved_swarm", "refuted_spec_bug"):
                errors.append(f"bricks/manifest.json: invalid status `{status}` on brick `{bid}`")
            if exp["is_ratchet"] and b.get("refutation_bounty_eligible") is not False:
                errors.append(f"bricks/manifest.json: speed-ratchet brick `{bid}` cannot enable refutation bounty")

            if status == "proved_swarm" or (not exp["is_ratchet"] and spine == "PROVED_RATTLE_ANTT"):
                newly_proved_count += 1
                if not rt_modified:
                    errors.append(
                        f"bricks/manifest.json: brick `{bid}` marked dissolved (`{status}`/`{spine}`) without any `.rt` proof changes"
                    )
                fn_m = re.search(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)", exp["rattle_signature"])
                if fn_m:
                    target_fn = fn_m.group(1)
                    defs = core_fns_with_headers.get(target_fn, [])
                    has_proved_def = any(
                        re.search(r"\bensures\b", hdr) and "UnverifiedStubSocket" not in body
                        for hdr, body in defs
                    )
                    if not has_proved_def:
                        errors.append(
                            f"bricks/manifest.json: brick `{bid}` marked dissolved, but `crates/verified_wasm_core` lacks proved `fn {target_fn}` with `ensures {{ ... }}`"
                        )
                if bid in DEDICATED_STUB_CODE_BY_BRICK:
                    code_num = DEDICATED_STUB_CODE_BY_BRICK[bid]
                    if re.search(rf"\bUnverifiedStubSocket\s*\(\s*{code_num}\s*\)", all_core_clean_rt):
                        errors.append(
                            f"bricks/manifest.json: brick `{bid}` marked dissolved, but `UnverifiedStubSocket({code_num})` fallback remains in `verified_wasm_core`"
                        )

        in_flight = b.get("inFlightPRs")
        if not isinstance(in_flight, list):
            errors.append(f"bricks/manifest.json: `inFlightPRs` on `{bid}` must be a list")
        elif len(in_flight) > 0:
            in_flight_bricks.append(bid)
            if len(in_flight) > 4:
                errors.append(f"bricks/manifest.json: excessive `inFlightPRs` entries on `{bid}`")
            for claim in in_flight:
                valid_int = isinstance(claim, int) and not isinstance(claim, bool) and 1 <= claim <= 1_000_000
                valid_str = isinstance(claim, str) and bool(re.match(r"^pr#[1-9][0-9]{0,6}$", claim))
                if not (valid_int or valid_str):
                    errors.append(f"bricks/manifest.json: invalid `inFlightPRs` claim `{claim!r}` on `{bid}`")

    if len(in_flight_bricks) > 1:
        errors.append(
            f"bricks/manifest.json: Claim-Radar squatting rejected (`inFlightPRs` populated across {len(in_flight_bricks)} bricks in one branch: {in_flight_bricks[:5]})"
        )

    if bm.get("summary", {}).get("total_bricks") != 180 or bm.get("summary", {}).get("proved_day0_bricks") != 113:
        errors.append("bricks/manifest.json: `summary` brick counts tampered")

    return newly_proved_count


def check_static_and_envelopes(
    repo_root: Path,
    lock_doc: dict[str, Any],
    rt_modified: bool,
) -> tuple[list[str], dict[str, Any]]:
    errors: list[str] = []
    brick_loc_stats: dict[str, int] = {}

    for sub in (
        "spec", "jit_proofs", "lemmas", "bricks", "crates", "verifier",
        "verified-wasm", "refutations", ".open-math", ".github", "contracts", "include",
    ):
        base = repo_root / sub
        if base.is_symlink():
            errors.append(f"{sub}: symlinks are banned inside submission directories")
        elif base.exists():
            for entry in base.rglob("*"):
                if entry.is_symlink():
                    errors.append(
                        f"{entry.relative_to(repo_root).as_posix()}: symlinks are banned inside submission directories"
                    )

    antt_code_by_rel: dict[str, str] = {}
    for sub in ("spec", "jit_proofs", "lemmas", "bricks/sockets", "crates", "refutations"):
        base = repo_root / sub
        if not base.exists():
            continue
        for p in sorted(base.rglob("*.antt")):
            if p.is_symlink():
                continue
            rel = p.relative_to(repo_root).as_posix()
            raw = p.read_text(encoding="utf-8")
            code_only = validate_antt_file_common(rel, raw, is_locked=(rel in REQUIRED_LOCK_SET), errors=errors)
            antt_code_by_rel[rel] = code_only

    lemma_royalties = check_lemmas_and_royalties(repo_root, lock_doc, antt_code_by_rel, errors)

    crates_dir = repo_root / "crates"
    all_core_fn_bodies: dict[str, list[tuple[str, str]]] = {}
    core_fns_with_headers: dict[str, list[tuple[str, str]]] = {}
    core_clean_chunks: list[str] = []
    core_rt_count = 0

    if crates_dir.exists():
        for p in sorted(crates_dir.rglob("*.rt")):
            if p.is_symlink():
                continue
            rel = p.relative_to(repo_root).as_posix()
            is_locked_rt = rel in REQUIRED_LOCK_SET
            raw = p.read_text(encoding="utf-8")
            lines = raw.splitlines()
            loc = len(lines)
            brick_loc_stats[rel] = loc

            for ch in BIDI_AND_INVISIBLE_CHARS:
                if ch in raw:
                    errors.append(f"{rel}: banned Unicode BiDi/invisible character U+{ord(ch):04X}")
                    break
            if SMUGGLED_DASH_COMMENT_RE.search(raw):
                errors.append(f"{rel}: banned tab/Unicode-whitespace-before-`--` comment smuggling pattern")

            clean = strip_rt_comments_and_strings(raw)
            validate_code_unicode(rel, clean, errors)

            for regex, msg in BANNED_RT_ALL_PATTERNS:
                if regex.search(clean):
                    errors.append(f"{rel}: {msg}")
            for regex, msg in BANNED_SHADOW_PATTERNS:
                if regex.search(clean):
                    errors.append(f"{rel}: {msg}")

            if rel.startswith("crates/verified_wasm_core/") or rel.startswith("crates/verified_wasm_verdict/"):
                for regex, msg in BANNED_CORE_RT_PATTERNS:
                    if "unconfined" in msg and rel == "crates/verified_wasm_verdict/src/main.rt":
                        continue
                    if regex.search(clean):
                        errors.append(f"{rel}: {msg}")

            if not is_locked_rt:
                is_day0_monolith = (
                    rel in (
                        "crates/verified_wasm_core/src/validator.rt",
                        "crates/verified_wasm_core/src/interp.rt",
                        "crates/verified_wasm_core/src/jit.rt",
                        "crates/verified_wasm_core/src/lib.rt",
                    )
                )
                limit = 1050 if is_day0_monolith else 400
                byte_limit = 48_000 if is_day0_monolith else 24_000
                if loc > limit:
                    errors.append(f"{rel}: exceeds non-functional LOC envelope ({loc} > {limit} LOC)")
                raw_bytes = len(raw.encode("utf-8"))
                if raw_bytes > byte_limit:
                    errors.append(f"{rel}: exceeds non-functional byte envelope ({raw_bytes} > {byte_limit} bytes)")
                max_ll = max((len(line) for line in lines), default=0)
                if max_ll > 320:
                    errors.append(f"{rel}: exceeds anti-minification max line length ({max_ll} > 320 chars)")
                max_semis = max((cline.count(";") for cline in clean.splitlines()), default=0)
                if max_semis > 6:
                    errors.append(
                        f"{rel}: exceeds anti-minification statement density ({max_semis} > 6 `;` on one line)"
                    )

            if rel.startswith("crates/verified_wasm_core/"):
                core_rt_count += 1
                core_clean_chunks.append(clean)
                for fn_name, body_list in extract_rt_fn_bodies(clean).items():
                    for body in body_list:
                        all_core_fn_bodies.setdefault(fn_name, []).append((rel, body))
                for fn_name, pairs in extract_rt_fn_headers_and_bodies(clean).items():
                    core_fns_with_headers.setdefault(fn_name, []).extend(pairs)

    if core_rt_count > 80:
        errors.append(f"crates/verified_wasm_core: excessive `.rt` file fragmentation ({core_rt_count} > 80 files)")

    callee_re = re.compile(r"(?:[A-Za-z_][A-Za-z0-9_]*::)*([A-Za-z_][A-Za-z0-9_]*)\s*(?:::<[^>]*>)?\s*\(")
    for root_hot in HOT_FUNCTIONS:
        if root_hot not in all_core_fn_bodies:
            continue
        visited: set[str] = set()
        stack = [root_hot]
        flagged = False
        while stack and not flagged:
            cur_fn = stack.pop()
            if cur_fn in visited or cur_fn not in all_core_fn_bodies:
                continue
            visited.add(cur_fn)
            for fn_rel, body in all_core_fn_bodies[cur_fn]:
                if ALLOC_RE.search(body):
                    via = "" if cur_fn == root_hot else f" (transitively via `{cur_fn}`)"
                    errors.append(f"{fn_rel}: hot-path function `{root_hot}`{via} performs banned heap allocation")
                    flagged = True
                    break
                for callee_m in callee_re.finditer(body):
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
        if not fp.is_file() or needle not in strip_rt_comments_and_strings(fp.read_text(encoding="utf-8")):
            errors.append(f"{rel}: required socket contract `{needle}` missing or weakened")

    newly_proved_bricks = check_bricks_manifest(
        repo_root,
        lock_doc,
        rt_modified,
        core_fns_with_headers,
        "\n".join(core_clean_chunks),
        errors,
    )

    meta = {
        "shared_lemma_royalty_bps": 2000,
        "lemma_imports_detected": lemma_royalties,
        "newly_proved_swarm_bricks": newly_proved_bricks,
        "rt_module_loc": brick_loc_stats,
    }
    return errors, meta


def allowed_refutation_sockets_for_brick(brick: dict[str, Any]) -> set[str]:
    bid = brick["id"]
    stage = brick["stage"]
    if stage == 1:
        if bid.startswith("s1-typecheck-"):
            return {"Stage1OpcodeTypecheckSocket"}
        if bid.startswith("s1-leb128-"):
            return {"Stage1Leb128Socket"}
        return {"Stage1ValidatorSocket"}
    if stage == 2:
        if bid.startswith("s2-f32-"):
            return {"Stage2Float32Socket"}
        if bid.startswith("s2-mem-"):
            return {"Stage2MemoryLoadSocket", "Stage2InterpreterSocket"}
        return {"Stage2InterpreterSocket"}
    if stage == 3:
        if bid.startswith("s3-sfi-"):
            return {"Stage3SfiAddrSocket", "Stage3BaselineJitSocket"}
        return {"Stage3BaselineJitSocket"}
    if stage == 4 and bid.startswith("s4-simd-"):
        return {"Stage4SimdLaneSocket"}
    return set()


def parse_and_validate_refutation(
    repo_root: Path,
    manifest_arg: str,
) -> tuple[list[str], Path | None, str | None]:
    mp = Path(manifest_arg)
    if not mp.is_file() or mp.is_symlink():
        return ["refutation manifest missing or symlink"], None, None
    try:
        ref_data = json.loads(mp.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"invalid JSON in refutation manifest: {exc}"], None, None
    if not isinstance(ref_data, dict):
        return ["refutation manifest root must be a JSON object"], None, None

    allowed_keys = {
        "brick_id", "kind", "target_socket", "witness_antt_path",
        "wast_repro_path", "proposed_socket_fix",
    }
    extra_keys = set(ref_data.keys()) - allowed_keys
    if extra_keys:
        return [f"unexpected keys in refutation manifest: {sorted(extra_keys)}"], None, None

    brick_id = ref_data.get("brick_id")
    kind = ref_data.get("kind")
    w_rel = ref_data.get("witness_antt_path")
    if not isinstance(brick_id, str) or not isinstance(w_rel, str) or kind not in (
        "frozen_socket_refutation", "impossibility_witness", "spectest_mismatch_witness"
    ):
        return ["invalid `brick_id`, `kind`, or `witness_antt_path` in refutation manifest"], None, None

    bricks_by_id = {
        b["id"]: b
        for b in json.loads((repo_root / "bricks/manifest.json").read_text(encoding="utf-8"))["bricks"]
    }
    brick = bricks_by_id.get(brick_id)
    if brick is None:
        return [f"unknown `brick_id` `{brick_id}` in refutation manifest"], None, None
    b_status = brick.get("status")
    b_spine = brick.get("spine_status")
    if (
        b_status != "open_bounty"
        or b_spine != "UNVERIFIED_STUB"
        or brick.get("refutation_bounty_eligible") is not True
    ):
        return [
            f"brick `{brick_id}` is not an open `UNVERIFIED_STUB` refutation-eligible socket (status={b_status}, spine={b_spine})"
        ], None, None

    allowed_sockets = allowed_refutation_sockets_for_brick(brick)
    if not allowed_sockets:
        return [f"no refutable frozen socket family mapped to `{brick_id}`"], None, None

    ref_root = (repo_root / "refutations").resolve()
    raw_w_path = repo_root / w_rel
    if raw_w_path.is_symlink():
        return [f"refutation witness `{w_rel}` cannot be a symlink"], None, None
    w_path = raw_w_path.resolve()
    if not str(w_path).startswith(str(ref_root) + os.sep) or w_path.suffix != ".antt" or not w_path.is_file():
        return [f"witness_antt_path `{w_rel}` must be an existing `.antt` file inside `refutations/`"], None, None

    wast_rel = ref_data.get("wast_repro_path")
    if wast_rel is not None:
        if not isinstance(wast_rel, str):
            return ["`wast_repro_path` must be a string"], None, None
        wast_p = (repo_root / wast_rel).resolve()
        if not str(wast_p).startswith(str(ref_root) + os.sep) or wast_p.suffix != ".wast" or not wast_p.is_file():
            return [f"`wast_repro_path` `{wast_rel}` must be an existing `.wast` file inside `refutations/`"], None, None

    errs: list[str] = []
    w_raw = w_path.read_text(encoding="utf-8")
    w_code = validate_antt_file_common(w_rel, w_raw, is_locked=False, errors=errs)
    if errs:
        return errs, None, None

    if re.search(r"\b(?:record|data|abbrev)\s+(?:pub\s+)?(?:FrozenSocketRefutation|Stage[1-4][A-Za-z0-9]*Socket)\b", w_code):
        return [f"{w_rel}: cannot redefine `FrozenSocketRefutation` or `Stage*Socket` locally"], None, None

    decl_m = re.search(
        r"(?m)^\s*pub\s+([A-Za-z_][A-Za-z0-9_\x27-]*)\s*:\s*"
        r"(?:VerifiedWasmSockets\.Refutation\.)?FrozenSocketRefutation\s+"
        r"(?:\(\s*([A-Za-z0-9_.]+)(?:\s+([A-Za-z0-9_.]+))?\s*\)|([A-Za-z0-9_.]+))\s*$",
        w_code,
    )
    if not decl_m:
        return [
            f"{w_rel}: must declare `pub <name> : FrozenSocketRefutation <StageSocket>` (or `FrozenSocketRefutation (<StageSocket> <Op>)`) against a real frozen socket in `VerifiedWasmSockets.Sockets`; arbitrary polymorphic predicates are rejected"
        ], None, None

    witness_name = decl_m.group(1)
    raw_sock = decl_m.group(2) or decl_m.group(4) or ""
    raw_arg = decl_m.group(3)
    sock_short = raw_sock.split(".")[-1]

    t_sock = ref_data.get("target_socket")
    if t_sock and t_sock != sock_short:
        return [f"manifest `target_socket` `{t_sock}` does not match witness socket `{sock_short}`"], None, None

    if sock_short not in allowed_sockets or sock_short not in SOCKET_ENUM_PARAM:
        return [
            f"{w_rel}: socket `{sock_short}` is not eligible for brick `{brick_id}` (expected one of {sorted(allowed_sockets)})"
        ], None, None

    param_spec = SOCKET_ENUM_PARAM[sock_short]
    if param_spec is None:
        if raw_arg is not None:
            return [f"{w_rel}: socket `{sock_short}` takes 0 type parameters (got `{raw_arg}`)"], None, None
        pin_src = (
            f"from RefutationWitnessCheck.Witness use {witness_name}\n"
            f"from VerifiedWasmSockets.Refutation use FrozenSocketRefutation\n"
            f"from VerifiedWasmSockets.Sockets use {sock_short}\n\n"
            f"pub kernel_verified_refutation : FrozenSocketRefutation {sock_short}\n"
            f"kernel_verified_refutation = {witness_name}\n"
        )
    else:
        enum_ty, valid_variants = param_spec
        if not raw_arg:
            return [f"{w_rel}: socket `{sock_short}` requires concrete `{enum_ty}.<op>` argument"], None, None
        op_short = raw_arg.split(".")[-1]
        if op_short not in valid_variants:
            return [f"{w_rel}: invalid `{enum_ty}` variant `{raw_arg}` for `{sock_short}`"], None, None
        pin_src = (
            f"from RefutationWitnessCheck.Witness use {witness_name}\n"
            f"from VerifiedWasmSockets.Refutation use FrozenSocketRefutation\n"
            f"from VerifiedWasmSockets.Sockets use {sock_short}\n"
            f"from VerifiedWasmSpec.Syntax use {enum_ty}\n\n"
            f"pub kernel_verified_refutation : FrozenSocketRefutation ({sock_short} {enum_ty}.{op_short})\n"
            f"kernel_verified_refutation = {witness_name}\n"
        )

    return [], w_path, pin_src


def run_antt_dual_kernel_gate(
    repo_root: Path,
    rattle_sdk: Path,
    env: dict[str, str],
    extra_witness_file: Path | None = None,
    verify_pin_src: str | None = None,
) -> tuple[list[str], dict[str, Any]]:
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
            shutil.copy2(extra_witness_file, rw_dir / "src/Witness.antt")
            (rw_dir / "src/VerifyPin.antt").write_text(verify_pin_src or "", encoding="utf-8")
            (rw_dir / "src/Lib.antt").write_text("pub mod Witness\npub mod VerifyPin\n", encoding="utf-8")
            lib_order.append("refutation_witness")

        errors: list[str] = []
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
    lock_doc: dict[str, Any],
    newly_proved_bricks: int = 0,
) -> tuple[list[str], dict[str, Any]]:
    bazel_bin = find_bin("bazel", env)
    if not bazel_bin:
        return ["missing `bazel` binary required for Rattle crate proof verification"], {}
    _, antt_core_bin = find_antt_bins(rattle_sdk, env)

    t0 = time.monotonic()
    targets = ["//crates/verified_wasm_core"]
    if full_build:
        targets.extend([
            "//bricks/sockets",
            "//crates/verified_wasm_verdict",
            "//crates/verified_wasm_ffi:libverified_wasm.so",
        ])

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
    bazel_cmd.extend(["build", "--remote_download_outputs=all", "--define=checked=off"])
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
        ])
        if full_build:
            closure_dirs.extend([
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

        if full_build:
            verdict_out = bbin / "crates/verified_wasm_verdict/verified_wasm_verdict"
            so_out = bbin / "crates/verified_wasm_ffi/libverified_wasm.so"
            if not verdict_out.is_file() or not so_out.is_file():
                errors.append("Bazel succeeded but proved `verified_wasm_verdict` or `libverified_wasm.so` artifact missing")
                return errors, meta

            day0_bins = lock_doc.get("day0_binary_bytes", {})
            allowed_delta_bytes = max(1, newly_proved_bricks) * 32 * 1024
            for rel_bin, built_p in (
                ("bin/verified_wasm_verdict", verdict_out),
                ("lib/libverified_wasm.so", so_out),
            ):
                base_sz = day0_bins.get(rel_bin)
                cur_sz = built_p.stat().st_size
                if isinstance(base_sz, int) and base_sz > 0 and (cur_sz - base_sz) > allowed_delta_bytes:
                    errors.append(
                        f"{rel_bin}: binary size delta +{cur_sz - base_sz} bytes exceeds envelope (+{allowed_delta_bytes} bytes / 32 KiB per brick)"
                    )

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

            vp = subprocess.run([str(verdict_exec)], env=env, capture_output=True, text=True)
            if vp.returncode != 0:
                errors.append(f"`verified_wasm_verdict` whole-program self-test failed (rc={vp.returncode})")
            meta["verdict_elf_exit_code"] = vp.returncode
            meta["libverified_wasm_so_bytes"] = so_out.stat().st_size
            meta["verified_wasm_verdict_bytes"] = verdict_out.stat().st_size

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
    if not ratchet_bin.is_file() and (repo_root / "target/release/ratchet_runner").is_file():
        ratchet_bin = repo_root / "target/release/ratchet_runner"
    if not ratchet_bin.is_file():
        build_errs = ensure_rust_harness_binaries(repo_root, env)
        if build_errs:
            return build_errs, {}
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
    ap.add_argument("--preflight-only", action="store_true", help="Run Gate 1 + Gate 2 preflight without needing Rattle/Bazel")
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

    rattle_sdk: Path | None = None
    if args.preflight_only:
        try:
            rattle_sdk = find_rattle_root(repo_root)
        except RuntimeError:
            rattle_sdk = None
    else:
        rattle_sdk = find_rattle_root(repo_root)

    if args.write_locks:
        assert rattle_sdk is not None
        locks = compute_lock_map(repo_root, rattle_sdk)
        day0_rt = compute_core_rt_hashes(repo_root)
        day0_bricks = compute_day0_bricks_snapshot(repo_root)
        day0_lemmas = compute_day0_lemmas_snapshot(repo_root)
        day0_bins = compute_day0_binary_bytes(repo_root)
        out_p = repo_root / "verifier/locks.json"
        out_p.write_text(
            json.dumps(
                {
                    "schema": "verified-wasm-locks-v3",
                    "locked_sha256": locks,
                    "day0_verified_rt_sha256": day0_rt,
                    "day0_binary_bytes": day0_bins,
                    "day0_lemmas_immutable": day0_lemmas,
                    "day0_bricks_immutable": day0_bricks,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        print(
            f"Wrote {len(locks)} immutable SHA-256 locks, {len(day0_rt)} Day-0 .rt hashes, "
            f"{len(day0_bricks)} immutable brick specs, and {len(day0_lemmas)} Day-0 lemma locks to {out_p}"
        )
        return 0

    all_errors: list[str] = []
    report: dict[str, Any] = {
        "initiative": "VerifiedWasm",
        "domain": "verifiedwasm.org",
        "mode": "preflight-only" if args.preflight_only else args.mode,
        "gates": {},
    }

    lock_errs, rt_modified, lock_doc = check_locks(
        repo_root,
        rattle_sdk,
        require_rattle_lock=(not args.preflight_only),
    )
    report["gates"]["sha256_locks"] = {
        "passed": len(lock_errs) == 0,
        "rt_sources_modified_from_day0": rt_modified,
        "errors": lock_errs,
    }
    all_errors.extend(lock_errs)

    static_errs, static_meta = check_static_and_envelopes(repo_root, lock_doc, rt_modified)
    report["gates"]["static_and_envelopes"] = {
        "passed": len(static_errs) == 0,
        "errors": static_errs,
        **static_meta,
    }
    all_errors.extend(static_errs)

    if all_errors or args.preflight_only:
        report["passed"] = len(all_errors) == 0
        out_txt = json.dumps(report, indent=2)
        if args.json_out:
            Path(args.json_out).write_text(out_txt + "\n", encoding="utf-8")
        print(out_txt)
        return 0 if report["passed"] else 1

    assert rattle_sdk is not None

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
        if not args.refutation_manifest:
            print("error: --refutation-manifest required for --mode refutation", file=sys.stderr)
            return 2
        ref_errs, w_path, pin_src = parse_and_validate_refutation(repo_root, args.refutation_manifest)
        if ref_errs or w_path is None or pin_src is None:
            report["gates"]["refutation_witness_dual_kernel"] = {
                "passed": False,
                "errors": ref_errs,
            }
            report["passed"] = False
            print(json.dumps(report, indent=2))
            return 1
        antt_errs, antt_meta = run_antt_dual_kernel_gate(
            repo_root,
            rattle_sdk,
            env,
            extra_witness_file=w_path,
            verify_pin_src=pin_src,
        )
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
            lock_doc=lock_doc,
            newly_proved_bricks=int(static_meta.get("newly_proved_swarm_bricks", 0)),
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
        Path(args.json_out).write_text(out_txt + "\n", encoding="utf-8")
    print(out_txt)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
