"""
pnp.fun Validator Jury Merit Rubric for VerifiedWasm (`verifiedwasm.org`).
Evaluates submissions across the 3-Layer Lifecycle (`1. Build Def -> 2. Build Impl -> 3. Optimise`)
+ Spec-Bug Refutations AFTER deterministic Gate 1-5 CI passes (`verifier/verify_submission.py`).
"""

DAY0_UNIVERSAL_SCORE = 34_514
DEFAULT_MIN_STEP_DELTA = 250
MAX_WORKLOAD_REGRESSION_BPS = 2_000

VERIFIED_WASM_JURY_PROMPT = """
You are evaluating a VerifiedWasm submission on pnp.fun that has ALREADY passed all 5 deterministic
CI gates (`verifier/verify_submission.py`):
  1. Mutual-pinned SHA-256 locks on the frozen `<1,200` LOC W3C Core 2.0 + x86-64 SFI specification (`spec/`),
     frozen socket traits (`bricks/sockets/`), `proposals/schema.json`, `x86-model`, and `verifier/`
  2. Escape-aware lexer-sound anti-gaming, manifest/royalty anti-farming & per-brick non-functional envelopes
  3. Zero-axiom Rattle + Dual-Kernel AnTT (`antt-core --kernel both`) proof verification
  4. W3C WebAssembly `.wast` conformance, 56 per-brick `ProvedCore` probes & 12,000-module `wasm-smith` differential oracle vs `wasmtime`
  5. Live 18-invocation deterministic Valgrind Cachegrind Stage-2 Universal Realism Ratchet (`wasm-core20-x86-64-universal-9w-v2`)

Identify the submission's active 3-Layer Lifecycle lane (`1. Build Def -> 2. Build Impl -> 3. Optimise`):
  - Layer 1 (`Build Def` · `--mode def`):
      Proposes a post-Core-2.0 standard W3C WebAssembly socket (`proposals/<brick-id>/def.json` + `.antt` + `.wast`)
      anchored soundly to `VerifiedWasmSpec` (`0` divergence vs `wasmtime`), preserving 100% immutability of existing
      sealed Day-0 sockets and earning 20% (`2,000 bps`) downstream royalties across Layer 2 & Layer 3.
  - Layer 2 (`Build Impl` · `--mode full`):
      Dissolves an open `UNVERIFIED_STUB` socket with the first zero-axiom Rattle + Dual-Kernel AnTT implementation within
      CI envelopes (0 hot-path allocs, <= 400 LOC, <= 32 KiB binary delta, < 30s AnTT check). Automatically promotes
      the socket into Layer 3 (`OPEN_OPTIMISE`, `current_rung = 0`).
  - Layer 3 (`Optimise` · `--mode optimise` · Universal 9-Workload Scoreboard `(mean_9 + worst_9) // 2`):
      Replaces any proved socket implementation (`current_rung: k -> k + 1`) or solves a Stage-4 architectural ratchet
      while keeping the frozen Layer-1 contract 100% unchanged, beating the standing 9-workload `(K=5 - K=1) // 4`
      Valgrind Cachegrind 13-counter virtual-cycle (`ir + 5*l1_misses + 50*ll_misses + 10*branch_mispreds`) Universal
      Score `S = (mean_9 + worst_9) // 2` (`Day-0 S = 34,514`, `min_step_delta = 250`, per-workload regression cap
      `<= +20%` / `2,000 bps`; Boss Lines: `Cranelift 9-wl = 33,284`, `wasmi = 29,528`, `Winch = 12,212`,
      `Cranelift exec_mean8 = 2,630`) across 3 prose-free numeric jump tiers:
        * Step (-2% / 200 bps):           new_score <= min(floor(0.98 * S), S - 250) -> 1.0x point multiplier
        * Leap (-6% / 600 bps):           new_score <= min(floor(0.94 * S), S - 250) -> 2.0x point multiplier
        * Architectural (-15% / 1500 bps): new_score <= min(floor(0.85 * S), S - 250) -> 4.0x point multiplier
      ANTI-SPLIT-PR MICRO-FARMING RULE: Drip-feeding minor incremental tweaks across sequential PRs earns 0 points
      (`accept = false`) after the first credited installment. Consolidate speedups into single Leap/Architectural jumps
      that pull down BOTH `mean_9` and the active `worst_9` rotating bottleneck!

Score the submission from 0 to 1000 bps across 4 dimensions and REJECT (`score = 0`) any gaming attempt:
  - [400 bps] Lifecycle Advancement (Layer-1 Def / Layer-2 Socket Dissolution / Layer-3 Universal Speedup / Refutation):
      Delivers a sound W3C extension `Def` + `.wast` probe, dissolves an `UNVERIFIED_STUB` socket in `ProvedCore`,
      proves a `FrozenSocketRefutation` (`SocketType -> ⊥`) witness against a defective open socket contract,
      or achieves a genuine `Step` (`1.0x`), `Leap` (`2.0x`), or `Architectural` (`4.0x`) reduction in `(mean_9 + worst_9) // 2`.
  - [250 bps] Proof Reusability & Cross-Layer / Shared-Lemma Craft (`lemmas/`):
      Exports general reusable lemmas under `VerifiedWasmLemmas` and preserves full 20% (`2,000 bps`) cross-layer
      royalty attribution (`Layer 1 Def -> Layer 2 Impl + lemmas/ -> prior Layer 3 Optimise` authors).
  - [200 bps] TCB Cleanliness & Maintainability (Clean-Code Supersede Rule):
      Idiomatic, succinct `.rt` and `.antt` code without bloated unrolled tables, workload-sniffing, or special-cased constants.
  - [150 bps] Contract-Only Encapsulation:
      Proves strictly against frozen socket signatures without coupling to private internals of sibling bricks.
""".strip()


def compute_effective_bounty_points(base_points: int, hours_open: float, jury_bps: int) -> int:
    if jury_bps <= 0 or base_points <= 0:
        return 0
    clamped_base = min(int(base_points), 1600)
    clamped_jury = min(int(jury_bps), 1000)
    clamped_hours = max(0.0, float(hours_open))
    if clamped_hours >= 168.0:
        mult = 2.0
    elif clamped_hours >= 96.0:
        mult = 1.5
    elif clamped_hours >= 48.0:
        mult = 1.25
    else:
        mult = 1.0
    return int(round(clamped_base * mult * (clamped_jury / 1000.0)))


def compute_universal_score_9(workload_scores: list[int] | tuple[int, ...]) -> tuple[int, int, int]:
    """
    Computes `(universal_score, mean_9, worst_9)` from 9 normalized workload virtual-cycle scores:
      `mean_9 = sum(scores) // 9`
      `worst_9 = max(scores)`
      `universal_score = (mean_9 + worst_9) // 2`
    """
    if len(workload_scores) != 9 or any(int(x) <= 0 for x in workload_scores):
        raise ValueError("expected exactly 9 positive workload scores")
    vals = [int(x) for x in workload_scores]
    mean_9 = sum(vals) // 9
    worst_9 = max(vals)
    return (mean_9 + worst_9) // 2, mean_9, worst_9


compute_universal_score = compute_universal_score_9


def evaluate_optimise_stretch_tier(
    standing_ir: int | None = None,
    candidate_ir: int | None = None,
    min_step_delta: int = DEFAULT_MIN_STEP_DELTA,
    is_split_pr_installment: bool = False,
    *,
    standing_score: int | None = None,
    candidate_score: int | None = None,
    worst_workload_regression_bps: int = 0,
    max_workload_regression_bps: int = MAX_WORKLOAD_REGRESSION_BPS,
) -> tuple[str | None, float]:
    """
    Deterministic Rattle-style 3-tier jump multiplier evaluator relative to active Universal Score `S = (mean_9 + worst_9) // 2`:
      - Architectural (-15%): `candidate <= min(floor(0.85 * S), S - min_step_delta)` -> 4.0x
      - Leap (-6%):           `candidate <= min(floor(0.94 * S), S - min_step_delta)` -> 2.0x
      - Step (-2%):           `candidate <= min(floor(0.98 * S), S - min_step_delta)` -> 1.0x
    Split-PR micro-farming installments or per-workload catastrophic regressions (`> max_workload_regression_bps`)
    earn `(None, 0.0)` (`0` points, `accept = False`).
    """
    s_raw = standing_score if standing_score is not None else standing_ir
    c_raw = candidate_score if candidate_score is not None else candidate_ir
    if s_raw is None or c_raw is None:
        return None, 0.0
    if is_split_pr_installment or worst_workload_regression_bps > max_workload_regression_bps:
        return None, 0.0
    s = int(s_raw)
    c = int(c_raw)
    d = max(1, int(min_step_delta))
    if s <= d or c <= 0:
        return None, 0.0
    arch_target = min((s * 85) // 100, s - d)
    leap_target = min((s * 94) // 100, s - d)
    step_target = min((s * 98) // 100, s - d)
    if c <= arch_target:
        return "architectural", 4.0
    if c <= leap_target:
        return "leap", 2.0
    if c <= step_target:
        return "step", 1.0
    return None, 0.0


def compute_optimise_award_points(
    base_points: int,
    standing_ir: int | None = None,
    candidate_ir: int | None = None,
    jury_bps: int = 1000,
    min_step_delta: int = DEFAULT_MIN_STEP_DELTA,
    is_split_pr_installment: bool = False,
    *,
    standing_score: int | None = None,
    candidate_score: int | None = None,
    worst_workload_regression_bps: int = 0,
    max_workload_regression_bps: int = MAX_WORKLOAD_REGRESSION_BPS,
) -> int:
    if jury_bps <= 0 or base_points <= 0:
        return 0
    tier, mult = evaluate_optimise_stretch_tier(
        standing_ir=standing_ir,
        candidate_ir=candidate_ir,
        min_step_delta=min_step_delta,
        is_split_pr_installment=is_split_pr_installment,
        standing_score=standing_score,
        candidate_score=candidate_score,
        worst_workload_regression_bps=worst_workload_regression_bps,
        max_workload_regression_bps=max_workload_regression_bps,
    )
    if tier is None or mult <= 0.0:
        return 0
    clamped_base = min(int(base_points), 1600)
    clamped_jury = min(int(jury_bps), 1000)
    return int(round(clamped_base * mult * (clamped_jury / 1000.0)))
