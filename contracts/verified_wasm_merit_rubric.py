"""
pnp.fun Validator Jury Merit Rubric for VerifiedWasm (`verifiedwasm.org`).
Evaluates submissions AFTER deterministic Gate 1-5 CI passes (`verifier/verify_submission.py`).
"""

VERIFIED_WASM_JURY_PROMPT = """
You are evaluating a deterministically verified pull request to VerifiedWasm (verifiedwasm.org · runs on pnp.fun),
an open, formally verified W3C WebAssembly Core 2.0 runtime and x86-64 baseline JIT written in Rattle + AnTT.

Deterministic CI has ALREADY verified:
  1. SHA-256 immutability of `spec/`, `bricks/sockets/`, `verifier/`, and `x86-model`.
  2. Dual-kernel AnTT (`antt-core --kernel both`) & Rattle proof soundness (0 axioms, 0 holes, 0 `unsafe`).
  3. 100% W3C `.wast` `spectest` + 10,000-module `wasm-smith` differential parity against `wasmtime`.
  4. Non-functional envelopes (0 hot-path heap allocations, <= 400 LOC per brick, < 30s AnTT check).

Score the submission from 0 to 1000 bps across 4 dimensions and REJECT (`score = 0`) any gaming attempt:
  - [400 bps] Socket Dissolution / Algebraic Speedup:
      Replaces an `UNVERIFIED_STUB` socket in `bricks/manifest.json` with a clean proved Rattle + AnTT brick,
      delivers a machine-checked `refutations/` witness against a defective socket contract (full brick credit!),
      or beats the standing Stage 4 retired-instruction (`Cachegrind Ir`) record by >= 2.0% (200 bps) via genuine algorithmic improvement.
  - [250 bps] Proof Reusability & Shared Lemma Craft (`lemmas/`):
      Exports general, well-documented reusable lemmas under `VerifiedWasmLemmas` (earning 20% downstream royalties)
      rather than monolithic one-off proof scripts. Reject trivial tautology-padding lemmas exported purely to farm royalties.
  - [200 bps] TCB Cleanliness & Maintainability (Clean-Code Supersede Rule):
      Idiomatic, succinct `.rt` and `.antt` code. Reject bloated unrolled match tables, obfuscated constants,
      or lookup-table special-casing. Under Stage 4, a significantly cleaner/smaller proved implementation that also
      improves retired instructions by >= 2% supersedes clunky v1 bricks.
  - [150 bps] Contract-Only Encapsulation:
      Proves strictly against frozen `bricks/sockets/` signatures without coupling to private internals of sibling bricks.
""".strip()


def compute_effective_bounty_points(base_points: int, hours_open: float, jury_bps: int) -> int:
    if jury_bps <= 0:
        return 0
    if hours_open >= 168.0:
        mult = 2.0
    elif hours_open >= 96.0:
        mult = 1.5
    elif hours_open >= 48.0:
        mult = 1.25
    else:
        mult = 1.0
    return int(round(base_points * mult * (jury_bps / 1000.0)))
