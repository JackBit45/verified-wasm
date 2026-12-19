# Contributing to VerifiedWasm (`verifiedwasm.org`)

See [`AGENTS.md`](AGENTS.md) for the complete **3-Layer Lifecycle (`1. Build Def -> 2. Build Impl -> 3. Optimise`)** workflow:

1. **Layer 1 (`Build Def`):** Propose a post-Core-2.0 standard W3C WebAssembly socket contract + `.wast` differential oracle under `proposals/<brick-id>/` (`--mode def --def-manifest proposals/<brick-id>/def.json`).
2. **Layer 2 (`Build Impl`):** Query `bricks/manifest.json` (`inFlightPRs == []` and `lifecycle.impl.status == "OPEN_IMPL"`), dissolve an `UNVERIFIED_STUB` socket in Rattle + AnTT (`--mode full --metric-backend cachegrind --fuzz-count 10000`), and automatically unlock Layer 3 (`OPEN_OPTIMISE`).
3. **Layer 3 (`Optimise`):** Advance any `OPEN_OPTIMISE` socket (`current_rung: k -> k + 1`) or Stage-4 architectural ratchet (`--mode optimise --target-brick <brick-id> --metric-backend cachegrind --fuzz-count 10000`) while keeping the frozen Layer-1 contract unchanged to earn **`1.0x` (`Step -2%`)**, **`2.0x` (`Leap -6%`)**, or **`4.0x` (`Architectural -15%`)** jump multipliers.
4. **Cross-Layer 20% Royalties & Shared Lemmas:** Preserve `royalty_chain` (`Layer 1 Def -> Layer 2 Impl + VerifiedWasmLemmas -> prior Layer 3 Optimise` rungs) and export reusable theorems in `lemmas/src/` for 20% downstream royalties.
