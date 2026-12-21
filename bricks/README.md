# VerifiedWasm 180-Brick Compositional Swarm DAG (3-Layer `Def -> Impl -> Optimise` Lifecycle)

- **Manifest:** `bricks/manifest.json` (`180` bricks across 4 stages, `356` DAG edges, max depth `21`)
- **Current Proof Progress:** `4 / 180` sockets functionally proved (`2.2%`); `164` open `UNVERIFIED_STUB` bounties; `12` Stage-4 architectural speed ratchets (`16` total open Layer-3 speed ratchets)
- **Layer 1 (`Build Def`):** `180` sealed Day-0 Wasm subset & stub socket contracts (see `docs/WASM_COVERAGE.md` for exact `Syntax.antt` coverage) + `OPEN_DEF` extension lane (`proposals/schema.json`, `--mode def`)
- **Layer 2 (`Build Impl`):** `4` Day-0 proved bricks (`s1-leb128-u32`, `s2-fuel-meter`, `s2-mem-ea-guard`, `s3-x86-reg-modrm`) + `164` open `UNVERIFIED_STUB` bounties (auto-promoting `IMPL -> OPTIMISE` upon proof)
- **Layer 3 (`Optimise` · Stage-2 Universal Ratchet `wasm-core20-x86-64-universal-9w-v2`):** `16` live open speed ratchets (`4` proved-socket ratchets + `12` Stage-4 architectural ratchets) scored on 9-workload `(K=5 - K=1) // 4` Valgrind Cachegrind 13-counter virtual cycles `cg_universal_score = (mean_9 + worst_9) // 2` (`Day-0 S = 34,514`, `mean_9 = 28,472`, `worst_9 = 40,557` on `simd_v128_kernel`, `min_step_delta = 250`, per-workload regression cap `<= +20%`, lower is better):
  - **`Step (-2% -> 1.0x)`**: `<= 33,823`
  - **`Leap (-6% -> 2.0x)`**: `<= 32,443`
  - **`Architectural (-15% -> 4.0x)`**: `<= 29,336`
  - **Boss Lines (`cg_universal_score`, lower is better):** `Cranelift (9-wl) = 33,284` · `wasmi = 29,528` · `Winch = 12,212` · `Cranelift (exec_mean8) = 2,630`
- **Cross-Layer Royalty Attribution:** `20%` (`2,000 bps`) recurring attribution across `Layer 1 Def -> Layer 2 Impl + VerifiedWasmLemmas -> Layer 3 Optimise` rungs
- **Frozen Socket Interfaces:** `bricks/sockets/src/Sockets.antt` (machine-checked against `VerifiedWasmSpec` & `X86`, with all Stage-3/4 code-generating sockets bound directly to `ExecutesOnModel`; see `docs/SOCKET_AUDIT_S3_S4.md`)
