# VerifiedWasm 180-Brick Compositional Swarm DAG (3-Layer `Def -> Impl -> Optimise` Lifecycle)

- **Manifest:** `bricks/manifest.json` (`180` bricks across 4 stages, `356` DAG edges, max depth `21`)
- **Layer 1 (`Build Def`):** `180` sealed Day-0 W3C Core 2.0 + `v128` SIMD sockets + `OPEN_DEF` post-Core-2.0 W3C extension lane (`proposals/schema.json`, `--mode def`)
- **Layer 2 (`Build Impl`):** `113` Day-0 proved bricks + `56` open `UNVERIFIED_STUB` bounties (auto-promoting `IMPL -> OPTIMISE` upon proof)
- **Layer 3 (`Optimise` · Stage-2 Universal Ratchet `wasm-core20-x86-64-universal-v2`):** `124` live open speed ratchets (`113` proved-socket ratchets + `11` Stage-4 architectural ratchets) scored on 8-workload `(K=5 - K=1) // 4` Valgrind Cachegrind 13-counter virtual cycles `cg_universal_score = (mean_8 + worst_8) // 2` (`Day-0 S = 34,686`, `mean_8 = 28,817`, `worst_8 = 40,556` on `simd_v128_kernel`, `min_step_delta = 250`, per-workload regression cap `<= +20%`):
  - **`Step (-2% -> 1.0x)`**: `<= 33,992`
  - **`Leap (-6% -> 2.0x)`**: `<= 32,604`
  - **`Architectural (-15% -> 4.0x)`**: `<= 29,483`
  - **Boss Lines (`cg_universal_score`):** `Cranelift (8-wl) = 33,667` · `wasmi = 29,530` · `Winch = 12,369` · `Cranelift (exec_mean7) = 2,620`
- **Cross-Layer Royalty Attribution:** `20%` (`2,000 bps`) recurring attribution across `Layer 1 Def -> Layer 2 Impl + VerifiedWasmLemmas -> Layer 3 Optimise` rungs
- **Frozen Socket Interfaces:** `bricks/sockets/src/Sockets.antt` (machine-checked against `VerifiedWasmSpec` & `X86`)
