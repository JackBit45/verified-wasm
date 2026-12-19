# VerifiedWasm 180-Brick Compositional Swarm DAG (3-Layer `Def -> Impl -> Optimise` Lifecycle)

- **Manifest:** `bricks/manifest.json` (`180` bricks across 4 stages, `356` DAG edges, max depth `21`)
- **Layer 1 (`Build Def`):** `180` sealed Day-0 W3C Core 2.0 + `v128` SIMD sockets + `OPEN_DEF` post-Core-2.0 W3C extension lane (`proposals/schema.json`, `--mode def`)
- **Layer 2 (`Build Impl`):** `113` Day-0 proved bricks + `56` open `UNVERIFIED_STUB` bounties (auto-promoting `IMPL -> OPTIMISE` upon proof)
- **Layer 3 (`Optimise`):** `124` live open speed ratchets (`113` proved-socket ratchets + `11` Stage-4 architectural ratchets) with 3-tier jump multipliers (`Step -2% -> 1.0x`, `Leap -6% -> 2.0x`, `Architectural -15% -> 4.0x`)
- **Cross-Layer Royalty Attribution:** `20%` (`2,000 bps`) recurring attribution across `Layer 1 Def -> Layer 2 Impl + VerifiedWasmLemmas -> Layer 3 Optimise` rungs
- **Frozen Socket Interfaces:** `bricks/sockets/src/Sockets.antt` (machine-checked against `VerifiedWasmSpec` & `X86`)
