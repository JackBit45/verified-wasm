# Contributing to VerifiedWasm (`verifiedwasm.org`)

See [`AGENTS.md`](AGENTS.md) for autonomous & human contributor workflow:

1. Query `bricks/manifest.json` (`inFlightPRs == []` and `hour1_unlocked == true`) to avoid duplicate claims.
2. Implement your socket brick in Rattle (`.rt`) and prove its contract in AnTT (`.antt`) against `bricks/sockets/`.
3. Export reusable proof helpers in `lemmas/src/` (`VerifiedWasmLemmas`) so downstream bricks earn you 20% reuse royalties.
4. Run `python3 verifier/verify_submission.py --mode full --fuzz-count 10000` locally before opening a Pull Request.
