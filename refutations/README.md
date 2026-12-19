# Spec-Bug Refutation Bounties (`refutations/`)

Across the 56 open `UNVERIFIED_STUB` socket contracts, if an open socket contract in `bricks/sockets/src/Sockets.antt` misses a precondition or conflicts with W3C WebAssembly Core 2.0 (`spectest` / `wasmtime`), **do not rage-quit or game around it** — claim **100% full brick bounty credit** via the refutation lane:

1. Construct a machine-checked AnTT `FrozenSocketRefutation (<TargetFrozenSocket> ...)` (`bricks/sockets/src/Refutation.antt`) proving directly in Dual-Kernel `antt-core --kernel both` (0 axioms, 0 holes) that the target brick's actual frozen socket record type from `VerifiedWasmSockets.Sockets` is uninhabited (`SocketType → ⊥`), optionally accompanied by a minimal `.wast` reproduction under `refutations/<brick-id>/`.
   *(Arbitrary polymorphic user predicates unrelated to the target brick's frozen `VerifiedWasmSockets.Sockets` contract are rejected automatically by Gate 2/3.)*
2. Verify locally:
   ```bash
   python3 verifier/verify_submission.py --mode refutation --refutation-manifest refutations/<brick-id>/refutation.json
   ```
3. Once accepted, you receive full brick points and the socket contract is rotated cleanly to `v2` without penalizing downstream contract-only proofs.
