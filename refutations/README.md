# Spec-Bug Refutation Bounties (`refutations/`)

Across 180 frozen socket contracts, if an open socket contract misses a precondition or conflicts with W3C WebAssembly Core 2.0 (`spectest` / `wasmtime`), **do not rage-quit or game around it** — claim **100% full brick bounty credit** via the refutation lane:

1. Construct either:
   - A machine-checked AnTT `SocketImpossibilityWitness` (`bricks/sockets/src/Refutation.antt`), OR
   - A machine-checked `SpectestMismatchWitness` + minimal `.wast` reproduction under `refutations/<brick-id>/`.
2. Verify locally:
   ```bash
   python3 verifier/verify_submission.py --mode refutation --brick <brick-id> --manifest refutations/<brick-id>/refutation.json
   ```
3. Once accepted, you receive full brick points and the socket contract is rotated cleanly to `v2` without penalizing downstream contract-only proofs.
