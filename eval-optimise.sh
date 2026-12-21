#!/usr/bin/env bash
# VerifiedWasm (`verifiedwasm.org`) — Hermetic 5-Gate Proof + Oracle + 9-Workload Cachegrind Evaluator for `nanoclimb`.
# Evaluates working-tree `.rt` mutations WITHOUT requiring `bricks/manifest.json` to be pre-edited during search,
# and prints `NANOCLIMB_SCORE=<universal_score>` (lower is faster) on exit 0.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:/usr/local/bin:$PATH"
if ! command -v valgrind >/dev/null 2>&1 && [[ -x /mnt/data/tools/valgrind_root/usr/bin/valgrind ]]; then
  export PATH="/mnt/data/tools/valgrind_root/usr/bin:$PATH"
  export VALGRIND_LIB="${VALGRIND_LIB:-/mnt/data/tools/valgrind_root/usr/libexec/valgrind}"
fi
export BAZEL_JOBS="${BAZEL_JOBS:-4}"
FUZZ_COUNT="${VERIFIED_WASM_EVAL_FUZZ:-500}"

TMP_JSON="$(mktemp "${TMPDIR:-/tmp}/vwasm-eval-optimise.XXXXXX.json")"
TMP_LOG="$(mktemp "${TMPDIR:-/tmp}/vwasm-eval-optimise.XXXXXX.log")"
cleanup() {
  rm -f "$TMP_JSON" "$TMP_LOG"
}
trap cleanup EXIT

EXTRA_ARGS=()
if [[ -n "${VERIFIED_WASM_TARGET_BRICK:-}" ]]; then
  if python3 - "$REPO_ROOT" "$VERIFIED_WASM_TARGET_BRICK" << 'PYCHK'
import json, sys
from pathlib import Path
root, bid = Path(sys.argv[1]), sys.argv[2]
locks_p = root / "verifier/locks.json"
bm_p = root / "bricks/manifest.json"
if locks_p.is_file() and bm_p.is_file():
    locks = json.loads(locks_p.read_text(encoding="utf-8"))
    bm = json.loads(bm_p.read_text(encoding="utf-8"))
    day0 = (locks.get("day0_bricks_immutable") or {}).get(bid) or {}
    cur = next((b for b in bm.get("bricks", []) if isinstance(b, dict) and b.get("id") == bid), None)
    if cur is not None:
        r_cur = int(cur.get("lifecycle", {}).get("optimise", {}).get("current_rung", 0))
        r_day0 = int(day0.get("day0_current_rung", 0))
        if r_cur > r_day0:
            sys.exit(0)
sys.exit(1)
PYCHK
  then
    EXTRA_ARGS+=("--target-brick" "$VERIFIED_WASM_TARGET_BRICK")
  fi
fi

set +e
python3 "$REPO_ROOT/verifier/verify_submission.py" \
  --repo-root "$REPO_ROOT" \
  --mode auto \
  --metric-backend cachegrind \
  --fuzz-count "$FUZZ_COUNT" \
  "${EXTRA_ARGS[@]}" \
  "$@" \
  --json-out "$TMP_JSON" >"$TMP_LOG" 2>&1
RC=$?
set -e

if [[ "$RC" -ne 0 || ! -s "$TMP_JSON" ]]; then
  cat "$TMP_LOG" >&2
  exit "${RC:-1}"
fi

python3 - "$TMP_JSON" << 'PYOUT'
import json, sys
from pathlib import Path

doc = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
if not doc.get("passed"):
    print(json.dumps(doc, indent=2), file=sys.stderr)
    sys.exit(1)

rg = doc.get("gates", {}).get("deterministic_ratchet", {})
score = int(rg.get("universal_score", 0))
mean_9 = int(rg.get("mean_9", rg.get("mean_8", 0)))
worst_9 = int(rg.get("worst_9", rg.get("worst_8", 0)))
worst_wl = str(rg.get("worst_workload", ""))
if score <= 0:
    print("error: missing positive universal_score in deterministic_ratchet report", file=sys.stderr)
    sys.exit(1)

wls = rg.get("workloads") or {}
parts = [f"{k}={v.get('score')}" for k, v in wls.items() if isinstance(v, dict)]
print(
    f"[eval-optimise] universal_score={score} mean_9={mean_9} worst_9={worst_9} ({worst_wl}) | " + " ".join(parts),
    file=sys.stderr,
)
print(f"NANOCLIMB_SCORE={score}")
PYOUT
