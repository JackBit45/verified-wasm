#!/usr/bin/env bash
# Packages a pre-bootstrapped Rattle + AnTT + x86-model SDK directory (strictly read-only)
# into a self-contained `rattle-sdk-linux-x86_64.tar.zst` (+ `.sha256` sidecar) for fast
# restoration on standard 4-vCPU / 16 GiB GitHub Actions `ubuntu-24.04` CI runners.
#
# Usage:
#   ./scripts/package_rattle_sdk.sh [--sdk-root DIR] [--out FILE]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
SDK_ROOT="${RATTLE_SDK_ROOT:-}"
OUT_FILE=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --sdk-root)
      [[ $# -ge 2 ]] || { echo "error: --sdk-root requires an argument" >&2; exit 2; }
      SDK_ROOT="$2"
      shift 2
      ;;
    --out|-o)
      [[ $# -ge 2 ]] || { echo "error: --out requires an argument" >&2; exit 2; }
      OUT_FILE="$2"
      shift 2
      ;;
    --help|-h)
      sed -n '2,8p' "${BASH_SOURCE[0]}" | sed 's/^# \?//'
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [[ -z "$SDK_ROOT" ]]; then
  if [[ -n "${RATTLE_HOME:-}" && -f "${RATTLE_HOME}/MODULE.bazel" ]]; then
    SDK_ROOT="$(cd "${RATTLE_HOME}/.." && pwd -P)"
  elif [[ -L "$REPO_ROOT/.rattle-sdk" && -f "$REPO_ROOT/.rattle-sdk/MODULE.bazel" ]]; then
    SDK_ROOT="$(cd "$(readlink -f "$REPO_ROOT/.rattle-sdk")/.." && pwd -P)"
  elif [[ -d "/opt/rattle/rattle" ]]; then
    SDK_ROOT="/opt/rattle"
  elif [[ -d "$HOME/Dev/rattle/rattle" ]]; then
    SDK_ROOT="$(cd "$HOME/Dev/rattle" && pwd -P)"
  else
    echo "error: could not locate Rattle SDK root; pass --sdk-root <dir>" >&2
    exit 1
  fi
else
  SDK_ROOT="$(cd "$SDK_ROOT" && pwd -P)"
fi

if [[ -z "$OUT_FILE" ]]; then
  OUT_FILE="$REPO_ROOT/.cache/rattle-sdk-linux-x86_64.tar.zst"
fi

mkdir -p "$(dirname "$OUT_FILE")"
OUT_DIR="$(cd "$(dirname "$OUT_FILE")" && pwd -P)"
OUT_FILE="$OUT_DIR/$(basename "$OUT_FILE")"

command -v zstd >/dev/null 2>&1 || { echo "error: zstd is required (sudo apt-get install -y zstd)" >&2; exit 1; }
command -v tar >/dev/null 2>&1 || { echo "error: tar is required" >&2; exit 1; }

# Validate read-only source SDK completeness
[[ -f "$SDK_ROOT/rattle/MODULE.bazel" ]] || { echo "error: missing $SDK_ROOT/rattle/MODULE.bazel" >&2; exit 1; }
[[ -x "$SDK_ROOT/rattle/build/rattle" ]] || {
  echo "error: missing bootstrapped compiler $SDK_ROOT/rattle/build/rattle (run ./bootstrap.sh on a >=32 GiB machine first)" >&2
  exit 1
}
for req_build_dir in call-table compiler mounts x86-model; do
  [[ -d "$SDK_ROOT/rattle/build/$req_build_dir" ]] || {
    echo "error: missing generated directory $SDK_ROOT/rattle/build/$req_build_dir" >&2
    exit 1
  }
done
[[ -d "$SDK_ROOT/x86-model" ]] || { echo "error: missing $SDK_ROOT/x86-model" >&2; exit 1; }
for req_antt in Cargo.toml Cargo.lock crates kernels lib port; do
  [[ -e "$SDK_ROOT/antt/$req_antt" ]] || { echo "error: missing $SDK_ROOT/antt/$req_antt" >&2; exit 1; }
done

ANTT_BIN=""
ANTT_CORE_BIN=""
for cand_dir in "$SDK_ROOT/antt/target/release" "$SDK_ROOT/bin" "$SDK_ROOT/rattle/build/cargo/release"; do
  [[ -z "$ANTT_BIN" && -x "$cand_dir/antt" ]] && ANTT_BIN="$cand_dir/antt" || true
  [[ -z "$ANTT_CORE_BIN" && -x "$cand_dir/antt-core" ]] && ANTT_CORE_BIN="$cand_dir/antt-core" || true
done
[[ -n "$ANTT_BIN" && -n "$ANTT_CORE_BIN" ]] || {
  echo "error: missing compiled release binaries antt / antt-core under $SDK_ROOT" >&2
  exit 1
}

# Refuse to fill constrained filesystems (require >= 2 GiB free on target directory)
FREE_KIB="$(df -Pk "$OUT_DIR" | awk 'NR==2 {print $4}')"
if [[ "${FREE_KIB:-0}" -lt 2097152 ]]; then
  echo "error: target directory $OUT_DIR has < 2 GiB free (${FREE_KIB} KiB); choose --out on a larger volume" >&2
  exit 1
fi

STAGE_DIR="$(mktemp -d "$OUT_DIR/.rattle-sdk-stage.XXXXXX")"
cleanup() {
  rm -rf "$STAGE_DIR"
}
trap cleanup EXIT

echo "Staging read-only Rattle SDK from $SDK_ROOT ..."
mkdir -p "$STAGE_DIR/rattle" "$STAGE_DIR/antt/target/release" "$STAGE_DIR/x86-model" "$STAGE_DIR/bin"

# 1. Copy rattle/ (excluding any transient bootstrap stage1..5 or build/cargo scratch)
for entry in "$SDK_ROOT/rattle"/* "$SDK_ROOT/rattle"/.[!.]*; do
  [[ -e "$entry" || -L "$entry" ]] || continue
  base="$(basename "$entry")"
  [[ "$base" == ".git" || "$base" == "build" ]] && continue
  cp -a --no-preserve=xattr "$entry" "$STAGE_DIR/rattle/$base"
done
mkdir -p "$STAGE_DIR/rattle/build"
install -m 0755 "$SDK_ROOT/rattle/build/rattle" "$STAGE_DIR/rattle/build/rattle"
for bdir in call-table compiler mounts x86-model; do
  cp -a --no-preserve=xattr "$SDK_ROOT/rattle/build/$bdir" "$STAGE_DIR/rattle/build/$bdir"
done

# 2. Copy x86-model/ (excluding .git)
for entry in "$SDK_ROOT/x86-model"/* "$SDK_ROOT/x86-model"/.[!.]*; do
  [[ -e "$entry" || -L "$entry" ]] || continue
  base="$(basename "$entry")"
  [[ "$base" == ".git" ]] && continue
  cp -a --no-preserve=xattr "$entry" "$STAGE_DIR/x86-model/$base"
done

# 3. Copy required antt/ sources, stdlib/ports, and prebuilt release binaries (omitting intermediate target/ & mathlib/)
for item in Cargo.toml Cargo.lock rust-toolchain.toml LICENSE NOTICE.md README.md crates kernels lib port third_party; do
  if [[ -e "$SDK_ROOT/antt/$item" || -L "$SDK_ROOT/antt/$item" ]]; then
    cp -a --no-preserve=xattr "$SDK_ROOT/antt/$item" "$STAGE_DIR/antt/$item"
  fi
done
install -m 0755 "$ANTT_BIN" "$STAGE_DIR/antt/target/release/antt"
install -m 0755 "$ANTT_CORE_BIN" "$STAGE_DIR/antt/target/release/antt-core"

# 4. Convenience /opt/rattle/bin symlinks
ln -snf ../antt/target/release/antt "$STAGE_DIR/bin/antt"
ln -snf ../antt/target/release/antt-core "$STAGE_DIR/bin/antt-core"
ln -snf ../rattle/build/rattle "$STAGE_DIR/bin/rattle"

# 5. Audit staged symlinks: ban absolute host paths and broken links
while IFS= read -r -d '' link; do
  target="$(readlink "$link")"
  if [[ "$target" == /* ]]; then
    echo "error: staged symlink $link points to absolute host path $target" >&2
    exit 1
  fi
  if [[ ! -e "$link" ]]; then
    echo "error: staged symlink $link -> $target is broken" >&2
    exit 1
  fi
done < <(find "$STAGE_DIR" -type l -print0)

echo "Compressing $OUT_FILE (zstd) ..."
TAR_FLAGS=()
if tar --no-xattrs --version >/dev/null 2>&1; then
  TAR_FLAGS+=(--no-xattrs)
fi
tar "${TAR_FLAGS[@]}" -C "$STAGE_DIR" -cf - rattle antt x86-model bin | zstd -T0 -15 -q -f -o "$OUT_FILE"

SHA256="$(sha256sum "$OUT_FILE" | awk '{print $1}')"
printf '%s  %s\n' "$SHA256" "$(basename "$OUT_FILE")" > "${OUT_FILE}.sha256"
SIZE_HR="$(du -h "$OUT_FILE" | awk '{print $1}')"

cat <<EOF
Packaged pre-bootstrapped Rattle SDK:
  Archive : $OUT_FILE ($SIZE_HR)
  SHA-256 : $SHA256
  Sidecar : ${OUT_FILE}.sha256

To publish for GitHub Actions ubuntu-24.04 CI runners:
  gh release create rattle-sdk-v1 "$OUT_FILE" "${OUT_FILE}.sha256" \
    --title "Pre-bootstrapped Rattle + AnTT + x86-model SDK (Linux x86_64)" \
    --notes "SHA-256: $SHA256"
EOF
