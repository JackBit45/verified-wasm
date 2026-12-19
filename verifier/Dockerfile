# Hermetic VerifiedWasm Verifier Container (GitHub Actions `ubuntu-24.04` & `pnp.fun` RatchetV1 Compatible)
# Runs under `--network=none --read-only --tmpfs /tmp:rw,exec,size=4g --cap-drop=ALL --security-opt=no-new-privileges`
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    LC_ALL=C.UTF-8 \
    LANG=C.UTF-8 \
    RATTLE_HOME=/opt/rattle/rattle \
    PATH="/opt/rattle/bin:/root/.cargo/bin:/usr/local/bin:/usr/bin:/bin"

RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential \
      ca-certificates \
      curl \
      git \
      python3 \
      valgrind \
    && rm -rf /var/lib/apt/lists/*

# Install Rust toolchain (for W3C `.wast` + 10,000-module `wasm-smith` differential oracle vs `wasmtime`)
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain 1.85.0 --profile minimal

# Stage prebuilt Rattle + AnTT + x86-model SDK under /opt/rattle (read-only)
# Build via: `./scripts/stage_ci_image.sh` or supply `RATTLE_IMAGE_TAR` in GitHub Actions cache.
WORKDIR /workspace
ENTRYPOINT ["python3", "/workspace/verifier/verify_submission.py"]
CMD ["--mode", "full", "--metric-backend", "cachegrind", "--fuzz-count", "10000"]
