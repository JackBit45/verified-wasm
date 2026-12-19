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
      libc6-dbg \
      musl-tools \
      python3 \
      valgrind \
      zstd \
    && curl -fsSL https://github.com/bazelbuild/bazelisk/releases/latest/download/bazelisk-linux-amd64 -o /usr/local/bin/bazel \
    && chmod 0755 /usr/local/bin/bazel \
    && rm -rf /var/lib/apt/lists/*

# Install Rust `stable` toolchain (matching workspace Cargo.lock) + clippy + musl target for Rattle/AnTT
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y \
      --default-toolchain stable \
      --profile minimal \
      --component clippy \
      --target x86_64-unknown-linux-musl

# Stage prebuilt Rattle + AnTT + x86-model SDK under /opt/rattle (read-only)
WORKDIR /workspace
ENTRYPOINT ["python3", "/workspace/verifier/verify_submission.py"]
CMD ["--mode", "full", "--metric-backend", "cachegrind", "--fuzz-count", "10000"]
