# Hermetic VerifiedWasm Verifier Container (GitHub Actions `ubuntu-24.04` & `pnp.fun` RatchetV1 Compatible)
# Runs under `--network=none --read-only --tmpfs /tmp:rw,exec,size=4g --cap-drop=ALL --security-opt=no-new-privileges`
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    LC_ALL=C.UTF-8 \
    LANG=C.UTF-8 \
    RATTLE_HOME=/opt/rattle/rattle \
    RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    BAZELISK_HOME=/opt/bazelisk \
    PATH="/opt/rattle/bin:/usr/local/cargo/bin:/usr/local/bin:/usr/bin:/bin"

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
    && mkdir -p /opt/bazelisk \
    && USE_BAZEL_VERSION=9.3.1 /usr/local/bin/bazel --version \
    && chmod -R a+rX /opt/bazelisk \
    && rm -rf /var/lib/apt/lists/*

# Install Rust `stable` toolchain (matching workspace Cargo.lock) + clippy + musl target under world-readable /usr/local/{rustup,cargo}
RUN curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y \
      --no-modify-path \
      --default-toolchain stable \
      --profile minimal \
      --component clippy \
      --target x86_64-unknown-linux-musl \
    && chmod -R a+rX /usr/local/rustup /usr/local/cargo

# Bake immutable trusted verifier & lock manifest outside untrusted /workspace submission mount
COPY verifier/verify_submission.py verifier/locks.json /opt/verified-wasm-verifier/
RUN chmod -R a-w,a+rX /opt/verified-wasm-verifier

# Stage prebuilt Rattle + AnTT + x86-model SDK under /opt/rattle (read-only)
WORKDIR /workspace
ENTRYPOINT ["python3", "/opt/verified-wasm-verifier/verify_submission.py", "--locks-file", "/opt/verified-wasm-verifier/locks.json", "--repo-root", "/workspace"]
CMD ["--mode", "full", "--metric-backend", "cachegrind", "--fuzz-count", "10000"]
