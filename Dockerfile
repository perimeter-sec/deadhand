# syntax=docker/dockerfile:1.7
# SPECTRE Multi-Stage Rootless Container (ABI v1000 — Rust tree-sitter + Go CGO=0 + C++17 + Python)
# SPDX-License-Identifier: MIT

FROM rust:1.85.0-slim-bookworm AS rust-builder

ENV DEBIAN_FRONTEND=noninteractive \
    CARGO_TARGET_DIR=/tmp/spectre_cargo_target

RUN apt-get update -qq && \
    apt-get install -y --no-install-recommends \
      ca-certificates \
      gcc \
      libc6-dev

WORKDIR /rustbuild
COPY core/native ./core/native

RUN cargo build --release --locked --manifest-path core/native/Cargo.toml && \
    cp /tmp/spectre_cargo_target/release/libspectre_rust_core.so /rustbuild/libspectre_rust_core.so

FROM golang:1.22.10-bookworm AS go-builder

WORKDIR /gobuild
COPY core/native ./core/native

RUN cd core/native && \
    CGO_ENABLED=0 go build -ldflags="-s -w" -o /gobuild/spectre-intel-indexer . && \
    CGO_ENABLED=0 go build -ldflags="-s -w" -o /gobuild/spectre-agent ./cmd/spectre-agent

FROM debian:12.8-slim AS builder

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update -qq && \
    apt-get install -y --no-install-recommends \
      ca-certificates \
      g++ \
      libssl-dev \
      python3 \
      python3-cryptography \
      python3-urllib3 \
      python3-yaml

WORKDIR /build
COPY agents ./agents
COPY config ./config
COPY core ./core
COPY plugins ./plugins
COPY schemas ./schemas
COPY ui ./ui
COPY CHANGELOG.md LICENSE README.md THIRD_PARTY_LICENSES.md \
     apex_gtk_app.py launch_apex.sh launch_spectre.sh spectre_cli.py spectre_studio.py ./
COPY --from=rust-builder /rustbuild/libspectre_rust_core.so ./core/native/libspectre_rust_core.so
COPY --from=go-builder /gobuild/spectre-intel-indexer ./core/native/spectre-intel-indexer
COPY --from=go-builder /gobuild/spectre-agent ./core/native/spectre-agent

RUN g++ -O3 -Werror -Wall -Wextra -D_FORTIFY_SOURCE=2 -fstack-protector-strong \
      -std=c++17 -shared -fPIC -pthread core/native/*.cpp \
      -lssl -lcrypto -o core/native/libspectre_accel.so && \
    mkdir -p intel workspaces reports && \
    (./core/native/spectre-intel-indexer sync-db --intel-db intel/spectre_intel.db || echo "[BOOTSTRAP] Using embedded clean-room seed") && \
    python3 spectre_cli.py --intel-status >/dev/null && \
    python3 -c 'b=open("intel/spectre_intel.db","rb").read(24); assert b[18:20]==b"\x01\x01", list(b[18:20])'

FROM debian:12.8-slim AS runtime

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    XDG_DATA_HOME=/home/spectre/.local/share

RUN apt-get update -qq && \
    apt-get install -y --no-install-recommends \
      ca-certificates \
      libssl3 \
      openssh-client \
      python3 \
      python3-cryptography \
      python3-urllib3 \
      python3-yaml && \
    groupadd -g 65532 spectre && \
    useradd -u 65532 -g 65532 -m -d /home/spectre -s /usr/sbin/nologin spectre && \
    install -d -m 0700 -o 65532 -g 65532 \
      /home/spectre/.local/share/spectre-recon/workspaces \
      /home/spectre/.local/share/spectre-recon/reports \
      /home/spectre/.local/share/spectre-recon/config

WORKDIR /opt/spectre
COPY --from=builder /build /opt/spectre
RUN ln -sfn /opt/spectre/launch_spectre.sh /usr/local/bin/spectre && \
    ln -sfn /opt/spectre/spectre_cli.py /usr/local/bin/spectre-cli && \
    ln -sfn /opt/spectre/core/native/spectre-intel-indexer /usr/local/bin/spectre-core && \
    ln -sfn /opt/spectre/core/native/spectre-agent /usr/local/bin/spectre-agent

USER 65532:65532

EXPOSE 8480 8443

HEALTHCHECK --interval=30s --timeout=8s --start-period=5s --retries=3 \
  CMD ["python3", "/opt/spectre/spectre_cli.py", "--doctor"]

ENTRYPOINT ["python3", "/opt/spectre/spectre_cli.py"]
CMD ["--doctor"]
