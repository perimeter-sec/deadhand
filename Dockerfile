# syntax=docker/dockerfile:1.7
# DEADHAND Multi-Stage Rootless Container (ABI v1000 — Rust tree-sitter + Go CGO=0 + C++17 + Python)
# SPDX-License-Identifier: MIT

FROM rust:1.85.0-slim-bookworm AS rust-builder

ENV DEBIAN_FRONTEND=noninteractive \
    CARGO_TARGET_DIR=/tmp/deadhand_cargo_target

RUN apt-get update -qq && \
    apt-get install -y --no-install-recommends \
      ca-certificates \
      gcc \
      libc6-dev

WORKDIR /rustbuild
COPY core/native ./core/native

RUN cargo build --release --locked --manifest-path core/native/Cargo.toml && \
    cp /tmp/deadhand_cargo_target/release/libdeadhand_rust_core.so /rustbuild/libdeadhand_rust_core.so

FROM golang:1.22.10-bookworm AS go-builder

WORKDIR /gobuild
COPY core/native ./core/native

RUN cd core/native && \
    CGO_ENABLED=0 go build -ldflags="-s -w" -o /gobuild/deadhand-intel-indexer . && \
    CGO_ENABLED=0 go build -ldflags="-s -w" -o /gobuild/deadhand-agent ./cmd/deadhand-agent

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
     deadhand_gtk_app.py launch_studio.sh launch_deadhand.sh deadhand_cli.py deadhand_studio.py ./
COPY --from=rust-builder /rustbuild/libdeadhand_rust_core.so ./core/native/libdeadhand_rust_core.so
COPY --from=go-builder /gobuild/deadhand-intel-indexer ./core/native/deadhand-intel-indexer
COPY --from=go-builder /gobuild/deadhand-agent ./core/native/deadhand-agent

RUN g++ -O3 -Werror -Wall -Wextra -D_FORTIFY_SOURCE=2 -fstack-protector-strong \
      -std=c++17 -shared -fPIC -pthread core/native/*.cpp \
      -lssl -lcrypto -o core/native/libdeadhand_accel.so && \
    mkdir -p intel workspaces reports && \
    (./core/native/deadhand-intel-indexer sync-db --intel-db intel/deadhand_intel.db || echo "[BOOTSTRAP] Using embedded clean-room seed") && \
    python3 deadhand_cli.py --intel-status >/dev/null && \
    python3 -c 'b=open("intel/deadhand_intel.db","rb").read(24); assert b[18:20]==b"\x01\x01", list(b[18:20])'

FROM debian:12.8-slim AS runtime

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    XDG_DATA_HOME=/home/deadhand/.local/share

RUN apt-get update -qq && \
    apt-get install -y --no-install-recommends \
      ca-certificates \
      libssl3 \
      openssh-client \
      python3 \
      python3-cryptography \
      python3-urllib3 \
      python3-yaml && \
    groupadd -g 65532 deadhand && \
    useradd -u 65532 -g 65532 -m -d /home/deadhand -s /usr/sbin/nologin deadhand && \
    install -d -m 0700 -o 65532 -g 65532 \
      /home/deadhand/.local/share/deadhand/workspaces \
      /home/deadhand/.local/share/deadhand/reports \
      /home/deadhand/.local/share/deadhand/config

WORKDIR /opt/deadhand
COPY --from=builder /build /opt/deadhand
RUN ln -sfn /opt/deadhand/launch_deadhand.sh /usr/local/bin/deadhand && \
    ln -sfn /opt/deadhand/deadhand_cli.py /usr/local/bin/deadhand-cli && \
    ln -sfn /opt/deadhand/core/native/deadhand-intel-indexer /usr/local/bin/deadhand-core && \
    ln -sfn /opt/deadhand/core/native/deadhand-agent /usr/local/bin/deadhand-agent

USER 65532:65532

EXPOSE 8480 8443

HEALTHCHECK --interval=30s --timeout=8s --start-period=5s --retries=3 \
  CMD ["python3", "/opt/deadhand/deadhand_cli.py", "--doctor"]

ENTRYPOINT ["python3", "/opt/deadhand/deadhand_cli.py"]
CMD ["--doctor"]
