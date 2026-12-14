# syntax=docker/dockerfile:1.7
# SPECTRE Multi-Stage Rootless Container (ABI v1000 — Rust + Go + C++17 + Python)
# SPDX-License-Identifier: MIT

FROM debian:12.8-slim AS builder

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update -qq && \
    apt-get install -y --no-install-recommends \
      ca-certificates \
      g++ \
      golang-go \
      libssl-dev \
      python3 \
      python3-cryptography \
      python3-urllib3 \
      python3-yaml \
      rustc

WORKDIR /build
COPY agents ./agents
COPY config ./config
COPY core ./core
COPY plugins ./plugins
COPY ui ./ui
COPY CHANGELOG.md LICENSE README.md THIRD_PARTY_LICENSES.md \
     apex_gtk_app.py launch_apex.sh launch_spectre.sh spectre_cli.py spectre_studio.py ./

RUN g++ -O3 -Werror -Wall -Wextra -D_FORTIFY_SOURCE=2 -fstack-protector-strong \
      -std=c++17 -shared -fPIC -pthread core/native/*.cpp \
      -lssl -lcrypto -o core/native/libspectre_accel.so && \
    rustc --edition=2021 -C opt-level=3 -C strip=debuginfo --crate-type cdylib \
      core/native/spectre_rust_core.rs -o core/native/libspectre_rust_core.so && \
    (cd core/native && CGO_ENABLED=0 go build -ldflags="-s -w" -o spectre-intel-indexer .) && \
    (cd core/native && CGO_ENABLED=0 go build -ldflags="-s -w" -o spectre-agent ./cmd/spectre-agent) && \
    mkdir -p intel workspaces reports && \
    python3 spectre_cli.py --rebuild-intel >/dev/null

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

USER 65532:65532

EXPOSE 8480 8443

HEALTHCHECK --interval=30s --timeout=8s --start-period=5s --retries=3 \
  CMD ["python3", "/opt/spectre/spectre_cli.py", "--doctor"]

ENTRYPOINT ["python3", "/opt/spectre/spectre_cli.py"]
CMD ["--doctor"]
