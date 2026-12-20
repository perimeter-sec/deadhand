#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Reproducible DEADHAND public benchmark runner.
# Runs the offline multi-domain precision/recall/RSS evaluation by default,
# and optionally starts the local Docker Compose benchmark targets.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

WITH_DOCKER=0
WITH_COMPETITORS=0
WITH_INDUSTRY_6=0
for arg in "$@"; do
  case "${arg}" in
    --with-docker-targets) WITH_DOCKER=1 ;;
    --external-competitors) WITH_COMPETITORS=1 ;;
    --industry-6) WITH_INDUSTRY_6=1 ;;
  esac
done

echo "[1/2] Running deterministic native kernel Precision / Recall / RSS evaluation..."
python3 "${SCRIPT_DIR}/evaluate_precision_recall.py"

echo "[2/2] Running 1 MB native kernel micro-benchmark (--benchmark)..."
python3 "${REPO_ROOT}/deadhand_cli.py" --benchmark

if [[ "${WITH_INDUSTRY_6}" -eq 1 ]]; then
  echo "[Industry-6] Running Mandatory 6-Benchmark Sequential Industry Gauntlet..."
  PYTHONPATH="${REPO_ROOT}" python3 "${SCRIPT_DIR}/run_industry_6_gauntlet.py"
fi

if [[ "${WITH_COMPETITORS}" -eq 1 ]]; then
  echo "[Competitors] Running live Docker head-to-head benchmarks (Aqua Trivy, Nuclei + Juice Shop, Semgrep OSS)..."
  PYTHONPATH="${REPO_ROOT}" python3 "${SCRIPT_DIR}/run_real_external_benchmarks.py"
fi

if [[ "${WITH_DOCKER}" -eq 1 ]]; then
  echo "[Docker] Launching local loopback targets from benchmarks/docker-compose.benchmarks.yml..."
  docker compose -f "${SCRIPT_DIR}/docker-compose.benchmarks.yml" up -d
  trap 'docker compose -f "${SCRIPT_DIR}/docker-compose.benchmarks.yml" down' EXIT
  sleep 5
  python3 "${REPO_ROOT}/deadhand_cli.py" --target http://127.0.0.1:13000 --profile deep_web_dast --mode full
fi
