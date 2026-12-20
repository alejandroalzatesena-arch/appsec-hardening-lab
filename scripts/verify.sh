#!/usr/bin/env bash
# Uso exclusivo en local / autorizado.
set -euo pipefail
cd "$(dirname "$0")/.."
docker compose --profile verify run --rm verify
