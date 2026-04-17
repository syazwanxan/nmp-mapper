#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="/home/admin/xanderia-pro-ui"
VENV_DIR="${PROJECT_DIR}/.venv"

cd "${PROJECT_DIR}"
source "${VENV_DIR}/bin/activate"

exec uvicorn app.main:app --host 0.0.0.0 --port 8000
