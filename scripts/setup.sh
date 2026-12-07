#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if ! command -v uv >/dev/null 2>&1; then
  echo "Error: uv is required. Install it from https://docs.astral.sh/uv/" >&2
  exit 1
fi

echo "==> Creating .venv and installing Python dependencies via uv..."
uv sync

echo "==> Installing spaCy models (en_core_web_sm ~15MB, zh_core_web_sm ~76MB)..."
uv pip install \
  https://github.com/explosion/spacy-models/releases/download/en_core_web_sm-3.8.0/en_core_web_sm-3.8.0-py3-none-any.whl \
  https://github.com/explosion/spacy-models/releases/download/zh_core_web_sm-3.8.0/zh_core_web_sm-3.8.0-py3-none-any.whl

echo "==> Verifying Presidio worker startup..."
.venv/bin/python -c "from server.server import PresidioService; s = PresidioService(); s.warmup(); print('Ready languages:', s.languages)"

echo ""
echo "Setup complete! Load the mod for a single session with:"
echo "  claude --plugin-dir \"$ROOT_DIR\""
