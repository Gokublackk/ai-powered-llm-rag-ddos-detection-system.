#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../backend"
python -m app.rag.knowledge_base.build_index
