"""Ensure repo root and backend/ are on sys.path whether pytest runs from root or backend/."""

import sys
from pathlib import Path

BACKEND_DIR = str(Path(__file__).resolve().parents[1])
REPO_ROOT = str(Path(__file__).resolve().parents[2])
for path in (REPO_ROOT, BACKEND_DIR):
    if path not in sys.path:
        sys.path.insert(0, path)
