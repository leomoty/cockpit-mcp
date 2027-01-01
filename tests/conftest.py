import sys
from pathlib import Path

# tests/ lives next to cockpit_mcp.py; put the repo root on sys.path so
# `import cockpit_mcp` works without a pyproject / editable install.
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
