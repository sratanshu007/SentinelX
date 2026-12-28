from __future__ import annotations

import sys
from pathlib import Path

__version__ = "1.0.0"

for _parent in Path(__file__).resolve().parents:
    if (_parent / "services" / "detection").is_dir() and (_parent / "ml").is_dir():
        if str(_parent) not in sys.path:
            sys.path.insert(0, str(_parent))
        break
