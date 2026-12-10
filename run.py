"""Convenience entrypoint: `python run.py`."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from vpn_checker.cli import main

if __name__ == "__main__":
    main()
