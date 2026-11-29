#!/usr/bin/env python3
"""Executable entry point for HTTP Method Analyzer."""

from __future__ import annotations

import sys

from httpmethodanalyzer.cli import main
from httpmethodanalyzer.constants import VERSION as __version__  # noqa: F401

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\n[-] Interrupted by user.", file=sys.stderr)
        raise SystemExit(130)
