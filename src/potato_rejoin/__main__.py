"""Module entrypoint for `python -m potato_rejoin`."""

from __future__ import annotations

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
