"""Allow ``python -m airlock.v2`` invocation."""

from __future__ import annotations

from airlock.v2.cli import main

if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
