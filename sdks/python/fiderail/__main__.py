"""Allow `python -m fiderail` execution of the FideRail CLI."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
