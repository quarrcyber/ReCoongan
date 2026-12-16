"""Module entry point; app.main dispatches automated start and the traditional CLI."""

from .app import main


if __name__ == "__main__":
    raise SystemExit(main())
