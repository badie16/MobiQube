"""PyInstaller entry point for the standalone mobiqube build.

Dual-purpose: with no arguments it launches the PyQt6 desktop GUI; with
arguments it behaves exactly like the ``mobiqube`` CLI (so the single bundled
executable is both the app and the command-line tool, and can also run the MCP
server via ``mobiqube serve``).
"""
import sys


def main() -> int:
    if len(sys.argv) > 1:
        from mobiqube.cli import run as run_cli

        run_cli()
        return 0
    from mobiqube.gui import run as run_gui

    return run_gui()


if __name__ == "__main__":
    sys.exit(main())
