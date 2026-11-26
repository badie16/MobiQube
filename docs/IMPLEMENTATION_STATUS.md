# MobiQube implementation status

| Phase | Status |
|---|---|
| 0 | Engine registry, CLI, Desktop and packaging definitions assessed. |
| 0.5 | Windows Python 3.12 environment stabilized with PyQt6 6.8.1 and Qt 6.8.2. |
| 1 | Root-level MobiQube project initialized, including the two Windows test corrections. The package, CLI, Desktop, MCP, workspace settings, logs, reports, application icon and packaging definitions use the MobiQube identity. |
| 2 | CLI project and APK detection, initial source checks, and versioned JSON reporting with stable finding IDs and OWASP references implemented. Desktop integration and validation on a real Android project are pending. |

The local `.venv` is excluded from Git.

The root Git repository was initialized on `main` without an upstream remote or inherited commits. The initial commit is pending because the workspace sandbox denied creation of `.git/index.lock` during staging.

Windows verification from the root checkout passed for editable installation, wheel build, `pip check`, Ruff, and `mobiqube --help`, `version`, `info`, `preflight findings` and `python -m mobiqube version`. The offscreen Desktop showed 13 tabs with the `MobiQube` window title and the new icon. The scoped pytest run produced 69 passed, 1 skipped for the missing sample APK, and 12 deselected. Windows installer and portable builds remain unverified.

The release entry points are `mobiqube`, `mobiqube-gui` and `mobiqube-mcp`. The runtime uses new `MOBIQUBE_*` environment variables and per-user settings. Existing workspace data remains in its original directory and can be selected explicitly with `--workspace`.
