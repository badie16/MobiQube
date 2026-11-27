# MobiQube

![Python](https://img.shields.io/badge/python-3.12%2B-blue)
[![License](https://img.shields.io/badge/license-GPL--3.0-green)](LICENSE)

MobiQube is a desktop and command-line toolkit for mobile application security assessment.

The CLI and Desktop have been validated on Windows. Android source checks and remediation comparison are planned. See the [implementation status](docs/IMPLEMENTATION_STATUS.md).

```bash
python -m pip install -e '.[gui,qr,dev]'
mobiqube --help
mobiqube version
mobiqube preflight
mobiqube ui
```

The Windows 10 Desktop was verified with PyQt6 6.8.1 and Qt 6.8.2. If Qt fails to load on that host, install the verified versions with `python -m pip install PyQt6==6.8.1 PyQt6-Qt6==6.8.2`.

MobiQube uses the `MOBIQUBE_*` environment variable prefix and a separate per-user workspace. To use an existing workspace, pass its path with `--workspace`.

The installer and portable bundle definitions are in `packaging/` and have not been validated as releases.

## Highlights

- Engines expose `@action` methods through a shared registry. The CLI and MCP enumerate actions from that registry. Desktop features use dedicated Qt views.
- Cross-platform. Linux, macOS, and Windows. Tools are discovered on `PATH`, the workspace uses OS-appropriate directories via `platformdirs`, and every subprocess is invoked shell-free.
- Three front-ends, one core. A PyQt6 desktop app (`mobiqube ui`), a rich CLI, and a FastMCP server, all over the same engine layer.
- A library of 20+ inbuilt Frida hooks that run with one click or one command. SSL/root/anti-Frida/biometric bypasses plus monitors for crypto, keystore, SharedPreferences, SQLite, file I/O, clipboard, HTTP, intents, and logcat. You never write JavaScript unless a target is truly custom.
- Dynamic analysis anywhere. Wire a device into your interception network over Wi-Fi, USB (`adb reverse`), or a WireGuard tunnel so a physical device on any network routes its traffic back to your host.
- Built-in simulator. Generate and test payloads with nothing external attached (no emulator, SDK, or device).

## Engines

| Engine | Backend | What it does |
|--------|---------|--------------|
| `sast` | MobSF | Manage a native MobSF server; upload and statically scan APK/IPA/APPX; pull JSON/scorecard/PDF reports. |
| `dast` | MobSF + Frida | MobSF dynamic analysis; enumerate Frida devices/processes/apps; provision frida-server on demand. |
| `hooks` | Frida | 20+ inbuilt Frida hooks; generate and test payloads against a dummy app (DIVA) or a real device. |
| `runtime` | objection | Runtime exploration: SSL-pinning/root bypass, keystore and class listing, arbitrary commands. |
| `proxy` | mitmproxy | Capture traffic (regular/transparent/socks/upstream/wireguard); decode flows to JSON. |
| `network` | adb + mitmproxy | Set up the DAST network anywhere: host IPs, CA install, device proxy, WireGuard tunnel. |
| `sim` | built-in | A self-contained DIVA-like device and Frida-script simulator; generate and test payloads with nothing external attached. |
| `emulator` | Android SDK | Create a virtual device and launch the normal Android emulator in its own window (like Android Studio), with every step streamed to a live log. Optional: root with Magisk, LSPosed and common Xposed modules. Needs host virtualization. |
| `appdata` | adb + sqlite | Grab a running app's databases and shared_prefs (from a device or the simulator sample data) and open them (SQLite tables/rows, XML). |
| `findings` | built-in | Central store of all findings; auto-imports static-analysis results, accepts custom findings, and generates reports in PDF/HTML/XLSX/CSV/JSON/Markdown. |

## Requirements

- Python 3.12+
- Python dependencies install automatically (`pip install -e .`).
- External tools discovered on `PATH` (install what you need): `adb` (Android platform-tools) for device engines; `wkhtmltopdf` for MobSF PDF reports (optional). `frida`, `objection`, and `mitmproxy` install as Python dependencies (extras below).

## Install

From this project root (inside your virtualenv):

```bash
pip install -e ".[all,dev]"      # toolkit + GUI + frida/objection/mitmproxy/qr + dev tools
```

Minimal install (no heavy backends):

```bash
pip install -e .
```

MobSF is optional and can be installed with the `mobsf` extra in the same environment.

## Quick start

```bash
mobiqube info
mobiqube preflight
mobiqube preflight findings
```

Identify a source project or APK before choosing an analysis engine.

```bash
mobiqube project detect ./android-project
mobiqube project detect ./app.apk
```

Detection returns JSON with the input path, kind, observed Android source languages and evidence paths. React Native is identified from a `react-native` dependency in the root `package.json`. Native Android detection uses conventional manifests and Kotlin or Java files in the corresponding module's source tree. APK detection checks for a ZIP containing the Android manifest. Detection runs locally without executing Gradle or starting an analysis.

```bash
mobiqube project scan ./android-project
```

The local source scan reports explicit `android:debuggable="true"` in root, main and release manifests, and cleartext HTTP literals in Kotlin, Java and React Native source files. Each result includes a rule ID, path, line and remediation. HTTP literals are potential findings. The scan skips known loopback and emulator host aliases and does not resolve Gradle variants, interpolated URLs or runtime traffic. The JSON also lists unreadable files and manifests it could not parse.

The versioned JSON report includes summary counts and `rules` with coverage and OWASP references. Coverage states are `executed`, `partial`, `skipped` and `not_applicable`. Each `finding_id` follows the rule, relative path and matched signal, so line changes and moving the root directory preserve it. Renaming a scanned file or changing the matched content can change its ID. The OWASP links describe related checks and controls. Verifying compliance requires additional evidence.

For React Native, the scanner also checks for direct logging of local variables read from sensitive AsyncStorage keys. It recognizes a narrow source pattern and reports potential findings. Indirect flows, custom loggers and interpolated arguments require separate review.

Compare two saved UTF-8 scan reports with `mobiqube project compare before.json after.json`. The comparison distinguishes `new`, `persisting`, `not_detected` and `not_tested`. Rule coverage and skipped files affect the result. A separate verification test can confirm a remediation.

In the Desktop **Source Scan** tab, choose a directory, run the scan and optionally save the same JSON report used by the CLI.

## Desktop app

A cross-platform PyQt6 GUI over the same engines:

```bash
pip install -e ".[gui]"      # or ".[all]"
mobiqube ui                      # launches the desktop app
```

Tabs: Dashboard (engine readiness), Static (every MobSF analyzer as tables, plus an internal file browser), Frida Hooks (one-click inbuilt hook library, run on the built-in simulator or a real device), Dynamic (150+ techniques), Emulator (the normal Android emulator in its own window, with an activity bar and live log), App Data (grab and open app databases), Proxy, Network, Findings (all results plus your own, exported as PDF/HTML/XLSX/CSV/JSON/Markdown) and Help. Light, dark or system theme from View > Theme. Every action runs on a worker thread so the UI never freezes.

## MCP server

Run the server so an MCP client (for example Claude) can drive the whole toolkit:

```bash
mobiqube serve                       # stdio (default)
mobiqube serve --transport http --port 8765
```

Each engine action is exposed as a tool named `<engine>_<action>` (for example `sast_scan`, `hooks_test`, `network_setup_anywhere`), plus `mobiqube_preflight` and `mobiqube_version`.

Example MCP client config (stdio):

```json
{
  "mcpServers": {
    "mobiqube": { "command": "mobiqube", "args": ["serve"] }
  }
}
```

## Configuration

Resolved in order: explicit args, then `MOBIQUBE_*` env vars, then a TOML config file, then defaults. The default config path is the per-user config dir (see `mobiqube info`).

```toml
# config.toml
workspace = "~/.local/share/mobiqube"
log_level = "INFO"

[mobsf]
url = "http://127.0.0.1:8000"
port = 8000
# api_key = "..."   # otherwise auto-generated and persisted
# Slim/offline profile (defaults shown): fast startup, no runtime downloads, system jadx, headless REST-only.
offline_profile = true
use_system_jadx = true
api_only = true
disable_authentication = true
async_analysis = false
domain_malware_scan = false
vt_enabled = false

[proxy]
mode = "regular"        # regular | transparent | wireguard | socks5 | upstream
listen_port = 8080
wireguard_port = 51820

[frida]
server_dir = "../Frida"  # holds frida-server-* binaries for provisioning
```

Point mobiqube at it with `mobiqube -c ./config.toml ...` or `MOBIQUBE_CONFIG=./config.toml`.

## Extending mobiqube (adding a new engine)

```python
from mobiqube.engines.base import Engine, action
from mobiqube.registry import register

@register
class MyEngine(Engine):
    name = "myengine"
    summary = "What it does."

    @action("Do the thing.")
    def do_thing(self, target: str, count: int = 1) -> dict:
        return {"target": target, "count": count}
```

Register the module in `mobiqube/registry.py::_load_builtins` (or load it as a plugin). It now appears in `mobiqube info`, gets a CLI subcommand (`mobiqube myengine do-thing`), and an MCP tool (`myengine_do_thing`), after registration. Desktop views are wired separately.

## Development

```bash
pip install -e ".[gui,dev]"
ruff check src tests
QT_QPA_PLATFORM=offscreen pytest -q
```

## License and third-party tools

mobiqube is released under GPL-3.0-only (it integrates GPL-licensed MobSF). The wrapped tools keep their own licenses: MobSF (GPL-3.0), Frida (wxWindows), objection (GPL-3.0), mitmproxy (MIT). Installing and using them is your responsibility.
