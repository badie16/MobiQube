"""Help view: usage guide, engine overview, connection info, and MCP setup."""
from __future__ import annotations

import sys

from PyQt6.QtCore import QEvent
from PyQt6.QtGui import QPalette
from PyQt6.QtWidgets import QTextBrowser, QVBoxLayout, QWidget

from .. import get_version


def _mobiqube_command() -> str:
    """Best-effort path to invoke mobiqube (the frozen exe, or 'mobiqube')."""
    if getattr(sys, "frozen", False):
        return sys.executable
    return "mobiqube"


HELP_HTML = """
<style>
  body {{ font-family: 'Segoe UI', Arial, sans-serif; font-size: 13px; color: {text}; }}
  h2 {{ color: {link}; border-bottom: 1px solid {surface}; padding-bottom: 3px; }}
  h3, a {{ color: {link}; }}
  code, pre {{ background: {surface}; font-family: Consolas, monospace; }}
  pre {{ padding: 8px; }}
  table {{ border-collapse: collapse; }}
  td, th {{ border: 1px solid {surface}; padding: 4px 8px; text-align: left; }}
  th, .note {{ background: {surface}; }}
  .note {{ padding: 8px; }}
</style>

<p><a href="#start">Getting Started</a> · <a href="#source">Source Code</a> ·
<a href="#apk">APK Analysis</a> · <a href="#cli">CLI</a> ·
<a href="#requirements">Engine Requirements</a> ·
<a href="#troubleshooting">Troubleshooting</a> · <a href="#about">About</a></p>

<div class="note"><b>Authorised testing only.</b> Use mobiqube only on applications,
devices and networks you own or are explicitly permitted to test.</div>

<h2><a name="start"></a>Getting Started</h2>
<p>In <b>Projects</b>, open a source folder, an APK, or a saved report. A source folder
or APK opens its analysis view in the project workspace. Use <b>Engines</b> to check
what your installation can run.</p>

<h2><a name="source"></a>How to Analyze Source Code</h2>
<p>Choose <b>Open Folder</b>, select the root of an Android or React Native project,
then click <b>Scan</b>. Inspect individual findings and use <b>Rule Coverage</b>
and <b>Skipped Files</b> to check what was analyzed. Use <b>Save JSON</b> to save the
report for later comparison.</p>

<h2><a name="apk"></a>How to Analyze an APK</h2>
<p>Choose <b>Open APK</b>, then click <b>Analyze</b> in <b>APK Analysis</b>.
Use the report sections to inspect results such as findings, permissions, the certificate,
and the manifest. The <b>Files</b> section browses files listed in the report.</p>

<h3>Other workspace tools</h3>
<p>Open <b>Devices</b> from the left rail to see connected Android devices and emulator controls.
Use <b>Show Screen</b> to dock the device display beside the workspace. Session tools open below
the active page, so you can keep the device display visible while using them.</p>
<ol>
  <li><b>Frida hooks</b>: the <b>Frida Hooks</b> tab has 20+ inbuilt payloads.
      Pick one and run it on the built-in <b>simulator</b> (no device needed) or a
      connected device.</li>
  <li><b>One-Step Assessment</b> (Static tab) scans an app, collects its findings and
      generates a report in a single click. Every task the app runs is recorded on the
      <b>Activity</b> tab with its Output, Log and Parameters.</li>
  <li><b>Dynamic / Proxy / Network</b>: device instrumentation, traffic
      interception (including WireGuard), and interception-network setup.</li>
</ol>

<h2><a name="requirements"></a>Engine Requirements</h2>
<p>Open <b>Engines</b> to run the existing readiness checks and inspect the details
for each engine on this machine. The project workspace also displays connection
information in its status bar.</p>
<table>
  <tr><th>Item</th><th>Meaning</th></tr>
  <tr><td>SAST engine</td><td>MobSF analysis runs in-process. Ready means the bundled analyzer loaded.</td></tr>
  <tr><td>Device</td><td>Android devices are detected via
  <a href="https://developer.android.com/tools/adb">Android Debug Bridge (ADB)</a>.</td></tr>
  <tr><td>Frida / simulator</td><td>The built-in simulator is always ready; a real device enables live hooks.</td></tr>
  <tr><td>Workspace</td><td>Where reports, captures, certificates and logs are stored.</td></tr>
</table>

<h2>Android emulator: step by step</h2>
<p>The emulator controls in <b>Devices</b> run the Android SDK emulator, the same one Android
Studio uses. It opens in <b>its own window</b> where you see and use the phone. It
needs host virtualization (Linux <b>KVM</b>, Windows <b>WHPX/HAXM</b> or
<b>Hyper-V</b>, macOS <b>Hypervisor.framework</b>). The Android SDK and system image
download automatically on first use (a few GB).</p>
<ol>
  <li>Choose the <b>API level</b>, <b>image</b> and <b>ABI</b> (x86_64 is fastest), then
      click <b>Create device</b>. Only needed once per device.</li>
  <li>Click <b>Launch emulator</b>. The emulator window opens and Android boots. The app first
      checks that this PC can run an emulator (hardware virtualization); if not, it stops at once
      and shows the exact steps to enable it. <b>Check PC support</b> runs the same check on its
      own.</li>
  <li>Watch the <b>Activity</b> box (what is running and for how long) and the
      <b>Live log</b> (every line each step writes). The log is also saved to
      <code>logs/emulator.log</code> in your workspace; use <b>Open log file</b> or
      <b>Copy path</b> to share it if something hangs.</li>
  <li><b>Stop</b> closes the emulator; <b>Status</b> shows tool paths and whether it is
      running and rooted.</li>
</ol>
<p><b>Optional, for deeper testing:</b> open <b>Advanced: root and Xposed</b> to root the
device with <b>Magisk</b>, install <b>LSPosed</b> and common Xposed modules
(JustTrustMe, Inspeckage, HideMyApplist, ...), or run <b>Rooted all-in-one</b>.</p>
<p>Once the emulator is up, the other tabs work against it automatically: analyze in
<b>Static</b>, hook in <b>Frida Hooks</b> / <b>Dynamic</b>, grab databases in <b>App
Data</b>, and collect results in <b>Findings</b>.</p>

<h2>MCP server: how it is set up</h2>
<p>mobiqube ships a Model Context Protocol (MCP) server that exposes <b>every</b>
engine action as a tool, so an AI client (for example Claude) can drive the whole
toolkit. Tools are named <code>&lt;engine&gt;_&lt;action&gt;</code> (e.g.
<code>sast_scan</code>, <code>hooks_test</code>, and the one-step
<code>workflow_static_assessment</code>), plus <code>mobiqube_capabilities</code>
(full self-introspection), <code>mobiqube_preflight</code> and
<code>mobiqube_workspace</code>.</p>

<h3>How to set it up</h3>
<p>Run the server over stdio (default) or HTTP:</p>
<pre>{cmd} serve
{cmd} serve --transport http --port 8765</pre>

<p>Point an MCP client at it with a config like:</p>
<pre>{{
  "mcpServers": {{
    "mobiqube": {{
      "command": "{cmd_json}",
      "args": ["serve"]
    }}
  }}
}}</pre>

<p>For HTTP transport, connect the client to
<code>http://127.0.0.1:8765</code> instead. Once connected, ask the client to call
<code>mobiqube_capabilities</code> to discover the full tool surface, then
<code>mobiqube_preflight</code> to see what is ready.</p>

<h2><a name="cli"></a>CLI Documentation</h2>
<p>The same executable is also a CLI. Examples:</p>
<pre>{cmd} info
{cmd} preflight
{cmd} project scan ./android-project
{cmd} sast scan app.apk
{cmd} hooks test --template ssl-pinning-bypass --device-id sim</pre>
<p>Use <code>{cmd} --help</code> or append <code>--help</code> to a command group
to see the available options.</p>

<h2><a name="troubleshooting"></a>Troubleshooting</h2>
<p>If APK analysis cannot start, check the SAST entry in <b>Engines</b> for missing
MobSF dependencies. For a device connection, check the DAST details for ADB and
device detection. For report or log access, check the active workspace path in
<b>Settings</b> and make sure the directory is writable.</p>

<h2><a name="about"></a>About MobiQube</h2>
<p>MobiQube {version} is a mobile application security analysis toolkit. It includes
code originally developed by the MSRF project, adapted for MobiQube.
MobiQube is distributed under the
<a href="https://www.gnu.org/licenses/gpl-3.0.html">GNU GPL version 3 only</a>.
Bundled third-party tools retain their own licenses.</p>
"""


class HelpView(QWidget):
    def __init__(self) -> None:
        super().__init__()
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        self.browser = QTextBrowser()
        self.browser.setOpenExternalLinks(True)
        self.browser.document().setDocumentMargin(16)
        lay.addWidget(self.browser)
        self._render()

    def changeEvent(self, event: QEvent) -> None:
        super().changeEvent(event)
        if event.type() == QEvent.Type.PaletteChange:
            self._render()

    def _render(self) -> None:
        palette = self.palette()
        scroll = self.browser.verticalScrollBar()
        position = scroll.value()
        cmd = _mobiqube_command()
        self.browser.setHtml(
            HELP_HTML.format(
                version=get_version(),
                cmd=cmd,
                cmd_json=cmd.replace("\\", "\\\\"),
                text=palette.color(QPalette.ColorRole.Text).name(),
                link=palette.color(QPalette.ColorRole.Link).name(),
                surface=palette.color(QPalette.ColorRole.Button).name(),
            )
        )
        scroll.setValue(position)
