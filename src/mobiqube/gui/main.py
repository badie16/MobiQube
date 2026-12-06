"""mobiqube desktop application (PyQt6): classic Windows-style shell.

A desktop application with a sidebar workspace and a status bar over the
mobiqube engines: a connection dashboard, static analysis (tabular, with an APK
file browser), the inbuilt Frida hook library, dynamic/device control, traffic
proxy, network setup and help (including MCP setup). Engine calls run
on worker threads so the UI stays responsive.
"""
from __future__ import annotations

import contextlib
import json
import shutil
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from PyQt6.QtCore import Qt, QThreadPool, QTimer, QUrl
from PyQt6.QtGui import QAction, QDesktopServices, QFont
from PyQt6.QtWidgets import (
    QApplication,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QDockWidget,
    QFileDialog,
    QFrame,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from .. import get_version
from ..config import Config, load_config
from ..finding_records import complete_report
from ..projects import Finding, Project, ProjectStore, ScanRecord, Target, finding_fingerprint
from ..registry import get_engine
from . import theme
from .activity import ActivityLog, ActivityView
from .appdata_view import AppDataView
from .compare_view import CompareView
from .dashboard_view import DashboardView
from .dast_view import DastView
from .desktop_shell import DesktopShell, WorkspacePages
from .emulator_screen import EmulatorScreen
from .emulator_view import EmulatorView
from .findings_view import FindingsView
from .form_scroll import FormScrollArea
from .help_view import HelpView
from .home_view import HomeView
from .hooks_view import HooksView
from .icon import app_icon, line_icon
from .project_overview import ProjectOverview
from .project_view import ProjectView
from .sast_view import SASTView
from .session_tools import EngineStatusPane
from .settings_view import SettingsView
from .source_file_view import SourceFileView
from .splash import StartupSplash
from .tool_window import ToolWindow
from .window_chrome import WindowButtons, WindowMenuBar
from .worker import Worker
from .workspace_sidebar import WorkspaceSidebar


class OutputPane(QPlainTextEdit):
    """Read-only monospace log pane."""

    def __init__(self) -> None:
        super().__init__()
        self.setReadOnly(True)
        self.setFont(QFont("Consolas", 10))

    def log(self, text: str) -> None:
        self.appendPlainText(text)

    def log_json(self, data: Any) -> None:
        self.appendPlainText(json.dumps(data, indent=2, default=str))

    def rule(self, title: str) -> None:
        self.appendPlainText(f"\n--- {title} " + "-" * max(0, 40 - len(title)))


def _button(text: str, primary: bool = False) -> QPushButton:
    b = QPushButton(text)
    if primary:
        b.setObjectName("primary")
    return b


class MainWindow(QMainWindow):
    def __init__(self, config: Config) -> None:
        super().__init__()
        self.setWindowFlag(Qt.WindowType.FramelessWindowHint)
        self.config = config
        self.pool = QThreadPool.globalInstance()
        self._engines: dict[str, Any] = {}
        self._busy = 0

        from PyQt6.QtCore import QSettings

        self._settings = QSettings()
        self.activity = ActivityLog(config.workspace)
        self.project_store = ProjectStore(config.workspace)
        with contextlib.suppress(Exception):
            self.project_store.migrate_legacy()
        self.current_project: Project | None = None
        # Map global activity ids to (project id, project activity entry id)
        # so the notifications menu can jump to the project-scoped row.
        self._task_activity: dict[int, tuple[str, str]] = {}

        self.setWindowTitle(
            f"MobiQube  {get_version()}"
        )
        self.setWindowIcon(app_icon())
        self.setAcceptDrops(True)  # drop an APK/IPA anywhere to analyse it
        self.resize(1180, 760)
        # Restore the last window size/position, if any (per-viewer convenience).
        geo = self._settings.value("geometry")
        if geo is not None:
            with contextlib.suppress(Exception):
                self.restoreGeometry(geo)

        self._build_menu()
        self._build_statusbar()

        self.tabs = WorkspacePages()
        self.tabs.setDocumentMode(False)

        self.sast_view = SASTView(self)
        self.findings_view = FindingsView(self)
        self.dashboard_view = DashboardView(self)
        self.home_view = HomeView(self)
        self.tabs.addTab(self.home_view, "Home")
        self.tabs.addTab(self.dashboard_view, "Dashboard")
        self.tabs.addTab(self.sast_view, "Static (SAST)")
        self.project_view = ProjectView(self)
        self.tabs.addTab(self.project_view, "Source Scan")
        self.dast_view = DastView(self)
        self.tabs.addTab(self.dast_view, "Dynamic (DAST)")
        self.emulator_view = EmulatorView(self)
        self.tabs.addTab(self.emulator_view, "Emulator")
        self.tabs.addTab(self.findings_view, "Findings")
        self.compare_view = CompareView(self)
        self.tabs.addTab(self.compare_view, "Compare")
        self.workflow_view = self._tab_workflow()
        self.tabs.addTab(self.workflow_view, "Workflow")
        self.activity_view = ActivityView(self)
        self.tabs.addTab(self.activity_view, "Activity")
        self.settings_view = SettingsView(self)
        self.tabs.addTab(self.settings_view, "Settings")
        self.source_file = SourceFileView()
        self.tabs.addTab(self.source_file, "Source File")
        session_tools = [
            ("Frida Hooks", "hook", HooksView(self)),
            ("Runtime", "terminal", EngineStatusPane(self, "runtime", "Objection readiness")),
            ("App Data", "database", AppDataView(self)),
            ("Proxy", "compare", self._tab_proxy()),
            ("Network", "globe", self._tab_network()),
            ("Simulator", "flask", EngineStatusPane(self, "sim", "Device simulator")),
        ]
        self.session_pages: dict[str, QWidget] = {}
        for title, _, pane in session_tools:
            page = FormScrollArea()
            page.setFrameShape(QFrame.Shape.NoFrame)
            page.setWidget(pane)
            page.protect_editors(pane)
            self.session_pages[title] = page
            self.tabs.addTab(page, title)
        self.project_overview = ProjectOverview(self)
        self.tabs.addTab(self.project_overview, "Project Overview")
        self.tabs.addTab(HelpView(), "Help")
        self._build_workspace(session_tools)

        # Dockable live emulator screen: side-by-side with the tabs, or floated
        # into its own window, so it stays usable while working in any tab.
        self.screen_dock = QDockWidget("Device Screen", self)
        self.screen_dock.setObjectName("emulator_screen_dock")
        self.screen_dock.setWidget(EmulatorScreen(self))
        self.screen_dock.setFeatures(
            QDockWidget.DockWidgetFeature.DockWidgetMovable
            | QDockWidget.DockWidgetFeature.DockWidgetFloatable
            | QDockWidget.DockWidgetFeature.DockWidgetClosable
        )
        self.addDockWidget(Qt.DockWidgetArea.RightDockWidgetArea, self.screen_dock)
        self.screen_dock.hide()
        toggle = self.screen_dock.toggleViewAction()
        toggle.setText("Device screen (side-by-side)")
        self._view_menu.addAction(toggle)

        # Background connection-info poll (quiet: no busy indicator, no flicker).
        self._conn_timer = QTimer(self)
        self._conn_timer.timeout.connect(self._refresh_connection)
        self._conn_timer.start(30000)
        self._refresh_connection()

    # -- infra -----------------------------------------------------------

    def _build_workspace(self, session_tools: list[tuple[str, str, QWidget]]) -> None:
        primary_views = {
            "Home": ("Projects", "source"),
            "Dashboard": ("Engines", "overview"),
            "Source Scan": ("Source Scan", "scan"),
            "Static (SAST)": ("APK Analysis", "cube"),
            "Findings": ("Findings", "alert"),
            "Compare": ("Compare", "stack"),
            "Dynamic (DAST)": ("Dynamic (DAST)", "play-circle"),
            "Emulator": ("Devices", "phone"),
            "Workflow": ("Workflow", "checklist"),
            "Activity": ("Activity", "activity"),
            "Settings": ("Settings", "settings"),
            "Source File": ("Source File", "source"),
            "Project Overview": ("Project Overview", "folder"),
            "Help": ("Help", "help"),
        }
        primary_views.update({title: (title, icon) for title, icon, _ in session_tools})
        views = {self.tabs.tabText(i): self.tabs.widget(i) for i in range(self.tabs.count())}
        primary = [(label, views[page], icon) for page, (label, icon) in primary_views.items()]
        self.workspace_sidebar = WorkspaceSidebar(self)
        self.shell = DesktopShell(self.tabs, primary, self.home_view, self.workspace_sidebar)
        self.setCentralWidget(self.shell)
        self._tool_windows: dict[QWidget, ToolWindow] = {
            self.settings_view: ToolWindow(self, self.settings_view, self.settings_view.content, "Settings"),
            self.dashboard_view: ToolWindow(self, self.dashboard_view, self.dashboard_view.content, "Engines"),
        }
        self.shell.toolRequested.connect(self._show_workspace_tool)
        self.shell.pageOpening.connect(self._restore_integrated_tool)
        self.shell.notification_menu.aboutToShow.connect(self._populate_notifications)
        self.shell.documentChanged.connect(self._update_workspace_breadcrumb)
        self.shell.workspaceEmptied.connect(self.show_project_overview)
        self.shell.documentChanged.connect(self._update_export_report_action)
        self.sast_view.resultsChanged.connect(self._update_export_report_action)
        for label, page in (
            ("Source Scan", self.project_view),
            ("APK Analysis", self.sast_view),
        ):
            self._scan_menu.addAction(label, lambda _checked=False, page=page: self.shell.open_page(page))
        self._scan_menu.addAction("Compare", self.open_comparison)
        run = self._scan_menu.addAction("Run Active Analysis", self._run_top_analysis)
        run.setShortcut("F5")
        workflow = self._scan_menu.addMenu("Workflow")
        workflow.addAction("APK Assessment", lambda: self.shell.open_page(self.workflow_view))
        recent_runs = workflow.addMenu("Recent Runs")
        recent_runs.aboutToShow.connect(lambda: self._populate_workflow_runs(recent_runs))
        self._window_menu.addAction("Welcome", lambda: self.shell.open_page(self.home_view))
        close_document = self._window_menu.addAction("Close Active Tab", self.shell.close_current)
        close_document.setShortcut("Ctrl+W")
        for label, page in (("Dynamic (DAST)", self.dast_view), ("Emulator", self.emulator_view)):
            self.advanced_menu.addAction(
                label, lambda _checked=False, page=page: self.shell.open_page(page)
            )
        self.advanced_menu.addSeparator()
        for label, page in self.session_pages.items():
            self.advanced_menu.addAction(
                label, lambda _checked=False, page=page: self.shell.open_page(page)
            )
        for field in (self.project_view.path, self.sast_view.path):
            field.textChanged.connect(self.workspace_sidebar.refresh)

        def update_chrome(home: bool) -> None:
            if home:
                self._close_tool_windows()
            for action in self.menuBar().actions():
                action.setVisible(not home)
            self.top_workspace_controls.setVisible(not home)
            self.statusBar().setVisible(not home)
            self.setWindowTitle("Welcome to MobiQube" if home else f"MobiQube  {get_version()}")

        self.shell.welcomeModeChanged.connect(update_chrome)
        update_chrome(self.shell.welcome_mode)

    def _update_export_report_action(self) -> None:
        self.export_report_action.setEnabled(
            self.shell.editor.currentWidget() is self.tabs
            and self.tabs.currentWidget() is self.sast_view
            and not self.sast_view.showing_applications
            and self.sast_view.loaded_report is not None
        )

    def _top_analysis_button(self) -> QPushButton | None:
        shell = getattr(self, "shell", None)
        if shell is None or shell.editor.currentWidget() is not self.tabs:
            return None
        if self.tabs.currentWidget() is self.sast_view and (
            self.sast_view.showing_applications or self.sast_view.overview_controls.isHidden()
        ):
            return None
        return {
            self.project_view: self.project_view.scan,
            self.sast_view: self.sast_view.scan_btn,
            self.compare_view: self.compare_view.run,
        }.get(self.tabs.currentWidget())

    def _run_top_analysis(self) -> None:
        button = self._top_analysis_button()
        if button is not None and not self._busy:
            button.click()

    def _focus_top_search(self) -> None:
        page = self.tabs.currentWidget()
        if self.shell.editor.currentWidget() is self.tabs and page is self.project_view:
            self.project_view.focus_report_search()
            return
        if self.shell.editor.currentWidget() is self.tabs and page is self.sast_view:
            if self.sast_view.focus_report_search():
                return
            self.shell.select_category("APK Analysis")
            self.workspace_sidebar.tree.setFocus()
            return
        search = getattr(page, "search", None) if self.shell.editor.currentWidget() is self.tabs else None
        if search is None:
            self.shell.open_page(self.findings_view)
            search = self.findings_view.search
        field = search if isinstance(search, QLineEdit) else search.findChild(QLineEdit)
        if field is not None:
            field.setFocus()
            field.selectAll()

    @staticmethod
    def source_preview(root: str, filename: str, line: int | None = None,
                       *, scan_time: float | None = None) -> tuple[Path, str, bool]:
        path = Path(filename).resolve(strict=True)
        if not root or not path.is_relative_to(Path(root).resolve()) or not path.is_file():
            raise ValueError("Select a file inside the opened source folder.")
        limit = 256 * 1024
        with path.open("rb") as source:
            if scan_time is not None and path.stat().st_mtime > scan_time:
                raise ValueError("The current source file was modified after the scan.")
            content = source.read(limit + 1)
        if b"\x00" in content:
            raise ValueError("This preview supports UTF-8 text files.")
        truncated = len(content) > limit
        text = content[:limit].decode("utf-8-sig", errors="replace" if truncated else "strict")
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        if line is not None:
            last_line = text.count("\n") if truncated else text.count("\n") + 1
            if not 1 <= line <= last_line:
                raise ValueError("The reported line is unavailable in the current source preview.")
        return path, text, truncated

    def show_source_file(self, root: str, filename: str, line: int | None = None,
                         *, scan_time: float | None = None) -> None:
        try:
            path, text, truncated = self.source_preview(root, filename, line, scan_time=scan_time)
            relative = path.relative_to(Path(root).resolve())
        except (OSError, RuntimeError, ValueError) as exc:
            self.status(f"Cannot preview file: {exc}", 5000)
            return
        self.source_file.show_file(relative, path, text, truncated=truncated)
        self.shell.open_page(self.source_file)
        if line is not None:
            self.source_file.go_to_line(line)

    def engine(self, name: str):
        if name not in self._engines:
            self._engines[name] = get_engine(name, self.config)
        return self._engines[name]

    def submit(
        self,
        fn: Callable[..., Any],
        *args: Any,
        on_result: Callable[[Any], None] | None = None,
        on_error: Callable[[str], None] | None = None,
        quiet: bool = False,
        label: str | None = None,
        params: Any = None,
        **kwargs: Any,
    ) -> None:
        # ``quiet`` tasks (e.g. the periodic connection poll) do not toggle the
        # global busy indicator, so they run in the background without flashing
        # the progress bar or otherwise looking like the app is "refreshing".
        # A ``label`` records the task in the Activity log (Output/Log/Params).
        # When a project is open, the same task is also written to the project
        # activity so the project view stays strictly isolated.
        project_id = self.current_project.id if self.current_project is not None else None
        project_entry: dict[str, Any] | None = None
        if project_id and label and not quiet:
            with contextlib.suppress(Exception):
                project_entry = self.project_store.add_activity(
                    project_id, label, status="running", params=params
                )
        started_at = time.monotonic()
        eid = self.activity.start(label, params) if (label and not quiet) else None
        if eid is not None and project_entry is not None:
            self._task_activity[eid] = (project_id, str(project_entry["id"]))
            if len(self._task_activity) > 200:
                for stale in list(self._task_activity)[:50]:
                    self._task_activity.pop(stale, None)
        if not quiet:
            self._set_busy(True)

        def _finish_project(status: str, output: Any = None, log: str = "") -> None:
            if project_entry is None or project_id is None:
                return
            with contextlib.suppress(Exception):
                self.project_store.update_activity(
                    project_id,
                    str(project_entry["id"]),
                    status=status,
                    output=output,
                    log=log,
                    elapsed=f"{time.monotonic() - started_at:.1f}s",
                )

        def _res(r: Any) -> None:
            _finish_project("finished", output=r)
            if eid is not None:
                self.activity.finish(eid, "finished", output=r)
            if on_result:
                on_result(r)

        def _err(e: str) -> None:
            _finish_project("error", log=str(e))
            if eid is not None:
                self.activity.finish(eid, "error", log=str(e))
            if on_error:
                on_error(e)

        worker = Worker(fn, *args, **kwargs)
        worker.signals.result.connect(_res)
        worker.signals.error.connect(_err)
        if not quiet:
            worker.signals.finished.connect(lambda: self._set_busy(False))
        self.pool.start(worker)

    def _set_busy(self, busy: bool) -> None:
        self._busy += 1 if busy else -1
        self._update_status_bar()

    def status(self, message: str, timeout: int = 0) -> None:
        self._status_message = message
        self._status_timer.stop()
        if message and timeout > 0:
            self._status_timer.start(timeout)
        self._update_status_bar()

    def _set_theme(self, mode: str) -> None:
        self._settings.setValue("theme", mode)
        resolved = theme.apply(QApplication.instance(), mode)
        self.settings_view.sync_theme(mode)
        self.status(f"Theme: {mode} ({resolved})", 4000)

    def _record_sast_scan(
        self, project_id: str, target_id: str, report: dict[str, Any], scan_hash: str = "",
        *, started_at: str = "",
    ) -> ScanRecord:
        """Persist the report used by APK history and the derived registry."""
        scan_hash = scan_hash or str(report.get("hash") or "")
        complete = complete_report("sast", report)
        appsec = report["appsec"] if complete else {}
        summary = {
            "scan_hash": scan_hash,
            "security_score": appsec.get("security_score"),
            "high": len(appsec.get("high") or []),
            "warning": len(appsec.get("warning") or []),
            "info": len(appsec.get("info") or []),
            "file": report.get("file_name") or "",
            "package_name": report.get("package_name") or "",
        }
        scan = self.project_store.add_scan(
            project_id,
            target_id=target_id,
            engine="sast",
            action="scan",
            status="success" if complete else "incomplete",
            summary=summary,
            raw=report,
            tool_version=str(report.get("app_version") or ""),
            started_at=started_at,
            supersede_findings=False,
        )
        self.project_store.add_activity(
            project_id,
            "SAST scan stored",
            details=scan.id,
            status="success" if complete else "warning",
        )
        return scan

    def record_source_scan(
        self, report: dict[str, Any], submitted_target: str = "",
        *, project_id: str | None = None, target_id: str | None = None, started_at: str = "",
    ) -> ScanRecord | None:
        """Persist the report used by Source Scan history and the derived registry."""
        path = submitted_target or self.project_view.path.text().strip()
        project = self.project_store.get(project_id) if project_id else self.current_project
        if project is None:
            return None
        target = next((
            target for target in project.targets
            if target.kind in {"source", "vcs"} and (target_id is None or target.id == target_id)
            and self._resolved(target.path) == self._resolved(path)
        ), None)
        if target is None:
            return None
        scan = None
        complete = complete_report("project", report)
        try:
            scan = self.project_store.add_scan(
                project.id,
                target_id=target.id,
                engine="project",
                action="scan",
                status="success" if complete else "incomplete",
                summary=dict(report.get("summary") or {}),
                raw=report,
                tool_version=str(report.get("tool_version") or ""),
                started_at=started_at,
                supersede_findings=False,
            )
            self.project_store.add_activity(
                project.id,
                "Source scan stored",
                details=scan.id,
                status="success" if complete else "warning",
            )
        except Exception as exc:
            self.status(f"Could not store source report: {exc}", 8000)
        self._refresh_project_views()
        return scan

    # -- chrome ----------------------------------------------------------

    def _build_menu(self) -> None:
        mbar = WindowMenuBar(self)
        mbar.setObjectName("workspaceMenuBar")
        mbar.setContextMenuPolicy(Qt.ContextMenuPolicy.PreventContextMenu)
        self.setMenuBar(mbar)
        identity = QWidget()
        identity_layout = QHBoxLayout(identity)
        identity_layout.setContentsMargins(8, 0, 16, 0)
        brand = QLabel()
        brand.setPixmap(self.windowIcon().pixmap(24, 24))
        identity_layout.addWidget(brand, alignment=Qt.AlignmentFlag.AlignVCenter)
        identity.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        mbar.setCornerWidget(identity, Qt.Corner.TopLeftCorner)
        right = QWidget()
        right_layout = QHBoxLayout(right)
        right_layout.setContentsMargins(0, 0, 0, 0)
        right_layout.setSpacing(5)
        self.top_workspace_controls = self._build_top_controls()
        right_layout.addWidget(self.top_workspace_controls)
        right_layout.addWidget(WindowButtons(self))
        mbar.setCornerWidget(right, Qt.Corner.TopRightCorner)
        m_file = mbar.addMenu("&File")
        act_open = QAction("&Open App for Analysis…", self)
        act_open.setShortcut("Ctrl+O")
        act_open.triggered.connect(self._menu_open_app)
        m_file.addAction(act_open)
        source = QAction("Open &Folder…", self)
        source.setShortcut("Ctrl+Shift+O")
        source.triggered.connect(self.open_source_folder)
        m_file.addAction(source)
        report = QAction("Open &Report…", self)
        report.triggered.connect(self.open_local_report)
        m_file.addAction(report)
        self.export_report_action = m_file.addAction("Export Report…")
        self.export_report_action.setEnabled(False)
        self.export_report_action.triggered.connect(lambda: self.sast_view.export_report())
        act_ws = QAction("Open &Workspace Folder", self)
        act_ws.triggered.connect(self._open_workspace)
        m_file.addAction(act_ws)
        act_settings = QAction("&Settings", self)
        act_settings.setShortcut("Ctrl+,")
        act_settings.triggered.connect(self._open_settings)
        self.addAction(act_settings)
        m_file.addSeparator()
        act_exit = QAction("E&xit", self)
        act_exit.setShortcut("Ctrl+Q")
        act_exit.triggered.connect(self.close)
        m_file.addAction(act_exit)

        edit = mbar.addMenu("&Edit")
        for label, operation in (
            ("Undo", "undo"), ("Redo", "redo"), ("Cut", "cut"),
            ("Copy", "copy"), ("Paste", "paste"), ("Select All", "selectAll"),
        ):
            action = edit.addAction(label)
            action.triggered.connect(lambda _checked=False, name=operation: self._edit_focus(name))
        self._view_menu = mbar.addMenu("&View")
        theme_menu = self._view_menu.addMenu("&Theme")
        from PyQt6.QtGui import QActionGroup

        group = QActionGroup(self)
        group.setExclusive(True)
        current = self._settings.value("theme", theme.DEFAULT_MODE)
        for mode in ("light", "dark", "system"):
            act = QAction(mode.capitalize(), self, checkable=True)
            act.setChecked(mode == current)
            act.triggered.connect(lambda _=False, m=mode: self._set_theme(m))
            group.addAction(act)
            theme_menu.addAction(act)
        self._view_menu.addSeparator()

        self._scan_menu = mbar.addMenu("&Scan")
        m_tools = mbar.addMenu("&Tools")
        self.advanced_menu = m_tools.addMenu("Advanced Tools")
        act_pre = QAction("&Preflight (check readiness)", self)
        act_pre.triggered.connect(lambda: (
            self.shell.open_page(self.dashboard_view), self._refresh_dashboard(),
        ))
        m_tools.addAction(act_pre)
        act_mcp = QAction("&MCP server setup…", self)
        act_mcp.triggered.connect(lambda: self.shell.open_page(self.tabs.widget(self.tabs.count() - 1)))
        m_tools.addAction(act_mcp)

        self._window_menu = mbar.addMenu("&Window")
        m_help = mbar.addMenu("&Help")
        act_doc = QAction("&Documentation", self)
        act_doc.setShortcut("F1")
        act_doc.triggered.connect(lambda: self.shell.open_page(self.tabs.widget(self.tabs.count() - 1)))
        m_help.addAction(act_doc)
        act_about = QAction("&About", self)
        act_about.triggered.connect(self._about)
        m_help.addAction(act_about)
        mbar.watch_menus()

    def _build_top_controls(self) -> QWidget:
        controls = QWidget()
        row = QHBoxLayout(controls)
        row.setContentsMargins(4, 1, 7, 1)
        row.setSpacing(3)
        search = self._top_icon("search", "Search in Current View")
        search.clicked.connect(self._focus_top_search)
        row.addWidget(search)
        settings = self._top_icon("sliders", "Settings")
        settings.clicked.connect(lambda: self._show_workspace_tool(self.settings_view))
        row.addWidget(settings)
        return controls

    def _populate_workflow_runs(self, menu: QMenu) -> None:
        menu.clear()
        count = 0
        for entry in reversed(self.activity.entries):
            params = entry.get("params")
            run_id = entry.get("id")
            if (not str(entry.get("label", "")).startswith("One-Step:") or not isinstance(run_id, int)
                    or not isinstance(params, dict) or not params.get("app")):
                continue
            state = str(entry.get("status", "")).capitalize()
            name = Path(params["app"]).name
            menu.addAction(f"#{run_id} {name} — {state}",
                           lambda _checked=False, run_id=run_id: self.open_activity_entry(run_id))
            count += 1
            if count == 6:
                break
        if count == 0:
            menu.addAction("No recent runs").setEnabled(False)

    def _populate_notifications(self) -> None:
        menu = self.shell.notification_menu
        menu.clear()
        menu.addSection("Recent task failures")
        failures = [entry for entry in self.activity.entries
                    if entry.get("status") == "error" and isinstance(entry.get("id"), int)]
        for entry in reversed(failures[-8:]):
            name = str(entry.get("label", "Task failed")).replace("&", "&&")
            menu.addAction(name, lambda _checked=False, entry_id=entry["id"]: self._open_failed_task(entry_id))
        if not failures:
            menu.addAction("No failed tasks").setEnabled(False)

    def _open_failed_task(self, entry_id: int) -> None:
        self.open_activity_entry(entry_id)

    def open_activity_entry(self, entry_id: Any) -> None:
        self.shell.open_page(self.activity_view)
        mapped = self._task_activity.get(entry_id)
        if mapped is not None and self.current_project is not None:
            project_id, project_entry_id = mapped
            if project_id == self.current_project.id:
                entry_id = project_entry_id
        self.activity_view.show_task_log(entry_id)

    @staticmethod
    def _top_icon(glyph: str, label: str, color: str = "#8799b0") -> QToolButton:
        button = QToolButton()
        button.setObjectName("topIcon")
        button.setIcon(line_icon(glyph, color))
        button.setToolTip(label)
        button.setAccessibleName(label)
        return button

    def _edit_focus(self, name: str) -> None:
        operation = getattr(self.focusWidget(), name, None)
        if callable(operation):
            operation()

    def _build_statusbar(self) -> None:
        sb = self.statusBar()
        sb.setSizeGripEnabled(False)
        content = QWidget()
        row = QHBoxLayout(content)
        row.setContentsMargins(5, 0, 5, 0)
        row.setSpacing(8)
        self.workspace_mark = QLabel()
        self.workspace_mark.hide()
        row.addWidget(self.workspace_mark)
        self.workspace_breadcrumb = QLabel()
        self.workspace_breadcrumb.setObjectName("workspaceBreadcrumb")
        self.workspace_breadcrumb.setTextFormat(Qt.TextFormat.PlainText)
        row.addWidget(self.workspace_breadcrumb)
        row.addStretch()
        self.status_note = QLabel()
        self.status_note.setObjectName("workspaceStatusNote")
        self.status_note.setTextFormat(Qt.TextFormat.PlainText)
        row.addWidget(self.status_note)
        self.progress = QProgressBar()
        self.progress.setObjectName("workspaceProgress")
        self.progress.setRange(0, 0)
        self.progress.setFixedSize(120, 4)
        self.progress.setTextVisible(False)
        self.progress.setAccessibleName("Task progress")
        row.addWidget(self.progress)
        self.dismiss_status = self._top_icon("close", "Dismiss status message")
        self.dismiss_status.setObjectName("dismissStatus")
        self.dismiss_status.clicked.connect(lambda: self.status(""))
        row.addWidget(self.dismiss_status)
        self.connection_status = QWidget()
        indicators = QHBoxLayout(self.connection_status)
        indicators.setContentsMargins(0, 0, 0, 0)
        indicators.setSpacing(12)
        self.conn_sast = QLabel("SAST: …")
        self.conn_dev = QLabel("Devices: …")
        self.conn_ws = QLabel("Local workspace")
        self.conn_ws.setToolTip(str(self.config.workspace))
        for label in (self.conn_sast, self.conn_dev, self.conn_ws):
            indicators.addWidget(label)
        row.addWidget(self.connection_status)
        sb.addPermanentWidget(content, 1)
        self._status_message = ""
        self._status_timer = QTimer(self)
        self._status_timer.setSingleShot(True)
        self._status_timer.timeout.connect(lambda: self.status(""))
        self._update_status_bar()

    def _update_status_bar(self) -> None:
        busy = self._busy > 0
        message = self._status_message or ("Working…" if busy else "")
        text = self.status_note.fontMetrics().elidedText(message, Qt.TextElideMode.ElideRight, 290)
        self.status_note.setText(text)
        self.status_note.setToolTip(message)
        self.status_note.setVisible(bool(message))
        self.dismiss_status.setVisible(bool(self._status_message))
        self.progress.setVisible(busy)
        self.connection_status.setVisible(not busy and not message)

    def _update_workspace_breadcrumb(self, title: str) -> None:
        project = self.current_project
        if project is not None:
            targets = [target for target in project.targets if target.path]
            if targets:
                if len(targets) == 1:
                    label, tooltip = project.name, targets[0].path
                else:
                    label = project.name
                    tooltip = "  ·  ".join(f"{t.kind}: {t.path}" for t in targets)
                kinds = {target.kind for target in targets}
                glyph = "stack" if len(kinds) > 1 else ("cube" if kinds == {"apk"} else "folder")
                self.workspace_mark.setPixmap(line_icon(glyph, "#6eb6fc").pixmap(14, 14))
                self.workspace_mark.setVisible(True)
                display = self.workspace_breadcrumb.fontMetrics().elidedText(
                    label, Qt.TextElideMode.ElideMiddle, 260
                )
                self.workspace_breadcrumb.setText(display)
                self.workspace_breadcrumb.setToolTip(tooltip)
                return
        source = self.project_view.path.text().strip()
        apk = self.sast_view.path.text().strip()
        show_apk = bool(apk) and (self.tabs.currentWidget() is self.sast_view or not source)
        target = apk if show_apk else source
        label = (Path(target).name or target) if target else title
        glyph = "cube" if show_apk else "folder" if target else "report"
        self.workspace_mark.setPixmap(line_icon(glyph, "#6eb6fc").pixmap(14, 14))
        self.workspace_mark.setVisible(bool(label))
        display = self.workspace_breadcrumb.fontMetrics().elidedText(label, Qt.TextElideMode.ElideMiddle, 260)
        self.workspace_breadcrumb.setText(display)
        self.workspace_breadcrumb.setToolTip(target or label)

    def _about(self) -> None:
        box = QMessageBox(self)
        box.setWindowTitle("About")
        box.setIconPixmap(app_icon().pixmap(64, 64))
        box.setTextFormat(Qt.TextFormat.RichText)
        box.setText(
            "<h2>MobiQube</h2>"
            f"<p>version {get_version()}</p>"
            "<p>Unified, self-contained <b>Mobile SAST / DAST / "
            "penetration-testing</b> toolkit.</p>"
            "<p>Bundles MobSF, Frida, objection and mitmproxy behind "
            "one desktop app, a CLI and an MCP server.</p>"
            "<p>License: GPL-3.0-only.</p>"
            "<p style='color:#a33'>For authorised security testing only.</p>"
        )
        box.exec()

    def _menu_open_app(self) -> None:
        self._choose_app("Mobile apps (*.apk *.ipa);;All files (*)")

    def open_apk(self) -> None:
        self._choose_app("Android packages (*.apk)")

    def _choose_app(self, filters: str) -> None:
        start_dir = str(self._settings.value("last_app_dir", ""))
        path, _ = QFileDialog.getOpenFileName(self, "Select application", start_dir, filters)
        if path:
            self.load_app(path)

    def open_source_folder(self) -> None:
        start_dir = str(self._settings.value("last_source_dir", ""))
        path = QFileDialog.getExistingDirectory(self, "Choose an Android project", start_dir)
        if path:
            self.load_source_folder(path)

    def load_source_folder(self, path: str) -> None:
        self._settings.setValue("last_source_dir", path)
        self._remember_target(path)
        self._link_target("source", path)
        self.project_view.path.setText(path)
        self.shell.open_page(self.project_view)

    def _remember_target(self, path: str) -> None:
        paths = self._settings.value("recent_targets", [], type=list)
        normalized = str(Path(path).resolve())
        unique = [item for item in paths if item != normalized]
        self._settings.setValue("recent_targets", [normalized, *unique[:4]])
        if hasattr(self, "home_view"):
            self.home_view.refresh_recents()

    # -- projects --------------------------------------------------------

    def _link_target(self, kind: str, path: str) -> Project:
        """Attach a target to the open project, or create a project for it.

        The current project is extended when it does not yet have a target of
        this kind (an APK and its source). Opening a second target of a kind the
        project already has starts a new project, so two unrelated source trees
        never share findings.
        """
        resolved = self._resolved(path)
        project = self.current_project
        if project is not None:
            for target in project.targets:
                if target.kind == kind and self._resolved(target.path) == resolved:
                    return project
            if not any(target.kind == kind for target in project.targets):
                self.project_store.add_target(
                    project.id, kind=kind, path=path, label=Path(path).name
                )
                project = self.project_store.get(project.id) or project
                self.current_project = project
                self.project_store.add_activity(
                    project.id, f"Linked {kind} target", details=path
                )
                self._refresh_project_views()
                return project
        name = Path(path).stem if kind == "apk" else Path(path).name
        project = self.project_store.create(
            name or "Project",
            [Target(id="", kind=kind, path=path, label=Path(path).name or name)],
        )
        self.current_project = project
        self.project_store.add_activity(project.id, "Project created", details=path)
        self._refresh_project_views()
        return project

    @staticmethod
    def _resolved(path: str) -> str:
        try:
            return str(Path(path).expanduser().resolve())
        except (OSError, RuntimeError):
            return str(path)

    def _refresh_project_views(self) -> None:
        """Reload the project-scoped views and the Home recent list."""
        if hasattr(self, "findings_view"):
            self.findings_view.refresh()
        if hasattr(self, "activity_view"):
            self.activity_view.refresh()
        if hasattr(self, "home_view"):
            self.home_view.refresh_recents()
        if hasattr(self, "sast_view"):
            self.sast_view.refresh_targets()
        if hasattr(self, "project_view"):
            self.project_view.refresh_context()
        if hasattr(self, "project_overview"):
            self.project_overview.refresh()

    def _target_for(self, kinds: set[str], path: str) -> Target | None:
        """Find a target of the open project matching ``path`` and one of ``kinds``."""
        project = self.current_project
        if project is None:
            return None
        resolved = self._resolved(path)
        for target in project.targets:
            if target.kind in kinds and self._resolved(target.path) == resolved:
                return target
        return None

    def new_project(self) -> None:
        from .new_project_dialog import NewProjectDialog

        dialog = NewProjectDialog(self)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        project = self.project_store.create(
            dialog.project_name(),
            dialog.target_list(),
            description=dialog.description_text(),
        )
        self.project_store.add_activity(project.id, "Project created")
        self.open_project(project.id)
        self.status(f"Project created: {project.name}", 6000)

    def quick_scan(self) -> None:
        from .new_project_dialog import NewProjectDialog

        dialog = NewProjectDialog(self, ephemeral=True)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        project = self.project_store.create(
            dialog.project_name(),
            dialog.target_list(),
            description=dialog.description_text() or "Quick Scan",
            ephemeral=True,
        )
        self.project_store.add_activity(project.id, "Quick Scan project created")
        self.open_project(project.id)
        self.status(
            "Quick Scan project created — run the analysis, then Save it from the Home page.",
            9000,
        )

    def open_project_dialog(self) -> None:
        from .open_project_dialog import OpenProjectDialog

        dialog = OpenProjectDialog(self, self.project_store)
        if dialog.exec() == QDialog.DialogCode.Accepted and dialog.selected_id:
            self.open_project(dialog.selected_id)

    def open_project(self, project_id: str) -> None:
        project = self.project_store.get(project_id)
        if project is None:
            QMessageBox.information(self, "Open Project", "This project could not be found.")
            return
        same_project = self.current_project is not None and self.current_project.id == project.id
        self.current_project = project
        if not same_project:
            source = next((target.path for target in project.targets if target.kind in {"source", "vcs"}), "")
            self.project_view.path.setText(source)
            self.workspace_sidebar.reset_apk_tree()
            self.sast_view.path.clear()
            self.sast_view.show_applications()
        self.project_store.add_activity(project.id, "Project opened")
        self._refresh_project_views()
        self.status(f"Opened project: {project.name}", 5000)
        self.shell.open_project_workspace(self.project_overview)

    def show_project_overview(self) -> None:
        if self.current_project is not None:
            self.project_overview.refresh()
            self.shell.open_page(self.project_overview)

    def add_explorer_target(self, kind: str, *, select: bool = False) -> None:
        project = self.current_project
        if project is None:
            return
        if kind == "source":
            current = self.project_view.path.text() if select else ""
            title = "Change Source Folder" if current else "Add Source Folder"
            path = QFileDialog.getExistingDirectory(self, title, current)
            kinds = {"source", "vcs"}
            field = self.project_view.path
        else:
            path, _ = QFileDialog.getOpenFileName(self, "Add APK", "", "Android packages (*.apk)")
            kinds = {"apk"}
            field = self.sast_view.path
        if not path:
            return
        path = self._resolved(path)
        if any(target.kind in kinds and self._resolved(target.path) == path for target in project.targets):
            if select:
                field.setText(path)
            self.status("This target is already in the project.", 5000)
            return
        self.project_store.add_target(project.id, kind=kind, path=path)
        self.current_project = self.project_store.get(project.id) or project
        if select or (kind == "source" and not field.text()):
            field.setText(path)
        self._refresh_project_views()
        self.workspace_sidebar.refresh()

    def promote_project(self, project_id: str) -> None:
        try:
            project = self.project_store.promote(project_id)
        except Exception as exc:
            QMessageBox.warning(self, "Save as Project", str(exc))
            return
        self.current_project = project
        self.home_view.refresh_recents()
        self.status(f"Saved as project: {project.name}", 6000)

    def delete_project(self, project_id: str) -> None:
        if self.current_project is not None and self.current_project.id == project_id:
            self.current_project = None
        self.project_store.delete(project_id)
        self.home_view.refresh_recents()
        if self.current_project is None:
            self._refresh_project_views()
        self.status("Project deleted", 5000)

    def get_from_vcs(self) -> None:
        from .vcs_dialog import VcsDialog

        dialog = VcsDialog(self, self.config)
        if dialog.exec() != QDialog.DialogCode.Accepted or not dialog.result:
            return
        info = dialog.result
        path = str(info.get("path") or "")
        if not path:
            return
        existing = self._find_project_by_path(path)
        if existing is not None:
            self.open_project(existing.id)
            return
        metadata = {
            key: info[key]
            for key in ("url", "branch", "commit", "cloned_at")
            if info.get(key)
        }
        project = self.project_store.create(
            Path(path).name or "Repository",
            [Target(id="", kind="vcs", path=path, label=Path(path).name, metadata=metadata)],
        )
        self.project_store.add_activity(
            project.id,
            "Repository cloned",
            details=f"{metadata.get('url', '')} @ {str(metadata.get('commit', ''))[:8]}",
        )
        self.open_project(project.id)

    def import_report(self) -> None:
        from .import_report_dialog import ImportReportDialog

        dialog = ImportReportDialog(self, self.config.reports_dir)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        self._import_report_file(dialog.report_path(), dialog.project_name())

    def _import_report_file(self, path: str, name: str) -> None:
        source = Path(path)
        try:
            data = json.loads(source.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, "Import Report", f"Cannot read the report:\n{exc}")
            return
        project = self.project_store.create(
            name or source.stem, [], description=f"Imported report: {source.name}"
        )
        findings = self._findings_from_report(data)
        if findings:
            self.project_store.add_findings(project.id, findings)
        reports_dir = self.project_store.project_dir(project.id) / "reports"
        reports_dir.mkdir(exist_ok=True)
        destination = reports_dir / f"report-001{source.suffix.lower() or '.json'}"
        with contextlib.suppress(OSError):
            shutil.copy2(source, destination)
        self.project_store.add_report(
            project.id,
            format=source.suffix.lstrip(".").lower() or "json",
            path=f"reports/{destination.name}",
        )
        self.project_store.add_activity(
            project.id,
            "Report imported",
            details=f"{source.name} ({len(findings)} finding(s))",
        )
        self.open_project(project.id)
        self.status(f"Imported report into project '{project.name}'", 8000)

    @staticmethod
    def _findings_from_report(data: Any) -> list[Finding]:
        entries: list[tuple[dict[str, Any], str | None]] = []

        def collect(items: Any, severity: str | None = None) -> None:
            if not isinstance(items, list):
                return
            for entry in items:
                if isinstance(entry, dict):
                    entries.append((entry, severity))

        if isinstance(data, list):
            collect(data)
        elif isinstance(data, dict):
            collect(data.get("findings"))
            appsec = data.get("appsec")
            if isinstance(appsec, dict):
                for severity in ("high", "warning", "info"):
                    collect(appsec.get(severity), severity)

        findings: list[Finding] = []
        for index, (entry, hint) in enumerate(entries):
            title = str(
                entry.get("title")
                or entry.get("name")
                or entry.get("rule_id")
                or f"Imported finding {index + 1}"
            )
            rule = str(entry.get("rule_id") or entry.get("id") or title)
            rule = rule.upper().replace(" ", "_")[:64]
            path = str(entry.get("file") or entry.get("path") or entry.get("filename") or "")
            raw_line = entry.get("line")
            line = int(raw_line) if isinstance(raw_line, (int, float)) else None
            owasp = entry.get("owasp")
            findings.append(
                Finding(
                    id=finding_fingerprint("import", rule, path, line, title),
                    scan_id="",
                    target_id="import",
                    rule_id=rule,
                    title=title,
                    severity=str(entry.get("severity") or hint or "info").lower(),
                    source="import",
                    confidence=str(entry.get("confidence") or "low"),
                    path=path,
                    line=line,
                    message=str(entry.get("description") or entry.get("reason") or ""),
                    remediation=str(entry.get("remediation") or entry.get("fix") or ""),
                    owasp=owasp if isinstance(owasp, dict) else {},
                )
            )
        return findings

    def demo_project(self) -> None:
        root = Path(__file__).resolve().parents[3] / "examples" / "local" / "dirna"
        if not root.is_dir():
            QMessageBox.information(
                self,
                "Demo Project",
                "The bundled Dirna demo is not available in this installation.",
            )
            return
        existing = self._find_project_by_path(str(root))
        if existing is not None:
            self.open_project(existing.id)
            return
        project = self.project_store.create(
            "Dirna Demo",
            [Target(id="", kind="source", path=str(root), label="dirna")],
            description="Bundled React Native demo target (examples/local/dirna)",
        )
        self.project_store.add_activity(project.id, "Demo project created", details=str(root))
        self.open_project(project.id)

    def _find_project_by_path(self, path: str) -> Project | None:
        resolved = self._resolved(path)
        for project in self.project_store.list():
            for target in project.targets:
                if self._resolved(target.path) == resolved:
                    return project
        return None

    def open_comparison(self) -> None:
        self.shell.open_page(self.compare_view)

    def open_local_report(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Open saved analysis report", str(self.config.reports_dir), "JSON reports (*.json)"
        )
        if not path:
            return
        self.show_saved_report(path)

    def show_saved_report(self, path: str) -> None:
        if Path(path).suffix.lower() != ".json":
            if not QDesktopServices.openUrl(QUrl.fromLocalFile(path)):
                self.status("Could not open the saved report.", 5000)
            return
        try:
            report = json.loads(Path(path).read_text(encoding="utf-8-sig"))
            if not isinstance(report, dict):
                raise ValueError("Expected a JSON report object.")
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, "Cannot open report", str(exc))
            return
        dialog = QDialog(self)
        dialog.setWindowTitle(Path(path).name)
        dialog.resize(820, 580)
        layout = QVBoxLayout(dialog)
        viewer = OutputPane()
        viewer.log_json(report)
        layout.addWidget(viewer)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        dialog.exec()

    def _open_workspace(self) -> None:
        from PyQt6.QtCore import QUrl
        from PyQt6.QtGui import QDesktopServices

        self.config.ensure_dirs()
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.config.workspace)))

    def _open_settings(self) -> None:
        if self._tool_windows[self.settings_view].isVisible():
            self._show_workspace_tool(self.settings_view)
        else:
            self.shell.open_page(self.settings_view)

    def open_engine_manager(self) -> None:
        if self._tool_windows[self.settings_view].isVisible():
            self._show_workspace_tool(self.dashboard_view)
        else:
            self.shell.open_page(self.dashboard_view)

    def open_engine_settings(self, engine: str) -> None:
        if self._tool_windows[self.dashboard_view].isVisible():
            self._show_workspace_tool(self.settings_view)
        else:
            self._open_settings()
        self.settings_view.open_engine(engine)

    def _show_workspace_tool(self, page: QWidget) -> None:
        window = self._tool_windows[page]
        if not window.isVisible():
            self.shell.close_page(page)
        window.show_tool()

    def _restore_integrated_tool(self, page: QWidget) -> None:
        window = self._tool_windows.get(page)
        if window is not None and window.isVisible():
            window.close()

    def _close_tool_windows(self) -> None:
        for window in self._tool_windows.values():
            if window.isVisible():
                window.close()

    def apply_engine_settings(self) -> None:
        self.emulator_view.apply_config_defaults()
        self.proxy_mode.setCurrentText(self.config.proxy.mode)

    def load_app(self, path: str) -> None:
        """Load an app path into the Static tab (used by Open and drag-drop)."""
        self._settings.setValue("last_app_dir", str(Path(path).parent))
        self._remember_target(path)
        self._link_target("apk", path)
        self.workspace_sidebar.open_apk_package(path)

    def dragEnterEvent(self, event) -> None:  # noqa: N802 - Qt override
        urls = event.mimeData().urls() if event.mimeData().hasUrls() else []
        if any(u.isLocalFile() and self._can_open_target(u.toLocalFile()) for u in urls):
            event.acceptProposedAction()

    @staticmethod
    def _can_open_target(path: str) -> bool:
        if not path:
            return False
        target = Path(path)
        return target.is_dir() or target.suffix.lower() in {".apk", ".ipa"}

    def dropEvent(self, event) -> None:  # noqa: N802 - Qt override
        for u in event.mimeData().urls():
            if not u.isLocalFile():
                continue
            p = u.toLocalFile()
            if not self._can_open_target(p):
                continue
            if Path(p).is_dir():
                self.load_source_folder(p)
            else:
                self.load_app(p)
            self.status(f"Loaded {p}", 5000)
            event.acceptProposedAction()
            break

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt override
        if not self.settings_view.confirm_discard():
            event.ignore()
            return
        self._close_tool_windows()
        # Remember the window size/position for next launch.
        with contextlib.suppress(Exception):
            self._settings.setValue("geometry", self.saveGeometry())
        super().closeEvent(event)

    # -- connection info -------------------------------------------------

    def _refresh_connection(self) -> None:
        def work():
            info = {"sast": False, "devices": 0}
            try:
                import mobsf  # noqa: F401

                info["sast"] = True
            except Exception:
                info["sast"] = False
            try:
                from .. import device as dev

                devices = dev.list_devices()
                info["devices"] = sum(d.state == "device" for d in devices)
                info["device_rows"] = [
                    ("Emulator" if d.serial.startswith("emulator-") else "Device",
                     d.serial, d.model, d.state)
                    for d in devices
                ]
            except Exception as exc:
                info["devices"] = 0
                info["device_error"] = str(exc)
            return info

        self.submit(work, on_result=self._apply_connection, quiet=True)

    def _apply_connection(self, info: dict) -> None:
        self.conn_sast.setText("SAST: ready" if info.get("sast") else "SAST: unavailable")
        self.conn_dev.setText(f"Devices: {info.get('devices', 0)}")
        self.sast_view.set_engine_available(bool(info.get("sast")))
        self.emulator_view.show_devices(info.get("device_rows", ()), info.get("device_error"))
        self.workspace_sidebar.refresh()

    def show_device_screen(self) -> None:
        self.screen_dock.show()
        self.screen_dock.raise_()

    # -- Dashboard -------------------------------------------------------

    def _refresh_dashboard(self) -> None:
        self.dashboard_view.refresh()

    # -- generic action tabs ---------------------------------------------

    def _tab_workflow(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        group = QGroupBox("APK assessment")
        section = QVBoxLayout(group)
        description = QLabel(
            "One-Step Assessment analyzes an APK, collects its findings, and generates a PDF report."
        )
        description.setWordWrap(True)
        section.addWidget(description)
        open_apk_view = _button("Open APK Analysis", primary=True)
        open_apk_view.clicked.connect(lambda: self.shell.open_page(self.sast_view))
        section.addWidget(open_apk_view, alignment=Qt.AlignmentFlag.AlignLeft)
        run = _button("Run One-Step Assessment")
        run.clicked.connect(lambda: self.sast_view.run_analysis(assessment=True))
        section.addWidget(run, alignment=Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(group)
        layout.addStretch()
        return page

    def _tab_network(self) -> QWidget:
        return self._actions_tab(
            "network",
            [
                ("Host IPs", "host_ips", {}),
                ("Install CA on device", "install_ca", {}),
                ("Setup local interception", "setup_local", {}),
                ("Setup anywhere (WireGuard)", "setup_anywhere", {}),
            ],
        )

    def _tab_proxy(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        row = QHBoxLayout()
        row.addWidget(QLabel("Mode:"))
        self.proxy_mode = QComboBox()
        self.proxy_mode.addItems(["regular", "transparent", "wireguard", "socks5"])
        self.proxy_mode.setCurrentText(self.config.proxy.mode)
        row.addWidget(self.proxy_mode)
        start = _button("Start capture", primary=True)
        stop = _button("Stop capture")
        stat = _button("Status")
        row.addWidget(start)
        row.addWidget(stop)
        row.addWidget(stat)
        row.addStretch(1)
        lay.addLayout(row)
        out = OutputPane()
        lay.addWidget(out, 1)
        start.clicked.connect(lambda: self.submit(
            lambda: self.engine("proxy").start_capture(mode=self.proxy_mode.currentText()),
            on_result=out.log_json, on_error=lambda e: out.log(f"error: {e}")))
        stop.clicked.connect(lambda: self.submit(
            lambda: self.engine("proxy").stop_capture(),
            on_result=out.log_json, on_error=lambda e: out.log(f"error: {e}")))
        stat.clicked.connect(lambda: self.submit(
            lambda: self.engine("proxy").status(),
            on_result=out.log_json, on_error=lambda e: out.log(f"error: {e}")))
        return w

    def _actions_tab(self, engine_name: str, actions: list) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        row = QHBoxLayout()
        out = OutputPane()
        for label, method, kwargs in actions:
            btn = _button(label)
            row.addWidget(btn)

            def make(m=method, kw=kwargs):
                def handler():
                    out.rule(m)
                    self.submit(
                        lambda: getattr(self.engine(engine_name), m)(**kw),
                        on_result=out.log_json,
                        on_error=lambda e: out.log(f"error: {e}"),
                    )
                return handler

            btn.clicked.connect(make())
        row.addStretch(1)
        lay.addLayout(row)
        lay.addWidget(out, 1)
        return w


def run() -> int:
    """Launch the mobiqube desktop GUI."""
    config = load_config()
    config.ensure_dirs()
    from .. import bundled

    bundled.activate(config)
    app = QApplication(sys.argv)
    app.setApplicationName("mobiqube")  # technical id (QSettings/platform); stable
    app.setApplicationDisplayName("MobiQube")
    app.setApplicationVersion(get_version())
    app.setOrganizationName("mobiqube")
    app.setDesktopFileName("mobiqube")
    app.setWindowIcon(app_icon())
    from PyQt6.QtCore import QSettings

    theme.apply(app, QSettings().value("theme", theme.DEFAULT_MODE))
    splash = StartupSplash()
    splash.show()
    app.processEvents()
    window = MainWindow(config)
    window.show()
    splash.finish(window)
    return app.exec()


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(run())
