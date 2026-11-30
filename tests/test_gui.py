from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

# The GUI is optional; skip cleanly if PyQt6 isn't installed.
pytest.importorskip("PyQt6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import Qt  # noqa: E402
from PyQt6.QtWidgets import (  # noqa: E402
    QApplication,
    QDialog,
    QLabel,
    QPushButton,
    QToolButton,
)

from mobiqube.config import load_config  # noqa: E402
from mobiqube.gui.main import MainWindow  # noqa: E402

# Keep windows alive for the whole module: a window that is garbage-collected
# while its worker threads are still running crashes Qt when the result signal
# is delivered to the deleted C++ object.
_WINDOWS: list[MainWindow] = []


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    yield app
    # Drain any outstanding workers before the module tears down.
    from PyQt6.QtCore import QThreadPool

    QThreadPool.globalInstance().waitForDone(5000)
    for _ in range(5):
        app.processEvents()


def _make_window(cfg) -> MainWindow:
    win = MainWindow(cfg)
    _WINDOWS.append(win)
    return win


def _drain(qapp, win) -> None:
    win.pool.waitForDone(5000)
    for _ in range(5):
        qapp.processEvents()


def test_mainwindow_builds_all_tabs(qapp, tmp_path):
    cfg = load_config(workspace=tmp_path)
    cfg.ensure_dirs()
    win = _make_window(cfg)
    _drain(qapp, win)
    titles = [win.tabs.tabText(i) for i in range(win.tabs.count())]
    assert titles == [
        "Home",
        "Dashboard",
        "Static (SAST)",
        "Source Scan",
        "Dynamic (DAST)",
        "Emulator",
        "Findings",
        "Compare",
        "Workflow",
        "Activity",
        "Settings",
        "Source File",
        "Help",
    ]
    assert win.tabs.currentWidget() is win.home_view
    assert win.tabs.tabBar().isHidden()
    actions = {action.text(): action for action in win.advanced_menu.actions()}
    actions["Emulator"].trigger()
    assert win.tabs.tabText(win.tabs.currentIndex()) == "Emulator"
    documents = win.shell.documents
    assert documents.count() == 1
    win.shell.open_page(win.project_view)
    assert documents.count() == 2
    documents.setCurrentIndex(0)
    assert win.tabs.tabText(win.tabs.currentIndex()) == "Emulator"
    win.shell.close_current()
    assert win.tabs.currentWidget() is win.project_view
    win.shell.close_current()
    assert win.shell.editor.currentWidget() is win.shell.empty
    win.shell.open_page(win.project_view)
    assert documents.count() == 1
    assert win.shell.editor.currentWidget() is win.tabs


def test_home_project_flows(qapp, tmp_path, monkeypatch):
    from PyQt6.QtCore import QSettings

    from mobiqube.gui.import_report_dialog import ImportReportDialog
    from mobiqube.gui.new_project_dialog import NewProjectDialog
    from mobiqube.gui.open_project_dialog import OpenProjectDialog
    from mobiqube.gui.vcs_dialog import VcsDialog

    cfg = load_config(workspace=tmp_path / "workspace")
    cfg.ensure_dirs()
    win = _make_window(cfg)
    win._settings = QSettings(str(tmp_path / "settings.ini"), QSettings.Format.IniFormat)
    folder = tmp_path / "source"
    folder.mkdir()
    apk = tmp_path / "test.apk"
    apk.touch()
    report = tmp_path / "report.json"
    report.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "title": "Debug enabled",
                        "severity": "high",
                        "file": "AndroidManifest.xml",
                        "line": 3,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    launch = {
        button.accessibleName()
        for button in win.home_view.findChildren(QPushButton, "homeLaunch")
    }
    assert launch == {"New Project", "Open Project", "Get from VCS"}
    assert [action.text() for action in win.home_view.more_menu.actions()] == [
        "Import Report…",
        "Quick Scan…",
        "Demo Project",
    ]

    # New Project: link a source folder and an APK in a single project.
    def new_exec(dialog):
        dialog.add_target("source", str(folder))
        dialog.add_target("apk", str(apk))
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(NewProjectDialog, "exec", new_exec)
    win.home_view.new_button.click()
    created = win.current_project
    assert created is not None and created.name == "source"
    assert {target.kind for target in created.targets} == {"source", "apk"}
    assert win.tabs.currentWidget() is win.sast_view
    assert win.project_view.path.text() == str(folder)
    assert win.sast_view.path.text() == str(apk)
    assert (cfg.projects_dir / created.id / "project.json").is_file()

    # Open Project: reload the same project after clearing the current one.
    project_id = created.id
    win.current_project = None

    def open_exec(dialog):
        dialog.selected_id = project_id
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(OpenProjectDialog, "exec", open_exec)
    win.home_view.open_button.click()
    assert win.current_project is not None and win.current_project.id == project_id

    # Import Report: a JSON report becomes an isolated project with findings.
    def import_exec(dialog):
        dialog.path.setText(str(report))
        dialog.name.setText("Imported")
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(ImportReportDialog, "exec", import_exec)
    win.home_view.import_action.trigger()
    imported = win.current_project
    assert imported is not None and imported.name == "Imported"
    findings = win.project_store.list_findings(imported.id)
    assert [finding.title for finding in findings] == ["Debug enabled"]
    assert (
        win.project_store.project_dir(imported.id) / "reports" / "report-001.json"
    ).is_file()

    # Quick Scan: an ephemeral project that can be saved as a regular project.
    def quick_exec(dialog):
        dialog.name.setText("Quick demo")
        dialog.add_target("source", str(folder))
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(NewProjectDialog, "exec", quick_exec)
    win.home_view.quick_action.trigger()
    quick = win.current_project
    assert quick is not None
    assert (win.project_store.tmp_root / quick.id / "project.json").is_file()
    win.promote_project(quick.id)
    assert (cfg.projects_dir / "quick-demo" / "project.json").is_file()

    # Get from VCS: the clone result becomes a project with VCS metadata.
    def vcs_exec(dialog):
        dialog.result = {
            "path": str(tmp_path / "clone"),
            "url": "https://example.org/org/app.git",
            "branch": "main",
            "commit": "abc123def456",
            "cloned_at": "2026-11-30T10:00:00+00:00",
        }
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(VcsDialog, "exec", vcs_exec)
    win.home_view.vcs_button.click()
    cloned = win.current_project
    assert cloned is not None and cloned.targets[0].kind == "vcs"
    assert cloned.targets[0].metadata["commit"] == "abc123def456"

    # Demo project uses the bundled examples/local/dirna target.
    win.demo_project()
    assert any(project.name == "Dirna Demo" for project in win.project_store.list())

    # Recent Projects lists the workspace projects.
    win.home_view.refresh_recents()
    assert win.home_view.findChildren(QPushButton, "homeProject")
    _drain(qapp, win)


def test_open_targets_link_into_the_current_project(qapp, tmp_path):
    cfg = load_config(workspace=tmp_path / "workspace")
    cfg.ensure_dirs()
    win = _make_window(cfg)
    folder = tmp_path / "source"
    folder.mkdir()
    apk = tmp_path / "app.apk"
    apk.touch()
    other = tmp_path / "other"
    other.mkdir()

    win.load_source_folder(str(folder))
    first = win.current_project
    assert first is not None and first.targets[0].kind == "source"

    # The APK is linked to the same project (one APK + one source tree).
    win.load_app(str(apk))
    linked = win.current_project
    assert linked is not None and linked.id == first.id
    assert {target.kind for target in linked.targets} == {"source", "apk"}

    # A second source tree starts a new project instead of mixing results.
    win.load_source_folder(str(other))
    assert win.current_project is not None and win.current_project.id != first.id
    assert win.workspace_breadcrumb.text() == other.name
    assert win.workspace_breadcrumb.toolTip() == str(other)
    _drain(qapp, win)


def test_welcome_navigation_keeps_pages_in_same_window(qapp, tmp_path):
    cfg = load_config(workspace=tmp_path / "workspace")
    cfg.ensure_dirs()
    win = _make_window(cfg)
    nav = {button.text(): button for button in win.shell.findChildren(QPushButton, "workspaceNav")
           if not button.isHidden()}
    assert set(nav) == {"Projects", "Engines", "Help"}

    nav["Engines"].click()
    assert win.tabs.currentWidget() is win.dashboard_view
    assert nav["Engines"].isChecked()
    assert win.shell.welcome_mode and win.shell.documents.isHidden()

    nav["Help"].click()
    help_view = win.tabs.currentWidget()
    assert nav["Help"].isChecked()
    assert "MSRF" in help_view.browser.toPlainText()
    assert "#cli" in help_view.browser.toHtml()

    win.shell.welcome_settings.click()
    settings = win.tabs.currentWidget()
    assert win.shell.welcome_settings.isChecked()
    settings.workspace.setText(str(tmp_path / "unsaved"))
    nav["Projects"].click()
    assert win.tabs.currentWidget() is win.home_view
    assert not win.shell.welcome_settings.isChecked()
    win.shell.welcome_settings.click()
    assert win.tabs.currentWidget() is settings
    assert settings.workspace.text() == str(tmp_path / "unsaved")
    assert win.shell.welcome_mode and win.shell.documents.isHidden()
    _drain(qapp, win)


def test_workspace_tools_float_without_replacing_analysis(qapp, tmp_path):
    from mobiqube.gui.window_chrome import WindowButtons

    cfg = load_config(workspace=tmp_path)
    cfg.ensure_dirs()
    win = _make_window(cfg)
    win.show()
    win.load_source_folder(str(tmp_path))
    _drain(qapp, win)
    try:
        rail = {
            button.accessibleName(): button
            for button in win.shell.findChildren(QToolButton, "railButton")
            if button.isVisible()
        }
        assert set(rail) == {
            "Explorer", "Source Scan", "APK Analysis", "Findings", "Compare",
            "Dynamic Analysis", "Devices", "Workflow", "Activity", "Engines", "Notifications",
        }
        assert rail["Activity"].parentWidget() is rail["Notifications"].parentWidget()
        assert rail["Engines"].parentWidget() is rail["Activity"].parentWidget()
        assert rail["Explorer"].parentWidget() is not rail["Activity"].parentWidget()
        top = {button.accessibleName(): button for button
               in win.menuBar().findChildren(QToolButton, "topIcon") if button.isVisible()}
        assert set(top) == {"Search in Current View", "Settings"}
        settings = win._tool_windows[win.settings_view]
        engines = win._tool_windows[win.dashboard_view]
        top["Settings"].click()
        assert settings.isVisible()
        assert settings.windowModality() == Qt.WindowModality.NonModal
        assert win.settings_view.content.parentWidget() is settings
        assert win.tabs.currentWidget() is win.project_view

        controls = settings.findChild(WindowButtons)
        buttons = controls.findChildren(QToolButton)
        assert [button.accessibleName() for button in buttons] == ["Close"]
        assert settings.resize_grip.isVisible()
        width = settings.width()
        settings.resize(width + 60, settings.height())
        assert settings.width() == width + 60

        draft = str(tmp_path / "draft")
        win.settings_view.workspace.setText(draft)
        settings.findChild(QToolButton, "windowClose").click()
        assert not settings.isVisible()
        assert win.settings_view.content.parentWidget() is win.settings_view
        top["Settings"].click()
        top["Settings"].click()
        assert settings.isVisible() and win.settings_view.workspace.text() == draft

        rail["Engines"].click()
        assert engines.isVisible() and win.tabs.currentWidget() is win.project_view
        win.open_engine_settings("sast")
        assert win.settings_view.engine_selector.currentData() == "sast"
        assert settings.isVisible() and win.tabs.currentWidget() is win.project_view

        menu = rail["Notifications"].menu()
        menu.aboutToShow.emit()
        assert menu.actions()[-1].text() == "No failed tasks"

        def failing_task():
            raise RuntimeError("Test diagnostic")

        win.submit(failing_task, label="Test failed task")
        _drain(qapp, win)
        menu.aboutToShow.emit()
        menu.actions()[-1].trigger()
        assert win.tabs.currentWidget() is win.activity_view
        assert win.activity_view.detail.currentWidget() is win.activity_view.log_view
        assert "Test diagnostic" in win.activity_view.log_view.toPlainText()

        win.shell.open_page(win.home_view)
        assert not settings.isVisible() and not engines.isVisible()
        win.shell.welcome_settings.click()
        assert win.tabs.currentWidget() is win.settings_view
        assert win.settings_view.content.parentWidget() is win.settings_view
        assert win.settings_view.workspace.text() == draft
    finally:
        win._close_tool_windows()
        win.hide()


def test_session_tools_keep_the_device_view_and_screen_visible(qapp, tmp_path):
    cfg = load_config(workspace=tmp_path)
    cfg.ensure_dirs()
    win = _make_window(cfg)
    win.show()
    win.resize(1220, 790)
    win.load_source_folder(str(tmp_path))
    _drain(qapp, win)
    try:
        session = win.shell.session_tools
        names = [session.tabs.tabText(i) for i in range(session.tabs.count())]
        assert names == ["Frida Hooks", "Runtime", "App Data", "Proxy", "Network", "Simulator"]
        assert not session.expanded
        assert win.shell.target_rows["Source Scan"].isVisible()
        assert win.shell.target_rows["APK Analysis"].isHidden()
        rail = {b.accessibleName(): b for b in win.shell.findChildren(QToolButton, "railButton")}
        rail["Devices"].click()
        assert win.tabs.currentWidget() is win.project_view
        tree = win.workspace_sidebar.tree
        tree.itemClicked.emit(tree.topLevelItem(0).child(0), 0)
        assert win.tabs.currentWidget() is win.emulator_view

        # Keep this check independent of a real Android device or emulator.
        win.screen_dock.setWidget(QLabel("Device screen fixture"))
        win.screen_dock.show()
        for index, tool in enumerate(names):
            session.open_tool(tool)
            assert session.expanded
            assert session.pages.currentIndex() == index
            assert win.tabs.currentWidget() is win.emulator_view
            assert win.screen_dock.isVisible()
        qapp.processEvents()
        splitter = session.parentWidget()
        editor_size, panel_size = splitter.sizes()
        splitter.setSizes([editor_size - 45, panel_size + 45])
        assert splitter.sizes()[1] > panel_size
        session.hide_panel()
        assert session.pages.isHidden() and win.screen_dock.isVisible()
        _drain(qapp, win)
    finally:
        win.screen_dock.hide()
        win.hide()


def test_workspace_menu_dismisses_on_click_outside(qapp, tmp_path):
    from PyQt6.QtCore import QPoint
    from PyQt6.QtTest import QTest

    cfg = load_config(workspace=tmp_path)
    cfg.ensure_dirs()
    win = _make_window(cfg)
    win.show()
    win.resize(1100, 660)
    win.load_source_folder(str(tmp_path))
    _drain(qapp, win)
    bar = win.menuBar()
    file_action = bar.actions()[0]
    file_menu = file_action.menu()
    details = win.project_view.details.viewport()
    try:
        for target, point in ((details, details.rect().center()),
                              (bar, QPoint(bar.width() // 2, bar.height() // 2))):
            QTest.mouseClick(bar, Qt.MouseButton.LeftButton,
                             pos=bar.actionGeometry(file_action).center())
            assert file_menu.isVisible()
            QTest.mouseClick(target, Qt.MouseButton.LeftButton, pos=point)
            assert not file_menu.isVisible()
    finally:
        file_menu.hide()
        win.hide()


def test_workspace_status_keeps_the_project_visible_during_progress(qapp, tmp_path):
    cfg = load_config(workspace=tmp_path)
    cfg.ensure_dirs()
    win = _make_window(cfg)
    win.show()
    source = tmp_path / "shop-rn"
    source.mkdir()
    win.load_source_folder(str(source))
    _drain(qapp, win)
    win._set_busy(True)
    try:
        win.status("Detecting project type…")
        qapp.processEvents()
        assert win.workspace_breadcrumb.text() == source.name
        assert win.workspace_breadcrumb.toolTip() == str(source)
        assert win.workspace_breadcrumb.isVisible() and win.progress.isVisible()
        assert win.workspace_breadcrumb.geometry().right() < win.status_note.geometry().left()
        win.dismiss_status.click()
        assert win.progress.isVisible() and win.dismiss_status.isHidden()
        assert win.workspace_breadcrumb.text() == source.name
    finally:
        win._set_busy(False)
        win.hide()


def test_source_scan_desktop_uses_project_engine(qapp, tmp_path):
    cfg = load_config(workspace=tmp_path / "workspace")
    cfg.ensure_dirs()
    target = tmp_path / "project"
    target.mkdir()
    (target / "package.json").write_text('{"dependencies":{"react-native":"0.80.0"}}')
    (target / "api.ts").write_text('const url = "http://example.org";')
    win = _make_window(cfg)
    view = win.project_view
    view.path.setText(str(target))
    view.scan.click()
    _drain(qapp, win)
    assert view.report == win.engine("project").scan(str(target))
    assert view.table.item(0, 0).text() == "CLEARTEXT_HTTP_LITERAL"
    assert view.coverage.rowCount() == len(view.report["rules"])
    assert view.export.isEnabled()
    assert "MASVS-NETWORK-1" in view.details.toPlainText()
    view.search.setText("missing-file")
    assert view.table.isRowHidden(0)
    assert "No findings match" in view.details.toPlainText()


def test_compare_desktop_uses_project_engine(qapp, tmp_path):
    import json

    cfg = load_config(workspace=tmp_path / "workspace")
    cfg.ensure_dirs()
    win = _make_window(cfg)
    view = win.tabs.widget(next(i for i in range(win.tabs.count())
                                if win.tabs.tabText(i) == "Compare"))
    target = tmp_path / "project"
    target.mkdir()
    (target / "package.json").write_text('{"dependencies":{"react-native":"0.80.0"}}')
    source = target / "api.ts"
    source.write_text('const url = "http://example.org";')
    before = tmp_path / "before.json"
    before.write_text(json.dumps(win.engine("project").scan(str(target))), encoding="utf-8")
    source.write_text('const url = "https://example.org";')
    after = tmp_path / "after.json"
    after.write_text(json.dumps(win.engine("project").scan(str(target))), encoding="utf-8")
    view.before.setText(str(before))
    view.after.setText(str(after))
    view.run.click()
    _drain(qapp, win)
    assert view.table.item(0, 0).text() == "Not detected"
    assert "Not detected: 1" in view.summary.text()
    assert view.counts["not_detected"].text() == "1"
    assert "confirm the fix" in view.details.toPlainText()


def test_sast_view_has_all_analyzer_tabs(qapp, tmp_path):
    cfg = load_config(workspace=tmp_path)
    cfg.ensure_dirs()
    win = _make_window(cfg)
    _drain(qapp, win)
    sub = [win.sast_view.tabs.tabText(i) for i in range(win.sast_view.tabs.count())]
    for expected in (
        "Overview", "Findings", "Permissions", "Certificate", "Manifest",
        "Network", "Code Analysis", "Binary / NDK", "API", "Trackers",
        "Secrets", "Components", "Files", "Raw JSON",
    ):
        assert expected in sub
    assert win.sast_view.tabs.tabBar().isHidden()
    sections = win.sast_view.sections
    sections.setCurrentItem(sections.findItems("Permissions", Qt.MatchFlag.MatchExactly)[0])
    assert win.sast_view.tabs.currentIndex() == sub.index("Permissions")


def _hooks_view(win):
    from mobiqube.gui.hooks_view import HooksView

    return win.shell.session_tools.findChild(HooksView)


def test_hook_library_loads_into_combo(qapp, tmp_path):
    cfg = load_config(workspace=tmp_path)
    cfg.ensure_dirs()
    win = _make_window(cfg)
    _drain(qapp, win)
    view = _hooks_view(win)
    assert view.combo.count() >= 15  # large inbuilt library


def test_multi_hook_builds_combined_script(qapp, tmp_path):
    cfg = load_config(workspace=tmp_path)
    cfg.ensure_dirs()
    win = _make_window(cfg)
    _drain(qapp, win)
    view = _hooks_view(win)
    # Two method rows on two classes, one library hook row.
    view.multi.setRowCount(0)
    view._multi_add_row("com.a.B", "login")
    view._multi_add_row("com.a.C", "check")
    view.multi_lib.setCurrentIndex(view.multi_lib.findData("ssl-pinning-bypass"))
    view._multi_add_lib()
    view._multi_build()
    _drain(qapp, win)
    script = view.custom.toPlainText()
    assert script.count("Java.perform") >= 3
    assert "com.a.B" in script and "com.a.C" in script


def test_custom_hook_runs_typed_source_on_simulator(qapp, tmp_path):
    cfg = load_config(workspace=tmp_path)
    cfg.ensure_dirs()
    win = _make_window(cfg)
    _drain(qapp, win)
    view = _hooks_view(win)
    view.device.setCurrentIndex(view.device.findData("sim"))
    view.custom.setPlainText("Java.perform(function(){ send({tag:'t', msg:'hi'}); });")
    view._custom_run()
    _drain(qapp, win)
    assert "loaded=True" in view.output.toPlainText()


def test_sast_view_populates_tables(qapp, tmp_path):
    cfg = load_config(workspace=tmp_path)
    cfg.ensure_dirs()
    win = _make_window(cfg)
    _drain(qapp, win)
    ctx = {
        "file_name": "x.apk",
        "package_name": "com.x",
        "appsec": {
            "security_score": 42,
            "high": [{"title": "H", "description": "d"}],
            "warning": [], "info": [],
        },
        "permissions": {"android.permission.INTERNET": {"status": "normal", "info": "net"}},
        "certificate_analysis": {"certificate_findings": [["info", "signed", "ok"]]},
        "manifest_analysis": {
            "manifest_findings": [{"severity": "high", "title": "t", "description": "d"}]
        },
        "code_analysis": {
            "findings": {"rule1": {"metadata": {"severity": "warning"}, "files": {"a.java": "1"}}}
        },
        "files": ["a/b.txt", "c.xml"],
    }
    win.sast_view._populate(ctx)
    assert "42" in win.sast_view.summary.text()
    assert win.sast_view.t_findings.rowCount() == 1
    assert win.sast_view.t_perms.rowCount() == 1
    sections = win.sast_view.sections
    sections.setCurrentItem(sections.findItems("Permissions", Qt.MatchFlag.MatchExactly)[0])
    win.sast_view.t_perms.selectRow(0)
    assert "android.permission.INTERNET" in win.sast_view.details.toPlainText()
    assert win.sast_view.t_code.rowCount() == 1
    assert win.sast_view.file_tree.topLevelItemCount() == 2  # 'a' dir + 'c.xml'


class _SlowEmulator:
    """Stands in for the emulator engine: writes to the live log over ~1.5s."""

    def __init__(self, log_path):
        self.log_path = log_path

    def start(self):
        import time

        for i in range(3):
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(f"boot line {i}\n")
            time.sleep(0.5)
        return {"started": True}


def _find_emulator_view(win):
    from mobiqube.gui.emulator_view import EmulatorView

    for i in range(win.tabs.count()):
        if isinstance(win.tabs.widget(i), EmulatorView):
            return win.tabs.widget(i)
    raise AssertionError("Emulator tab not found")


def test_emulator_tab_shows_live_log_progress_and_resets(qapp, tmp_path):
    import time

    cfg = load_config(workspace=tmp_path)
    cfg.ensure_dirs()
    win = _make_window(cfg)
    _drain(qapp, win)
    view = _find_emulator_view(win)
    win._engines["emulator"] = _SlowEmulator(cfg.logs_dir / "emulator.log")

    launch = next(b for b in view._busy_buttons if b.text() == "Launch emulator")
    launch.click()
    assert view.progress.maximum() == 0          # busy animation on
    assert not launch.isEnabled()                # no double launch
    assert "Running: Launching emulator" in view.activity.text()

    # Log lines must appear while the step is still running (live, not at the end).
    seen_live = False
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline and not seen_live:
        qapp.processEvents()
        if "boot line 0" in view.output.toPlainText() and view._steps:
            seen_live = True
        time.sleep(0.05)
    assert seen_live

    _drain(qapp, win)
    for _ in range(10):
        qapp.processEvents()
    text = view.output.toPlainText()
    assert "boot line 2" in text
    assert "Launching emulator and waiting for Android to boot finished" in text
    assert view.progress.maximum() == 1          # busy animation off
    assert launch.isEnabled()
    assert view.activity.text().startswith("Idle")


def test_background_connection_poll_is_quiet(qapp, tmp_path):
    cfg = load_config(workspace=tmp_path)
    cfg.ensure_dirs()
    win = _make_window(cfg)
    _drain(qapp, win)
    assert win._conn_timer.interval() == 30000   # not every 6s any more
    busy_before = win._busy
    win._refresh_connection()
    assert win._busy == busy_before              # no busy flicker for the poll
    _drain(qapp, win)


def test_severity_sorts_most_severe_first(qapp):
    from mobiqube.gui.sast_view import _Table

    t = _Table(["Severity", "Issue"])
    t.fill([["info", "a"], ["warning", "b"], ["high", "c"], ["secure", "d"], ["high", "e"]],
           sev_col=0)
    order = [t.item(r, 0).text() for r in range(t.rowCount())]
    assert order == ["high", "high", "warning", "info", "secure"]


def test_dast_simulator_target_enumerates_and_explains_hardware_only(qapp, tmp_path):
    from mobiqube.gui.dast_view import DastView

    cfg = load_config(workspace=tmp_path)
    cfg.ensure_dirs()
    win = _make_window(cfg)
    _drain(qapp, win)
    view = next(win.tabs.widget(i) for i in range(win.tabs.count())
                if isinstance(win.tabs.widget(i), DastView))
    view.device.setCurrentIndex(view.device.findData("sim"))

    view.technique.setCurrentIndex(view.technique.findText("Enumerate: applications"))
    view._run()
    _drain(qapp, win)
    out = view.output.toPlainText()
    assert "jakhar.aseem.diva" in out
    assert "error" not in out.lower()

    view.technique.setCurrentIndex(view.technique.findText("Device: capture logcat"))
    view._run()
    _drain(qapp, win)
    assert "needs a real device or the emulator" in view.output.toPlainText()


def test_settings_wheel_scrolls_past_focused_inputs(qapp, tmp_path):
    from PyQt6.QtCore import QPoint, QPointF
    from PyQt6.QtGui import QWheelEvent
    from PyQt6.QtTest import QTest

    from mobiqube.gui.form_scroll import FormScrollArea

    def scroll_down(widget):
        center = widget.rect().center()
        event = QWheelEvent(
            QPointF(center), QPointF(widget.mapToGlobal(center)),
            QPoint(), QPoint(0, -120), Qt.MouseButton.NoButton,
            Qt.KeyboardModifier.NoModifier, Qt.ScrollPhase.ScrollUpdate, False,
        )
        qapp.sendEvent(widget, event)
        QTest.qWait(170)

    cfg = load_config(workspace=tmp_path)
    cfg.ensure_dirs()
    win = _make_window(cfg)
    win.show()
    win.resize(1000, 550)
    win._open_settings()
    _drain(qapp, win)
    try:
        view = win.settings_view
        view.open_engine("sast")
        qapp.processEvents()
        scroll = view.pages.currentWidget()
        assert isinstance(scroll, FormScrollArea)
        bar = scroll.verticalScrollBar()
        assert bar.maximum() > 0
        for control, value in ((view.mobsf_port, view.mobsf_port.value),
                               (view.engine_selector, view.engine_selector.currentText)):
            control.setFocus()
            bar.setValue(0)
            before = value()
            scroll_down(control)
            assert value() == before
            assert bar.value() > 0
        bar.setValue(0)
        port = view.mobsf_port.value()
        scroll_down(view.mobsf_port.lineEdit())
        assert view.mobsf_port.value() == port and bar.value() > 0
        bar.setValue(0)
        scroll_down(bar)
        assert bar.value() > 0
    finally:
        win.hide()


def test_settings_save_and_reload_roundtrip(qapp, tmp_path, monkeypatch):
    import mobiqube.config as cfgmod
    from mobiqube.config import load_config

    # Redirect the default config path into the temp dir.
    cfg_path = tmp_path / "config.toml"
    monkeypatch.setattr(cfgmod, "DEFAULT_CONFIG_PATH", cfg_path)
    from mobiqube.gui import settings_view
    monkeypatch.setattr(settings_view, "DEFAULT_CONFIG_PATH", cfg_path)

    cfg = load_config(workspace=tmp_path)
    cfg.mobsf.startup_timeout = 186.25
    cfg.ensure_dirs()
    win = _make_window(cfg)
    _drain(qapp, win)
    view = next(win.tabs.widget(i) for i in range(win.tabs.count())
                if isinstance(win.tabs.widget(i), settings_view.SettingsView))
    view.mobsf_port.setValue(8222)
    view.emu_api.setValue(29)
    view.vt_enabled.setChecked(True)
    view._save()
    assert cfg_path.is_file()
    reloaded = load_config(cfg_path)
    assert reloaded.mobsf.port == 8222
    assert reloaded.mobsf.startup_timeout == 186.25
    assert reloaded.emulator.api_level == 29
    assert reloaded.mobsf.vt_enabled is True


def test_window_geometry_is_remembered(qapp, tmp_path):
    from PyQt6.QtGui import QCloseEvent

    cfg = load_config(workspace=tmp_path)
    cfg.ensure_dirs()
    win = _make_window(cfg)
    win._settings.remove("geometry")
    win.resize(1000, 700)
    win.closeEvent(QCloseEvent())
    assert win._settings.value("geometry") is not None


def test_findings_filter_hides_nonmatching_rows(qapp, tmp_path):
    cfg = load_config(workspace=tmp_path)
    cfg.ensure_dirs()
    win = _make_window(cfg)
    _drain(qapp, win)
    fv = win.findings_view
    fv._fill([
        {"severity": "high", "source": "sast", "title": "SQL injection", "id": "1"},
        {"severity": "info", "source": "manual", "title": "verbose logging", "id": "2"},
    ])
    fv.search.edit.setText("sql")
    assert not fv.table.isRowHidden(0)
    assert fv.table.isRowHidden(1)
    fv.search.edit.clear()
    assert not fv.table.isRowHidden(1)


def test_table_copy_helpers_cover_selection(qapp, tmp_path):
    from PyQt6.QtWidgets import QTableWidget, QTableWidgetItem

    from mobiqube.gui.table_tools import as_json, as_markdown, as_tsv, selected_grid

    t = QTableWidget(2, 2)
    t.setHorizontalHeaderLabels(["Severity", "Issue"])
    for r, (s, i) in enumerate([("high", "a"), ("info", "b")]):
        t.setItem(r, 0, QTableWidgetItem(s))
        t.setItem(r, 1, QTableWidgetItem(i))
    t.selectAll()
    headers, rows = selected_grid(t)
    assert headers == ["Severity", "Issue"] and len(rows) == 2
    assert as_tsv(headers, rows).splitlines()[1] == "high\ta"
    assert '"Severity": "high"' in as_json(headers, rows)
    assert as_markdown(headers, rows).startswith("| Severity | Issue |")


def test_drag_drop_loads_apk_into_static(qapp, tmp_path):
    from PyQt6.QtCore import QMimeData, QPointF, Qt, QUrl
    from PyQt6.QtGui import QDragEnterEvent, QDropEvent

    cfg = load_config(workspace=tmp_path)
    cfg.ensure_dirs()
    win = _make_window(cfg)
    _drain(qapp, win)
    apk = tmp_path / "sample.apk"
    apk.write_bytes(b"PK\x03\x04")
    md = QMimeData()
    md.setUrls([QUrl.fromLocalFile(str(apk))])
    pos = QPointF(1, 1)
    args = (Qt.DropAction.CopyAction, md, Qt.MouseButton.LeftButton,
            Qt.KeyboardModifier.NoModifier)
    enter = QDragEnterEvent(pos.toPoint(), *args)
    win.dragEnterEvent(enter)
    assert enter.isAccepted()
    win.dropEvent(QDropEvent(pos, *args))
    assert Path(win.sast_view.path.text()) == apk
    assert win.tabs.currentWidget() is win.sast_view


def test_engine_manager_filters_statuses_and_verifies_only_one_engine(qapp, tmp_path, monkeypatch):
    cfg = load_config(workspace=tmp_path)
    cfg.ensure_dirs()
    win = _make_window(cfg)
    _drain(qapp, win)
    dash = win.dashboard_view
    assert dash.engines.count() == len(dash.registry)
    dash.report = {
        "sast": {"ready": True},
        "proxy": {"ready": False, "details": {"mitmdump": None}},
        "dast": {"ready": False, "details": {"error": "Preflight failed"}},
    }
    dash._update_results()
    assert dash.engines.count() == 3
    assert dash.filters.button(1).text() == "Ready (1)"
    assert dash._state("dast") == "error"
    assert dash.filters.button(2).text() == "Configuration required (1)"
    dash.filters.button(2).click()
    assert dash.engines.count() == 1
    assert dash.selected_engine == "proxy"
    assert any(label.text() == "Not detected" for label in dash.findChildren(QLabel))
    dash.search.setText("missing-engine")
    assert dash.engines.count() == 0
    assert not dash.recheck.isEnabled()
    dash.search.clear()
    dash.filters.button(0).click()
    dash.search.setText("mitmproxy")
    assert dash.selected_engine == "proxy"

    calls = []
    pending = []

    class StubProxy:
        summary = "Proxy"

        def __init__(self, config):
            calls.append("proxy")

        def preflight(self):
            return {"ready": True, "details": {"mitmdump": "test-tool"}}

    def capture(work, on_result, on_error):
        pending.append((work, on_result))

    monkeypatch.setitem(dash.registry, "proxy", StubProxy)
    monkeypatch.setattr(win, "submit", capture)
    dash.recheck.click()
    assert dash._state("proxy") == "pending"
    work, on_result = pending.pop()
    on_result(work())
    assert calls == ["proxy"]
    assert dash._state("proxy") == "ready"
    assert dash.filters.button(1).text() == "Ready (2)"


def test_engine_configuration_saves_key_outside_toml(qapp, tmp_path, monkeypatch):
    from mobiqube import config
    from mobiqube.gui import engine_configuration, settings_view

    path = tmp_path / "engine-config.toml"
    monkeypatch.setattr(config, "DEFAULT_CONFIG_PATH", path)
    monkeypatch.setattr(settings_view, "DEFAULT_CONFIG_PATH", path)
    cfg = load_config(workspace=tmp_path)
    cfg.ensure_dirs()
    win = _make_window(cfg)
    _drain(qapp, win)
    credentials = {}
    monkeypatch.setattr(engine_configuration, "read_mobsf_key", credentials.get)
    monkeypatch.setattr(engine_configuration, "write_mobsf_key", credentials.__setitem__)
    view = win.settings_view
    win.shell.open_page(win.dashboard_view)
    win.dashboard_view.selected_engine = "sast"
    win.dashboard_view.configure.click()
    assert win.tabs.currentWidget() is view
    assert view.navigation.currentItem().text() == "Engines"
    assert view.engine_selector.currentData() == "sast"
    url = "https://mobsf.example.test"
    key = "unit-test-key"
    view.connection.url.setText(url)
    view.connection.key.setText(key)
    assert view.has_unsaved_changes()
    view.navigation.setCurrentRow(0)
    assert view.connection.key.text() == key
    view._save()

    assert not view.has_unsaved_changes()
    assert view.saved_note.text() == "Saved"
    assert credentials == {url: key}
    assert key not in path.read_text(encoding="utf-8")
    assert "api_key" not in path.read_text(encoding="utf-8")
    assert load_config(path).mobsf.url == url
    view.connection.key.setText("replacement-test-key")

    def fail_to_save(*args):
        raise OSError("Test write failure")

    monkeypatch.setattr(engine_configuration, "save_config", fail_to_save)
    warnings = []
    monkeypatch.setattr(
        settings_view.QMessageBox, "warning", lambda *args: warnings.append(args[-1])
    )
    view._save()
    assert "Test write failure" in warnings[0]
    assert view.has_unsaved_changes()
    assert credentials == {url: key}
    external = path.read_text(encoding="utf-8") + "\n# external edit\n"
    path.write_text(external, encoding="utf-8")
    prompts = []

    def cancel(*args):
        prompts.append(args[1])
        return settings_view.QMessageBox.StandardButton.Cancel

    monkeypatch.setattr(settings_view.QMessageBox, "question", cancel)
    view._save()
    assert path.read_text(encoding="utf-8") == external
    assert prompts == ["Configuration changed"]
    assert not view.confirm_discard()
    view._reset_defaults()
    assert view.connection.key.text() == "replacement-test-key"
    assert prompts == ["Configuration changed", "Unsaved settings", "Reset settings"]


def test_mobsf_connection_check_uses_authenticated_read_only_request():
    import httpx

    from mobiqube.mobsf_client import MobSFClient

    def server(request):
        assert request.method == "GET"
        assert request.url.path == "/api/v1/scans"
        assert request.headers["Authorization"] == "unit-test-key"
        return httpx.Response(200, json={"count": 0, "content": []})

    with MobSFClient("https://mobsf.example.test", "unit-test-key") as client:
        client._client.close()
        client._client = httpx.Client(base_url=client.base_url,
                                      headers={"Authorization": client.api_key},
                                      transport=httpx.MockTransport(server))
        assert client.verify_connection() == "Connection verified. MobSF accepted the API key."


def test_activity_log_records_labelled_tasks(qapp, tmp_path):
    cfg = load_config(workspace=tmp_path)
    cfg.ensure_dirs()
    win = _make_window(cfg)
    _drain(qapp, win)
    activity = next(win.tabs.widget(i) for i in range(win.tabs.count())
                    if win.tabs.tabText(i) == "Activity")
    before = activity.table.rowCount()
    win.submit(lambda: {"ok": 1}, label="Test task", params={"x": 1})
    _drain(qapp, win)
    for _ in range(10):
        qapp.processEvents()
    assert activity.table.rowCount() == before + 1
    # newest row is at the top and shows the label + finished status
    assert activity.table.item(0, 0).text() == "Test task"
    assert activity.table.item(0, 2).text() == "finished"
    activity.table.selectRow(0)
    assert '"ok": 1' in activity.out.toPlainText()
    assert '"x": 1' in activity.params.toPlainText()


def test_quiet_tasks_are_not_logged(qapp, tmp_path):
    cfg = load_config(workspace=tmp_path)
    cfg.ensure_dirs()
    win = _make_window(cfg)
    _drain(qapp, win)
    n = len(win.activity.entries)
    win.submit(lambda: 1, quiet=True, label="should be skipped")
    _drain(qapp, win)
    assert len(win.activity.entries) == n


def _make_project(win, name, folder, kind="source"):
    from mobiqube.projects import Target

    folder.mkdir(parents=True, exist_ok=True)
    return win.project_store.create(
        name, [Target(id="", kind=kind, path=str(folder), label=folder.name)]
    )


def test_findings_view_is_scoped_to_the_current_project(qapp, tmp_path):
    from mobiqube.projects import Finding

    cfg = load_config(workspace=tmp_path)
    cfg.ensure_dirs()
    win = _make_window(cfg)
    _drain(qapp, win)
    alpha = _make_project(win, "Alpha", tmp_path / "alpha")
    beta = _make_project(win, "Beta", tmp_path / "beta")
    win.project_store.add_findings(alpha.id, [Finding(
        id="finding-alpha", scan_id="scan-001", target_id=alpha.targets[0].id,
        rule_id="RULE_A", title="Only Alpha", severity="high", source="source",
    )])
    win.project_store.add_findings(beta.id, [Finding(
        id="finding-beta", scan_id="scan-001", target_id=beta.targets[0].id,
        rule_id="RULE_B", title="Only Beta", severity="warning", source="source",
    )])

    def titles():
        view = win.findings_view
        return [view.table.item(row, 2).text() for row in range(view.table.rowCount())]

    win.open_project(alpha.id)
    assert titles() == ["Only Alpha"]
    win.open_project(beta.id)
    assert titles() == ["Only Beta"]
    win.current_project = None
    win.findings_view.refresh()
    assert titles() == []


def test_source_scan_is_recorded_in_the_project(qapp, tmp_path):
    cfg = load_config(workspace=tmp_path)
    cfg.ensure_dirs()
    win = _make_window(cfg)
    folder = tmp_path / "app" / "src" / "main"
    folder.mkdir(parents=True)
    win.load_source_folder(str(tmp_path / "app"))
    project = win.current_project
    assert project is not None
    report = {
        "schema_version": 1,
        "tool_version": "test",
        "project": {"path": str(tmp_path / "app")},
        "findings": [{
            "rule_id": "CLEARTEXT_HTTP_LITERAL",
            "finding_id": "source-finding-1",
            "status": "potential",
            "path": "src/main/Api.kt",
            "line": 12,
            "message": "A string literal contains a cleartext HTTP URL.",
            "remediation": "Use HTTPS.",
        }],
        "summary": {"files_checked": 1, "files_skipped": 0, "findings": 1},
        "rules": [],
        "skipped_files": [],
    }
    win.record_source_scan(report, str(tmp_path / "app"))
    findings = win.project_store.list_findings(project.id)
    assert [finding.title for finding in findings] == ["CLEARTEXT_HTTP_LITERAL"]
    assert findings[0].severity == "warning"
    assert findings[0].source == "source"
    stored = win.project_store.get(project.id)
    assert stored is not None and len(stored.scans) == 1
    assert stored.scans[0].engine == "project"
    assert (win.project_store.project_dir(project.id) / stored.scans[0].report_file).is_file()
    win.findings_view.refresh()
    assert win.findings_view.table.rowCount() == 1


def test_sast_scan_findings_are_stored_once_per_hash(qapp, tmp_path):
    cfg = load_config(workspace=tmp_path)
    cfg.ensure_dirs()
    win = _make_window(cfg)
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK\x03\x04fake")
    report = {
        "hash": "deadbeef",
        "file_name": apk.name,
        "appsec": {
            "security_score": 42,
            "high": [{
                "title": "Debug enabled",
                "description": "android:debuggable is true",
                "file": "AndroidManifest.xml",
                "line": 7,
            }],
            "warning": [],
            "info": [],
        },
    }
    cfg.reports_dir.mkdir(parents=True, exist_ok=True)
    (cfg.reports_dir / "deadbeef.json").write_text(json.dumps(report), encoding="utf-8")
    win.load_app(str(apk))
    project = win.current_project
    assert project is not None
    win.import_scan_findings("deadbeef")
    _drain(qapp, win)
    findings = win.project_store.list_findings(project.id)
    assert [finding.title for finding in findings] == ["Debug enabled"]
    assert findings[0].severity == "high" and findings[0].source == "sast"
    stored = win.project_store.get(project.id)
    assert stored is not None and len(stored.scans) == 1
    assert stored.scans[0].summary["security_score"] == 42

    win.import_scan_findings("deadbeef")
    _drain(qapp, win)
    assert len(win.project_store.get(project.id).scans) == 1


def test_activity_view_shows_only_the_current_project(qapp, tmp_path):
    cfg = load_config(workspace=tmp_path)
    cfg.ensure_dirs()
    win = _make_window(cfg)
    alpha = _make_project(win, "Alpha", tmp_path / "alpha")
    beta = _make_project(win, "Beta", tmp_path / "beta")
    win.project_store.add_activity(alpha.id, "Alpha task")
    win.project_store.add_activity(beta.id, "Beta task")

    def labels():
        view = win.activity_view
        return {view.table.item(row, 0).text() for row in range(view.table.rowCount())}

    win.open_project(alpha.id)
    assert "Alpha task" in labels()
    assert "Beta task" not in labels()
    win.open_project(beta.id)
    assert "Beta task" in labels()
    assert "Alpha task" not in labels()


def test_labelled_tasks_are_written_to_the_open_project(qapp, tmp_path):
    cfg = load_config(workspace=tmp_path)
    cfg.ensure_dirs()
    win = _make_window(cfg)
    project = _make_project(win, "Tasks", tmp_path / "tasks")
    win.open_project(project.id)
    win.submit(lambda: {"ok": 2}, label="Project task", params={"x": 2})
    _drain(qapp, win)
    entries = win.project_store.list_activity(project.id)
    task = next(entry for entry in entries if entry["message"] == "Project task")
    assert task["status"] == "finished"
    assert task["output"] == {"ok": 2}
    assert task["params"] == {"x": 2}
    win.activity_view.refresh()
    labels = {
        win.activity_view.table.item(row, 0).text()
        for row in range(win.activity_view.table.rowCount())
    }
    assert "Project task" in labels
