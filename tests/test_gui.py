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
        "Frida Hooks",
        "Runtime",
        "App Data",
        "Proxy",
        "Network",
        "Simulator",
        "Project Overview",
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
    assert win.tabs.currentWidget() is win.project_overview
    assert win.project_view.path.text() == str(folder)
    assert not win.sast_view.path.text()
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
            "Explorer", "Source Scan", "APK Analysis", "Findings",
            "Dynamic Analysis", "Devices", "Activity", "Engines", "Notifications",
        }
        assert rail["Activity"].parentWidget() is rail["Notifications"].parentWidget()
        assert rail["Engines"].parentWidget() is rail["Activity"].parentWidget()
        menu_labels = {action.text().replace("&", "") for action in win.menuBar().actions()}
        assert "Workflow" not in menu_labels
        workflow = next(
            action.menu() for action in win._scan_menu.actions() if action.text() == "Workflow"
        )
        assert [action.text() for action in workflow.actions()] == ["APK Assessment", "Recent Runs"]
        recent = workflow.actions()[1].menu()
        recent.aboutToShow.emit()
        assert recent.actions()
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


def test_session_tools_open_as_documents_and_keep_the_device_screen_visible(qapp, tmp_path):
    cfg = load_config(workspace=tmp_path)
    cfg.ensure_dirs()
    win = _make_window(cfg)
    win.show()
    win.resize(1220, 790)
    win.load_source_folder(str(tmp_path))
    _drain(qapp, win)
    try:
        rail = {b.accessibleName(): b for b in win.shell.findChildren(QToolButton, "railButton")}
        assert win.tabs.currentWidget() is win.project_view
        assert rail["Source Scan"].isChecked()
        rail["Explorer"].click()
        assert win.tabs.currentWidget() is win.project_overview
        project = win.workspace_sidebar.tree.topLevelItem(0)
        assert project.child(0).child(0).text(0) == tmp_path.name
        assert project.child(1).child(0).text(0).startswith("+ Add APK")
        rail["Devices"].click()
        assert win.tabs.currentWidget() is win.emulator_view
        tree = win.workspace_sidebar.tree
        tree.itemClicked.emit(tree.topLevelItem(0).child(0), 0)
        assert win.tabs.currentWidget() is win.emulator_view

        # Keep this check independent of a real Android device or emulator.
        win.screen_dock.setWidget(QLabel("Device screen fixture"))
        win.screen_dock.show()
        rail["Dynamic Analysis"].click()
        assert win.tabs.currentWidget() is win.dast_view
        tools = tree.topLevelItem(1)
        names = [tools.child(i).text(0) for i in range(tools.childCount())]
        assert names == ["Frida Hooks", "Runtime", "App Data", "Proxy", "Network", "Simulator"]
        for index, tool in enumerate(names):
            tree.itemClicked.emit(tools.child(index), 0)
            assert win.tabs.currentWidget() is win.session_pages[tool]
            assert win.shell.documents.tabText(win.shell.documents.currentIndex()) == tool
            assert win.screen_dock.isVisible()
        count = win.shell.documents.count()
        advanced = {action.text(): action for action in win.advanced_menu.actions()}
        advanced["Frida Hooks"].trigger()
        assert win.tabs.currentWidget() is win.session_pages["Frida Hooks"]
        assert win.shell.documents.count() == count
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
    workspace = win.project_view
    try:
        for target, point in ((workspace, workspace.rect().center()),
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
    win.load_source_folder(str(target))
    view.scan.click()
    _drain(qapp, win)
    assert view.report == win.engine("project").scan(str(target))
    assert view.table.item(0, 0).text() == "Potential Finding"
    assert view.table.item(0, 0).data(Qt.ItemDataRole.UserRole) == "potential"
    assert view.table.item(0, 1).text() == "CLEARTEXT_HTTP_LITERAL"
    assert win.findings_view.table.item(0, 3).text() == "CLEARTEXT_HTTP_LITERAL"
    assert view.coverage.rowCount() == len(view.report["rules"])
    assert not view.tabs.isHidden()
    assert "MASVS-NETWORK-1" in view.details.toPlainText()
    view.search.setText("missing-file")
    assert view.table.isRowHidden(0)
    assert "No findings match" in view.details.toPlainText()


def test_explorer_opens_source_code_preview(qapp, tmp_path):
    from mobiqube.projects import Target

    win = _make_window(load_config(workspace=tmp_path / "workspace"))
    root = tmp_path / "checkout"
    source = root / "src" / "example.py"
    source.parent.mkdir(parents=True)
    text = (
        '"""Module description.\n\nSecond paragraph.\n"""\n'
        "from pathlib import Path  # local path\n"
    )
    source.write_text(text, encoding="utf-8")
    project = win.project_store.create(
        "Source preview", [Target(id="", kind="source", path=str(root))],
    )
    win.open_project(project.id)
    win.show()
    tree = win.workspace_sidebar.tree
    target = tree.topLevelItem(0).child(0).child(0)
    target.setExpanded(True)
    directory = target.child(0)
    directory.setExpanded(True)
    tree.itemDoubleClicked.emit(directory.child(0), 0)
    preview = win.source_file
    editor = preview.editor

    assert win.tabs.currentWidget() is preview
    assert win.shell.category_buttons["Explorer"].isChecked()
    assert preview.breadcrumb.text() == "src › example.py"
    assert preview.breadcrumb.toolTip() == str(source)
    assert editor.isReadOnly() and editor.numbers.isVisible()
    assert editor.toPlainText() == text
    assert not preview.notice.isVisible()
    assert editor.document().findBlockByNumber(1).userState() == 1
    assert editor.document().findBlockByNumber(3).userState() == 0
    import_line = editor.document().findBlockByNumber(4)
    colors = {span.format.foreground().color().name() for span in import_line.layout().formats()}
    assert len(colors) == 2

    large = root / "large.txt"
    large.write_bytes(b"A" * (256 * 1024 + 1))
    win.show_source_file(str(root), str(large))
    assert preview.notice.isVisible()
    assert editor.toPlainText() == "A" * (256 * 1024)
    assert editor.document().firstBlock().layout().formats() == []
    win.hide()


@pytest.mark.parametrize("color_mode", ["dark", "light"])
def test_source_scan_workspace_history_filters_and_export(qapp, tmp_path, monkeypatch, color_mode):
    from time import time

    from PyQt6.QtWidgets import QFileDialog

    from mobiqube.gui.theme import DARK, LIGHT, _stylesheet
    from mobiqube.projects import Target

    win = _make_window(load_config(workspace=tmp_path / "workspace"))
    root = tmp_path / "source"
    other = tmp_path / "empty"
    root.mkdir()
    other.mkdir()
    source = root / "Api.kt"
    source.write_text("first line\nsecond line\n", encoding="utf-8")
    os.utime(source, (time() - 120, time() - 120))
    project = win.project_store.create("Source history", [
        Target(id="", kind="source", path=str(folder)) for folder in (root, other)
    ])
    older = {
        "project": {"path": str(root)},
        "summary": {"files_checked": 1, "files_skipped": 1},
        "findings": [
            {"rule_id": "LONG_ORIGINAL_RULE_IDENTIFIER", "status": "potential",
             "path": source.name, "line": 2, "message": "Original message",
             "remediation": "Original remediation"},
            {"rule_id": "REVIEW_RULE", "status": "review", "path": "../outside.kt", "line": 1},
        ],
        "rules": [{"rule_id": "LONG_ORIGINAL_RULE_IDENTIFIER", "status": "partial",
                   "files_checked": 1, "files_skipped": 1, "findings": 1,
                   "owasp": {"masvs": "MASVS-NETWORK-1"}}],
        "skipped_files": [
            {"path": "Ignored.kt", "rule_id": "REVIEW_RULE", "reason": "unreadable_file"},
        ],
    }
    latest = {
        "project": {"path": str(root)}, "summary": {"files_checked": 3, "files_skipped": 0},
        "findings": [], "rules": [], "skipped_files": [],
    }
    for report in (older, latest):
        win.project_store.add_scan(project.id, target_id=project.targets[0].id, engine="project",
                                   action="scan", raw=report)
    win.open_project(project.id)
    win.setStyleSheet(_stylesheet(DARK if color_mode == "dark" else LIGHT))
    win.resize(900, 740)
    win.show()
    shell, view = win.shell, win.project_view
    shell.category_buttons["Source Scan"].click()
    _drain(qapp, win)
    assert win.tabs.currentWidget() is view
    assert shell.category_buttons["Source Scan"].isChecked()
    assert not win.workspace_sidebar.isVisible()
    assert [view.tabs.tabText(i) for i in range(view.tabs.count())] == [
        "Findings (0)", "Rule Coverage (0)", "Skipped Files (0)", "Raw JSON",
    ]
    assert view.report == latest and view.history.count() == 2
    assert view.add_source.isHidden()
    assert not view.path.hasFrame()
    history_position = view.history.mapTo(view, view.history.rect().center())
    scan_position = view.scan.mapTo(view, view.scan.rect().center())
    assert abs(history_position.y() - scan_position.y()) <= 1
    assert history_position.x() < scan_position.x()
    assert view.counters["Files Checked"].text() == "3"
    assert view.finding_empty.text() == "No findings reported."
    assert view.skipped_empty.text() == "No skipped files."

    view.history.activated.emit(1)
    _drain(qapp, win)
    assert view.report == older
    assert view.breadcrumb.text() == "Source Analysis / source"
    assert view.tabs.tabText(0) == "Findings (2)"
    assert view.tabs.tabText(2) == "Skipped Files (1)"
    assert [counter.text() for counter in view.counters.values()] == ["1", "1", "1", "1"]
    assert view.coverage.item(0, 1).text() == "partial"
    assert view.skipped.item(0, 1).text() == "unreadable_file"
    view.skipped_search.setText("missing")
    assert view.skipped.isRowHidden(0)
    assert "match the search" in view.skipped_empty.text()
    assert "MASVS-NETWORK-1" in view.details.toPlainText()
    assert view.open_source.isVisible()
    view.open_source.click()
    assert win.tabs.currentWidget() is win.source_file
    assert win.source_file.editor.textCursor().block().text() == "second line"
    assert win.workspace_sidebar.isVisible()
    assert shell.category_buttons["Explorer"].isChecked()
    shell.category_buttons["Source Scan"].click()
    assert view.history.currentIndex() == 1
    view.status_filter.setCurrentIndex(view.status_filter.findData("review"))
    assert view.table.isRowHidden(0) and not view.table.isRowHidden(1)
    assert not view.open_source.isVisible()
    view.search.setText("missing")
    assert view.finding_count.text() == "0 of 2 results"
    assert "No findings match" in view.finding_empty.text()
    view.status_filter.setCurrentIndex(0)
    os.utime(source, (time() + 120, time() + 120))
    view.search.clear()
    assert not view.open_source.isVisible()
    assert "modified after the scan" in view.details.toPlainText()
    close = view.finding_panel.findChild(QToolButton, "apkInspectorClose")
    close.click()
    assert not view.finding_panel.isVisible()
    view.table.cellClicked.emit(0, 0)
    assert view.finding_panel.isVisible()

    view.tabs.setCurrentWidget(view.json_view)
    win._focus_top_search()
    assert view.json_view.search.hasFocus()
    assert view.json_view.editor.isReadOnly()
    assert json.loads(view.json_view.editor.toPlainText()) == older
    copy = next(button for button in view.json_view.findChildren(QPushButton)
                if button.text() == "Copy JSON")
    copy.click()
    assert json.loads(qapp.clipboard().text()) == older
    exported = tmp_path / "saved.json"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *args: (str(exported), ""))
    monkeypatch.setattr("mobiqube.gui.apk_widgets.confirm_raw_export", lambda _parent: True)
    view.json_view.save_report()
    assert json.loads(exported.read_text(encoding="utf-8")) == older

    win.workspace_sidebar.open_project_target("source", str(other))
    assert view.path.text() == str(other)
    assert view.report is None and view.history.count() == 0
    assert view.metrics.isHidden() and view.tabs.isHidden()
    assert view.scan.text() == "Run Scan"
    assert view.summary.text() == "No saved scan for this source folder."
    view.path.clear()
    assert not view.scan.isEnabled()
    assert view.add_source.isVisible()
    assert view.summary.text() == "Choose a source folder to start."
    assert len(win.project_store.get(project.id).scans) == 2
    win.hide()


def test_source_scan_keeps_async_results_with_the_submitted_project(qapp, tmp_path, monkeypatch):
    from mobiqube.projects import Target

    win = _make_window(load_config(workspace=tmp_path / "workspace"))
    root = tmp_path / "shared-source"
    root.mkdir()
    first, second = [
        win.project_store.create(name, [Target(id="", kind="source", path=str(root))])
        for name in ("First", "Second")
    ]
    initial = {
        "project": {"path": str(root)}, "summary": {"files_checked": 1},
        "findings": [], "rules": [], "skipped_files": [],
    }
    win.project_store.add_scan(first.id, target_id=first.targets[0].id, engine="project",
                               action="scan", raw=initial)
    queued = []
    submit = win.submit

    def delay(work, *args, **options):
        history_read = work.__qualname__.startswith("ProjectView._load_history")
        if options.get("label") == "Source Scan" or history_read:
            queued.append((work, options))
        else:
            submit(work, *args, **options)

    monkeypatch.setattr(win, "submit", delay)
    win.open_project(first.id)
    win.show()
    view = win.project_view
    assert not queued
    win.shell.open_page(view)
    load, options = queued.pop()
    win.open_project(second.id)
    win.shell.open_page(view)
    options["on_result"](load())
    assert view.report is None and view.history.count() == 0
    win.open_project(first.id)
    win.shell.open_page(view)
    load, options = queued.pop()
    options["on_result"](load())
    assert view.report == initial
    view.scan.click()
    assert view.summary.text() == "Scan running…"
    _, options = queued.pop()
    win.open_project(second.id)
    win.shell.open_page(view)
    completed = {**initial, "summary": {"files_checked": 7}}
    options["on_result"](completed)
    assert view.report is None and view.history.count() == 0
    assert len(win.project_store.get(first.id).scans) == 2
    assert not win.project_store.get(second.id).scans

    view.scan.click()
    _, options = queued.pop()
    options["on_error"]("Fixture scan failure")
    assert view.summary.text() == "Scan failed: Fixture scan failure"
    assert view.scan.isEnabled() and view.tabs.isHidden()
    assert view.metrics.isHidden()
    win.hide()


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

    return win.session_pages["Frida Hooks"].findChild(HooksView)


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
        "certificate_analysis": {
            "certificate_findings": [["info", "signed", "ok"]],
            "certificate_info": (
                "X.509 Subject: Example\nIssuer: Test issuer\n"
                "Valid From: 2020-07-12 03:28:29+05:30\n"
                "v1 signature: True\nv2 signature: False\nv3 signature: unrecognized\n"
            ),
        },
        "manifest_analysis": {
            "manifest_findings": [{"severity": "high", "title": "t", "description": "d"}]
        },
        "code_analysis": {
            "findings": {"rule1": {"metadata": {"severity": "warning"}, "files": {"a.java": "1"}}}
        },
        "files": ["a/b.txt", "c.xml"],
    }
    win.sast_view._populate(ctx)
    assert win.sast_view.security_values["Security score"].text() == "42/100"
    assert win.sast_view.t_findings.rowCount() == 1
    assert win.sast_view.t_perms.rowCount() == 1
    assert win.sast_view.certificate_metadata.rows["Issuer"][1].text() == "Test issuer"
    view = win.sast_view
    assert view.certificate_metadata.rows["Valid from"][1].text().endswith("UTC+05:30")
    assert [view.certificate_schemes[key].text() for key in ("v1", "v2", "v3", "v4")] == [
        "V1   Present", "V2   Absent", "V3   Unknown", "V4   Unknown",
    ]
    view.select_report_section("Certificate")
    assert view.certificate_info.isHidden()
    view.certificate_toggle.click()
    assert not view.certificate_info.isHidden()
    view.certificate_copy.click()
    assert qapp.clipboard().text() == ctx["certificate_analysis"]["certificate_info"]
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
    from mobiqube.projects import Finding

    cfg = load_config(workspace=tmp_path)
    cfg.ensure_dirs()
    win = _make_window(cfg)
    _drain(qapp, win)
    fv = win.findings_view
    project = win.project_store.create("Findings", [])
    win.project_store.add_findings(project.id, [
        Finding(id="1", severity="high", source="manual", title="Manifest setting",
                target_id="", scan_id="", rule_id="A"),
        Finding(id="2", severity="info", source="manual", title="Review logging",
                target_id="", scan_id="", rule_id="B"),
    ])
    win.open_project(project.id)
    fv.search.setText("manifest")
    assert not fv.table.isRowHidden(0)
    assert fv.table.isRowHidden(1)
    fv.search.clear()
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
    cfg = load_config(workspace=tmp_path)
    cfg.ensure_dirs()
    win = _make_window(cfg)
    _drain(qapp, win)
    alpha = _make_project(win, "Alpha", tmp_path / "alpha")
    beta = _make_project(win, "Beta", tmp_path / "beta")
    for project in (alpha, beta):
        finding = {"rule_id": "RULE", "status": "potential", "title": f"Only {project.name}"}
        win.project_store.add_scan(
            project.id, target_id=project.targets[0].id, engine="project", action="scan",
            raw={"findings": [finding]},
        )

    def titles():
        view = win.findings_view
        return [view.table.item(row, 3).text() for row in range(view.table.rowCount())]

    win.open_project(alpha.id)
    assert titles() == ["Only Alpha"]
    win.open_project(beta.id)
    assert titles() == ["Only Beta"]
    win.current_project = None
    win.findings_view.refresh()
    assert titles() == []


@pytest.mark.parametrize("color_mode", ["dark", "light"])
def test_findings_registry_original_scan_and_filters(qapp, tmp_path, color_mode):
    from PyQt6.QtCore import QPoint, QPointF
    from PyQt6.QtGui import QWheelEvent
    from PyQt6.QtTest import QTest
    from PyQt6.QtWidgets import QFrame

    from mobiqube.gui.theme import DARK, LIGHT, _stylesheet
    from mobiqube.projects import Target

    win = _make_window(load_config(workspace=tmp_path / "workspace"))
    source, apk = tmp_path / "example", tmp_path / "example.apk"
    source.mkdir()
    apk.touch()
    project = win.project_store.create("Registry", [
        Target(id="", kind="source", path=str(source)),
        Target(id="", kind="apk", path=str(apk)),
    ])
    older = win.project_store.add_scan(
        project.id, target_id=project.targets[0].id, engine="project", action="scan",
        raw={"project": {"path": str(source)}, "findings": []},
    )
    source_scan = win.project_store.add_scan(
        project.id, target_id=project.targets[0].id, engine="project", action="scan",
        raw={"project": {"path": str(source)}, "findings": [
            {"rule_id": "ORIGINAL_RULE", "status": "potential", "finding_id": "original",
             "path": "app.kt", "line": 12, "message": "Original description",
             "remediation": "Original advice"},
        ], "rules": [{"rule_id": "ORIGINAL_RULE", "owasp": {"masvs": "MASVS-NETWORK-1"}}]},
    )
    older_apk = win.project_store.add_scan(
        project.id, target_id=project.targets[1].id, engine="sast", action="scan",
        raw={"file_name": apk.name, "appsec": {}},
    )
    apk_scan = win.project_store.add_scan(
        project.id, target_id=project.targets[1].id, engine="sast", action="scan",
        raw={"file_name": apk.name, "appsec": {
            "high": [{"title": "Repeated title", "description": "First record"},
                     {"title": "Repeated title", "description": "Second record"}],
            "hotspot": [{"title": "Review this setting"}],
            "secure": [{"title": "Positive result"}],
        }},
    )
    win.open_project(project.id)
    win.setStyleSheet(_stylesheet(DARK if color_mode == "dark" else LIGHT))
    win.resize(1120, 720)
    win.show()
    win.shell.category_buttons["Findings"].click()
    _drain(qapp, win)
    view, sidebar = win.findings_view, win.workspace_sidebar
    assert win.tabs.currentWidget() is view and sidebar.category == "Findings"
    assert view.findings_count == 4
    assert view.metric_labels[""].text() == "4"
    assert view.metric_labels["high"].text() == "2"
    assert view.generate.isEnabled() and view.inspector.isHidden()
    assert not hasattr(view, "import_button")
    for combo in view.filters:
        combo.setFocus()
        center = combo.rect().center()
        wheel = QWheelEvent(
            QPointF(center), QPointF(combo.mapToGlobal(center)), QPoint(), QPoint(0, -120),
            Qt.MouseButton.NoButton, Qt.KeyboardModifier.NoModifier,
            Qt.ScrollPhase.NoScrollPhase, False,
        )
        qapp.sendEvent(combo, wheel)
        assert combo.currentIndex() == 0
    assert view.result_count.text() == "4 results"
    assert len(win.project_store.get(project.id).scans) == 4

    sources = sidebar.tree.topLevelItem(1)
    source_row = next(sources.child(i) for i in range(sources.childCount())
                      if sources.child(i).text(0) == "Source Scan")
    view._select_all()
    view.table.setCurrentCell(0, 3)
    assert view.copy_selected.isVisible() and view.inspector.isVisible()
    sidebar.tree.itemClicked.emit(source_row, 0)
    assert not view._checked_ids() and not view._selected()
    assert view.copy_selected.isHidden() and view.inspector.isHidden()
    assert view.source_filter.currentData() == "source"
    assert view.result_count.text() == "1 result"
    assert view.metric_labels[""].text() == "1"
    assert view.metric_labels["high"].text() == "0"
    assert view.metric_labels["warning"].text() == "1"
    view.target_filter.setCurrentIndex(view.target_filter.findData(project.targets[1].id))
    assert view.empty.text() == "No findings match these filters."
    assert view.metric_labels[""].text() == "0"
    assert sidebar.tree.currentItem().text(0) == apk.name
    view.clear_filters.click()
    assert sidebar.tree.currentItem().text(0) == "All Findings"
    assert view.metric_labels[""].text() == "4"
    view.set_sidebar_filter(target=project.targets[1].id)
    assert view.metric_labels[""].text() == "3"
    assert view.metric_labels["high"].text() == "2"
    view.clear_filters.click()
    view.severity_filter.setCurrentIndex(view.severity_filter.findData("hotspot"))
    assert view.result_count.text() == "1 result"
    view.search.setText("nonmatching text")
    view.search.setFocus()
    QTest.keyClick(view.search, Qt.Key.Key_Escape)
    assert view.result_count.text() == "1 result"
    view.clear_filters.click()
    view.set_sidebar_filter(source="source")
    row = view._visible_rows()[0]
    view.table.setCurrentCell(row, 3)
    view.table.item(row, 0).setCheckState(Qt.CheckState.Checked)
    assert view.copy_selected.isVisible() and view.delete_selected.isHidden()
    view.copy_selected.click()
    assert json.loads(qapp.clipboard().text())[0]["scan_id"] == source_scan.id
    assert not view.inspector.isHidden()
    assert view.inspector.finding_category.text().endswith("Potential Finding")
    assert view.inspector.finding_description.text() == "Original description"
    assert view.inspector.raw_value.isHidden()
    view.inspector.raw_toggle.click()
    assert json.loads(view.inspector.raw_value.toPlainText())["validation_status"] == "potential"
    assert view.inspector.related.isVisible()
    view.inspector.related.click()
    _drain(qapp, win)
    assert win.tabs.currentWidget() is win.project_view
    assert win.project_view.history.currentData() == source_scan.report_file
    assert win.project_view.report["findings"][0]["message"] == "Original description"
    history = win.project_view.history
    history.activated.emit(history.findData(older.report_file))
    _drain(qapp, win)
    assert win.project_view.report["findings"] == []
    assert {finding.scan_id for finding in view._findings.values()} == {source_scan.id, apk_scan.id}
    win.shell.category_buttons["Findings"].click()
    assert not view._checked_ids() and not view._selected()
    assert view.copy_selected.isHidden() and view.inspector.isHidden()
    view.set_sidebar_filter(source="sast")
    view.table.setCurrentCell(view._visible_rows()[0], 3)
    assert view.inspector.related.isVisible()
    view.inspector.related.click()
    _drain(qapp, win)
    assert win.tabs.currentWidget() is win.sast_view
    assert win.sast_view.history.currentData() == apk_scan.report_file
    assert len(win.sast_view.loaded_report["appsec"]["high"]) == 2
    history = win.sast_view.history
    history.activated.emit(history.findData(older_apk.report_file))
    _drain(qapp, win)
    assert win.sast_view.loaded_report["appsec"] == {}
    assert {finding.scan_id for finding in view._findings.values()} == {source_scan.id, apk_scan.id}
    win.shell.category_buttons["Findings"].click()
    assert win.shell.category_buttons["Findings"].isChecked()
    assert sidebar.findings_header.isVisible()
    handle = win.shell.findChild(QFrame, "findingsSidebarHandle")
    assert handle.isVisible()
    handle.resized.emit(245)
    win.resize(960, 680)
    qapp.processEvents()
    assert sidebar.parentWidget().width() == 245
    assert view.table.isVisible() and sidebar.tree.isVisible()
    win.hide()


def test_findings_registry_manual_selection_deletion_and_report_scopes(qapp, tmp_path, monkeypatch):
    from PyQt6.QtWidgets import QDialog, QMessageBox

    from mobiqube.gui.finding_dialogs import AddFindingDialog, GenerateReportDialog
    win = _make_window(load_config(workspace=tmp_path / "workspace"))
    project = _make_project(win, "Registry exports", tmp_path / "example")
    win.project_store.add_scan(
        project.id, target_id=project.targets[0].id, engine="project", action="scan",
        raw={"findings": [{"rule_id": "OLDER", "title": "Historical title"}]},
    )
    scan = win.project_store.add_scan(
        project.id, target_id=project.targets[0].id, engine="project", action="scan",
        raw={"findings": [{"rule_id": "RULE", "title": "Recorded title", "status": "potential"}]},
    )
    win.open_project(project.id)
    win.show()
    win.shell.category_buttons["Findings"].click()
    view = win.findings_view

    def create(dialog):
        assert not dialog.save.isEnabled()
        dialog.title.setText("Manual title")
        dialog.severity.setCurrentIndex(dialog.severity.findData("info"))
        dialog.path.setText("fixture.kt")
        dialog.remediation.setPlainText("Original advice")
        assert dialog.save.isEnabled()
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(AddFindingDialog, "exec", create)
    view.add_button.click()
    manual = next(finding for finding in view._findings.values() if finding.source == "manual")
    assert not manual.target_id and not manual.scan_id and manual.path == "fixture.kt"
    assert view.source_filter.findText("Manual Findings") >= 0
    view._select_all()
    assert len(view._selected()) == 2
    assert view.copy_selected.isVisible() and view.delete_selected.isVisible()
    view._select_all()
    assert not view._selected()
    assert view.copy_selected.isHidden() and view.delete_selected.isHidden()
    monkeypatch.setattr(
        "mobiqube.gui.findings_view.confirm_raw_export", lambda _parent, **_options: True,
    )
    output = tmp_path / "report.json"

    def export_dialog(dialog):
        formats = dialog.formats
        options = {button.property("key"): button for button in dialog.scopes.buttons()}
        assert [formats.itemText(index) for index in range(formats.count())] == [
            "PDF", "HTML", "JSON", "CSV", "XLSX", "Markdown",
        ]
        if formats.model().item(0).isEnabled():
            assert dialog.format() == "pdf"
        assert options["all"].text() == "All current findings"
        assert options["selected"].isEnabled() == bool(dialog.counts["selected"])
        original = dialog.output()
        formats.setCurrentIndex(formats.findData("json"))
        assert dialog.generate.text() == "Generate JSON"
        assert dialog.output() == original.with_suffix(".json")
        options[scope].click()
        dialog.path.setText(str(output))
        assert dialog.generate.isEnabled()
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(GenerateReportDialog, "exec", export_dialog)
    for scope, expected in (("all", 2), ("filtered", 1), ("selected", 1)):
        view.search.setText("manual" if scope == "filtered" else "")
        if scope == "selected":
            visible = view._visible_rows()
            row = next(row for row in visible if view._finding_at(row).source == "source")
            view.table.item(row, 0).setCheckState(Qt.CheckState.Checked)
        output = tmp_path / f"{scope}.json"
        view.generate.click()
        _drain(qapp, win)
        report = json.loads(output.read_text(encoding="utf-8"))
        assert report["meta"]["scope"] == scope and len(report["findings"]) == expected
        assert all(finding["title"] != "Historical title" for finding in report["findings"])
        if scope == "selected":
            assert report["findings"][0]["validation_status"] == "potential"

    def fail_export(_entries, _fmt, path, **_options):
        path.write_text("unfinished")
        raise OSError("Fixture destination failure")

    output = tmp_path / "failed.json"
    monkeypatch.setattr("mobiqube.gui.findings_view.reporting.generate", fail_export)
    view.generate.click()
    _drain(qapp, win)
    assert "Report generation failed" in view.message.text()
    assert not output.exists() and not list(tmp_path.glob(".failed.json.*.tmp"))

    prompts = []

    def confirm(_parent, _title, text, *_args):
        prompts.append(text)
        return answer

    monkeypatch.setattr(QMessageBox, "question", confirm)
    answer = QMessageBox.StandardButton.Cancel
    view._delete()
    assert view.findings_count == 2 and not prompts
    manual_row = next(
        row for row in view._visible_rows() if view._finding_at(row).source == "manual"
    )
    view.table.item(manual_row, 0).setCheckState(Qt.CheckState.Checked)
    assert view.delete_selected.isVisible()
    view.delete_selected.click()
    assert view.findings_count == 2 and "Delete 1 manual finding" in prompts[-1]
    answer = QMessageBox.StandardButton.Yes
    view.delete_selected.click()
    assert view.findings_count == 1
    assert next(iter(view._findings.values())).scan_id == scan.id
    assert (win.project_store.project_dir(project.id) / scan.report_file).is_file()
    win.hide()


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
    assert win.project_store.list_findings(project.id) == []
    findings = list(win.findings_view._findings.values())
    assert [finding.title for finding in findings] == ["CLEARTEXT_HTTP_LITERAL"]
    assert findings[0].severity == "warning"
    assert findings[0].validation_status == "potential"
    assert findings[0].source == "source"
    stored = win.project_store.get(project.id)
    assert stored is not None and len(stored.scans) == 1
    assert stored.scans[0].engine == "project"
    assert (win.project_store.project_dir(project.id) / stored.scans[0].report_file).is_file()
    assert win.findings_view.table.rowCount() == 1


def test_sast_rescan_refreshes_findings_without_copying_records(qapp, tmp_path, monkeypatch):
    from types import SimpleNamespace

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
    win.load_app(str(apk))
    project = win.current_project
    assert project is not None
    engine = SimpleNamespace(
        scan=lambda *args, **kwargs: {"hash": "deadbeef"}, report=lambda _: report,
    )
    monkeypatch.setattr(win, "engine", lambda _name: engine)
    win.sast_view.run_analysis()
    _drain(qapp, win)
    findings = list(win.findings_view._findings.values())
    assert [finding.title for finding in findings] == ["Debug enabled"]
    assert findings[0].severity == "high" and findings[0].source == "sast"
    stored = win.project_store.get(project.id)
    assert stored is not None and len(stored.scans) == 1
    assert stored.scans[0].summary["security_score"] == 42

    first = stored.scans[0].report_file
    report = {"hash": "deadbeef", "file_name": apk.name, "appsec": {}}
    win.sast_view.run_analysis()
    _drain(qapp, win)
    assert len(win.project_store.get(project.id).scans) == 2
    assert not win.findings_view._findings and win.project_store.list_findings(project.id) == []
    assert (win.project_store.project_dir(project.id) / first).is_file()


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


@pytest.mark.parametrize(
    "has_source,has_apk", [(False, False), (True, False), (False, True), (True, True)],
)
def test_open_project_shows_explorer_without_analysis(qapp, tmp_path, has_source, has_apk):
    from mobiqube.projects import Target

    win = _make_window(load_config(workspace=tmp_path))
    source = tmp_path / "source"
    source.mkdir()
    (source / "example.txt").write_text("example", encoding="utf-8")
    apk = tmp_path / "example.apk"
    apk.touch()
    targets = []
    if has_source:
        targets.append(Target(id="", kind="source", path=str(source), label=source.name))
    if has_apk:
        targets.append(Target(id="", kind="apk", path=str(apk), label=apk.name))
    project = win.project_store.create("Example", targets)

    win.open_project(project.id)

    assert win.shell.category_buttons["Explorer"].isChecked()
    assert win.shell.editor.currentWidget() is win.tabs
    assert win.tabs.currentWidget() is win.project_overview
    assert win.shell.documents.count() == 1
    assert str(int(has_source)) + " source folder" in win.project_overview.target_count.text()
    assert str(int(has_apk)) + " APK package" in win.project_overview.target_count.text()
    tree = win.workspace_sidebar.tree
    root = tree.topLevelItem(0)
    assert root.text(0) == "Example"
    assert [root.child(i).text(0) for i in range(root.childCount())] == [
        "Source Code", "APK Packages",
    ]
    source_row = root.child(0).child(0)
    apk_row = root.child(1).child(0)
    assert source_row.text(0) == ("source" if has_source else "+ Add Source Folder…")
    assert apk_row.text(0) == ("example.apk" if has_apk else "+ Add APK…")
    if has_source:
        source_row.setExpanded(True)
        assert source_row.child(0).text(0) == "example.txt"
    if has_apk:
        tree.itemClicked.emit(apk_row, 0)
        assert win.tabs.currentWidget() is win.project_overview
    win.shell.category_buttons["Source Scan"].click()
    assert win.tabs.currentWidget() is win.project_view
    win.shell.category_buttons["APK Analysis"].click()
    assert win.tabs.currentWidget() is win.sast_view
    win.hide()


def test_explorer_adds_target_and_opens_it_from_context_menu(qapp, tmp_path, monkeypatch):
    from PyQt6.QtWidgets import QFileDialog, QMenu

    win = _make_window(load_config(workspace=tmp_path))
    project = win.project_store.create("Example", [])
    win.open_project(project.id)
    win.show()
    apk = tmp_path / "example.apk"
    apk.touch()
    monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *args: (str(apk), ""))
    tree = win.workspace_sidebar.tree
    tree.itemClicked.emit(tree.topLevelItem(0).child(1).child(0), 0)

    assert win.project_store.get(project.id).targets[0].path == str(apk)
    assert win.tabs.currentWidget() is win.project_overview
    assert "1 APK package" in win.project_overview.target_count.text()

    def choose_analysis(menu, _position):
        assert [action.text() for action in menu.actions()] == ["Open APK Analysis"]
        menu.actions()[0].trigger()

    monkeypatch.setattr(QMenu, "exec", choose_analysis)
    apk_row = tree.topLevelItem(0).child(1).child(0)
    tree.customContextMenuRequested.emit(tree.visualItemRect(apk_row).center())
    assert win.shell.editor.currentWidget() is win.tabs
    assert win.tabs.currentWidget() is win.sast_view
    assert win.sast_view.path.text() == str(apk)
    win.hide()


@pytest.mark.parametrize("color_mode", ["dark", "light"])
def test_project_overview_reopens_and_links_stored_results(qapp, tmp_path, monkeypatch, color_mode):
    from PyQt6.QtCore import QPoint
    from PyQt6.QtTest import QTest
    from PyQt6.QtWidgets import QBoxLayout, QMenu, QTabBar

    from mobiqube.gui.theme import DARK, LIGHT, _stylesheet
    from mobiqube.projects import Target

    win = _make_window(load_config(workspace=tmp_path))
    source = tmp_path / "source"
    source.mkdir()
    apk = tmp_path / "app.apk"
    apk.touch()
    project = win.project_store.create("Sample", [
        Target(id="", kind="source", path=str(source), label=source.name),
        Target(id="", kind="apk", path=str(apk), label=apk.name),
    ])
    source_scan = win.project_store.add_scan(
        project.id, target_id=project.targets[0].id, engine="project", action="scan",
        raw={"findings": []},
    )
    win.project_store.add_scan(
        project.id, target_id=project.targets[1].id, engine="sast", action="scan",
        raw={"file_name": apk.name, "appsec": {}},
    )
    reports = []
    monkeypatch.setattr(win, "show_saved_report", reports.append)
    win.open_project(project.id)
    win.setStyleSheet(_stylesheet(DARK if color_mode == "dark" else LIGHT))
    win.resize(1600, 850)
    win.show()
    overview = win.project_overview
    qapp.processEvents()
    assert overview.columns.direction() == QBoxLayout.Direction.LeftToRight
    canvas, content = overview.widget(), overview.name.parentWidget()
    assert content.width() == 1000
    assert abs(canvas.width() - content.width() - 2 * content.x()) <= 1
    assert overview.columns.spacing() == 32
    shortcuts = overview.findChildren(QPushButton, "projectQuickAction")
    heights = [row.height() for row in shortcuts]
    assert all(52 <= height <= 56 for height in heights), heights
    assert all(6 <= below.y() - above.geometry().bottom() - 1 <= 8
               for above, below in zip(shortcuts, shortcuts[1:], strict=False))
    win.resize(860, 850)
    qapp.processEvents()
    assert overview.columns.direction() == QBoxLayout.Direction.TopToBottom
    assert overview.columns.spacing() == 24
    assert overview.horizontalScrollBar().maximum() == 0
    buttons = {button.accessibleName(): button for button in overview.findChildren(QPushButton)}
    for row in [*shortcuts, *overview.findChildren(QPushButton, "projectResourceRow")]:
        for label in row.findChildren(QLabel):
            if label.text():
                assert row.rect().contains(label.geometry())
                assert label.height() >= label.heightForWidth(label.width())
    saved = buttons["Source Scan saved results"]
    assert "1 saved report" in [label.text() for label in saved.findChildren(QLabel)]
    assert any("UTC" in label.text() for label in saved.findChildren(QLabel))
    saved.click()
    assert win.tabs.currentWidget() is win.project_view
    win.shell.close_page(win.project_view)
    monkeypatch.setattr(QMenu, "exec", lambda menu, _point: menu.actions()[0].trigger())
    saved.customContextMenuRequested.emit(QPoint())
    assert Path(reports[0]) == win.project_store.project_dir(project.id) / source_scan.report_file
    buttons["APK Analysis"].setFocus()
    QTest.keyClick(buttons["APK Analysis"], Qt.Key.Key_Space)
    assert win.sast_view.showing_applications
    win.shell.select_category("Explorer")
    tree = win.workspace_sidebar.tree
    tree.itemDoubleClicked.emit(tree.topLevelItem(0), 0)
    tree.itemDoubleClicked.emit(tree.topLevelItem(0), 0)
    assert win.tabs.currentWidget() is overview
    assert win.shell.documents.count() == 2

    assert win.workspace_sidebar.explorer_header.isVisible()
    explorer_actions = win.workspace_sidebar.explorer_header.findChildren(QToolButton)
    add_actions = [action.text() for action in explorer_actions[0].menu().actions()]
    assert add_actions == ["Add Source Folder", "Add APK"]
    buttons[f"Open {apk.name}"].click()
    _drain(qapp, win)
    assert win.sast_view.loaded_report["file_name"] == apk.name
    loaded = win.sast_view.loaded_report
    win.shell.close_page(overview)
    close = win.shell.documents.tabButton(0, QTabBar.ButtonPosition.RightSide)
    assert close.accessibleName() == "Close APK Analysis"
    close.click()
    assert win.tabs.currentWidget() is overview
    assert win.shell.documents.count() == 1
    assert win.sast_view.loaded_report is loaded
    assert len(win.project_store.get(project.id).scans) == 2
    win.hide()


def test_workspace_tab_menu_closes_reorders_pins_and_reopens(qapp, tmp_path, monkeypatch):
    from PyQt6.QtWidgets import QMenu

    win = _make_window(load_config(workspace=tmp_path))
    project = win.project_store.create("Tab menu")
    win.open_project(project.id)
    win.show()
    shell = win.shell
    tabs = shell.documents
    for page in (win.project_view, win.findings_view, win.sast_view):
        shell.open_page(page)
    qapp.processEvents()
    assert tabs.isMovable()
    assert win.menuBar().contextMenuPolicy() == Qt.ContextMenuPolicy.PreventContextMenu

    def tab_titles():
        return [tabs.tabText(index) for index in range(tabs.count())]

    def choose(title, action=None, disabled=()):
        captured = []

        def exec_menu(menu, _position):
            actions = {entry.text().split("\t")[0]: entry for entry in menu.actions()}
            captured.append(list(actions))
            assert all(not actions[label].isEnabled() for label in disabled)
            if action:
                assert actions[action].isEnabled()
                actions[action].trigger()

        monkeypatch.setattr(QMenu, "exec", exec_menu)
        tabs.customContextMenuRequested.emit(tabs.tabRect(tab_titles().index(title)).center())
        assert len(captured) == 1
        return captured[0]

    actions = choose("Findings Registry", "Pin Tab", disabled=("Reopen Closed Tab",))
    assert actions == [
        "Close", "Close Others", "Close Tabs to the Right", "Close Tabs to the Left", "Close All",
        "", "Pin Tab", "Reopen Closed Tab",
    ]
    assert win.tabs.currentWidget() is win.sast_view
    assert tabs.tabToolTip(2) == "Findings Registry (pinned)"

    tabs.moveTab(3, 1)
    assert tab_titles() == ["Project Overview", "APK Analysis", "Source Scan", "Findings Registry"]
    assert win.tabs.currentWidget() is win.sast_view
    choose("Source Scan", "Close Tabs to the Left", disabled=("Close Tabs to the Right",))
    assert tab_titles() == ["Source Scan", "Findings Registry"]
    assert win.tabs.currentWidget() is win.project_view
    assert shell.category_buttons["Source Scan"].isChecked()
    choose("Source Scan", "Reopen Closed Tab")
    assert tab_titles() == ["Source Scan", "APK Analysis", "Findings Registry"]
    assert win.tabs.currentWidget() is win.sast_view
    assert win.workspace_sidebar.category == "APK Analysis"

    choose("Source Scan", "Close Tabs to the Right")
    assert tab_titles() == ["Source Scan", "Findings Registry"]
    choose("Findings Registry", "Close Others")
    assert tab_titles() == ["Findings Registry"]
    assert win.workspace_sidebar.category == "Findings"
    choose("Findings Registry", "Close", disabled=("Close All", "Close Others"))
    assert tab_titles() == ["Project Overview"]
    assert win.workspace_sidebar.category == "Explorer"
    choose("Project Overview", "Reopen Closed Tab")
    assert win.tabs.currentWidget() is win.findings_view
    assert tabs.tabToolTip(tabs.currentIndex()) == "Findings Registry (pinned)"
    choose("Findings Registry", "Unpin Tab")
    assert tabs.tabToolTip(tabs.currentIndex()) == "Findings Registry"
    choose("Findings Registry", "Close All")
    assert tab_titles() == ["Project Overview"]
    choose("Project Overview", "Reopen Closed Tab")
    shell.open_page(win.findings_view)
    assert tab_titles().count("Findings Registry") == 1
    win.hide()


def test_workspace_tabs_restore_navigation_and_selected_apk_scan(qapp, tmp_path):
    from mobiqube.projects import Target

    win = _make_window(load_config(workspace=tmp_path))
    apk = tmp_path / "sample.apk"
    apk.touch()
    project = win.project_store.create("Navigation", [Target(id="", kind="apk", path=str(apk))])
    scans = [
        win.project_store.add_scan(
            project.id, target_id=project.targets[0].id, engine="sast", action="scan",
            raw={"file_name": apk.name, "package_name": f"sample.{revision}", "appsec": {}},
        )
        for revision in ("older", "newer")
    ]
    win.open_project(project.id)
    win.show()
    shell, sidebar, view = win.shell, win.workspace_sidebar, win.sast_view
    scans_started = []
    view.scan_btn.clicked.connect(lambda: scans_started.append(True))

    def assert_navigation(page, category):
        assert win.tabs.currentWidget() is page
        assert shell.documents.tabData(shell.documents.currentIndex()) == win.tabs.indexOf(page)
        assert shell.category_buttons[category].isChecked()
        assert sidebar.category == category
        assert sidebar.explorer_header.isVisible() == (category == "Explorer")
        assert sidebar.apk_sidebar_header.isVisible() == (category == "APK Analysis")

    assert_navigation(win.project_overview, "Explorer")
    assert sidebar.tree.topLevelItem(0).text(0) == project.name
    shell.category_buttons["APK Analysis"].click()
    assert_navigation(view, "APK Analysis")
    assert sidebar.tree.currentItem().text(0) == "Applications"

    sidebar.open_apk_package(str(apk))
    _drain(qapp, win)
    view.history.activated.emit(view.history.findData(scans[0].report_file))
    _drain(qapp, win)
    assert view.loaded_report["package_name"] == "sample.older"
    loaded = view.loaded_report
    view.select_report_section("Raw JSON")

    shell.documents.setCurrentIndex(0)
    assert_navigation(win.project_overview, "Explorer")
    shell.documents.setCurrentIndex(1)
    assert_navigation(view, "APK Analysis")
    assert sidebar.tree.currentItem().text(0) == "Raw JSON"
    assert sidebar.tree.topLevelItem(1).isExpanded()
    assert view.path.text() == str(apk)
    assert view.history.currentData() == scans[0].report_file
    assert view.loaded_report is loaded

    shell.category_buttons["Explorer"].click()
    assert_navigation(win.project_overview, "Explorer")
    shell.close_current()
    assert_navigation(view, "APK Analysis")
    assert sidebar.tree.currentItem().text(0) == "Raw JSON"
    assert view.loaded_report is loaded
    shell.close_current()
    assert_navigation(win.project_overview, "Explorer")

    shell.category_buttons["APK Analysis"].click()
    assert_navigation(view, "APK Analysis")
    assert view.history.currentData() == scans[0].report_file
    assert view.loaded_report is loaded
    assert len(win.project_store.get(project.id).scans) == 2
    assert not scans_started
    win.hide()


def test_apk_result_stays_with_submitted_project(qapp, tmp_path, monkeypatch):
    from types import SimpleNamespace

    from mobiqube.projects import Target

    win = _make_window(load_config(workspace=tmp_path))
    alpha_apk = tmp_path / "alpha.apk"
    beta_apk = tmp_path / "beta.apk"
    for path in (alpha_apk, beta_apk):
        path.touch()
    alpha = win.project_store.create("Alpha", [Target(id="", kind="apk", path=str(alpha_apk))])
    beta = win.project_store.create("Beta", [Target(id="", kind="apk", path=str(beta_apk))])
    report = {
        "hash": "alpha-hash",
        "file_name": "alpha.apk",
        "appsec": {"high": [{"title": "Alpha finding"}]},
    }
    calls = []

    def scan(path, *, re_scan):
        calls.append((path, re_scan))
        return {"hash": "alpha-hash"}

    queued = []
    engine = SimpleNamespace(scan=scan, report=lambda _hash: report)
    monkeypatch.setattr(win, "engine", lambda _name: engine)
    monkeypatch.setattr(win, "submit", lambda work, **options: queued.append((work, options)))
    win.open_project(alpha.id)
    win.workspace_sidebar.open_apk_package(str(alpha_apk))
    win.sast_view.run_analysis()
    work, options = queued.pop()
    win.open_project(beta.id)
    options["on_result"](work())
    assert calls == [(str(alpha_apk), False)]
    assert not win.project_store.get(beta.id).scans
    assert win.sast_view.loaded_report is None
    assert win.project_store.get(alpha.id).scans[0].target_id == alpha.targets[0].id
    assert win.project_store.list_findings(alpha.id) == []
    assert not win.findings_view._findings

    win.open_project(alpha.id)
    assert next(iter(win.findings_view._findings.values())).title == "Alpha finding"
    win.workspace_sidebar.open_apk_package(str(alpha_apk))
    assert win.sast_view.history.count() == 1
    win.sast_view.run_analysis()
    work, options = queued.pop()
    options["on_result"](work())
    assert calls[-1] == (str(alpha_apk), True)
    assert len(win.project_store.get(alpha.id).scans) == 2
    assert win.sast_view.loaded_report is report


def test_apk_sidebar_expands_one_package_and_loads_its_own_history(qapp, tmp_path, monkeypatch):
    from PyQt6.QtWidgets import QFileDialog

    from mobiqube.projects import Target

    win = _make_window(load_config(workspace=tmp_path))
    packages = [tmp_path / name for name in ("AndroGoat.apk", "MSTG.apk")]
    for path in packages:
        path.touch()
    project = win.project_store.create(
        "APK navigation", [Target(id="", kind="apk", path=str(path)) for path in packages],
    )
    first_scan = win.project_store.add_scan(
        project.id, target_id=project.targets[0].id, engine="sast", action="scan",
        raw={"file_name": packages[0].name, "package_name": "sample.first",
             "appsec": {}, "permissions": {}, "strings": []},
    )
    win.open_project(project.id)
    win.show()
    win.shell.category_buttons["APK Analysis"].click()
    sidebar = win.workspace_sidebar
    tree = sidebar.tree
    _drain(qapp, win)
    view = win.sast_view
    assert view.showing_applications
    assert not view.path.text()
    assert not view.history.isVisible() and not view.overview_controls.isVisible()
    assert view.applications_count.text() == "Applications (2)"
    assert tree.topLevelItemCount() == 3
    assert tree.currentItem().text(0) == "Applications"
    assert not tree.topLevelItem(1).isExpanded()
    assert not tree.topLevelItem(2).isExpanded()
    assert any("sample.first" in label.text() for label in view.applications.findChildren(QLabel))

    open_first = next(
        button for button in view.applications.findChildren(QPushButton)
        if button.accessibleName() == "Open AndroGoat.apk"
    )
    open_first.click()
    _drain(qapp, win)
    first = tree.topLevelItem(1)
    assert not view.showing_applications
    assert first.isExpanded()
    assert tree.currentItem().text(0) == "Overview"
    assert first.child(1).text(0) == "Findings"
    config, code = first.child(2), first.child(3)
    assert not config.isExpanded() and not code.isExpanded()
    config.setExpanded(True)
    tree.itemClicked.emit(config.child(0), 0)
    assert win.sast_view.tabs.tabText(win.sast_view.tabs.currentIndex()) == "Permissions"
    assert tree.currentItem().text(0) == "Permissions"
    assert not code.isExpanded()
    assert win.sast_view.history.itemData(0) == first_scan.report_file

    tree.topLevelItem(2).setExpanded(True)
    qapp.processEvents()
    assert not tree.topLevelItem(1).isExpanded()
    assert tree.topLevelItem(2).isExpanded()
    assert tree.currentItem().text(0) == "Overview"
    assert win.sast_view.path.text() == str(packages[1])
    assert win.sast_view.loaded_report is None
    assert win.sast_view.history.count() == 0
    assert win.sast_view.scan_btn.isEnabled()
    assert len(win.project_store.get(project.id).scans) == 1

    tree.itemClicked.emit(tree.topLevelItem(0), 0)
    assert view.showing_applications
    assert tree.currentItem().text(0) == "Applications"
    assert not win.export_report_action.isEnabled()

    third = tmp_path / "Third.apk"
    third.touch()
    monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *args: (str(third), ""))
    add_apk = sidebar.findChild(QToolButton, "apkSidebarAdd")
    add_apk.click()
    assert [tree.topLevelItem(i).text(0) for i in range(4)] == [
        "Applications", "AndroGoat.apk", "MSTG.apk", "Third.apk",
    ]
    assert view.applications_count.text() == "Applications (3)"
    assert view.showing_applications
    win.hide()


def test_apk_overview_updates_metadata_and_hashes_with_scan_history(qapp, tmp_path):
    from mobiqube.projects import Target

    win = _make_window(load_config(workspace=tmp_path))
    package, unscanned = (tmp_path / name for name in ("Example.apk", "Unscanned.apk"))
    for path in (package, unscanned):
        path.write_bytes(b"sample")
    project = win.project_store.create(
        "Overview", [Target(id="", kind="apk", path=str(path)) for path in (package, unscanned)],
    )
    for version, score in ((1, 42), (2, 85)):
        win.project_store.add_scan(
            project.id, target_id=project.targets[0].id, engine="sast", action="scan",
            raw={
                "app_name": f"Version {version}", "package_name": "org.example.app",
                "file_name": package.name, "version_name": str(version), "version_code": version,
                "min_sdk": 18 + version, "sha256": str(version) * 64,
                "appsec": {
                    "security_score": score, "high": [{}] * version, "warning": [], "info": [],
                },
            },
        )
    win.open_project(project.id)
    win.show()
    win.workspace_sidebar.open_apk_package(str(package))
    _drain(qapp, win)
    view = win.sast_view
    assert view.breadcrumb.text() == "Applications / Example.apk / Overview"
    assert view.history.currentIndex() == 0
    assert view.history.currentText().endswith("UTC")
    assert view.overview_name.text() == "Version 2"
    assert view.security_values["Security score"].text() == "85/100"
    assert view.score_indicator.value() == 850
    assert view.overview_history.indexOf(view.history_row) >= 0
    assert view.hash_panel.isHidden()

    view.select_report_section("Findings")
    view.history.activated.emit(1)
    _drain(qapp, win)
    assert view.history.currentIndex() == 1
    assert view.tabs.tabText(view.tabs.currentIndex()) == "Findings"
    assert view.report_heading.indexOf(view.history_row) >= 0
    assert view.breadcrumb.text() == "Applications / Example.apk / Findings"
    assert view.overview_name.text() == "Version 1"
    assert view.security_values["Security score"].text() == "42/100"
    assert view.security_values["High"].text() == "1"
    assert view.information_rows["Minimum SDK"][1].text() == "19"
    assert view.information_rows["Maximum SDK"][0].isHidden()
    view.integrity.click()
    assert not view.hash_panel.isHidden()
    view.hash_rows["sha256"][2].click()
    assert qapp.clipboard().text() == "1" * 64

    win.workspace_sidebar.open_apk_package(str(unscanned))
    assert view.overview_name.text() == unscanned.name
    assert view.information_rows["File size"][1].text() == "6 B"
    assert view.history_row.isHidden()
    assert view.security_summary.isHidden() and view.hash_panel.isHidden()
    assert view.scan_btn.text() == "Analyze"
    win.hide()


def test_apk_report_filters_preserve_evidence_and_mask_candidates(qapp, tmp_path):
    win = _make_window(load_config(workspace=tmp_path))
    view = win.sast_view
    long_string = "start " + "x" * 260 + " trailing value"
    view._populate({
        "file_name": "Example.apk",
        "appsec": {
            "high": [{"title": "Manifest issue", "section": "manifest", "description": "Evidence"}],
            "secure": [{"title": "Certificate check", "section": "certificate"}],
        },
        "strings": {"strings_apk_res": ["short"] * 1500 + [long_string]},
        "firebase_urls": [
            {
                "title": "Firebase analyzer entry",
                "description": "Sample details",
                "severity": "high",
            },
        ],
        "sbom": {"sbom_versioned": ["androidx.example:example@1.0.0"], "sbom_packages": []},
        "secrets": ["synthetic candidate"],
        "files": ["AndroidManifest.xml"],
    })
    view.select_report_section("Findings")
    filters = view.section_filters[view.t_findings]
    assert filters.count.text() == "2 results"
    filters.fields[0].setCurrentIndex(filters.fields[0].findData("high"))
    filters.fields[1].setCurrentIndex(filters.fields[1].findData("manifest"))
    assert filters.count.text() == "1 of 2 results"
    filters.search.setText("unmatched term")
    filters.search.returnPressed.emit()
    assert filters.count.text() == "0 of 2 results"

    view.select_report_section("Strings")
    filters = view.section_filters[view.t_strings]
    filters.search.setText("trailing value")
    filters.search.returnPressed.emit()
    view.t_strings.selectRow(0)
    assert long_string in view.details.toPlainText()
    assert view.t_urls.records[0].cells == ["Firebase", "Firebase analyzer entry", None]
    assert view.t_urls.records[0].evidence["severity"] == "high"
    assert view.t_sbom.records[0].cells == ["androidx.example:example", "1.0.0"]

    view.select_report_section("Secrets")
    view.t_secrets.selectRow(0)
    assert "synthetic candidate" not in view.details.toPlainText()
    assert not view.inspector.copy.isEnabled()
    view.inspector.reveal.click()
    view.inspector.copy.click()
    assert qapp.clipboard().text() == "synthetic candidate"
    view.select_report_section("Raw JSON")
    assert view.json_view.tree.topLevelItem(0).text(0) == "Report"
    assert '"sbom_versioned"' in view.raw_view.toPlainText()


def test_apk_file_preview_rejects_late_selection_result(qapp, tmp_path, monkeypatch):
    win = _make_window(load_config(workspace=tmp_path))
    view = win.sast_view
    view._populate(
        {"file_name": "Example.apk", "files": ["res/a.xml", "res/b.xml"]}, scan_hash="example",
    )
    queued = []
    monkeypatch.setattr(win, "submit", lambda _work, **options: queued.append(options))
    view.select_report_section("Files")
    directory = view.file_tree.topLevelItem(0)
    assert directory.childCount() == 0
    directory.setExpanded(True)
    view.file_tree.setCurrentItem(directory.child(0))
    view.file_tree.setCurrentItem(directory.child(1))
    assert len(queued) == 2
    queued[1]["on_result"]({"path": "res/b.xml", "content": "<second/>", "size": 9})
    queued[0]["on_result"]({"path": "res/a.xml", "content": "<first/>", "size": 8})
    assert "<second/>" in view.viewer.toPlainText()
    assert "<first/>" not in view.viewer.toPlainText()
    assert view.viewer.toPlainText() == "<second/>"
    assert "res/b.xml" in view.file_context.text()


def test_apk_raw_json_tracks_tree_location_folds_and_search(qapp):
    from PyQt6.QtGui import QColor, QPalette

    from mobiqube.gui.apk_widgets import JsonArtifact

    widget = JsonArtifact()
    payload = {"appsec": {"count": 44, "ok": True, "unset": None},
               "name": "appsec", "unicode": "x\u00a0y\u2028z\u2029!"}
    widget.show_report(payload)
    editor = widget.editor
    root = widget.tree.topLevelItem(0)
    widget.tree.setCurrentItem(root.child(0))
    assert widget.selected_path == ("appsec",)
    assert editor.textCursor().blockNumber() == 1
    assert [cursor.selectedText() for cursor in editor.bracket_matches] == ["{", "}"]
    assert json.loads(editor.toPlainText()) == payload
    widget.toggle_fold()
    assert not editor.document().findBlockByNumber(2).isVisible()
    widget.search.setText("count")
    widget.find_controls.find()
    widget.find_controls.move(1)
    assert widget.find_controls.count.text() == "1 of 1"
    assert editor.document().findBlockByNumber(2).isVisible()
    for label, value in [("Copy JSON Path", '$["appsec"]'), ("Copy Value", payload["appsec"])]:
        button = next(
            button for button in widget.findChildren(QPushButton) if button.text() == label
        )
        button.click()
        copied = qapp.clipboard().text()
        assert (copied if label.endswith("Path") else json.loads(copied)) == value
    widget.key_filter.setText("count")
    widget.key_filter.returnPressed.emit()
    assert widget.tree.topLevelItem(0).childCount() == 1
    for background, expected in (("#202124", "#8cb9ec"), ("#ffffff", "#245690")):
        palette = QPalette(editor.palette())
        palette.setColor(QPalette.ColorRole.Base, QColor(background))
        editor.setPalette(palette)
        editor.highlighter.rehighlight()
        runs = editor.document().findBlockByNumber(1).layout().formats()
        assert runs[0].format.foreground().color().name() == expected
    widget.show_report({"other": 1})
    assert widget.selected_path == () and "appsec" not in editor.toPlainText()


def test_apk_file_viewer_routes_binary_and_raster_previews(qapp, tmp_path):
    from PyQt6.QtGui import QColor, QImage

    win = _make_window(load_config(workspace=tmp_path))
    view = win.sast_view
    view._show_file({
        "path": "classes.dex", "size": 2048, "binary": True,
        "offset": 16, "data": b"ABC", "truncated": True,
    })
    assert view.file_viewers.currentWidget() is view.hex_viewer
    model = view.hex_viewer.model()
    assert [model.index(0, col).data() for col in (0, 1, 17)] == ["00000010", "41", "ABC"]
    assert "0x10" in view.file_preview_notice.text()
    assert not view.go_offset.isHidden()
    view.copy_file.click()
    assert qapp.clipboard().text() == "41 42 43"

    image_path = tmp_path / "preview.png"
    image = QImage(8, 4, QImage.Format.Format_ARGB32)
    image.fill(QColor("#825cd4"))
    assert image.save(str(image_path))
    view._clear_file_preview()
    view._show_file({
        "path": "preview.png", "size": image_path.stat().st_size, "image": image_path.read_bytes(),
    })
    assert view.file_viewers.currentWidget() is view.image_viewer
    assert "8 × 4 px" in view.file_context.text()
    view.image_zoom.setCurrentIndex(view.image_zoom.findData(200))
    assert view.image_label.pixmap().width() == 16


def test_apk_raw_json_save_confirms_before_writing(qapp, tmp_path, monkeypatch):
    from PyQt6.QtWidgets import QFileDialog, QMessageBox

    from mobiqube.gui.apk_widgets import JsonArtifact

    widget = JsonArtifact()
    original = {"app": {"name": "Fixture", "nullable": None}}
    widget.show_report(original)
    destination = tmp_path / "report.json"
    monkeypatch.setattr(QMessageBox, "question", lambda *args: QMessageBox.StandardButton.Cancel)
    widget.save_report()
    assert not destination.exists()

    def choose_destination(*args):
        widget.show_report({"newly selected": True})
        return str(destination), "JSON (*.json)"

    monkeypatch.setattr(QMessageBox, "question", lambda *args: QMessageBox.StandardButton.Save)
    monkeypatch.setattr(QFileDialog, "getSaveFileName", choose_destination)
    widget.save_report()
    assert json.loads(destination.read_text(encoding="utf-8")) == original


def test_apk_finding_details_does_not_infer_evidence(qapp, tmp_path):
    win = _make_window(load_config(workspace=tmp_path))
    view = win.sast_view
    description = "Review these permissions.\n\nandroid.permission.INTERNET\nAndroidManifest.xml"
    finding = {"title": "Review permissions", "section": "permissions", "description": description}
    view._populate({
        "file_name": "Example.apk", "appsec": {"hotspot": [finding]},
        "permissions": {"android.permission.INTERNET": {"status": "normal"}},
        "files": ["AndroidManifest.xml"],
    })
    view.select_report_section("Findings")
    view.t_findings.selectRow(0)
    assert view.inspector.finding_title.text() == finding["title"]
    assert view.inspector.finding_description.text() == description
    assert view.inspector.locations.isHidden()
    assert view.inspector.raw_value.isHidden()
    assert view.inspector.related.text() == "View permissions"
    close = view.inspector.findChild(QToolButton, "apkInspectorClose")
    assert close.width() == close.height()
    close.click()
    assert view.inspector.isHidden()
    view.t_findings.clicked.emit(view.t_findings.model().index(0, 0))
    assert not view.inspector.isHidden()
    view.inspector.raw_toggle.click()
    assert not view.inspector.raw_value.isHidden()
    view.inspector.copy_raw.click()
    assert json.loads(qapp.clipboard().text()) == finding
    view.inspector.related.click()
    assert view.tabs.tabText(view.tabs.currentIndex()) == "Permissions"
