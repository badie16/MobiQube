"""Contextual navigation for the desktop workspace."""
from collections.abc import Callable
from pathlib import Path

from PyQt6.QtCore import QDir, Qt, pyqtSignal
from PyQt6.QtGui import QFileSystemModel, QKeySequence, QShortcut
from PyQt6.QtWidgets import (
    QLabel,
    QSizePolicy,
    QTreeView,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from .result_target import same_target, target_path

_Row = tuple[str, str, Callable[[], None]]
_Group = tuple[str, list[_Row]]


class WorkspaceSidebar(QWidget):
    activityChanged = pyqtSignal()

    def __init__(self, host) -> None:
        super().__init__()
        self.host = host
        self.category = "Explorer"
        self._actions: dict[str, Callable[[], None]] = {}
        self._expanded: dict[tuple[str, str], bool] = {}
        self._selected: dict[str, str] = {}
        self._rendered = None
        self._source_root = ""
        self._reports = {}
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(5)
        self.project = QWidget()
        self.project_layout = QVBoxLayout(self.project)
        self.project_layout.setContentsMargins(0, 0, 0, 0)
        self.project_layout.setSpacing(0)
        layout.addWidget(self.project)
        self.files = QTreeView()
        self.files.setObjectName("contextFiles")
        self.files.setAccessibleName("Project files")
        self.files.setHeaderHidden(True)
        self.files.setUniformRowHeights(True)
        self.files.setIndentation(13)
        self.files.activated.connect(self._open_source_file)
        self.files.hide()
        self.files_model = QFileSystemModel(self.files)
        self.files_model.setReadOnly(True)
        self.files_model.setFilter(
            QDir.Filter.AllDirs | QDir.Filter.Files | QDir.Filter.NoDotAndDotDot | QDir.Filter.NoSymLinks
        )
        self.files.setModel(self.files_model)
        for column in range(1, self.files_model.columnCount()):
            self.files.hideColumn(column)
        layout.addWidget(self.files, 1)
        self.notice = QLabel()
        self.notice.setObjectName("contextNotice")
        self.notice.setTextFormat(Qt.TextFormat.PlainText)
        self.notice.setWordWrap(True)
        self.notice.hide()
        layout.addWidget(self.notice)
        self.tree = QTreeWidget()
        self.tree.setObjectName("contextNavigation")
        self.tree.setAccessibleName("Workspace navigation")
        self.tree.setHeaderHidden(True)
        self.tree.setUniformRowHeights(True)
        self.tree.setIndentation(13)
        self.tree.itemClicked.connect(self._activate)
        for key in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            shortcut = QShortcut(QKeySequence(key), self.tree)
            shortcut.setContext(Qt.ShortcutContext.WidgetShortcut)
            shortcut.activated.connect(self._activate_current)
        self.tree.itemExpanded.connect(lambda item: self._remember_expansion(item, True))
        self.tree.itemCollapsed.connect(lambda item: self._remember_expansion(item, False))
        layout.addWidget(self.tree, 1)
        self.activityChanged.connect(self.refresh)
        host.activity.subscribe(self.activityChanged.emit)
        host.project_view.resultsChanged.connect(self.refresh)
        host.sast_view.resultsChanged.connect(self.refresh)
        host.project_view.artifactSaved.connect(self.remember_report)
        host.sast_view.artifactSaved.connect(self.remember_report)
        host.findings_view.sourcesChanged.connect(self.refresh)
        for field in (host.compare_view.before, host.compare_view.after):
            field.textChanged.connect(self.refresh)

    def select_category(self, category: str) -> None:
        self.category = category
        self.refresh()

    def _remember_expansion(self, item: QTreeWidgetItem, expanded: bool) -> None:
        self._expanded[self.category, item.text(0)] = expanded

    def _activate(self, item: QTreeWidgetItem, _column: int) -> None:
        key = item.data(0, Qt.ItemDataRole.UserRole)
        if key in self._actions:
            self._selected[self.category] = key
            self._actions[key]()

    def _activate_current(self) -> None:
        item = self.tree.currentItem()
        if item is not None:
            self._activate(item, 0)

    def _open_source_file(self, index) -> None:
        if not self.files_model.isDir(index):
            self.host.show_source_file(self._source_root, self.files_model.filePath(index))

    @staticmethod
    def _file_stamp(path: str) -> tuple[int, int, int] | None:
        try:
            file = Path(path)
            if file.is_file():
                stat = file.stat()
                return stat.st_mtime_ns, stat.st_size, stat.st_ino
        except OSError:
            pass
        return None

    def remember_report(self, target: str, filename: str) -> None:
        path = target_path(filename)
        stamp = self._file_stamp(path) if path else None
        if stamp is not None and Path(path).suffix.lower() in {".json", ".pdf", ".html", ".xlsx", ".csv", ".md"}:
            self._reports[path] = (target, stamp)
            self.refresh()

    def _open_report(self, path: str) -> None:
        if self._file_stamp(path) == self._reports[path][1]:
            self.host.show_saved_report(path)
        else:
            self.host.status("This saved report has moved or changed.", 5000)
            self.refresh()

    def _document(self, page: QWidget, follow_up: Callable[[], None] | None = None) -> None:
        self.host.shell.open_page(page)
        if follow_up:
            follow_up()

    def _explorer(self) -> list[_Group]:
        project, sast = self.host.project_view, self.host.sast_view
        source, apk = target_path(project.path.text()), target_path(sast.path.text())
        source_exists = bool(source and Path(source).is_dir())
        apk_exists = bool(apk and Path(apk).is_file())
        self.project.setVisible(source_exists or apk_exists)
        self.host.shell.target_rows["Source Scan"].setVisible(source_exists)
        self.host.shell.target_rows["APK Analysis"].setVisible(apk_exists)
        if source_exists and source != self._source_root:
            self.files.setRootIndex(self.files_model.setRootPath(source))
        self._source_root = source if source_exists else ""
        self.files.setVisible(source_exists)

        results = []
        if source_exists and project.report is not None and same_target(source, project.result_target):
            results.append(("source-result", "Source Scan", lambda: self._document(project)))
        if apk_exists and sast.loaded_report is not None and same_target(apk, sast.result_target):
            results.append(("apk-result", "APK Analysis", lambda: self._document(sast)))
        reports = [
            (path, Path(path).name, lambda path=path: self._open_report(path))
            for path, (owner, stamp) in self._reports.items()
            if ((source_exists and same_target(owner, source)) or (apk_exists and same_target(owner, apk)))
            and stamp == self._file_stamp(path)
        ]
        groups = []
        if results:
            groups.append(("Scan Results", results))
        if reports:
            groups.append(("Reports", reports))
        return [("Artifacts", groups)] if groups else []

    def _source(self) -> list[_Group]:
        view = self.host.project_view
        groups = [("Source Analysis", [("source", "Source Scan", lambda: self._document(view))])]
        if view.report is not None:
            groups.append(("Results", [
                (name, name, lambda name=name: self._document(view, lambda: view.show_result_section(name)))
                for name in ("Findings", "Rule Coverage", "Skipped Files")
            ]))
        return groups

    def _apk(self) -> list[_Group]:
        view = self.host.sast_view
        sections = view.available_report_sections()
        return [("APK Analysis", [("apk", "APK Analysis", lambda: self._document(view))])] + [
            (group, [
                (name, name, lambda name=name: self._document(view, lambda: view.select_report_section(name)))
                for name in names if name in sections
            ])
            for group, names in view.section_groups.items() if sections.intersection(names)
        ]

    def _findings(self) -> list[_Group]:
        view = self.host.findings_view
        return [
            ("Registry", [("all", "All Findings", lambda: self._document(view, lambda: view.set_source_filter(None)))]),
            ("Sources", [
                (f"source:{name}", f"{name} ({count})",
                 lambda name=name: self._document(view, lambda: view.set_source_filter(name)))
                for name, count in sorted(view.source_counts.items(), key=lambda pair: pair[0].casefold())
            ]),
        ]

    def _compare(self) -> list[_Group]:
        view = self.host.compare_view
        return [
            ("Comparison", [("compare", "Compare", lambda: self._document(view))]),
            ("Inputs", [
                (name, f"{name} — {Path(field.text().strip()).name}",
                 lambda field=field: self._document(view, field.setFocus))
                for name, field in (("Baseline", view.before), ("Retest", view.after))
                if field.text().strip() and Path(field.text().strip()).is_file()
            ]),
        ]

    def _dynamic(self) -> list[_Group]:
        return [
            ("Dynamic Analysis", [("dast", "Dynamic (DAST)", lambda: self._document(self.host.dast_view))]),
            ("Session Tools", [
                (name, name, lambda name=name: self.host.shell.session_tools.open_tool(name))
                for name in ("Frida Hooks", "Runtime", "App Data", "Proxy", "Network", "Simulator")
            ]),
        ]

    def _devices(self) -> list[_Group]:
        view = self.host.emulator_view
        return [
            ("Devices", [
                ("devices", "Device Overview", lambda: self._document(view)),
                ("emulator", "Emulator", lambda: self._document(view, view.focus_emulator)),
                ("screen", "Device Screen", self.host.show_device_screen),
            ]),
            ("Connected", [
                (serial, f"{serial} — {state}",
                 lambda serial=serial: self._document(view, lambda: view.focus_device(serial)))
                for _kind, serial, _model, state in view.device_rows
            ]),
        ]

    def _workflow(self) -> list[_Group]:
        runs = []
        for entry in reversed(self.host.activity.entries):
            params = entry.get("params")
            run_id = entry.get("id")
            if (not str(entry.get("label", "")).startswith("One-Step:") or not isinstance(run_id, int)
                    or not isinstance(params, dict) or not params.get("app")):
                continue
            state = str(entry.get("status", "")).capitalize()
            name = Path(params["app"]).name
            runs.append((f"run:{run_id}", f"#{run_id} {name} — {state}",
                         lambda run_id=run_id: self.host.open_activity_entry(run_id)))
            if len(runs) == 6:
                break
        return [
            ("Assessments", [("assessment", "APK Assessment", lambda: self._document(self.host.workflow_view))]),
            ("Recent Runs", runs),
        ]

    def refresh(self) -> None:
        if not hasattr(self.host, "shell"):
            return
        explorer = self.category == "Explorer"
        self.project.setVisible(explorer)
        self.files.setVisible(explorer and bool(self._source_root))
        groups = {
            "Explorer": self._explorer, "Source Scan": self._source, "APK Analysis": self._apk,
            "Findings": self._findings, "Compare": self._compare, "Dynamic (DAST)": self._dynamic,
            "Devices": self._devices, "Workflow": self._workflow,
        }[self.category]()
        view = {"Source Scan": self.host.project_view, "APK Analysis": self.host.sast_view}.get(self.category)
        notice = view.result_notice.text() if view is not None and not view.result_notice.isHidden() else ""
        self.notice.setText(notice)
        self.notice.setVisible(bool(notice))
        if not explorer:
            self._actions = {key: action for _, rows in groups for key, _, action in rows}
            signature = [(title, [(key, text) for key, text, _ in rows]) for title, rows in groups]
        else:
            self._actions = {key: action for _, sections in groups for _, rows in sections for key, _, action in rows}
            signature = [
                (title, [(section, [(key, text) for key, text, _ in rows]) for section, rows in sections])
                for title, sections in groups
            ]
        if self._rendered == (self.category, signature):
            return
        self._rendered = self.category, signature
        self.tree.clear()
        for title, rows in groups:
            if not rows:
                continue
            group = self._group(self.tree, title)
            if explorer:
                for section, children in rows:
                    self._add_rows(self._group(group, section), children)
            else:
                self._add_rows(group, rows)
        self.tree.setVisible(bool(self._actions))
        self.tree.setSizePolicy(QSizePolicy.Policy.Expanding,
                                QSizePolicy.Policy.Preferred if explorer else QSizePolicy.Policy.Expanding)
        self.tree.setMaximumHeight(175 if explorer else 16777215)

    def _group(self, parent, title: str) -> QTreeWidgetItem:
        group = QTreeWidgetItem(parent, [title.upper()])
        group.setFlags(Qt.ItemFlag.ItemIsEnabled)
        font = group.font(0)
        font.setBold(True)
        group.setFont(0, font)
        group.setExpanded(self._expanded.get((self.category, group.text(0)), True))
        return group

    def _add_rows(self, group: QTreeWidgetItem, rows: list[_Row]) -> None:
        for key, text, _ in rows:
            item = QTreeWidgetItem(group, [text])
            item.setToolTip(0, text)
            item.setData(0, Qt.ItemDataRole.UserRole, key)
            if key == self._selected.get(self.category):
                self.tree.setCurrentItem(item)
