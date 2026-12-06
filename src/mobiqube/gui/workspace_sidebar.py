"""Contextual navigation for the desktop workspace."""
from collections.abc import Callable
from pathlib import Path

from PyQt6.QtCore import QSize, Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QKeySequence, QShortcut
from PyQt6.QtWidgets import (
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMenu,
    QToolButton,
    QTreeWidget,
    QTreeWidgetItem,
    QTreeWidgetItemIterator,
    QVBoxLayout,
    QWidget,
)

from ..finding_records import SOURCE_NAMES
from .icon import line_icon
from .result_target import same_target, target_path

_Row = tuple[str, str, Callable[[], None]]
_Group = tuple[str, list[_Row]]
_NestedGroup = tuple[str, list[_Group]]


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
        self._reports = {}
        self._apk_expanded = False
        self._apk_sections: dict[str, QTreeWidgetItem] = {}
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(5)
        self.findings_header = QLabel("FINDINGS REGISTRY", objectName="apkSidebarTitle")
        self.findings_header.hide()
        layout.addWidget(self.findings_header)
        self.explorer_header = QWidget()
        explorer_layout = QHBoxLayout(self.explorer_header)
        explorer_layout.setContentsMargins(0, 0, 0, 0)
        explorer_layout.setSpacing(3)
        explorer_title = QLabel("EXPLORER")
        explorer_title.setObjectName("apkSidebarTitle")
        explorer_layout.addWidget(explorer_title, 1)
        add = self._explorer_menu("Add Project Target", "plus")
        add.menu().addAction("Add Source Folder", lambda: host.add_explorer_target("source"))
        add.menu().addAction("Add APK", lambda: host.add_explorer_target("apk"))
        explorer_layout.addWidget(add)
        more = self._explorer_menu("More Explorer Actions", "more")
        more.menu().addAction("Show Project Overview", host.show_project_overview)
        more.menu().addAction("Collapse All", lambda: self.tree.collapseAll())
        explorer_layout.addWidget(more)
        self.explorer_header.hide()
        layout.addWidget(self.explorer_header)
        self.apk_sidebar_header = QWidget()
        header_layout = QHBoxLayout(self.apk_sidebar_header)
        header_layout.setContentsMargins(0, 0, 0, 0)
        header_layout.setSpacing(8)
        title = QLabel("APK PACKAGES")
        title.setObjectName("apkSidebarTitle")
        header_layout.addWidget(title, 1)
        add_apk = QToolButton()
        add_apk.setObjectName("apkSidebarAdd")
        add_apk.setAccessibleName("Add APK")
        add_apk.setToolTip("Add APK")
        add_apk.setIcon(line_icon("plus", "#8eabcf"))
        add_apk.clicked.connect(host.sast_view.add_package)
        header_layout.addWidget(add_apk)
        self.apk_sidebar_header.hide()
        layout.addWidget(self.apk_sidebar_header)
        self.tree = QTreeWidget()
        self.tree.setObjectName("contextNavigation")
        self.tree.setAccessibleName("Workspace navigation")
        self.tree.setHeaderHidden(True)
        self.tree.setUniformRowHeights(True)
        self.tree.setIndentation(13)
        self.tree.itemClicked.connect(self._activate)
        self.tree.itemDoubleClicked.connect(self._open_file)
        self.tree.itemExpanded.connect(self._load_children)
        self.tree.itemExpanded.connect(self._expand_apk_package)
        self.tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._context_menu)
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
        host.sast_view.tabs.currentChanged.connect(self._sync_apk_section)
        host.sast_view.artifactSaved.connect(self.remember_report)
        host.findings_view.sourcesChanged.connect(self.refresh)

    @staticmethod
    def _explorer_menu(label: str, glyph: str) -> QToolButton:
        button = QToolButton()
        button.setObjectName("explorerHeaderAction")
        button.setAccessibleName(label)
        button.setToolTip(label)
        button.setIcon(line_icon(glyph, "#8799b0"))
        button.setIconSize(QSize(14, 14))
        button.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        button.setMenu(QMenu(button))
        button.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        return button

    def select_category(self, category: str) -> None:
        self.category = category
        self.refresh()

    def reset_apk_tree(self) -> None:
        self._apk_expanded = False

    def open_explorer(self) -> None:
        if self.host.current_project is None:
            self.host.shell.select_category("Explorer")
        else:
            self.host.show_project_overview()

    def _expand_apk_package(self, item: QTreeWidgetItem) -> None:
        data = item.data(0, Qt.ItemDataRole.UserRole)
        if self.category == "APK Analysis" and isinstance(data, tuple) and data[0] == "apk-package":
            path = data[1]
            project = self.host.current_project

            def open_package() -> None:
                if self.category == "APK Analysis" and self.host.current_project is project:
                    self.open_project_target("apk", path)

            QTimer.singleShot(0, open_package)

    def _remember_expansion(self, item: QTreeWidgetItem, expanded: bool) -> None:
        if self.category == "APK Analysis":
            data = item.data(0, Qt.ItemDataRole.UserRole)
            if isinstance(data, tuple) and data[0] == "apk-package":
                if not expanded and same_target(data[1], target_path(self.host.sast_view.path.text())):
                    self._apk_expanded = False
                return
            if isinstance(data, tuple) and data[0] == "apk-group":
                self._expanded[data[1], item.text(0)] = expanded
            return
        self._expanded[self.category, item.text(0)] = expanded

    def _activate(self, item: QTreeWidgetItem, _column: int) -> None:
        key = item.data(0, Qt.ItemDataRole.UserRole)
        if isinstance(key, tuple) and key[0] == "add":
            self.host.add_explorer_target(key[1])
        elif self.category == "APK Analysis" and isinstance(key, tuple):
            kind, path = key
            if kind == "apk-package":
                self.open_project_target("apk", path)
            elif kind == "apk-group":
                item.setExpanded(not item.isExpanded())
        elif isinstance(key, str) and key in self._actions:
            self._selected[self.category] = key
            self._actions[key]()

    def _activate_current(self) -> None:
        item = self.tree.currentItem()
        if item is not None:
            self._activate(item, 0)
            self._open_file(item, 0)

    def _open_file(self, item: QTreeWidgetItem, _column: int) -> None:
        data = item.data(0, Qt.ItemDataRole.UserRole)
        if self.category != "Explorer" or not isinstance(data, tuple):
            return
        if data[0] == "project":
            self.host.show_project_overview()
        elif data[0] == "file":
            _, root, filename = data
            self.host.show_source_file(root, filename)

    def _load_children(self, item: QTreeWidgetItem) -> None:
        data = item.data(0, Qt.ItemDataRole.UserRole)
        if not isinstance(data, tuple) or data[0] != "directory" or item.childCount():
            return
        _, root, folder = data
        try:
            entries = sorted(Path(folder).iterdir(), key=lambda path: (not path.is_dir(), path.name.casefold()))
            for path in entries:
                if path.is_symlink() or not path.resolve().is_relative_to(Path(root)):
                    continue
                self._file_item(item, path.name, root, str(path), path.is_dir())
        except (OSError, RuntimeError):
            QTreeWidgetItem(item, ["Folder unavailable"])

    def _file_item(self, parent, label: str, root: str, path: str, directory: bool) -> None:
        item = QTreeWidgetItem(parent, [label])
        item.setToolTip(0, path)
        item.setData(0, Qt.ItemDataRole.UserRole, ("directory" if directory else "file", root, path))
        item.setIcon(0, line_icon("folder" if directory else "source", "#6eb6fc"))
        if directory and Path(path).is_dir():
            item.setChildIndicatorPolicy(QTreeWidgetItem.ChildIndicatorPolicy.ShowIndicator)

    def open_apk_applications(self) -> None:
        self._apk_expanded = False
        view = self.host.sast_view
        view.show_applications()
        self.host.shell.open_page(view)

    def open_apk_package(self, path: str, *, snapshot: tuple[str, dict] | None = None) -> None:
        self._apk_expanded = True
        view = self.host.sast_view
        view.show_package(path, snapshot=snapshot)
        self.host.shell.open_page(view)

    def open_project_target(self, kind: str, path: str) -> None:
        if kind == "apk":
            self.open_apk_package(path)
        else:
            page = self.host.project_view
            page.path.setText(path)
            self.host.shell.open_page(page)

    def _context_menu(self, position) -> None:
        item = self.tree.itemAt(position)
        if self.category != "Explorer" or item is None:
            return
        data = item.data(0, Qt.ItemDataRole.UserRole)
        if not isinstance(data, tuple):
            return
        kind, _, path = data
        menu = QMenu()
        if kind in {"project", "source-group"}:
            menu.addAction("Add Source Folder…", lambda: self.host.add_explorer_target("source"))
        if kind in {"project", "apk-group"}:
            menu.addAction("Add APK…", lambda: self.host.add_explorer_target("apk"))
        if kind == "project":
            for source, label in ((True, "Open Source Scan"), (False, "Open APK Analysis")):
                targets = [target for target in self.host.current_project.targets
                           if (target.kind in {"source", "vcs"} if source else target.kind == "apk")]
                if len(targets) == 1:
                    target = targets[0]
                    menu.addAction(label, lambda t=target: self.open_project_target(t.kind, t.path))
                elif targets:
                    submenu = menu.addMenu(label)
                    for target in targets:
                        submenu.addAction(target.label, lambda t=target: self.open_project_target(t.kind, t.path))
        elif kind == "apk" or (kind == "directory" and data[1] == path):
            label = "Open APK Analysis" if kind == "apk" else "Open Source Scan"
            menu.addAction(label, lambda: self.open_project_target(kind, path))
        if not menu.isEmpty():
            menu.exec(self.tree.viewport().mapToGlobal(position))

    def _render_project(self) -> None:
        project = self.host.current_project
        if project is None:
            return
        root = QTreeWidgetItem(self.tree, [project.name])
        root.setIcon(0, line_icon("folder", "#6eb6fc"))
        root.setData(0, Qt.ItemDataRole.UserRole, ("project", "", ""))
        for kind, title, add_label, kinds in (
            ("source", "Source Code", "+ Add Source Folder…", {"source", "vcs"}),
            ("apk", "APK Packages", "+ Add APK…", {"apk"}),
        ):
            branch = QTreeWidgetItem(root, [title])
            branch.setData(0, Qt.ItemDataRole.UserRole, (f"{kind}-group", "", ""))
            targets = [target for target in project.targets if target.kind in kinds]
            for target in targets:
                if kind == "source":
                    self._file_item(branch, target.label, target.path, target.path, True)
                else:
                    item = QTreeWidgetItem(branch, [target.label])
                    item.setToolTip(0, target.path)
                    item.setData(0, Qt.ItemDataRole.UserRole, ("apk", "", target.path))
                    item.setIcon(0, line_icon("cube", "#e3b841"))
            if not targets:
                item = QTreeWidgetItem(branch, [add_label])
                item.setData(0, Qt.ItemDataRole.UserRole, ("add", kind, ""))
            branch.setExpanded(True)
        root.setExpanded(True)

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

    def _explorer(self) -> list[_NestedGroup]:
        project, sast = self.host.project_view, self.host.sast_view
        source, apk = target_path(project.path.text()), target_path(sast.path.text())
        source_exists = bool(source and Path(source).is_dir())
        apk_exists = bool(apk and Path(apk).is_file())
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

    def _sync_apk_section(self) -> None:
        if self.category != "APK Analysis":
            return
        view = self.host.sast_view
        tabs = view.tabs
        key = "Applications" if view.showing_applications else tabs.tabText(tabs.currentIndex())
        item = self._apk_sections.get(key)
        if item is not None:
            self.tree.setCurrentItem(item)

    def _render_apk_tree(self) -> None:
        view = self.host.sast_view
        project = self.host.current_project
        packages = [(target.path, target.label) for target in (project.targets if project else [])
                    if target.kind == "apk"]
        active = "" if view.showing_applications else target_path(view.path.text())
        if active and not any(same_target(target_path(path), active) for path, _ in packages):
            packages.append((active, Path(active).name))
        sections = view.available_report_sections() | {"Overview"}
        signature = ("APK Analysis", project.id if project else "", packages, active,
                     self._apk_expanded, sections)
        if self._rendered == signature:
            self._sync_apk_section()
            return

        self._rendered = signature
        self._actions.clear()
        self._apk_sections.clear()
        previous = self.tree.blockSignals(True)
        try:
            self.tree.clear()
            applications = QTreeWidgetItem(self.tree, ["Applications"])
            applications.setIcon(0, line_icon("overview", "#8eabcf"))
            applications.setData(0, Qt.ItemDataRole.UserRole, "apk:applications")
            self._apk_sections["Applications"] = applications
            self._actions["apk:applications"] = self.open_apk_applications
            for path, label in packages:
                package = QTreeWidgetItem(self.tree, [label])
                package.setData(0, Qt.ItemDataRole.UserRole, ("apk-package", path))
                package.setToolTip(0, path)
                package.setIcon(0, line_icon("cube", "#e3b841"))
                package.setChildIndicatorPolicy(QTreeWidgetItem.ChildIndicatorPolicy.ShowIndicator)
                if not self._apk_expanded or not same_target(target_path(path), active):
                    continue

                for heading, names in view.section_groups.items():
                    available = [name for name in names if name in sections]
                    if not available:
                        continue
                    parent = package
                    if heading != "Summary":
                        heading = heading.replace(" and ", " & ")
                        parent = QTreeWidgetItem(package, [heading])
                        parent.setFlags(Qt.ItemFlag.ItemIsEnabled)
                        parent.setData(0, Qt.ItemDataRole.UserRole, ("apk-group", active))
                    for name in available:
                        item = QTreeWidgetItem(parent, [name])
                        key = f"apk:{name}"
                        item.setData(0, Qt.ItemDataRole.UserRole, key)
                        item.setToolTip(0, name)
                        if name in {"Overview", "Findings"}:
                            icon = "overview" if name == "Overview" else "findings"
                            item.setIcon(0, line_icon(icon, "#8eabcf"))
                        self._apk_sections[name] = item
                        self._actions[key] = lambda name=name: self._document(
                            view, lambda: view.select_report_section(name)
                        )
                    if parent is not package:
                        parent.setExpanded(self._expanded.get((active, heading), False))
                package.setExpanded(True)
            self.tree.show()
            self._sync_apk_section()
        finally:
            self.tree.blockSignals(previous)

    def _render_findings(self) -> None:
        view = self.host.findings_view
        targets = view.targets_for_sidebar()
        sources = sorted(view.source_counts, key=lambda key: SOURCE_NAMES.get(key, key).casefold())
        signature = ("Findings", view.findings_count, tuple(view.source_counts.items()), targets)
        if self._rendered != signature:
            self._rendered = signature
            self.tree.clear()
            self.tree.setColumnCount(2)
            header = self.tree.header()
            header.setStretchLastSection(False)
            header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
            header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
            self._actions.clear()
            self._finding_row(self.tree, "all", "All Findings", "findings", view.findings_count)
            self._actions["all"] = view.set_sidebar_filter
            if sources:
                group = self._group(self.tree, "Sources")
                for source in sources:
                    key = f"source:{source}"
                    icon = {"sast": "cube", "source": "scan"}.get(source, "findings")
                    self._finding_row(group, key, SOURCE_NAMES.get(source, source), icon, view.source_counts[source])
                    self._actions[key] = lambda source=source: view.set_sidebar_filter(source=source)
            if targets:
                group = self._group(self.tree, "Targets")
                for target in targets:
                    key = f"target:{target.id}"
                    self._finding_row(group, key, target.label, "cube" if target.kind == "apk" else "folder")
                    self._actions[key] = lambda target_id=target.id: view.set_sidebar_filter(target=target_id)
        key = (f"target:{view.filtered_target}" if view.filtered_target else
               f"source:{view.filtered_source}" if view.filtered_source else "all")
        iterator = QTreeWidgetItemIterator(self.tree)
        while (item := iterator.value()) is not None:
            if item.data(0, Qt.ItemDataRole.UserRole) == key:
                self.tree.setCurrentItem(item)
                break
            iterator += 1
        self.tree.show()

    @staticmethod
    def _finding_row(parent, key: str, label: str, glyph: str, count: int | None = None) -> None:
        item = QTreeWidgetItem(parent, [label, str(count) if count is not None else ""])
        item.setTextAlignment(1, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        item.setData(0, Qt.ItemDataRole.UserRole, key)
        item.setToolTip(0, label)
        item.setIcon(0, line_icon(glyph, "#8eabcf"))

    def _dynamic(self) -> list[_Group]:
        return [
            ("Dynamic Analysis", [("dast", "Dynamic (DAST)", lambda: self._document(self.host.dast_view))]),
            ("Session Tools", [
                (name, name, lambda page=page: self._document(page))
                for name, page in self.host.session_pages.items()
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

    def refresh(self) -> None:
        if not hasattr(self.host, "shell"):
            return
        apk_analysis = self.category == "APK Analysis"
        self.apk_sidebar_header.setVisible(apk_analysis)
        self.explorer_header.setVisible(self.category == "Explorer" and self.host.current_project is not None)
        self.findings_header.setVisible(self.category == "Findings")
        if self.category == "Findings":
            self._render_findings()
            return
        if self.tree.columnCount() != 1:
            self.tree.setColumnCount(1)
            self.tree.header().setStretchLastSection(True)
        if apk_analysis:
            self._render_apk_tree()
            return
        if self.category == "Source Scan":
            return
        self._apk_sections.clear()
        explorer = self.category == "Explorer"
        groups = {
            "Explorer": self._explorer,
            "Dynamic (DAST)": self._dynamic,
            "Devices": self._devices,
        }[self.category]()
        if not explorer:
            self._actions = {key: action for _, rows in groups for key, _, action in rows}
            signature = [(title, [(key, text) for key, text, _ in rows]) for title, rows in groups]
        else:
            self._actions = {key: action for _, sections in groups for _, rows in sections for key, _, action in rows}
            signature = [
                (title, [(section, [(key, text) for key, text, _ in rows]) for section, rows in sections])
                for title, sections in groups
            ]
        project = self.host.current_project
        if explorer and project:
            signature = (project.id, project.name, [(t.kind, t.path, t.label) for t in project.targets], signature)
        if self._rendered == (self.category, signature):
            return
        self._rendered = self.category, signature
        self.tree.clear()
        if explorer:
            self._render_project()
        for title, rows in groups:
            if not rows:
                continue
            group = self._group(self.tree, title)
            if explorer:
                for section, children in rows:
                    self._add_rows(self._group(group, section), children)
            else:
                self._add_rows(group, rows)
        self.tree.setVisible(bool(self.tree.topLevelItemCount()))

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
