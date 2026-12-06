"""Compact entry point for the active project."""
from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING

from PyQt6.QtCore import QPoint, QSize, Qt
from PyQt6.QtWidgets import (
    QBoxLayout,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMenu,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from .icon import line_icon

if TYPE_CHECKING:
    from ..projects import ScanRecord, Target
    from .main import MainWindow

_OUTER_PADDING = 32
_SECTION_SPACING = 24
_COLUMN_SPACING = 32
_ICON_SIZE = 18


class _ProjectActionRow(QPushButton):
    """Size a clickable row from its content, including wrapped labels."""

    def __init__(self) -> None:
        super().__init__()
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        self.setAttribute(Qt.WidgetAttribute.WA_LayoutUsesWidgetRect)

    def sizeHint(self) -> QSize:  # noqa: N802
        return self.layout().totalSizeHint()

    def minimumSizeHint(self) -> QSize:  # noqa: N802
        return self.layout().totalMinimumSize()


class ProjectOverview(QScrollArea):
    def __init__(self, host: MainWindow) -> None:
        super().__init__()
        self.host = host
        self._rendered = None
        self.setFrameShape(QFrame.Shape.NoFrame)
        self.setWidgetResizable(True)

        canvas = QWidget()
        outer = QHBoxLayout(canvas)
        outer.setContentsMargins(_OUTER_PADDING, _OUTER_PADDING, _OUTER_PADDING, _OUTER_PADDING)
        content = QWidget()
        content.setMaximumWidth(1000)
        outer.addStretch()
        outer.addWidget(content, 1)
        outer.addStretch()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(_SECTION_SPACING // 2)
        self.setWidget(canvas)

        header = QHBoxLayout()
        header.setSpacing(12)
        icon = QLabel()
        icon.setObjectName("projectOverviewIcon")
        icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        icon.setFixedSize(42, 42)
        icon.setPixmap(line_icon("cube", "#6eb6fc").pixmap(
            QSize(_ICON_SIZE, _ICON_SIZE), self.devicePixelRatioF(),
        ))
        header.addWidget(icon, alignment=Qt.AlignmentFlag.AlignVCenter)
        identity = QVBoxLayout()
        identity.setSpacing(2)
        self.name = self._label("", "projectOverviewTitle")
        identity.addWidget(self.name)
        identity.addWidget(self._label("Mobile Application Security Workspace", "projectOverviewSecondary"))
        header.addLayout(identity, 1)
        layout.addLayout(header)
        self.target_count = self._label("", "projectOverviewSecondary")
        layout.addWidget(self.target_count)
        layout.addWidget(self._separator())

        columns = QWidget()
        self.columns = QBoxLayout(QBoxLayout.Direction.TopToBottom, columns)
        self.columns.setContentsMargins(0, 0, 0, 0)
        self.columns.setSpacing(_SECTION_SPACING)
        start, shortcuts = self._section("Quick Actions")
        for title, description, icon_name, page in (
            ("Source Scan", "Analyze the project source code.", "scan", host.project_view),
            ("APK Analysis", "Inspect imported Android packages.", "cube", host.sast_view),
            ("Dynamic Analysis", "Open runtime analysis tools.", "play-circle", host.dast_view),
            ("Findings", "Review recorded security findings.", "alert", host.findings_view),
        ):
            row = self._action_row(
                title, description, icon_name,
                lambda page=page: host.shell.open_page(page),
                style="projectQuickAction",
            )
            shortcuts.addWidget(row)
        self.columns.addWidget(start, 1, Qt.AlignmentFlag.AlignTop)

        targets, target_layout = self._section("Project Targets")
        self.target_rows = QVBoxLayout()
        self.target_rows.setSpacing(0)
        target_layout.addLayout(self.target_rows)
        add = QHBoxLayout()
        add.setSpacing(8)
        for name, kind in (("Add Source Folder", "source"), ("Add APK", "apk")):
            button = QPushButton(name)
            button.setObjectName("projectSecondaryAction")
            button.setIcon(line_icon("plus", "#8eabcf"))
            button.setIconSize(QSize(16, 16))
            button.clicked.connect(lambda _checked=False, kind=kind: host.add_explorer_target(kind))
            add.addWidget(button)
        add.addStretch(1)
        target_layout.addLayout(add)
        self.columns.addWidget(targets, 1, Qt.AlignmentFlag.AlignTop)
        layout.addWidget(columns)
        layout.addWidget(self._separator())
        results, result_layout = self._section("Saved Analysis Results")
        self.result_rows = QVBoxLayout()
        self.result_rows.setSpacing(0)
        result_layout.addLayout(self.result_rows)
        layout.addWidget(results)
        layout.addStretch(1)

    def _section(self, name: str) -> tuple[QWidget, QVBoxLayout]:
        section = QWidget()
        layout = QVBoxLayout(section)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        layout.addWidget(self._label(name, "projectOverviewHeading"))
        return section, layout

    @staticmethod
    def _label(text: str, style: str = "") -> QLabel:
        label = QLabel(text)
        label.setTextFormat(Qt.TextFormat.PlainText)
        label.setWordWrap(True)
        if style:
            label.setObjectName(style)
        return label

    @staticmethod
    def _separator() -> QWidget:
        line = QFrame()
        line.setObjectName("apkFindingDivider")
        line.setFixedHeight(1)
        return line

    def _action_row(
        self, title: str, detail: str, glyph: str, action: Callable[[], None], *,
        style: str = "projectResourceRow", color: str = "#6eb6fc", trailing: str = "",
    ) -> QPushButton:
        button = _ProjectActionRow()
        button.setObjectName(style)
        button.setAccessibleName(title)
        button.setAccessibleDescription(detail or trailing)
        button.clicked.connect(lambda: action())
        layout = QHBoxLayout(button)
        layout.setContentsMargins(8, 5, 8, 5)
        layout.setSpacing(8)
        icon = QLabel()
        icon.setPixmap(line_icon(glyph, color).pixmap(
            QSize(_ICON_SIZE, _ICON_SIZE), self.devicePixelRatioF(),
        ))
        layout.addWidget(icon, alignment=Qt.AlignmentFlag.AlignVCenter)
        identity = QVBoxLayout()
        identity.setSpacing(1)
        identity.addWidget(self._label(title, "projectQuickTitle" if style == "projectQuickAction" else ""))
        if detail:
            identity.addWidget(self._label(detail, "projectOverviewSecondary"))
        layout.addLayout(identity, 1)
        if trailing:
            layout.addWidget(
                self._label(trailing, "projectOverviewSecondary"), alignment=Qt.AlignmentFlag.AlignVCenter,
            )
        chevron = QLabel()
        chevron.setPixmap(line_icon("chevron", "#8eabcf").pixmap(QSize(16, 16), self.devicePixelRatioF()))
        layout.addWidget(chevron, alignment=Qt.AlignmentFlag.AlignVCenter)
        for label in button.findChildren(QLabel):
            label.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        return button

    @staticmethod
    def _clear(layout: QVBoxLayout) -> None:
        while layout.count():
            item = layout.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.hide()
                widget.deleteLater()

    def refresh(self) -> None:
        active = self.host.current_project
        project = self.host.project_store.get(active.id) if active else None
        if project is None:
            return
        targets = [target for target in project.targets if target.kind in {"source", "vcs", "apk"}]
        directory = self.host.project_store.project_dir(project.id).resolve()
        results: dict[str, list[tuple[ScanRecord, Path]]] = {"project": [], "sast": []}
        for scan in project.scans:
            if scan.engine in results and scan.status == "success" and scan.report_file:
                path = (directory / scan.report_file).resolve()
                if path.is_relative_to(directory) and path.is_file():
                    results[scan.engine].append((scan, path))
        signature = (project.id, project.name, targets, results)
        if signature == self._rendered:
            return
        self._rendered = signature
        self.name.setText(project.name)
        apk_count = sum(target.kind == "apk" for target in targets)
        source_count = len(targets) - apk_count
        self.target_count.setText(
            f"Local workspace  ·  {source_count} source folder{'s' if source_count != 1 else ''}"
            f"  ·  {apk_count} APK package{'s' if apk_count != 1 else ''}"
        )
        self._clear(self.target_rows)
        for target in targets:
            self._add_target(target)
        if not targets:
            self.target_rows.addWidget(self._label("No targets added.", "projectOverviewSecondary"))
        self._clear(self.result_rows)
        for engine, title in (("project", "Source Scan"), ("sast", "APK Analysis")):
            scans = results[engine]
            if scans:
                latest, path = scans[-1]
                target = next((target for target in targets if target.id == latest.target_id), None)
                count = f"{len(scans)} saved report{'s' if len(scans) != 1 else ''}"
                try:
                    date = datetime.fromisoformat(latest.created_at).strftime("%d %b %Y, %H:%M %Z").strip()
                except ValueError:
                    date = ""
                row = self._action_row(
                    title, date, "report", lambda engine=engine, target=target: self._open_result(engine, target),
                    trailing=count,
                )
                row.setAccessibleName(f"{title} saved results")
                row.setToolTip("Open analysis. Right-click to view the latest saved report.")
                row.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
                row.customContextMenuRequested.connect(
                    lambda point, row=row, path=path: self._saved_report_menu(row, path, point)
                )
                self.result_rows.addWidget(row)
        if not any(results.values()):
            self.result_rows.addWidget(self._label("No saved scan results.", "projectOverviewSecondary"))

    def _open_result(self, engine: str, target: Target | None) -> None:
        if target is not None:
            self.host.workspace_sidebar.open_project_target(target.kind, target.path)
        elif engine == "sast":
            self.host.workspace_sidebar.open_apk_applications()
        else:
            self.host.shell.open_page(self.host.project_view)

    def _saved_report_menu(self, row: QWidget, path: Path, point: QPoint) -> None:
        menu = QMenu()
        menu.addAction("Open latest saved report", lambda: self.host.show_saved_report(str(path)))
        menu.exec(row.mapToGlobal(point))

    def _add_target(self, target: Target) -> None:
        apk = target.kind == "apk"
        row = self._action_row(
            target.label, "Android package" if apk else "Source folder", "cube" if apk else "folder",
            lambda: self.host.workspace_sidebar.open_project_target(target.kind, target.path),
            color="#e3b841" if apk else "#6eb6fc",
        )
        row.setAccessibleName(f"Open {target.label}")
        row.setToolTip(target.path)
        self.target_rows.addWidget(row)

    def showEvent(self, event) -> None:  # noqa: N802
        super().showEvent(event)
        self.refresh()

    def resizeEvent(self, event) -> None:  # noqa: N802
        horizontal = self.viewport().width() >= 720
        direction = QBoxLayout.Direction.LeftToRight if horizontal else QBoxLayout.Direction.TopToBottom
        if self.columns.direction() != direction:
            self.columns.setDirection(direction)
            self.columns.setSpacing(_COLUMN_SPACING if horizontal else _SECTION_SPACING)
            self.widget().layout().activate()
        super().resizeEvent(event)
