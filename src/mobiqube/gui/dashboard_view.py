"""Engine Manager backed by the registry and existing preflight checks."""
from __future__ import annotations

from typing import Any

from PyQt6.QtCore import QSize, Qt
from PyQt6.QtWidgets import (
    QButtonGroup,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from ..registry import engine_classes
from .engine_configuration import ENGINE_LABELS
from .icon import line_icon

_ENGINES = {
    "sast": ("Static Analysis (SAST)", "APK analysis with MobSF", "scan"),
    "dast": ("Dynamic Analysis (DAST)", "On-device analysis", "run"),
    "emulator": ("Android Emulator", "Virtual Android devices", "monitor"),
    "proxy": ("Network Proxy", "Traffic capture with mitmproxy", "network"),
    "hooks": ("Frida Hooks", "Instrumentation templates", "activity"),
    "findings": ("Findings Registry", "Centralized findings", "findings"),
    "runtime": ("Runtime", "Runtime inspection with objection", "tools"),
    "project": ("Source Scan", "Local Android and React Native projects", "folder"),
    "appdata": ("Application Data", "Application files and databases", "apk"),
    "network": ("Network", "Local device networking", "network"),
    "sim": ("Device Simulator", "Built-in simulated device", "monitor"),
    "workflow": ("Assessment Workflow", "Scan, collect findings, and report", "overview"),
}
_CHECKS = {
    "sast": {"mobsf_available": "MobSF", "java": "Java", "jadx": "jadx"},
    "dast": {"adb": "ADB", "frida_python": "Frida (Python)", "frida_cli": "Frida CLI"},
    "emulator": {"sdkmanager": "Android SDK Manager", "emulator": "Android Emulator",
                 "avdmanager": "AVD Manager"},
    "network": {"adb": "ADB"},
    "proxy": {"mitmdump": "mitmdump"},
    "runtime": {"objection": "objection"},
    "appdata": {"adb": "ADB (physical devices)"},
}
_SETUP = {
    "appdata": "ADB is needed for physical Android devices. Install Android SDK Platform-Tools and make adb available on PATH.",
    "dast": "Install Android SDK Platform-Tools and make adb available on PATH. The Python environment running MobiQube also needs Frida.",
    "network": "Install Android SDK Platform-Tools and make adb available on PATH.",
    "runtime": "Make the objection CLI available on PATH, then run Verify again.",
}
_STATUS = {
    "ready": "Ready",
    "missing": "Configuration required",
    "pending": "Check in progress",
    "error": "Error",
}


def _engine_labels(name: str) -> tuple[str, str, str]:
    return _ENGINES.get(name, (name, "", "tools"))


def _badge(text: str, tone: str) -> QLabel:
    label = QLabel(text)
    label.setObjectName("engineBadge")
    label.setProperty("tone", tone)
    return label


class DashboardView(QWidget):
    def __init__(self, host) -> None:
        super().__init__()
        self.host = host
        self.registry = {engine.name: engine for engine in engine_classes()}
        self.report: dict[str, dict] = {name: {"purpose": engine.summary}
                                        for name, engine in self.registry.items()}
        self.selected_engine: str | None = None
        self._preferred_engine: str | None = None
        self._checking: set[str] = set()
        self._build()
        self.refresh()

    def _build(self) -> None:
        frame = QVBoxLayout(self)
        frame.setContentsMargins(0, 0, 0, 0)
        self.content = QWidget()
        frame.addWidget(self.content)
        layout = QVBoxLayout(self.content)
        layout.setContentsMargins(12, 12, 12, 12)
        header = QHBoxLayout()
        title_column = QVBoxLayout()
        title_column.setSpacing(2)
        title = QLabel("Engines")
        title.setObjectName("enginePageTitle")
        subtitle = QLabel("Manage analysis engines and dependencies")
        subtitle.setObjectName("engineMuted")
        title_column.addWidget(title)
        title_column.addWidget(subtitle)
        header.addLayout(title_column, 1)
        self.refresh_button = QPushButton(line_icon("refresh", "#7792b6"), "Refresh")
        self.refresh_button.clicked.connect(self.refresh)
        header.addWidget(self.refresh_button)
        layout.addLayout(header)

        filters = QHBoxLayout()
        self.search = QLineEdit(placeholderText="Search engines...")
        self.search.setAccessibleName("Search engines")
        self.search.setMaximumWidth(345)
        self.search.addAction(line_icon("search", "#8799b0"), QLineEdit.ActionPosition.LeadingPosition)
        self.search.textChanged.connect(self._filter)
        filters.addWidget(self.search, 1)
        self.filters = QButtonGroup(self)
        for index, label in enumerate(("All", "Ready", "Configuration required")):
            button = QPushButton(label)
            button.setObjectName("engineFilter")
            button.setCheckable(True)
            self.filters.addButton(button, index)
            filters.addWidget(button)
        self.filters.button(0).setChecked(True)
        self.filters.idClicked.connect(self._filter)
        filters.addStretch()
        layout.addLayout(filters)

        self.engines = QListWidget()
        self.engines.setObjectName("engineList")
        self.engines.setAccessibleName("Registered engines")
        self.engines.setMinimumWidth(320)
        self.engines.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.engines.currentItemChanged.connect(self._choose_engine)

        details = QFrame()
        details.setObjectName("enginePanel")
        details_layout = QVBoxLayout(details)
        details_layout.setContentsMargins(1, 1, 1, 12)
        details_layout.setSpacing(0)
        scroll = QScrollArea()
        scroll.setObjectName("engineDetailScroll")
        scroll.viewport().setObjectName("engineDetailViewport")
        scroll.setWidgetResizable(True)
        details_layout.addWidget(scroll, 1)
        content = QWidget()
        content.setObjectName("engineDetailBody")
        scroll.setWidget(content)
        self.detail = QVBoxLayout(content)
        self.detail.setContentsMargins(16, 14, 16, 14)
        self.detail.setSpacing(8)

        actions = QHBoxLayout()
        actions.setContentsMargins(16, 8, 16, 0)
        actions.addStretch()
        self.recheck = QPushButton(line_icon("refresh", "#7792b6"), "Verify")
        self.recheck.clicked.connect(self._verify_selected)
        actions.addWidget(self.recheck)
        self.instructions = QPushButton("Instructions")
        self.instructions.clicked.connect(self._show_instructions)
        actions.addWidget(self.instructions)
        self.configure = QPushButton(line_icon("gear", "#ffffff"), "Configure")
        self.configure.setObjectName("primary")
        self.configure.clicked.connect(self._configure_selected)
        actions.addWidget(self.configure)
        details_layout.addLayout(actions)

        self.manager = QSplitter(Qt.Orientation.Horizontal)
        self.manager.setChildrenCollapsible(False)
        self.manager.addWidget(self.engines)
        self.manager.addWidget(details)
        self.manager.setStretchFactor(0, 5)
        self.manager.setStretchFactor(1, 6)
        self.manager.setSizes([450, 550])
        layout.addWidget(self.manager, 1)

        self._select(None)

    def refresh(self) -> None:
        self._check(tuple(self.registry))

    def _verify_selected(self) -> None:
        if self.selected_engine is not None:
            self._check((self.selected_engine,))

    def _check(self, names: tuple[str, ...]) -> None:
        if self._checking or not names:
            return
        self._checking.update(names)
        self._update_results()

        def work() -> dict[str, Any]:
            report: dict[str, Any] = {}
            for name in names:
                engine = self.registry[name]
                try:
                    report[name] = engine(self.host.config).preflight()
                except Exception as exc:
                    report[name] = {"ready": False, "details": {"error": str(exc) or type(exc).__name__}}
                report[name]["purpose"] = engine.summary
            return report

        self.host.submit(work, on_result=self._finish_checks, on_error=lambda error: self._finish_checks({
            name: {"purpose": self.registry[name].summary, "details": {"error": str(error)}}
            for name in names
        }))

    def _finish_checks(self, report: dict) -> None:
        self.report.update(report)
        self._checking.clear()
        self._update_results()

    def _update_results(self) -> None:
        states = [self._state(name) for name in self.report]
        total = len(self.report)
        ready = states.count("ready")
        for index, text in enumerate((f"All ({total})", f"Ready ({ready})",
                                      f"Configuration required ({states.count('missing')})")):
            self.filters.button(index).setText(text)
        self.refresh_button.setEnabled(not self._checking)
        self._filter()

    def _filter(self) -> None:
        query = self.search.text().strip().casefold()
        status = self.filters.checkedId()
        visible = {}
        self.engines.blockSignals(True)
        self.engines.clear()
        for name in dict.fromkeys((*_ENGINES, *sorted(self.report))):
            if name not in self.report:
                continue
            info = self.report[name]
            state = self._state(name)
            title, subtitle, glyph = _engine_labels(name)
            if (status == 1 and state != "ready") or (status == 2 and state != "missing"):
                continue
            if query and query not in f"{name} {title} {subtitle} {info.get('purpose', '')}".casefold():
                continue
            item = QListWidgetItem()
            item.setData(Qt.ItemDataRole.UserRole, name)
            item.setData(Qt.ItemDataRole.AccessibleTextRole, f"{title}, {_STATUS[state]}")
            item.setSizeHint(QSize(0, 54))
            self.engines.addItem(item)
            self.engines.setItemWidget(item, self._engine_row(title, subtitle, glyph, state))
            visible[name] = item
        selected = visible.get(self._preferred_engine) or visible.get(self.selected_engine) or self.engines.item(0)
        self.engines.setCurrentItem(selected)
        self.engines.blockSignals(False)
        self._select(selected)

    def _state(self, name: str) -> str:
        if name in self._checking:
            return "pending"
        info = self.report[name]
        if info.get("details", {}).get("error") or "ready" not in info:
            return "error"
        return "ready" if info["ready"] else "missing"

    def _engine_row(self, title: str, subtitle: str, glyph: str, state: str) -> QWidget:
        widget = QWidget()
        widget.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        row = QHBoxLayout(widget)
        row.setContentsMargins(9, 4, 8, 4)
        row.addWidget(self._engine_icon(glyph, 31, 18))
        text = QVBoxLayout()
        text.setSpacing(2)
        text.addStretch()
        name = QLabel(title)
        name.setObjectName("engineRowTitle")
        text.addWidget(name)
        description = QLabel(subtitle)
        description.setObjectName("engineMuted")
        text.addWidget(description)
        text.addStretch()
        row.addLayout(text, 1)
        row.addWidget(_badge(_STATUS[state], state),
                      alignment=Qt.AlignmentFlag.AlignVCenter)
        arrow = QLabel()
        arrow.setPixmap(line_icon("chevron", "#8799b0").pixmap(14, 14))
        row.addWidget(arrow)
        return widget

    @staticmethod
    def _engine_icon(glyph: str, size: int, icon_size: int) -> QLabel:
        icon = QLabel()
        icon.setObjectName("engineTile")
        icon.setFixedSize(size, size)
        icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        icon.setPixmap(line_icon(glyph, "#4389eb").pixmap(icon_size, icon_size))
        return icon

    def _choose_engine(self, item: QListWidgetItem | None, *_previous) -> None:
        if item is not None:
            self._preferred_engine = item.data(Qt.ItemDataRole.UserRole)
        self._select(item)

    def _select(self, item: QListWidgetItem | None) -> None:
        while self.detail.count():
            child = self.detail.takeAt(0).widget()
            if child is not None:
                child.hide()
                child.deleteLater()
        self.recheck.setEnabled(item is not None and not self._checking)
        self.configure.setVisible(False)
        self.instructions.setVisible(False)
        if item is None:
            self.detail.addWidget(QLabel("No matching engines."))
            self.detail.addStretch()
            return
        name = item.data(Qt.ItemDataRole.UserRole)
        self.selected_engine = name
        info = self.report[name]
        state = self._state(name)
        details = info.get("details", {})
        title, subtitle, glyph = _engine_labels(name)
        heading = QWidget()
        row = QHBoxLayout(heading)
        row.setContentsMargins(0, 0, 0, 0)
        row.addWidget(self._engine_icon(glyph, 44, 24))
        stack = QVBoxLayout()
        label = QLabel(title)
        label.setObjectName("engineDetailTitle")
        label.setWordWrap(True)
        stack.addWidget(label)
        stack.addWidget(_badge(_STATUS[state], state), alignment=Qt.AlignmentFlag.AlignLeft)
        row.addLayout(stack, 1)
        self.detail.addWidget(heading)
        self._detail_text("", subtitle or title)
        self._detail_text("Capabilities", info.get("purpose") or "No capability description is registered.")
        if state == "pending":
            self._detail_text("Prerequisites", "Waiting for the current check to complete.")
        elif state == "error":
            self._detail_text("Preflight error", str(details.get("error") or "No readiness result was returned."))
        else:
            self._checks(name, details)
            if state == "missing" and name in ENGINE_LABELS:
                self._detail_text("Setup", "Review the engine settings and any missing prerequisites, then run Verify.")
        self.detail.addStretch()
        self.configure.setVisible(name in ENGINE_LABELS)
        self.configure.setEnabled(not self._checking)
        self.instructions.setVisible(
            name in _SETUP and (state == "missing" or (name == "appdata" and details.get("adb") is None))
        )

    def _detail_text(self, heading: str, text: str) -> None:
        if heading:
            label = QLabel(heading)
            label.setObjectName("engineSection")
            self.detail.addWidget(label)
        content = QLabel(text)
        content.setTextFormat(Qt.TextFormat.PlainText)
        content.setWordWrap(True)
        self.detail.addWidget(content)

    def _checks(self, name: str, details: dict) -> None:
        checks = [(label, details[key]) for key, label in _CHECKS.get(name, {}).items() if key in details]
        checks.extend((str(dependency), False) for dependency in details.get("missing_python_dependencies", ())
                      if dependency != "mobsf")
        if not checks:
            self._detail_text("Prerequisites", "This engine does not report individual prerequisite checks.")
            return
        heading = QLabel("Prerequisites")
        heading.setObjectName("engineSection")
        self.detail.addWidget(heading)
        for label, value in checks:
            panel = QFrame()
            panel.setObjectName("engineCheck")
            row = QHBoxLayout(panel)
            row.setContentsMargins(9, 6, 9, 6)
            column = QVBoxLayout()
            check = QLabel(label)
            check.setObjectName("engineRowTitle")
            column.addWidget(check)
            if isinstance(value, str):
                detected = QLabel(value)
                detected.setTextFormat(Qt.TextFormat.PlainText)
                detected.setObjectName("engineMuted")
                detected.setWordWrap(True)
                column.addWidget(detected)
            row.addLayout(column, 1)
            row.addWidget(_badge("Detected" if value else "Not detected", "ready" if value else "missing"),
                          alignment=Qt.AlignmentFlag.AlignVCenter)
            self.detail.addWidget(panel)

    def _configure_selected(self) -> None:
        name = self.selected_engine
        if name in ENGINE_LABELS:
            self.host.open_engine_settings(name)

    def _show_instructions(self) -> None:
        name = self.selected_engine
        if name in _SETUP:
            QMessageBox.information(self.content, f"{_engine_labels(name)[0]} setup", _SETUP[name])
