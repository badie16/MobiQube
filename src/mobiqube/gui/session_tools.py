"""Docked workspace tools and read-only engine status panels."""
from __future__ import annotations

import json

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QStackedWidget,
    QTabBar,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from .form_scroll import FormScrollArea
from .icon import line_icon


class SessionTools(QWidget):
    expandedChanged = pyqtSignal(bool)

    def __init__(self, tools: list[tuple[str, str, QWidget]]) -> None:
        super().__init__()
        self.setObjectName("sessionTools")
        self._indices = {label: index for index, (label, _, _) in enumerate(tools)}
        self.expanded = False
        self._expanded_maximum = self.maximumHeight()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        header = QWidget()
        header.setObjectName("sessionToolBar")
        row = QHBoxLayout(header)
        row.setContentsMargins(0, 0, 5, 0)
        row.setSpacing(0)
        self.tabs = QTabBar()
        self.tabs.setDocumentMode(True)
        self.tabs.setExpanding(False)
        self.tabs.setElideMode(Qt.TextElideMode.ElideRight)
        self.tabs.setAccessibleName("Session tools")
        row.addWidget(self.tabs, 1)
        self.collapse = QToolButton()
        self.collapse.setObjectName("railButton")
        self.collapse.setIcon(line_icon("minimize", "#8eabcf"))
        self.collapse.setToolTip("Hide session panel")
        self.collapse.setAccessibleName("Hide session panel")
        self.collapse.clicked.connect(self.hide_panel)
        row.addWidget(self.collapse)
        layout.addWidget(header)

        self.pages = QStackedWidget()
        for title, icon, pane in tools:
            self.tabs.addTab(line_icon(icon, "#8eabcf"), title)
            scroll = FormScrollArea()
            scroll.setFrameShape(QFrame.Shape.NoFrame)
            scroll.setWidget(pane)
            scroll.protect_editors(pane)
            self.pages.addWidget(scroll)
        layout.addWidget(self.pages, 1)
        self.tabs.currentChanged.connect(self._activate)
        self.tabs.tabBarClicked.connect(self._activate)
        self._header = header
        self.hide_panel()

    def open_tool(self, label: str) -> None:
        index = self._indices[label]
        self.tabs.setCurrentIndex(index)
        self._activate(index)

    def _activate(self, index: int) -> None:
        if index < 0:
            return
        self.pages.setCurrentIndex(index)
        if not self.expanded:
            self.expanded = True
            self.setMaximumHeight(self._expanded_maximum)
            self.pages.show()
            self.collapse.show()
            self.expandedChanged.emit(True)

    def hide_panel(self) -> None:
        was_expanded = self.expanded
        self.expanded = False
        self.pages.hide()
        self.collapse.hide()
        self.setMaximumHeight(self._header.sizeHint().height())
        if was_expanded:
            self.expandedChanged.emit(False)


class EngineStatusPane(QWidget):
    """Query the existing read-only preflight for an engine without a desktop view."""

    def __init__(self, host, engine: str, title: str) -> None:
        super().__init__()
        self.host = host
        self.engine = engine
        self._loaded = False
        layout = QVBoxLayout(self)
        row = QHBoxLayout()
        row.addWidget(QLabel(title))
        row.addStretch()
        self.refresh_button = QPushButton("Refresh")
        self.refresh_button.clicked.connect(self.refresh)
        row.addWidget(self.refresh_button)
        layout.addLayout(row)
        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        layout.addWidget(self.output, 1)

    def showEvent(self, event) -> None:  # noqa: N802 - Qt override
        super().showEvent(event)
        if not self._loaded:
            self.refresh()

    def refresh(self) -> None:
        self._loaded = True
        self.refresh_button.setEnabled(False)
        self.output.setPlainText("Checking readiness…")
        self.host.submit(
            lambda: self.host.engine(self.engine).preflight(),
            on_result=lambda result: self._finish(json.dumps(result, indent=2, default=str)),
            on_error=self._finish,
            quiet=True,
        )

    def _finish(self, message: str) -> None:
        self.refresh_button.setEnabled(True)
        self.output.setPlainText(message)
