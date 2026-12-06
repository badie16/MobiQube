"""Read-only status panels for session tools."""
from __future__ import annotations

import json

from PyQt6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)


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
