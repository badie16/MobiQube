"""Desktop view for local source scans."""
from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING

from PyQt6.QtWidgets import (
    QAbstractItemView,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

if TYPE_CHECKING:
    from .main import MainWindow


class ProjectView(QWidget):
    def __init__(self, window: MainWindow) -> None:
        super().__init__(window)
        self.window = window
        self.report: dict | None = None
        self.path = QLineEdit(placeholderText="Android project directory")
        self.path.setAccessibleName("Android project directory")
        self.browse = QPushButton("Browse…")
        self.scan = QPushButton("Scan")
        self.export = QPushButton("Save JSON…")
        self.export.setEnabled(False)
        self.summary = QLabel("Choose an Android or React Native project directory.")
        self.summary.setWordWrap(True)
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["Rule", "Status", "File", "Line", "Remediation"])
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)

        controls = QHBoxLayout()
        for widget in (self.path, self.browse, self.scan, self.export):
            controls.addWidget(widget)
        layout = QVBoxLayout(self)
        layout.addLayout(controls)
        layout.addWidget(self.summary)
        layout.addWidget(self.table)

        self.browse.clicked.connect(self._browse)
        self.scan.clicked.connect(self._scan)
        self.path.returnPressed.connect(self.scan.click)
        self.export.clicked.connect(self._export)

    def _browse(self) -> None:
        directory = QFileDialog.getExistingDirectory(self, "Choose project", self.path.text())
        if directory:
            self.path.setText(directory)

    def _scan(self) -> None:
        path = self.path.text().strip()
        if not path:
            self.summary.setText("Choose a project directory first.")
            return
        self.report = None
        self.table.setRowCount(0)
        self.export.setEnabled(False)
        self.scan.setEnabled(False)
        self.summary.setText("Scanning source files…")
        self.window.submit(
            self.window.engine("project").scan, path,
            on_result=self._show_report, on_error=self._show_error,
            label="Source Scan", params={"path": path},
        )

    def _show_report(self, report: dict) -> None:
        self.report = report
        summary = report["summary"]
        self.summary.setText(
            f"{summary['files_checked']} files checked, "
            f"{summary['files_skipped']} skipped, {summary['findings']} findings."
        )
        findings = report["findings"]
        self.table.setRowCount(len(findings))
        for row, finding in enumerate(findings):
            for column, key in enumerate(("rule_id", "status", "path", "line", "remediation")):
                self.table.setItem(row, column, QTableWidgetItem(str(finding[key])))
        self.scan.setEnabled(True)
        self.export.setEnabled(True)

    def _show_error(self, error: str) -> None:
        self.summary.setText(error)
        self.scan.setEnabled(True)

    def _export(self) -> None:
        if self.report is None:
            return
        filename, _ = QFileDialog.getSaveFileName(self, "Save report", "scan.json", "JSON (*.json)")
        if filename:
            try:
                Path(filename).write_text(json.dumps(self.report, indent=2) + "\n", encoding="utf-8")
            except OSError as exc:
                self.window.status(f"Could not save report: {exc}", 5000)
            else:
                self.window.status("Source scan report saved.", 5000)
