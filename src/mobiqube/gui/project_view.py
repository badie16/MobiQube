"""Desktop view for local source scans."""
from __future__ import annotations

import json
from html import escape
from pathlib import Path
from typing import TYPE_CHECKING

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from .result_target import target_path, update_result_notice
from .theme import StatusBadge

if TYPE_CHECKING:
    from .main import MainWindow


class ProjectView(QWidget):
    resultsChanged = pyqtSignal()
    artifactSaved = pyqtSignal(str, str)

    def __init__(self, window: MainWindow) -> None:
        super().__init__(window)
        self.window = window
        self.report: dict | None = None
        self.result_target = ""
        self.path = QLineEdit(placeholderText="Android project directory")
        self.path.setAccessibleName("Android project directory")
        self.browse = QPushButton("Browse…")
        self.scan = QPushButton("Scan")
        self.scan.setObjectName("primary")
        self.export = QPushButton("Save JSON…")
        self.export.setEnabled(False)
        self.summary = QLabel("Choose an Android or React Native project directory.")
        self.summary.setWordWrap(True)
        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels(["Rule", "Status", "File"])
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().hide()
        self.table.setItemDelegateForColumn(1, StatusBadge(self.table, {
            "Potential Finding": ("#ffa35a", "#994009"),
            "Needs Review": ("#e8b84a", "#775300"),
        }))
        header = self.table.horizontalHeader()
        header.moveSection(1, 0)
        header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)

        self.details = QTextBrowser()
        self.details.setObjectName("findingDetails")
        self.details.setOpenExternalLinks(True)
        self.details.setPlainText("Select a finding to view its evidence and remediation.")
        self.search = QLineEdit(placeholderText="Filter by rule or file")
        self.search.setAccessibleName("Filter findings by rule or file")
        self.status_filter = QComboBox()
        self.status_filter.setAccessibleName("Finding status")
        self.status_filter.addItem("All statuses", "")
        self.status_filter.addItem("Potential", "potential")
        self.status_filter.addItem("Needs review", "review")
        filters = QHBoxLayout()
        filters.addWidget(self.search, 1)
        filters.addWidget(self.status_filter)
        split = QSplitter(Qt.Orientation.Horizontal)
        split.addWidget(self.table)
        split.addWidget(self.details)
        split.setStretchFactor(0, 3)
        split.setStretchFactor(1, 2)
        self.coverage = self._report_table(["Rule", "State", "Checked", "Skipped"])
        self.skipped = self._report_table(["File", "Rule", "Reason"])
        self.checks = QTabWidget()
        self.checks.addTab(self.coverage, "Rule Coverage")
        self.checks.addTab(self.skipped, "Skipped Files")
        report_area = QSplitter(Qt.Orientation.Vertical)
        report_area.addWidget(split)
        report_area.addWidget(self.checks)
        report_area.setStretchFactor(0, 3)
        report_area.setStretchFactor(1, 1)
        report_area.setSizes([380, 140])

        controls = QHBoxLayout()
        for widget in (self.path, self.browse, self.scan, self.export):
            controls.addWidget(widget)
        layout = QVBoxLayout(self)
        layout.addLayout(controls)
        layout.addWidget(self.summary)
        self.result_notice = QLabel()
        self.result_notice.setTextFormat(Qt.TextFormat.PlainText)
        self.result_notice.setWordWrap(True)
        self.result_notice.hide()
        layout.addWidget(self.result_notice)
        layout.addLayout(filters)
        layout.addWidget(report_area, 1)

        self.browse.clicked.connect(self._browse)
        self.scan.clicked.connect(self._scan)
        self.path.returnPressed.connect(self.scan.click)
        self.export.clicked.connect(self._export)
        self.search.textChanged.connect(self._filter)
        self.status_filter.currentIndexChanged.connect(self._filter)
        self.table.currentCellChanged.connect(self._show_finding)
        self.path.textChanged.connect(self._update_result_notice)

    def _update_result_notice(self) -> None:
        update_result_notice(self.result_notice, self.result_target, self.path.text(), self.report is not None)

    def show_result_section(self, section: str) -> None:
        if section == "Findings":
            self.table.setFocus()
        else:
            table = self.coverage if section == "Rule Coverage" else self.skipped
            self.checks.setCurrentWidget(table)
            table.setFocus()

    @staticmethod
    def _report_table(headers: list[str]) -> QTableWidget:
        table = QTableWidget(0, len(headers))
        table.setHorizontalHeaderLabels(headers)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.setAlternatingRowColors(True)
        table.verticalHeader().hide()
        header = table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        return table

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
        self.result_target = ""
        self._update_result_notice()
        self.resultsChanged.emit()
        self.table.setRowCount(0)
        self.coverage.setRowCount(0)
        self.skipped.setRowCount(0)
        self.details.setPlainText("Select a finding to view its evidence and remediation.")
        self.export.setEnabled(False)
        self.scan.setEnabled(False)
        self.summary.setText("Scanning source files…")
        submitted_target = target_path(path)
        self.window.submit(
            self.window.engine("project").scan, path,
            on_result=lambda report: self._show_report(report, submitted_target),
            on_error=self._show_error,
            label="Source Scan", params={"path": path},
        )

    def _show_report(self, report: dict, submitted_target: str = "") -> None:
        self.report = report
        self.result_target = target_path(report.get("project", {}).get("path", "")) or submitted_target
        self._update_result_notice()
        summary = report["summary"]
        self.summary.setText(
            f"{summary['files_checked']} files checked, "
            f"{summary['files_skipped']} skipped, {summary['findings']} findings."
        )
        findings = report["findings"]
        status_labels = {
            "executed": "Executed", "partial": "Partial",
            "skipped": "Skipped", "not_applicable": "Not applicable",
        }
        for table, values in (
            (self.coverage, [(rule["rule_id"], status_labels.get(rule["status"], rule["status"]),
                              rule["files_checked"], rule["files_skipped"])
                             for rule in report["rules"]]),
            (self.skipped, [(file["path"], file["rule_id"], file["reason"])
                            for file in report["skipped_files"]]),
        ):
            table.setRowCount(len(values))
            for row, value in enumerate(values):
                for column, field in enumerate(value):
                    table.setItem(row, column, QTableWidgetItem(str(field)))
        self.table.setRowCount(len(findings))
        for row, finding in enumerate(findings):
            values = (
                finding["rule_id"],
                {"potential": "Potential Finding", "review": "Needs Review"}.get(
                    finding["status"], finding["status"],
                ),
                f"{finding['path']}:{finding['line']}",
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                item.setToolTip(value)
                self.table.setItem(row, column, item)
        self._filter()
        self.scan.setEnabled(True)
        self.export.setEnabled(True)
        self.resultsChanged.emit()
        if hasattr(self.window, "record_source_scan"):
            self.window.record_source_scan(report, submitted_target)

    def _filter(self) -> None:
        if self.report is None:
            return
        query = self.search.text().strip().casefold()
        status = self.status_filter.currentData()
        first_visible = -1
        for row, finding in enumerate(self.report["findings"]):
            matches = query in f"{finding['rule_id']} {finding['path']}".casefold()
            visible = matches and (not status or status == finding["status"])
            self.table.setRowHidden(row, not visible)
            if visible and first_visible == -1:
                first_visible = row
        if first_visible >= 0:
            current = self.table.currentRow()
            if current < 0 or self.table.isRowHidden(current):
                self.table.setCurrentCell(first_visible, 0)
            self._show_finding(self.table.currentRow())
        else:
            self.table.clearSelection()
            message = "No findings match the filters." if self.report["findings"] else "No findings."
            self.details.setPlainText(message)

    def _show_finding(self, row: int, *_previous: int) -> None:
        if self.report is None or not 0 <= row < len(self.report["findings"]):
            return
        finding = self.report["findings"][row]
        reference = next((
            rule["owasp"] for rule in self.report["rules"]
            if rule["rule_id"] == finding["rule_id"]
        ), {})
        links = []
        for name in ("masvs", "mastg", "maswe"):
            url = reference.get(f"{name}_url", "")
            if url.startswith("https://mas.owasp.org/"):
                links.append(f'<a href="{escape(url)}">{escape(reference[name])}</a>')
        self.details.setHtml(
            f"<h3>{escape(finding['rule_id'])}</h3>"
            f"<p><b>Evidence</b><br>{escape(finding['path'])}:{finding['line']}</p>"
            f"<p>{escape(finding['message'])}</p>"
            f"<p><b>Remediation</b><br>{escape(finding['remediation'])}</p>"
            f"<p>{escape(reference.get('scope', ''))}</p>"
            f"<p>{' · '.join(links)}</p>"
        )

    def _show_error(self, error: str) -> None:
        self.summary.setText(error)
        self.scan.setEnabled(True)

    def _export(self) -> None:
        if self.report is None:
            return
        report, result_target = self.report, self.result_target
        filename, _ = QFileDialog.getSaveFileName(self, "Save report", "scan.json", "JSON (*.json)")
        if filename:
            try:
                Path(filename).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            except OSError as exc:
                self.window.status(f"Could not save report: {exc}", 5000)
            else:
                self.window.status("Source scan report saved.", 5000)
                self.artifactSaved.emit(result_target, filename)
