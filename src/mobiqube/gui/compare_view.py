"""Compare source scan reports in the desktop workspace."""
from __future__ import annotations

from typing import TYPE_CHECKING

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from .theme import StatusBadge

if TYPE_CHECKING:
    from .main import MainWindow

_STATUSES = {
    "new": "New",
    "persisting": "Persisting",
    "not_detected": "Not detected",
    "not_tested": "Not tested",
}


class CompareView(QWidget):
    def __init__(self, window: MainWindow) -> None:
        super().__init__(window)
        self.window = window
        layout = QVBoxLayout(self)
        controls = QHBoxLayout()
        self.before = self._report_picker(controls, "Baseline")
        self.after = self._report_picker(controls, "Retest")
        self.run = QPushButton("Compare")
        self.run.setObjectName("primary")
        self.run.clicked.connect(self._compare)
        controls.addWidget(self.run)
        self.summary = QLabel("Choose two source scan reports to compare.")
        self.summary.setWordWrap(True)
        layout.addLayout(controls)
        layout.addWidget(self.summary)

        self.comparisons: list[dict] = []
        self.counts = {}
        metrics = QHBoxLayout()
        for key, label in _STATUSES.items():
            card = QFrame()
            card.setObjectName("comparisonMetric")
            card_layout = QVBoxLayout(card)
            heading = QLabel(label)
            heading.setObjectName("comparisonLabel")
            value = QLabel("—")
            value.setObjectName("comparisonCount")
            card_layout.addWidget(heading)
            card_layout.addWidget(value)
            self.counts[key] = value
            metrics.addWidget(card, 1)
        layout.addLayout(metrics)

        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels(["Change", "Rule", "Location"])
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().hide()
        self.table.setItemDelegateForColumn(0, StatusBadge(self.table, {
            "New": ("#ffa35a", "#994009"),
            "Persisting": ("#e8b84a", "#775300"),
            "Not detected": ("#81b3ef", "#22559d"),
            "Not tested": ("#b9bec9", "#525966"),
        }))
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.details = QPlainTextEdit()
        self.details.setReadOnly(True)
        self.details.setPlaceholderText("Select a finding to see how it changed.")
        self.details.setObjectName("comparisonDetails")
        self.table.currentCellChanged.connect(self._show_finding)
        result = QSplitter(Qt.Orientation.Horizontal)
        result.addWidget(self.table)
        result.addWidget(self.details)
        result.setStretchFactor(0, 3)
        result.setStretchFactor(1, 2)
        layout.addWidget(result, 1)

    def _report_picker(self, layout: QHBoxLayout, name: str) -> QLineEdit:
        label = QLabel(name)
        field = QLineEdit()
        field.setAccessibleName(name)
        field.setPlaceholderText("JSON report")
        picker = QPushButton("…")
        picker.setAccessibleName(f"Open report · {name}")
        picker.clicked.connect(lambda: self._browse(field, name))
        layout.addWidget(label)
        layout.addWidget(field, 1)
        layout.addWidget(picker)
        return field

    def _browse(self, field: QLineEdit, title: str) -> None:
        path, _ = QFileDialog.getOpenFileName(self, title, field.text(), "JSON reports (*.json)")
        if path:
            field.setText(path)

    def _compare(self) -> None:
        before, after = self.before.text().strip(), self.after.text().strip()
        if not before or not after:
            self.summary.setText("Choose both reports first.")
            return
        self.table.setRowCount(0)
        self.comparisons = []
        self.details.clear()
        for count in self.counts.values():
            count.setText("—")
        self.run.setEnabled(False)
        self.summary.setText("Comparing reports…")
        self.window.submit(
            self.window.engine("project").compare, before, after,
            on_result=self._show_report, on_error=self._show_error, label="Compare Source Scans",
        )

    def _show_report(self, report: dict) -> None:
        summary = report["summary"]
        self.summary.setText("  ·  ".join(f"{label}: {summary[key]}" for key, label in _STATUSES.items()))
        for key, count in self.counts.items():
            count.setText(str(summary[key]))
        self.comparisons = report["findings"]
        self.table.setRowCount(len(self.comparisons))
        for row, comparison in enumerate(self.comparisons):
            finding = comparison["after"] or comparison["before"]
            values = (
                _STATUSES[comparison["status"]], finding["rule_id"],
                f"{finding['path']}:{finding.get('line', '?')}",
            )
            for column, value in enumerate(values):
                self.table.setItem(row, column, QTableWidgetItem(value))
        if self.comparisons:
            self.table.setCurrentCell(0, 0)
        self.run.setEnabled(True)

    def _show_finding(self, row: int, *_previous: int) -> None:
        if not 0 <= row < len(self.comparisons):
            self.details.clear()
            return
        comparison = self.comparisons[row]
        status = comparison["status"]
        finding = comparison["after"] or comparison["before"]
        explanation = {
            "new": "The finding appears in the retest report.",
            "persisting": "The finding appears in both reports.",
            "not_detected": "Separate evidence is needed to confirm the fix.",
            "not_tested": "Scan coverage is insufficient to compare this finding.",
        }[status]
        self.details.setPlainText("\n\n".join(filter(None, (
            f"{_STATUSES[status]} · {finding['rule_id']}",
            f"{finding['path']}:{finding.get('line', '?')}",
            explanation,
            str(finding.get("remediation") or ""),
        ))))

    def _show_error(self, error: str) -> None:
        self.summary.setText(error)
        self.run.setEnabled(True)
