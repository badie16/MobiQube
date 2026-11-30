"""Findings view: project results, manual entry, and report generation.

Shows the findings of the **current project** (static analysis, source scan,
manual entries and imports) in one table, lets the user add their own via a
"+" dialog or delete existing ones, and generates a report in PDF / HTML /
XLSX / CSV / JSON / Markdown inside the project folder.
"""
from __future__ import annotations

import uuid
from collections import Counter
from pathlib import Path
from typing import Any

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ..projects import Finding, Project, finding_fingerprint
from . import theme
from .sast_view import _sev_brush, _Table
from .table_tools import SearchBar

_SEVERITIES = ["high", "warning", "info", "secure", "hotspot", "note"]


class _AddDialog(QDialog):
    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Add finding")
        self.setMinimumWidth(460)
        form = QFormLayout(self)
        self.title = QLineEdit()
        self.severity = QComboBox()
        self.severity.addItems(_SEVERITIES)
        self.target = QLineEdit()
        self.description = QPlainTextEdit()
        self.description.setFixedHeight(120)
        form.addRow("Title:", self.title)
        form.addRow("Severity:", self.severity)
        form.addRow("Target:", self.target)
        form.addRow("Description:", self.description)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        form.addRow(buttons)

    def value(self) -> dict[str, Any]:
        return {
            "title": self.title.text().strip(),
            "severity": self.severity.currentText(),
            "target": self.target.text().strip(),
            "description": self.description.toPlainText().strip(),
        }


class FindingsView(QWidget):
    sourcesChanged = pyqtSignal()

    def __init__(self, host) -> None:
        super().__init__()
        self.host = host
        self._sorted_once = False
        self.source_counts: Counter[str] = Counter()
        self.source_filter: str | None = None
        self._build()

    def _build(self) -> None:
        lay = QVBoxLayout(self)
        lay.setContentsMargins(8, 8, 8, 8)

        bar = QHBoxLayout()
        add = QPushButton("+  Add finding")
        add.setObjectName("primary")
        delete = QPushButton("Delete selected")
        refresh = QPushButton("Refresh")
        importb = QPushButton("Import from last scan")
        bar.addWidget(add)
        bar.addWidget(delete)
        bar.addWidget(importb)
        bar.addWidget(refresh)
        bar.addStretch(1)
        bar.addWidget(QLabel("Report:"))
        self.fmt = QComboBox()
        self.fmt.addItems(["pdf", "html", "xlsx", "csv", "json", "md"])
        bar.addWidget(self.fmt)
        gen = QPushButton("Generate report")
        gen.setObjectName("primary")
        bar.addWidget(gen)
        lay.addLayout(bar)

        self.table = _Table(["Severity", "Source", "Title", "Target", "Created"])
        self.table.horizontalHeader().sortIndicatorChanged.connect(self._refresh_after_sort)
        self.search = SearchBar(self.table, self.host.status, "Filter findings…")
        lay.addWidget(self.search)
        lay.addWidget(self.table, 1)

        add.clicked.connect(self._add)
        delete.clicked.connect(self._delete)
        refresh.clicked.connect(self.refresh)
        importb.clicked.connect(self._import)
        gen.clicked.connect(self._generate)
        self.refresh()

    def refresh(self) -> None:
        """Load the findings of the current project (empty when none is open)."""
        project = getattr(self.host, "current_project", None)
        if project is None:
            self._fill([])
            return
        self._fill(self._project_rows(project))

    def _project_rows(self, project: Project) -> list[dict[str, Any]]:
        store = getattr(self.host, "project_store", None)
        if store is None:
            return []
        try:
            findings = store.list_findings(project.id)
        except Exception as exc:  # pragma: no cover - defensive, files may vanish
            self.host.status(f"Findings error: {exc}", 8000)
            return []
        labels = {target.id: target.label for target in project.targets}
        rows: list[dict[str, Any]] = []
        for finding in findings:
            created = finding.created_at.replace("T", " ")[:19] if finding.created_at else ""
            rows.append({
                "id": finding.id,
                "severity": finding.severity,
                "source": finding.source or "project",
                "title": finding.title,
                "target": finding.path or labels.get(finding.target_id, ""),
                "created": created,
            })
        return rows

    def _current_project(self) -> Project | None:
        project = getattr(self.host, "current_project", None)
        if project is None:
            self.host.status("Open or create a project first.", 6000)
        return project

    def _fill(self, findings: list[dict]) -> None:
        self.table.setSortingEnabled(False)
        self.table.setRowCount(0)
        for f in findings:
            r = self.table.rowCount()
            self.table.insertRow(r)
            cells = [f.get("severity", ""), f.get("source", ""), f.get("title", ""),
                     f.get("target", ""), f.get("created", "")]
            for c, val in enumerate(cells):
                item = theme.SeverityItem(str(val)) if c == 0 else QTableWidgetItem(str(val))
                if c == 0:
                    item.setData(Qt.ItemDataRole.UserRole, f.get("id"))
                    brush = _sev_brush(val)
                    if brush:
                        item.setForeground(brush)
                self.table.setItem(r, c, item)
        if not self._sorted_once:
            # Default view: most severe first. Later header clicks are kept.
            self.table.horizontalHeader().setSortIndicator(0, Qt.SortOrder.AscendingOrder)
            self._sorted_once = True
        self.table.setSortingEnabled(True)
        self.table.resizeColumnsToContents()
        if hasattr(self, "search"):
            self.search.refresh()
        self.source_counts = Counter(str(f["source"]) for f in findings if f.get("source"))
        self.sourcesChanged.emit()

    def _refresh_after_sort(self) -> None:
        if hasattr(self, "search") and self.table.isSortingEnabled():
            self.search.refresh()

    def set_source_filter(self, source: str | None) -> None:
        self.source_filter = source
        self.search.set_row_filter(None if source is None else lambda row: self.table.item(row, 1).text() == source)

    def _add(self) -> None:
        project = self._current_project()
        if project is None:
            return
        dlg = _AddDialog(self)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        v = dlg.value()
        if not v["title"]:
            return
        target_id = project.targets[0].id if project.targets else project.id
        finding = Finding(
            id=finding_fingerprint(
                target_id, "MANUAL", v["target"], None, uuid.uuid4().hex
            ),
            scan_id="",
            target_id=target_id if project.targets else "",
            rule_id="MANUAL",
            title=v["title"],
            severity=v["severity"],
            source="manual",
            path=v["target"],
            message=v["description"],
        )
        try:
            self.host.project_store.add_findings(project.id, [finding])
            self.host.project_store.add_activity(
                project.id, "Finding added", details=v["title"]
            )
        except Exception as exc:
            self.host.status(f"Add failed: {exc}", 8000)
            return
        self.refresh()

    def _delete(self) -> None:
        items = self.table.selectedItems()
        if not items:
            return
        project = self._current_project()
        if project is None:
            return
        fid = self.table.item(items[0].row(), 0).data(Qt.ItemDataRole.UserRole)
        if not fid:
            return
        try:
            deleted = self.host.project_store.delete_finding(project.id, fid)
        except Exception as exc:
            self.host.status(f"Delete failed: {exc}", 8000)
            return
        if deleted:
            self.host.project_store.add_activity(project.id, "Finding deleted")
            self.refresh()

    def _import(self) -> None:
        if self._current_project() is None:
            return
        h = getattr(self.host.sast_view, "_hash", None)
        if not h:
            self.host.status("Run a static analysis first to import its findings.", 6000)
            return
        self.host.status("Importing findings from the last scan…", 6000)
        self.host.import_scan_findings(h)

    def _generate(self) -> None:
        project = self._current_project()
        if project is None:
            return
        store = self.host.project_store
        try:
            findings = store.list_findings(project.id)
        except Exception as exc:
            self.host.status(f"Report failed: {exc}", 8000)
            return
        if not findings:
            self.host.status("No findings to report in this project.", 6000)
            return
        fmt = self.fmt.currentText()
        labels = {target.id: target.label for target in project.targets}
        payload = [
            {
                "severity": finding.severity,
                "title": finding.title,
                "description": finding.message,
                "source": finding.source or "project",
                "target": finding.path or labels.get(finding.target_id, ""),
                "created": finding.created_at,
            }
            for finding in findings
        ]
        reports_dir = store.project_dir(project.id) / "reports"
        reports_dir.mkdir(parents=True, exist_ok=True)
        out = reports_dir / f"report-{len(project.reports) + 1:03d}.{fmt}"
        meta = {"project": project.name, "project_id": project.id}
        self.host.status(f"Generating {fmt.upper()} report …")

        def work() -> Path:
            from .. import reporting

            return reporting.generate(payload, fmt, out, meta=meta)

        def done(path: Path) -> None:
            relative = f"reports/{Path(path).name}"
            store.add_report(project.id, format=fmt, path=relative)
            store.add_activity(project.id, "Report generated", details=relative)
            self.host.status(f"Report saved: {path}", 12000)

        self.host.submit(work, on_result=done,
                         on_error=lambda e: self.host.status(f"Report failed: {e}", 8000))
