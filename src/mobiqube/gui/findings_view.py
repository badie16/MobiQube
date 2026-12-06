"""Project-scoped findings registry."""
from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from PyQt6.QtCore import QPoint, QSize, Qt, pyqtSignal
from PyQt6.QtGui import QKeySequence, QShortcut, QWheelEvent
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QComboBox,
    QDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMenu,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTableWidgetItem,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from .. import reporting
from ..finding_records import (
    SOURCE_NAMES,
    STATUS_NAMES,
    aggregate_findings,
    display_date,
    read_report,
    saved_reports,
)
from ..projects import Finding, ScanRecord, Target
from .apk_widgets import MasterDetailView, ReportContextHeader, confirm_raw_export, readable
from .finding_dialogs import SEVERITIES, AddFindingDialog, GenerateReportDialog
from .icon import line_icon
from .sast_view import AnalysisTable, _sev_brush
from .theme import SeverityItem

_KEY = Qt.ItemDataRole.UserRole


class _FilterComboBox(QComboBox):
    def wheelEvent(self, event: QWheelEvent) -> None:  # noqa: N802 - Qt override
        event.ignore()


class _CreatedItem(QTableWidgetItem):
    def __lt__(self, other: QTableWidgetItem) -> bool:
        try:
            left, right = (datetime.fromisoformat(item.toolTip()) for item in (self, other))
            return (left if left.tzinfo else left.replace(tzinfo=UTC)) < (
                right if right.tzinfo else right.replace(tzinfo=UTC)
            )
        except ValueError:
            return self.toolTip() < other.toolTip()


class FindingsView(QWidget):
    sourcesChanged = pyqtSignal()

    def __init__(self, host) -> None:
        super().__init__()
        self.host = host
        self._project_id = ""
        self._directory = Path()
        self._findings: dict[str, Finding] = {}
        self._targets: dict[str, Target] = {}
        self._reports: dict[str, tuple[ScanRecord, Target, Path]] = {}
        self._rebuilding = True
        self.source_counts: Counter[str] = Counter()
        self.target_counts: Counter[str] = Counter()
        self._build()
        self.refresh()

    def _build(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 9, 12, 9)
        layout.setSpacing(8)
        self.breadcrumb = QLabel("Findings Registry")
        self.breadcrumb.setTextFormat(Qt.TextFormat.PlainText)
        header = ReportContextHeader(self.breadcrumb)
        header.title.setText("Findings Registry")
        self.add_button = QPushButton("Add finding")
        self.add_button.setIcon(line_icon("plus", "#8799b0"))
        self.add_button.clicked.connect(self._add)
        self.generate = QPushButton("Generate report", objectName="primary")
        self.generate.clicked.connect(self._generate)
        refresh = QToolButton(objectName="apkInspectorCopy")
        refresh.setIcon(line_icon("refresh", "#8799b0"))
        refresh.setIconSize(QSize(16, 16))
        refresh.setFixedSize(26, 26)
        refresh.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        refresh.setAccessibleName("Refresh findings")
        refresh.setToolTip("Refresh findings")
        refresh.clicked.connect(self.refresh)
        for widget in (self.add_button, self.generate, refresh):
            header.heading.addWidget(widget)
        layout.addWidget(header)
        layout.addWidget(QLabel(
            "Showing the latest successful scan results per target and manual findings.",
            wordWrap=True, objectName="apkOverviewMuted",
        ))
        self.metrics = QWidget(objectName="sourceScanMetrics")
        metrics_layout = QHBoxLayout(self.metrics)
        metrics_layout.setContentsMargins(0, 7, 0, 7)
        self.metric_labels = {}
        for severity, caption in [("", "Total findings"), *((key, key.title()) for key in SEVERITIES)]:
            cell = QWidget()
            metric = QVBoxLayout(cell)
            metric.setContentsMargins(0, 0, 0, 0)
            metric.setSpacing(2)
            label = QLabel(objectName="registryMetric")
            label.setProperty("severity", severity)
            metric.addWidget(label)
            metric.addWidget(QLabel(caption, objectName="apkFindingMetricLabel", wordWrap=True))
            metrics_layout.addWidget(cell, 1)
            self.metric_labels[severity] = label
        layout.addWidget(self.metrics)
        self.message = QLabel(wordWrap=True, objectName="apkOverviewMuted")
        self.message.setTextFormat(Qt.TextFormat.PlainText)
        self.message.hide()
        layout.addWidget(self.message)

        filters = QHBoxLayout()
        self.search = QLineEdit(placeholderText="Search findings…", clearButtonEnabled=True)
        self.search.setAccessibleName("Search findings")
        escape = QShortcut(QKeySequence("Esc"), self.search)
        escape.setContext(Qt.ShortcutContext.WidgetShortcut)
        escape.activated.connect(self.search.clear)
        self.severity_filter = _FilterComboBox()
        self.source_filter = _FilterComboBox()
        self.target_filter = _FilterComboBox()
        self.filters = (self.severity_filter, self.source_filter, self.target_filter)
        for combo, label in zip(self.filters, ("Severity", "Source", "Target"), strict=True):
            combo.setAccessibleName(f"Filter by {label.lower()}")
            combo.setMinimumContentsLength(12)
            combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.clear_filters = QPushButton("Clear filters")
        self.clear_filters.clicked.connect(self._clear_filters)
        self.result_count = QLabel(objectName="apkFilterCount")
        self.copy_selected = QToolButton(objectName="apkInspectorCopy")
        self.delete_selected = QToolButton(objectName="apkInspectorCopy")
        for button, icon, caption in (
            (self.copy_selected, "copy", "Copy selected findings"),
            (self.delete_selected, "trash", "Delete selected manual findings"),
        ):
            button.setIcon(line_icon(icon, "#8799b0"))
            button.setIconSize(QSize(16, 16))
            button.setFixedSize(26, 26)
            button.setAccessibleName(caption)
            button.setToolTip(caption)
            button.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
            button.hide()
        self.copy_selected.clicked.connect(self._copy_selected)
        self.delete_selected.clicked.connect(self._delete)
        filters.addWidget(self.search, 1)
        for field in (*self.filters, self.clear_filters, self.copy_selected, self.delete_selected, self.result_count):
            filters.addWidget(field)
        layout.addLayout(filters)

        self.empty = QLabel(wordWrap=True, objectName="apkOverviewMuted")
        layout.addWidget(self.empty)
        self.table = AnalysisTable(["☐", "Severity", "Source", "Title", "Target", "Created"], copy_menu=False)
        self.table.setShowGrid(False)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.table.verticalHeader().setDefaultSectionSize(23)
        column_header = self.table.horizontalHeader()
        column_header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        column_header.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        column_header.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        for column, width in ((0, 30), (1, 92), (2, 126), (4, 150), (5, 113)):
            self.table.setColumnWidth(column, width)
        column_header.setSortIndicator(1, Qt.SortOrder.AscendingOrder)
        column_header.sectionClicked.connect(lambda column: self._select_all() if column == 0 else None)
        self.table.model().layoutChanged.connect(self._filter_rows)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._context_menu)
        self.table.currentCellChanged.connect(self._show_details)
        self.table.cellClicked.connect(self._show_details)
        self.table.itemChanged.connect(lambda _item: self._update_checkbox_header())
        self.table.selectionModel().selectionChanged.connect(self._update_selection_actions)
        self.table.setSortingEnabled(True)
        self.inspector = MasterDetailView()
        self.inspector.raw_toggle.setText("Raw finding details")
        self.inspector.openSection.connect(lambda _section: self._open_original(self._current_finding()))
        self.inspector.hide()
        split = QSplitter(Qt.Orientation.Horizontal)
        split.setChildrenCollapsible(False)
        split.addWidget(self.table)
        split.addWidget(self.inspector)
        split.setStretchFactor(0, 3)
        split.setStretchFactor(1, 2)
        split.setSizes([680, 350])
        layout.addWidget(split, 1)
        self.search.textChanged.connect(self._filter_rows)
        for field in self.filters:
            field.currentIndexChanged.connect(self._category_changed)

    @property
    def findings_count(self) -> int:
        return len(self._findings)

    @property
    def filtered_target(self) -> str:
        return self.target_filter.currentData() or ""

    @property
    def filtered_source(self) -> str:
        return self.source_filter.currentData() or ""

    def targets_for_sidebar(self) -> list[Target]:
        return [target for target in self._targets.values() if self.target_counts[target.id]]

    def set_sidebar_filter(self, *, source: str = "", target: str = "") -> None:
        before = (self.filtered_source, self.filtered_target)
        for field, value in ((self.source_filter, source), (self.target_filter, target)):
            previous = field.blockSignals(True)
            field.setCurrentIndex(max(0, field.findData(value)))
            field.blockSignals(previous)
        if (self.filtered_source, self.filtered_target) != before:
            self._category_changed()
        else:
            self._filter_rows()

    def _category_changed(self) -> None:
        if not self._rebuilding:
            self._clear_selection()
        self._filter_rows()

    def hideEvent(self, event) -> None:  # noqa: N802 - Qt override
        self._clear_selection()
        super().hideEvent(event)

    def _clear_filters(self) -> None:
        self.search.clear()
        for field in self.filters:
            field.setCurrentIndex(0)

    def refresh(self) -> None:
        active = self.host.current_project
        project = self.host.project_store.get(active.id) if active else None
        project_id = project.id if project else ""
        changed = project_id != self._project_id
        checked = self._checked_ids() if not changed else set()
        self._project_id = project_id
        self._directory = self.host.project_store.project_dir(project_id).resolve() if project else Path()
        self._targets = {target.id: target for target in project.targets} if project else {}
        self._reports = saved_reports(project, self._directory) if project else {}
        self.breadcrumb.setText(f"{project.name} / Findings Registry" if project else "Findings Registry")
        self.add_button.setEnabled(bool(project))
        self._rebuilding = True
        if changed:
            self._clear_filters()
            self._notice("")
        try:
            stored = self.host.project_store.list_findings(project_id, include_superseded=True) if project else []
        except (OSError, ValueError) as error:
            self._notice(f"Could not load stored findings: {error}")
            stored = []
        findings = aggregate_findings(self._directory, self._reports, stored)
        self._findings = {finding.id: finding for finding in findings}
        visible = self._findings.values()
        self.source_counts = Counter(f.source for f in visible if f.source)
        self.target_counts = Counter(f.target_id for f in visible if f.target_id in self._targets)
        severities = Counter(f.severity for f in visible)
        self._set_options(self.severity_filter, "All severities", [(key.title(), key) for key in sorted(severities) if key])
        self._set_options(self.source_filter, "All sources", [(SOURCE_NAMES.get(key, key), key)
                                                             for key in sorted(self.source_counts)])
        self._set_options(self.target_filter, "All targets", [(target.label, target.id)
                                                              for target in self.targets_for_sidebar()])
        for index in range(1, self.target_filter.count()):
            target = self._targets[self.target_filter.itemData(index)]
            self.target_filter.setItemData(index, target.path, Qt.ItemDataRole.ToolTipRole)
        self._fill_table(checked)
        self._rebuilding = False
        self._filter_rows()

    @staticmethod
    def _set_options(combo: QComboBox, title: str, items: list[tuple[str, str]]) -> None:
        active = combo.currentData()
        combo.clear()
        combo.addItem(title, "")
        for label, value in items:
            combo.addItem(label, value)
        combo.setCurrentIndex(max(0, combo.findData(active)))

    def _update_metrics(self, counts: Counter[str]) -> None:
        for severity, label in self.metric_labels.items():
            count = counts[severity] if severity else sum(counts.values())
            label.setText(str(count))
            label.parentWidget().setVisible(bool(count) or severity in ("", "high", "warning", "info"))

    def _fill_table(self, checked: set[str]) -> None:
        blocked = self.table.blockSignals(True)
        self.table.setSortingEnabled(False)
        self.table.setRowCount(0)
        self.table.setRowCount(self.findings_count)
        for row, finding in enumerate(self._findings.values()):
            item = QTableWidgetItem()
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            item.setData(_KEY, finding.id)
            item.setCheckState(Qt.CheckState.Checked if finding.id in checked else Qt.CheckState.Unchecked)
            self.table.setItem(row, 0, item)
            severity = SeverityItem(finding.severity.title() or "—")
            brush = _sev_brush(finding.severity)
            if brush:
                severity.setForeground(brush)
            severity.setToolTip(" · ".join(filter(None, (finding.severity, self._status(finding)))))
            created = _CreatedItem(display_date(finding.created_at))
            created.setToolTip(finding.created_at)
            for column, cell in enumerate((severity, QTableWidgetItem(self._source(finding)),
                                           QTableWidgetItem(finding.title), QTableWidgetItem(self._target(finding)),
                                           created), 1):
                if not cell.toolTip():
                    cell.setToolTip(cell.text())
                self.table.setItem(row, column, cell)
        self.table.setSortingEnabled(True)
        self.table.blockSignals(blocked)
        self.inspector.hide()

    def _filter_rows(self) -> None:
        if self._rebuilding:
            return
        query = self.search.text().casefold().strip()
        severity = self.severity_filter.currentData()
        counts = Counter()
        for row in range(self.table.rowCount()):
            finding = self._finding_at(row)
            text = " ".join((finding.title, finding.message, self._source(finding), finding.source,
                             self._target(finding), finding.path, self._status(finding))).casefold()
            matches = query in text and (not severity or finding.severity == severity)
            matches = matches and (not self.filtered_source or finding.source == self.filtered_source)
            matches = matches and (not self.filtered_target or finding.target_id == self.filtered_target)
            self.table.setRowHidden(row, not matches)
            if matches:
                counts[finding.severity] += 1
        count = sum(counts.values())
        self._update_metrics(counts)
        self.table.setVisible(bool(count))
        self.empty.setVisible(not count)
        self.empty.setText("No findings match these filters." if self.findings_count
                           else "No findings recorded." if self._project_id else "Open a project to view its findings.")
        self.clear_filters.setVisible(bool(query or severity or self.filtered_source or self.filtered_target))
        self.result_count.setText(f"{count} result{'s' if count != 1 else ''}")
        if (self.table.currentRow() < 0 or self.table.isRowHidden(self.table.currentRow())):
            self.inspector.hide()
        self._update_checkbox_header()
        self.generate.setEnabled(bool(self.findings_count))
        self.sourcesChanged.emit()

    def _finding_at(self, row: int) -> Finding | None:
        item = self.table.item(row, 0)
        return self._findings.get(item.data(_KEY)) if item else None

    def _current_finding(self) -> Finding | None:
        row = self.table.currentRow()
        return self._finding_at(row) if row >= 0 and not self.table.isRowHidden(row) else None

    def _visible_rows(self) -> list[int]:
        return [row for row in range(self.table.rowCount()) if not self.table.isRowHidden(row)]

    def _checked_ids(self) -> set[str]:
        return {item.data(_KEY) for row in range(self.table.rowCount())
                if (item := self.table.item(row, 0)) and item.checkState() == Qt.CheckState.Checked}

    def _selected(self) -> list[Finding]:
        ids = self._checked_ids()
        rows = {index.row() for index in self.table.selectionModel().selectedRows()}
        return [finding for index in self._visible_rows() if (finding := self._finding_at(index))
                and (index in rows or finding.id in ids)]

    def _update_selection_actions(self) -> None:
        if self._rebuilding:
            return
        selected = self._selected()
        self.copy_selected.setVisible(bool(selected))
        self.delete_selected.setVisible(any(finding.source == "manual" for finding in selected))

    def _copy_selected(self) -> None:
        selected = self._selected()
        if selected:
            QApplication.clipboard().setText(readable([finding.to_dict() for finding in selected]))

    def _scopes(self) -> dict[str, list[Finding]]:
        return {
            "all": list(self._findings.values()),
            "filtered": [self._finding_at(row) for row in self._visible_rows()],
            "selected": self._selected(),
        }

    def _update_checkbox_header(self) -> None:
        rows = self._visible_rows()
        count = sum(self.table.item(row, 0).checkState() == Qt.CheckState.Checked for row in rows)
        header = self.table.horizontalHeaderItem(0)
        header.setText("☑" if count and count == len(rows) else "−" if count else "☐")
        header.setToolTip("Select or clear all filtered findings")
        self._update_selection_actions()

    def _clear_selection(self) -> None:
        blocked = self.table.blockSignals(True)
        self.table.selectionModel().clear()
        for row in range(self.table.rowCount()):
            item = self.table.item(row, 0)
            if item.checkState() == Qt.CheckState.Checked:
                item.setCheckState(Qt.CheckState.Unchecked)
        self.table.blockSignals(blocked)
        self.inspector.hide()
        self._update_checkbox_header()

    def _select_all(self) -> None:
        rows = self._visible_rows()
        clear = all(self.table.item(row, 0).checkState() == Qt.CheckState.Checked for row in rows)
        blocked = self.table.blockSignals(True)
        if clear:
            self.table.clearSelection()
        for row in rows:
            self.table.item(row, 0).setCheckState(Qt.CheckState.Unchecked if clear else Qt.CheckState.Checked)
        self.table.blockSignals(blocked)
        self._update_checkbox_header()

    @staticmethod
    def _source(finding: Finding) -> str:
        return SOURCE_NAMES.get(finding.source, finding.source)

    def _target(self, finding: Finding) -> str:
        target = self._targets.get(finding.target_id)
        return target.label if target else ""

    @staticmethod
    def _status(finding: Finding) -> str:
        return STATUS_NAMES.get(finding.validation_status, finding.validation_status)

    def _original(self, finding: Finding | None) -> tuple[ScanRecord, Target, Path] | None:
        if finding is None:
            return None
        record = self._reports.get(finding.scan_id)
        engine = {"source": "project", "sast": "sast"}.get(finding.source)
        if record and record[0].engine == engine and record[1].id == finding.target_id and record[2].is_file():
            return record
        return None

    def _show_details(self, row: int, *_unused) -> None:
        if self._rebuilding or row < 0 or self.table.isRowHidden(row):
            return
        finding = self._finding_at(row)
        if not finding:
            return
        evidence = {"Path": finding.path, "Line": finding.line}
        info = {"Source": self._source(finding), "Target": self._target(finding),
                "Created": display_date(finding.created_at, full=True), "Finding ID": finding.id,
                "Original scan": finding.scan_id}
        original = self._original(finding)
        self.inspector.show_record(
            "Finding Details", {
                "Severity": finding.severity.title(), "Category": self._status(finding), "Title": finding.title,
            }, finding.to_dict(), [], description=finding.message,
            related="original" if original else "", related_label="Open original analysis" if original else "",
            sections={"Evidence": {key: value for key, value in evidence.items() if value},
                      "Remediation": finding.remediation, "References": finding.owasp,
                      "Finding information": {key: value for key, value in info.items() if value}},
        )
        self.inspector.finding_text = readable(finding.to_dict())

    def _open_original(self, finding: Finding | None) -> None:
        record = self._original(finding)
        if not record:
            return
        project_id, directory = self._project_id, self._directory
        scan, target, path = record

        def opened(report: dict) -> None:
            if project_id != self._project_id or self.host.tabs.currentWidget() is not self:
                return
            if scan.engine == "sast":
                self.host.workspace_sidebar.open_apk_package(target.path, snapshot=(scan.report_file, report))
            else:
                view = self.host.project_view
                view.path.setText(target.path)
                view.show_saved_snapshot(scan, report)
                self.host.shell.open_page(view)

        self.host.submit(read_report, directory, scan, target, path, quiet=True, on_result=opened,
                         on_error=lambda error: self._outcome(project_id, f"Could not open original scan: {error}"))

    def _context_menu(self, point: QPoint) -> None:
        row = self.table.rowAt(point.y())
        finding = self._finding_at(row) if row >= 0 else None
        menu = QMenu(self)
        if finding:
            menu.addAction("View details", lambda: self._show_details(row))
            menu.addAction("Copy title", lambda: QApplication.clipboard().setText(finding.title))
            menu.addAction("Copy finding", lambda: QApplication.clipboard().setText(readable(finding.to_dict())))
            if self._original(finding):
                menu.addAction("Open original analysis", lambda: self._open_original(finding))
        if any(finding.source == "manual" for finding in self._selected()):
            menu.addAction("Delete selected manual findings", self._delete)
        if self._visible_rows():
            menu.addAction("Toggle all filtered findings", self._select_all)
        menu.exec(self.table.viewport().mapToGlobal(point))
        menu.deleteLater()

    def _add(self) -> None:
        project = self.host.project_store.get(self._project_id) if self._project_id else None
        if not project:
            return
        dialog = AddFindingDialog(project, self)
        if dialog.exec() != QDialog.DialogCode.Accepted or project.id != self._project_id:
            return
        finding = dialog.finding()
        if not finding.title or not finding.severity:
            return
        try:
            self.host.project_store.add_findings(project.id, [finding])
            self.host.project_store.add_activity(project.id, "Finding added", details=finding.title)
        except (OSError, ValueError) as error:
            self._notice(f"Could not save finding: {error}")
            return
        self.refresh()
        self._notice("Finding saved.")

    def _delete(self) -> None:
        selected = {finding.id for finding in self._selected() if finding.source == "manual"}
        project_id = self._project_id
        if not selected or not project_id:
            return
        answer = QMessageBox.question(
            self, "Delete manual findings", f"Delete {len(selected)} manual finding(s) from the registry?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel, QMessageBox.StandardButton.Cancel,
        )
        if answer != QMessageBox.StandardButton.Yes or project_id != self._project_id:
            return
        try:
            count = self.host.project_store.delete_findings(project_id, selected, manual_only=True)
            self.host.project_store.add_activity(project_id, "Findings deleted", details=str(count))
            self.refresh()
        except (OSError, ValueError) as error:
            self._notice(f"Could not delete findings: {error}")
            return
        self._notice(f"Deleted {count} finding(s).")

    def _generate(self) -> None:
        project = self.host.project_store.get(self._project_id) if self._project_id else None
        scopes = self._scopes()
        if not project or not scopes["all"]:
            return
        dialog = GenerateReportDialog({key: len(rows) for key, rows in scopes.items()}, self._directory / "reports", self)
        if dialog.exec() != QDialog.DialogCode.Accepted or project.id != self._project_id:
            return
        output, fmt = dialog.output(), dialog.format()
        scope = dialog.scope()
        if not scopes[scope] or not confirm_raw_export(
            self, title="Generate findings report",
            message="The report may contain sensitive evidence or credentials. Save it anyway?",
        ):
            return
        if output.exists() and QMessageBox.question(
            self, "Replace report", "Replace the existing destination file?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel, QMessageBox.StandardButton.Cancel,
        ) != QMessageBox.StandardButton.Yes:
            return
        if project.id != self._project_id:
            return
        payload = [dict(finding.to_dict(), description=finding.message, target=self._target(finding),
                        created=finding.created_at) for finding in scopes[scope]]
        directory = self._directory
        metadata = {"project": project.name, "project_id": project.id, "scope": scope, "registry": True}

        def work() -> Path:
            staging = output.with_name(f".{output.name}.{uuid4().hex}.tmp")
            try:
                reporting.generate(payload, fmt, staging, meta=metadata)
                path = staging.replace(output).resolve()
            finally:
                staging.unlink(missing_ok=True)
            reference = str(path.relative_to(directory)) if path.is_relative_to(directory) else str(path)
            self.host.project_store.add_report(project.id, format=fmt, path=reference)
            return path

        self.host.submit(work, label="Generate findings report",
                         on_result=lambda path: self._outcome(project.id, f"Report saved: {path}"),
                         on_error=lambda error: self._outcome(project.id, f"Report generation failed: {error}"))

    def _outcome(self, project_id: str, text: str) -> None:
        if project_id == self._project_id:
            self._notice(text)
            self.host.status(text, 8000)

    def _notice(self, text: str) -> None:
        self.message.setText(text)
        self.message.setVisible(bool(text))
