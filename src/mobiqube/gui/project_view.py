"""Desktop workspace and project-scoped history for source scans."""
from __future__ import annotations

import json
from datetime import UTC, datetime
from html import escape
from pathlib import Path
from typing import TYPE_CHECKING

from PyQt6.QtCore import QSize, Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QBoxLayout,
    QComboBox,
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
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from .apk_widgets import JsonArtifact, ReportContextHeader, ScanHistorySelector
from .icon import line_icon
from .result_target import same_target, target_path
from .theme import StatusBadge

if TYPE_CHECKING:
    from ..projects import ScanRecord
    from .main import MainWindow

_Scope = tuple[str, str, str]
_STATUS_LABELS = {"potential": "Potential Finding", "review": "Needs Review"}


class ProjectView(QWidget):
    resultsChanged = pyqtSignal()

    def __init__(self, window: MainWindow) -> None:
        super().__init__(window)
        self.window = window
        self.report: dict | None = None
        self.result_target = ""
        self._scope: _Scope = ("", "", "")
        self._running: set[_Scope] = set()
        self._saved: list[ScanRecord] = []
        self._request: object | None = None
        self._displayed = ""
        self._scan_time: float | None = None
        self._location: tuple[str, int] | None = None

        self.history = ScanHistorySelector()
        history_box = QWidget()
        history_layout = QHBoxLayout(history_box)
        history_layout.setContentsMargins(0, 0, 0, 0)
        history_layout.addWidget(QLabel("Scan history", objectName="apkHistoryLabel"))
        history_layout.addWidget(self.history)
        self.breadcrumb = QLabel("Source Analysis")
        self.breadcrumb.setTextFormat(Qt.TextFormat.PlainText)
        header = ReportContextHeader(self.breadcrumb)
        header.setObjectName("sourceScanHeader")
        header.title.setText("Source Scan")

        self.folder_name = QLabel(objectName="apkOverviewHeading", wordWrap=True)
        self.folder_name.setMaximumWidth(230)
        self.folder_name.setTextFormat(Qt.TextFormat.PlainText)
        self.path = QLineEdit(readOnly=True, placeholderText="No source folder selected",
                              objectName="sourceFolderPath")
        self.path.setFrame(False)
        self.path.setAccessibleName("Selected source folder path")
        self.path.setMinimumWidth(120)
        self.add_source = QPushButton("Add Source Folder")
        self.scan = QPushButton("Run Scan", objectName="primary")
        folder = QHBoxLayout()
        icon = QLabel(objectName="projectOverviewIcon", alignment=Qt.AlignmentFlag.AlignCenter)
        icon.setFixedSize(40, 40)
        icon.setPixmap(line_icon("folder", "#6eb6fc").pixmap(QSize(26, 26), self.devicePixelRatioF()))
        folder.addWidget(icon)
        identity = QVBoxLayout()
        identity.setSpacing(1)
        identity.addWidget(self.folder_name)
        identity.addWidget(self.path)
        folder.addLayout(identity, 1)
        actions = QHBoxLayout()
        actions.addStretch()
        actions.addWidget(self.add_source)
        actions.addWidget(history_box)
        actions.addWidget(self.scan)
        self.source_controls = QBoxLayout(QBoxLayout.Direction.TopToBottom)
        self.source_controls.addLayout(folder, 1)
        self.source_controls.addLayout(actions)

        self.summary = QLabel()
        self.summary.setTextFormat(Qt.TextFormat.PlainText)
        self.summary.setWordWrap(True)
        self.metrics = QWidget(objectName="sourceScanMetrics")
        metrics_layout = QHBoxLayout(self.metrics)
        metrics_layout.setContentsMargins(0, 8, 0, 8)
        self.counters = {}
        for text, style in (
            ("Files Checked", ""),
            ("Potential Findings", "sourcePotentialCount"),
            ("Rules Executed", "sourceRulesCount"),
            ("Skipped Files", "sourceSkippedCount"),
        ):
            metric = QVBoxLayout()
            metric.setSpacing(2)
            value = QLabel(objectName=style)
            metric.addWidget(value)
            metric.addWidget(QLabel(text, objectName="apkFindingMetricLabel", wordWrap=True))
            metrics_layout.addLayout(metric, 1)
            self.counters[text] = value
        self.counters["Rules Executed"].setToolTip("Includes partially executed rules that checked files.")

        self.tabs = QTabWidget(objectName="sourceScanTabs")
        self.table = self._report_table(["Status", "Rule", "Location"], stretch=2)
        self.table.setColumnWidth(0, 155)
        self.table.setColumnWidth(1, 250)
        self.table.setItemDelegateForColumn(0, StatusBadge(self.table, {
            "Potential Finding": ("#ffa35a", "#994009"),
            "Needs Review": ("#e8b84a", "#775300"),
        }))
        self.details = QTextBrowser(objectName="sourceFindingDetails")
        self.details.setOpenLinks(False)
        self.open_source = QPushButton("Open Current Source", objectName="apkFindingLink")
        self.open_source.setAccessibleName("Open Current Source")
        self.open_source.hide()
        self.inspect = QPushButton("Inspector", checkable=True, checked=True)
        self.inspect.hide()
        self.finding_panel = QWidget(objectName="apkInspector")
        inspector = QVBoxLayout(self.finding_panel)
        inspector.setContentsMargins(8, 4, 8, 6)
        title = QHBoxLayout()
        title.addWidget(QLabel("Finding Details", objectName="apkOverviewHeading"), 1)
        close = QToolButton(objectName="apkInspectorClose")
        close.setIcon(line_icon("close", "#8799b0"))
        close.setIconSize(QSize(14, 14))
        close.setFixedSize(24, 24)
        close.setAccessibleName("Close Finding Details")
        close.setToolTip("Close Finding Details")
        close.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        close.clicked.connect(lambda: self.inspect.setChecked(False))
        title.addWidget(close)
        inspector.addLayout(title)
        inspector.addWidget(self.details, 1)
        inspector.addWidget(self.open_source, alignment=Qt.AlignmentFlag.AlignLeft)
        split = QSplitter(Qt.Orientation.Horizontal)
        split.setChildrenCollapsible(False)
        split.addWidget(self.table)
        split.addWidget(self.finding_panel)
        split.setStretchFactor(0, 3)
        split.setStretchFactor(1, 2)
        split.setSizes([650, 350])

        self.search = QLineEdit(placeholderText="Search by rule or file…", clearButtonEnabled=True)
        self.search.setAccessibleName("Filter findings by rule or file")
        self.status_filter = QComboBox()
        self.status_filter.setAccessibleName("Finding status")
        self.finding_count = QLabel(objectName="apkOverviewMuted")
        filters = QHBoxLayout()
        for widget in (self.search, self.status_filter, self.finding_count, self.inspect):
            filters.addWidget(widget, 1 if widget is self.search else 0)
        findings_page = QWidget()
        findings_layout = QVBoxLayout(findings_page)
        findings_layout.setContentsMargins(0, 6, 0, 0)
        findings_layout.addLayout(filters)
        self.finding_empty = QLabel(objectName="apkOverviewMuted", wordWrap=True)
        findings_layout.addWidget(self.finding_empty)
        findings_layout.addWidget(split, 1)
        self.tabs.addTab(findings_page, "Findings")

        self.coverage = self._report_table(["Rule Identifier", "Execution State", "Files Checked", "Files Skipped"])
        self.coverage_empty = QLabel("No rule execution details were recorded.", objectName="apkOverviewMuted")
        coverage_page = QWidget()
        coverage_layout = QVBoxLayout(coverage_page)
        coverage_layout.setContentsMargins(0, 6, 0, 0)
        coverage_layout.addWidget(self.coverage_empty)
        coverage_layout.addWidget(self.coverage, 1)
        self.tabs.addTab(coverage_page, "Rule Coverage")

        self.skipped = self._report_table(["File Path", "Skip Reason", "Rule Identifier"])
        self.skipped_search = QLineEdit(placeholderText="Search skipped files…", clearButtonEnabled=True)
        self.skipped_search.setAccessibleName("Filter skipped files")
        self.skipped_empty = QLabel(objectName="apkOverviewMuted", wordWrap=True)
        skipped_page = QWidget()
        skipped_layout = QVBoxLayout(skipped_page)
        skipped_layout.setContentsMargins(0, 6, 0, 0)
        skipped_layout.addWidget(self.skipped_search)
        skipped_layout.addWidget(self.skipped_empty)
        skipped_layout.addWidget(self.skipped, 1)
        self.tabs.addTab(skipped_page, "Skipped Files")
        self.json_view = JsonArtifact()
        self.tabs.addTab(self.json_view, "Raw JSON")

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 10, 16, 10)
        layout.setSpacing(8)
        layout.addWidget(header)
        layout.addLayout(self.source_controls)
        layout.addWidget(self.summary)
        layout.addWidget(self.metrics)
        layout.addWidget(self.tabs)
        layout.setStretchFactor(self.tabs, 1)
        layout.addStretch()

        self.path.textChanged.connect(self.refresh_context)
        self.add_source.clicked.connect(self._add_source)
        self.scan.clicked.connect(self._scan)
        self.history.activated.connect(self._load_history)
        self.search.textChanged.connect(self._filter)
        self.status_filter.currentIndexChanged.connect(self._filter)
        self.skipped_search.textChanged.connect(self._filter_skipped)
        self.table.currentCellChanged.connect(self._show_finding)
        self.table.cellClicked.connect(lambda: self.inspect.setChecked(True))
        self.inspect.toggled.connect(self.finding_panel.setVisible)
        self.inspect.toggled.connect(self.inspect.setHidden)
        self.open_source.clicked.connect(self._open_source)
        self.tabs.currentChanged.connect(self._show_json)
        self._fill_report(None)
        self._update_controls()
        self._set_status("Choose a source folder to start.")

    @staticmethod
    def _report_table(headers: list[str], *, stretch: int = 0) -> QTableWidget:
        table = QTableWidget(0, len(headers))
        table.setHorizontalHeaderLabels(headers)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        table.setAlternatingRowColors(True)
        table.verticalHeader().hide()
        header = table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(stretch, QHeaderView.ResizeMode.Stretch)
        return table

    @staticmethod
    def _entries(report: dict | None, key: str) -> list[dict]:
        values = (report or {}).get(key)
        return [entry for entry in values if isinstance(entry, dict)] if isinstance(values, list) else []

    @staticmethod
    def _set_rows(table: QTableWidget, values: list[tuple]) -> None:
        blocked = table.blockSignals(True)
        table.clearContents()
        table.setRowCount(len(values))
        for row, fields in enumerate(values):
            for column, field in enumerate(fields):
                value = "" if field is None else str(field)
                item = QTableWidgetItem(value)
                item.setToolTip(value)
                table.setItem(row, column, item)
        table.setCurrentCell(-1, -1)
        table.blockSignals(blocked)

    def refresh_context(self) -> None:
        path = target_path(self.path.text())
        project = self.window.current_project
        target = self.window._target_for({"source", "vcs"}, path) if path else None
        scope = (project.id if project else "", target.id if target else "", path)
        changed = scope != self._scope
        if changed:
            self._scope = scope
            self._request = None
            self._displayed = ""
            self._scan_time = None
            self._fill_report(None)
            self._set_status("No saved scan for this source folder." if path else "Choose a source folder to start.")

        stored = self.window.project_store.get(scope[0]) if target and project else None
        saved = [
            scan for scan in reversed(stored.scans)
            if scan.target_id == scope[1] and scan.engine == "project" and scan.status == "success" and scan.report_file
        ] if stored else []
        if saved != self._saved:
            self._saved = saved
            self.history.clear()
            for scan in saved:
                self.history.add_scan(scan.id, scan.created_at, scan.report_file)
            self.history.setCurrentIndex(self.history.findData(self._displayed))
        if (self.isVisible() and saved and self.report is None
                and self._request is None and scope not in self._running):
            self._load_history(0)
        self._update_controls()
        if changed:
            self.resultsChanged.emit()

    def _update_controls(self) -> None:
        path = self._scope[2]
        running = self._scope in self._running
        self.folder_name.setText((Path(path).name or path) if path else "")
        self.breadcrumb.setText(f"Source Analysis / {self.folder_name.text()}" if path else "Source Analysis")
        self.folder_name.setVisible(bool(path))
        self.path.setToolTip(path)
        self.add_source.setVisible(not path)
        self.scan.setText("Rescan" if self.report is not None or self._saved else "Run Scan")
        self.scan.setEnabled(bool(path) and not running)
        self.history.setEnabled(bool(self._saved))
        if running:
            self._set_status("Scan running…")

    def _set_status(self, text: str) -> None:
        self.summary.setText(text)
        self.summary.setVisible(bool(text))

    def showEvent(self, event) -> None:  # noqa: N802
        super().showEvent(event)
        self.refresh_context()

    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)
        self.source_controls.setDirection(
            QBoxLayout.Direction.LeftToRight if self.width() >= 850 else QBoxLayout.Direction.TopToBottom,
        )

    def _add_source(self) -> None:
        if self.window.current_project is not None:
            self.window.add_explorer_target("source", select=True)
        else:
            self.window.open_source_folder()

    def _scan(self) -> None:
        scope = self._scope
        project_id, target_id, path = scope
        if not path or scope in self._running:
            return
        started_at = datetime.now(UTC)
        self._running.add(scope)
        self._update_controls()

        def finished(report: dict) -> None:
            scan = self.window.record_source_scan(
                report, path, project_id=project_id, target_id=target_id, started_at=started_at.isoformat(),
            ) if project_id and target_id else None
            self._running.discard(scope)
            if scope != self._scope:
                return
            self._request = None
            self._displayed = scan.report_file if scan else ""
            self._scan_time = started_at.timestamp()
            self._fill_report(report)
            self.refresh_context()
            self.history.setCurrentIndex(self.history.findData(self._displayed))
            self._set_status("Scan completed." if scan or not project_id else "Scan completed. Report was not saved.")
            self.resultsChanged.emit()

        def failed(error: str) -> None:
            self._running.discard(scope)
            if scope == self._scope:
                self._update_controls()
                self._set_status(f"Scan failed: {error}")

        self.window.submit(
            self.window.engine("project").scan, path, on_result=finished, on_error=failed,
            label="Source Scan", params={"path": path},
        )

    def _load_history(self, index: int) -> None:
        if not 0 <= index < len(self._saved):
            return
        scan = self._saved[index]
        scope = self._scope
        request = self._request = object()
        directory = self.window.project_store.project_dir(scope[0]).resolve()
        self.history.setCurrentIndex(self.history.findData(self._displayed))
        self._set_status("Loading saved source scan…")

        def read() -> dict:
            path = (directory / scan.report_file).resolve()
            if not path.is_relative_to(directory):
                raise ValueError("The saved report is outside the project.")
            report = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(report, dict):
                raise ValueError("The saved source report is invalid.")
            metadata = report.get("project")
            source = metadata.get("path") if isinstance(metadata, dict) else None
            if source and (not isinstance(source, str) or not same_target(target_path(source), scope[2])):
                raise ValueError("The saved report belongs to a different source folder.")
            return report

        def show(report: dict) -> None:
            if request is not self._request or scope != self._scope:
                return
            self.show_saved_snapshot(scan, report)

        def failed(error: str) -> None:
            if request is self._request and scope == self._scope:
                self._request = None
                self._set_status(f"Could not load saved scan: {error}")

        self.window.submit(read, quiet=True, on_result=show, on_error=failed)

    def show_saved_snapshot(self, scan: ScanRecord, report: dict) -> None:
        self._request = None
        self._displayed = scan.report_file
        try:
            moment = datetime.fromisoformat(scan.created_at)
            # Scan records may store whole seconds. Compare at that precision.
            precision = 1 if moment.microsecond == 0 else 0
            self._scan_time = moment.timestamp() + precision if moment.tzinfo is not None else None
        except ValueError:
            self._scan_time = None
        self._fill_report(report)
        self.history.setCurrentIndex(self.history.findData(self._displayed))
        self._set_status("")
        self._update_controls()
        self.resultsChanged.emit()

    def _fill_report(self, report: dict | None) -> None:
        self.report = report
        self.result_target = self._scope[2] if report is not None else ""
        findings = self._entries(report, "findings")
        rules = self._entries(report, "rules")
        skipped = self._entries(report, "skipped_files")
        summary = (report or {}).get("summary")
        summary = summary if isinstance(summary, dict) else {}
        metrics = (
            summary.get("files_checked", (report or {}).get("files_checked")),
            sum(entry.get("status") == "potential" for entry in findings)
            if isinstance((report or {}).get("findings"), list) else None,
            sum(entry.get("status") in ("executed", "partial") for entry in rules)
            if isinstance((report or {}).get("rules"), list) else None,
            summary.get("files_skipped"),
        )
        for label, value in zip(self.counters.values(), metrics, strict=True):
            label.setText("—" if value is None else str(value))
        self.metrics.setVisible(report is not None)
        self.tabs.setVisible(report is not None)
        for index, (name, entries) in enumerate((
            ("Findings", findings), ("Rule Coverage", rules), ("Skipped Files", skipped),
        )):
            self.tabs.setTabText(index, f"{name} ({len(entries)})" if report is not None else name)

        current_status = self.status_filter.currentData()
        self.status_filter.blockSignals(True)
        self.status_filter.clear()
        self.status_filter.addItem("All statuses", "")
        for status in sorted({str(entry["status"]) for entry in findings if entry.get("status")}):
            self.status_filter.addItem(_STATUS_LABELS.get(status, status), status)
        self.status_filter.setCurrentIndex(max(0, self.status_filter.findData(current_status)))
        self.status_filter.blockSignals(False)
        self._set_rows(self.table, [
            (entry.get("status"), entry.get("rule_id"), self._reported_location(entry)) for entry in findings
        ])
        for row, finding in enumerate(findings):
            status = finding.get("status")
            item = self.table.item(row, 0)
            item.setText(_STATUS_LABELS.get(item.text(), item.text()))
            item.setData(Qt.ItemDataRole.UserRole, status)
            item.setToolTip(str(status or ""))
        self._set_rows(self.coverage, [
            (entry.get("rule_id"), entry.get("status"), entry.get("files_checked"), entry.get("files_skipped"))
            for entry in rules
        ])
        for row, rule in enumerate(rules):
            if isinstance(rule.get("findings"), int):
                self.coverage.item(row, 1).setToolTip(f"{rule.get('status', '')} · {rule['findings']} findings")
        self.coverage_empty.setVisible(not rules)
        self.coverage.setVisible(bool(rules))
        self._set_rows(self.skipped, [
            (entry.get("path"), entry.get("reason"), entry.get("rule_id")) for entry in skipped
        ])
        self.json_view.show_report(None)
        self._show_json()
        self._filter()
        self._filter_skipped()

    def _show_json(self) -> None:
        if self.tabs.currentWidget() is self.json_view:
            self.json_view.show_report(self.report)

    def focus_report_search(self) -> None:
        if self.report is None:
            return
        page = self.tabs.currentWidget()
        if page is self.json_view:
            self.json_view.find_controls.focus_search()
        elif page is not self.coverage.parentWidget():
            field = self.skipped_search if page is self.skipped.parentWidget() else self.search
            field.setFocus()
            field.selectAll()

    @staticmethod
    def _reported_location(finding: dict) -> str:
        path, line = finding.get("path") or "", finding.get("line")
        return f"{path}:{line}" if path and line is not None else str(path)

    def _filter(self) -> None:
        query = self.search.text().strip().casefold()
        status = self.status_filter.currentData()
        findings = self._entries(self.report, "findings")
        visible = []
        for row, finding in enumerate(findings):
            match = query in f"{finding.get('rule_id', '')} {finding.get('path', '')}".casefold()
            match = match and (not status or status == finding.get("status"))
            self.table.setRowHidden(row, not match)
            if match:
                visible.append(row)
        count = len(visible)
        self.finding_count.setText(
            f"{count} of {len(findings)} results" if count != len(findings)
            else f"{count} result{'s' if count != 1 else ''}"
        )
        message = "No findings match the filters." if findings else "No findings reported."
        self.finding_empty.setText(message)
        self.finding_empty.setVisible(not visible)
        current = self.table.currentRow()
        row = current if current in visible else visible[0] if visible else -1
        self.table.setCurrentCell(row, 0 if row >= 0 else -1)
        self._show_finding(row)

    def _filter_skipped(self) -> None:
        query = self.skipped_search.text().strip().casefold()
        entries = self._entries(self.report, "skipped_files")
        matches = 0
        for index, entry in enumerate(entries):
            match = query in f"{entry.get('path', '')} {entry.get('reason', '')}".casefold()
            matches += int(match)
            self.skipped.setRowHidden(index, not match)
        self.skipped_empty.setText("No skipped files match the search." if entries else "No skipped files.")
        self.skipped_empty.setVisible(not matches)

    def _show_finding(self, row: int, *_unused: int) -> None:
        self._location = None
        self.open_source.hide()
        findings = self._entries(self.report, "findings")
        if not 0 <= row < len(findings) or self.table.isRowHidden(row):
            self.details.setPlainText(self.finding_empty.text())
            return
        finding = findings[row]
        rule = finding.get("rule_id") or ""
        status = str(finding.get("status") or "")
        mapping = next((entry.get("owasp") for entry in self._entries(self.report, "rules")
                        if entry.get("rule_id") == rule), None)
        sections = [
            ("Description", finding.get("message")),
            ("Reported location", self._reported_location(finding)),
            ("Remediation", finding.get("remediation")),
            ("OWASP mappings", "\n".join(str(mapping[key]) for key in ("masvs", "mastg", "maswe")
                                         if mapping.get(key)) if isinstance(mapping, dict) else ""),
            ("Scope", mapping.get("scope") if isinstance(mapping, dict) else ""),
        ]
        html = f"<b>{escape(_STATUS_LABELS.get(status, status))}</b>" if status else ""
        html += f"<h3>{escape(str(rule))}</h3>"
        for heading, value in sections:
            if value:
                html += f"<p><b>{heading}</b><br>{escape(str(value)).replace(chr(10), '<br>')}</p>"
        relative, line = finding.get("path"), finding.get("line")
        if isinstance(relative, str) and relative and type(line) is int and line > 0:
            filename = str(Path(self.result_target) / relative)
            try:
                self.window.source_preview(self.result_target, filename, line, scan_time=self._scan_time)
            except (OSError, RuntimeError, ValueError) as error:
                html += f"<p>Current source unavailable: {escape(str(error))}</p>"
            else:
                self._location = (filename, line)
                self.open_source.setText(self._reported_location(finding) + " ↗")
                self.open_source.setToolTip(f"Open current source at line {line}")
                self.open_source.show()
                html += "<p>Opens the current file at the reported line. The saved report does not contain a source snapshot.</p>"
        self.details.setHtml(html)

    def _open_source(self) -> None:
        if self._location is not None:
            filename, line = self._location
            self.window.show_source_file(self.result_target, filename, line, scan_time=self._scan_time)
