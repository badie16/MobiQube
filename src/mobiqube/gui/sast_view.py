"""Static-analysis (SAST) view: tabular results plus an APK file browser.

Presents the full output of every MobSF analyzer as sortable tables (findings,
permissions, certificate, manifest, network, code analysis, binary/NDK,
trackers, URLs/domains, secrets, components) and lets the user browse the app's
internal files and view their contents. All engine calls run on worker threads
so the UI stays smooth.
"""
from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from PyQt6.QtCore import QBuffer, QByteArray, QIODevice, QSize, Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QBrush, QColor, QFont, QImageReader, QPixmap
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QComboBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSplitter,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QToolButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ..exceptions import EngineError
from ..reporting import generate_static_report
from . import apk_report, artifact_io, theme
from .apk_widgets import (
    AnalysisRow,
    ArtifactViewer,
    HexViewer,
    JsonArtifact,
    MasterDetailView,
    MetadataColumns,
    MetadataView,
    ReportContextHeader,
    ReportFilters,
    ScanHistorySelector,
    SearchableInventory,
    ViewerSearchBar,
    confirm_raw_export,
    file_type_icon,
    readable,
)
from .icon import line_icon
from .result_target import target_path
from .table_tools import install_copy_menu


def _sev_brush(severity: str) -> QBrush | None:
    color = theme.SEVERITY_COLORS.get(str(severity).lower())
    return QBrush(QColor(color)) if color else None


class AnalysisTable(QTableWidget):
    """A read-only, sortable results table."""

    def __init__(self, headers: list[str], *, copy_menu: bool = True) -> None:
        super().__init__(0, len(headers))
        self.setHorizontalHeaderLabels(headers)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setAlternatingRowColors(True)
        self.setSortingEnabled(True)
        self.verticalHeader().setVisible(False)
        self.horizontalHeader().setSectionResizeMode(
            len(headers) - 1, QHeaderView.ResizeMode.Stretch
        )
        self.setWordWrap(False)
        self._sorted_once = False
        self.records: list[AnalysisRow] = []
        if copy_menu:
            install_copy_menu(self)  # right-click: copy rows as TSV / JSON / Markdown

    def fill(self, rows: list[AnalysisRow] | list[list[Any]], sev_col: int | None = None) -> None:
        self.clearSelection()
        self.records = [row if isinstance(row, AnalysisRow) else AnalysisRow(row) for row in rows]
        self.setSortingEnabled(False)
        self.setRowCount(0)
        for record_index, record in enumerate(self.records):
            r = self.rowCount()
            self.insertRow(r)
            for c, value in enumerate(record.cells):
                is_sev = sev_col is not None and c == sev_col
                item = theme.SeverityItem(readable(value)) if is_sev else QTableWidgetItem(readable(value))
                if type(value) is int:
                    item.setData(Qt.ItemDataRole.DisplayRole, value)
                item.setData(Qt.ItemDataRole.UserRole, record_index)
                if is_sev:
                    brush = _sev_brush(value)
                    if brush:
                        item.setForeground(brush)
                        f = item.font()
                        f.setBold(True)
                        item.setFont(f)
                self.setItem(r, c, item)
        if sev_col is not None and not self._sorted_once:
            # Default view: most severe first. Later header clicks are kept.
            self.horizontalHeader().setSortIndicator(sev_col, Qt.SortOrder.AscendingOrder)
            self._sorted_once = True
        self.setSortingEnabled(True)
        self.resizeColumnsToContents()
        for column in range(self.columnCount() - 1):
            self.setColumnWidth(column, min(self.columnWidth(column), 300))
        self.horizontalHeader().setSectionResizeMode(
            self.columnCount() - 1, QHeaderView.ResizeMode.Stretch
        )


    def apply_filter(self, filters: ReportFilters) -> int:
        visible = 0
        for index in range(self.rowCount()):
            record = self.records[self.item(index, 0).data(Qt.ItemDataRole.UserRole)]
            shown = filters.matches(record.cells, record.search_text)
            self.setRowHidden(index, not shown)
            visible += shown
        if self.currentRow() >= 0 and self.isRowHidden(self.currentRow()):
            self.clearSelection()
        return visible

    def selected_record(self) -> AnalysisRow | None:
        if not self.selectedIndexes():
            return None
        item = self.item(self.selectedIndexes()[0].row(), 0)
        if item is not None:
            index = item.data(Qt.ItemDataRole.UserRole)
            if isinstance(index, int) and 0 <= index < len(self.records):
                return self.records[index]
        return None


_Table = AnalysisTable


class SASTView(QWidget):
    resultsChanged = pyqtSignal()
    artifactSaved = pyqtSignal(str, str)
    analysisProgress = pyqtSignal(str)

    """The Static (SAST) tab."""

    def __init__(self, host) -> None:
        super().__init__()
        self.host = host
        self._hash: str | None = None
        self.result_target = ""
        self.loaded_report: dict | None = None
        self._build()

    # -- construction ----------------------------------------------------

    def _build(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        self.pages = QStackedWidget()
        layout.addWidget(self.pages)
        self.applications = self._build_applications()
        self.pages.addWidget(self.applications)
        self.package_page = QWidget()
        self.pages.addWidget(self.package_page)
        lay = QVBoxLayout(self.package_page)
        lay.setContentsMargins(8, 8, 8, 8)
        lay.setSpacing(6)

        self.overview_controls = QWidget()
        controls = QVBoxLayout(self.overview_controls)
        controls.setContentsMargins(0, 0, 0, 0)
        controls.setSpacing(6)
        lay.addWidget(self.overview_controls)

        self.path = QLineEdit(self)
        self.path.hide()
        self._running = False
        self._target_context: tuple[str, str] = ("", "")
        self._log_context: tuple[str, str] | None = None
        self._history_request = None
        self._displayed_history = None
        self._history_hashes: dict[str, str] = {}

        self.breadcrumb = self._overview_label("apkOverviewMuted")
        header = QHBoxLayout()
        header.setSpacing(12)
        self.overview_icon = QLabel()
        self.overview_icon.setObjectName("apkOverviewIcon")
        self.overview_icon.setFixedSize(48, 48)
        self.overview_icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        header.addWidget(self.overview_icon, alignment=Qt.AlignmentFlag.AlignVCenter)
        identity = QVBoxLayout()
        identity.setSpacing(2)
        self.overview_name = self._overview_label("apkApplicationsTitle", selectable=True)
        self.overview_package = self._overview_label("apkOverviewMuted", selectable=True)
        self.overview_version = self._overview_label("apkOverviewMuted", selectable=True)
        for label in (self.overview_name, self.overview_package, self.overview_version):
            identity.addWidget(label)
        header.addLayout(identity, 1)
        self.scan_btn = QPushButton("Analyze")
        self.scan_btn.setObjectName("primary")
        header.addWidget(self.scan_btn, alignment=Qt.AlignmentFlag.AlignTop)
        controls.addLayout(header)

        self.history_row = QWidget()
        history_layout = QHBoxLayout(self.history_row)
        history_layout.setContentsMargins(0, 0, 0, 0)
        history_layout.setSpacing(8)
        history_label = QLabel("Scan history")
        history_label.setObjectName("apkHistoryLabel")
        history_layout.addWidget(history_label)
        self.history = ScanHistorySelector()
        history_layout.addWidget(self.history)
        history_layout.addStretch()
        self.history_row.hide()
        self.overview_history = QHBoxLayout()
        self.overview_history.setContentsMargins(0, 10, 0, 0)
        self.overview_history.addStretch(1)
        controls.addLayout(self.overview_history)
        self.engine_btn = QPushButton("Open Engines")
        self.engine_btn.hide()
        self.engine_btn.clicked.connect(lambda: self.host.open_engine_manager())
        self.readiness = QLabel("MobSF is unavailable.")
        self.readiness.hide()
        readiness = QHBoxLayout()
        readiness.addWidget(self.readiness)
        readiness.addWidget(self.engine_btn)
        readiness.addStretch()
        controls.addLayout(readiness)

        self.summary = QLabel("Select Analyze to scan this application.")
        self.summary.setTextFormat(Qt.TextFormat.PlainText)
        self.summary.setWordWrap(True)
        controls.addWidget(self.summary)
        self.path.textChanged.connect(self.refresh_targets)
        self.history.activated.connect(self._load_history)

        self.tabs = QTabWidget()

        self.t_overview = self._build_apk_overview()
        self.t_findings = AnalysisTable(["Severity", "Category", "Issue"])
        self.t_perms = AnalysisTable(["Permission", "Status", "Info"])
        self.t_cert = AnalysisTable(["Severity", "Finding"])
        self.t_manifest = AnalysisTable(["Severity", "Issue", "Description"])
        self.t_network = AnalysisTable(["Severity", "Scope", "Description"])
        self.t_code = AnalysisTable(["Severity", "Rule", "Standards", "Files"])
        self.t_binary = AnalysisTable(["Library", "Security checks"])
        self.t_trackers = SearchableInventory(["Tracker", "Categories"])
        self.t_urls = SearchableInventory(["Type", "Value", "Provenance"])
        self.t_secrets = SearchableInventory(["Candidate", "Value"])
        self.t_components = AnalysisTable(["Type", "Name", "Exported"])
        self.t_api = AnalysisTable(["API", "Description", "Locations"])
        self.t_malware = AnalysisTable(["Category", "Permission"])
        self.t_apkid = AnalysisTable(["DEX", "Indicator types"])
        self.t_behaviour = AnalysisTable(["Severity", "Rule", "Behaviour", "Locations"])
        self.t_sbom = SearchableInventory(["Package name", "Version"])
        self.t_niap = AnalysisTable(["Requirement", "Detail"])
        self.t_permmap = AnalysisTable(["Permission", "Locations"])
        self.t_ios = AnalysisTable(["Section", "Property", "Value"])
        self.t_strings = SearchableInventory(["Source", "String"])
        self.json_view = JsonArtifact()
        self.raw_view = self.json_view.editor
        self.file_paths: set[str] = set()
        self._file_request = None

        self.tabs.addTab(self.t_overview, "Overview")
        self.tabs.addTab(self.t_findings, "Findings")
        self.tabs.addTab(self.t_perms, "Permissions")
        self.tabs.addTab(self.t_cert, "Certificate")
        self.tabs.addTab(self.t_manifest, "Manifest")
        self.tabs.addTab(self.t_network, "Network")
        self.tabs.addTab(self.t_code, "Code Analysis")
        self.tabs.addTab(self.t_binary, "Binary / NDK")
        self.tabs.addTab(self.t_api, "API")
        self.tabs.addTab(self.t_malware, "Malware Perms")
        self.tabs.addTab(self.t_apkid, "APKID")
        self.tabs.addTab(self.t_behaviour, "Behaviour")
        self.tabs.addTab(self.t_niap, "NIAP")
        self.tabs.addTab(self.t_permmap, "Perm Mapping")
        self.tabs.addTab(self.t_trackers, "Trackers")
        self.tabs.addTab(self.t_urls, "URLs / Domains / Email")
        self.tabs.addTab(self.t_secrets, "Secrets")
        self.tabs.addTab(self.t_sbom, "SBOM")
        self.tabs.addTab(self.t_strings, "Strings")
        self.tabs.addTab(self.t_components, "Components")
        self.tabs.addTab(self.t_ios, "iOS")
        self.tabs.addTab(self._build_files_tab(), "Files")
        self.tabs.addTab(self.json_view, "Raw JSON")
        self._build_sections(lay)
        self.log_panel = QWidget()
        log_layout = QVBoxLayout(self.log_panel)
        log_layout.setContentsMargins(0, 0, 0, 0)
        log_layout.addWidget(QLabel("Analysis Log"))
        self.analysis_log = QPlainTextEdit()
        self.analysis_log.setAccessibleName("APK analysis log")
        self.analysis_log.setReadOnly(True)
        self.analysis_log.setMaximumHeight(140)
        self.analysis_log.setFont(QFont("Consolas", 9))
        log_layout.addWidget(self.analysis_log)
        self.analysisProgress.connect(self.analysis_log.appendPlainText)
        self.log_panel.hide()
        lay.addWidget(self.log_panel)

        self.scan_btn.clicked.connect(self._scan)

    @property
    def showing_applications(self) -> bool:
        return self.pages.currentWidget() is self.applications

    def _build_applications(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(18, 16, 18, 12)
        header = QHBoxLayout()
        heading = QLabel("APK Analysis")
        heading.setObjectName("apkApplicationsTitle")
        header.addWidget(heading, 1)
        self.add_apk_button = QPushButton("Add APK")
        self.add_apk_button.setObjectName("primary")
        self.add_apk_button.clicked.connect(self.add_package)
        header.addWidget(self.add_apk_button)
        layout.addLayout(header)
        layout.addWidget(QLabel("Manage and analyze Android applications."))
        self.applications_count = QLabel()
        self.applications_count.setObjectName("apkApplicationsCount")
        layout.addSpacing(10)
        layout.addWidget(self.applications_count)
        scroll = QScrollArea()
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidgetResizable(True)
        content = QWidget()
        self.application_rows = QVBoxLayout(content)
        self.application_rows.setContentsMargins(0, 0, 0, 0)
        self.application_rows.setSpacing(0)
        scroll.setWidget(content)
        layout.addWidget(scroll, 1)
        self._applications_signature = None
        return page

    @staticmethod
    def _package_metadata(package: str, size: int | None) -> str:
        details = [package] if package else []
        if size is not None:
            if size >= 1024 * 1024:
                details.append(f"{size / (1024 * 1024):.1f} MB")
            elif size >= 1024:
                details.append(f"{size / 1024:.1f} KB")
            else:
                details.append(f"{size} B")
        return "  |  ".join(details)

    def _refresh_applications(self) -> None:
        project = self.host.current_project
        stored = self.host.project_store.get(project.id) if project else None
        targets = [target for target in stored.targets if target.kind == "apk"] if stored else []
        latest = {}
        for scan in stored.scans if stored else ():
            if scan.engine == "sast" and scan.status == "success":
                latest[scan.target_id] = scan
        signature = (stored.id if stored else "", targets, latest)
        if self._applications_signature == signature:
            return
        self._applications_signature = signature
        while self.application_rows.count():
            item = self.application_rows.takeAt(0)
            if item.widget() is not None:
                item.widget().deleteLater()

        self.applications_count.setText(f"Applications ({len(targets)})")
        self.add_apk_button.setVisible(bool(targets))
        pending = []
        for target in targets:
            scan = latest.get(target.id)
            line = QWidget()
            line.setObjectName("apkApplicationRow")
            row = QHBoxLayout(line)
            row.setContentsMargins(8, 7, 8, 7)
            icon = QLabel()
            icon.setPixmap(line_icon("cube", "#e3b841").pixmap(18, 18))
            row.addWidget(icon)
            identity = QVBoxLayout()
            identity.setSpacing(2)
            name = QLabel(target.label)
            name.setTextFormat(Qt.TextFormat.PlainText)
            name.setToolTip(target.path)
            identity.addWidget(name)
            package = str(target.metadata.get("package_name") or "")
            if scan:
                package = str(scan.summary.get("package_name") or package)
            metadata = QLabel(self._package_metadata(package, target.size))
            metadata.setTextFormat(Qt.TextFormat.PlainText)
            metadata.setObjectName("apkApplicationMetadata")
            metadata.setVisible(bool(metadata.text()))
            identity.addWidget(metadata)
            row.addLayout(identity, 1)
            status = QLabel("Analyzed" if scan else "Not analyzed")
            if scan:
                status.setToolTip(scan.created_at)
                row.addWidget(QLabel(scan.created_at.replace("T", " ")[:16]))
            row.addWidget(status)
            open_button = QPushButton("Open")
            open_button.setObjectName("apkApplicationOpen")
            open_button.setAccessibleName(f"Open {target.label}")
            open_button.clicked.connect(
                lambda _checked=False, path=target.path: self.host.workspace_sidebar.open_apk_package(path)
            )
            row.addWidget(open_button)
            self.application_rows.addWidget(line)
            if scan and scan.report_file and not package:
                pending.append((scan.report_file, target.size, metadata))

        if not targets:
            empty = QWidget()
            empty_layout = QVBoxLayout(empty)
            empty_layout.setContentsMargins(0, 8, 0, 0)
            empty_layout.addWidget(QLabel("No APKs imported."))
            add = QPushButton("Add APK")
            add.setObjectName("primary")
            add.clicked.connect(self.add_package)
            empty_layout.addWidget(add, alignment=Qt.AlignmentFlag.AlignLeft)
            self.application_rows.addWidget(empty)
        self.application_rows.addStretch()

        if pending and stored is not None:
            directory = self.host.project_store.project_dir(stored.id).resolve()

            def read_packages() -> list[str]:
                names = []
                for relative, _, _ in pending:
                    try:
                        path = (directory / relative).resolve()
                        if path.is_relative_to(directory):
                            report = json.loads(path.read_text(encoding="utf-8"))
                            names.append(str(report.get("package_name") or "") if isinstance(report, dict) else "")
                            continue
                    except (OSError, ValueError, RuntimeError):
                        pass
                    names.append("")
                return names

            def show_packages(names: list[str]) -> None:
                if self._applications_signature is signature:
                    for name, (_, size, label) in zip(names, pending, strict=True):
                        label.setText(self._package_metadata(name, size))
                        label.setVisible(bool(label.text()))

            self.host.submit(read_packages, quiet=True, on_result=show_packages)

    def show_applications(self) -> None:
        self.pages.setCurrentWidget(self.applications)
        self._refresh_applications()
        self.resultsChanged.emit()

    def show_package(self, path: str, *, snapshot: tuple[str, dict] | None = None) -> None:
        self.pages.setCurrentWidget(self.package_page)
        self.path.setText(path)
        self.select_report_section("Overview")
        if snapshot is not None:
            self._history_request = None
            self._displayed_history, report = snapshot
            self._populate(report, target_path(path), report.get("hash"), preserve_section=True)
            self.history.setCurrentIndex(self.history.findData(self._displayed_history))
        elif self.loaded_report is None and self._history_request is None:
            self._load_history(0)
        self._sync_section(self.tabs.currentIndex())
        self.resultsChanged.emit()

    @staticmethod
    def _overview_label(style: str = "", *, selectable: bool = False) -> QLabel:
        label = QLabel()
        label.setTextFormat(Qt.TextFormat.PlainText)
        label.setWordWrap(True)
        if style:
            label.setObjectName(style)
        if selectable:
            label.setTextInteractionFlags(
                Qt.TextInteractionFlag.TextSelectableByMouse | Qt.TextInteractionFlag.TextSelectableByKeyboard
            )
        return label

    def _build_apk_overview(self) -> QWidget:
        scroll = QScrollArea()
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidgetResizable(True)
        content = QWidget()
        scroll.setWidget(content)
        layout = QVBoxLayout(content)
        layout.setContentsMargins(0, 5, 8, 8)
        layout.setSpacing(10)

        self.security_summary = QWidget()
        self.security_summary.setObjectName("apkSecuritySummary")
        security = QVBoxLayout(self.security_summary)
        security.setContentsMargins(0, 8, 0, 8)
        security.setSpacing(7)
        summary_header = QHBoxLayout()
        security_title = QLabel("Security summary")
        security_title.setObjectName("apkOverviewHeading")
        summary_header.addWidget(security_title, 1)
        self.view_findings = QPushButton("View findings ›")
        self.view_findings.setObjectName("apkFindingLink")
        self.view_findings.clicked.connect(lambda: self.select_report_section("Findings"))
        summary_header.addWidget(self.view_findings)
        security.addLayout(summary_header)
        indicators = QHBoxLayout()
        indicators.setContentsMargins(10, 0, 0, 0)
        security.addLayout(indicators)
        self.security_values = {}
        for label, style in (("Security score", "Score"), ("High", "High"),
                             ("Warnings", "Warning"), ("Info", "Info")):
            column = QVBoxLayout()
            column.setSpacing(2)
            value = self._overview_label(f"apkMetric{style}", selectable=True)
            column.addWidget(value)
            if label == "Security score":
                self.score_indicator = QProgressBar()
                self.score_indicator.setObjectName("apkScoreIndicator")
                self.score_indicator.setAccessibleName("MobSF score on a 0 to 100 scale")
                self.score_indicator.setRange(0, 1000)
                self.score_indicator.setTextVisible(False)
                self.score_indicator.setFixedSize(115, 4)
                column.addWidget(self.score_indicator, alignment=Qt.AlignmentFlag.AlignLeft)
            caption = QLabel("MobSF security score" if label == "Security score" else label)
            caption.setObjectName("apkOverviewMuted")
            column.addWidget(caption)
            if label != "Security score":
                divider = QFrame()
                divider.setObjectName("apkFindingDivider")
                divider.setFixedWidth(1)
                indicators.addWidget(divider)
            indicators.addLayout(column, 1)
            self.security_values[label] = value
        self.security_summary.hide()
        layout.addWidget(self.security_summary)

        information = QLabel("Application information")
        information.setObjectName("apkOverviewHeading")
        layout.addWidget(information)
        metadata = MetadataColumns(
            ("Application name", "Package identifier", "Version", "File name", "Main activity"),
            ("Minimum SDK", "Target SDK", "Maximum SDK", "File size"),
        )
        self.information_rows = metadata.rows
        layout.addWidget(metadata)
        self.integrity = QToolButton()
        self.integrity.setObjectName("apkIntegrityToggle")
        self.integrity.setText("File integrity & hashes")
        self.integrity.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.integrity.setArrowType(Qt.ArrowType.RightArrow)
        self.integrity.setCheckable(True)
        self.integrity.toggled.connect(self._toggle_integrity)
        self.integrity_header = QWidget()
        integrity_header = QHBoxLayout(self.integrity_header)
        integrity_header.setContentsMargins(0, 0, 0, 0)
        integrity_header.addWidget(self.integrity)
        integrity_header.addStretch(1)
        self.integrity_labels = self._overview_label("apkOverviewMuted")
        self.integrity_labels.setWordWrap(False)
        self.integrity_labels.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        integrity_header.addWidget(self.integrity_labels)
        layout.addWidget(self.integrity_header)
        self.hash_panel = QWidget()
        hashes = QGridLayout(self.hash_panel)
        hashes.setContentsMargins(0, 0, 0, 0)
        hashes.setColumnStretch(0, 1)
        self.hash_rows = {}
        for index, key in enumerate(("sha256", "sha1", "md5")):
            label = QLabel({"sha256": "SHA-256", "sha1": "SHA-1", "md5": "MD5"}[key])
            label.setObjectName("apkOverviewMuted")
            value = QLineEdit()
            value.setReadOnly(True)
            value.setObjectName("apkHashValue")
            value.setFont(QFont("Consolas", 10))
            value.setAccessibleName(label.text())
            copy = QToolButton()
            copy.setObjectName("apkInspectorCopy")
            copy.setIcon(line_icon("copy", "#8799b0"))
            copy.setIconSize(QSize(16, 16))
            copy.setFixedSize(26, 26)
            copy.setAccessibleName(f"Copy {key.upper()}")
            copy.setToolTip(f"Copy {label.text()}")
            copy.clicked.connect(lambda _checked=False, value=value: QApplication.clipboard().setText(value.text()))
            hashes.addWidget(label, index * 2, 0, 1, 2)
            hashes.addWidget(value, index * 2 + 1, 0)
            hashes.addWidget(copy, index * 2 + 1, 1)
            self.hash_rows[key] = (label, value, copy)
        self.hash_panel.hide()
        self.integrity_header.hide()
        layout.addWidget(self.hash_panel)
        layout.addStretch()
        return scroll

    def _toggle_integrity(self, expanded: bool) -> None:
        self.integrity.setArrowType(Qt.ArrowType.DownArrow if expanded else Qt.ArrowType.RightArrow)
        self.hash_panel.setVisible(expanded and not self.integrity.isHidden())

    def _build_sections(self, layout: QVBoxLayout) -> None:
        self.sections = QListWidget(self)
        self.sections.setObjectName("apkSections")
        self.sections.setAccessibleName("APK report sections")
        self.sections.setMinimumWidth(145)
        self.sections.setMaximumWidth(215)
        self.inspector = MasterDetailView()
        self.inspector.openArtifact.connect(self._open_related_file)
        self.inspector.openSection.connect(self.select_report_section)
        self.details = self.inspector.text
        self.section_groups = {
            "Summary": ("Overview", "Findings"),
            "Configuration": ("Permissions", "Certificate", "Manifest", "Network", "Components"),
            "Code and Binaries": ("Code Analysis", "Binary / NDK", "API", "Strings", "Secrets"),
            "Indicators": ("Malware Perms", "APKID", "Behaviour", "NIAP", "Perm Mapping",
                            "Trackers", "URLs / Domains / Email", "SBOM", "iOS"),
            "Files and Data": ("Files", "Raw JSON"),
        }
        positions = {self.tabs.tabText(index): index for index in range(self.tabs.count())}
        self.section_rows = {}
        for group, sections in self.section_groups.items():
            header = QListWidgetItem(group.upper())
            header.setFlags(Qt.ItemFlag.NoItemFlags)
            font = header.font()
            font.setBold(True)
            header.setFont(font)
            self.sections.addItem(header)
            for label in sections:
                index = positions[label]
                item = QListWidgetItem(label)
                item.setData(Qt.ItemDataRole.UserRole, index)
                self.section_rows[index] = self.sections.count()
                self.sections.addItem(item)

        self.tabs.tabBar().hide()
        header = ReportContextHeader(self.breadcrumb, self.history_row)
        self.report_heading = header.heading
        self.section_heading = header.title
        layout.insertWidget(0, header)

        self.filter_stack = QStackedWidget()
        self.filter_stack.addWidget(QWidget())
        self.section_filters: dict[QWidget, ReportFilters] = {}
        self.finding_metrics = QWidget()
        self.finding_metrics.setObjectName("apkFindingMetrics")
        metrics = QHBoxLayout(self.finding_metrics)
        metrics.setContentsMargins(10, 6, 0, 6)
        self.finding_counts = {}
        for key, title, style in (
            ("total", "Total results", "Total"), ("high", "High", "High"),
            ("warning", "Warning", "Warning"), ("hotspot", "Hotspot", "Hotspot"),
            ("info", "Info", "FindingInfo"), ("secure", "Secure", "Secure"),
        ):
            column = QVBoxLayout()
            column.setSpacing(2)
            count = self._overview_label(f"apkMetric{style}")
            column.addWidget(count)
            caption = QLabel(title)
            caption.setObjectName("apkFindingMetricLabel")
            column.addWidget(caption)
            metrics.addLayout(column, 1)
            self.finding_counts[key] = count
        layout.addWidget(self.finding_metrics)
        filter_columns = {
            self.t_findings: (("Severities", 0), ("Categories", 1)),
            self.t_perms: (("Statuses", 1),), self.t_cert: (("Severities", 0),),
            self.t_manifest: (("Severities", 0),), self.t_network: (("Severities", 0),),
            self.t_components: (("Types", 0),), self.t_code: (("Severities", 0),),
            self.t_behaviour: (("Severities", 0),), self.t_strings: (("Sources", 0),),
            self.t_malware: (("Categories", 0),), self.t_urls: (("Types", 0),),
            self.t_trackers: (("Categories", 1),), self.t_ios: (("Sections", 0),),
        }
        for index in range(self.tabs.count()):
            table = self.tabs.widget(index)
            if isinstance(table, AnalysisTable | SearchableInventory):
                filters = ReportFilters(
                    filter_columns.get(table, ()), lambda table=table: self._filter_report(table)
                )
                filters.search.setPlaceholderText(f"Search {self.tabs.tabText(index).lower()}...")
                if table is self.t_findings:
                    filters.fields[0].setMinimumWidth(92)
                    filters.fields[1].setMinimumWidth(94)
                self.filter_stack.addWidget(filters)
                self.section_filters[table] = filters
                table.selectionModel().selectionChanged.connect(self._show_row_detail)
                table.clicked.connect(self._reopen_row_detail)

        self.certificate_panel = QWidget()
        cert_layout = QVBoxLayout(self.certificate_panel)
        cert_layout.setContentsMargins(0, 0, 0, 0)
        certificate_heading = QLabel("Certificate information")
        certificate_heading.setObjectName("apkOverviewHeading")
        cert_layout.addWidget(certificate_heading)
        self.certificate_metadata = MetadataView(tuple(apk_report.CERTIFICATE_FIELDS))
        cert_layout.addWidget(self.certificate_metadata)
        schemes_heading = QLabel("Signature schemes")
        schemes_heading.setObjectName("apkOverviewHeading")
        cert_layout.addWidget(schemes_heading)
        schemes = QGridLayout()
        self.certificate_schemes = {}
        for index, scheme in enumerate(apk_report.SIGNATURE_SCHEMES):
            label = self._overview_label("apkOverviewMuted", selectable=True)
            schemes.addWidget(label, index // 3, index % 3)
            self.certificate_schemes[scheme] = label
        cert_layout.addLayout(schemes)
        full_text = QHBoxLayout()
        self.certificate_toggle = QToolButton()
        self.certificate_toggle.setObjectName("apkDetailLink")
        self.certificate_toggle.setText("Full certificate text")
        self.certificate_toggle.setCheckable(True)
        self.certificate_toggle.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.certificate_toggle.setArrowType(Qt.ArrowType.RightArrow)
        full_text.addWidget(self.certificate_toggle)
        full_text.addStretch(1)
        self.certificate_copy = QPushButton("Copy")
        self.certificate_copy.setObjectName("apkFindingLink")
        self.certificate_copy.setAccessibleName("Copy full certificate text")
        self._certificate_text = ""
        self.certificate_copy.clicked.connect(
            lambda: QApplication.clipboard().setText(self._certificate_text)
        )
        full_text.addWidget(self.certificate_copy)
        cert_layout.addLayout(full_text)
        self.certificate_info = QPlainTextEdit()
        self.certificate_info.setReadOnly(True)
        self.certificate_info.setFont(QFont("Consolas", 10))
        self.certificate_info.setMaximumHeight(170)
        self.certificate_info.hide()
        cert_layout.addWidget(self.certificate_info)
        self.certificate_toggle.toggled.connect(self._toggle_certificate)
        signing_heading = QLabel("Signing findings")
        signing_heading.setObjectName("apkOverviewHeading")
        cert_layout.addWidget(signing_heading)
        self.certificate_panel.hide()
        layout.addWidget(self.certificate_panel)
        layout.addWidget(self.filter_stack)

        self.section_empty = self._overview_label("apkOverviewMuted")
        layout.addWidget(self.section_empty)
        report = QSplitter(Qt.Orientation.Horizontal)
        report.addWidget(self.tabs)
        report.addWidget(self.inspector)
        report.setStretchFactor(0, 3)
        report.setStretchFactor(1, 2)
        report.setSizes([650, 300])
        self.sections.hide()
        self.report_panel = report
        report.hide()
        report_area = QWidget()
        report_layout = QVBoxLayout(report_area)
        report_layout.setContentsMargins(0, 0, 0, 0)
        report_layout.addWidget(report)
        layout.addWidget(report_area, 1)
        self.sections.currentItemChanged.connect(self._select_section)
        self.tabs.currentChanged.connect(self._sync_section)
        self._sync_section(self.tabs.currentIndex())

    def _select_section(self, item: QListWidgetItem | None, *_previous) -> None:
        if item is not None:
            index = item.data(Qt.ItemDataRole.UserRole)
            if index is not None:
                self.tabs.setCurrentIndex(index)

    def select_report_section(self, section: str) -> None:
        for index in range(self.tabs.count()):
            if self.tabs.tabText(index) == section:
                self.tabs.setCurrentIndex(index)
                return

    def available_report_sections(self) -> set[str]:
        if self.loaded_report is None:
            return set()
        keys = {
            "Findings": ("appsec",), "Permissions": ("permissions",),
            "Certificate": ("certificate_analysis",), "Manifest": ("manifest_analysis",),
            "Network": ("network_security",),
            "Components": ("activities", "services", "receivers", "providers", "exported_activities"),
            "Code Analysis": ("code_analysis",), "Binary / NDK": ("binary_analysis",),
            "API": ("android_api",), "Strings": ("strings",), "Secrets": ("secrets",),
            "Malware Perms": ("malware_permissions",), "APKID": ("apkid",),
            "Behaviour": ("behaviour",), "NIAP": ("niap_analysis",),
            "Perm Mapping": ("permission_mapping",), "Trackers": ("trackers",),
            "URLs / Domains / Email": ("urls", "domains", "emails", "firebase_urls"),
            "SBOM": ("sbom",), "Files": ("files",),
            "iOS": ("info_plist", "ats_analysis", "binary_info", "macho_analysis",
                    "dylib_analysis", "framework_analysis", "appstore_details"),
        }
        available = {"Overview", "Raw JSON"}
        available.update(
            label for label, fields in keys.items()
            if any(field in self.loaded_report and self.loaded_report[field] is not None for field in fields)
        )
        file_name = self.result_target or str(self.loaded_report.get("file_name", ""))
        if Path(file_name).suffix.lower() == ".apk":
            available.discard("iOS")
        return available

    def _toggle_certificate(self, expanded: bool) -> None:
        self.certificate_toggle.setArrowType(Qt.ArrowType.DownArrow if expanded else Qt.ArrowType.RightArrow)
        self.certificate_info.setVisible(expanded)

    def _sync_section(self, index: int) -> None:
        section = self.tabs.tabText(index)
        page = self.tabs.widget(index)
        self.overview_controls.setVisible(section == "Overview")
        history_layout = self.overview_history if section == "Overview" else self.report_heading
        if history_layout.indexOf(self.history_row) < 0:
            if section == "Overview":
                history_layout.insertWidget(0, self.history_row)
            else:
                history_layout.addWidget(self.history_row)
            self.history_row.setVisible(bool(self.history.count()))
        self.section_heading.setText(section)
        self.section_heading.setVisible(section != "Overview")
        name = Path(self.path.text() or self.result_target).name
        if not name and self.loaded_report:
            name = str(self.loaded_report.get("file_name") or "")
        self.breadcrumb.setText(" / ".join(part for part in ("Applications", name, section) if part))
        self.sections.setCurrentRow(self.section_rows[index])
        filters = self.section_filters.get(page)
        self.finding_metrics.setVisible(page is self.t_findings and self.loaded_report is not None)
        self.filter_stack.setVisible(filters is not None)
        self.filter_stack.setCurrentWidget(filters or self.filter_stack.widget(0))
        self.certificate_panel.setVisible(page is self.t_cert)
        self.certificate_toggle.setVisible(bool(self._certificate_text))
        self.certificate_copy.setVisible(bool(self._certificate_text))
        self.section_empty.hide()
        if filters is not None:
            self._filter_report(page)
        elif page is self.json_view:
            self.json_view.show_report(self.loaded_report)
        elif page is self.files_page and not self.file_paths:
            self.section_empty.setText("The selected report contains no internal files.")
            self.section_empty.show()
        self._show_row_detail()

    def _filter_report(self, table: AnalysisTable | SearchableInventory) -> None:
        filters = self.section_filters[table]
        visible = table.apply_filter(filters)
        filters.set_count(visible, len(table.records))
        if self.tabs.currentWidget() is table:
            if table.records:
                message = "" if visible else "No results match the filters."
            else:
                message = "The selected report contains no entries for this section."
            self.section_empty.setText(message)
            self.section_empty.setVisible(bool(message))
            self._show_row_detail()

    def focus_report_search(self) -> bool:
        page = self.tabs.currentWidget()
        filters = self.section_filters.get(page)
        if not self.showing_applications:
            if page is self.json_view:
                self.json_view.find_controls.focus_search()
                return True
            field = filters.search if filters else self.file_search if page is self.files_page else None
            if field is not None:
                field.setFocus()
                field.selectAll()
                return True
        return False

    def _reopen_row_detail(self) -> None:
        if self.inspector.isHidden():
            self._show_row_detail()

    def _show_row_detail(self) -> None:
        table = self.tabs.currentWidget()
        if not isinstance(table, AnalysisTable | SearchableInventory):
            self.inspector.hide()
            return
        record = table.selected_record()
        if record is None:
            self.inspector.hide()
            return
        headers = table.source.headers if isinstance(table, SearchableInventory) else [
            table.horizontalHeaderItem(index).text() for index in range(table.columnCount())
        ]
        secret = table is self.t_secrets
        fields = dict(zip(headers, record.cells, strict=True))
        paths = [] if secret else self._related_paths(record, locations=table is self.t_permmap)
        if table is self.t_findings:
            data = apk_report.mapping(record.evidence)
            related = {
                "permissions": "Permissions", "certificate": "Certificate",
                "manifest": "Manifest", "network": "Network",
                "firebase": "URLs / Domains / Email", "trackers": "Trackers",
                "secrets": "Secrets",
            }.get(str(data.get("section") or "").casefold(), "")
            if related not in self.available_report_sections():
                related = ""
            description = data.get("description")
            self.inspector.show_record(
                "Finding Details", {"Title": fields["Issue"], "Severity": fields["Severity"],
                                    "Category": fields["Category"]},
                record.evidence, paths, description=description if isinstance(description, str) else None,
                related=related,
            )
        else:
            description = record.search_text if table is self.t_cert else None
            self.inspector.show_record(
                "Details", fields, record.evidence, paths, secret=secret, description=description,
            )

    def _related_paths(self, record: AnalysisRow, *, locations: bool = False) -> list[str]:
        evidence = record.evidence
        data = apk_report.mapping(evidence)
        files = evidence if locations else data.get("files")
        candidates = [data.get("path"), data.get("file")]
        if isinstance(files, dict):
            candidates.extend(files)
        elif isinstance(files, list):
            for entry in files:
                if isinstance(entry, dict):
                    candidates.extend((entry.get("path"), entry.get("file")))
                else:
                    candidates.append(entry)
        return sorted({path for path in candidates if isinstance(path, str) and path in self.file_paths})

    def _build_files_tab(self) -> QWidget:
        self.files_page = QWidget()
        layout = QVBoxLayout(self.files_page)
        layout.setContentsMargins(0, 0, 0, 0)
        splitter = QSplitter(Qt.Orientation.Horizontal)
        browser = QWidget()
        tree_layout = QVBoxLayout(browser)
        tree_layout.setContentsMargins(0, 0, 0, 0)
        explorer_header_widget = QWidget()
        explorer_header_widget.setObjectName("artifactToolbar")
        explorer_header_widget.setMinimumHeight(32)
        explorer_header = QHBoxLayout(explorer_header_widget)
        explorer_header.setContentsMargins(6, 2, 3, 2)
        explorer_header.addWidget(QLabel("Internal files"), 1)
        tree_layout.addWidget(explorer_header_widget)
        self.file_search = QLineEdit()
        self.file_search.setPlaceholderText("Filter files…")
        self.file_search.setClearButtonEnabled(True)
        self.file_filter_timer = QTimer(self.files_page)
        self.file_filter_timer.setSingleShot(True)
        self.file_filter_timer.setInterval(180)
        self.file_filter_timer.timeout.connect(self._rebuild_file_tree)
        self.file_search.returnPressed.connect(self._rebuild_file_tree)
        self.file_search.textChanged.connect(self._schedule_file_filter)
        file_filter_row = QHBoxLayout()
        file_filter_row.setContentsMargins(6, 0, 6, 0)
        file_filter_row.addWidget(self.file_search)
        tree_layout.addLayout(file_filter_row)
        self.file_tree = QTreeWidget()
        self.file_tree.setHeaderLabels(["Internal files"])
        self.file_tree.setHeaderHidden(True)
        self.file_tree.setIndentation(15)
        self.file_tree.setUniformRowHeights(True)
        tree_layout.addWidget(self.file_tree, 1)
        preview = QWidget()
        preview_layout = QVBoxLayout(preview)
        preview_layout.setContentsMargins(0, 0, 0, 0)
        self.viewer = ArtifactViewer()
        self.viewer.setPlaceholderText("Select a file to view its contents.")
        toolbar_widget = QWidget()
        toolbar_widget.setObjectName("artifactToolbar")
        toolbar = QHBoxLayout(toolbar_widget)
        toolbar.setContentsMargins(7, 2, 4, 2)
        self.file_title = self._overview_label("apkOverviewHeading")
        toolbar.addWidget(self.file_title, 1)
        self.file_find = ViewerSearchBar(self.viewer, self.files_page)
        self.find_file_content = QPushButton("Find")
        self.find_file_content.clicked.connect(self.file_find.focus_search)
        self.wrap_file = QPushButton("Wrap")
        self.wrap_file.setCheckable(True)
        self.wrap_file.toggled.connect(lambda enabled: self.viewer.setLineWrapMode(
            QPlainTextEdit.LineWrapMode.WidgetWidth if enabled else QPlainTextEdit.LineWrapMode.NoWrap
        ))
        self.copy_file = QPushButton("Copy")
        self.copy_file.clicked.connect(self._copy_file_preview)
        self.copy_file_path = QPushButton("Copy Path")
        self.copy_file_path.clicked.connect(lambda: QApplication.clipboard().setText(self._preview_path))
        self.save_file = QPushButton("Save File")
        self.save_file.clicked.connect(self._save_file)
        self.go_offset = QPushButton("Go to offset")
        self.go_offset.clicked.connect(self._go_to_offset)
        self.image_zoom = QComboBox()
        self.image_zoom.setAccessibleName("Image zoom")
        for percent in (50, 75, 100, 125, 150, 200):
            self.image_zoom.addItem(f"{percent}%", percent)
        self.image_zoom.setCurrentIndex(2)
        self.image_zoom.currentIndexChanged.connect(self._zoom_image)
        for control in (self.find_file_content, self.wrap_file, self.go_offset, self.image_zoom, self.copy_file,
                        self.copy_file_path, self.save_file):
            toolbar.addWidget(control)
        preview_layout.addWidget(toolbar_widget)
        self.file_context = self._overview_label("apkOverviewMuted", selectable=True)
        preview_layout.addWidget(self.file_context)
        self.file_preview_notice = self._overview_label("apkPreviewWarning")
        self.file_preview_notice.hide()
        preview_layout.addWidget(self.file_preview_notice)
        preview_layout.addWidget(self.file_find)
        self.file_viewers = QStackedWidget()
        self.file_viewers.addWidget(self.viewer)
        self.hex_viewer = HexViewer()
        self.file_viewers.addWidget(self.hex_viewer)
        self.image_viewer = QScrollArea()
        self.image_viewer.setWidgetResizable(False)
        self.image_viewer.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.image_label = QLabel()
        self.image_viewer.setWidget(self.image_label)
        self.file_viewers.addWidget(self.image_viewer)
        self._preview_path = ""
        self._preview_size = 0
        self._preview_image = QPixmap()
        self._set_preview_controls("")
        preview_layout.addWidget(self.file_viewers, 1)
        splitter.addWidget(browser)
        splitter.addWidget(preview)
        splitter.setSizes([240, 720])
        layout.addWidget(splitter)
        self.file_tree.itemSelectionChanged.connect(self._open_file)
        self.file_tree.itemExpanded.connect(self._expand_file_folder)
        return self.files_page

    # -- actions ---------------------------------------------------------

    def showEvent(self, event) -> None:  # noqa: N802 - Qt override
        super().showEvent(event)
        if self.showing_applications:
            self._refresh_applications()
        elif self.loaded_report is None and self._history_request is None:
            self._load_history(0)

    def set_engine_available(self, available: bool) -> None:
        self.readiness.setVisible(not available)
        self.engine_btn.setVisible(not available)

    def refresh_targets(self) -> None:
        project = self.host.current_project
        path = target_path(self.path.text())
        context = (project.id if project else "", path)
        context_changed = context != self._target_context
        if context_changed:
            self._target_context = context
            self._history_request = None
            self._displayed_history = None
            self.loaded_report = None
            self.result_target = ""
            self._hash = None
            self._fill_files([])
            self.json_view.show_report(None)
            self.certificate_info.clear()
            self._certificate_text = ""
            for filters in self.section_filters.values():
                filters.search.clear()
                for field in filters.fields.values():
                    previous = field.blockSignals(True)
                    field.setCurrentIndex(0)
                    field.blockSignals(previous)
            self.integrity.setChecked(False)
            self.report_panel.setVisible(bool(path))
            self.select_report_section("Overview")
            self.log_panel.setVisible(context == self._log_context)
            self.summary.show()
            self.summary.setText(
                "Select Analyze to scan this application." if path
                else "Add an APK to start an analysis."
            )
            self.resultsChanged.emit()

        target = self.host._target_for({"apk"}, path)
        if context_changed or self.loaded_report is None:
            self._fill_overview(None)
        stored = self.host.project_store.get(project.id) if project and target else None
        self.history.clear()
        scans = [
            scan for scan in reversed(stored.scans)
            if scan.target_id == target.id and scan.engine == "sast" and scan.report_file
        ] if stored and target else []
        self._history_hashes = {scan.report_file: str(scan.summary.get("scan_hash") or "") for scan in scans}
        for scan in scans:
            self.history.add_scan(scan.id, scan.created_at, scan.report_file)
        self.history.setCurrentIndex(self.history.findData(self._displayed_history))
        self.history_row.setVisible(bool(scans))
        self.scan_btn.setEnabled(bool(path) and not self._running)
        if context_changed or self.scan_btn.text() != "Retry":
            self.scan_btn.setText("Reanalyze" if scans else "Analyze")
        if self.showing_applications and self.isVisible():
            self._refresh_applications()
        elif context_changed and self.isVisible():
            self._load_history(0)

    def _load_history(self, index: int) -> None:
        relative = self.history.itemData(index)
        self.history.setCurrentIndex(self.history.findData(self._displayed_history))
        project_id, path = self._target_context
        if not relative or not project_id:
            return
        directory = self.host.project_store.project_dir(project_id)
        filename = (directory / relative).resolve()
        if not filename.is_relative_to(directory.resolve()):
            return
        request = self._history_request = object()
        expected_hash = self._history_hashes.get(relative)

        def read_snapshot() -> dict:
            report = json.loads(filename.read_text(encoding="utf-8"))
            if not isinstance(report, dict) or (
                expected_hash and report.get("hash") and report["hash"] != expected_hash
            ):
                raise EngineError("sast", "The saved report does not match this scan.")
            return report

        def show(report: dict) -> None:
            if request is self._history_request:
                self._displayed_history = relative
                self._populate(report, path, report.get("hash"), preserve_section=True)
                self.history.setCurrentIndex(self.history.findData(relative))

        def failed(error: str) -> None:
            if request is self._history_request:
                message = f"Could not open saved analysis: {error}"
                self.summary.setText(message)
                self.summary.show()
                self.host.status(message, 8000)

        self.host.submit(
            read_snapshot,
            quiet=True, on_result=show, on_error=failed,
        )

    def add_package(self) -> None:
        if self.host.current_project is not None:
            self.host.add_explorer_target("apk", select=False)
            return
        path, _ = QFileDialog.getOpenFileName(
            self, "Select application", "", "Mobile apps (*.apk *.ipa)"
        )
        if path:
            self.host._link_target("apk", path)
            self._refresh_applications()
            self.resultsChanged.emit()

    def _scan(self) -> None:
        self.run_analysis()

    def run_analysis(self, *, assessment: bool = False) -> None:
        project_id, path = self._target_context
        if self._running:
            return
        if not path or not Path(path).is_file():
            self.summary.setText("Choose an existing application before starting the analysis.")
            self.summary.show()
            self.host.status("Choose an existing application before starting the analysis.", 5000)
            return
        target = self.host._target_for({"apk"}, path)
        if project_id and target is None:
            self.summary.setText("Add this application to the project before analyzing it.")
            self.summary.show()
            self.host.status(self.summary.text(), 5000)
            return
        target_id = target.id if target else ""
        started_at = datetime.now(UTC).isoformat()
        reanalyze = bool(self.history.count())
        self._history_request = None
        self._running = True
        self.scan_btn.setEnabled(False)
        self.summary.hide()
        name = Path(path).name
        self._log_context = (project_id, path)
        self.analysis_log.setPlainText(f"Analysis started for {name}.")
        self.log_panel.show()
        self.host.status(f"Analyzing {name}...")
        result = {}

        def work() -> dict:
            engine = self.host.engine("sast")
            self.analysisProgress.emit("Running MobSF static analysis.")
            summary = engine.scan(path, re_scan=reanalyze)
            scan_hash = summary.get("hash")
            if not scan_hash:
                raise EngineError("sast", "The analysis did not return a report identifier.")
            self.analysisProgress.emit("Loading the analysis report.")
            report = engine.report(scan_hash)
            if not isinstance(report, dict) or (report.get("hash") and report["hash"] != scan_hash):
                raise EngineError("sast", "The returned report does not match this scan.")
            saved = ""
            if project_id and target_id:
                self.analysisProgress.emit("Saving the analysis report to the project.")
                saved = self.host._record_sast_scan(
                    project_id, target_id, report, scan_hash, started_at=started_at,
                ).report_file
            result.update(report=report, scan_hash=scan_hash, saved=saved)
            if assessment:
                self.analysisProgress.emit("Generating the assessment PDF.")
                destination = self.host.config.reports_dir / f"static-{uuid4().hex}.pdf"
                summary["report"] = str(generate_static_report(report, "pdf", destination))
            return summary

        def done(summary: dict) -> None:
            self._running = False
            self.analysis_log.appendPlainText("Analysis complete.")
            self.host._refresh_project_views()
            if (project_id, path) == self._target_context and self._history_request is None:
                self._displayed_history = result["saved"]
                self.history.setCurrentIndex(self.history.findData(self._displayed_history))
                self._populate(result["report"], path, result["scan_hash"])
                if summary.get("report"):
                    self.artifactSaved.emit(path, summary["report"])
                    self.host.status(f"Assessment PDF saved: {summary['report']}", 12000)
            else:
                self.host.status(f"Analysis complete: {name}. See Activity.", 8000)

        def failed(error: str) -> None:
            self._running = False
            message = "PDF export failed" if result else "Analysis failed"
            self.analysis_log.appendPlainText(f"{message}: {error}")
            self.host._refresh_project_views()
            if (project_id, path) == self._target_context and self._history_request is None:
                if result:
                    self._displayed_history = result["saved"]
                    self.history.setCurrentIndex(self.history.findData(self._displayed_history))
                    self._populate(result["report"], path, result["scan_hash"])
                else:
                    self.summary.hide()
                    self.scan_btn.setText("Retry")
            self.host.status(f"{message}: {name}", 8000)

        label = "One-Step" if assessment else "SAST scan"
        self.host.submit(work, on_result=done, on_error=failed,
                         label=f"{label}: {name}", params={"app": path})

    def _populate(
        self, ctx: dict, submitted_target: str = "", scan_hash: str | None = None,
        *, preserve_section: bool = False,
    ) -> None:
        current_section = self.tabs.tabText(self.tabs.currentIndex())
        self.loaded_report = ctx
        self.result_target = submitted_target
        self._hash = scan_hash
        self.report_panel.show()
        self.summary.hide()
        self.scan_btn.setEnabled(bool(self.path.text()) and not self._running)
        self.scan_btn.setText("Reanalyze")
        appsec = apk_report.mapping(ctx.get("appsec"))
        self._fill_overview(ctx)
        self._fill_files(apk_report.sequence(ctx.get("files")))
        self.json_view.show_report(None)
        cert = apk_report.mapping(ctx.get("certificate_analysis"))
        self._certificate_text = readable(cert.get("certificate_info"))
        self.certificate_info.setPlainText(self._certificate_text)
        fields, schemes = apk_report.certificate_metadata(self._certificate_text)
        for name, (row, label) in self.certificate_metadata.rows.items():
            label.setText(fields.get(name, ""))
            row.setVisible(bool(label.text()))
        for scheme, label in self.certificate_schemes.items():
            label.setText(f"{scheme.upper()}   {schemes[scheme]}")
        self.certificate_toggle.setChecked(False)
        projections = (
            (self.t_findings, apk_report.findings, 0), (self.t_perms, apk_report.permissions, 1),
            (self.t_cert, apk_report.certificate, 0), (self.t_manifest, apk_report.manifest, 0),
            (self.t_network, apk_report.network, 0), (self.t_components, apk_report.components, None),
            (self.t_code, apk_report.code, 0), (self.t_binary, apk_report.binary, None),
            (self.t_api, apk_report.api, None), (self.t_strings, apk_report.strings, None),
            (self.t_secrets, apk_report.secrets, None), (self.t_malware, apk_report.malware, None),
            (self.t_apkid, apk_report.apkid, None), (self.t_behaviour, apk_report.behaviour, 0),
            (self.t_niap, apk_report.niap, None), (self.t_permmap, apk_report.permission_mapping, None),
            (self.t_trackers, apk_report.trackers, None), (self.t_urls, apk_report.endpoints, None),
            (self.t_sbom, apk_report.sbom, None), (self.t_ios, apk_report.ios, None),
        )
        for table, project_rows, severity in projections:
            rows = project_rows(ctx)
            if isinstance(table, AnalysisTable):
                table.fill(rows, sev_col=severity)
            else:
                table.fill(rows)
            filters = self.section_filters[table]
            filters.update_values([row.cells for row in rows])
            self._filter_report(table)
        for key, label in self.finding_counts.items():
            if key == "total":
                label.setText(str(len(self.t_findings.records)))
            else:
                entries = appsec.get(key)
                label.setText(str(len(entries)) if isinstance(entries, list) else "—")
        section = current_section if preserve_section and current_section in self.available_report_sections() else "Overview"
        self.select_report_section(section)
        self._sync_section(self.tabs.currentIndex())
        self.resultsChanged.emit()
        score = appsec.get("security_score")
        self.host.status(f"Analysis complete: score {score}/100" if score is not None else "Analysis complete", 8000)

    def export_report(self) -> None:
        report = self.loaded_report
        if report is None:
            return
        result_target = self.result_target
        name = Path(result_target or str(report.get("file_name") or "analysis")).stem
        filename, selected = QFileDialog.getSaveFileName(
            self, "Export APK Analysis", f"{name}.pdf", "PDF report (*.pdf);;Raw report (*.json)"
        )
        if not filename:
            return
        suffix = ".json" if selected.startswith("Raw") else ".pdf"
        if suffix == ".json" and not confirm_raw_export(self):
            return
        destination = Path(filename)
        if destination.suffix.lower() != suffix:
            destination = destination.with_suffix(suffix)

        def work() -> Path:
            if suffix == ".pdf":
                return generate_static_report(report, "pdf", destination)
            destination.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
            return destination

        def exported(path: Path) -> None:
            self.host.status(f"Report exported: {path}", 8000)
            self.artifactSaved.emit(result_target, str(path))

        self.host.submit(work, on_result=exported,
                         on_error=lambda e: self.host.status(f"Export failed: {e}", 8000))

    # -- table population ------------------------------------------------

    def _fill_overview(self, report: dict | None) -> None:
        path = self.path.text()
        target = self.host._target_for({"apk"}, path)
        selected_name = Path(path or self.result_target).name
        data = report if report is not None else (target.metadata if target else {})
        app_name = data.get("app_name")
        package = str(data.get("package_name") or "")
        file_name = str(data.get("file_name") or selected_name)
        version_name, version_code = data.get("version_name"), data.get("version_code")
        version = str(version_name) if version_name not in (None, "") else ""
        if version_code not in (None, ""):
            version = f"{version} ({version_code})" if version else str(version_code)
        size = data.get("size")
        if isinstance(size, int):
            size = self._package_metadata("", size)
        elif report is None and size in (None, "") and target:
            size = self._package_metadata("", target.size)
        self.breadcrumb.setText(f"Applications / {selected_name or file_name} / Overview")
        self.overview_name.setText(str(app_name or file_name))
        self.overview_package.setText(package)
        self.overview_package.setVisible(bool(package))
        platform = {"apk": "Android", "ipa": "iOS"}.get(str(data.get("scan_type") or data.get("app_type") or ""), "")
        self.overview_version.setText("  ·  ".join(
            part for part in (f"Version {version}" if version else "", platform, str(size or "")) if part
        ))
        self.overview_version.setVisible(bool(self.overview_version.text()))
        self.overview_icon.setPixmap(self._overview_icon(data))

        values = {
            "Application name": app_name, "Package identifier": package, "Version": version,
            "Minimum SDK": data.get("min_sdk"), "Target SDK": data.get("target_sdk"),
            "Maximum SDK": data.get("max_sdk"), "Main activity": data.get("main_activity"),
            "File name": file_name, "File size": size,
        }
        for name, (row, value) in self.information_rows.items():
            field = values[name]
            available = field not in (None, "")
            row.setVisible(available or (report is not None and name != "Maximum SDK"))
            value.setText(str(field) if available else "—")

        appsec = apk_report.mapping(data.get("appsec")) if report is not None else {}
        self.security_summary.setVisible(bool(appsec))
        score = appsec.get("security_score")
        self.security_values["Security score"].setText(f"{score}/100" if score is not None else "—")
        valid_score = type(score) in (int, float) and 0 <= score <= 100
        self.score_indicator.setVisible(valid_score)
        if valid_score:
            self.score_indicator.setValue(round(score * 10))
        self.view_findings.setVisible("Findings" in self.available_report_sections())
        for name, severity in (("High", "high"), ("Warnings", "warning"), ("Info", "info")):
            findings = appsec.get(severity)
            self.security_values[name].setText(str(len(findings)) if isinstance(findings, list) else "—")

        available_hashes = []
        for key, (label, value, copy) in self.hash_rows.items():
            content = str(data.get(key) or "") if report is not None else ""
            value.setText(content)
            if content:
                available_hashes.append(label.text())
            for widget in (label, value, copy):
                widget.setVisible(bool(content))
        self.integrity_labels.setText(" · ".join(available_hashes))
        self.integrity.setVisible(bool(available_hashes))
        self.integrity_header.setVisible(bool(available_hashes))
        self._toggle_integrity(self.integrity.isChecked())

    def _overview_icon(self, data: dict) -> QPixmap:
        icon_path = data.get("icon_path")
        if isinstance(icon_path, str) and icon_path:
            workspace = self.host.config.workspace.resolve()
            relative = Path(icon_path.lstrip("/"))
            candidates = (Path(icon_path), workspace / relative, workspace / "mobsf_home" / relative,
                          workspace / "mobsf_home" / "downloads" / relative.name)
            for candidate in candidates:
                try:
                    path = candidate.resolve()
                    if not path.is_relative_to(workspace) or path.suffix.lower() not in {".png", ".jpg", ".webp"}:
                        continue
                    reader = QImageReader(str(path))
                    size = reader.size()
                    if size.isValid():
                        reader.setScaledSize(size.scaled(QSize(38, 38), Qt.AspectRatioMode.KeepAspectRatio))
                        pixmap = QPixmap.fromImage(reader.read())
                        if not pixmap.isNull():
                            return pixmap
                except (OSError, RuntimeError, ValueError):
                    continue
        return line_icon("android", "#6eb6bc").pixmap(34, 34)

    def _fill_files(self, files: list[str]) -> None:
        self.file_paths = {path for path in files if isinstance(path, str) and path}
        self._rebuild_file_tree()

    def _schedule_file_filter(self, text: str) -> None:
        if text:
            self.file_filter_timer.start()
        else:
            self._rebuild_file_tree()

    def _rebuild_file_tree(self) -> None:
        self.file_filter_timer.stop()
        self._file_request = None
        self._clear_file_preview()
        self.file_tree.clear()
        query = self.file_search.text().strip().casefold()
        self._file_branches = {}
        for path in self.file_paths:
            if not query or query in path.casefold():
                branch = self._file_branches
                for part in path.split("/"):
                    branch = branch.setdefault(part, {})
                branch[None] = path
        self._add_file_nodes(self.file_tree, self._file_branches)
        if query:
            root = self.file_tree.invisibleRootItem()
            pending = [root.child(index) for index in range(root.childCount())]
            for _ in range(250):
                if not pending:
                    break
                item = pending.pop()
                item.setExpanded(True)
                pending.extend(item.child(index) for index in range(item.childCount()))

    def _add_file_nodes(self, parent, branch: dict) -> None:
        for name in sorted((key for key in branch if key is not None),
                           key=lambda key: (None in branch[key], key.casefold())):
            children = branch[name]
            item = QTreeWidgetItem(parent, [name])
            path = children.get(None)
            item.setData(0, Qt.ItemDataRole.UserRole, path)
            item.setIcon(0, file_type_icon(name, folder=path is None))
            if children.keys() - {None}:
                item.setChildIndicatorPolicy(QTreeWidgetItem.ChildIndicatorPolicy.ShowIndicator)

    def _expand_file_folder(self, item: QTreeWidgetItem) -> None:
        if item.childCount():
            return
        names = []
        node = item
        while node is not None:
            names.append(node.text(0))
            node = node.parent()
        branch = self._file_branches
        for name in reversed(names):
            branch = branch[name]
        self._add_file_nodes(item, branch)

    def _open_related_file(self, path: str) -> None:
        if path not in self.file_paths:
            return
        self.select_report_section("Files")
        if self.file_search.text():
            self.file_search.clear()
        parent = self.file_tree.invisibleRootItem()
        for part in path.split("/"):
            item = next((parent.child(i) for i in range(parent.childCount()) if parent.child(i).text(0) == part), None)
            if item is None:
                return
            item.setExpanded(True)
            parent = item
        if self.file_tree.currentItem() is parent:
            self._open_file()
        else:
            self.file_tree.setCurrentItem(parent)

    def _open_file(self) -> None:
        self._file_request = None
        items = self.file_tree.selectedItems()
        path = items[0].data(0, Qt.ItemDataRole.UserRole) if items else None
        if not path or not self._hash:
            self._clear_file_preview()
            return
        self._load_file_preview(path)

    def _clear_file_preview(self, path: str = "", status: str = "") -> None:
        self._preview_path = path
        self._preview_size = 0
        self._preview_image = QPixmap()
        self.image_label.clear()
        self.hex_viewer.bytes_model.update_bytes(b"", 0)
        self.file_title.setText(Path(path).name if path else "File preview")
        self.file_context.setText(f"{path}  ·  {status}" if path and status else path)
        self.file_preview_notice.hide()
        self.file_find.dismiss(focus_editor=False)
        self.file_viewers.setCurrentWidget(self.viewer)
        self.viewer.set_artifact("")
        self._set_preview_controls("")

    def _load_file_preview(self, path: str, *, offset: int | None = None) -> None:
        if path not in self.file_paths or not self._hash:
            return
        request = self._file_request = object()
        report, scan_hash = self.loaded_report, self._hash
        self._clear_file_preview(path, "Loading preview…")

        def show(result: dict) -> None:
            if self._file_request is request and self.loaded_report is report and result.get("path") == path:
                self._show_file(result)

        def failed(error: str) -> None:
            if self._file_request is request and self.loaded_report is report:
                self._clear_file_preview(path, "Preview unavailable")
                self._preview_warning(f"Cannot open: {error}")

        self.host.submit(
            lambda: artifact_io.preview(self.host.config.workspace, scan_hash, path, offset=offset),
            on_result=show, on_error=failed, quiet=True,
        )

    def _show_file(self, result: dict) -> None:
        path = str(result.get("path") or "")
        self._preview_path = path
        self._preview_size = int(result.get("size") or 0)
        language = Path(path).suffix.lower().lstrip(".")
        mode, label = "text", language.upper() if language in {"xml", "json", "java", "kt", "js", "ts"} else "Text"
        if "image" in result:
            dimensions = self._show_image(result["image"])
            mode, label = ("image", dimensions) if dimensions else ("", "Image preview unavailable")
        elif result.get("decoded") == "android-binary-xml":
            language = "xml"
            label = "Decoded Android XML"
        elif result.get("binary"):
            mode, label = "hex", "DEX binary" if language == "dex" else "Binary"
            self.file_viewers.setCurrentWidget(self.hex_viewer)
            data = result.get("data", b"")
            offset = result.get("offset", 0)
            self.hex_viewer.bytes_model.update_bytes(data, offset)
            if result.get("truncated"):
                self._preview_warning(
                    f"Preview truncated · bytes 0x{offset:X}–0x{offset + len(data) - 1:X} are displayed."
                )
        if mode == "text":
            self.file_viewers.setCurrentWidget(self.viewer)
            content = result.get("content", "")
            if (language == "xml" and not content.lstrip().startswith("<")) or (
                language == "json" and not result.get("truncated") and not self._is_json(content)
            ):
                language, label = "", "Text"
            self.viewer.set_artifact(content, language)
            if result.get("truncated"):
                self._preview_warning("Preview truncated · only part of the text is displayed.")
        self.file_title.setText(Path(path).name)
        self.file_context.setText(f"{path}  ·  {self._preview_size:,} bytes  ·  {label}  ·  Read only")
        self._set_preview_controls(mode, can_save=True)

    @staticmethod
    def _is_json(content: str) -> bool:
        try:
            json.loads(content)
        except (ValueError, RecursionError):
            return False
        return True

    def _preview_warning(self, text: str) -> None:
        self.file_preview_notice.setText(text)
        self.file_preview_notice.show()

    def _set_preview_controls(self, mode: str, *, can_save: bool = False) -> None:
        self.find_file_content.setVisible(mode == "text")
        self.wrap_file.setVisible(mode == "text")
        self.go_offset.setVisible(mode == "hex" and self._preview_size > 0)
        self.image_zoom.setVisible(mode == "image")
        self.copy_file.setVisible(mode in {"text", "hex"})
        self.copy_file_path.setEnabled(bool(self._preview_path))
        self.save_file.setEnabled(can_save)

    def _show_image(self, data: bytes) -> str:
        buffer = QBuffer()
        buffer.setData(QByteArray(data))
        buffer.open(QIODevice.OpenModeFlag.ReadOnly)
        reader = QImageReader(buffer)
        size = reader.size()
        image_format = bytes(reader.format())
        if (image_format not in {b"png", b"jpeg", b"webp"} or not size.isValid()
                or size.width() * size.height() > 16_000_000):
            self._preview_warning("Image preview unavailable for this format or size.")
            return ""
        if max(size.width(), size.height()) > 1600:
            reader.setScaledSize(size.scaled(QSize(1600, 1600), Qt.AspectRatioMode.KeepAspectRatio))
        self._preview_image = QPixmap.fromImage(reader.read())
        if self._preview_image.isNull():
            self._preview_warning("The image could not be decoded.")
            return ""
        self.file_viewers.setCurrentWidget(self.image_viewer)
        self._zoom_image()
        return f"{image_format.decode('ascii').upper()} image · {size.width()} × {size.height()} px"

    def _zoom_image(self) -> None:
        if not self._preview_image.isNull():
            scale = self.image_zoom.currentData() / 100
            image = self._preview_image.scaled(self._preview_image.size() * scale,
                                               Qt.AspectRatioMode.KeepAspectRatio,
                                               Qt.TransformationMode.SmoothTransformation)
            self.image_label.setPixmap(image)
            self.image_label.resize(image.size())

    def _copy_file_preview(self) -> None:
        if self.file_viewers.currentWidget() is self.hex_viewer:
            self.hex_viewer.copy_selection()
        else:
            cursor = self.viewer.textCursor()
            value = cursor.selectedText().replace("\u2029", "\n") if cursor.hasSelection() else self.viewer.toPlainText()
            QApplication.clipboard().setText(value)

    def _go_to_offset(self) -> None:
        path, size, request = self._preview_path, self._preview_size, self._file_request
        text, ok = QInputDialog.getText(self, "Go to offset", "Decimal offset or hexadecimal prefixed with 0x")
        if not ok or request is not self._file_request:
            return
        try:
            text = text.strip()
            offset = int(text, 16 if text.lower().startswith("0x") else 10)
            if not 0 <= offset < size:
                raise ValueError
        except ValueError:
            self._preview_warning(f"Enter an offset between 0 and {size - 1:,}.")
            return
        self._load_file_preview(path, offset=offset)

    def _save_file(self) -> None:
        path, scan_hash = self._preview_path, self._hash
        if not scan_hash or path not in self.file_paths:
            return
        filename, _ = QFileDialog.getSaveFileName(self, "Save original file", Path(path).name)
        if filename:
            self.host.submit(lambda: artifact_io.save_original(self.host.config.workspace, scan_hash, path, Path(filename)),
                             on_result=lambda target: self.host.status(f"Original file saved: {target}", 8000),
                             on_error=lambda error: self.host.status(f"Could not save file: {error}", 8000))
