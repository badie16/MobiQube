"""Static-analysis (SAST) view: tabular results plus an APK file browser.

Presents the full output of every MobSF analyzer as sortable tables (findings,
permissions, certificate, manifest, network, code analysis, binary/NDK,
trackers, URLs/domains, secrets, components) and lets the user browse the app's
internal files and view their contents. All engine calls run on worker threads
so the UI stays smooth.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QBrush, QColor, QFont
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from . import theme
from .result_target import target_path, update_result_notice
from .table_tools import install_copy_menu


def _sev_brush(severity: str) -> QBrush | None:
    color = theme.SEVERITY_COLORS.get(str(severity).lower())
    return QBrush(QColor(color)) if color else None


class _Table(QTableWidget):
    """A read-only, sortable results table."""

    def __init__(self, headers: list[str]) -> None:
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
        install_copy_menu(self)  # right-click: copy rows as TSV / JSON / Markdown

    def fill(self, rows: list[list[Any]], sev_col: int | None = None) -> None:
        self.setSortingEnabled(False)
        self.setRowCount(0)
        for row in rows:
            r = self.rowCount()
            self.insertRow(r)
            for c, value in enumerate(row):
                is_sev = sev_col is not None and c == sev_col
                item = theme.SeverityItem(str(value)) if is_sev else QTableWidgetItem(str(value))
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
        self.horizontalHeader().setSectionResizeMode(
            self.columnCount() - 1, QHeaderView.ResizeMode.Stretch
        )


class SASTView(QWidget):
    resultsChanged = pyqtSignal()
    artifactSaved = pyqtSignal(str, str)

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
        lay = QVBoxLayout(self)
        lay.setContentsMargins(8, 8, 8, 8)
        lay.setSpacing(6)

        bar = QHBoxLayout()
        self.path = QLineEdit()
        self.path.setPlaceholderText("Select an APK or IPA to analyze…")
        open_btn = QPushButton("Open…")
        self.scan_btn = QPushButton("Analyze")
        self.scan_btn.setObjectName("primary")
        self.onestep_btn = QPushButton("One-Step Assessment")
        self.onestep_btn.setToolTip(
            "Scan, collect findings and generate a PDF report in one step")
        self.export_btn = QPushButton("Export report")
        self.export_btn.setEnabled(False)
        bar.addWidget(QLabel("Application:"))
        bar.addWidget(self.path, 1)
        bar.addWidget(open_btn)
        bar.addWidget(self.scan_btn)
        bar.addWidget(self.onestep_btn)
        bar.addWidget(self.export_btn)
        lay.addLayout(bar)

        self.summary = QLabel("Choose an application to start an analysis.")
        self.summary.setWordWrap(True)
        self.summary.setStyleSheet("padding:4px;")
        lay.addWidget(self.summary)
        self.result_notice = QLabel()
        self.result_notice.setTextFormat(Qt.TextFormat.PlainText)
        self.result_notice.setWordWrap(True)
        self.result_notice.hide()
        lay.addWidget(self.result_notice)
        self.path.textChanged.connect(self._update_result_notice)

        self.tabs = QTabWidget()

        self.t_overview = _Table(["Property", "Value"])
        self.t_findings = _Table(["Severity", "Category", "Issue", "Description"])
        self.t_perms = _Table(["Permission", "Status", "Info"])
        self.t_cert = _Table(["Severity", "Finding", "Detail"])
        self.t_manifest = _Table(["Severity", "Issue", "Description"])
        self.t_network = _Table(["Severity", "Finding"])
        self.t_code = _Table(["Severity", "Rule", "Standards", "Files"])
        self.t_binary = _Table(["File", "Check", "Severity", "Description"])
        self.t_trackers = _Table(["Tracker", "Categories"])
        self.t_urls = _Table(["Type", "Value", "Location"])
        self.t_secrets = _Table(["Possible hardcoded secret"])
        self.t_components = _Table(["Type", "Name", "Exported"])
        self.t_api = _Table(["API usage", "Files"])
        self.t_malware = _Table(["Permission", "Type", "Description"])
        self.t_apkid = _Table(["DEX", "Type", "Value"])
        self.t_behaviour = _Table(["Severity", "Behaviour", "Files"])
        self.t_sbom = _Table(["Package / dependency"])
        self.t_niap = _Table(["Requirement", "Detail"])
        self.t_permmap = _Table(["Permission", "Files"])
        self.t_ios = _Table(["Section", "Property", "Value"])
        self.t_strings = _Table(["Source", "String"])
        self.raw_view = QPlainTextEdit()
        self.raw_view.setReadOnly(True)
        self.raw_view.setFont(QFont("Consolas", 9))
        self.raw_view.setPlaceholderText("Full raw MobSF report (JSON) appears here after analysis.")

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
        self.tabs.addTab(self.raw_view, "Raw JSON")
        self._build_sections(lay)

        open_btn.clicked.connect(self._open)
        self.scan_btn.clicked.connect(self._scan)
        self.onestep_btn.clicked.connect(self._one_step)
        self.export_btn.clicked.connect(self._export)

    def _build_sections(self, layout: QVBoxLayout) -> None:
        self.sections = QListWidget()
        self.sections.setObjectName("apkSections")
        self.sections.setAccessibleName("APK report sections")
        self.sections.setMinimumWidth(145)
        self.sections.setMaximumWidth(215)
        self.details = QPlainTextEdit()
        self.details.setObjectName("apkRowDetails")
        self.details.setReadOnly(True)
        self.details.setPlaceholderText("Select a row to see its full details.")
        self.details.setMinimumWidth(160)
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
        content = QWidget()
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(0, 0, 0, 0)
        content_layout.setSpacing(0)
        self.section_heading = QLabel()
        self.section_heading.setObjectName("reportSectionHeading")
        content_layout.addWidget(self.section_heading)
        content_layout.addWidget(self.tabs, 1)
        report = QSplitter(Qt.Orientation.Horizontal)
        report.addWidget(self.sections)
        report.addWidget(content)
        report.addWidget(self.details)
        report.setStretchFactor(1, 3)
        report.setStretchFactor(2, 1)
        report.setSizes([160, 510, 200])
        self.sections.hide()
        layout.addWidget(report, 1)
        self.sections.currentItemChanged.connect(self._select_section)
        self.tabs.currentChanged.connect(self._sync_section)
        for index in range(self.tabs.count()):
            table = self.tabs.widget(index)
            if isinstance(table, _Table):
                table.itemSelectionChanged.connect(self._show_row_detail)
        self._sync_section(self.tabs.currentIndex())

    def _select_section(self, item: QListWidgetItem | None, *_previous) -> None:
        if item is not None:
            index = item.data(Qt.ItemDataRole.UserRole)
            if index is not None:
                self.tabs.setCurrentIndex(index)

    def _update_result_notice(self) -> None:
        update_result_notice(self.result_notice, self.result_target, self.path.text(), self.loaded_report is not None)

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

    def _sync_section(self, index: int) -> None:
        self.section_heading.setText(self.tabs.tabText(index))
        self.sections.setCurrentRow(self.section_rows[index])
        self.details.setVisible(isinstance(self.tabs.currentWidget(), _Table))
        self._show_row_detail()

    def _show_row_detail(self) -> None:
        table = self.tabs.currentWidget()
        if not isinstance(table, _Table) or table.currentRow() < 0 or not table.selectedIndexes():
            self.details.clear()
            return
        fields = []
        for column in range(table.columnCount()):
            cell = table.item(table.currentRow(), column)
            header = table.horizontalHeaderItem(column)
            if cell is not None and header is not None:
                fields.append(f"{header.text()}\n{cell.text()}")
        self.details.setPlainText("\n\n".join(fields))

    def _build_files_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 0, 0, 0)
        splitter = QSplitter(Qt.Orientation.Horizontal)
        self.file_tree = QTreeWidget()
        self.file_tree.setHeaderLabels(["Internal files"])
        self.file_tree.setColumnCount(1)
        self.viewer = QPlainTextEdit()
        self.viewer.setReadOnly(True)
        self.viewer.setPlaceholderText("Select a file to view its contents.")
        self.viewer.setFont(QFont("Consolas", 10))
        splitter.addWidget(self.file_tree)
        splitter.addWidget(self.viewer)
        splitter.setSizes([340, 720])
        lay.addWidget(splitter)
        self.file_tree.itemSelectionChanged.connect(self._open_file)
        return w

    # -- actions ---------------------------------------------------------

    def _open(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Select application", "", "Mobile apps (*.apk *.ipa);;All files (*)"
        )
        if path:
            self.path.setText(path)

    def _scan(self) -> None:
        p = self.path.text().strip()
        if not p:
            return
        self.summary.setText("Analyzing… running all MobSF analyzers in-process.")
        self.scan_btn.setEnabled(False)
        self.onestep_btn.setEnabled(False)
        submitted_target = target_path(p)
        self.host.status(f"Analyzing {p} …")
        self.host.submit(
            lambda: self.host.engine("sast").scan(p),
            on_result=lambda summary: self._load_result(summary.get("hash"), submitted_target),
            on_error=self._scan_failed,
            label=f"SAST scan: {p.rsplit('/', 1)[-1]}", params={"app": p},
        )

    def _one_step(self) -> None:
        p = self.path.text().strip()
        if not p:
            return
        self.summary.setText("One-Step Assessment: scan, collect findings, generate a report…")
        self.scan_btn.setEnabled(False)
        self.onestep_btn.setEnabled(False)
        submitted_target = target_path(p)
        self.host.status("One-Step Assessment running…")
        self.host.submit(
            lambda: self.host.engine("workflow").static_assessment(p, report_format="pdf"),
            on_result=lambda result: self._one_step_done(result, submitted_target),
            on_error=self._scan_failed,
            label=f"One-Step: {p.rsplit('/', 1)[-1]}", params={"app": p},
        )

    def _one_step_done(self, res: dict, submitted_target: str = "") -> None:
        self.summary.setText(
            f"One-Step done: score {res.get('security_score')}/100, "
            f"{res.get('findings_imported')} findings, report: {res.get('report')}"
        )
        self.host.status(f"One-Step report: {res.get('report')}", 12000)
        # Load the full report into the tables and refresh Findings.
        if res.get("report"):
            self.artifactSaved.emit(submitted_target, str(res["report"]))
        self._load_result(res.get("scan_hash"), submitted_target)
        if hasattr(self.host, "findings_view"):
            self.host.findings_view.refresh()

    def _scan_failed(self, err: str) -> None:
        self.scan_btn.setEnabled(True)
        self.onestep_btn.setEnabled(True)
        self.summary.setText(f"Analysis failed: {err}")
        self.host.status("Analysis failed")

    def _load_result(self, scan_hash: str | None, submitted_target: str) -> None:
        if not scan_hash:
            self._scan_failed("The analysis did not return a report identifier.")
            return
        self.host.submit(
            lambda: self.host.engine("sast").report(scan_hash),
            on_result=lambda report: self._populate(report, submitted_target, scan_hash),
            on_error=self._scan_failed,
        )

    def _populate(self, ctx: dict, submitted_target: str = "", scan_hash: str | None = None) -> None:
        self.loaded_report = ctx
        self.result_target = submitted_target
        self._hash = scan_hash
        self._update_result_notice()
        self.scan_btn.setEnabled(True)
        self.onestep_btn.setEnabled(True)
        self.export_btn.setEnabled(bool(scan_hash))
        appsec = ctx.get("appsec") or {}
        self.summary.setText(
            f"{ctx.get('file_name')}  ·  {ctx.get('package_name')}  ·  "
            f"security score {appsec.get('security_score')}/100  ·  "
            f"HIGH {len(appsec.get('high', []) or [])}  "
            f"WARN {len(appsec.get('warning', []) or [])}  "
            f"INFO {len(appsec.get('info', []) or [])}"
        )
        self._fill_overview(ctx)
        self._fill_findings(appsec)
        self._fill_permissions(ctx)
        self._fill_certificate(ctx)
        self._fill_manifest(ctx)
        self._fill_network(ctx)
        self._fill_code(ctx)
        self._fill_binary(ctx)
        self._fill_api(ctx)
        self._fill_malware(ctx)
        self._fill_apkid(ctx)
        self._fill_behaviour(ctx)
        self._fill_niap(ctx)
        self._fill_permmap(ctx)
        self._fill_trackers(ctx)
        self._fill_urls(ctx)
        self._fill_secrets(ctx)
        self._fill_sbom(ctx)
        self._fill_strings(ctx)
        self._fill_components(ctx)
        self._fill_ios(ctx)
        self._fill_files(ctx.get("files") or [])
        self.viewer.clear()
        import json as _json

        self.raw_view.setPlainText(_json.dumps(ctx, indent=2, default=str))
        if self.tabs.tabText(self.tabs.currentIndex()) not in self.available_report_sections():
            self.select_report_section("Overview")
        self._show_row_detail()
        self.resultsChanged.emit()
        self.host.status(
            f"Analysis complete: score {appsec.get('security_score')}/100", 8000
        )
        # Auto-collect the findings into the central Findings store.
        if self._hash and hasattr(self.host, "import_scan_findings"):
            self.host.import_scan_findings(self._hash)

    def _export(self) -> None:
        if not self._hash:
            return
        scan_hash = self._hash
        result_target = self.result_target

        def exported(data: dict) -> None:
            path = data.get("report")
            self.host.status(f"Report exported: {path}", 8000)
            if path:
                self.artifactSaved.emit(result_target, str(path))

        self.host.submit(
            lambda: self.host.engine("sast").export(scan_hash),
            on_result=exported,
            on_error=lambda e: self.host.status(f"Export failed: {e}", 8000),
        )

    # -- table population ------------------------------------------------

    def _fill_overview(self, ctx: dict) -> None:
        rows = [
            ["File name", ctx.get("file_name")],
            ["Size", ctx.get("size")],
            ["App name", ctx.get("app_name")],
            ["Package", ctx.get("package_name")],
            ["Main activity", ctx.get("main_activity")],
            ["Min SDK", ctx.get("min_sdk")],
            ["Target SDK", ctx.get("target_sdk")],
            ["Max SDK", ctx.get("max_sdk")],
            ["Version", f"{ctx.get('version_name')} ({ctx.get('version_code')})"],
            ["MD5", ctx.get("md5")],
            ["SHA1", ctx.get("sha1")],
            ["SHA256", ctx.get("sha256")],
            ["Security score", (ctx.get("appsec") or {}).get("security_score")],
        ]
        self.t_overview.fill(rows)

    def _fill_findings(self, appsec: dict) -> None:
        rows = []
        for sev in ("high", "warning", "info"):
            for it in appsec.get(sev, []) or []:
                rows.append([sev, it.get("section", ""), it.get("title", ""), _clean(it.get("description"))])
        self.t_findings.fill(rows, sev_col=0)

    def _fill_permissions(self, ctx: dict) -> None:
        rows = [
            [name, (m or {}).get("status", ""), (m or {}).get("info", "")]
            for name, m in (ctx.get("permissions") or {}).items()
        ]
        self.t_perms.fill(rows, sev_col=1)

    def _fill_certificate(self, ctx: dict) -> None:
        rows = []
        for f in (ctx.get("certificate_analysis") or {}).get("certificate_findings") or []:
            if isinstance(f, list | tuple) and len(f) >= 3:
                rows.append([f[0], f[1], _clean(f[2])])
            elif isinstance(f, list | tuple) and len(f) == 2:
                rows.append([f[0], f[1], ""])
        self.t_cert.fill(rows, sev_col=0)

    def _fill_manifest(self, ctx: dict) -> None:
        rows = [
            [f.get("severity"), f.get("title"), _clean(f.get("description"))]
            for f in (ctx.get("manifest_analysis") or {}).get("manifest_findings") or []
        ]
        self.t_manifest.fill(rows, sev_col=0)

    def _fill_network(self, ctx: dict) -> None:
        rows = [
            [f.get("severity"), _clean(f.get("description"))]
            for f in (ctx.get("network_security") or {}).get("network_findings") or []
        ]
        self.t_network.fill(rows, sev_col=0)

    def _fill_code(self, ctx: dict) -> None:
        rows = []
        for rule, data in (ctx.get("code_analysis") or {}).get("findings", {}).items():
            meta = (data or {}).get("metadata") or {}
            standards = ", ".join(
                str(meta[k]) for k in ("cwe", "owasp-mobile", "masvs") if meta.get(k)
            )
            files = (data or {}).get("files") or {}
            rows.append(
                [meta.get("severity", "info"), rule, standards, f"{len(files)} file(s)"]
            )
        self.t_code.fill(rows, sev_col=0)

    def _fill_binary(self, ctx: dict) -> None:
        rows = []
        binary = ctx.get("binary_analysis") or []
        if isinstance(binary, dict):  # iOS shape -> surfaced in the iOS tab
            binary = []
        for so in binary:
            if not isinstance(so, dict):
                continue
            name = so.get("name")
            for check in ("nx", "pie", "stack_canary", "relocation_readonly", "rpath", "runpath", "fortify", "symbol"):
                c = so.get(check)
                if isinstance(c, dict) and c.get("severity"):
                    rows.append([name, check, c.get("severity"), _clean(c.get("description"))])
        self.t_binary.fill(rows, sev_col=2)

    def _fill_api(self, ctx: dict) -> None:
        rows = []
        for name, data in (ctx.get("android_api") or {}).items():
            meta = (data or {}).get("metadata") or {}
            files = (data or {}).get("files") or {}
            rows.append([meta.get("description", name), f"{len(files)} file(s)"])
        self.t_api.fill(rows)

    def _fill_malware(self, ctx: dict) -> None:
        mp = ctx.get("malware_permissions") or {}
        rows = []
        for p in mp.get("top_malware_permissions") or []:
            rows.append([p, "top-abused", ""])
        for p in mp.get("other_abused_permissions") or []:
            rows.append([p, "abused", ""])
        self.t_malware.fill(rows, sev_col=1)

    def _fill_strings(self, ctx: dict) -> None:
        strings = ctx.get("strings") or {}
        rows = []
        for source in ("strings_apk_res", "strings_so", "strings_code"):
            for s in (strings.get(source) or [])[:1500]:
                val = s if isinstance(s, str) else next(iter(s.values()), "") if isinstance(s, dict) else str(s)
                rows.append([source.replace("strings_", ""), _clean(val)[:200]])
        self.t_strings.fill(rows)

    def _fill_trackers(self, ctx: dict) -> None:
        rows = [
            [t.get("name"), t.get("categories")]
            for t in (ctx.get("trackers") or {}).get("trackers") or []
        ]
        self.t_trackers.fill(rows)

    def _fill_urls(self, ctx: dict) -> None:
        rows = []
        for d, meta in (ctx.get("domains") or {}).items():
            bad = "malware" if (meta or {}).get("bad") == "yes" else "domain"
            rows.append([bad, d, (meta or {}).get("geolocation", {}).get("country_short", "")])
        for u in ctx.get("urls") or []:
            for link in u.get("urls", []):
                rows.append(["url", link, u.get("path", "")])
        for em in ctx.get("emails") or []:
            if isinstance(em, dict):
                for addr in em.get("emails", []):
                    rows.append(["email", addr, em.get("path", "")])
            else:
                rows.append(["email", str(em), ""])
        for fb in ctx.get("firebase_urls") or []:
            val = fb.get("url") if isinstance(fb, dict) else fb
            rows.append(["firebase", str(val), "open" if (isinstance(fb, dict) and fb.get("open")) else ""])
        self.t_urls.fill(rows, sev_col=0)

    def _fill_apkid(self, ctx: dict) -> None:
        rows = []
        for dexname, data in (ctx.get("apkid") or {}).items():
            for key, vals in (data or {}).items():
                vals = vals if isinstance(vals, list) else [vals]
                for v in vals:
                    rows.append([dexname, key, str(v)])
        self.t_apkid.fill(rows)

    def _fill_behaviour(self, ctx: dict) -> None:
        rows = []
        for _bid, data in (ctx.get("behaviour") or {}).items():
            meta = (data or {}).get("metadata") or {}
            files = (data or {}).get("files") or {}
            rows.append([meta.get("severity", "info"), meta.get("description", _bid), f"{len(files)} file(s)"])
        self.t_behaviour.fill(rows, sev_col=0)

    def _fill_niap(self, ctx: dict) -> None:
        rows = []
        for req, data in (ctx.get("niap_analysis") or {}).items():
            detail = data.get("description") if isinstance(data, dict) else data
            rows.append([req, _clean(detail)])
        self.t_niap.fill(rows)

    def _fill_permmap(self, ctx: dict) -> None:
        rows = []
        for perm, data in (ctx.get("permission_mapping") or {}).items():
            files = data if isinstance(data, list | dict) else [data]
            n = len(files) if hasattr(files, "__len__") else 0
            rows.append([perm, f"{n} location(s)"])
        self.t_permmap.fill(rows)

    def _fill_sbom(self, ctx: dict) -> None:
        pkgs = (ctx.get("sbom") or {}).get("sbom_packages") or []
        rows = []
        for p in pkgs:
            rows.append([p.get("name", str(p)) if isinstance(p, dict) else str(p)])
        self.t_sbom.fill(rows)

    def _fill_ios(self, ctx: dict) -> None:
        """Surface iOS-specific analyzer output (defensive across shapes)."""
        rows: list[list[Any]] = []

        def add(section, obj):
            if isinstance(obj, dict):
                for k, v in obj.items():
                    rows.append([section, k, _clean(v)[:160]])
            elif isinstance(obj, list):
                for i, v in enumerate(obj):
                    rows.append([section, str(i), _clean(v)[:160]])
            elif obj:
                rows.append([section, "", _clean(obj)[:160]])

        add("Info.plist", ctx.get("info_plist"))
        add("ATS", ctx.get("ats_analysis"))
        add("Binary info", ctx.get("binary_info"))
        add("Mach-O", ctx.get("macho_analysis"))
        add("Dylib", ctx.get("dylib_analysis"))
        add("Frameworks", ctx.get("framework_analysis"))
        add("App Store", ctx.get("appstore_details"))
        self.t_ios.fill(rows)

    def _fill_secrets(self, ctx: dict) -> None:
        self.t_secrets.fill([[s] for s in ctx.get("secrets") or []])

    def _fill_components(self, ctx: dict) -> None:
        exported = set(ctx.get("exported_activities") or [])
        rows = []
        for label in ("activities", "services", "receivers", "providers"):
            for name in ctx.get(label) or []:
                rows.append([label[:-1], name, "yes" if name in exported else ""])
        self.t_components.fill(rows)

    # -- file browser ----------------------------------------------------

    def _fill_files(self, files: list[str]) -> None:
        self.file_tree.clear()
        self.viewer.clear()
        root_nodes: dict[str, QTreeWidgetItem] = {}
        for path in sorted(files):
            parts = path.split("/")
            parent = None
            key = ""
            for i, part in enumerate(parts):
                key = f"{key}/{part}"
                nodes = root_nodes
                if key not in nodes:
                    item = QTreeWidgetItem([part])
                    if i == len(parts) - 1:
                        item.setData(0, Qt.ItemDataRole.UserRole, path)
                    if parent is None:
                        self.file_tree.addTopLevelItem(item)
                    else:
                        parent.addChild(item)
                    nodes[key] = item
                parent = nodes[key]

    def _open_file(self) -> None:
        items = self.file_tree.selectedItems()
        if not items or not self._hash:
            return
        rel = items[0].data(0, Qt.ItemDataRole.UserRole)
        if not rel:
            return  # a directory node
        self.viewer.setPlainText(f"Loading {rel} …")
        report = self.loaded_report
        scan_hash = self._hash

        def show(res: dict) -> None:
            if self.loaded_report is report:
                self._show_file(res)

        def failed(error: str) -> None:
            if self.loaded_report is report:
                self.viewer.setPlainText(f"Cannot open: {error}")

        self.host.submit(
            lambda: self.host.engine("sast").file_content(scan_hash, rel),
            on_result=show,
            on_error=failed,
        )

    def _show_file(self, res: dict) -> None:
        header = f"# {res.get('path')}  ({res.get('size')} bytes)"
        if res.get("decoded") == "android-binary-xml":
            header += "  [decoded from Android binary XML]"
        elif res.get("binary"):
            header += "  [binary, hex view]"
        if res.get("truncated"):
            header += "  [truncated]"
        self.viewer.setPlainText(header + "\n\n" + res.get("content", ""))


def _clean(text: Any) -> str:
    return " ".join(str(text or "").split())
