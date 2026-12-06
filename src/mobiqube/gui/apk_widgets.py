"""Shared desktop widgets for browsing a static analysis report."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime
from keyword import kwlist
from pathlib import Path
from typing import Any

from PyQt6.QtCore import (
    QAbstractTableModel,
    QEvent,
    QModelIndex,
    QSize,
    QSortFilterProxyModel,
    Qt,
    QTimer,
    pyqtSignal,
)
from PyQt6.QtGui import (
    QColor,
    QFont,
    QKeySequence,
    QPainter,
    QShortcut,
    QSyntaxHighlighter,
    QTextCharFormat,
    QTextCursor,
    QTextFormat,
)
from PyQt6.QtWidgets import (
    QApplication,
    QBoxLayout,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSplitter,
    QTableView,
    QTextEdit,
    QToolButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from .icon import line_icon


def readable(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list, tuple)):
        return json.dumps(value, ensure_ascii=False, indent=2, default=str)
    return str(value)


def confirm_raw_export(
    parent: QWidget, *, title: str = "Save raw report",
    message: str = "Raw JSON may contain credentials or other sensitive values. Save it anyway?",
) -> bool:
    answer = QMessageBox.question(
        parent, title, message,
        QMessageBox.StandardButton.Save | QMessageBox.StandardButton.Cancel,
        QMessageBox.StandardButton.Cancel,
    )
    return answer == QMessageBox.StandardButton.Save


@dataclass
class AnalysisRow:
    cells: list[Any]
    evidence: Any = None
    search_text: str = ""


class MetadataView(QWidget):
    """Compact selectable label/value rows."""

    def __init__(self, fields: tuple[str, ...], *, label_width: int = 138) -> None:
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(3)
        self.rows = {}
        for field in fields:
            line = QWidget()
            line.setObjectName("apkApplicationRow")
            row = QHBoxLayout(line)
            row.setContentsMargins(0, 3, 0, 3)
            name = QLabel(field)
            name.setMinimumWidth(label_width)
            name.setObjectName("apkOverviewMuted")
            row.addWidget(name)
            value = QLabel()
            value.setTextFormat(Qt.TextFormat.PlainText)
            value.setTextInteractionFlags(
                Qt.TextInteractionFlag.TextSelectableByMouse | Qt.TextInteractionFlag.TextSelectableByKeyboard
            )
            value.setWordWrap(True)
            row.addWidget(value, 1)
            layout.addWidget(line)
            self.rows[field] = (line, value)


class MetadataColumns(QWidget):
    """Keep related metadata together and stack it when space is limited."""

    def __init__(self, first: tuple[str, ...], second: tuple[str, ...]) -> None:
        super().__init__()
        self.columns = QBoxLayout(QBoxLayout.Direction.TopToBottom, self)
        self.columns.setContentsMargins(0, 0, 0, 0)
        self.columns.setSpacing(3)
        left, right = MetadataView(first), MetadataView(second)
        self.columns.addWidget(left, 3, Qt.AlignmentFlag.AlignTop)
        self.columns.addWidget(right, 2, Qt.AlignmentFlag.AlignTop)
        self.rows = left.rows | right.rows

    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)
        direction = QBoxLayout.Direction.LeftToRight if self.width() >= 620 else QBoxLayout.Direction.TopToBottom
        if self.columns.direction() != direction:
            self.columns.setDirection(direction)
            self.columns.setSpacing(18 if direction == QBoxLayout.Direction.LeftToRight else 3)


class ScanHistorySelector(QComboBox):
    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("apkHistorySelector")
        self.setMinimumWidth(178)
        self.setAccessibleName("Scan history")
        self.setPlaceholderText("Select a scan")

    def add_scan(self, scan_id: str, created_at: str, report_file: str) -> None:
        try:
            timestamp = datetime.fromisoformat(created_at).strftime("%d %b %Y, %H:%M %Z").strip()
        except ValueError:
            timestamp = created_at
        self.addItem(f"{scan_id}  |  {timestamp}", report_file)


class ReportContextHeader(QWidget):
    def __init__(self, breadcrumb: QLabel, scan_selector: QWidget | None = None) -> None:
        super().__init__()
        self.setObjectName("apkReportContext")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 2, 0, 4)
        breadcrumb.setObjectName("apkContextBreadcrumb")
        layout.addWidget(breadcrumb)
        self.heading = QHBoxLayout()
        self.title = QLabel()
        self.title.setObjectName("apkSectionTitle")
        self.heading.addWidget(self.title, 1)
        if scan_selector is not None:
            self.heading.addWidget(scan_selector)
        layout.addLayout(self.heading)


class MasterDetailView(QWidget):
    """Inspector for the original record and related report artifacts."""

    openArtifact = pyqtSignal(str)
    openSection = pyqtSignal(str)

    def __init__(self) -> None:
        super().__init__()
        self.setMinimumWidth(175)
        self.setObjectName("apkInspector")
        outer = QVBoxLayout(self)
        outer.setContentsMargins(4, 0, 0, 0)
        outer.setSpacing(0)
        self.heading = QLabel("Details")
        self.heading.setObjectName("apkOverviewHeading")
        header = QHBoxLayout()
        header.setContentsMargins(8, 2, 3, 2)
        header.addWidget(self.heading, 1)
        self.copy_finding = QToolButton()
        self.copy_finding.setObjectName("apkInspectorCopy")
        self.copy_finding.setIcon(line_icon("copy", "#8799b0"))
        self.copy_finding.setIconSize(QSize(16, 16))
        self.copy_finding.setFixedSize(24, 24)
        self.copy_finding.setToolTip("Copy finding")
        self.copy_finding.setAccessibleName("Copy finding")
        self.copy_finding.clicked.connect(lambda: QApplication.clipboard().setText(self.finding_text))
        header.addWidget(self.copy_finding)
        close = QToolButton()
        close.setObjectName("apkInspectorClose")
        close.setIcon(line_icon("close", "#8799b0"))
        close.setIconSize(QSize(16, 16))
        close.setFixedSize(24, 24)
        close.setToolTip("Close details")
        close.setAccessibleName("Close details")
        close.clicked.connect(self.hide)
        header.addWidget(close)
        outer.addLayout(header)
        outer.addWidget(self._divider())
        scroll = QScrollArea()
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        body = QWidget()
        scroll.setWidget(body)
        outer.addWidget(scroll, 1)
        layout = QVBoxLayout(body)
        layout.setContentsMargins(8, 7, 8, 8)
        layout.setSpacing(7)
        self.finding_body = QWidget()
        finding = QVBoxLayout(self.finding_body)
        finding.setContentsMargins(0, 0, 0, 0)
        self.finding_severity = self._label("apkFindingSeverity")
        self.finding_category = self._label("apkOverviewMuted")
        classification = QHBoxLayout()
        classification.setSpacing(6)
        classification.addWidget(self.finding_severity)
        classification.addWidget(self.finding_category)
        classification.addStretch(1)
        finding.addLayout(classification)
        self.finding_title = self._label("apkFindingTitle")
        self.description_heading = self._label("apkOverviewHeading")
        self.description_heading.setText("Description")
        self.finding_description = self._label("apkFindingDescription")
        for widget in (self.finding_title, self.description_heading, self.finding_description):
            finding.addWidget(widget)
        self.finding_sections = QVBoxLayout()
        finding.addLayout(self.finding_sections)
        layout.addWidget(self.finding_body)
        self.text = QPlainTextEdit()
        self.text.setReadOnly(True)
        layout.addWidget(self.text, 1)
        self.related_group = QWidget()
        related_layout = QVBoxLayout(self.related_group)
        related_layout.setContentsMargins(0, 0, 0, 0)
        related_layout.setSpacing(2)
        related_layout.addWidget(self._divider())
        self.related_heading = self._label("apkOverviewHeading")
        self.related_heading.setText("Related section")
        related_layout.addWidget(self.related_heading)
        self.related = QToolButton()
        self.related.setObjectName("apkDetailLink")
        self.related.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.related.setArrowType(Qt.ArrowType.RightArrow)
        self.related.clicked.connect(lambda: self.openSection.emit(self.related.property("section")))
        related_layout.addWidget(self.related, alignment=Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(self.related_group)
        self.raw_toggle = QToolButton()
        self.raw_toggle.setObjectName("apkDetailLink")
        self.raw_toggle.setCheckable(True)
        self.raw_toggle.setText("Raw report details")
        self.raw_toggle.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.raw_toggle.setArrowType(Qt.ArrowType.RightArrow)
        self.raw_toggle.toggled.connect(self._toggle_raw)
        layout.addWidget(self.raw_toggle, alignment=Qt.AlignmentFlag.AlignLeft)
        self.raw_panel = QWidget()
        self.raw_panel.setObjectName("apkFindingRaw")
        raw_layout = QVBoxLayout(self.raw_panel)
        raw_layout.setContentsMargins(6, 4, 6, 6)
        raw_header = QHBoxLayout()
        self.raw_caption = self._label("apkOverviewMuted")
        raw_header.addWidget(self.raw_caption, 1)
        self.copy_raw = QPushButton("Copy")
        self.copy_raw.setIcon(line_icon("copy", "#8799b0"))
        self.copy_raw.setObjectName("apkFindingLink")
        self.copy_raw.clicked.connect(lambda: QApplication.clipboard().setText(self.raw_value.toPlainText()))
        raw_header.addWidget(self.copy_raw)
        raw_layout.addLayout(raw_header)
        self.raw_value = ArtifactViewer()
        self.raw_value.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        self.raw_value.setFixedHeight(145)
        raw_layout.addWidget(self.raw_value)
        layout.addWidget(self.raw_panel)
        self.locations = QComboBox()
        self.locations.setAccessibleName("Related report files")
        self.locations.setMaximumWidth(260)
        layout.addWidget(self.locations)
        self.open_file = QPushButton("Open related file")
        self.open_file.clicked.connect(lambda: self.openArtifact.emit(self.locations.currentText()))
        layout.addWidget(self.open_file)
        self.reveal = QPushButton("Reveal")
        self.reveal.setCheckable(True)
        self.reveal.toggled.connect(self._reveal)
        self.copy = QPushButton("Copy revealed value")
        self.copy.clicked.connect(lambda: QApplication.clipboard().setText(self.text.toPlainText()))
        layout.addWidget(self.reveal)
        layout.addWidget(self.copy)
        layout.addStretch()
        self.secret = None
        self.raw_record = None
        self.finding_text = ""

    @staticmethod
    def _label(style: str) -> QLabel:
        label = QLabel()
        label.setObjectName(style)
        label.setTextFormat(Qt.TextFormat.PlainText)
        label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        label.setWordWrap(True)
        return label

    @staticmethod
    def _divider() -> QFrame:
        line = QFrame()
        line.setObjectName("apkFindingDivider")
        line.setFixedHeight(1)
        return line

    def show_record(
        self, caption: str, fields: dict, evidence, paths: list[str],
        *, secret: bool = False, description: str | None = None,
        related: str = "", related_label: str = "", sections: dict | None = None,
    ) -> None:
        self.heading.setText(caption)
        finding = caption == "Finding Details"
        self.finding_body.setVisible(finding)
        self.text.setVisible(not finding)
        self.copy_finding.setVisible(finding)
        while self.finding_sections.count():
            widget = self.finding_sections.takeAt(0).widget()
            widget.hide()
            widget.deleteLater()
        if finding:
            severity, category, title = (readable(fields.get(key)) for key in ("Severity", "Category", "Title"))
            self.finding_severity.setText(severity)
            self.finding_severity.setVisible(bool(severity))
            self.finding_category.setText(f"·  {category}" if severity and category else category)
            self.finding_category.setVisible(bool(category))
            self.finding_severity.setProperty("severity", severity.casefold())
            self.finding_severity.style().unpolish(self.finding_severity)
            self.finding_severity.style().polish(self.finding_severity)
            self.finding_title.setText(title)
            self.finding_description.setText(description or "")
            self.description_heading.setVisible(bool(description))
            self.finding_description.setVisible(bool(description))
            classification = "  ·  ".join(filter(None, (severity, category)))
            self.finding_text = "\n\n".join(filter(None, (title, classification, description)))
            for heading, value in (sections or {}).items():
                if not value:
                    continue
                self.finding_sections.addWidget(self._divider())
                label = self._label("apkOverviewHeading")
                label.setText(heading)
                self.finding_sections.addWidget(label)
                if isinstance(value, dict):
                    metadata = MetadataView(tuple(value), label_width=76)
                    for name, entry in value.items():
                        metadata.rows[name][1].setText(readable(entry))
                    self.finding_sections.addWidget(metadata)
                else:
                    text = self._label("apkFindingDescription")
                    text.setText(readable(value))
                    self.finding_sections.addWidget(text)
        self.secret = evidence if secret else None
        self.reveal.setChecked(False)
        self.reveal.setVisible(secret)
        self.copy.setVisible(secret)
        self.copy.setEnabled(False)
        self.locations.clear()
        self.locations.addItems(paths)
        self.locations.setVisible(bool(paths))
        self.open_file.setVisible(bool(paths))
        self.related.setProperty("section", related)
        self.related.setText(related_label or f"View {related.lower()}")
        self.related_heading.setVisible(not related_label)
        self.related_group.setVisible(bool(related))
        self.raw_record = None if secret else evidence
        self.raw_toggle.setChecked(False)
        self.raw_toggle.setVisible(self.raw_record is not None)
        self._toggle_raw(False)
        if secret:
            self._reveal(False)
        else:
            content = "\n\n".join(f"{label}\n{readable(value)}" for label, value in fields.items() if readable(value))
            if description:
                content += "\n\nDescription\n" + description
            self.text.setPlainText(content)
        self.show()

    def _toggle_raw(self, expanded: bool) -> None:
        self.raw_toggle.setArrowType(Qt.ArrowType.DownArrow if expanded else Qt.ArrowType.RightArrow)
        structured = isinstance(self.raw_record, (dict, list, tuple))
        self.raw_panel.setVisible(expanded)
        self.raw_value.setVisible(expanded)
        self.raw_caption.setText("JSON · Read only" if structured else "Text · Read only")
        self.raw_value.set_artifact(readable(self.raw_record) if expanded else "", "json" if structured else "")

    def _reveal(self, reveal: bool) -> None:
        self.text.setPlainText(readable(self.secret) if reveal else "Value masked")
        self.reveal.setText("Hide" if reveal else "Reveal")
        self.copy.setEnabled(reveal)


class ReportFilters(QWidget):
    """Debounced text search, exact column filters, and visible row count."""

    def __init__(self, filters: tuple[tuple[str, int], ...], apply) -> None:
        super().__init__()
        self.setObjectName("apkReportFilters")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 4, 0, 4)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search results…")
        self.search.setClearButtonEnabled(True)
        self.search.addAction(line_icon("search", "#8799b0"), QLineEdit.ActionPosition.LeadingPosition)
        layout.addWidget(self.search, 1)
        self.fields: dict[int, QComboBox] = {}
        self.names = {column: title for title, column in filters}
        self.timer = QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.setInterval(140)
        self.timer.timeout.connect(apply)
        self.search.textChanged.connect(lambda: self.timer.start())
        self.search.returnPressed.connect(apply)
        for title, column in filters:
            field = QComboBox()
            field.setAccessibleName(title)
            field.currentIndexChanged.connect(lambda _index: apply())
            self.fields[column] = field
            layout.addWidget(field)
        self.count = QLabel()
        self.count.setObjectName("apkFilterCount")
        self.count.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        layout.addWidget(self.count)

    def update_values(self, rows: list[list[Any]]) -> None:
        for column, field in self.fields.items():
            previous = field.blockSignals(True)
            current = field.currentData()
            field.clear()
            field.addItem(f"All {self.names[column].lower()}", "")
            values = {value for row in rows if column < len(row) for value in self._choices(row[column])}
            for value in sorted(values, key=str.casefold):
                field.addItem(value, value)
            field.setCurrentIndex(max(0, field.findData(current)))
            field.blockSignals(previous)

    def matches(self, cells: list[Any], search_text: str = "") -> bool:
        query = self.search.text().strip().casefold()
        return (
            (not query or query in search_text.casefold() or any(query in readable(value).casefold() for value in cells))
            and all(not field.currentData() or field.currentData() in self._choices(cells[column])
                    for column, field in self.fields.items())
        )

    @staticmethod
    def _choices(value: Any) -> list[str]:
        values = value if isinstance(value, list) else [value]
        return [readable(item) for item in values if item not in (None, "")]

    def set_count(self, visible: int, total: int) -> None:
        self.count.setText(f"{visible} results" if visible == total else f"{visible} of {total} results")


class _InventoryModel(QAbstractTableModel):
    def __init__(self, headers: list[str], parent: QWidget) -> None:
        super().__init__(parent)
        self.headers = headers
        self.rows: list[AnalysisRow] = []

    def rowCount(self, parent: QModelIndex | None = None) -> int:  # noqa: N802
        return 0 if parent and parent.isValid() else len(self.rows)

    def columnCount(self, parent: QModelIndex | None = None) -> int:  # noqa: N802
        return 0 if parent and parent.isValid() else len(self.headers)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):  # noqa: N802
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return self.headers[section]
        return None

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if index.isValid() and role == Qt.ItemDataRole.DisplayRole:
            return readable(self.rows[index.row()].cells[index.column()])
        return None

    def replace(self, rows: list[AnalysisRow]) -> None:
        self.beginResetModel()
        self.rows = rows
        self.endResetModel()


class SearchableInventory(QTableView):
    """Model-backed list: full values without allocating a widget item per cell."""

    def __init__(self, headers: list[str]) -> None:
        super().__init__()
        self.source = _InventoryModel(headers, self)
        self.proxy = QSortFilterProxyModel(self)
        self.proxy.setSourceModel(self.source)
        self.setModel(self.proxy)
        self.setSortingEnabled(True)
        self.horizontalHeader().setStretchLastSection(True)
        self.verticalHeader().hide()
        self.setWordWrap(False)
        self.setAlternatingRowColors(True)
        self.setSelectionBehavior(QTableView.SelectionBehavior.SelectRows)
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.customContextMenuRequested.connect(self._copy_menu)
        self.records: list[AnalysisRow] = []

    def fill(self, rows: list[AnalysisRow]) -> None:
        self.records = rows
        self.source.replace(rows)

    def apply_filter(self, filters: ReportFilters) -> int:
        rows = [row for row in self.records if filters.matches(row.cells, row.search_text)]
        if rows != self.source.rows:
            self.source.replace(rows)
        return len(rows)

    def selected_record(self) -> AnalysisRow | None:
        indexes = self.selectionModel().selectedRows()
        return self.source.rows[self.proxy.mapToSource(indexes[0]).row()] if indexes else None

    def _copy_menu(self, position) -> None:
        index = self.indexAt(position)
        if not index.isValid():
            return
        menu = QMenu()
        value = index.data()
        menu.addAction("Copy cell", lambda: QApplication.clipboard().setText(value))
        menu.exec(self.viewport().mapToGlobal(position))


class _LineNumbers(QWidget):
    def __init__(self, editor: ArtifactViewer) -> None:
        super().__init__(editor)
        self.editor = editor

    def paintEvent(self, event) -> None:  # noqa: N802
        self.editor.paint_numbers(event.rect())


class _ArtifactHighlighter(QSyntaxHighlighter):
    _json = re.compile(
        r'(?P<key>"(?:[^"\\]|\\.)*"(?=\s*:))|(?P<string>"(?:[^"\\]|\\.)*")'
        r'|(?P<number>-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)'
        r'|(?P<boolean>\b(?:true|false)\b)|(?P<null>\bnull\b)'
        r'|(?P<bracket>[\[\]{}])|(?P<punctuation>[:,])'
    )
    _xml = re.compile(
        r'(?P<tag></?[\w:.\-]+|/?>)|(?P<key>[\w:.\-]+(?=\s*=))'
        r'|(?P<string>"[^"]*"|\x27[^\x27]*\x27)|(?P<punctuation>=)'
    )
    _dark = dict(key="#8CB9EC", string="#A5C78E", number="#DFAE7D", boolean="#C49CE8",
                 null="#9299A5", bracket="#D6B877", tag="#E1A37B", punctuation="#CDD0D6", comment="#8FA789")
    _light = dict(key="#245690", string="#3B6724", number="#8C490E", boolean="#744298",
                  null="#55616F", bracket="#806119", tag="#954525", punctuation="#3E4753", comment="#506A48")
    _quoted = r'(?P<string>"(?:[^"\\]|\\.)*"|\x27(?:[^\x27\\]|\\.)*\x27)'
    _python = re.compile(
        r'(?P<comment>\#.*)|(?P<triple>"{3}|\x27{3})|' + _quoted
        + r'|(?P<boolean>\b(?:True|False)\b)|(?P<null>\bNone\b)'
        + r'|(?P<key>\b(?:' + "|".join(kwlist) + r')\b)'
        + r'|(?P<number>\b(?:0[xX][0-9a-fA-F_]+|0[bB][01_]+|0[oO][0-7_]+|\d[\d_]*(?:\.[\d_]+)?)\b)'
        + r'|(?P<bracket>[()[\]{}])'
    )
    _triple_end = {
        1: re.compile(r'\\.|(?P<end>"{3})'),
        2: re.compile(r'\\.|(?P<end>\x27{3})'),
    }
    _patterns = {
        "json": _json,
        "xml": _xml,
        "python": _python,
        "code": re.compile(
            r'(?P<comment>//.*)|' + _quoted
            + r'|(?P<key>\b(?:class|fun|import|return|public|private|static|const|val|var|let|if|else|new)\b)'
            + r'|(?P<bracket>[()[\]{}])'
        ),
    }

    def __init__(self, editor) -> None:
        super().__init__(editor.document())
        self.editor = editor
        self.formats = {}
        for dark, palette in ((True, self._dark), (False, self._light)):
            formats = {}
            for kind, color in palette.items():
                style = QTextCharFormat()
                style.setForeground(QColor(color))
                formats[kind] = style
            self.formats[dark] = formats

    def highlightBlock(self, text: str) -> None:  # noqa: N802
        pattern = self._patterns.get(self.editor.language)
        if pattern is None:
            return
        dark = self.editor.palette().base().color().lightness() < 128
        formats = self.formats[dark]
        self.setCurrentBlockState(0)
        state = self.previousBlockState() if pattern is self._python else 0
        offset = 0
        previous = 0
        position = 0
        ascii_text = text.isascii()
        while offset < len(text):
            if state in self._triple_end:
                end = next((match.end() for match in self._triple_end[state].finditer(text, offset)
                            if match.lastgroup == "end"), None)
                previous, position = self._format_span(
                    text, previous, position, offset, end or len(text), formats["string"], ascii_text,
                )
                if end is None:
                    self.setCurrentBlockState(state)
                    return
                offset = end
                state = 0
                continue
            match = pattern.search(text, offset)
            if match is None:
                return
            kind = match.lastgroup or "key"
            previous, position = self._format_span(
                text, previous, position, match.start(), match.end(),
                formats["string" if kind == "triple" else kind], ascii_text,
            )
            offset = match.end()
            if kind == "triple":
                state = 1 if match[0][0] == '"' else 2
        self.setCurrentBlockState(max(0, state))

    def _format_span(self, text, previous, position, start, end, style, ascii_text) -> tuple[int, int]:
        if ascii_text:
            self.setFormat(start, end - start, style)
            return end, end
        position += len(text[previous:start].encode("utf-16-le", "surrogatepass")) // 2
        length = len(text[start:end].encode("utf-16-le", "surrogatepass")) // 2
        self.setFormat(position, length, style)
        return end, position + length


class ArtifactViewer(QPlainTextEdit):
    """Read-only technical preview with a line gutter and format-aware highlighting."""

    def __init__(self, *, highlight_current_line: bool = False, indent_width: int = 2) -> None:
        super().__init__()
        self.setReadOnly(True)
        self.setFont(QFont("Consolas", 10))
        self.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.language = ""
        self.highlight_current_line = highlight_current_line
        self.indent_width = indent_width
        self.search_matches: list[QTextCursor] = []
        self.bracket_matches: list[QTextCursor] = []
        self.numbers = _LineNumbers(self)
        self.highlighter = _ArtifactHighlighter(self)
        self._last_theme_dark = self.palette().base().color().lightness() < 128
        self._theme_timer = QTimer(self)
        self._theme_timer.setSingleShot(True)
        self._theme_timer.timeout.connect(self._update_highlight_theme)
        self.blockCountChanged.connect(self._layout_gutter)
        self.updateRequest.connect(self._update_gutter)
        if highlight_current_line:
            self.cursorPositionChanged.connect(self.highlight_matches)
        self._layout_gutter()

    def set_artifact(self, text: str, language: str = "") -> None:
        if language == "py":
            self.language = "python"
        elif language in {"java", "kt", "js", "ts", "smali", "c", "cpp"}:
            self.language = "code"
        else:
            self.language = language
        self.setPlainText(text)

    def changeEvent(self, event) -> None:  # noqa: N802
        super().changeEvent(event)
        if event.type() in (QEvent.Type.PaletteChange, QEvent.Type.StyleChange) and hasattr(self, "_theme_timer"):
            self._theme_timer.start(0)

    def _update_highlight_theme(self) -> None:
        dark = self.palette().base().color().lightness() < 128
        if dark != self._last_theme_dark:
            self._last_theme_dark = dark
            self.highlighter.rehighlight()

    def paintEvent(self, event) -> None:  # noqa: N802
        super().paintEvent(event)
        if self.language not in {"json", "xml", "code", "python"}:
            return
        painter = QPainter(self.viewport())
        color = self.palette().mid().color()
        color.setAlpha(65)
        painter.setPen(color)
        block = self.firstVisibleBlock()
        step = self.fontMetrics().horizontalAdvance(" ")
        while block.isValid():
            top = round(self.blockBoundingGeometry(block).translated(self.contentOffset()).top())
            if top > event.rect().bottom():
                break
            if block.isVisible():
                text = block.text()
                whitespace = text[:len(text) - len(text.lstrip(" \t"))]
                indent = len(whitespace.expandtabs(self.indent_width))
                bottom = top + self.fontMetrics().height()
                for depth in range(0, indent, self.indent_width):
                    x = round(self.document().documentMargin() + depth * step + self.contentOffset().x())
                    painter.drawLine(x, top, x, bottom)
            block = block.next()

    def highlight_matches(self) -> None:
        selections = []
        if self.language == "json" or self.highlight_current_line:
            current_line = QTextEdit.ExtraSelection()
            color = self.palette().highlight().color()
            color.setAlpha(38)
            current_line.format.setBackground(color)
            current_line.format.setProperty(QTextFormat.Property.FullWidthSelection, True)
            current_line.cursor = self.textCursor()
            current_line.cursor.clearSelection()
            selections.append(current_line)
        for cursors, color in ((self.search_matches, self.palette().highlight().color()),
                               (self.bracket_matches, self.palette().mid().color())):
            color.setAlpha(95)
            for cursor in cursors[:1500]:
                selection = QTextEdit.ExtraSelection()
                selection.cursor = cursor
                selection.format.setBackground(color)
                selections.append(selection)
        self.setExtraSelections(selections)

    def find_next(self, text: str) -> None:
        if text and not self.find(text):
            self.moveCursor(QTextCursor.MoveOperation.Start)
            self.find(text)

    def find_bar(self, placeholder: str) -> QLineEdit:
        field = QLineEdit()
        field.setPlaceholderText(placeholder)
        field.setClearButtonEnabled(True)
        field.returnPressed.connect(lambda: self.find_next(field.text()))
        return field

    def _layout_gutter(self) -> None:
        width = self.fontMetrics().horizontalAdvance("9" * max(2, len(str(self.blockCount())))) + 12
        self.setViewportMargins(width, 0, 0, 0)
        rect = self.contentsRect()
        self.numbers.setGeometry(rect.left(), rect.top(), width, rect.height())

    def _update_gutter(self, rect, delta: int) -> None:
        if delta:
            self.numbers.scroll(0, delta)
        else:
            self.numbers.update(0, rect.y(), self.numbers.width(), rect.height())

    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)
        self._layout_gutter()

    def paint_numbers(self, rect) -> None:
        painter = QPainter(self.numbers)
        painter.fillRect(rect, self.palette().alternateBase())
        painter.setPen(self.palette().mid().color())
        block = self.firstVisibleBlock()
        while block.isValid():
            top = round(self.blockBoundingGeometry(block).translated(self.contentOffset()).top())
            height = round(self.blockBoundingRect(block).height())
            if top > rect.bottom():
                break
            if block.isVisible() and top + height >= rect.top():
                painter.drawText(0, top, self.numbers.width() - 5, self.fontMetrics().height(),
                                 Qt.AlignmentFlag.AlignRight, str(block.blockNumber() + 1))
            block = block.next()


class EvidenceTree(QTreeWidget):
    """Expands structured evidence on demand without duplicating the document."""

    valueSelected = pyqtSignal(object)
    pathSelected = pyqtSignal(tuple)

    def __init__(self, heading: str) -> None:
        super().__init__()
        self.document = None
        self.setHeaderLabels([heading])
        self.setUniformRowHeights(True)
        self.itemExpanded.connect(self._expand)
        self.currentItemChanged.connect(self._selected)
        self.visible_paths: set[tuple] | None = None

    def _selected(self, item, _previous) -> None:
        if item is not None:
            self.valueSelected.emit(self._value(item))
            self.pathSelected.emit(self.path(item))

    def set_document(self, value, label: str) -> None:
        self.document = value
        self.clear()
        if value is not None:
            root = self._node(self, label, value)
            root.setExpanded(True)

    def _node(self, parent, label: str, value: Any, key=None) -> QTreeWidgetItem:
        item = QTreeWidgetItem(parent, [label])
        item.setData(0, Qt.ItemDataRole.UserRole, key)
        if isinstance(value, dict | list):
            glyph, color = ("folder" if isinstance(value, dict) else "stack"), "#D6B877"
        elif isinstance(value, bool):
            glyph, color = "checklist", "#C49CE8"
        elif isinstance(value, int | float):
            glyph, color = "binaryFile", "#DFAE7D"
        elif value is None:
            glyph, color = "minus", "#9299A5"
        else:
            glyph, color = "source", "#A5C78E"
        item.setIcon(0, line_icon(glyph, color))
        if isinstance(value, (dict, list)) and value:
            item.setChildIndicatorPolicy(QTreeWidgetItem.ChildIndicatorPolicy.ShowIndicator)
        return item

    def path(self, item: QTreeWidgetItem) -> tuple:
        keys = []
        while item.parent() is not None:
            keys.append(item.data(0, Qt.ItemDataRole.UserRole))
            item = item.parent()
        return tuple(reversed(keys))

    def _value(self, item: QTreeWidgetItem):
        value = self.document
        for key in self.path(item):
            value = value[key]
        return value

    def _expand(self, item: QTreeWidgetItem) -> None:
        if item.childCount():
            return
        value = self._value(item)
        if isinstance(value, (dict, list)):
            prefix = self.path(item)
            for key, child in value.items() if isinstance(value, dict) else enumerate(value):
                if self.visible_paths is None or (*prefix, key) in self.visible_paths:
                    self._node(item, str(key), child, key)


class ViewerSearchBar(QWidget):
    matchActivated = pyqtSignal(int)

    def __init__(self, editor: ArtifactViewer, scope: QWidget) -> None:
        super().__init__()
        self.editor = editor
        self.active = -1
        layout = QHBoxLayout(self)
        layout.setContentsMargins(6, 0, 6, 0)
        self.field = QLineEdit()
        self.field.setPlaceholderText("Find in document")
        self.field.setClearButtonEnabled(True)
        layout.addWidget(self.field, 1)
        self.count = QLabel()
        layout.addWidget(self.count)
        for title, direction in (("Previous", -1), ("Next", 1)):
            button = QPushButton(title)
            button.setObjectName("artifactInlineAction")
            button.clicked.connect(lambda _checked=False, direction=direction: self.move(direction))
            layout.addWidget(button)
        self.timer = QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.setInterval(180)
        self.timer.timeout.connect(self.find)
        self.field.textChanged.connect(lambda: self.timer.start())
        self.field.returnPressed.connect(lambda: self.move(1))
        editor.textChanged.connect(lambda: self.timer.start() if self.field.text() else None)
        shortcut = QShortcut(QKeySequence.StandardKey.Find, scope)
        shortcut.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
        shortcut.activated.connect(self.focus_search)
        escape = QShortcut(QKeySequence("Esc"), self.field)
        escape.setContext(Qt.ShortcutContext.WidgetShortcut)
        escape.activated.connect(self.dismiss)
        self.hide()

    def focus_search(self) -> None:
        if self.editor.isHidden():
            return
        self.show()
        self.field.setFocus()
        self.field.selectAll()

    def dismiss(self, *, focus_editor: bool = True) -> None:
        self.field.clear()
        self.find()
        self.hide()
        if focus_editor:
            self.editor.setFocus()

    def find(self) -> None:
        self.timer.stop()
        self.editor.search_matches = []
        self.active = -1
        query = self.field.text()
        if query:
            document = self.editor.document()
            cursor = document.find(query, 0)
            while not cursor.isNull():
                self.editor.search_matches.append(cursor)
                cursor = document.find(query, cursor)
        self.editor.highlight_matches()
        self.count.setText(f"{len(self.editor.search_matches)} matches" if query else "")

    def move(self, direction: int) -> None:
        if self.timer.isActive():
            self.find()
        matches = self.editor.search_matches
        if matches:
            if self.active < 0:
                self.active = 0 if direction > 0 else len(matches) - 1
            else:
                self.active = (self.active + direction) % len(matches)
            self.matchActivated.emit(matches[self.active].blockNumber())
            self.editor.setTextCursor(matches[self.active])
            self.editor.centerCursor()
            self.count.setText(f"{self.active + 1} of {len(matches)}")


_JSON_EDITOR_ESCAPES = {code: f"\\u{code:04x}" for code in (0x00A0, 0x2028, 0x2029, *range(0xD800, 0xE000))}


def _editor_json(value: Any) -> str:
    # Qt normalizes nonbreaking spaces and line separators in toPlainText().
    return json.dumps(value, ensure_ascii=False, default=str).translate(_JSON_EDITOR_ESCAPES)


def json_document(value: Any) -> tuple[str, dict[tuple, tuple[int, int, int]]]:
    """Serialize a JSON structure and index each value's start and end lines."""
    lines: list[str] = []
    locations: dict[tuple, tuple[int, int, int]] = {}

    def write(data, path: tuple, prefix: str, depth: int, comma: bool) -> None:
        start = len(lines)
        suffix = "," if comma else ""
        if isinstance(data, (dict, list)) and data:
            dictionary = isinstance(data, dict)
            lines.append(prefix + ("{" if dictionary else "["))
            items = data.items() if dictionary else enumerate(data)
            for index, (key, child) in enumerate(items):
                child_prefix = "  " * (depth + 1)
                if dictionary:
                    child_prefix += _editor_json(key) + ": "
                write(child, (*path, key), child_prefix, depth + 1, index < len(data) - 1)
            lines.append("  " * depth + ("}" if dictionary else "]") + suffix)
        else:
            lines.append(prefix + _editor_json(data) + suffix)
        locations[path] = (start, len(lines) - 1, len(prefix.encode("utf-16-le", "surrogatepass")) // 2)

    write(value, (), "", 0, False)
    return "\n".join(lines), locations


def json_path(path: tuple) -> str:
    return "$" + "".join(f"[{key}]" if isinstance(key, int) else f"[{json.dumps(key, ensure_ascii=False)}]"
                         for key in path)


def file_type_icon(name: str, *, folder: bool = False):
    suffix = Path(name).suffix.lower()
    if folder:
        glyph, color = "folder", "#D6B877"
    elif suffix in {".xml", ".json", ".java", ".kt", ".js", ".jsx", ".ts", ".tsx", ".py", ".smali", ".c", ".cpp"}:
        glyph = "sourceCode"
        color = {".xml": "#E1A37B", ".java": "#E1A37B", ".kt": "#C49CE8", ".json": "#D6B877"}.get(
            suffix, "#8CB9EC"
        )
    elif suffix in {".dex", ".so", ".arsc", ".bin"}:
        glyph, color = "binaryFile", "#8CB9EC"
    elif suffix in {".png", ".jpg", ".jpeg", ".webp"}:
        glyph, color = "pictureFile", "#A5C78E"
    elif suffix in {".zip", ".gz", ".apk", ".jar", ".7z"}:
        glyph, color = "archiveFile", "#C49CE8"
    else:
        glyph, color = "report", "#8799b0"
    return line_icon(glyph, color)


class HexViewer(QTableView):
    """Immutable bytes shown as 16-byte rows without editor line numbers."""

    class Model(QAbstractTableModel):
        def __init__(self, parent) -> None:
            super().__init__(parent)
            self.data_bytes = b""
            self.offset = 0

        def rowCount(self, parent=None) -> int:  # noqa: N802
            return 0 if parent and parent.isValid() else (len(self.data_bytes) + 15) // 16

        def columnCount(self, parent=None) -> int:  # noqa: N802
            return 0 if parent and parent.isValid() else 18

        def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):  # noqa: N802
            if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
                return "Offset" if section == 0 else "ASCII" if section == 17 else f"{section - 1:02X}"
            return None

        def data(self, index, role=Qt.ItemDataRole.DisplayRole):
            if not index.isValid():
                return None
            start = index.row() * 16
            column = index.column()
            chunk = self.data_bytes[start:start + 16]
            if role == Qt.ItemDataRole.TextAlignmentRole:
                return Qt.AlignmentFlag.AlignLeft if column in {0, 17} else Qt.AlignmentFlag.AlignCenter
            if role == Qt.ItemDataRole.ForegroundRole and column in {0, 17}:
                dark = self.parent().palette().base().color().lightness() < 128
                return QColor(("#8CB9EC" if dark else "#245690") if column == 0 else
                              ("#A5C78E" if dark else "#3B6724"))
            if role == Qt.ItemDataRole.DisplayRole:
                if column == 0:
                    return f"{self.offset + start:08X}"
                if column == 17:
                    return "".join(chr(byte) if 32 <= byte < 127 else "." for byte in chunk)
                return f"{chunk[column - 1]:02X}" if column <= len(chunk) else ""
            return None

        def update_bytes(self, data_bytes: bytes, offset: int) -> None:
            self.beginResetModel()
            self.data_bytes, self.offset = data_bytes, offset
            self.endResetModel()

    def __init__(self) -> None:
        super().__init__()
        self.bytes_model = self.Model(self)
        self.setModel(self.bytes_model)
        self.setFont(QFont("Consolas", 10))
        self.setAlternatingRowColors(True)
        self.verticalHeader().hide()
        self.verticalHeader().setDefaultSectionSize(22)
        header = self.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        header.setDefaultSectionSize(self.fontMetrics().horizontalAdvance("FF") + 10)
        self.setColumnWidth(0, self.fontMetrics().horizontalAdvance("FFFFFFFF") + 22)
        self.setColumnWidth(17, self.fontMetrics().horizontalAdvance("F" * 16) + 16)
        self.horizontalHeader().setStretchLastSection(True)
        self.setSelectionBehavior(QTableView.SelectionBehavior.SelectRows)

    def copy_selection(self) -> None:
        model = self.bytes_model
        rows = sorted(index.row() for index in self.selectionModel().selectedRows())
        data = (b"".join(model.data_bytes[row * 16:(row + 1) * 16] for row in rows)
                if rows else model.data_bytes)
        QApplication.clipboard().setText(data.hex(" ").upper())


class JsonArtifact(QWidget):
    """Lazy structured view and searchable raw text for a report."""

    def __init__(self) -> None:
        super().__init__()
        self.report: dict | None = None
        self.serialized_report = ""
        self.locations: dict[tuple, tuple[int, int, int]] = {}
        self.selected_path: tuple = ()
        self.folded: set[tuple] = set()
        self.bracket_lines: dict[int, tuple] = {}
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        self.editor = ArtifactViewer()
        self.editor.setPlaceholderText("The selected report appears here.")
        self.editor.cursorPositionChanged.connect(self._highlight_cursor_brackets)
        split = QSplitter(Qt.Orientation.Horizontal)
        self.tree = EvidenceTree("JSON structure")
        self.tree.pathSelected.connect(self.select_path)
        left = QWidget()
        panel = QVBoxLayout(left)
        panel.setContentsMargins(0, 0, 0, 0)
        tree_header_widget = QWidget()
        tree_header_widget.setObjectName("artifactToolbar")
        tree_header_widget.setMinimumHeight(32)
        tree_header = QHBoxLayout(tree_header_widget)
        tree_header.setContentsMargins(6, 2, 3, 2)
        tree_header.addWidget(QLabel("JSON Structure"), 1)
        expand = QPushButton("Expand")
        expand.setToolTip("Expand the selected node one level")
        expand.clicked.connect(self._expand_selected)
        tree_header.addWidget(expand)
        collapse = QPushButton("Collapse")
        collapse.clicked.connect(self.tree.collapseAll)
        tree_header.addWidget(collapse)
        panel.addWidget(tree_header_widget)
        self.key_filter = QLineEdit()
        self.key_filter.setPlaceholderText("Filter keys…")
        self.key_filter.setClearButtonEnabled(True)
        self.key_filter.returnPressed.connect(self._filter_keys)
        self.key_filter.textChanged.connect(lambda text: self._filter_keys() if not text else None)
        key_filter_row = QHBoxLayout()
        key_filter_row.setContentsMargins(6, 0, 6, 0)
        key_filter_row.addWidget(self.key_filter)
        panel.addLayout(key_filter_row)
        self.tree.setHeaderHidden(True)
        panel.addWidget(self.tree, 1)
        split.addWidget(left)

        right = QWidget()
        document = QVBoxLayout(right)
        document.setContentsMargins(0, 0, 0, 0)
        toolbar = QWidget()
        toolbar.setObjectName("artifactToolbar")
        bar = QHBoxLayout(toolbar)
        bar.setContentsMargins(7, 2, 4, 2)
        bar.addWidget(QLabel("report.json"), 1)
        self.find_controls = ViewerSearchBar(self.editor, self)
        self.find_controls.matchActivated.connect(self._reveal_line)
        self.search = self.find_controls.field
        find = QPushButton("Find")
        find.clicked.connect(self.find_controls.focus_search)
        bar.addWidget(find)
        wrap = QPushButton("Wrap")
        wrap.setCheckable(True)
        wrap.toggled.connect(lambda enabled: self.editor.setLineWrapMode(
            QPlainTextEdit.LineWrapMode.WidgetWidth if enabled else QPlainTextEdit.LineWrapMode.NoWrap
        ))
        bar.addWidget(wrap)
        copy = QPushButton("Copy JSON")
        copy.clicked.connect(lambda: QApplication.clipboard().setText(self.serialized_report))
        bar.addWidget(copy)
        save = QPushButton("Save JSON")
        save.clicked.connect(self.save_report)
        bar.addWidget(save)
        document.addWidget(toolbar)
        document.addWidget(self.find_controls)
        position_row = QHBoxLayout()
        position_row.setContentsMargins(6, 0, 6, 0)
        self.path_label = QLabel("$")
        self.path_label.setTextFormat(Qt.TextFormat.PlainText)
        self.path_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        position_row.addWidget(self.path_label, 1)
        copy_path = QPushButton("Copy JSON Path")
        copy_path.setObjectName("artifactInlineAction")
        copy_path.clicked.connect(lambda: QApplication.clipboard().setText(json_path(self.selected_path)))
        position_row.addWidget(copy_path)
        copy_value = QPushButton("Copy Value")
        copy_value.setObjectName("artifactInlineAction")
        copy_value.clicked.connect(self._copy_value)
        position_row.addWidget(copy_value)
        self.fold_button = QPushButton("Fold / Unfold")
        self.fold_button.setObjectName("artifactInlineAction")
        self.fold_button.clicked.connect(self.toggle_fold)
        self.fold_button.setEnabled(False)
        position_row.addWidget(self.fold_button)
        document.addLayout(position_row)
        document.addWidget(self.editor, 1)
        document.addWidget(QLabel("JSON · Read only · UTF-8 · 2-space indentation"))
        split.addWidget(right)
        split.setSizes([210, 740])
        layout.addWidget(split, 1)

    def show_report(self, report: dict | None) -> None:
        if report is self.report:
            return
        self.report = report
        self.selected_path = ()
        self.folded.clear()
        self.editor.bracket_matches = []
        self.editor.search_matches = []
        self.key_filter.blockSignals(True)
        self.key_filter.clear()
        self.key_filter.blockSignals(False)
        self.tree.visible_paths = None
        text, self.locations = json_document(report) if report is not None else ("", {})
        self.serialized_report = text
        self.bracket_lines = {line: path for path, (start, end, _) in self.locations.items()
                              if end > start for line in (start, end)}
        self.editor.set_artifact(text, "json")
        self.tree.set_document(report, "Report")
        self.path_label.setText("$")
        self.editor.highlight_matches()
        if report is not None:
            self.select_path(())
        else:
            self.fold_button.setEnabled(False)

    def _expand_selected(self) -> None:
        item = self.tree.currentItem() or self.tree.topLevelItem(0)
        if item is not None:
            item.setExpanded(True)

    def _filter_keys(self) -> None:
        query = self.key_filter.text().strip().casefold()
        paths = None if not query else {
            path[:index]
            for path in self.locations if path and query in str(path[-1]).casefold()
            for index in range(1, len(path) + 1)
        }
        self.tree.visible_paths = paths
        self.tree.set_document(self.report, "Report")
        if paths is not None:
            pending = [self.tree.topLevelItem(0)]
            for _ in range(250):
                if not pending:
                    break
                item = pending.pop()
                if item is not None:
                    item.setExpanded(True)
                    pending.extend(item.child(i) for i in range(item.childCount()))

    def _copy_value(self) -> None:
        if self.report is None:
            return
        value = self.report
        for key in self.selected_path:
            value = value[key]
        QApplication.clipboard().setText(json.dumps(value, ensure_ascii=False, indent=2, default=str))

    def select_path(self, path: tuple) -> None:
        if path not in self.locations:
            return
        self.selected_path = path
        self.path_label.setText(" › ".join(["$", *(str(key) for key in path)]))
        start, end, column = self.locations[path]
        self.fold_button.setEnabled(end > start + 1)
        self._reveal_line(start)
        doc = self.editor.document()
        cursor = QTextCursor(doc.findBlockByNumber(start))
        cursor.setPosition(cursor.position() + column)
        self.editor.setTextCursor(cursor)
        self.editor.centerCursor()
        self._highlight_cursor_brackets()

    def _reveal_line(self, start: int) -> None:
        opened = {fold for fold in self.folded if self.locations[fold][0] < start < self.locations[fold][1]}
        if opened:
            self.folded.difference_update(opened)
            self._apply_folds()

    def _highlight_cursor_brackets(self) -> None:
        path = self.bracket_lines.get(self.editor.textCursor().blockNumber())
        doc = self.editor.document()
        self.editor.bracket_matches = []
        if path is not None:
            start, end, column = self.locations[path]
            opening = QTextCursor(doc.findBlockByNumber(start))
            opening.setPosition(opening.position() + column)
            closing = QTextCursor(doc.findBlockByNumber(end))
            indentation = len(closing.block().text()) - len(closing.block().text().lstrip(" "))
            closing.setPosition(closing.position() + indentation)
            current = self.editor.textCursor().position()
            if any(current in (cursor.position(), cursor.position() + 1) for cursor in (opening, closing)):
                for cursor in (opening, closing):
                    cursor.movePosition(QTextCursor.MoveOperation.NextCharacter, QTextCursor.MoveMode.KeepAnchor)
                self.editor.bracket_matches = [opening, closing]
        self.editor.highlight_matches()

    def toggle_fold(self) -> None:
        location = self.locations.get(self.selected_path)
        if not location or location[1] <= location[0] + 1:
            return
        if self.selected_path in self.folded:
            self.folded.remove(self.selected_path)
        else:
            self.folded.add(self.selected_path)
        self._apply_folds()

    def _apply_folds(self) -> None:
        events: dict[int, int] = {}
        for path in self.folded:
            first, last, _ = self.locations[path]
            events[first + 1] = events.get(first + 1, 0) + 1
            events[last] = events.get(last, 0) - 1
        document = self.editor.document()
        block = document.firstBlock()
        depth = 0
        while block.isValid():
            depth += events.get(block.blockNumber(), 0)
            block.setVisible(depth == 0)
            block.setLineCount(int(depth == 0))
            block = block.next()
        document.markContentsDirty(0, document.characterCount())
        self.editor.viewport().update()

    def save_report(self) -> None:
        if self.report is None:
            return
        content = self.serialized_report
        if not confirm_raw_export(self):
            return
        filename, _ = QFileDialog.getSaveFileName(self, "Save JSON report", "report.json", "JSON (*.json)")
        if filename:

            try:
                Path(filename).write_text(content + "\n", encoding="utf-8")
            except (OSError, UnicodeError) as error:
                QMessageBox.warning(self, "Could not save JSON", str(error))
