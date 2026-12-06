"""Native dialogs for findings registry actions."""
from __future__ import annotations

from importlib.util import find_spec
from pathlib import Path
from uuid import uuid4

from PyQt6.QtWidgets import (
    QButtonGroup,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QRadioButton,
    QSpinBox,
    QVBoxLayout,
)

from ..projects import Finding, Project, finding_fingerprint
from ..reporting import FORMATS

SEVERITIES = ("critical", "high", "warning", "info", "hotspot", "secure", "note")
_FORMATS = (
    ("pdf", "PDF", "fpdf"),
    ("html", "HTML", ""),
    ("json", "JSON", ""),
    ("csv", "CSV", ""),
    ("xlsx", "XLSX", "openpyxl"),
    ("md", "Markdown", ""),
)
_SCOPES = {"all": "All current findings", "filtered": "Current filtered results", "selected": "Selected findings"}


class AddFindingDialog(QDialog):
    def __init__(self, project: Project, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Add finding")
        self.setMinimumWidth(430)
        form = QFormLayout(self)
        self.title = QLineEdit()
        self.severity = QComboBox()
        self.severity.addItem("Select a severity", "")
        for level in SEVERITIES:
            self.severity.addItem(level.title(), level)
        self.target = QComboBox()
        self.target.addItem("No target", "")
        for target in project.targets:
            self.target.addItem(target.label, target.id)
        self.description = QPlainTextEdit()
        self.description.setFixedHeight(74)
        self.path = QLineEdit()
        self.line = QSpinBox()
        self.line.setRange(0, 2_147_483_647)
        self.line.setSpecialValueText("Unspecified")
        self.remediation = QPlainTextEdit()
        self.remediation.setFixedHeight(56)
        self.references = QLineEdit()
        for label, field in (
            ("Title (required)", self.title), ("Severity (required)", self.severity),
            ("Target", self.target), ("Description", self.description), ("Evidence path", self.path),
            ("Line", self.line), ("Remediation", self.remediation), ("References", self.references),
        ):
            form.addRow(label, field)
        form.addRow("Source", QLabel("Manual"))
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Cancel)
        self.save = buttons.addButton("Save Finding", QDialogButtonBox.ButtonRole.AcceptRole)
        self.save.setObjectName("primary")
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        form.addRow(buttons)
        self.title.textChanged.connect(self._validate)
        self.severity.currentIndexChanged.connect(self._validate)
        self.path.textChanged.connect(self._validate)
        self.line.valueChanged.connect(self._validate)
        self._validate()

    def _validate(self) -> None:
        self.save.setEnabled(bool(self.title.text().strip() and self.severity.currentData()
                                  and (self.path.text().strip() or not self.line.value())))

    def finding(self) -> Finding:
        target = self.target.currentData()
        path = self.path.text().strip()
        line = self.line.value() or None
        references = self.references.text().strip()
        return Finding(
            id=finding_fingerprint(target, "MANUAL", path, line, uuid4().hex),
            scan_id="", target_id=target, rule_id="MANUAL", title=self.title.text().strip(),
            severity=self.severity.currentData(), source="manual", path=path, line=line,
            message=self.description.toPlainText(), remediation=self.remediation.toPlainText(),
            owasp={"references": references} if references else {},
        )


class GenerateReportDialog(QDialog):
    def __init__(self, counts: dict[str, int], directory: Path, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Generate Report")
        self.resize(460, 360)
        self.counts = counts
        self.base_path = directory / f"findings-{uuid4().hex[:8]}"
        layout = QVBoxLayout(self)
        self.formats = QComboBox()
        self.formats.setAccessibleName("Report format")
        self.scopes = QButtonGroup(self)
        layout.addWidget(QLabel("Report format", objectName="apkOverviewHeading"))
        available = []
        for key, name, dependency in _FORMATS:
            if key not in FORMATS:
                continue
            index = self.formats.count()
            self.formats.addItem(name, key)
            if dependency and find_spec(dependency) is None:
                self.formats.model().item(index).setEnabled(False)
            else:
                available.append(index)
        self.formats.setCurrentIndex(available[0])
        layout.addWidget(self.formats)
        layout.addSpacing(6)
        layout.addWidget(QLabel("Report scope", objectName="apkOverviewHeading"))
        for key, name in _SCOPES.items():
            self._option(layout, self.scopes, key, name).setEnabled(bool(counts[key]))
        self.count = QLabel(objectName="apkOverviewMuted")
        layout.addWidget(self.count)
        layout.addWidget(QLabel("Destination", objectName="apkOverviewHeading"))
        destination = QHBoxLayout()
        self.path = QLineEdit()
        self.path.setAccessibleName("Destination path")
        self.path.textChanged.connect(self.path.setToolTip)
        destination.addWidget(self.path, 1)
        browse = QPushButton("Browse…")
        browse.clicked.connect(self._browse)
        destination.addWidget(browse)
        layout.addLayout(destination)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Cancel)
        self.generate = buttons.addButton("Generate report", QDialogButtonBox.ButtonRole.AcceptRole)
        self.generate.setObjectName("primary")
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self.scopes.buttons()[0].setChecked(True)
        self.formats.currentIndexChanged.connect(self._change_format)
        self.scopes.buttonClicked.connect(self._update)
        self.path.textChanged.connect(self._update)
        self._change_format()

    @staticmethod
    def _option(layout, group, key: str, text: str) -> QRadioButton:
        button = QRadioButton(text)
        button.setProperty("key", key)
        group.addButton(button)
        layout.addWidget(button)
        return button

    def format(self) -> str:
        return self.formats.currentData()

    def scope(self) -> str:
        return self.scopes.checkedButton().property("key")

    def output(self) -> Path:
        return Path(self.path.text().strip()).expanduser()

    def _change_format(self) -> None:
        path = self.output() if self.path.text().strip() else self.base_path
        if path.name:
            self.path.setText(str(path.with_suffix(f".{self.format()}")))
        self._update()

    def _update(self) -> None:
        count = self.counts[self.scope()]
        self.count.setText(f"{count} finding{'s' if count != 1 else ''} included")
        self.generate.setText(f"Generate {self.formats.currentText()}")
        path = self.output()
        self.generate.setEnabled(bool(count and path.is_absolute() and path.suffix.lower() == f".{self.format()}"))

    def _browse(self) -> None:
        filename, _ = QFileDialog.getSaveFileName(
            self, "Save findings report", self.path.text(), f"Report (*.{self.format()})",
        )
        if filename:
            self.path.setText(str(Path(filename).with_suffix(f".{self.format()}")))
