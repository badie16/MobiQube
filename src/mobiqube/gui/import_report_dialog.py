"""Import Report dialog: turn a saved JSON report into an isolated project."""
from __future__ import annotations

import json
from pathlib import Path

from PyQt6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
)


class ImportReportDialog(QDialog):
    """Pick a JSON report and name the project that will own it."""

    def __init__(self, parent=None, reports_dir: Path | str | None = None) -> None:
        super().__init__(parent)
        self.reports_dir = Path(reports_dir) if reports_dir else Path.home()
        self.setWindowTitle("Import Report")
        self.setMinimumWidth(560)

        layout = QVBoxLayout(self)
        intro = QLabel(
            "Import a MobiQube JSON report (project scan or MobSF analysis). "
            "The report and its findings become an isolated project."
        )
        intro.setObjectName("welcomeDescription")
        intro.setWordWrap(True)
        layout.addWidget(intro)

        form = QFormLayout()
        path_row = QHBoxLayout()
        self.path = QLineEdit()
        self.path.setPlaceholderText("Path to a .json report")
        self.browse = QPushButton("Browse…")
        path_row.addWidget(self.path, 1)
        path_row.addWidget(self.browse)
        form.addRow("Report file:", path_row)

        self.name = QLineEdit()
        self.name.setPlaceholderText("Project name")
        form.addRow("Project name:", self.name)
        layout.addLayout(form)

        self.buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Cancel)
        self.import_button = self.buttons.addButton(
            "Import", QDialogButtonBox.ButtonRole.AcceptRole
        )
        self.import_button.setObjectName("primary")
        self.buttons.rejected.connect(self.reject)
        self.import_button.clicked.connect(self.accept)
        layout.addWidget(self.buttons)

        self.browse.clicked.connect(self._browse)

    def _browse(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Select a JSON report", str(self.reports_dir), "JSON reports (*.json)"
        )
        if not path:
            return
        self.path.setText(path)
        if not self.name.text().strip():
            self.name.setText(Path(path).stem)

    def accept(self) -> None:  # noqa: D401 - Qt override
        path = Path(self.path.text().strip()).expanduser()
        if not path.is_file():
            QMessageBox.information(self, "Import Report", "Select an existing report file.")
            return
        if path.suffix.lower() != ".json":
            QMessageBox.information(self, "Import Report", "The report must be a JSON file.")
            return
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, "Import Report", f"Cannot read the report:\n{exc}")
            return
        if not isinstance(data, (dict, list)):
            QMessageBox.information(
                self, "Import Report", "Expected a JSON report object or list."
            )
            return
        if not self.name.text().strip():
            self.name.setText(path.stem)
        super().accept()

    def report_path(self) -> str:
        return str(Path(self.path.text().strip()).expanduser())

    def project_name(self) -> str:
        return self.name.text().strip()
