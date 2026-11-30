"""New Project / Quick Scan dialog: name a project and link analysis targets."""
from __future__ import annotations

from pathlib import Path

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
)

from ..projects import Target

_KIND_LABELS = {"apk": "APK", "source": "Source", "vcs": "Repository"}


class NewProjectDialog(QDialog):
    """Collect a project name, an optional description and its targets.

    In ``ephemeral`` mode (Quick Scan) the same form is reused but the project
    is stored under ``workspace/.tmp`` and at least one target is required.
    """

    def __init__(self, parent=None, *, ephemeral: bool = False) -> None:
        super().__init__(parent)
        self.ephemeral = ephemeral
        self.setWindowTitle("Quick Scan" if ephemeral else "New Project")
        self.setMinimumWidth(560)

        layout = QVBoxLayout(self)
        intro = QLabel(
            "Start a temporary Quick Scan project. It can be saved as a regular "
            "project once the analysis is done."
            if ephemeral
            else "A project groups one or more targets (an APK and/or its source "
            "tree) and keeps its own scans, findings, activity and reports."
        )
        intro.setObjectName("welcomeDescription")
        intro.setWordWrap(True)
        layout.addWidget(intro)

        form = QFormLayout()
        self.name = QLineEdit()
        self.name.setPlaceholderText("AndroGoat")
        self.description = QLineEdit()
        self.description.setPlaceholderText("Optional")
        form.addRow("Project name:", self.name)
        form.addRow("Description:", self.description)
        layout.addLayout(form)

        header = QHBoxLayout()
        header.addWidget(QLabel("Targets"))
        header.addStretch(1)
        self.remove = QPushButton("Remove")
        header.addWidget(self.remove)
        layout.addLayout(header)

        self.targets = QListWidget()
        self.targets.setMinimumHeight(130)
        layout.addWidget(self.targets, 1)

        row = QHBoxLayout()
        self.add_apk = QPushButton("Add APK…")
        self.add_source = QPushButton("Add Source Folder…")
        row.addWidget(self.add_apk)
        row.addWidget(self.add_source)
        row.addStretch(1)
        layout.addLayout(row)

        self.buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Cancel)
        self.create = self.buttons.addButton(
            "Start Quick Scan" if ephemeral else "Create Project",
            QDialogButtonBox.ButtonRole.AcceptRole,
        )
        self.create.setObjectName("primary")
        self.buttons.rejected.connect(self.reject)
        self.create.clicked.connect(self.accept)
        layout.addWidget(self.buttons)

        self.add_apk.clicked.connect(self._add_apk)
        self.add_source.clicked.connect(self._add_source)
        self.remove.clicked.connect(self._remove_selected)
        self.name.textChanged.connect(self._sync_create_state)
        self.targets.model().rowsInserted.connect(self._sync_create_state)
        self.targets.model().rowsRemoved.connect(self._sync_create_state)
        self._sync_create_state()

    # -- target management ----------------------------------------------

    def add_target(self, kind: str, path: str, label: str = "") -> None:
        kind = kind if kind in _KIND_LABELS else "source"
        resolved = Path(path).expanduser()
        display = label or resolved.name or str(resolved)
        suffix = "" if resolved.exists() else "  (missing)"
        item = QListWidgetItem(f"{_KIND_LABELS[kind]}  ·  {display}{suffix}")
        item.setData(Qt.ItemDataRole.UserRole, kind)
        item.setData(Qt.ItemDataRole.UserRole + 1, str(resolved))
        item.setToolTip(str(resolved))
        self.targets.addItem(item)
        if not self.name.text().strip():
            stem = resolved.stem if kind == "apk" else resolved.name
            self.name.setText(stem or display)

    def _add_apk(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Select APK", "", "Android packages (*.apk *.ipa);;All files (*)"
        )
        if path:
            self.add_target("apk", path)

    def _add_source(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Choose the source folder")
        if path:
            self.add_target("source", path)

    def _remove_selected(self) -> None:
        for item in self.targets.selectedItems():
            self.targets.takeItem(self.targets.row(item))

    # -- validation ------------------------------------------------------

    def _sync_create_state(self, *_args: object) -> None:
        ready = bool(self.name.text().strip())
        if self.ephemeral:
            ready = ready and self.targets.count() > 0
        self.create.setEnabled(ready)

    def accept(self) -> None:  # noqa: D401 - Qt override
        if not self.name.text().strip():
            QMessageBox.information(self, self.windowTitle(), "Enter a project name.")
            return
        if self.ephemeral and self.targets.count() == 0:
            QMessageBox.information(
                self, "Quick Scan", "Add at least one APK or source folder."
            )
            return
        super().accept()

    # -- results ---------------------------------------------------------

    def project_name(self) -> str:
        return self.name.text().strip()

    def description_text(self) -> str:
        return self.description.text().strip()

    def target_list(self) -> list[Target]:
        targets: list[Target] = []
        for index in range(self.targets.count()):
            item = self.targets.item(index)
            targets.append(
                Target(
                    id="",
                    kind=str(item.data(Qt.ItemDataRole.UserRole) or "source"),
                    path=str(item.data(Qt.ItemDataRole.UserRole + 1) or ""),
                    label=item.text().split("·", 1)[-1].strip(),
                )
            )
        return targets
