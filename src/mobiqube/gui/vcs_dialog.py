"""Get from VCS dialog: clone a Git repository and create a project from it."""
from __future__ import annotations

import contextlib
import re
from typing import Any

from PyQt6.QtWidgets import (
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
)

from .. import vcs


def _repo_name(url: str) -> str:
    value = url.strip().rstrip("/")
    if "://" in value:
        tail = value.split("://", 1)[1]
        tail = tail.split("/", 1)[1] if "/" in tail else tail
    elif ":" in value:
        tail = value.split(":", 1)[1]
    else:
        tail = value
    name = tail.rstrip("/").split("/")[-1]
    if name.endswith(".git"):
        name = name[:-4]
    return re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-") or "repository"


class VcsDialog(QDialog):
    """Minimal clone dialog: URL, branch, optional token, destination."""

    def __init__(self, parent, config, *, runner: Any = None) -> None:
        super().__init__(parent)
        self.config = config
        self.runner = runner or vcs
        self.result: dict[str, Any] | None = None
        self._destination_touched = False
        self._busy = False
        self.setWindowTitle("Get from VCS")
        self.setMinimumWidth(620)

        layout = QVBoxLayout(self)
        intro = QLabel(
            "Clone a Git repository (GitHub, GitLab, Bitbucket, Azure DevOps, "
            "Gitea or any self-hosted server) and open it as a new MobiQube project."
        )
        intro.setObjectName("welcomeDescription")
        intro.setWordWrap(True)
        layout.addWidget(intro)

        form = QFormLayout()
        self.url = QLineEdit()
        self.url.setPlaceholderText("https://github.com/org/mobile-app.git")
        form.addRow("Repository URL:", self.url)

        branch_row = QHBoxLayout()
        self.branch = QComboBox()
        self.branch.setEditable(True)
        self.branch.addItem("main")
        self.refresh_refs = QPushButton("Refresh")
        self.refresh_refs.setToolTip("Read branches and tags from the remote")
        branch_row.addWidget(self.branch, 1)
        branch_row.addWidget(self.refresh_refs)
        form.addRow("Branch / Tag (optional):", branch_row)

        self.auth = QComboBox()
        self.auth.addItems(["SSH (system key)", "HTTPS + token (PAT)"])
        form.addRow("Authentication:", self.auth)

        self.token = QLineEdit()
        self.token.setEchoMode(QLineEdit.EchoMode.Password)
        self.token.setPlaceholderText("Personal access token (private HTTPS repositories)")
        self.token.setEnabled(False)
        form.addRow("Token:", self.token)

        destination_row = QHBoxLayout()
        self.destination = QLineEdit()
        self.destination.setPlaceholderText("Destination folder")
        self.browse = QPushButton("…")
        self.browse.setFixedWidth(32)
        destination_row.addWidget(self.destination, 1)
        destination_row.addWidget(self.browse)
        form.addRow("Destination:", destination_row)
        layout.addLayout(form)

        self.status = QLabel("")
        self.status.setObjectName("welcomeDescription")
        self.status.setWordWrap(True)
        layout.addWidget(self.status)

        self.buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Cancel)
        self.clone_button = self.buttons.addButton(
            "Clone", QDialogButtonBox.ButtonRole.AcceptRole
        )
        self.clone_button.setObjectName("primary")
        self.buttons.rejected.connect(self.reject)
        self.clone_button.clicked.connect(self._clone)
        layout.addWidget(self.buttons)

        self.url.editingFinished.connect(self._suggest_destination)
        self.destination.textEdited.connect(lambda _text: setattr(self, "_destination_touched", True))
        self.auth.currentIndexChanged.connect(
            lambda index: self.token.setEnabled(index == 1)
        )
        self.refresh_refs.clicked.connect(self._load_refs)
        self.browse.clicked.connect(self._browse)
        self._suggest_destination()

    # -- helpers ---------------------------------------------------------

    def _suggest_destination(self) -> None:
        if self._destination_touched:
            return
        url = self.url.text().strip()
        if not url:
            self.destination.setText(str(self.config.checkouts_dir))
            return
        self.destination.setText(str(self.config.checkouts_dir / _repo_name(url)))

    def _token(self) -> str | None:
        if self.auth.currentIndex() != 1:
            return None
        value = self.token.text().strip()
        return value or None

    def _browse(self) -> None:
        start = self.destination.text().strip() or str(self.config.checkouts_dir)
        path = QFileDialog.getExistingDirectory(self, "Choose the destination folder", start)
        if path:
            self._destination_touched = True
            self.destination.setText(path)

    def _submit(self, work, on_result, on_error) -> bool:
        host = self.parent()
        submit = getattr(host, "submit", None)
        if callable(submit):
            submit(work, on_result=on_result, on_error=on_error)
            return True
        try:
            on_result(work())
        except Exception as exc:  # pragma: no cover - fallback without a host
            on_error(str(exc))
        return False

    def _load_refs(self) -> None:
        try:
            url = vcs.validate_url(self.url.text())
        except vcs.VcsError as exc:
            self.status.setText(str(exc))
            return
        self.status.setText("Reading branches and tags…")
        self.refresh_refs.setEnabled(False)

        def done(result: dict[str, list[str]]) -> None:
            with contextlib.suppress(RuntimeError):
                self.refresh_refs.setEnabled(True)
                current = self.branch.currentText()
                self.branch.clear()
                for name in result.get("heads", []) or ["main"]:
                    self.branch.addItem(name)
                for name in result.get("tags", []):
                    self.branch.addItem(name)
                if current and self.branch.findText(current) < 0:
                    self.branch.addItem(current)
                self.branch.setCurrentText(current or "main")
                self.status.setText(
                    f"{len(result.get('heads', []))} branch(es), "
                    f"{len(result.get('tags', []))} tag(s)."
                )

        def failed(message: str) -> None:
            with contextlib.suppress(RuntimeError):
                self.refresh_refs.setEnabled(True)
                self.status.setText(f"Cannot read refs: {message}")

        self._submit(
            lambda: self.runner.list_refs(url, self._token()),
            on_result=done,
            on_error=failed,
        )

    def _clone(self) -> None:
        if self._busy:
            return
        try:
            url = vcs.validate_url(self.url.text())
        except vcs.VcsError as exc:
            self.status.setText(str(exc))
            return
        destination = self.destination.text().strip()
        if not destination:
            self.status.setText("Choose a destination folder.")
            return
        branch = self.branch.currentText().strip() or None
        token = self._token()
        self._busy = True
        self.clone_button.setEnabled(False)
        self.refresh_refs.setEnabled(False)
        self.status.setText("Cloning…")

        def done(info: dict[str, Any]) -> None:
            with contextlib.suppress(RuntimeError):
                self._busy = False
                self.result = info
                super(VcsDialog, self).accept()

        def failed(message: str) -> None:
            with contextlib.suppress(RuntimeError):
                self._busy = False
                self.clone_button.setEnabled(True)
                self.refresh_refs.setEnabled(True)
                self.status.setText(f"Clone failed: {message}")

        self._submit(
            lambda: self.runner.clone(url, destination, branch, token),
            on_result=done,
            on_error=failed,
        )
