"""Open Project dialog: pick an existing project from the workspace."""
from __future__ import annotations

from pathlib import Path

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QVBoxLayout,
)

from ..projects import Project, ProjectStore

_KIND_ORDER = {"apk": "APK", "source": "Source", "vcs": "Repository"}


def _targets_label(project: Project) -> str:
    if not project.targets:
        return "No targets yet"
    kinds = [_KIND_ORDER.get(target.kind, target.kind) for target in project.targets]
    unique: list[str] = []
    for kind in kinds:
        if kind not in unique:
            unique.append(kind)
    return " + ".join(unique)


class OpenProjectDialog(QDialog):
    """List the projects of a workspace with a filter and open one."""

    def __init__(self, parent, store: ProjectStore, *, title: str = "Open Project") -> None:
        super().__init__(parent)
        self.store = store
        self.selected_id: str | None = None
        self.setWindowTitle(title)
        self.setMinimumSize(560, 420)

        layout = QVBoxLayout(self)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Filter projects…")
        layout.addWidget(self.search)

        self.list = QListWidget()
        layout.addWidget(self.list, 1)

        self.empty = QLabel("No projects yet. Create one from the Home page.")
        self.empty.setObjectName("welcomeDescription")
        self.empty.setWordWrap(True)
        layout.addWidget(self.empty)

        self.buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Open | QDialogButtonBox.StandardButton.Cancel
        )
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)
        layout.addWidget(self.buttons)

        self.search.textChanged.connect(self._populate)
        self.list.itemDoubleClicked.connect(lambda _item: self.accept())
        self._populate()

    def _populate(self, *_args: object) -> None:
        needle = self.search.text().strip().lower()
        self.list.clear()
        projects = self.store.list()
        shown = 0
        for project in projects:
            summary = self.store.summary(project.id)
            haystack = f"{project.name} {project.description} {_targets_label(project)}".lower()
            if needle and needle not in haystack:
                continue
            temporary = (self.store.tmp_root / project.id / "project.json").is_file()
            meta = [
                "Temporary" if temporary else "Project",
                _targets_label(project),
                f"{summary['findings']} finding(s)",
                f"{summary['scans']} scan(s)",
                project.updated_at[:10],
            ]
            item = QListWidgetItem(f"{project.name}\n{'  ·  '.join(meta)}")
            item.setData(Qt.ItemDataRole.UserRole, project.id)
            item.setToolTip(
                "\n".join(
                    [f"{project.name}  ({Path(self.store.project_dir(project.id)).name})"]
                    + [f"{t.kind}: {t.path}" for t in project.targets]
                )
            )
            self.list.addItem(item)
            shown += 1
        self.empty.setVisible(shown == 0)
        if shown:
            self.list.setCurrentRow(0)

    def accept(self) -> None:  # noqa: D401 - Qt override
        item = self.list.currentItem()
        if item is None:
            return
        self.selected_id = str(item.data(Qt.ItemDataRole.UserRole) or "")
        super().accept()
