"""Start page: project launcher (New / Open / VCS) with recent projects."""
from __future__ import annotations

from typing import TYPE_CHECKING

from PyQt6.QtCore import QSize, Qt, QUrl
from PyQt6.QtGui import QDesktopServices
from PyQt6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QMenu,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from ..projects import Project
from .icon import line_icon

if TYPE_CHECKING:
    from .main import MainWindow


class HomeView(QScrollArea):
    """Welcome page: create, open or clone a project, and list recent ones."""

    def __init__(self, window: MainWindow) -> None:
        super().__init__(window)
        self.window = window
        self.setWidgetResizable(True)
        self.setFrameShape(QFrame.Shape.NoFrame)
        self.setObjectName("workspaceHome")

        surface = QWidget()
        surface.setObjectName("homeSurface")
        root = QVBoxLayout(surface)
        root.setContentsMargins(24, 30, 24, 24)
        body = QWidget()
        body.setMinimumWidth(600)
        body.setMaximumWidth(680)
        layout = QVBoxLayout(body)
        layout.setSpacing(16)

        title = QLabel("Welcome to MobiQube")
        title.setObjectName("welcomeTitle")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title.setWordWrap(True)
        layout.addWidget(title)
        description = QLabel(
            "Start a new audit project to analyze APKs and source code in an isolated workspace.\n"
            "Open an existing project or clone from version control."
        )
        description.setObjectName("welcomeDescription")
        description.setAlignment(Qt.AlignmentFlag.AlignCenter)
        description.setWordWrap(True)
        description.setMinimumHeight(45)
        layout.addWidget(description)

        launch = QHBoxLayout()
        launch.setSpacing(10)
        launch.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        self.new_button = self._launch_button("New Project", "plus", primary=True)
        self.open_button = self._launch_button("Open Project", "folder")
        self.vcs_button = self._launch_button("Get from VCS", "git")
        for button in (self.new_button, self.open_button, self.vcs_button):
            launch.addWidget(button)
        self.more_button = QToolButton()
        self.more_button.setObjectName("homeMore")
        self.more_button.setText("More Actions  ⌄")
        self.more_button.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextOnly)
        self.more_button.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        self.more_menu = QMenu(self.more_button)
        self.import_action = self.more_menu.addAction(
            line_icon("report", "#6d9cf0"), "Import Report…", window.import_report
        )
        self.quick_action = self.more_menu.addAction(
            line_icon("scan", "#6d9cf0"), "Quick Scan…", window.quick_scan
        )
        self.demo_action = self.more_menu.addAction(
            line_icon("flask", "#6d9cf0"), "Demo Project", window.demo_project
        )
        self.more_button.setMenu(self.more_menu)
        layout.addLayout(launch)
        layout.addWidget(self.more_button, alignment=Qt.AlignmentFlag.AlignHCenter)
        layout.addSpacing(10)

        section = QHBoxLayout()
        recent = QLabel("Recent Projects")
        recent.setObjectName("homeSection")
        section.addWidget(recent)
        section.addStretch(1)
        self.count_label = QLabel("")
        self.count_label.setObjectName("homeProjectMeta")
        section.addWidget(self.count_label)
        layout.addLayout(section)
        self.recents = QVBoxLayout()
        self.recents.setSpacing(2)
        layout.addLayout(self.recents)

        root.addStretch(1)
        root.addWidget(body, alignment=Qt.AlignmentFlag.AlignHCenter)
        root.addStretch(1)
        footer = QLabel(f"Workspace: {window.config.workspace}")
        footer.setObjectName("homeProjectMeta")
        footer.setWordWrap(False)
        footer.setMaximumWidth(460)
        footer.setToolTip(str(window.config.workspace))
        footer.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        footer.setText(footer.fontMetrics().elidedText(
            footer.text(), Qt.TextElideMode.ElideMiddle, footer.maximumWidth()
        ))
        root.addWidget(footer, alignment=Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignBottom)
        self.setWidget(surface)

        self.new_button.clicked.connect(window.new_project)
        self.open_button.clicked.connect(window.open_project_dialog)
        self.vcs_button.clicked.connect(window.get_from_vcs)
        self.refresh_recents()

    # -- launch row ------------------------------------------------------

    def _launch_button(self, text: str, icon: str, *, primary: bool = False) -> QPushButton:
        button = QPushButton(line_icon(icon, "#ffffff" if primary else "#6d9cf0"), text)
        button.setObjectName("homeLaunch")
        button.setProperty("primary", primary)
        button.setIconSize(QSize(18, 18))
        button.setAccessibleName(text)
        button.setToolTip(text)
        button.setMinimumHeight(38)
        button.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        return button

    # -- recent projects -------------------------------------------------

    def refresh_recents(self) -> None:
        while self.recents.count():
            item = self.recents.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.hide()
                widget.deleteLater()

        store = getattr(self.window, "project_store", None)
        projects = store.list() if store is not None else []
        self.count_label.setText(f"{len(projects)} project(s)" if projects else "")
        if not projects:
            empty = QLabel(
                "No projects yet. Use New Project to link an APK and its source, "
                "or clone a repository."
            )
            empty.setObjectName("welcomeDescription")
            empty.setWordWrap(True)
            self.recents.addWidget(empty)
            return
        for project in projects:
            self.recents.addWidget(self._project_row(project, store))

    def _project_row(self, project: Project, store) -> QWidget:
        summary = store.summary(project.id)
        temporary = (store.tmp_root / project.id / "project.json").is_file()
        row = QFrame()
        row.setObjectName("homeProjectRow")
        layout = QHBoxLayout(row)
        layout.setContentsMargins(7, 4, 7, 4)
        layout.setSpacing(8)

        glyph, color = self._project_glyph(project)
        icon = QLabel()
        icon.setPixmap(line_icon(glyph, color).pixmap(16, 16))
        layout.addWidget(icon)

        open_button = QPushButton(project.name)
        open_button.setObjectName("homeProject")
        open_button.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        open_button.setToolTip("\n".join(
            [project.name]
            + [f"{target.kind}: {target.path}" for target in project.targets]
        ))
        open_button.clicked.connect(
            lambda _checked=False, project_id=project.id: self.window.open_project(project_id)
        )
        layout.addWidget(open_button, 1)

        layout.addWidget(self._meta_label(project, summary, temporary))
        if temporary:
            save = QPushButton("Save")
            save.setObjectName("homeProjectAction")
            save.setToolTip("Save this Quick Scan as a regular project")
            save.clicked.connect(
                lambda _checked=False, project_id=project.id: self.window.promote_project(project_id)
            )
            layout.addWidget(save)

        row.customContextMenuRequested.connect(
            lambda point, project_id=project.id: self._context_menu(project_id, row.mapToGlobal(point))
        )
        row.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        return row

    def _meta_label(self, project: Project, summary: dict, temporary: bool) -> QLabel:
        kinds: list[str] = []
        for target in project.targets:
            label = {"apk": "APK", "source": "Source", "vcs": "Repository"}.get(
                target.kind, target.kind
            )
            if label not in kinds:
                kinds.append(label)
        parts = [f"{summary['findings']} finding(s)"]
        missing = any(target.state == "missing" for target in project.targets)
        meta = "  ·  ".join((["Temporary"] if temporary else []) + [" + ".join(kinds) or "No target"] + parts)
        if missing:
            meta += "  ·  target missing"
        label = QLabel(meta)
        label.setObjectName("homeProjectMeta")
        label.setToolTip(project.description or project.id)
        return label

    @staticmethod
    def _project_glyph(project: Project) -> tuple[str, str]:
        kinds = {target.kind for target in project.targets}
        if kinds == {"apk"}:
            return "cube", "#e3b841"
        if {"apk"} & kinds and kinds - {"apk"}:
            return "stack", "#8f7cf0"
        if kinds == {"vcs"}:
            return "git", "#6eb6fc"
        return "folder", "#6eb6fc"

    def _context_menu(self, project_id: str, global_pos) -> None:
        store = getattr(self.window, "project_store", None)
        if store is None:
            return
        project = store.get(project_id)
        if project is None:
            return
        menu = QMenu(self)
        menu.addAction("Open", lambda: self.window.open_project(project_id))
        if (store.tmp_root / project_id / "project.json").is_file():
            menu.addAction(
                "Save as Project…", lambda: self.window.promote_project(project_id)
            )
        directory = store.project_dir(project_id)
        menu.addAction(
            "Reveal Project Folder",
            lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(str(directory))),
        )
        menu.addSeparator()
        menu.addAction("Delete Project…", lambda: self._confirm_delete(project_id))
        menu.exec(global_pos)

    def _confirm_delete(self, project_id: str) -> None:
        if QMessageBox.question(
            self,
            "Delete Project",
            "Delete this project and all of its scans, findings and reports?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        ) == QMessageBox.StandardButton.Yes:
            self.window.delete_project(project_id)
