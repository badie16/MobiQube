"""Start page for opening local analysis targets and reports."""
from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from PyQt6.QtCore import QSize, Qt
from PyQt6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from .icon import line_icon

if TYPE_CHECKING:
    from .main import MainWindow


class HomeView(QScrollArea):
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
        body.setMinimumWidth(510)
        body.setMaximumWidth(530)
        layout = QVBoxLayout(body)
        layout.setSpacing(16)

        title = QLabel("Welcome to MobiQube")
        title.setObjectName("welcomeTitle")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title.setWordWrap(True)
        layout.addWidget(title)
        description = QLabel(
            "Open an Android or React Native source folder to start a local scan.\n"
            "Open an APK to analyze it with MobSF."
        )
        description.setObjectName("welcomeDescription")
        description.setAlignment(Qt.AlignmentFlag.AlignCenter)
        description.setWordWrap(True)
        description.setMinimumHeight(45)
        layout.addWidget(description)

        actions = QHBoxLayout()
        actions.setSpacing(18)
        actions.addStretch()
        for label, icon, callback in (
            ("Open Folder", "folder", window.open_source_folder),
            ("Open APK", "cube", window.open_apk),
            ("Open Report", "report", window.open_local_report),
        ):
            button = QPushButton()
            button.setIcon(line_icon(icon, "#6d9cf0"))
            button.setIconSize(QSize(24, 24))
            button.setAccessibleName(label)
            button.setToolTip(label)
            button.setObjectName("homeAction")
            button.setProperty("defaultAction", icon == "folder")
            button.setFixedSize(56, 56)
            button.clicked.connect(callback)
            tile = QVBoxLayout()
            tile.setSpacing(8)
            tile.addWidget(button, alignment=Qt.AlignmentFlag.AlignHCenter)
            caption = QLabel(label)
            caption.setObjectName("homeActionLabel")
            caption.setAlignment(Qt.AlignmentFlag.AlignHCenter)
            caption.setMinimumWidth(115)
            tile.addWidget(caption)
            actions.addLayout(tile)
        actions.addStretch()
        layout.addLayout(actions)
        layout.addSpacing(10)

        recent = QLabel("Recent Projects")
        recent.setObjectName("homeSection")
        layout.addWidget(recent)
        self.recents = QVBoxLayout()
        self.recents.setSpacing(3)
        layout.addLayout(self.recents)
        root.addStretch(1)
        root.addWidget(body, alignment=Qt.AlignmentFlag.AlignHCenter)
        root.addStretch(2)
        self.setWidget(surface)
        self.refresh_recents()

    def refresh_recents(self) -> None:
        while self.recents.count():
            item = self.recents.takeAt(0)
            widget = item.widget()
            widget.hide()
            widget.deleteLater()

        paths = self.window._settings.value("recent_targets", [], type=list)
        if not paths:
            empty = QLabel("Recently opened folders and APKs will appear here.")
            empty.setObjectName("welcomeDescription")
            self.recents.addWidget(empty)
            return
        for path in paths:
            target = Path(path)
            is_apk = target.suffix.lower() in {".apk", ".ipa"}
            icon = line_icon("cube", "#e3b841") if is_apk else line_icon("folder", "#6eb6fc")
            user_home = Path.home()
            display = f"~/{target.relative_to(user_home).as_posix()}" if (
                target.is_relative_to(user_home)
            ) else target.as_posix()
            button = QPushButton(icon, display)
            button.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
            button.setObjectName("homeRecent")
            button.setToolTip(str(target))
            button.clicked.connect(lambda _checked=False, target=target: self._open_recent(target))
            self.recents.addWidget(button)

    def _open_recent(self, target: Path) -> None:
        if target.is_dir():
            self.window.load_source_folder(str(target))
        elif target.is_file():
            self.window.load_app(str(target))
        else:
            QMessageBox.information(self, "Recent Project", "This recent project could not be found.")
