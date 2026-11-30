"""A non-modal window that temporarily hosts an integrated page's content."""
from __future__ import annotations

from PyQt6.QtCore import QSize, Qt
from PyQt6.QtWidgets import QDialog, QHBoxLayout, QLabel, QSizeGrip, QVBoxLayout, QWidget

from .icon import line_icon
from .window_chrome import WindowButtons, WindowMenuBar


class ToolWindow(QDialog):
    def __init__(self, owner: QWidget, page: QWidget, content: QWidget, title: str) -> None:
        super().__init__(owner, Qt.WindowType.Tool | Qt.WindowType.FramelessWindowHint)
        self.setObjectName("workspaceToolWindow")
        self.page = page
        self.content = content
        self.setWindowTitle(title)
        self.setWindowIcon(owner.windowIcon())
        self.setWindowModality(Qt.WindowModality.NonModal)
        self.setAttribute(Qt.WidgetAttribute.WA_QuitOnClose, False)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        header = WindowMenuBar(self, allow_maximize=False)
        identity = QWidget()
        caption = QHBoxLayout(identity)
        caption.setContentsMargins(6, 0, 4, 0)
        brand = QLabel()
        brand.setPixmap(line_icon("cube", "#4bc6b6").pixmap(20, 20))
        caption.addWidget(brand)
        caption.addWidget(QLabel(title))
        identity.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        header.setCornerWidget(identity, Qt.Corner.TopLeftCorner)
        header.setCornerWidget(WindowButtons(self, close_only=True), Qt.Corner.TopRightCorner)
        layout.addWidget(header)
        self.resize_grip = QSizeGrip(self)
        self.resize_grip.setFixedSize(13, 13)
        self.resize_grip.setToolTip("Drag to resize")
        size = QSize(900, 620)
        screen = owner.screen()
        self.resize(size.boundedTo(screen.availableGeometry().size()) if screen else size)
        self.finished.connect(self._return_content)

    def resizeEvent(self, event) -> None:  # noqa: N802 - Qt override
        super().resizeEvent(event)
        self.resize_grip.move(self.width() - self.resize_grip.width() - 1,
                              self.height() - self.resize_grip.height() - 1)

    def show_tool(self) -> None:
        if self.content.parentWidget() is not self:
            self.page.layout().removeWidget(self.content)
            self.layout().addWidget(self.content, 1)
            self.content.show()
        self.resize_grip.raise_()
        if self.isMinimized():
            self.showNormal()
        else:
            self.show()
        self.raise_()
        self.activateWindow()

    def _return_content(self) -> None:
        if self.content.parentWidget() is self:
            self.layout().removeWidget(self.content)
            self.page.layout().addWidget(self.content)
            self.content.show()
