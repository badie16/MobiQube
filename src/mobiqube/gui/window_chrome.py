"""Shared controls and drag surface for MobiQube title bars."""
from __future__ import annotations

from PyQt6.QtCore import QEvent, Qt
from PyQt6.QtGui import QMouseEvent
from PyQt6.QtWidgets import QApplication, QHBoxLayout, QMenu, QMenuBar, QToolButton, QWidget

from .icon import line_icon


def toggle_maximized(window: QWidget) -> None:
    if window.isMaximized():
        window.showNormal()
    else:
        window.showMaximized()


class WindowMenuBar(QMenuBar):
    """Let the application menu bar double as the window's drag surface."""

    def __init__(self, window: QWidget, *, allow_maximize: bool = True) -> None:
        super().__init__(window)
        self.host = window
        self.allow_maximize = allow_maximize
        self.drag_origin = None
        self._open_menu: QMenu | None = None
        self.setNativeMenuBar(False)

    def watch_menus(self) -> None:
        for action in self.actions():
            menu = action.menu()
            if menu is not None:
                menu.aboutToShow.connect(lambda menu=menu: self._track_menu(menu))
                menu.aboutToHide.connect(lambda menu=menu: self._untrack_menu(menu))

    def _track_menu(self, menu: QMenu) -> None:
        self._open_menu = menu
        QApplication.instance().installEventFilter(self)

    def _untrack_menu(self, menu: QMenu) -> None:
        if self._open_menu is menu:
            self._open_menu = None
            QApplication.instance().removeEventFilter(self)

    def eventFilter(self, watched, event: QEvent) -> bool:  # noqa: N802 - Qt override
        menu = self._open_menu
        if (
            menu is not None
            and menu.isVisible()
            and isinstance(event, QMouseEvent)
            and event.type() == QEvent.Type.MouseButtonPress
        ):
            position = event.globalPosition().toPoint()
            if self.actionAt(self.mapFromGlobal(position)) is not None:
                return False
            if menu.rect().contains(menu.mapFromGlobal(position)):
                return False
            popup = QApplication.activePopupWidget()
            while isinstance(popup, QMenu) and popup is not menu:
                if popup.rect().contains(popup.mapFromGlobal(position)):
                    return False
                popup = popup.parentWidget()
            menu.close()
            self.setActiveAction(None)
        return super().eventFilter(watched, event)

    def mousePressEvent(self, event) -> None:  # noqa: N802 - Qt override
        if event.button() == Qt.MouseButton.LeftButton and not self.actionAt(event.position().toPoint()):
            self.drag_origin = event.globalPosition().toPoint()
            event.accept()
            return
        self.drag_origin = None
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event) -> None:  # noqa: N802 - Qt override
        if self.drag_origin is not None and event.buttons() & Qt.MouseButton.LeftButton:
            position = event.globalPosition().toPoint()
            if (position - self.drag_origin).manhattanLength() >= QApplication.startDragDistance():
                handle = self.host.windowHandle()
                if handle and handle.startSystemMove():
                    self.drag_origin = None
                elif not self.host.isMaximized():
                    self.host.move(self.host.pos() + position - self.drag_origin)
                    self.drag_origin = position
            return
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event) -> None:  # noqa: N802 - Qt override
        self.drag_origin = None
        super().mouseReleaseEvent(event)

    def mouseDoubleClickEvent(self, event) -> None:  # noqa: N802 - Qt override
        if (
            self.allow_maximize
            and event.button() == Qt.MouseButton.LeftButton
            and not self.actionAt(event.position().toPoint())
        ):
            self.drag_origin = None
            toggle_maximized(self.host)
            event.accept()
            return
        super().mouseDoubleClickEvent(event)


class WindowButtons(QWidget):
    _resize_border = 5

    def __init__(self, window: QWidget, *, close_only: bool = False) -> None:
        super().__init__()
        self.host = window
        self.maximize: QToolButton | None = None
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(5)
        actions = [("close", "Close", window.close)]
        if not close_only:
            actions[:0] = [
                ("minimize", "Minimize", window.showMinimized),
                ("maximize", "Maximize", lambda: toggle_maximized(window)),
            ]
        for glyph, label, callback in actions:
            close = glyph == "close"
            button = QToolButton()
            button.setObjectName("windowClose" if close else "windowControl")
            button.setIcon(line_icon(glyph, "#8799b0"))
            button.setToolTip(label)
            button.setAccessibleName(label)
            button.clicked.connect(callback)
            row.addWidget(button)
            if glyph == "maximize":
                self.maximize = button
            if close:
                self.close_button = button
                button.installEventFilter(self)
        self._sync_state()
        window.installEventFilter(self)

    def _sync_state(self) -> None:
        maximized = self.host.isMaximized()
        border = 0 if maximized else self._resize_border
        self.host.setContentsMargins(border, border, border, border)
        if self.maximize is None:
            return
        caption = "Restore" if maximized else "Maximize"
        self.maximize.setIcon(line_icon("restore" if maximized else "maximize", "#8799b0"))
        self.maximize.setToolTip(caption)
        self.maximize.setAccessibleName(caption)

    def eventFilter(self, watched, event: QEvent) -> bool:  # noqa: N802 - Qt override
        if watched is self.close_button:
            if event.type() in (QEvent.Type.Enter, QEvent.Type.Leave):
                color = "#ffffff" if event.type() == QEvent.Type.Enter else "#8799b0"
                self.close_button.setIcon(line_icon("close", color))
            return super().eventFilter(watched, event)
        if event.type() == QEvent.Type.WindowStateChange:
            self._sync_state()
        elif (
            isinstance(event, QMouseEvent)
            and event.type() == QEvent.Type.MouseButtonPress
            and self._start_resize(event)
        ):
            event.accept()
            return True
        return super().eventFilter(watched, event)

    def _start_resize(self, event: QMouseEvent) -> bool:
        if event.button() != Qt.MouseButton.LeftButton or self.host.isMaximized():
            return False
        pos = event.position().toPoint()
        border = self._resize_border
        edges = Qt.Edge(0)
        if pos.x() < border:
            edges |= Qt.Edge.LeftEdge
        elif pos.x() >= self.host.width() - border:
            edges |= Qt.Edge.RightEdge
        if pos.y() < border:
            edges |= Qt.Edge.TopEdge
        elif pos.y() >= self.host.height() - border:
            edges |= Qt.Edge.BottomEdge
        handle = self.host.windowHandle()
        return bool(edges and handle and handle.startSystemResize(edges))
