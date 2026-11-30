"""Scrollable forms where wheel input scrolls the page over editors."""
from __future__ import annotations

from PyQt6.QtCore import QAbstractAnimation, QEasingCurve, QEvent, QPropertyAnimation, Qt
from PyQt6.QtGui import QWheelEvent
from PyQt6.QtWidgets import QAbstractSpinBox, QApplication, QComboBox, QScrollArea, QWidget


class FormScrollArea(QScrollArea):
    def __init__(self) -> None:
        super().__init__()
        self.setWidgetResizable(True)
        bar = self.verticalScrollBar()
        bar.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        bar.installEventFilter(self)
        self._scroll_animation = QPropertyAnimation(bar, b"value", self)
        self._scroll_animation.setDuration(125)
        self._scroll_animation.setEasingCurve(QEasingCurve.Type.OutCubic)

    def protect_editors(self, body: QWidget) -> None:
        for editor in (*body.findChildren(QAbstractSpinBox), *body.findChildren(QComboBox)):
            editor.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
            editor.installEventFilter(self)
            if isinstance(editor, QAbstractSpinBox):
                editor.lineEdit().installEventFilter(self)

    def eventFilter(self, watched, event: QEvent) -> bool:  # noqa: N802 - Qt override
        if event.type() == QEvent.Type.Wheel:
            self.wheelEvent(event)
            return True
        if event.type() in (QEvent.Type.MouseButtonPress, QEvent.Type.FocusIn):
            self._scroll_animation.stop()
        return super().eventFilter(watched, event)

    def wheelEvent(self, event: QWheelEvent) -> None:  # noqa: N802 - Qt override
        bar = self.verticalScrollBar()
        animation = self._scroll_animation
        pixels = event.pixelDelta()
        angle = event.angleDelta()
        if not pixels.y() and not angle.y():
            super().wheelEvent(event)
            return
        event.accept()
        if bar.isSliderDown():
            return
        if pixels.y():
            animation.stop()
            bar.setValue(bar.value() - pixels.y())
            return
        delta = angle.y() * QApplication.wheelScrollLines() * bar.singleStep() / 120
        origin = bar.value()
        if animation.state() == QAbstractAnimation.State.Running:
            previous_target = animation.endValue()
            if (previous_target - origin) * delta < 0:
                origin = previous_target
        target = max(bar.minimum(), min(bar.maximum(), round(origin - delta)))
        animation.stop()
        if target != bar.value():
            animation.setStartValue(bar.value())
            animation.setEndValue(target)
            animation.start()
