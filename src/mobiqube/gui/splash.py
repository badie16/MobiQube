"""MobiQube startup splash (PyQt6): static artwork card, no animation.

The artwork lives in ``assets/splash.jpg`` (next to this file). Its white
top-right corner holds the logo, the name and "<codename> // v<version>",
all drawn dynamically. A dark scrim at the bottom carries the status text
and a thin progress line.

API (compatible with mobiqube.gui.main.run):
    splash = StartupSplash()
    splash.show()
    splash.set_progress(40, "Building interface...")   # optional
    splash.finish(window)
"""
from __future__ import annotations

import math
import sys
from pathlib import Path

from PyQt6.QtCore import QPointF, QRectF, Qt
from PyQt6.QtGui import (
    QColor,
    QFont,
    QGuiApplication,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPen,
    QPixmap,
    QPolygonF,
    QTransform,
)
from PyQt6.QtWidgets import QApplication, QWidget

_HERE = Path(__file__).resolve().parent
# Artwork lookup order: src/mobiqube/data/splash.{jpg,jpeg,png,webp}, then gui/assets/splash.jpg
_ART_CANDIDATES = [_HERE.parent / "data" / f"splash{ext}" for ext in (".jpg", ".jpeg", ".png", ".webp")]
_ART_CANDIDATES.append(_HERE / "assets" / "splash.jpg")


def _find_art() -> Path | None:
    return next((c for c in _ART_CANDIDATES if c.is_file()), None)


# Release codename shown next to the version (change it for each release).
CODENAME = "Macaque"

MINT = QColor("#A8F0DC")
TEAL = QColor("#2FC4B2")
TEAL_DARK = QColor("#1E8A94")
INK = QColor("#141A29")
MUTED = QColor("#5D6B80")
ACCENT_A = QColor("#2F6FEA")
ACCENT_B = QColor("#6EA8FF")


def draw_logo(p: QPainter, cx: float, cy: float, s: float) -> None:
    """Draw the MobiQube cube centred at (cx, cy); s = cube radius in px."""
    k = math.sqrt(3) / 2

    def pt(x: float, y: float) -> QPointF:
        return QPointF(cx + x * s, cy + y * s)

    top, ur, lr = pt(0, -1), pt(k, -0.5), pt(k, 0.5)
    bot, ll, ul, c = pt(0, 1), pt(-k, 0.5), pt(-k, -0.5), pt(0, 0)

    p.setPen(Qt.PenStyle.NoPen)
    g = QLinearGradient(ul, ur)
    g.setColorAt(0, QColor("#C4F8EA"))
    g.setColorAt(1, MINT)
    p.setBrush(g)
    p.drawPolygon(QPolygonF([top, ur, c, ul]))
    p.setBrush(TEAL)
    p.drawPolygon(QPolygonF([ul, c, bot, ll]))
    p.setBrush(TEAL_DARK)
    p.drawPolygon(QPolygonF([c, ur, lr, bot]))

    pen = QPen(INK, 0.085)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)

    p.save()  # "M" on the left face
    p.setTransform(QTransform(k * s, 0.5 * s, 0, s, ul.x(), ul.y()), True)
    p.setPen(pen)
    p.setBrush(Qt.BrushStyle.NoBrush)
    m = QPainterPath(QPointF(0.2, 0.72))
    m.lineTo(0.2, 0.28)
    m.lineTo(0.5, 0.58)
    m.lineTo(0.8, 0.28)
    m.lineTo(0.8, 0.72)
    p.drawPath(m)
    p.restore()

    p.save()  # "Q" on the right face
    p.setTransform(QTransform(k * s, -0.5 * s, 0, s, c.x(), c.y()), True)
    p.setPen(pen)
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawRoundedRect(QRectF(0.22, 0.26, 0.5, 0.46), 0.1, 0.1)
    p.drawLine(QPointF(0.5, 0.52), QPointF(0.8, 0.82))
    p.restore()


class StartupSplash(QWidget):
    W, M, RADIUS = 800, 16, 10  # card width, shadow margin, corner radius

    def __init__(self, version: str | None = None, codename: str | None = None, parent=None) -> None:
        super().__init__(parent)
        if version is None:
            try:
                from .. import get_version

                version = get_version()
            except Exception:  # standalone run / demo
                version = ""
        self._version = (version or "").lstrip("v")
        self._codename = codename or CODENAME

        art_path = _find_art()
        self._art = QPixmap(str(art_path)) if art_path else QPixmap()
        if self._art.isNull():
            self.H = 447
        else:
            self.H = round(self.W * self._art.height() / self._art.width())

        self.setWindowFlags(
            Qt.WindowType.SplashScreen
            | Qt.WindowType.FramelessWindowHint
            | Qt.WindowType.WindowStaysOnTopHint
        )
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        self.setFixedSize(self.W + 2 * self.M, self.H + 2 * self.M)

        self._value = 0.0
        self._message = "Starting MobiQube..."
        self._scene: QPixmap | None = None

    # ---- public API -------------------------------------------------
    def show(self) -> None:  # noqa: D102
        screen = QGuiApplication.primaryScreen()
        if screen is not None:
            self.move(screen.availableGeometry().center() - self.rect().center())
        super().show()
        self.raise_()
        self.activateWindow()
        self.repaint()
        QApplication.processEvents()

    def set_progress(self, value: float, message: str | None = None) -> None:
        self._value = max(self._value, min(100.0, float(value)))
        if message:
            self._message = message
        self.repaint()
        QApplication.processEvents()

    def finish(self, window: QWidget | None = None) -> None:
        """Close the splash and bring `window` to the front."""
        self._value = 100.0
        self._message = "Ready"
        self.repaint()
        QApplication.processEvents()
        self.close()
        if window is not None:
            window.show()
            window.raise_()
            window.activateWindow()

    # ---- painting ---------------------------------------------------
    def paintEvent(self, _event) -> None:  # noqa: N802
        if self._scene is None:
            self._scene = self._build_scene()
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setRenderHint(QPainter.RenderHint.TextAntialiasing)
        p.drawPixmap(0, 0, self._scene)

        m, w, h = self.M, self.W, self.H
        clip = QPainterPath()
        clip.addRoundedRect(QRectF(m, m, w, h), self.RADIUS, self.RADIUS)
        p.setClipPath(clip)

        # status text (left) and credits (right) over the bottom scrim
        strip = QRectF(m + 24, m + h - 34, w - 48, 28)
        p.setFont(QFont("Segoe UI", 9))
        p.setPen(QColor(255, 255, 255, 225))
        p.drawText(strip, Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, self._message)
        p.setPen(QColor(255, 255, 255, 140))
        p.drawText(
            strip,
            Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
            "Powered by the MobiQube core",
        )

        # thin progress line on the card's bottom edge
        fill = w * self._value / 100.0
        if fill > 0:
            g = QLinearGradient(m, 0, m + w, 0)
            g.setColorAt(0, ACCENT_A)
            g.setColorAt(1, ACCENT_B)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(g)
            p.drawRect(QRectF(m, m + h - 3, fill, 3))
        p.end()

    def _build_scene(self) -> QPixmap:
        dpr = self.devicePixelRatioF()
        pm = QPixmap(int(self.width() * dpr), int(self.height() * dpr))
        pm.setDevicePixelRatio(dpr)
        pm.fill(Qt.GlobalColor.transparent)

        p = QPainter(pm)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setRenderHint(QPainter.RenderHint.TextAntialiasing)
        p.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)

        m, w, h = self.M, self.W, self.H
        card = QRectF(m, m, w, h)

        # soft shadow
        p.setPen(Qt.PenStyle.NoPen)
        for i in range(12, 0, -1):
            p.setBrush(QColor(0, 0, 0, int(3.2 * (13 - i) / 2)))
            p.drawRoundedRect(card.adjusted(-i, -i + 5, i, i + 5), self.RADIUS + i, self.RADIUS + i)

        clip = QPainterPath()
        clip.addRoundedRect(card, self.RADIUS, self.RADIUS)
        p.setClipPath(clip)

        if self._art.isNull():  # artwork missing: plain dark card
            bg = QLinearGradient(card.topLeft(), card.bottomRight())
            bg.setColorAt(0, QColor("#1E2230"))
            bg.setColorAt(1, QColor("#0F1320"))
            p.fillRect(card, bg)
            p.setBrush(QColor("#F6F8FB"))
            p.drawRect(QRectF(m + w * 0.55, m, w * 0.45, h * 0.3))
        else:
            p.drawPixmap(card, self._art, QRectF(self._art.rect()))

        p.translate(m, m)  # card-local coordinates from here on

        # bottom scrim so the status text stays readable
        scrim = QLinearGradient(0, h - 80, 0, h)
        scrim.setColorAt(0, QColor(8, 11, 20, 0))
        scrim.setColorAt(1, QColor(8, 11, 20, 215))
        p.fillRect(QRectF(0, h - 80, w, 80), scrim)

        self._draw_header(p)
        p.end()
        return pm

    def _draw_header(self, p: QPainter) -> None:
        draw_logo(p, 520, 62, 24)

        x = 556
        p.setFont(QFont("Segoe UI", 26, QFont.Weight.Bold))
        p.setPen(INK)
        p.drawText(QPointF(x, 72), "MobiQube")

        sub = self._codename
        if self._version:
            sub += f" // v{self._version}"
        p.setFont(QFont("Segoe UI", 11, QFont.Weight.DemiBold))
        p.setPen(MUTED)
        p.drawText(QPointF(x, 100), sub)


if __name__ == "__main__":
    from PyQt6.QtCore import QTimer

    app = QApplication(sys.argv)
    splash = StartupSplash(version="0.2.0")
    splash.show()

    steps = [(20, "Loading engines..."), (45, "Checking tools (adb, frida, mitmproxy)..."),
             (70, "Preparing workspace..."), (90, "Building interface...")]
    state = {"i": 0}
    demo = QTimer()

    def advance() -> None:
        if state["i"] < len(steps):
            splash.set_progress(*steps[state["i"]])
            state["i"] += 1
        else:
            demo.stop()
            win = QWidget()
            win.setWindowTitle("MobiQube")
            win.resize(900, 600)
            splash.finish(win)

    demo.timeout.connect(advance)
    demo.start(700)
    sys.exit(app.exec())