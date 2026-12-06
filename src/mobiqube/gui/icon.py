"""Application icon loader (from the packaged SVG, rendered at several sizes)."""
from __future__ import annotations

from importlib.resources import files

from PyQt6.QtCore import QByteArray, Qt
from PyQt6.QtGui import QIcon, QPainter, QPixmap
from PyQt6.QtSvg import QSvgRenderer

_LINE_PATHS = {
    "alert": "M12 4 22 20H2z M12 10v4 M12 17h.01",
    "stack": "M3 3h12v12H3z M8 15v6h13V8h-6",
    "play-circle": "M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0z M10 8l6 4-6 4z",
    "phone": "M7 2h10a2 2 0 0 1 2 2v16a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2z M10 19h4",
    "checklist": "M8 5h12 M8 12h12 M8 19h12 M2 5l1 1 3-3 M2 12l1 1 3-3 M2 19l1 1 3-3",
    "hook": "M12 3v12a4 4 0 1 0 4-4 M9 3h6",
    "terminal": "M3 4h18v16H3z M6 8l4 4-4 4 M13 16h4",
    "database": "M4 6a8 3 0 1 0 16 0 8 3 0 1 0-16 0z M4 6v12a8 3 0 0 0 16 0V6 M4 12a8 3 0 0 0 16 0",
    "globe": "M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0z M3 12h18 M12 3a4 9 0 0 1 0 18 4 9 0 0 1 0-18z",
    "flask": "M9 3h6 M10 3v7l-6 9a1 1 0 0 0 1 2h14a1 1 0 0 0 1-2l-6-9V3 M8 15h8",
    "server": "M4 5h16v6H4z M4 13h16v6H4z M7 8h1 M7 16h1",
    "monitor": "M3 4h18v13H3z M12 17v4m-5 0h10",
    "network": "M12 11a3 3 0 1 0 0-6 3 3 0 0 0 0 6z M6 21a3 3 0 1 0 0-6 3 3 0 0 0 0 6z"
               " M18 21a3 3 0 1 0 0-6 3 3 0 0 0 0 6z",
    "chevron": "m9 5 7 7-7 7",
    "refresh": "M20 9a8 8 0 1 0 0 6 M20 4v5h-5",
    "chip": "M7 7h10v10H7z M10 10h4v4h-4z M9 4v3m6-3v3m-6 10v3m6-3v3M4 9h3m-3 6h3m10-6h3m-3 6h3",
    "book": "M12 6l-8-2v13l8 2 8-2V4z M12 6v13",
    "minimize": "M6 12h12",
    "maximize": "M6 6h12v12H6z",
    "restore": "M6 9h9v9H6z M9 9V6h9v9h-3",
    "close": "m7 7 10 10 M17 7 7 17",
    "pin": "M15 3l6 6-2 2-2-1-4 4v2l-2 2-5-5 2-2h2l4-4-1-2z M3 21l5-5",
    "reopen": "M8 5l-5 5 5 5 M3 10h11a5 5 0 0 1 0 10h-2",
    "copy": "M8 8h11v12H8z M5 16H4V4h11v1",
    "trash": "M4 6h16 M9 6V4h6v2 M6 6l1 14h10l1-14 M10 10v6 M14 10v6",
    "minus": "M6 12h12",
    "sourceCode": "m8 7-5 5 5 5m8-10 5 5-5 5m-3-11-2 12",
    "binaryFile": "M5 4v7m-2 0h4m5-7h5v7h-5zm-8 10h5v7H4zm11 0v7m-2 0h4",
    "pictureFile": "M3 4h18v16H3z M6 17l4-5 3 3 3-4 2 6 M8 8h.01",
    "archiveFile": "M6 3h8l4 4v14H6z M14 3v5h4 M10 5v2m2 1v2m-2 1v2m0 2h3v3h-3z",
    "run": "M8 5l11 7-11 7z",
    "stop": "M7 7h10v10H7z",
    "more": "M12 5h.01 M12 12h.01 M12 19h.01",
    "search": "M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0z M15 15l5 5",
    "sliders": "M3 7h5m4 0h9 M3 17h10m4 0h4 M12 7a2 2 0 1 1-4 0 2 2 0 0 1 4 0z"
               " M17 17a2 2 0 1 1-4 0 2 2 0 0 1 4 0z",
    "overview": "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
    "source": "M3 7h7l2 2h9v10H3z M3 7V5h7l2 2h7v2",
    "scan": "M3 8V4h4 M17 4h4v4 M21 16v4h-4 M7 20H3v-4 M6 12h12",
    "apk": "M6 3h8l4 4v14H6z M14 3v5h4 M9 12h6 M9 16h6",
    "android": "M5 11a7 7 0 0 1 14 0v6H5z M8 5 6 2 M16 5l2-3 M9 11h.01 M15 11h.01",
    "findings": "M5 4h14v16H5z M8 8h8 M8 12h8 M8 16h5",
    "compare": "M3 7h17m-4-4 4 4-4 4 M21 17H4m4-4-4 4 4 4",
    "activity": "M3 12h4l3-6 4 12 3-6h4",
    "settings": "M5 3v18 M12 3v18 M19 3v18 M3 8h4 M10 15h4 M17 8h4",
    "help": "M20 12a8 8 0 1 1-16 0 8 8 0 0 1 16 0 M9 9a3 3 0 0 1 6 0"
            "c0 2-3 2-3 4 M12 16h.01",
    "tools": "M4 8h16v12H4z M9 8V4h6v4 M4 13h16 M10 13v2h4v-2",
    "info": "M20 12a8 8 0 1 1-16 0 8 8 0 0 1 16 0 M12 11v5 M12 8h.01",
    "folder": "M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5"
              "a2 2 0 0 1-2-2z",
    "plus": "M12 5v14 M5 12h14",
    "git": "M6 3a3 3 0 1 0 0 6 3 3 0 0 0 0-6z M6 9v6a3 3 0 0 0 3 3h5"
           " M18 12a3 3 0 1 0 0 6 3 3 0 0 0 0-6z M18 12V9a3 3 0 0 0-3-3h-3",
    "cube": "M12 3 3 7.5v9L12 21l9-4.5v-9z M3 7.5 12 12l9-4.5 M12 12v9",
    "report": "M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"
              " M14 3v5h5 M9 13h6 M9 17h6",
    "bell": "M6 8a6 6 0 1 1 12 0c0 7 3 9 3 9H3s3-2 3-9 M10.3 21a1.9 1.9 0 0 0 3.4 0",
    "gear": "M10 3h4l.5 2.7 2 .9 2.3-1.4 2.7 2.8-1.5 2.2.8 2 2.2.5v3.5"
            "l-2.7.5-1 2-2.2-1.3-2 .9-.5 2.7h-4l-.5-2.7-2-.9-2.2 1.3-2.7-2.7"
            " 1.4-2.2-.9-2-2.7-.5v-4l2.7-.5.9-2-1.4-2.2L6 5.2l2.2 1.4 1.3-.9z"
            " M15 12a3 3 0 1 1-6 0 3 3 0 1 1 6 0",
}


def line_icon(name: str, color: str = "#b7d3dc") -> QIcon:
    fill = color if name in {"run", "stop"} else "none"
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">'
        f'<path d="{_LINE_PATHS[name]}" fill="{fill}" stroke="{color}" '
        'stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>'
    )
    pixmap = QPixmap(48, 48)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    QSvgRenderer(QByteArray(svg.encode("ascii"))).render(painter)
    painter.end()
    return QIcon(pixmap)


def app_icon() -> QIcon:
    """Return the mobiqube application icon rendered from the packaged SVG."""
    try:
        data = (files("mobiqube.data") / "icon.svg").read_bytes()
    except Exception:
        return QIcon()
    icon = QIcon()
    try:
        renderer = QSvgRenderer(QByteArray(data))
        for size in (16, 24, 32, 48, 64, 128, 256):
            pix = QPixmap(size, size)
            pix.fill(Qt.GlobalColor.transparent)
            painter = QPainter(pix)
            renderer.render(painter)
            painter.end()
            icon.addPixmap(pix)
    except Exception:
        pix = QPixmap()
        if pix.loadFromData(data):
            icon.addPixmap(pix)
    return icon
