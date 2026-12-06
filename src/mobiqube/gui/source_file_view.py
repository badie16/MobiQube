"""Read-only source preview opened from Explorer and scan findings."""
from pathlib import Path

from PyQt6.QtCore import QSize, Qt
from PyQt6.QtWidgets import QHBoxLayout, QLabel, QSizePolicy, QVBoxLayout, QWidget

from .apk_widgets import ArtifactViewer, file_type_icon

_LANGUAGE_ALIASES = {"jsx": "js", "tsx": "ts", "mjs": "js", "cjs": "js", "kts": "kt", "h": "c", "hpp": "cpp"}


class SourceFileView(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self._relative_path = ""
        header = QWidget(objectName="artifactToolbar")
        heading = QHBoxLayout(header)
        heading.setContentsMargins(10, 4, 10, 4)
        heading.setSpacing(7)
        self.file_icon = QLabel()
        self.file_icon.setFixedSize(16, 16)
        heading.addWidget(self.file_icon)
        self.breadcrumb = QLabel(objectName="apkContextBreadcrumb")
        self.breadcrumb.setTextFormat(Qt.TextFormat.PlainText)
        self.breadcrumb.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        heading.addWidget(self.breadcrumb, 1)

        self.notice = QLabel("Preview limited to 256 KiB", objectName="apkPreviewWarning")
        self.notice.hide()
        self.editor = ArtifactViewer(highlight_current_line=True, indent_width=4)
        self.editor.setObjectName("sourceFileEditor")
        self.editor.setAccessibleName("Source file preview")
        self.editor.document().setDocumentMargin(8)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(header)
        layout.addWidget(self.notice)
        layout.addWidget(self.editor, 1)

    def show_file(self, relative: Path, path: Path, text: str, *, truncated: bool) -> None:
        self._relative_path = " › ".join(relative.parts)
        self.breadcrumb.setToolTip(str(path))
        self.breadcrumb.setAccessibleName(self._relative_path)
        self.file_icon.setPixmap(file_type_icon(path.name).pixmap(QSize(16, 16), self.devicePixelRatioF()))
        self._fit_breadcrumb()
        self.notice.setVisible(truncated)
        suffix = path.suffix.removeprefix(".").lower()
        language = _LANGUAGE_ALIASES.get(suffix, suffix)
        self.editor.indent_width = 2 if language in {"js", "ts", "json", "xml"} else 4
        self.editor.setTabStopDistance(self.editor.fontMetrics().horizontalAdvance(" ") * self.editor.indent_width)
        self.editor.set_artifact(text, language)
        self.editor.highlight_matches()

    def go_to_line(self, line: int) -> None:
        block = self.editor.document().findBlockByNumber(line - 1)
        if block.isValid():
            cursor = self.editor.textCursor()
            cursor.setPosition(block.position())
            self.editor.setTextCursor(cursor)
            self.editor.centerCursor()

    def _fit_breadcrumb(self) -> None:
        text = self.breadcrumb.fontMetrics().elidedText(
            self._relative_path, Qt.TextElideMode.ElideMiddle, max(0, self.width() - 43),
        )
        self.breadcrumb.setText(text)

    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)
        self._fit_breadcrumb()
