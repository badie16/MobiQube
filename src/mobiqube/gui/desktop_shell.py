"""Navigation and welcome panel for the desktop workspace."""
from __future__ import annotations

from PyQt6.QtCore import QPoint, QSize, Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QButtonGroup,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMenu,
    QPushButton,
    QStackedWidget,
    QTabBar,
    QTabWidget,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from .. import get_version
from .icon import line_icon
from .workspace_sidebar import WorkspaceSidebar

_HOME_NAVIGATION = {"Projects", "Engines", "Help"}
_WORKSPACE_LABELS = {
    "Findings": "Findings Registry",
}


class WorkspacePages(QTabWidget):
    def minimumSizeHint(self) -> QSize:
        page = self.currentWidget()
        if page is None:
            return super().minimumSizeHint()
        return page.minimumSizeHint()


class _SidebarHandle(QFrame):
    resized = pyqtSignal(int)

    def __init__(self, sidebar: QWidget) -> None:
        super().__init__()
        self.setObjectName("findingsSidebarHandle")
        self.setFixedWidth(5)
        self.setCursor(Qt.CursorShape.SizeHorCursor)
        self.setToolTip("Resize Findings Registry sidebar")
        self.sidebar = sidebar
        self._origin = 0.0
        self._width = 0

    def mousePressEvent(self, event) -> None:  # noqa: N802
        if event.button() == Qt.MouseButton.LeftButton:
            self._origin = event.globalPosition().x()
            self._width = self.sidebar.width()
            event.accept()

    def mouseMoveEvent(self, event) -> None:  # noqa: N802
        if event.buttons() & Qt.MouseButton.LeftButton:
            self.resized.emit(self._width + round(event.globalPosition().x() - self._origin))


class DesktopShell(QWidget):
    """Route the existing workspace views through a compact sidebar."""

    documentChanged = pyqtSignal(str)
    workspaceEmptied = pyqtSignal()
    welcomeModeChanged = pyqtSignal(bool)
    pageOpening = pyqtSignal(QWidget)
    toolRequested = pyqtSignal(QWidget)

    def __init__(self, pages: QTabWidget, primary: list, home: QWidget,
                 context: WorkspaceSidebar) -> None:
        super().__init__()
        self.setObjectName("desktopShell")
        self._pages = pages
        self.context = context
        self.welcome_mode = True
        welcome_pages = {page for label, page, _ in primary if label in {*_HOME_NAVIGATION, "Settings"}}
        sidebar = QFrame()
        sidebar.setObjectName("workspaceSidebar")
        navigation = QVBoxLayout(sidebar)
        navigation.setContentsMargins(9, 11, 9, 10)
        navigation.setSpacing(3)

        brand = QHBoxLayout()
        mark = QLabel()
        mark.setPixmap(line_icon("cube", "#4bc6b6").pixmap(29, 29))
        brand.addWidget(mark)
        identity = QVBoxLayout()
        identity.setSpacing(2)
        title = QLabel("MobiQube")
        title.setObjectName("workspaceBrand")
        identity.addWidget(title)
        development = QLabel("Development build")
        development.setObjectName("homeVersion")
        identity.addWidget(development)
        brand.addLayout(identity, 1)
        navigation.addLayout(brand)
        navigation.addSpacing(9)

        navigation.addWidget(context, 1)

        buttons = QButtonGroup(self)
        buttons.setExclusive(True)
        headings = {}
        icons = {}
        for label, page, icon in primary:
            index = pages.indexOf(page)
            headings[index] = label
            icons[index] = icon
            if label not in _HOME_NAVIGATION:
                continue
            button = QPushButton(_WORKSPACE_LABELS.get(label, label))
            button.setIconSize(QSize(18, 18))
            button.setObjectName("workspaceNav")
            button.setCheckable(True)
            buttons.addButton(button, index)
            navigation.addWidget(button)

        welcome_space = QWidget()
        navigation.addWidget(welcome_space, 1)

        footer = QFrame()
        footer.setObjectName("welcomeFooter")
        shortcuts = QHBoxLayout(footer)
        shortcuts.setContentsMargins(3, 8, 3, 0)
        settings_page = next(page for label, page, _ in primary if label == "Settings")
        self.welcome_settings = self._rail_button("gear", "Settings")
        self.welcome_settings.setCheckable(True)

        def open_welcome_settings() -> None:
            self.open_page(settings_page)
            self.welcome_settings.setChecked(True)

        self.welcome_settings.clicked.connect(open_welcome_settings)
        shortcuts.addWidget(self.welcome_settings)
        shortcuts.addStretch()
        version = QLabel(f"v{get_version()}")
        version.setObjectName("homeVersion")
        shortcuts.addWidget(version)
        navigation.addWidget(footer)

        left = QFrame()
        left.setObjectName("workspaceRail")
        left.setFixedWidth(38)
        rail = QVBoxLayout(left)
        rail.setContentsMargins(4, 5, 4, 5)
        rail.setSpacing(4)
        main_tools = QButtonGroup(self)
        self.category_buttons = {}
        for label, tooltip in (
            ("Explorer", "Explorer: project files and artifacts"),
            ("Source Scan", "Source Scan: analysis and results"),
            ("APK Analysis", "APK Analysis: report sections and extracted files"),
            ("Findings", "Findings: registry and sources"),
            ("Dynamic (DAST)", "Dynamic Analysis: DAST and session tools"),
            ("Devices", "Devices: Android devices and emulator tools"),
        ):
            glyph = "folder" if label == "Explorer" else next(icon for title, _, icon in primary if label == title)
            name = "Dynamic Analysis" if label == "Dynamic (DAST)" else label
            button = self._rail_button(glyph, name)
            button.setToolTip(tooltip)
            button.setCheckable(True)
            main_tools.addButton(button)
            if label == "Explorer":
                button.clicked.connect(context.open_explorer)
            else:
                page = next(page for title, page, _ in primary if title == label)
                button.clicked.connect(lambda _checked=False, page=page: self.open_page(page))
            self.category_buttons[label] = button
            rail.addWidget(button)
        self.category_buttons["Explorer"].setChecked(True)
        rail.addStretch()
        right = QFrame()
        right.setObjectName("workspaceRail")
        right.setFixedWidth(38)
        tools = QVBoxLayout(right)
        tools.setContentsMargins(4, 5, 4, 5)
        tools.setSpacing(4)
        for label, glyph in (("Activity", "activity"), ("Engines", "server")):
            page = next(page for title, page, _ in primary if title == label)
            button = self._rail_button(glyph, label)
            handler = self.open_page if label == "Activity" else self.toolRequested.emit
            button.clicked.connect(lambda _checked=False, page=page, handler=handler: handler(page))
            tools.addWidget(button)
        notifications = self._rail_button("bell", "Notifications")
        self.notification_menu = QMenu(notifications)
        notifications.setMenu(self.notification_menu)
        notifications.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        tools.addWidget(notifications)
        tools.addStretch()

        self.documents = QTabBar()
        self.documents.setObjectName("workspaceDocuments")
        self.documents.setDocumentMode(True)
        self.documents.setExpanding(False)
        self.documents.setMovable(True)
        self.documents.setElideMode(Qt.TextElideMode.ElideMiddle)
        self.documents.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.documents.customContextMenuRequested.connect(self._document_menu)
        self.documents.currentChanged.connect(self._activate_document)
        self.documents.tabCloseRequested.connect(self._close_document)
        self._pinned_documents: set[int] = set()
        self._closed_documents: list[tuple[int, int, bool]] = []
        self.editor = QStackedWidget()
        self.editor.addWidget(pages)
        self.empty = QWidget()
        empty_layout = QVBoxLayout(self.empty)
        empty_layout.addStretch()
        empty_help = QLabel("Open Report  ·  File menu\nDrop a folder or APK to open it")
        empty_help.setObjectName("editorHint")
        empty_layout.addWidget(empty_help, alignment=Qt.AlignmentFlag.AlignCenter)
        empty_layout.addStretch()
        self.editor.addWidget(self.empty)
        content = QVBoxLayout()
        content.setContentsMargins(0, 0, 0, 0)
        content.setSpacing(0)
        page_title = QLabel()
        page_title.setObjectName("welcomePageTitle")
        content.addWidget(page_title)
        content.addWidget(self.documents)
        content.addWidget(self.editor, 1)
        pages.setObjectName("workspacePages")
        pages.tabBar().hide()
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(left)
        layout.addWidget(sidebar)
        sidebar_handle = _SidebarHandle(sidebar)
        layout.addWidget(sidebar_handle)
        layout.addLayout(content, 1)
        layout.addWidget(right)
        self._findings_sidebar_width = 208

        def resize_sidebar(width: int) -> None:
            self._findings_sidebar_width = max(160, min(390, width))
            sidebar.setFixedWidth(self._findings_sidebar_width)

        sidebar_handle.resized.connect(resize_sidebar)

        buttons.idClicked.connect(lambda index: self.open_page(pages.widget(index)))
        self._headings = headings
        self._icons = icons

        def update_selection(index: int, *, empty: bool = False) -> None:
            page = pages.currentWidget()
            on_home = not empty and (page is home or (self.welcome_mode and page in welcome_pages))
            changed = self.welcome_mode != on_home
            self.welcome_mode = on_home
            self.editor.setCurrentWidget(self.empty if empty else pages)
            if sidebar.property("homeMode") != on_home:
                sidebar.setProperty("homeMode", on_home)
                pages.setProperty("homeMode", on_home)
                for widget in (sidebar, pages, *buttons.buttons()):
                    widget.style().unpolish(widget)
                    widget.style().polish(widget)
                left.setVisible(not on_home)
                right.setVisible(not on_home)
                navigation.setContentsMargins(*(12, 16, 12, 14) if on_home else (9, 11, 9, 10))
                navigation.setSpacing(5 if on_home else 3)
                for button in buttons.buttons():
                    button_id = buttons.id(button)
                    label = headings[button_id]
                    button.setText(_WORKSPACE_LABELS.get(label, label))
                    glyph = {"Projects": "folder", "Engines": "chip", "Help": "book"}.get(label, icons[button_id])
                    button.setIcon(line_icon(glyph, "#6eb6fc" if not on_home or label == "Projects" else "#a4aab5"))
                    button.setVisible(on_home)
                development.setVisible(on_home)
                mark.setVisible(on_home)
                title.setVisible(on_home)
                context.setVisible(not on_home)
                welcome_space.setVisible(on_home)
                footer.setVisible(on_home)
            page_title.setVisible(on_home and page is not home and headings.get(index) != "Engines")
            label = headings.get(index, "")
            page_title.setText(_WORKSPACE_LABELS.get(label, label))
            self.welcome_settings.setChecked(on_home and page is settings_page)
            self.documents.setVisible(not on_home and not empty)
            sidebar.setVisible(on_home or label != "Source Scan")
            resizable = not on_home and not empty and label == "Findings"
            sidebar.setFixedWidth(self._findings_sidebar_width if resizable else 210 if on_home else 208)
            sidebar_handle.setVisible(resizable)
            if not on_home and not empty:
                category = categories.get(label, label)
                if category in self.category_buttons:
                    self.select_category(category)
                elif context.category == "Source Scan":
                    self.select_category("Explorer")
                elif changed:
                    context.refresh()
                self._show_document(index)
            else:
                self.documentChanged.emit("")
            pages.updateGeometry()
            selected = buttons.button(index)
            if selected is not None:
                selected.setChecked(True)
            else:
                buttons.setExclusive(False)
                if buttons.checkedButton() is not None:
                    buttons.checkedButton().setChecked(False)
                buttons.setExclusive(True)
            if changed:
                self.welcomeModeChanged.emit(on_home)

        categories = {
            "Project Overview": "Explorer",
            "Source File": "Explorer",
            **dict.fromkeys(context.host.session_pages, "Dynamic (DAST)"),
        }

        def open_project_workspace(overview: QWidget) -> None:
            previous = self.documents.blockSignals(True)
            while self.documents.count():
                self.documents.removeTab(0)
            self.documents.blockSignals(previous)
            self._pinned_documents.clear()
            self._closed_documents.clear()
            sidebar.show()
            empty_help.hide()
            self.open_page(overview)

        self.open_project_workspace = open_project_workspace
        self._update_selection = update_selection
        pages.currentChanged.connect(update_selection)
        update_selection(pages.currentIndex())

    @staticmethod
    def _rail_button(icon: str, label: str) -> QToolButton:
        button = QToolButton()
        button.setObjectName("railButton")
        button.setIcon(line_icon(icon, "#8eabcf"))
        button.setToolTip(label)
        button.setAccessibleName(label)
        return button

    def open_page(self, page: QWidget) -> None:
        self.pageOpening.emit(page)
        if self._pages.currentWidget() is not page:
            self._pages.setCurrentWidget(page)
        elif self.editor.currentWidget() is self.empty or not self.welcome_mode:
            self._update_selection(self._pages.indexOf(page))

    def select_category(self, category: str) -> None:
        self.category_buttons[category].setChecked(True)
        self.context.select_category(category)

    def _show_document(self, index: int) -> None:
        label = self._headings.get(index, self._pages.tabText(index))
        title = _WORKSPACE_LABELS.get(label, label)
        previous = self.documents.blockSignals(True)
        tab = self._document_position(index)
        if tab < 0:
            tab = self.documents.addTab(title)
            self.documents.setTabData(tab, index)
            self._closed_documents = [entry for entry in self._closed_documents if entry[0] != index]
            close = QToolButton(self.documents)
            close.setObjectName("workspaceTabClose")
            close.setIcon(line_icon("close", "#8799b0"))
            close.setIconSize(QSize(14, 14))
            close.setFixedSize(22, 22)
            close.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
            close.setAccessibleName(f"Close {title}")
            close.setToolTip(f"Close {title}")
            close.clicked.connect(lambda: self.close_page(self._pages.widget(index)))
            self.documents.setTabButton(tab, QTabBar.ButtonPosition.RightSide, close)
        else:
            self.documents.setTabText(tab, title)
        self._update_document_icon(tab)
        self.documents.setCurrentIndex(tab)
        self.documents.blockSignals(previous)
        self.documentChanged.emit(title)

    def _document_position(self, page: int) -> int:
        return next((tab for tab in range(self.documents.count()) if self.documents.tabData(tab) == page), -1)

    def _update_document_icon(self, tab: int) -> None:
        page = self.documents.tabData(tab)
        pinned = page in self._pinned_documents
        glyph = "pin" if pinned else self._icons.get(page, "tools")
        self.documents.setTabIcon(tab, line_icon(glyph, "#8eabcf" if pinned else "#6eb6fc"))
        title = self.documents.tabText(tab)
        self.documents.setTabToolTip(tab, f"{title} (pinned)" if pinned else title)

    def _toggle_pin(self, page: int) -> None:
        tab = self._document_position(page)
        if tab < 0:
            return
        if page in self._pinned_documents:
            self._pinned_documents.remove(page)
        else:
            self._pinned_documents.add(page)
        self._update_document_icon(tab)

    def _document_menu(self, position: QPoint) -> None:
        tab = self.documents.tabAt(position)
        if tab < 0:
            return
        page = self.documents.tabData(tab)
        count = self.documents.count()
        menu = QMenu(self.documents)
        menu.addAction(
            line_icon("close", "#8eabcf"), "Close\tCtrl+W",
            lambda: self._close_document(self._document_position(page)),
        )
        for title, positions in (
            ("Close Others", [index for index in range(count) if index != tab]),
            ("Close Tabs to the Right", range(tab + 1, count)),
            ("Close Tabs to the Left", range(tab)),
            ("Close All", range(count)),
        ):
            pages = tuple(self.documents.tabData(index) for index in positions
                          if self.documents.tabData(index) not in self._pinned_documents)
            action = menu.addAction(title, lambda pages=pages: self._close_unpinned_pages(pages))
            action.setEnabled(bool(pages))
        menu.addSeparator()
        menu.addAction(
            line_icon("pin", "#8eabcf"), "Unpin Tab" if page in self._pinned_documents else "Pin Tab",
            lambda: self._toggle_pin(page),
        )
        reopen = menu.addAction(line_icon("reopen", "#8eabcf"), "Reopen Closed Tab", self._reopen_document)
        reopen.setEnabled(bool(self._closed_documents))
        menu.exec(self.documents.mapToGlobal(position))
        menu.deleteLater()

    def _close_unpinned_pages(self, pages: tuple[int, ...]) -> None:
        self._close_documents([
            self._document_position(page) for page in pages if page not in self._pinned_documents
        ])

    def _reopen_document(self) -> None:
        if not self._closed_documents:
            return
        page, position, pinned = self._closed_documents.pop()
        if pinned:
            self._pinned_documents.add(page)
        self.open_page(self._pages.widget(page))
        tab = self._document_position(page)
        if tab >= 0:
            self.documents.moveTab(tab, min(position, self.documents.count() - 1))

    def _activate_document(self, tab: int) -> None:
        if tab >= 0:
            self.open_page(self._pages.widget(self.documents.tabData(tab)))

    def close_current(self) -> None:
        if not self.documents.isHidden() and self.documents.currentIndex() >= 0:
            self._close_document(self.documents.currentIndex())

    def close_page(self, page: QWidget) -> None:
        self._close_document(self._document_position(self._pages.indexOf(page)))

    def _close_document(self, tab: int) -> None:
        self._close_documents([tab])

    def _close_documents(self, tabs: list[int]) -> None:
        tabs = sorted({tab for tab in tabs if 0 <= tab < self.documents.count()})
        if not tabs:
            return
        current = self.documents.currentIndex()
        for tab in sorted(tabs, key=lambda index: index == current):
            page = self.documents.tabData(tab)
            self._closed_documents.append((page, tab, page in self._pinned_documents))
            self._pinned_documents.discard(page)
        previous = self.documents.blockSignals(True)
        for tab in reversed(tabs):
            self.documents.removeTab(tab)
        self.documents.blockSignals(previous)
        if self.documents.count() == 0:
            self.documents.hide()
            self.editor.setCurrentWidget(self.empty)
            self.documentChanged.emit("")
            self.workspaceEmptied.emit()
        elif self.documents.tabData(self.documents.currentIndex()) != self._pages.currentIndex():
            self._activate_document(self.documents.currentIndex())

