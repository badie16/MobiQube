"""Navigation and welcome panel for the desktop workspace."""
from __future__ import annotations

from PyQt6.QtCore import QSize, Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QButtonGroup,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMenu,
    QPushButton,
    QSplitter,
    QStackedWidget,
    QTabBar,
    QTabWidget,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from .. import get_version
from .icon import line_icon
from .session_tools import SessionTools
from .workspace_sidebar import WorkspaceSidebar

_HOME_NAVIGATION = {"Projects", "Engines", "Help"}
_WORKSPACE_LABELS = {
    "Findings": "Findings Registry",
    "App Data": "Application Data",
}


class WorkspacePages(QTabWidget):
    def minimumSizeHint(self) -> QSize:
        page = self.currentWidget()
        if page is None:
            return super().minimumSizeHint()
        return page.minimumSizeHint()


class DesktopShell(QWidget):
    """Route the existing workspace views through a compact sidebar."""

    documentChanged = pyqtSignal(str)
    welcomeModeChanged = pyqtSignal(bool)
    pageOpening = pyqtSignal(QWidget)
    toolRequested = pyqtSignal(QWidget)

    def __init__(self, pages: QTabWidget, primary: list, home: QWidget,
                 session_tools: list[tuple[str, str, QWidget]], context: WorkspaceSidebar) -> None:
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

        self.targets = {}
        self.target_rows = {}
        target_box = QFrame()
        target_box.setObjectName("selectedTargets")
        target_layout = QVBoxLayout(target_box)
        target_layout.setContentsMargins(7, 7, 7, 7)
        target_layout.setSpacing(4)
        self.project_heading = QLabel("PROJECT")
        self.project_heading.setObjectName("projectHeading")
        context.project_layout.addWidget(self.project_heading)
        for kind, icon_name, button_title in (
            ("Source Scan", "folder", "Source folder"),
            ("APK Analysis", "cube", "APK file"),
        ):
            page = next(page for label, page, _ in primary if label == kind)
            entry = QWidget()
            row = QHBoxLayout(entry)
            row.setContentsMargins(0, 0, 0, 0)
            icon = QLabel()
            color = "#e3b841" if icon_name == "cube" else "#6eb6fc"
            icon.setPixmap(line_icon(icon_name, color).pixmap(15, 15))
            row.addWidget(icon)
            button = QPushButton(button_title)
            button.setObjectName("targetLink")
            button.setAccessibleName(button_title)
            button.clicked.connect(lambda _checked=False, page=page: self.open_page(page))
            row.addWidget(button, 1)
            target_layout.addWidget(entry)
            entry.hide()
            self.targets[kind] = button
            self.target_rows[kind] = entry
        context.project_layout.addWidget(target_box)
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
            ("Compare", "Compare: Source Scan reports"),
            ("Dynamic (DAST)", "Dynamic Analysis: DAST and session tools"),
            ("Devices", "Devices: Android devices and emulator tools"),
            ("Workflow", "Workflow: APK assessments and recent runs"),
        ):
            glyph = "folder" if label == "Explorer" else next(icon for title, _, icon in primary if label == title)
            name = "Dynamic Analysis" if label == "Dynamic (DAST)" else label
            button = self._rail_button(glyph, name)
            button.setToolTip(tooltip)
            button.setCheckable(True)
            main_tools.addButton(button)
            button.clicked.connect(lambda _checked=False, label=label: self.select_category(label))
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
        self.documents.setTabsClosable(True)
        self.documents.setElideMode(Qt.TextElideMode.ElideMiddle)
        self.documents.currentChanged.connect(self._activate_document)
        self.documents.tabCloseRequested.connect(self._close_document)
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
        self.session_tools = SessionTools(session_tools)
        split = QSplitter(Qt.Orientation.Vertical)
        split.setHandleWidth(4)
        split.addWidget(self.editor)
        split.addWidget(self.session_tools)
        split.setChildrenCollapsible(False)
        split.setStretchFactor(0, 1)
        split.setStretchFactor(1, 0)
        session_height = 245

        def remember_session_height() -> None:
            nonlocal session_height
            if self.session_tools.expanded:
                session_height = split.sizes()[1]

        def resize_session_panel(expanded: bool) -> None:
            height = session_height if expanded else self.session_tools.maximumHeight()
            split.setSizes([max(0, split.height() - height), height])

        split.splitterMoved.connect(remember_session_height)
        self.session_tools.expandedChanged.connect(resize_session_panel)
        content.addWidget(split, 1)
        pages.setObjectName("workspacePages")
        pages.tabBar().hide()
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(left)
        layout.addWidget(sidebar)
        layout.addLayout(content, 1)
        layout.addWidget(right)

        buttons.idClicked.connect(lambda index: self.open_page(pages.widget(index)))
        self._headings = headings
        self._icons = icons

        def update_selection(index: int) -> None:
            page = pages.currentWidget()
            on_home = page is home or (self.welcome_mode and page in welcome_pages)
            changed = self.welcome_mode != on_home
            self.welcome_mode = on_home
            self.editor.setCurrentWidget(pages)
            if sidebar.property("homeMode") != on_home:
                sidebar.setProperty("homeMode", on_home)
                pages.setProperty("homeMode", on_home)
                for widget in (sidebar, pages, *buttons.buttons()):
                    widget.style().unpolish(widget)
                    widget.style().polish(widget)
                sidebar.setFixedWidth(210 if on_home else 208)
                left.setVisible(not on_home)
                right.setVisible(not on_home)
                self.session_tools.setVisible(not on_home)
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
            self.documents.setVisible(not on_home)
            if not on_home:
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
            if changed and not on_home:
                context.refresh()
            if changed:
                self.welcomeModeChanged.emit(on_home)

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
        elif not self.welcome_mode:
            self.editor.setCurrentWidget(self._pages)
            self.documents.show()
            self._show_document(self._pages.indexOf(page))

    def select_category(self, category: str) -> None:
        self.category_buttons[category].setChecked(True)
        self.context.select_category(category)

    def _show_document(self, index: int) -> None:
        label = self._headings.get(index, self._pages.tabText(index))
        title = _WORKSPACE_LABELS.get(label, label)
        previous = self.documents.blockSignals(True)
        tab = next((i for i in range(self.documents.count()) if self.documents.tabData(i) == index), -1)
        if tab < 0:
            tab = self.documents.addTab(line_icon(self._icons.get(index, "tools"), "#6eb6fc"), title)
            self.documents.setTabData(tab, index)
        else:
            self.documents.setTabText(tab, title)
        self.documents.setTabToolTip(tab, title)
        self.documents.setCurrentIndex(tab)
        self.documents.blockSignals(previous)
        self.documentChanged.emit(title)

    def _activate_document(self, tab: int) -> None:
        if tab >= 0:
            self.open_page(self._pages.widget(self.documents.tabData(tab)))

    def close_current(self) -> None:
        if not self.documents.isHidden() and self.documents.currentIndex() >= 0:
            self._close_document(self.documents.currentIndex())

    def close_page(self, page: QWidget) -> None:
        index = self._pages.indexOf(page)
        for tab in range(self.documents.count()):
            if self.documents.tabData(tab) == index:
                self._close_document(tab)
                return

    def _close_document(self, tab: int) -> None:
        self.documents.removeTab(tab)
        if self.documents.count() == 0:
            self.documents.hide()
            self.editor.setCurrentWidget(self.empty)
            self.documentChanged.emit("")

    def set_target(self, kind: str, name: str, path: str) -> None:
        button = self.targets[kind]
        visible_name = name if len(name) <= 24 else name[:21] + "…"
        button.setText(visible_name)
        button.setToolTip(path)
        button.setAccessibleName(f"{kind}: {name}")
        self.target_rows[kind].setVisible(bool(path))
        index = self._pages.currentIndex()
        if not self.welcome_mode and self._headings.get(index) == kind and self.editor.currentWidget() is self._pages:
            self._show_document(index)

