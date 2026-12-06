"""Light / dark / system themes for the mobiqube desktop app.

Built on the Fusion style so the app looks consistent on Linux, Windows and
macOS. The stored preference is ``"light"``, ``"dark"`` or ``"system"``
(``system`` follows the OS colour scheme). Apply with :func:`apply`.
"""
from __future__ import annotations

import os
from pathlib import Path

from PyQt6.QtCore import QRect, QSize, Qt
from PyQt6.QtGui import QColor, QFont, QFontDatabase, QPainter, QPalette
from PyQt6.QtWidgets import (
    QApplication,
    QStyle,
    QStyledItemDelegate,
    QStyleFactory,
    QStyleOptionViewItem,
    QTableWidgetItem,
)

THEMES: tuple[str, ...] = ("light", "dark", "system")
DEFAULT_MODE = "dark"

LIGHT = {
    "window": "#f7f8fb",
    "base": "#ffffff",
    "alt": "#f2f4f8",
    "text": "#242935",
    "dim": "#525966",
    "button": "#e9edf4",
    "accent": "#356cd4",
    "accent_text": "#ffffff",
    "border": "#d5dbe5",
    "grid": "#e3e7ef",
    "sidebar": "#eef1f5",
    "selection": "#d6e4ff",
    "selection_text": "#192c54",
    "field_border": "#bbc4d3",
    "link": "#2559b7",
}
DARK = {
    "window": "#1e1f22",
    "base": "#242629",
    "alt": "#222326",
    "text": "#dfe1e7",
    "dim": "#a4aab5",
    "button": "#33373e",
    "accent": "#3d7bf0",
    "accent_text": "#ffffff",
    "border": "#191a1c",
    "grid": "#2c2e32",
    "sidebar": "#282a2d",
    "selection": "#293c66",
    "selection_text": "#f2f5fb",
    "field_border": "#454b55",
    "link": "#75a7f8",
}

# Severity colours chosen to read on both light and dark backgrounds.
SEVERITY_COLORS = {
    "critical": "#e05561",
    "high": "#e05561",
    "warning": "#d19a00",
    "secure": "#3fb950",
    "good": "#3fb950",
    "info": "#4aa3ff",
    "hotspot": "#d19a00",
    "dangerous": "#e05561",
    "normal": "#3fb950",
}

#: Sort order for severities, most severe first (unknown values sort last).
SEVERITY_RANK = {
    "critical": 0, "high": 1, "dangerous": 1, "warning": 2, "medium": 2,
    "hotspot": 2, "low": 3, "info": 4, "note": 5, "normal": 6, "secure": 7,
    "good": 7,
}


class SeverityItem(QTableWidgetItem):
    """Table cell that sorts by severity rank (high before warning before info)
    instead of alphabetically."""

    def _rank(self) -> int:
        return SEVERITY_RANK.get(self.text().strip().lower(), 99)

    def __lt__(self, other: QTableWidgetItem) -> bool:
        if isinstance(other, SeverityItem) and self._rank() != other._rank():
            return self._rank() < other._rank()
        return self.text() < other.text()


class StatusBadge(QStyledItemDelegate):
    """Draw status text as a pill while preserving native row selection."""

    def __init__(self, table, tones: dict[str, tuple[str, str]]) -> None:
        super().__init__(table)
        self.tones = tones

    def sizeHint(self, option, index) -> QSize:  # noqa: N802 - Qt override
        size = super().sizeHint(option, index)
        return QSize(size.width() + 22, max(size.height(), 29))

    def paint(self, painter, option, index) -> None:
        cell = QStyleOptionViewItem(option)
        self.initStyleOption(cell, index)
        tone = self.tones.get(cell.text)
        if not tone:
            super().paint(painter, option, index)
            return
        text, cell.text = cell.text, ""
        cell.widget.style().drawControl(QStyle.ControlElement.CE_ItemViewItem, cell, painter, cell.widget)
        width = min(cell.fontMetrics.horizontalAdvance(text) + 16, cell.rect.width() - 12)
        height = cell.fontMetrics.height() + 4
        rect = QRect(cell.rect.left() + 6, cell.rect.center().y() - height // 2, width, height)
        dark = cell.palette.color(QPalette.ColorRole.Window).lightness() < 128
        foreground = QColor(tone[0] if dark else tone[1])
        tint = QColor(foreground)
        tint.setAlpha(40)
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(tint)
        painter.drawRoundedRect(rect, height / 2, height / 2)
        painter.setPen(foreground)
        painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, text)
        painter.restore()


def resolve_mode(mode: str, app: QApplication) -> str:
    if mode != "system":
        return mode if mode in ("light", "dark") else "light"
    try:
        from PyQt6.QtCore import Qt

        scheme = app.styleHints().colorScheme()
        return "dark" if scheme == Qt.ColorScheme.Dark else "light"
    except Exception:
        return "light"


def _stylesheet(c: dict[str, str]) -> str:
    if c is DARK:
        home_bg, home_sidebar, home_tile = "#1e2024", "#2b2d31", "#2b2e34"
        home_text, home_muted = "#e6e9ef", "#a0a6b1"
        home_link, home_selected, home_focus = "#6d9cf0", "#2f4a86", "#3d7bf0"
    else:
        home_bg, home_sidebar, home_tile = "#f7f8fb", "#eef1f5", "#e9edf4"
        home_text, home_muted = "#242935", "#525966"
        home_link, home_selected, home_focus = "#2559b7", "#d6e4ff", "#356cd4"
    ready_bg, ready_fg = ("#213c2e", "#9bddaf") if c is DARK else ("#dff3e4", "#185e2d")
    missing_bg, missing_fg = ("#44351e", "#ffd486") if c is DARK else ("#fff0d1", "#795000")
    error_bg, error_fg = ("#492c33", "#ffadb4") if c is DARK else ("#fae1e4", "#9c2534")
    tool_border = "#a6adba" if c is DARK else "#657083"
    return f"""
QMainWindow, QDialog {{ background: {c["window"]}; }}
QDialog#workspaceToolWindow {{ border: 1px solid {tool_border}; }}
QWidget {{ font-size: 13px; }}
QFrame#workspaceSidebar {{ background: {c["sidebar"]}; border-right: 1px solid {c["border"]}; }}
QLabel#workspaceBrand {{ color: {c["text"]}; font-size: 18px; font-weight: 700; }}
QLabel#navigationSection {{ color: {c["dim"]}; font-size: 10px; font-weight: 700; }}
QFrame#comparisonMetric {{
    background: {c["base"]}; border: 1px solid {c["border"]}; border-radius: 6px;
}}
QPushButton#targetLink {{
    border: 0; background: transparent; text-align: left; padding: 2px 4px;
}}
QPushButton#targetLink:hover {{ background: {c["alt"]}; }}
QLabel#comparisonCount {{ font-size: 24px; font-weight: 700; color: {c["text"]}; }}
QLabel#comparisonLabel {{ font-weight: 600; color: {c["dim"]}; }}
QListWidget#apkSections::item {{ padding: 5px 9px; }}
QListWidget#apkSections::item:selected {{
    color: {c["selection_text"]}; background: {c["selection"]};
}}
QFrame#workspaceRail, QTabBar#workspaceDocuments {{ background: {c["sidebar"]}; }}
QFrame#workspaceRail {{ border: 1px solid {c["border"]}; }}
QToolButton#railButton {{
    background: transparent; border: 1px solid transparent; border-radius: 5px;
    padding: 4px; min-width: 19px; min-height: 19px;
}}
QToolButton#railButton:hover, QToolButton#railButton:checked {{ background: {c["selection"]}; }}
QToolButton#railButton:focus {{ border-color: {c["accent"]}; }}
QToolButton#railButton::menu-indicator {{ image: none; width: 0; }}
QLabel#projectHeading {{ font-size: 14px; font-weight: 700; padding: 0 2px 5px; }}
QTreeWidget#contextNavigation, QTreeView#contextFiles {{
    background: {c["sidebar"]}; border: 0; outline: 0;
}}
QTreeWidget#contextNavigation::item, QTreeView#contextFiles::item {{ min-height: 21px; }}
QToolButton#apkSidebarAdd {{
    background: transparent; border: 1px solid transparent; padding: 3px 5px;
}}
QToolButton#apkSidebarAdd:hover {{ background: {c["button"]}; }}
QToolButton#apkSidebarAdd:focus {{ border-color: {c["accent"]}; }}
QLabel#apkApplicationsTitle {{ font-size: 22px; font-weight: 600; }}
QLabel#projectOverviewIcon {{ background: {c["sidebar"]}; border-radius: 7px; }}
QLabel#projectOverviewTitle {{ font-size: 24px; font-weight: 600; }}
QLabel#projectOverviewHeading {{ font-size: 15px; font-weight: 600; }}
QLabel#projectOverviewSecondary {{ font-size: 13px; color: {home_muted}; }}
QLabel#projectQuickTitle {{ color: {c["text"]}; font-weight: 600; }}
QPushButton#projectQuickAction, QPushButton#projectSecondaryAction {{
    background: {c["base"]}; border: 1px solid {c["grid"]}; border-radius: 5px;
}}
QPushButton#projectResourceRow {{
    background: transparent; border: 1px solid transparent; border-bottom-color: {c["grid"]};
}}
QPushButton#projectQuickAction {{ padding: 0; min-height: 52px; }}
QPushButton#projectResourceRow {{ padding: 0; min-height: 0; }}
QPushButton#projectSecondaryAction {{ padding: 4px 9px; }}
QToolButton#explorerHeaderAction, QToolButton#workspaceTabClose {{
    background: transparent; border: 1px solid transparent; border-radius: 4px;
    padding: 2px;
}}
QToolButton#explorerHeaderAction::menu-indicator {{ image: none; width: 0; }}
QPushButton#projectQuickAction:hover, QPushButton#projectResourceRow:hover,
QPushButton#projectSecondaryAction:hover, QToolButton#explorerHeaderAction:hover,
QToolButton#workspaceTabClose:hover {{ background: {c["button"]}; }}
QPushButton#projectQuickAction:pressed, QPushButton#projectResourceRow:pressed,
QPushButton#projectSecondaryAction:pressed, QToolButton#explorerHeaderAction:pressed,
QToolButton#workspaceTabClose:pressed {{ background: {c["selection"]}; }}
QPushButton#projectQuickAction:focus, QPushButton#projectResourceRow:focus,
QPushButton#projectSecondaryAction:focus, QToolButton#explorerHeaderAction:focus,
QToolButton#workspaceTabClose:focus {{ border-color: {c["accent"]}; }}
QLabel#apkApplicationsCount {{ font-weight: 600; }}
QPushButton#apkApplicationOpen {{
    background: {c["alt"]}; border: 1px solid {c["border"]};
    border-radius: 5px; padding: 4px 12px;
}}
QPushButton#apkApplicationOpen:hover {{ background: {c["button"]}; }}
QPushButton#apkApplicationOpen:focus {{ border-color: {c["accent"]}; }}
QLabel#apkApplicationMetadata {{ color: {home_muted}; }}
QLabel#apkOverviewMuted {{ color: {home_muted}; }}
QWidget#artifactToolbar {{ background: {c["sidebar"]}; }}
QWidget#artifactToolbar QPushButton, QPushButton#artifactInlineAction {{
    border: 1px solid transparent; background: transparent; padding: 3px 5px;
}}
QWidget#artifactToolbar QPushButton:hover, QWidget#artifactToolbar QPushButton:checked,
QPushButton#artifactInlineAction:hover {{
    background: {c["button"]};
}}
QWidget#artifactToolbar QPushButton:focus, QPushButton#artifactInlineAction:focus {{
    border-color: {c["accent"]};
}}
QLabel#apkPreviewWarning {{ background: {missing_bg}; color: {missing_fg}; padding: 4px 6px; }}
QPlainTextEdit#sourceFileEditor {{ border: 0; outline: 0; }}
QLabel#apkOverviewHeading {{ font-weight: 600; }}
QLabel#apkOverviewIcon {{ background: {c["sidebar"]}; border-radius: 7px; }}
QProgressBar#apkScoreIndicator {{ background: {c["button"]}; border: 0; border-radius: 2px; }}
QProgressBar#apkScoreIndicator::chunk {{ background: {missing_fg}; border-radius: 2px; }}
QLineEdit#apkHashValue {{ background: {c["sidebar"]}; padding: 4px 7px; }}
QWidget#apkReportContext {{ border-bottom: 1px solid {c["border"]}; }}
QWidget#sourceScanMetrics {{
    border-top: 1px solid {c["grid"]}; border-bottom: 1px solid {c["grid"]};
}}
QWidget#sourceScanMetrics QLabel {{ font-size: 22px; font-weight: 600; }}
QWidget#sourceScanMetrics QLabel#apkFindingMetricLabel {{
    font-size: 13px; font-weight: 400; color: {home_muted};
}}
QLabel#sourcePotentialCount {{ color: {missing_fg}; }}
QLabel#sourceRulesCount {{ color: {"#90b9e5" if c is DARK else "#315d89"}; }}
QLabel#sourceSkippedCount {{ color: {home_muted}; }}
QLabel#registryMetric[severity="critical"], QLabel#registryMetric[severity="high"] {{ color: {error_fg}; }}
QLabel#registryMetric[severity="warning"], QLabel#registryMetric[severity="hotspot"] {{ color: {missing_fg}; }}
QLabel#registryMetric[severity="info"] {{ color: {"#90b9e5" if c is DARK else "#315d89"}; }}
QFrame#findingsSidebarHandle {{ background: {c["window"]}; }}
QFrame#findingsSidebarHandle:hover {{ background: {c["accent"]}; }}
QLineEdit#sourceFolderPath {{ background: transparent; border: 0; outline: 0; padding: 0; color: {home_muted}; }}
QTabWidget#sourceScanTabs::pane {{ border: 0; background: {c["window"]}; }}
QTabWidget#sourceScanTabs > QTabBar::tab {{ background: {c["window"]}; }}
QTabWidget#sourceScanTabs > QTabBar::tab:hover {{ background: {c["button"]}; }}
QTextBrowser#sourceFindingDetails {{ background: {c["sidebar"]}; border: 0; }}
QLabel#apkSectionTitle {{ font-size: 22px; font-weight: 600; }}
QLabel#apkContextBreadcrumb, QLabel#apkHistoryLabel, QLabel#apkFilterCount {{
    color: {home_muted};
}}
QWidget#apkFindingMetrics QLabel {{ font-size: 22px; font-weight: 600; }}
QWidget#apkFindingMetrics QLabel#apkFindingMetricLabel {{
    font-size: 13px; font-weight: 400; color: {home_muted};
}}
QLabel#apkMetricHotspot {{ color: {"#c0a0e5" if c is DARK else "#6c418c"}; }}
QLabel#apkMetricFindingInfo {{ color: {"#90b9e5" if c is DARK else "#315d89"}; }}
QLabel#apkFilterCount {{ padding-left: 6px; }}
QWidget#apkSecuritySummary {{
    border-top: 1px solid {c["border"]}; border-bottom: 1px solid {c["border"]};
}}
QLabel#apkMetricScore, QLabel#apkMetricHigh, QLabel#apkMetricWarning, QLabel#apkMetricInfo, QLabel#apkMetricSecure {{
    font-size: 22px; font-weight: 600;
}}
QLabel#apkMetricScore, QLabel#apkMetricWarning {{ color: {missing_fg}; }}
QLabel#apkMetricHigh {{ color: {error_fg}; }}
QLabel#apkMetricInfo {{ color: {home_muted}; }}
QLabel#apkMetricSecure {{ color: {ready_fg}; }}
QToolButton#apkIntegrityToggle {{
    background: transparent; border: 1px solid transparent; padding: 4px; font-weight: 600;
}}
QToolButton#apkIntegrityToggle:hover {{ background: {c["button"]}; }}
QToolButton#apkIntegrityToggle:focus {{ border-color: {c["accent"]}; }}
QToolButton#apkInspectorClose, QToolButton#apkInspectorCopy {{
    padding: 0; border: 1px solid transparent; border-radius: 3px; background: transparent;
}}
QToolButton#apkInspectorClose:hover, QToolButton#apkInspectorCopy:hover {{ background: {c["button"]}; }}
QToolButton#apkInspectorClose:focus, QToolButton#apkInspectorCopy:focus {{ border-color: {c["accent"]}; }}
QWidget#apkInspector {{ background: {c["sidebar"]}; }}
QFrame#apkFindingDivider {{ background: {c["border"]}; }}
QLabel#apkFindingTitle {{ font-weight: 650; font-size: 15px; }}
QLabel#apkFindingDescription {{ color: {home_text}; }}
QLabel#apkFindingSeverity {{ color: {home_muted}; font-weight: 700; }}
QLabel#apkFindingSeverity[severity="high"] {{ color: {error_fg}; }}
QLabel#apkFindingSeverity[severity="warning"] {{ color: {missing_fg}; }}
QLabel#apkFindingSeverity[severity="secure"] {{ color: {ready_fg}; }}
QPushButton#apkFindingLink, QToolButton#apkDetailLink {{
    color: {home_link}; background: transparent; border: 0; outline: 0; padding: 4px 6px;
}}
QToolButton#apkDetailLink {{ padding-left: 0; margin-left: 0; }}
QPushButton#apkFindingLink:hover, QPushButton#apkFindingLink:focus,
QToolButton#apkDetailLink:hover, QToolButton#apkDetailLink:focus {{
    text-decoration: underline;
}}
QWidget#apkFindingRaw {{ border: 1px solid {c["border"]}; border-radius: 5px; }}
QWidget#apkFindingRaw QPlainTextEdit {{ border: 0; }}
QWidget#apkApplicationRow {{ border-bottom: 1px solid {c["border"]}; }}
QLabel#apkSidebarTitle {{ font-weight: 600; padding: 3px 5px; }}
QTreeWidget#contextNavigation::item:hover, QTreeView#contextFiles::item:hover {{
    background: {c["alt"]};
}}
QTreeWidget#contextNavigation::item:selected, QTreeView#contextFiles::item:selected {{
    background: {c["selection"]}; color: {c["text"]};
}}
QLabel#contextNotice {{ font-size: 11px; padding: 2px; }}
QLabel#editorHint, QLabel#workspaceBreadcrumb {{ color: {c["dim"]}; }}
QToolButton#topIcon {{
    background: transparent; border: 1px solid transparent; border-radius: 4px;
    padding: 3px; min-width: 19px; min-height: 19px;
}}
QToolButton#topIcon::menu-indicator {{ image: none; width: 0; }}
QToolButton#topIcon:enabled:hover {{ background: {c["button"]}; }}
QToolButton#topIcon:focus {{ border-color: {c["accent"]}; }}
QToolButton#windowControl, QToolButton#windowClose {{
    border: 0; border-radius: 3px; background: transparent;
    min-width: 30px; min-height: 25px;
}}
QToolButton#windowControl:hover {{ background: {c["button"]}; }}
QToolButton#windowClose:hover {{ background: #df1c2e; }}
QToolButton#windowClose:pressed {{ background: #a80f20; }}
QToolButton#windowControl:focus, QToolButton#windowClose:focus {{ border: 1px solid {c["accent"]}; }}
QLabel#reportSectionHeading {{
    background: {c["base"]}; font-weight: 600; padding: 5px 8px;
    border-bottom: 1px solid {c["border"]};
}}
QTabBar#workspaceDocuments::tab {{ padding: 7px 10px; }}
QLabel#workspaceEmpty {{ color: {c["dim"]}; border: 1px solid {c["grid"]}; border-radius: 7px; }}
QPushButton#workspaceNav {{
    text-align: left; color: {c["text"]}; background: transparent;
    border: 1px solid transparent; padding: 5px 8px; border-radius: 5px;
}}
QPushButton#workspaceNav:checked {{
    color: {c["selection_text"]}; background: {c["selection"]}; font-weight: 600;
}}
QPushButton#workspaceNav:!checked:hover {{
    color: {c["text"]}; background: {c["button"]};
}}
QPushButton#workspaceNav:focus {{ border-color: {c["accent"]}; }}
QTabWidget#workspacePages::pane {{ border: none; background: {c["window"]}; }}
QTabWidget#workspacePages[homeMode="true"]::pane {{ border: none; background: {home_bg}; }}
QFrame#workspaceSidebar[homeMode="true"] {{ background: {home_sidebar}; border: 0; }}
QFrame#workspaceSidebar[homeMode="true"] QLabel#workspaceBrand {{ color: {home_text}; }}
QFrame#workspaceSidebar[homeMode="true"] QPushButton#workspaceNav {{
    color: {home_text}; padding: 7px 12px; border: 0; border-radius: 5px;
}}
QFrame#workspaceSidebar[homeMode="true"] QPushButton#workspaceNav:hover {{
    background: {home_tile};
}}
QFrame#workspaceSidebar[homeMode="true"] QPushButton#workspaceNav:checked {{
    background: {home_selected}; color: {home_text}; font-weight: 600;
}}
QLabel#homeVersion {{ color: {home_muted}; font-size: 11px; }}
QFrame#welcomeFooter {{ border-top: 1px solid {c["grid"]}; }}
QLabel#welcomePageTitle {{ font-size: 21px; font-weight: 600; padding: 16px 14px 6px; }}
QListWidget#settingsNavigation {{
    background: {c["sidebar"]}; border: 1px solid {c["grid"]}; border-radius: 5px; padding: 4px;
}}
QListWidget#settingsNavigation::item {{ padding: 7px 9px; margin: 1px; border-radius: 4px; }}
QListWidget#settingsNavigation::item:selected {{ background: {c["selection"]}; color: {c["selection_text"]}; }}
QListWidget#settingsNavigation::item:!selected:hover {{ background: {c["button"]}; }}
QLabel#settingsSectionTitle {{ font-size: 16px; font-weight: 700; padding-bottom: 4px; }}
QLabel#settingsHint {{ color: {c["dim"]}; }}
QLabel#enginePageTitle {{ font-size: 24px; font-weight: 700; }}
QLabel#engineDetailTitle {{ font-size: 19px; font-weight: 700; }}
QLabel#engineRowTitle, QLabel#engineSection {{ font-weight: 700; }}
QLabel#engineSection {{ border: 0; border-top: 1px solid {c["grid"]}; padding: 8px 0 0; }}
QLabel#engineMuted {{ color: {c["dim"]}; }}
QListWidget#engineList, QFrame#enginePanel {{
    background: {c["base"]}; border: 1px solid {c["grid"]}; border-radius: 7px;
}}
QListWidget#engineList::item {{ border-bottom: 1px solid {c["grid"]}; margin: 0 3px; }}
QListWidget#engineList::item:selected {{ background: {c["selection"]}; border-radius: 5px; }}
QListWidget#engineList::item:!selected:hover {{ background: {c["alt"]}; }}
QFrame#engineCheck {{
    background: {c["alt"]}; border: 1px solid {c["grid"]}; border-radius: 5px;
}}
QScrollArea#engineDetailScroll, QWidget#engineDetailViewport, QWidget#engineDetailBody {{
    background: {c["base"]}; border: 0; border-radius: 6px;
}}
QLabel#engineTile {{ background: {c["sidebar"]}; border-radius: 7px; }}
QLabel#engineBadge {{ border-radius: 8px; padding: 2px 7px; font-size: 11px; }}
QLabel#engineBadge[tone="ready"] {{ background: {ready_bg}; color: {ready_fg}; }}
QLabel#engineBadge[tone="missing"] {{ background: {missing_bg}; color: {missing_fg}; }}
QLabel#engineBadge[tone="error"] {{ background: {error_bg}; color: {error_fg}; }}
QLabel#engineBadge[tone="pending"] {{ background: {c["selection"]}; color: {c["selection_text"]}; }}
QPushButton#engineFilter:checked {{
    background: {c["selection"]}; color: {c["selection_text"]}; border-color: {c["accent"]};
}}
QToolButton#homeShortcut {{ border: 0; padding: 4px; background: transparent; }}
QToolButton#homeShortcut:hover {{ background: {home_tile}; }}
QWidget#homeSurface, QScrollArea#workspaceHome {{ background: {home_bg}; }}
QLabel#welcomeTitle {{ color: {home_text}; font-size: 29px; font-weight: 600; }}
QLabel#welcomeDescription {{ color: {home_muted}; font-size: 13px; }}
QLabel#homeSection {{ color: {home_text}; font-weight: 600; }}
QPushButton#homeLaunch {{
    background: {home_tile}; color: {home_text}; border: 1px solid {c["border"]};
    border-radius: 8px; padding: 8px 16px; font-weight: 600;
}}
QPushButton#homeLaunch:hover, QPushButton#homeLaunch:focus {{
    border-color: {home_focus};
}}
QPushButton#homeLaunch[primary="true"] {{
    background: {home_focus}; color: #ffffff; border-color: {home_focus};
}}
QPushButton#homeLaunch[primary="true"]:hover {{ background: {home_link}; }}
QToolButton#homeMore {{
    background: transparent; color: {home_link}; border: 1px solid transparent;
    border-radius: 6px; padding: 6px 10px;
}}
QToolButton#homeMore::menu-indicator {{ image: none; width: 0; }}
QToolButton#homeMore:hover, QToolButton#homeMore:focus {{
    background: {home_tile}; border-color: {home_focus};
}}
QFrame#homeProjectRow {{ border-bottom: 1px solid {c["grid"]}; }}
QPushButton#homeProject {{
    text-align: left; color: {home_text}; font-weight: 600;
    background: transparent; border: 0; padding: 4px 2px;
}}
QPushButton#homeProject:hover, QPushButton#homeProject:focus {{ color: {home_link}; }}
QLabel#homeProjectMeta {{ color: {home_muted}; font-size: 11px; }}
QPushButton#homeProjectAction {{ padding: 2px 8px; min-height: 16px; }}
QPushButton#homeRecent {{
    text-align: left; color: {home_link}; font-family: monospace; text-decoration: underline;
    background: transparent; border: 1px solid transparent; padding: 2px 4px;
}}
QPushButton#homeRecent:hover, QPushButton#homeRecent:focus {{
    background: {home_tile}; border-color: {home_focus};
}}
QPushButton#engineDetails {{ padding: 2px; min-height: 15px; }}
QTextBrowser#findingDetails {{
    padding: 9px;
    background: {c["base"]}; border: 1px solid {c["border"]};
}}
QSplitter::handle {{ background: {c["border"]}; }}
QSplitter::handle:hover {{ background: {c["accent"]}; }}
QMenuBar, QToolBar, QStatusBar {{ background: {c["sidebar"]}; }}
QMenuBar {{ border-bottom: 1px solid {c["border"]}; padding: 2px 5px; }}
QMenuBar::item {{ padding: 4px 8px; }}
QMenuBar#workspaceMenuBar {{ spacing: 0; padding: 2px 5px; }}
QMenuBar#workspaceMenuBar::item {{ padding: 8px; }}
QMenuBar::item:selected, QMenu::item:selected {{
    background: {c["selection"]}; color: {c["selection_text"]};
}}
QMenu {{ background: {c["base"]}; border: 1px solid {c["border"]}; }}
QToolBar {{ border-bottom: 1px solid {c["border"]}; spacing: 3px; padding: 3px; }}
QStatusBar {{ border-top: 1px solid {c["border"]}; }}
QStatusBar::item {{ border: 0; }}
QStatusBar QLabel {{ padding: 0; font-size: 12px; }}
QProgressBar#workspaceProgress {{ background: {c["field_border"]}; border: 0; border-radius: 2px; }}
QToolButton#dismissStatus {{
    background: transparent; border: 0; border-radius: 3px; padding: 1px;
}}
QToolButton#dismissStatus:hover {{ background: {c["button"]}; }}
QGroupBox {{
    border: 1px solid {c["border"]}; border-radius: 3px; margin-top: 10px; padding-top: 8px;
    background: {c["base"]}; font-weight: 600;
}}
QGroupBox::title {{ subcontrol-origin: margin; left: 8px; padding: 0 4px; color: {c["text"]}; }}
QTabWidget::pane {{ border: 1px solid {c["border"]}; background: {c["base"]}; }}
QTabBar::tab {{
    background: {c["sidebar"]}; border: none; border-bottom: 2px solid transparent;
    padding: 6px 12px; color: {c["dim"]};
}}
QTabBar::tab:selected {{ border-bottom-color: {c["accent"]}; color: {c["text"]}; }}
QTabBar::tab:hover {{ background: {c["button"]}; color: {c["text"]}; }}
QTableView, QTreeView, QListView, QPlainTextEdit, QTextEdit, QLineEdit {{
    background: {c["base"]}; border: 1px solid {c["border"]}; color: {c["text"]};
}}
QTableView {{ background: {c["window"]}; gridline-color: {c["grid"]};
    alternate-background-color: {c["alt"]}; }}
QAbstractItemView {{ selection-background-color: {c["selection"]};
    selection-color: {c["selection_text"]}; }}
QTableView::item {{ padding: 3px 6px; }}
QHeaderView::section {{
    background: {c["base"]}; color: {c["dim"]}; border: none;
    border-bottom: 1px solid {c["border"]}; padding: 6px 8px; font-weight: 600;
}}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus {{ border-color: {c["accent"]}; }}
QLineEdit {{ border: 1px solid {c["field_border"]}; border-radius: 5px; padding: 5px 7px; }}
QComboBox, QSpinBox {{ background: {c["base"]}; border: 1px solid {c["field_border"]};
    border-radius: 4px; padding: 3px 6px; color: {c["text"]}; }}
QComboBox QAbstractItemView {{ background: {c["base"]}; border: 1px solid {c["border"]};
    selection-background-color: {c["selection"]}; selection-color: {c["selection_text"]}; }}
QPushButton {{ background: {c["button"]}; border: 1px solid {c["field_border"]};
    border-radius: 4px; padding: 4px 12px; min-height: 20px; color: {c["text"]}; }}
QPushButton:hover, QPushButton:focus {{ border-color: {c["accent"]}; }}
QPushButton:disabled {{ color: {c["dim"]}; }}
QPushButton#primary {{ background: {c["accent"]}; color: {c["accent_text"]};
    border-color: {c["accent"]}; font-weight: 600; }}
QPushButton#primary:disabled {{ background: {c["button"]}; color: {c["dim"]};
    border-color: {c["border"]}; }}
QPlainTextEdit {{ font-family: monospace; }}
QPlainTextEdit#comparisonDetails, QPlainTextEdit#apkRowDetails {{ font-family: sans-serif; padding: 9px; }}
QProgressBar {{
    background: {c["base"]}; border: 1px solid {c["field_border"]}; border-radius: 3px;
    text-align: center; color: {c["text"]};
}}
QProgressBar::chunk {{ background: {c["accent"]}; border-radius: 2px; }}
QScrollBar {{ background: {c["window"]}; border: 0; margin: 0; }}
QScrollBar:vertical {{ width: 10px; }}
QScrollBar:horizontal {{ height: 10px; }}
QScrollBar::handle {{
    background: {c["field_border"]}; border: 0; border-radius: 3px;
    margin: 2px;
}}
QScrollBar::handle:vertical {{ min-height: 32px; }}
QScrollBar::handle:horizontal {{ min-width: 32px; }}
QScrollBar::handle:hover {{ background: {c["dim"]}; }}
QScrollBar::handle:pressed {{ background: {c["accent"]}; }}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0; border: 0; }}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{ width: 0; border: 0; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}
QAbstractScrollArea::corner {{ background: {c["window"]}; }}
QDockWidget::title {{ background: {c["button"]}; padding: 4px; }}
"""


def apply(app: QApplication, mode: str = "light") -> str:
    """Apply the theme; returns the resolved mode (``light`` or ``dark``)."""
    resolved = resolve_mode(mode, app)
    c = DARK if resolved == "dark" else LIGHT
    if "Fusion" in QStyleFactory.keys():
        app.setStyle(QStyleFactory.create("Fusion"))
    windows = os.environ.get("SYSTEMROOT")
    if windows and not QFontDatabase.families():
        fonts = Path(windows) / "Fonts"
        font_id = QFontDatabase.addApplicationFont(str(fonts / "segoeui.ttf"))
        if font_id >= 0:
            QFontDatabase.addApplicationFont(str(fonts / "segoeuib.ttf"))
            app.setFont(QFont(QFontDatabase.applicationFontFamilies(font_id)[0]))

    pal = QPalette()
    pal.setColor(QPalette.ColorRole.Window, QColor(c["window"]))
    pal.setColor(QPalette.ColorRole.WindowText, QColor(c["text"]))
    pal.setColor(QPalette.ColorRole.Base, QColor(c["base"]))
    pal.setColor(QPalette.ColorRole.AlternateBase, QColor(c["alt"]))
    pal.setColor(QPalette.ColorRole.ToolTipBase, QColor(c["base"]))
    pal.setColor(QPalette.ColorRole.ToolTipText, QColor(c["text"]))
    pal.setColor(QPalette.ColorRole.Text, QColor(c["text"]))
    pal.setColor(QPalette.ColorRole.PlaceholderText, QColor(c["dim"]))
    pal.setColor(QPalette.ColorRole.Button, QColor(c["button"]))
    pal.setColor(QPalette.ColorRole.ButtonText, QColor(c["text"]))
    pal.setColor(QPalette.ColorRole.Highlight, QColor(c["selection"]))
    pal.setColor(QPalette.ColorRole.HighlightedText, QColor(c["selection_text"]))
    pal.setColor(QPalette.ColorRole.Link, QColor(c["link"]))
    for role in (
        QPalette.ColorRole.WindowText,
        QPalette.ColorRole.Text,
        QPalette.ColorRole.ButtonText,
    ):
        pal.setColor(QPalette.ColorGroup.Disabled, role, QColor(c["dim"]))
    app.setPalette(pal)
    app.setStyleSheet(_stylesheet(c))
    return resolved
