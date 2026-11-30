"""Integrated application settings and engine configuration."""
from __future__ import annotations

from pathlib import Path

from PyQt6.QtCore import Qt, QUrl
from PyQt6.QtGui import QDesktopServices
from PyQt6.QtWidgets import (
    QAbstractSpinBox,
    QCheckBox,
    QComboBox,
    QDoubleSpinBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QSplitter,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from ..config import DEFAULT_CONFIG_PATH, Config
from .engine_configuration import ENGINE_LABELS, MobSFConnectionFields
from .form_scroll import FormScrollArea
from .theme import DEFAULT_MODE


class EngineSettingsStack(QStackedWidget):
    def sizeHint(self):  # noqa: N802 - Qt override
        page = self.currentWidget()
        return page.sizeHint() if page else super().sizeHint()

    def minimumSizeHint(self):  # noqa: N802 - Qt override
        page = self.currentWidget()
        return page.minimumSizeHint() if page else super().minimumSizeHint()


class SettingsView(QWidget):
    def __init__(self, host) -> None:
        super().__init__()
        self.host = host
        self.config_path = host.config.source_path or DEFAULT_CONFIG_PATH
        self._file_stamp = self._configuration_stamp()
        self._reset_pending = False
        self._build()
        self._load_from_config()
        self._saved_draft = self._snapshot()
        self._watch_edits()

    def _build(self) -> None:
        frame = QVBoxLayout(self)
        frame.setContentsMargins(0, 0, 0, 0)
        self.content = QWidget()
        frame.addWidget(self.content)
        outer = QVBoxLayout(self.content)
        outer.setContentsMargins(8, 8, 8, 8)
        split = QSplitter(Qt.Orientation.Horizontal)
        split.setChildrenCollapsible(False)
        self.navigation = QListWidget()
        self.navigation.setObjectName("settingsNavigation")
        self.navigation.setAccessibleName("Settings categories")
        self.navigation.addItems(["General", "Appearance", "Workspace", "Engines", "Advanced"])
        self.navigation.setMinimumWidth(120)
        split.addWidget(self.navigation)
        self.pages = QStackedWidget()
        split.addWidget(self.pages)
        split.setStretchFactor(0, 0)
        split.setStretchFactor(1, 1)
        split.setSizes([152, 650])
        outer.addWidget(split, 1)
        for title, build in (
            ("General", self._general),
            ("Appearance", self._appearance),
            ("Workspace", self._workspace_page),
            ("Engines", self._engine_page),
            ("Advanced", self._advanced),
        ):
            scroll = FormScrollArea()
            body = QWidget()
            content = QVBoxLayout(body)
            content.setContentsMargins(14, 11, 14, 11)
            heading = QLabel(title)
            heading.setObjectName("settingsSectionTitle")
            content.addWidget(heading)
            build(content)
            content.addStretch(1)
            scroll.setWidget(body)
            scroll.protect_editors(body)
            self.pages.addWidget(scroll)
        self.navigation.currentRowChanged.connect(self.pages.setCurrentIndex)
        self.navigation.setCurrentRow(0)
        outer.addLayout(self._footer())

    def _general(self, layout: QVBoxLayout) -> None:
        form = QFormLayout()
        self.log_level = QComboBox()
        self.log_level.addItems(["DEBUG", "INFO", "WARNING", "ERROR"])
        form.addRow("Log level:", self.log_level)
        layout.addLayout(form)

    def _appearance(self, layout: QVBoxLayout) -> None:
        form = QFormLayout()
        self.theme = QComboBox()
        for mode in ("light", "dark", "system"):
            self.theme.addItem(mode.capitalize(), mode)
        self.theme.currentIndexChanged.connect(lambda: self._apply_theme_live(self.theme.currentData()))
        form.addRow("Theme:", self.theme)
        layout.addLayout(form)

    def _workspace_page(self, layout: QVBoxLayout) -> None:
        row = QHBoxLayout()
        self.workspace = QLineEdit()
        browse = QPushButton("Browse")
        browse.clicked.connect(self._pick_workspace)
        row.addWidget(self.workspace, 1)
        row.addWidget(browse)
        form = QFormLayout()
        form.addRow("Workspace:", row)
        layout.addLayout(form)
        layout.addWidget(self._hint("Restart MobiQube after changing the workspace so all services use the "
                                    "new directory. Existing files stay in their original folder."))
        open_ws = QPushButton("Open workspace folder")
        open_ws.clicked.connect(self._open_workspace)
        layout.addWidget(open_ws, alignment=Qt.AlignmentFlag.AlignLeft)

    def _engine_page(self, layout: QVBoxLayout) -> None:
        row = QHBoxLayout()
        self.engine_selector = QComboBox()
        self.engine_selector.setAccessibleName("Engine")
        for key, title in ENGINE_LABELS.items():
            self.engine_selector.addItem(title, key)
        row.addWidget(QLabel("Engine:"))
        row.addWidget(self.engine_selector, 1)
        readiness = QPushButton("Open Engine Manager")
        readiness.clicked.connect(self.host.open_engine_manager)
        row.addWidget(readiness)
        layout.addLayout(row)
        self.engine_pages = EngineSettingsStack()
        for build in (self._mobsf, self._proxy, self._emulator):
            panel = QWidget()
            content = QVBoxLayout(panel)
            content.setContentsMargins(0, 0, 0, 0)
            build(content)
            content.addStretch(1)
            self.engine_pages.addWidget(panel)
        self.engine_selector.currentIndexChanged.connect(self.engine_pages.setCurrentIndex)
        self.engine_pages.currentChanged.connect(self.engine_pages.updateGeometry)
        layout.addWidget(self.engine_pages)

    def _mobsf(self, layout: QVBoxLayout) -> None:
        self.connection = MobSFConnectionFields(self.host)
        layout.addWidget(self.connection)
        group = QGroupBox("Local server")
        form = QFormLayout(group)
        self.mobsf_port = _spin(1, 65535)
        form.addRow("Server port:", self.mobsf_port)
        self.mobsf_timeout = _dspin(10, 600, " s")
        form.addRow("Startup timeout:", self.mobsf_timeout)
        self.offline_profile = QCheckBox("Offline profile (fast, no runtime downloads)")
        self.use_system_jadx = QCheckBox("Use system jadx (on PATH)")
        self.api_only = QCheckBox("REST API only (no web UI)")
        self.disable_auth = QCheckBox("Disable web-UI login")
        self.async_analysis = QCheckBox("Async analysis (needs a worker)")
        self.domain_malware = QCheckBox("Domain malware check (online)")
        self.vt_enabled = QCheckBox("VirusTotal lookups (online)")
        for box in (self.offline_profile, self.use_system_jadx, self.api_only, self.disable_auth):
            form.addRow(box)
        form.addRow(self._hint("Disabling login lets anyone who can reach the Web UI use it. "
                                "Keep access restricted to trusted users."))
        form.addRow(self.async_analysis)
        form.addRow(self.domain_malware)
        form.addRow(self._hint("Domain checks fetch online threat data and may resolve domains found in the app."))
        form.addRow(self.vt_enabled)
        form.addRow(self._hint("VirusTotal lookups send file hashes. MobSF can also upload the app if file "
                                "uploads are enabled on the server."))
        layout.addWidget(group)

    def _proxy(self, layout: QVBoxLayout) -> None:
        group = QGroupBox("Proxy (mitmproxy)")
        form = QFormLayout(group)
        self.proxy_mode = QComboBox()
        self.proxy_mode.addItems(["regular", "transparent", "wireguard", "socks5", "upstream"])
        form.addRow("Default mode:", self.proxy_mode)
        self.proxy_host = QLineEdit()
        form.addRow("Listen host:", self.proxy_host)
        self.proxy_port = _spin(1, 65535)
        form.addRow("Listen port:", self.proxy_port)
        self.proxy_wg = _spin(1, 65535)
        form.addRow("WireGuard UDP port:", self.proxy_wg)
        advanced = QPushButton("Advanced proxy settings")
        advanced.clicked.connect(lambda: self.navigation.setCurrentRow(4))
        form.addRow(advanced)
        layout.addWidget(group)

    def _emulator(self, layout: QVBoxLayout) -> None:
        group = QGroupBox("Emulator defaults")
        form = QFormLayout(group)
        self.emu_sdk = QLineEdit()
        self.emu_sdk.setPlaceholderText("Auto-detect")
        form.addRow("Android SDK path:", self.emu_sdk)
        self.emu_avd = QLineEdit()
        form.addRow("AVD name:", self.emu_avd)
        self.emu_api = _spin(7, 35)
        form.addRow("API level:", self.emu_api)
        self.emu_image = QComboBox()
        self.emu_image.addItems(["google_apis", "google_apis_playstore", "default"])
        form.addRow("Image:", self.emu_image)
        self.emu_abi = QComboBox()
        self.emu_abi.addItems(["x86_64", "arm64-v8a", "x86"])
        form.addRow("ABI:", self.emu_abi)
        self.emu_headless = QCheckBox("Launch without a window (headless)")
        form.addRow(self.emu_headless)
        self.emu_boot = _dspin(60, 1200, " s")
        form.addRow("Boot timeout:", self.emu_boot)
        layout.addWidget(group)

    def _advanced(self, layout: QVBoxLayout) -> None:
        group = QGroupBox("Proxy")
        form = QFormLayout(group)
        self.proxy_web = _spin(1, 65535)
        form.addRow("Web UI port:", self.proxy_web)
        layout.addWidget(group)

    def _footer(self) -> QHBoxLayout:
        actions = QHBoxLayout()
        open_cfg = QPushButton("Open config file")
        open_cfg.clicked.connect(self._open_config)
        open_ws = QPushButton("Open workspace folder")
        open_ws.clicked.connect(self._open_workspace)
        reset = QPushButton("Reset to defaults")
        reset.clicked.connect(self._reset_defaults)
        save = QPushButton("Save settings")
        save.setObjectName("primary")
        save.clicked.connect(self._save)
        actions.addWidget(open_cfg)
        actions.addWidget(open_ws)
        actions.addStretch(1)
        self.saved_note = QLabel()
        self.saved_note.setObjectName("settingsHint")
        self.saved_note.hide()
        actions.addWidget(self.saved_note)
        actions.addWidget(reset)
        actions.addWidget(save)
        return actions

    @staticmethod
    def _hint(text: str) -> QLabel:
        label = QLabel(text)
        label.setWordWrap(True)
        label.setObjectName("settingsHint")
        return label

    def open_engine(self, engine: str) -> None:
        index = self.engine_selector.findData(engine)
        if index >= 0:
            self.navigation.setCurrentRow(3)
            self.engine_selector.setCurrentIndex(index)

    # -- load / save -----------------------------------------------------

    def _load_from_config(self, cfg: Config | None = None) -> None:
        c = cfg or self.host.config
        self.sync_theme(str(self.host._settings.value("theme", DEFAULT_MODE)))
        self.connection.url.setText(c.mobsf.url)
        self.connection.key.clear()
        self.workspace.setText(str(c.workspace))
        self.log_level.setCurrentText(c.log_level)
        self.mobsf_port.setValue(c.mobsf.port)
        self.mobsf_timeout.setValue(c.mobsf.startup_timeout)
        self.offline_profile.setChecked(c.mobsf.offline_profile)
        self.use_system_jadx.setChecked(c.mobsf.use_system_jadx)
        self.api_only.setChecked(c.mobsf.api_only)
        self.disable_auth.setChecked(c.mobsf.disable_authentication)
        self.async_analysis.setChecked(c.mobsf.async_analysis)
        self.domain_malware.setChecked(c.mobsf.domain_malware_scan)
        self.vt_enabled.setChecked(c.mobsf.vt_enabled)
        self.proxy_mode.setCurrentText(c.proxy.mode)
        self.proxy_host.setText(c.proxy.listen_host)
        self.proxy_port.setValue(c.proxy.listen_port)
        self.proxy_web.setValue(c.proxy.web_port)
        self.proxy_wg.setValue(c.proxy.wireguard_port)
        self.emu_sdk.setText(str(c.emulator.sdk_root or ''))
        self.emu_avd.setText(c.emulator.avd_name)
        self.emu_api.setValue(c.emulator.api_level)
        self.emu_image.setCurrentText(c.emulator.image_type)
        self.emu_abi.setCurrentText(c.emulator.abi)
        self.emu_headless.setChecked(c.emulator.headless)
        self.emu_boot.setValue(c.emulator.boot_timeout)

    def _form_values(self) -> dict:
        sdk_root = self.emu_sdk.text().strip()
        return {
            "": {
                "workspace": Path(self.workspace.text().strip() or str(self.host.config.workspace)).expanduser(),
                "log_level": self.log_level.currentText(),
            },
            "mobsf": {
                "url": self.connection.url.text().strip(),
                "port": self.mobsf_port.value(),
                "startup_timeout": self.mobsf_timeout.value(),
                "offline_profile": self.offline_profile.isChecked(),
                "use_system_jadx": self.use_system_jadx.isChecked(),
                "api_only": self.api_only.isChecked(),
                "disable_authentication": self.disable_auth.isChecked(),
                "async_analysis": self.async_analysis.isChecked(),
                "domain_malware_scan": self.domain_malware.isChecked(),
                "vt_enabled": self.vt_enabled.isChecked(),
            },
            "proxy": {
                "mode": self.proxy_mode.currentText(),
                "listen_host": self.proxy_host.text().strip() or "0.0.0.0",
                "listen_port": self.proxy_port.value(),
                "web_port": self.proxy_web.value(),
                "wireguard_port": self.proxy_wg.value(),
            },
            "emulator": {
                "sdk_root": Path(sdk_root).expanduser() if sdk_root else None,
                "avd_name": self.emu_avd.text().strip() or "mobiqube",
                "api_level": self.emu_api.value(),
                "image_type": self.emu_image.currentText(),
                "abi": self.emu_abi.currentText(),
                "headless": self.emu_headless.isChecked(),
                "boot_timeout": self.emu_boot.value(),
            },
        }

    def _draft_config(self) -> Config:
        candidate = self.host.config.model_copy(deep=True)
        saved = self._saved_draft[0]
        for section, values in self._form_values().items():
            target = getattr(candidate, section) if section else candidate
            for option, value in values.items():
                if self._reset_pending or value != saved[section][option]:
                    setattr(target, option, value)
        return candidate

    def _snapshot(self) -> tuple[dict, bool]:
        return self._form_values(), bool(self.connection.key.text().strip())

    def has_unsaved_changes(self) -> bool:
        return self._reset_pending or self._snapshot() != self._saved_draft

    def _watch_edits(self) -> None:
        for widget in self.findChildren(QLineEdit):
            widget.textChanged.connect(self._draft_changed)
        for widget in self.findChildren(QAbstractSpinBox):
            widget.valueChanged.connect(self._draft_changed)
        for widget in self.findChildren(QCheckBox):
            widget.toggled.connect(self._draft_changed)
        for widget in self.findChildren(QComboBox):
            if widget not in (self.engine_selector, self.theme):
                widget.currentIndexChanged.connect(self._draft_changed)

    def _draft_changed(self) -> None:
        dirty = self.has_unsaved_changes()
        self.saved_note.setText("Unsaved changes")
        self.saved_note.setToolTip("")
        self.saved_note.setVisible(dirty)

    def _configuration_stamp(self) -> tuple[int, int] | None:
        try:
            stat = self.config_path.stat()
        except FileNotFoundError:
            return None
        return stat.st_mtime_ns, stat.st_size

    def _save(self) -> None:
        if self.connection.testing:
            self.saved_note.setText("Connection check in progress")
            self.saved_note.show()
            return
        candidate = self._draft_config()
        try:
            if self._configuration_stamp() != self._file_stamp and QMessageBox.question(
                self.content, "Configuration changed",
                "The configuration file changed outside MobiQube. Overwrite it with these settings?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
                QMessageBox.StandardButton.Cancel,
            ) != QMessageBox.StandardButton.Yes:
                return
            candidate.ensure_dirs()
            path = self.connection.save_configuration(candidate, self.config_path)
        except Exception as exc:
            QMessageBox.warning(self.content, "Save failed", f"Could not save settings:\n{exc}")
            return
        current = self.host.config
        current.workspace = candidate.workspace
        current.log_level = candidate.log_level
        for name in ("mobsf", "proxy", "emulator"):
            section = getattr(current, name)
            for option, value in getattr(candidate, name).model_dump().items():
                setattr(section, option, value)
        self.host.apply_engine_settings()
        self.host._settings.setValue("theme", self.theme.currentData())
        self._file_stamp = self._configuration_stamp()
        self._reset_pending = False
        self._load_from_config()
        self._saved_draft = self._snapshot()
        self.saved_note.setText("Saved")
        self.saved_note.setToolTip(f"Saved to {path}")
        self.saved_note.show()
        self.host.status(f"Settings saved to {path}", 6000)

    def confirm_discard(self) -> bool:
        if not self.has_unsaved_changes():
            return True
        return QMessageBox.question(
            self.content, "Unsaved settings", "Discard your unsaved settings changes?",
            QMessageBox.StandardButton.Discard | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel,
        ) == QMessageBox.StandardButton.Discard

    def _reset_defaults(self) -> None:
        message = (
            "Replace your unsaved edits with the defaults?" if self.has_unsaved_changes()
            else "Reset these settings to their defaults?"
        )
        if QMessageBox.question(
            self.content, "Reset settings", message,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel,
        ) == QMessageBox.StandardButton.Yes:
            self._reset_pending = True
            self._load_from_config(Config())
            self._draft_changed()

    def _apply_theme_live(self, mode: str) -> None:
        self.host._set_theme(mode)

    def sync_theme(self, mode: str) -> None:
        index = self.theme.findData(mode)
        previous = self.theme.blockSignals(True)
        self.theme.setCurrentIndex(index if index >= 0 else self.theme.findData(DEFAULT_MODE))
        self.theme.blockSignals(previous)

    def _pick_workspace(self) -> None:
        path = QFileDialog.getExistingDirectory(self.content, "Choose workspace folder", self.workspace.text())
        if path:
            self.workspace.setText(path)

    def _open_config(self) -> None:
        if not self.config_path.is_file():
            QMessageBox.information(
                self.content, "Configuration file", "Save settings to create the configuration file."
            )
            return
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.config_path)))

    def _open_workspace(self) -> None:
        ws = Path(self.workspace.text().strip() or str(self.host.config.workspace)).expanduser()
        try:
            ws.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            QMessageBox.warning(self.content, "Cannot open workspace", str(exc))
            return
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(ws)))


def _spin(lo: int, hi: int) -> QSpinBox:
    s = QSpinBox()
    s.setRange(lo, hi)
    s.setMaximumWidth(160)
    s.setAlignment(Qt.AlignmentFlag.AlignRight)
    return s


def _dspin(lo: float, hi: float, suffix: str) -> QDoubleSpinBox:
    s = QDoubleSpinBox()
    s.setRange(lo, hi)
    s.setMaximumWidth(160)
    s.setDecimals(0)
    s.setSuffix(suffix)
    s.setAlignment(Qt.AlignmentFlag.AlignRight)
    return s
