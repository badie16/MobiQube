"""MobSF connection fields shared with the Settings form."""
from __future__ import annotations

import os
import sys
from pathlib import Path
from urllib.parse import urlsplit

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QFormLayout, QGroupBox, QHBoxLayout, QLabel, QLineEdit, QPushButton

from ..config import Config, save_config
from ..credentials import read_mobsf_key, write_mobsf_key
from ..mobsf_client import MobSFClient, is_local_mobsf_url

ENGINE_LABELS = {"sast": "MobSF", "proxy": "Proxy", "emulator": "Android Emulator"}


def _server_url(text: str) -> str:
    url = text.strip().rstrip("/")
    try:
        parts = urlsplit(url)
        port = parts.port
        if (
            parts.scheme not in {"http", "https"}
            or not parts.hostname
            or parts.username is not None
            or parts.query
            or parts.fragment
            or port == 0
            or any(char.isspace() or ord(char) < 32 for char in url)
        ):
            raise ValueError
    except ValueError:
        raise ValueError("Enter a valid HTTP or HTTPS server URL without credentials, query, or fragment.") from None
    if parts.scheme == "http" and not is_local_mobsf_url(url):
        raise ValueError("Use HTTPS for a MobSF server outside this computer.")
    return url


def _test_mobsf(url: str, key: str) -> str:
    with MobSFClient(url, key, timeout=6.0) as client:
        return client.verify_connection()


class MobSFConnectionFields(QGroupBox):
    def __init__(self, host) -> None:
        super().__init__("Server connection")
        self.host = host
        self.testing = False
        form = QFormLayout(self)
        self.url = QLineEdit()
        form.addRow("Server URL:", self.url)
        self.key = QLineEdit()
        self.key.setEchoMode(QLineEdit.EchoMode.Password)
        self.key.setPlaceholderText("Leave blank to keep the saved key")
        form.addRow("API key:", self.key)
        self._note(form, "Use a running MobSF server you are authorized to access. The connection "
                         "is used by MobSF server features. Local APK analysis uses the built-in analyzer.")
        if sys.platform == "win32":
            self._note(form, "New API keys are stored in Windows Credential Manager.")
        else:
            self._note(form, "Set MOBIQUBE_MOBSF_API_KEY in the environment to retain a key.")

        row = QHBoxLayout()
        self.test = QPushButton("Test Connection")
        row.addWidget(self.test)
        self.feedback = QLabel()
        self.feedback.setWordWrap(True)
        self.feedback.setTextFormat(Qt.TextFormat.PlainText)
        self.feedback.setObjectName("settingsHint")
        row.addWidget(self.feedback, 1)
        form.addRow(row)
        self.test.clicked.connect(self._test_connection)
        self.key.textChanged.connect(self.feedback.clear)
        self.url.textChanged.connect(self.feedback.clear)

    @staticmethod
    def _note(form: QFormLayout, text: str) -> None:
        label = QLabel(text)
        label.setWordWrap(True)
        label.setObjectName("settingsHint")
        form.addRow(label)

    def _test_connection(self) -> None:
        try:
            url = _server_url(self.url.text())
            key = self.key.text().strip()
            current = self.host.config.mobsf
            if not key and current.url.rstrip("/") == url:
                key = current.api_key or ""
            if not key:
                key = read_mobsf_key(url) or ""
            if not key and current.url.rstrip("/") == url and is_local_mobsf_url(url):
                legacy = self.host.config.workspace / "mobsf_api_key"
                if legacy.is_file():
                    key = legacy.read_text(encoding="utf-8").strip()
            if not key:
                raise ValueError("Enter the API key for this server.")
        except (OSError, ValueError) as exc:
            self.feedback.setText(str(exc))
            return
        self.testing = True
        self.setDisabled(True)
        self.feedback.setText("Checking MobSF authentication...")
        self.host.submit(_test_mobsf, url, key, quiet=True, on_result=self._test_finished,
                         on_error=lambda _: self._test_finished("The connection check failed."))

    def _test_finished(self, message: str) -> None:
        self.testing = False
        self.setEnabled(True)
        self.feedback.setText(message)

    def save_configuration(self, candidate: Config, path: Path) -> Path:
        current = self.host.config.mobsf
        url = candidate.mobsf.url
        key = self.key.text().strip()
        if url != current.url or key:
            url = _server_url(url)
        candidate.mobsf.url = url
        if key or url.rstrip("/") != current.url.rstrip("/"):
            candidate.mobsf.api_key = None
        elif current.api_key and current.api_key != os.environ.get("MOBIQUBE_MOBSF_API_KEY"):
            # Preserve an existing configuration-file key by moving it to the credential store.
            key = current.api_key
            candidate.mobsf.api_key = None
        if not key:
            return save_config(candidate, path)

        previous = read_mobsf_key(url)
        write_mobsf_key(url, key)
        try:
            return save_config(candidate, path)
        except Exception:
            write_mobsf_key(url, previous)
            raise
