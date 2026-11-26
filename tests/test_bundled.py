from __future__ import annotations

import os

from mobiqube import bundled
from mobiqube.config import load_config
from mobiqube.platform_utils import IS_WINDOWS


def test_no_vendor_is_noop(tmp_path, monkeypatch):
    monkeypatch.delenv("MOBIQUBE_VENDOR_DIR", raising=False)
    cfg = load_config(workspace=tmp_path)
    report = bundled.activate(cfg)
    # Not frozen and no vendor dir -> nothing bundled, no error.
    assert report["bundled"] is False


def test_vendor_dir_detected_and_wired(tmp_path, monkeypatch):
    vendor = tmp_path / "vendor"
    # Fake a jadx launcher and a frida-server dir.
    (vendor / "jadx" / "bin").mkdir(parents=True)
    jadx = vendor / "jadx" / "bin" / ("jadx.bat" if IS_WINDOWS else "jadx")
    jadx.touch()
    (vendor / "frida-server").mkdir(parents=True)
    monkeypatch.setenv("MOBIQUBE_VENDOR_DIR", str(vendor))
    monkeypatch.delenv("MOBSF_JADX_BINARY", raising=False)
    monkeypatch.setenv("PATH", os.environ.get("PATH", ""))

    cfg = load_config(workspace=tmp_path)
    report = bundled.activate(cfg)
    assert report["bundled"] is True
    assert report["jadx"] == str(jadx)
    assert cfg.frida.server_dir == vendor / "frida-server"
    assert cfg.mobsf.use_system_jadx is True
