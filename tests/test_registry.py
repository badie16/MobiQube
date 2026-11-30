from __future__ import annotations

import pytest

from mobiqube import mobsf_direct
from mobiqube.config import load_config
from mobiqube.engines.base import Engine
from mobiqube.exceptions import ConfigurationError, EngineError
from mobiqube.registry import all_engines, engine_names, get_engine

EXPECTED = {"sast", "dast", "hooks", "runtime", "proxy", "network", "project", "sim"}


def test_all_builtin_engines_registered():
    names = set(engine_names())
    assert EXPECTED.issubset(names)
    assert "iot" not in names


def test_get_engine_returns_instance(tmp_path):
    cfg = load_config(workspace=tmp_path)
    engine = get_engine("hooks", cfg)
    assert isinstance(engine, Engine)
    assert engine.name == "hooks"


def test_unknown_engine_raises(tmp_path):
    cfg = load_config(workspace=tmp_path)
    with pytest.raises(ConfigurationError):
        get_engine("nope", cfg)


def test_every_engine_has_actions(tmp_path):
    cfg = load_config(workspace=tmp_path)
    for engine in all_engines(cfg):
        actions = list(engine.actions())
        assert actions, f"{engine.name} has no actions"
        for spec in actions:
            assert spec.summary, f"{engine.name}.{spec.name} missing summary"


def test_preflight_returns_report(tmp_path):
    cfg = load_config(workspace=tmp_path)
    for engine in all_engines(cfg):
        report = engine.preflight()
        assert report["engine"] == engine.name
        assert "ready" in report


def test_mobsf_missing_dependency_is_reported_before_initialization(tmp_path, monkeypatch):
    monkeypatch.setattr(mobsf_direct, "_CONFIGURED", False)
    monkeypatch.setattr(mobsf_direct, "find_spec", lambda name: None if name == "django" else True)
    cfg = load_config(workspace=tmp_path)
    engine = get_engine("sast", cfg)
    report = engine.preflight()
    assert report["ready"] is False
    assert report["details"]["missing_python_dependencies"] == ["django"]

    def prepare():
        pytest.fail("MobSF initialization must wait for its Python dependencies")

    with pytest.raises(EngineError, match=r"django missing.*pip install"):
        mobsf_direct.ensure_configured({}, prepare)


def test_mobsf_resolves_relative_workspace(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    engine = get_engine("sast", load_config(workspace="workspace"))
    env = engine.server._build_env()
    assert env["MOBSF_HOME_DIR"] == str(tmp_path / "workspace" / "mobsf_home")
