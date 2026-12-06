"""Workflow engine: one-step assessments (also exposed on CLI + MCP)."""
from __future__ import annotations

from pathlib import Path

import pytest

from mobiqube.config import load_config
from mobiqube.engines.workflow import WorkflowEngine

DIVA = Path(__file__).resolve().parent.parent / "Test_Aplication" / "diva-beta.apk"


def _engine(tmp_path):
    cfg = load_config(workspace=tmp_path)
    cfg.ensure_dirs()
    return WorkflowEngine(cfg)


def test_list_assessments(tmp_path):
    names = {a["name"] for a in _engine(tmp_path).list_assessments()["assessments"]}
    assert {"static_assessment", "dynamic_smoke"} <= names


def test_dynamic_smoke_on_simulator(tmp_path):
    res = _engine(tmp_path).dynamic_smoke(package="jakhar.aseem.diva", device_id="sim")
    assert res["assessment"] == "dynamic_smoke"
    assert len(res["checks"]) == 3
    # On the simulator every listed hook loads.
    assert all(c.get("loaded") for c in res["checks"])


@pytest.mark.skipif(not DIVA.is_file(), reason="sample APK not present")
def test_static_assessment_end_to_end(tmp_path):
    pytest.importorskip("mobsf")
    res = _engine(tmp_path).static_assessment(str(DIVA), report_format="json")
    assert res["assessment"] == "static"
    assert res["scan_hash"]
    assert res["findings_imported"] > 0
    assert res["high"] >= 1
    assert Path(res["report"]).is_file()
    # Steps ran in order.
    assert [s["step"] for s in res["steps"]] == [
        "scan", "report_loaded", "import_findings", "report"]


def test_static_assessment_exports_only_the_current_scan(tmp_path, monkeypatch):
    import json

    engine = _engine(tmp_path)
    original_eng = engine._eng
    sast = original_eng("sast")
    findings = original_eng("findings")
    findings.add(title="Unrelated finding")
    report = {"file_name": "sample.apk", "appsec": {"high": [{"title": "Current finding"}]}}
    (engine.config.reports_dir / "sample.json").write_text(json.dumps(report), encoding="utf-8")
    monkeypatch.setattr(sast, "scan", lambda _path: {"hash": "sample"})
    monkeypatch.setattr(engine, "_eng", {"sast": sast, "findings": findings}.__getitem__)

    result = engine.static_assessment("sample.apk", report_format="json")
    exported = json.loads(Path(result["report"]).read_text(encoding="utf-8"))

    assert [finding["title"] for finding in exported["findings"]] == ["Current finding"]
