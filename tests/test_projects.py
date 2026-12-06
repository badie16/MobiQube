"""Tests for the project model and ProjectStore (Phase 1 migration)."""
from __future__ import annotations

import json
import threading

from mobiqube.projects import (
    SCHEMA_VERSION,
    Finding,
    ProjectStore,
    Target,
    finding_fingerprint,
)


def _workspace(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    return workspace


def _source(tmp_path, name="app"):
    folder = tmp_path / name
    folder.mkdir()
    (folder / "AndroidManifest.xml").write_text("<manifest/>", encoding="utf-8")
    return folder


def _apk(tmp_path, name="app.apk"):
    apk = tmp_path / name
    apk.write_bytes(b"PK\x03\x04fake-apk")
    return apk


def _finding(scan_id, target_id, rule="CLEARTEXT_HTTP_LITERAL", line=42, state="active"):
    return Finding(
        id=finding_fingerprint(target_id, rule, "Api.kt", line),
        scan_id=scan_id,
        target_id=target_id,
        rule_id=rule,
        title="Cleartext HTTP literal",
        severity="high",
        confidence="medium",
        path="Api.kt",
        line=line,
        state=state,
        owasp={"masvs": ["MASVS-NETWORK-1"]},
    )


def test_create_list_get(tmp_path):
    store = ProjectStore(_workspace(tmp_path))
    project = store.create(
        "AndroGoat",
        [Target(id="", kind="source", path=str(_source(tmp_path)), label="Source")],
    )

    assert project.id == "androgoat"
    assert project.schema_version == SCHEMA_VERSION
    directory = store.project_dir(project.id)
    assert (directory / "project.json").is_file()
    assert (directory / "findings.json").is_file()
    assert (directory / "activity.json").is_file()
    assert (directory / "scans").is_dir()
    assert (directory / "reports").is_dir()

    listed = store.list()
    assert [entry.id for entry in listed] == ["androgoat"]
    loaded = store.get("androgoat")
    assert loaded is not None and loaded.name == "AndroGoat"
    assert store.get("missing") is None


def test_targets_are_normalised(tmp_path):
    store = ProjectStore(_workspace(tmp_path))
    source = _source(tmp_path)
    apk = _apk(tmp_path)
    project = store.create(
        "Multi",
        [
            Target(id="", kind="source", path=str(source), label=""),
            Target(id="", kind="apk", path=str(apk), label=""),
        ],
    )
    source_target, apk_target = project.targets
    assert source_target.id.startswith("tgt-")
    assert source_target.label == "app"
    assert source_target.state == "ok"
    assert apk_target.kind == "apk"
    assert apk_target.size == apk.stat().st_size
    assert apk_target.sha256 and len(apk_target.sha256) == 64


def test_missing_target_is_flagged(tmp_path):
    store = ProjectStore(_workspace(tmp_path))
    project = store.create(
        "Gone", [Target(id="", kind="source", path=str(tmp_path / "nope"), label="nope")]
    )
    assert project.targets[0].state == "missing"


def test_add_scan_writes_raw_report(tmp_path):
    store = ProjectStore(_workspace(tmp_path))
    source = _source(tmp_path)
    project = store.create("P", [Target(id="", kind="source", path=str(source), label="src")])
    target_id = project.targets[0].id

    record = store.add_scan(
        project.id,
        target_id=target_id,
        engine="project",
        action="scan",
        status="success",
        summary={"findings": 2, "high": 1},
        raw={"findings": [{"rule_id": "X"}]},
        tool_version="0.2.0",
    )

    assert record.id == "scan-001"
    directory = store.project_dir(project.id)
    cached = directory / "scans" / "scan-001.json"
    assert cached.is_file()
    assert json.loads(cached.read_text(encoding="utf-8"))["findings"][0]["rule_id"] == "X"
    reloaded = store.get(project.id)
    assert reloaded.scans[0].summary["findings"] == 2


def test_rescan_supersedes_previous_findings(tmp_path):
    store = ProjectStore(_workspace(tmp_path))
    source = _source(tmp_path)
    project = store.create("P", [Target(id="", kind="source", path=str(source), label="src")])
    target_id = project.targets[0].id

    first = store.add_scan(project.id, target_id=target_id, engine="project", action="scan")
    store.add_findings(project.id, [_finding(first.id, target_id, line=42)])
    assert len(store.list_findings(project.id)) == 1

    second = store.add_scan(project.id, target_id=target_id, engine="project", action="scan")
    store.add_findings(project.id, [_finding(second.id, target_id, line=99)])

    active = store.list_findings(project.id)
    assert [finding.line for finding in active] == [99]
    everything = store.list_findings(project.id, include_superseded=True)
    assert {finding.state for finding in everything} == {"active", "superseded"}


def test_add_findings_upserts_by_id(tmp_path):
    store = ProjectStore(_workspace(tmp_path))
    source = _source(tmp_path)
    project = store.create("P", [Target(id="", kind="source", path=str(source), label="src")])
    target_id = project.targets[0].id
    finding = _finding("scan-001", target_id)

    assert len(store.add_findings(project.id, [finding])) == 1
    assert len(store.add_findings(project.id, [finding])) == 0  # no duplicate
    assert len(store.list_findings(project.id)) == 1


def test_reimport_preserves_other_scan_provenance(tmp_path):
    store = ProjectStore(_workspace(tmp_path))
    target = Target(id="", kind="source", path=str(_source(tmp_path)))
    project = store.create("P", [target])
    target_id = project.targets[0].id
    earlier = _finding("scan-001", target_id)
    latest = _finding("scan-002", target_id)
    latest.validation_status = "potential"
    earlier.validation_status = "review"
    assert earlier.id == latest.id
    store.add_findings(project.id, [latest])
    imported, = store.add_findings(project.id, [earlier], replace=False)
    assert imported.scan_id == earlier.scan_id and imported.id != latest.id
    assert store.add_findings(project.id, [earlier], replace=False) == []
    assert {item.scan_id: item.validation_status for item in store.list_findings(project.id)} == {
        "scan-001": "review", "scan-002": "potential",
    }


def test_activity_trail(tmp_path):
    store = ProjectStore(_workspace(tmp_path))
    project = store.create("P")
    store.add_activity(project.id, "Scan started", details="target=src", status="info")
    store.add_activity(project.id, "Scan finished", status="success")
    entries = store.list_activity(project.id)
    assert [entry["message"] for entry in entries] == ["Scan started", "Scan finished"]
    assert entries[0]["project_id"] == project.id


def test_activity_entries_can_be_updated_and_cleared(tmp_path):
    store = ProjectStore(_workspace(tmp_path))
    project = store.create("P")
    entry = store.add_activity(project.id, "Run SAST", status="running", params={"x": 1})
    updated = store.update_activity(
        project.id, entry["id"], status="finished", output={"ok": True}, elapsed="1.2s"
    )
    assert updated is not None
    assert updated["status"] == "finished"
    assert updated["output"] == {"ok": True}
    assert updated["elapsed"] == "1.2s"
    assert updated["params"] == {"x": 1}
    assert store.update_activity(project.id, "missing", status="error") is None
    store.clear_activity(project.id)
    assert store.list_activity(project.id) == []


def test_ephemeral_project_and_promote(tmp_path):
    store = ProjectStore(_workspace(tmp_path))
    quick = store.create(
        "Quick",
        [Target(id="", kind="source", path=str(_source(tmp_path)), label="src")],
        ephemeral=True,
    )
    assert (store.tmp_root / quick.id / "project.json").is_file()
    assert not (store.root / quick.id).exists()

    promoted = store.promote(quick.id, name="Saved project")
    assert promoted.name == "Saved project"
    assert (store.root / promoted.id / "project.json").is_file()
    assert not (store.tmp_root / quick.id).exists()
    assert store.get(promoted.id) is not None


def test_promote_renames_on_collision(tmp_path):
    store = ProjectStore(_workspace(tmp_path))
    store.create("Quick", ephemeral=False)  # persistent "quick"
    quick = store.create("Quick", ephemeral=True)  # tmp "quick"
    promoted = store.promote(quick.id)
    assert promoted.id != quick.id
    assert (store.root / promoted.id).is_dir()


def test_summary_counts_active_findings(tmp_path):
    store = ProjectStore(_workspace(tmp_path))
    source = _source(tmp_path)
    project = store.create("P", [Target(id="", kind="source", path=str(source), label="src")])
    target_id = project.targets[0].id
    scan = store.add_scan(project.id, target_id=target_id, engine="project", action="scan")
    store.add_findings(
        project.id,
        [
            _finding(scan.id, target_id, line=1),
            _finding(scan.id, target_id, rule="DEBUGGABLE", line=2),
        ],
    )
    summary = store.summary(project.id)
    assert summary["findings"] == 2
    assert summary["scans"] == 1
    assert summary["targets"][0]["kind"] == "source"


def test_delete_project(tmp_path):
    store = ProjectStore(_workspace(tmp_path))
    project = store.create("P")
    assert store.delete(project.id) is True
    assert store.get(project.id) is None
    assert store.delete(project.id) is False


def test_atomic_concurrent_writes_stay_valid(tmp_path):
    store = ProjectStore(_workspace(tmp_path))
    project = store.create("P")
    errors: list[Exception] = []

    def worker(index: int) -> None:
        try:
            store.add_activity(project.id, f"entry {index}")
        except Exception as exc:  # pragma: no cover - surfaced via assertion
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(index,)) for index in range(20)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert not errors
    entries = store.list_activity(project.id)
    assert len(entries) == 20
    # file must still be valid JSON after concurrent writes
    directory = store.project_dir(project.id)
    json.loads((directory / "activity.json").read_text(encoding="utf-8"))


def test_fingerprint_is_stable_and_line_sensitive():
    first = finding_fingerprint("tgt-1", "RULE", "Api.kt", 10)
    same = finding_fingerprint("tgt-1", "RULE", "Api.kt", 10)
    moved = finding_fingerprint("tgt-1", "RULE", "Api.kt", 11)
    other_target = finding_fingerprint("tgt-2", "RULE", "Api.kt", 10)
    assert first == same
    assert first != moved
    assert first != other_target


def test_migrate_legacy_is_idempotent(tmp_path):
    workspace = _workspace(tmp_path)
    legacy_dir = workspace / "findings"
    legacy_dir.mkdir()
    (legacy_dir / "findings.json").write_text(
        json.dumps(
            [
                {"id": "1", "title": "Debug enabled", "severity": "high",
                 "source": "sast", "target": "AndroGoat.apk", "created": "2026-11-27 02:02:03"},
                {"id": "2", "title": "Cleartext", "severity": "warning",
                 "source": "sast", "target": "AndroGoat.apk", "created": "2026-11-27 02:02:03"},
                {"id": "3", "title": "HTTP literal", "severity": "high",
                 "source": "project", "target": "dirna-src", "created": "2026-11-27 03:00:00"},
            ]
        ),
        encoding="utf-8",
    )

    store = ProjectStore(workspace)
    first = store.migrate_legacy()
    assert first["migrated"] == 2
    assert first["findings"] == 3
    assert (legacy_dir / "findings.json.bak").is_file()

    projects = store.list()
    assert len(projects) == 2
    by_name = {project.name: project for project in projects}
    assert "AndroGoat.apk (imported)" in by_name
    apk_project = by_name["AndroGoat.apk (imported)"]
    assert apk_project.targets[0].kind == "apk"
    assert len(store.list_findings(apk_project.id)) == 2

    second = store.migrate_legacy()
    assert second["migrated"] == 0
