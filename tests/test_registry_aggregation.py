"""Current findings are derived from successful project snapshots."""

from mobiqube.finding_records import aggregate_findings, saved_reports
from mobiqube.projects import Finding, ProjectStore, Target


def test_registry_aggregates_each_target_and_ignores_late_and_failed_scans(tmp_path):
    store = ProjectStore(tmp_path)
    targets = [
        Target(id="", kind=kind, path=str(tmp_path / group / name))
        for group, kind, name in (
            ("a", "apk", "same.apk"),
            ("b", "apk", "same.apk"),
            ("a", "source", "src"),
            ("b", "source", "src"),
        )
    ]
    project = store.create("Multiple targets", targets)
    apk_a, apk_b, source_a, source_b = project.targets
    directory = store.project_dir(project.id)

    def add(target, report, *, start=1, status="success"):
        return store.add_scan(
            project.id,
            target_id=target.id,
            engine="sast" if target.kind == "apk" else "project",
            action="scan",
            status=status,
            raw=report,
            started_at=f"2026-12-01T00:00:{start:02}+00:00",
            supersede_findings=False,
        )

    def apk_report(title):
        return {"appsec": {"high": [{"title": title}]}}

    newest = add(apk_a, apk_report("Current A"), start=3)
    older = add(apk_a, apk_report("Late A"), start=1)
    previous_bytes = (directory / older.report_file).read_bytes()
    for index, status in enumerate(("failed", "cancelled", "partial", "incomplete"), 4):
        add(apk_a, apk_report(status), start=index, status=status)
    add(apk_a, {"appsec": {"high": [None]}}, start=8)
    other_apk = add(apk_b, apk_report("Current B"))
    add(source_a, {"findings": [{"rule_id": "OLD_SOURCE"}]})
    add(source_a, {"findings": []}, start=2)
    other_source = add(
        source_b, {"findings": [{"rule_id": "OTHER_SOURCE", "status": "potential"}], "rules": 1}
    )
    stored = [
        Finding(
            "legacy-orphan", "missing-scan", apk_a.id, "OLD", "Legacy orphan", "high", source="sast"
        ),
        Finding("legacy-copy", newest.id, apk_a.id, "OLD", "Stored copy", "high", source="sast"),
        Finding(
            "manual",
            "",
            source_a.id,
            "MANUAL",
            "Manual finding",
            "info",
            source="manual",
            state="superseded",
        ),
    ]
    store.add_findings(project.id, stored)
    original_storage = (directory / "findings.json").read_bytes()

    restarted = ProjectStore(tmp_path)
    loaded = restarted.get(project.id)
    assert loaded is not None
    reports = saved_reports(loaded, directory)
    findings = aggregate_findings(
        directory, reports, restarted.list_findings(project.id, include_superseded=True)
    )
    assert {finding.title: finding.scan_id for finding in findings} == {
        "Current A": newest.id,
        "Current B": other_apk.id,
        "OTHER_SOURCE": other_source.id,
        "Manual finding": "",
    }
    assert restarted.summary(project.id)["findings"] == 4
    assert older.id in reports
    assert (directory / older.report_file).read_bytes() == previous_bytes
    assert (directory / "findings.json").read_bytes() == original_storage
    assert restarted.delete_findings(project.id, {"manual", "legacy-copy"}, manual_only=True) == 1
    assert {
        finding.id for finding in restarted.list_findings(project.id, include_superseded=True)
    } == {
        "legacy-orphan",
        "legacy-copy",
    }
