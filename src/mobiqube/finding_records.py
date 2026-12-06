"""Convert stored reports into registry entries without changing analyzer results."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import datetime
from pathlib import Path

from .projects import Finding, Project, ScanRecord, Target, finding_fingerprint

SOURCE_NAMES = {
    "sast": "APK Analysis",
    "source": "Source Scan",
    "manual": "Manual Findings",
    "import": "Imported",
}
STATUS_NAMES = {"potential": "Potential Finding", "review": "Needs Review"}
_KINDS = {"project": {"source", "vcs"}, "sast": {"apk"}}
_APK_LEVELS = ("critical", "high", "warning", "info", "hotspot")


def display_date(timestamp: str, *, full: bool = False) -> str:
    try:
        moment = datetime.fromisoformat(timestamp)
    except ValueError:
        return timestamp
    return moment.strftime("%d %b %Y, %H:%M:%S %Z" if full else "%d %b %Y").strip()


def saved_reports(project: Project, directory: Path) -> dict[str, tuple[ScanRecord, Target, Path]]:
    targets = {target.id: target for target in project.targets}
    reports = {}
    for scan in sorted(reversed(project.scans), key=ScanRecord.order_time, reverse=True):
        target = targets.get(scan.target_id)
        if (
            target is None
            or target.kind not in _KINDS.get(scan.engine, set())
            or scan.status != "success"
            or not scan.report_file
        ):
            continue
        try:
            path = (directory / scan.report_file).resolve()
            if path.is_relative_to(directory) and path.is_file():
                reports[scan.id] = (scan, target, path)
        except (OSError, RuntimeError):
            continue
    return reports


def read_report(directory: Path, scan: ScanRecord, target: Target, filename: Path) -> dict:
    filename = filename.resolve(strict=True)
    if not filename.is_relative_to(directory.resolve()):
        raise ValueError("The saved report is outside this project.")
    data = json.loads(filename.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not complete_report(scan.engine, data):
        raise ValueError("The saved report has incomplete findings data.")
    if scan.engine == "project":
        metadata = data.get("project")
        source_path = metadata.get("path") if isinstance(metadata, dict) else None
        if source_path and (
            not isinstance(source_path, str)
            or Path(source_path).resolve() != Path(target.path).resolve()
        ):
            raise ValueError("The saved report identifies a different source folder.")
    else:
        expected = scan.summary.get("scan_hash")
        if expected and data.get("hash") and data["hash"] != expected:
            raise ValueError("The saved report does not match this APK scan.")
    return data


def complete_report(engine: str, report: dict) -> bool:
    def records(value) -> bool:
        return isinstance(value, list) and all(isinstance(entry, dict) for entry in value)

    if engine == "project":
        return records(report.get("findings"))
    appsec = report.get("appsec")
    return isinstance(appsec, dict) and all(records(appsec.get(key, [])) for key in _APK_LEVELS)


def findings_for_scan(report: dict, scan: ScanRecord) -> list[Finding]:
    convert = apk_findings if scan.engine == "sast" else source_findings
    return [
        replace(finding, created_at=scan.created_at)
        for finding in convert(report, scan.target_id, scan.id)
    ]


def aggregate_findings(
    directory: Path,
    reports: dict[str, tuple[ScanRecord, Target, Path]],
    stored: list[Finding],
) -> list[Finding]:
    """Use the latest readable successful snapshot for each target and engine."""
    findings = []
    represented = set()
    for scan, target, filename in reports.values():
        key = (scan.target_id, scan.engine)
        if key in represented:
            continue
        try:
            report = read_report(directory, scan, target, filename)
            entries = findings_for_scan(report, scan)
        except (OSError, ValueError, RuntimeError):
            continue
        represented.add(key)
        findings.extend(entries)
    # Older releases could supersede manually created entries during a scan.
    # Keep the separate external-report import workflow and its provenance.
    findings.extend(
        finding
        for finding in stored
        if finding.source == "manual"
        or (finding.source == "import" and not finding.scan_id and finding.state != "superseded")
    )
    return findings


def _references(entry: dict) -> dict:
    value = entry.get("owasp")
    references = dict(value) if isinstance(value, dict) else {}
    for key in ("cwe", "masvs", "maswe", "mastg", "references"):
        if entry.get(key):
            references.setdefault(key, entry[key])
    return references


def _distinct_identity(base: str, entry: dict, identities: dict[str, set[str]]) -> str:
    raw = json.dumps(entry, sort_keys=True, ensure_ascii=False)
    seen = identities.setdefault(base, set())
    if raw in seen:
        return ""
    identity = finding_fingerprint(base, "", "", None, raw) if seen else base
    seen.add(raw)
    return identity


def source_findings(report: dict, target_id: str, scan_id: str) -> list[Finding]:
    rules = report.get("rules")
    refs = {
        rule["rule_id"]: _references(rule)
        for rule in (rules if isinstance(rules, list) else [])
        if isinstance(rule, dict) and isinstance(rule.get("rule_id"), str)
    }
    findings = []
    identities: dict[str, set[str]] = {}
    for entry in report.get("findings") or []:
        if not isinstance(entry, dict):
            continue
        rule = str(entry.get("rule_id") or "SOURCE")
        path = str(entry.get("path") or "")
        raw_line = entry.get("line")
        line = raw_line if type(raw_line) is int else None
        status = str(entry.get("status") or "")
        base = finding_fingerprint(target_id, rule, path, line, str(entry.get("finding_id") or ""))
        identity = _distinct_identity(base, entry, identities)
        if not identity:
            continue
        findings.append(
            Finding(
                id=identity,
                scan_id=scan_id,
                target_id=target_id,
                rule_id=rule,
                title=str(entry.get("title") or rule),
                severity={"potential": "warning", "review": "info"}.get(status, ""),
                source="source",
                path=path,
                line=line,
                message=str(entry.get("message") or ""),
                remediation=str(entry.get("remediation") or ""),
                validation_status=status,
                owasp={**refs.get(rule, {}), **_references(entry)},
            )
        )
    return findings


def apk_findings(report: dict, target_id: str, scan_id: str) -> list[Finding]:
    appsec = report.get("appsec")
    if not isinstance(appsec, dict):
        return []
    findings = []
    identities: dict[str, set[str]] = {}
    for severity in _APK_LEVELS:
        entries = appsec.get(severity)
        for entry in entries if isinstance(entries, list) else ():
            if not isinstance(entry, dict):
                continue
            title = str(entry.get("title") or entry.get("name") or "")
            rule = str(entry.get("rule_id") or entry.get("rule") or title or severity)
            path = str(entry.get("file") or entry.get("path") or "")
            raw_line = entry.get("line")
            line = raw_line if type(raw_line) is int else None
            legacy_rule = rule.upper().replace(" ", "_")[:64]
            signal = f"{title or severity}|{severity}"
            base = finding_fingerprint(target_id, legacy_rule, path, line, signal)
            identity = _distinct_identity(base, entry, identities)
            if not identity:
                continue
            findings.append(
                Finding(
                    id=identity,
                    scan_id=scan_id,
                    target_id=target_id,
                    rule_id=rule,
                    title=title,
                    severity=severity,
                    source="sast",
                    path=path,
                    line=line,
                    message=str(entry.get("description") or ""),
                    remediation=str(entry.get("remediation") or ""),
                    validation_status=str(
                        entry.get("validation_status") or entry.get("status") or ""
                    ),
                    owasp=_references(entry),
                )
            )
    return findings
