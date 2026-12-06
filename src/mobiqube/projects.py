"""Project model and store for MobiQube.

A project groups one or more analysis targets (APK, source tree, VCS clone)
and keeps its own isolated scans, findings, activity trail and reports. It is
the **single source of truth** for assessment data: the CLI/MCP ``findings``
engine only aggregates projects for read-only reporting.

On-disk layout (one folder per project)::

    workspace/projects/<id>/
        project.json      # schema + index (targets, scans, reports)
        findings.json     # findings of this project (loaded on demand)
        activity.json     # activity trail of this project
        scans/<scan-id>.json
        reports/<report-id>.<ext>

Ephemeral "Quick Scan" projects live under ``workspace/.tmp/<id>/`` until they
are promoted with :meth:`ProjectStore.promote`.

See ``docs/MIGRATION_TO_PROJECT_ARCHITECTURE.md`` for the rationale and the
full list of design decisions.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import threading
import uuid
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .exceptions import ConfigurationError

__all__ = [
    "SCHEMA_VERSION",
    "Target",
    "ScanRecord",
    "Finding",
    "ReportRecord",
    "Project",
    "ProjectStore",
    "finding_fingerprint",
]

SCHEMA_VERSION = 1

TARGET_KINDS = frozenset({"apk", "source", "vcs"})
SCAN_STATUSES = frozenset({"success", "failed", "partial", "cancelled", "incomplete"})
FINDING_STATES = frozenset({"active", "superseded", "fixed"})


# -- helpers ---------------------------------------------------------------


def _utcnow() -> str:
    """Return the current time as a UTC ISO-8601 string (second precision)."""
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def _slug(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", value.strip().lower()).strip("-")
    return slug or "project"


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def finding_fingerprint(
    target_id: str, rule_id: str, path: str, line: int | None, signal: str = ""
) -> str:
    """Stable finding id; a moving root or line drift changes the id by design."""
    basis = f"{target_id}|{rule_id}|{path}|{line if line is not None else ''}|{signal}"
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:16]


# -- entities --------------------------------------------------------------


@dataclass
class Target:
    """A concrete input tied to a project (APK file, source directory or VCS clone)."""

    id: str
    kind: str
    path: str
    label: str = ""
    added_at: str = field(default_factory=_utcnow)
    sha256: str | None = None
    size: int | None = None
    state: str = "ok"
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Target:
        path = str(data.get("path") or "")
        return cls(
            id=str(data.get("id") or f"tgt-{uuid.uuid4().hex[:8]}"),
            kind=str(data.get("kind") or "source"),
            path=path,
            label=str(data.get("label") or Path(path).name or "target"),
            added_at=str(data.get("added_at") or _utcnow()),
            sha256=data.get("sha256"),
            size=data.get("size"),
            state=str(data.get("state") or "ok"),
            metadata=dict(data.get("metadata") or {}),
        )


@dataclass
class ScanRecord:
    """One analysis run against a target."""

    id: str
    target_id: str
    engine: str
    action: str
    status: str = "success"
    summary: dict[str, Any] = field(default_factory=dict)
    report_file: str = ""
    tool_version: str = ""
    created_at: str = field(default_factory=_utcnow)
    started_at: str = ""

    def order_time(self) -> datetime:
        """Order new runs by submission, falling back to stored dates for legacy scans."""
        for timestamp in (self.started_at, self.created_at):
            try:
                moment = datetime.fromisoformat(timestamp)
            except ValueError:
                continue
            return moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)
        return datetime.min.replace(tzinfo=UTC)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ScanRecord:
        status = str(data.get("status") or "success")
        return cls(
            id=str(data.get("id") or f"scan-{uuid.uuid4().hex[:8]}"),
            target_id=str(data.get("target_id") or ""),
            engine=str(data.get("engine") or ""),
            action=str(data.get("action") or ""),
            status=status if status in SCAN_STATUSES else "partial",
            summary=dict(data.get("summary") or {}),
            report_file=str(data.get("report_file") or ""),
            tool_version=str(data.get("tool_version") or ""),
            created_at=str(data.get("created_at") or _utcnow()),
            started_at=str(data.get("started_at") or ""),
        )


@dataclass
class Finding:
    """A security finding, tied to the scan and target that produced it."""

    id: str
    scan_id: str
    target_id: str
    rule_id: str
    title: str
    severity: str
    source: str = ""
    confidence: str = "medium"
    path: str = ""
    line: int | None = None
    state: str = "active"
    message: str = ""
    remediation: str = ""
    owasp: dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=_utcnow)
    validation_status: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Finding:
        state = str(data.get("state") or "active")
        line = data.get("line")
        return cls(
            id=str(data.get("id") or f"finding-{uuid.uuid4().hex[:10]}"),
            scan_id=str(data.get("scan_id") or ""),
            target_id=str(data.get("target_id") or ""),
            rule_id=str(data.get("rule_id") or "UNKNOWN"),
            title=str(data.get("title") or ""),
            severity=str(data.get("severity", "info") or ""),
            source=str(data.get("source") or ""),
            confidence=str(data.get("confidence") or "medium"),
            path=str(data.get("path") or ""),
            line=int(line) if isinstance(line, (int, float)) else None,
            state=state if state in FINDING_STATES else "active",
            message=str(data.get("message") or ""),
            remediation=str(data.get("remediation") or ""),
            owasp=dict(data.get("owasp") or {}),
            created_at=str(data.get("created_at") or _utcnow()),
            validation_status=str(data.get("validation_status") or ""),
        )


@dataclass
class ReportRecord:
    """A generated report file for a project."""

    id: str
    format: str
    path: str
    scan_id: str | None = None
    created_at: str = field(default_factory=_utcnow)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ReportRecord:
        return cls(
            id=str(data.get("id") or f"report-{uuid.uuid4().hex[:8]}"),
            format=str(data.get("format") or "json"),
            path=str(data.get("path") or ""),
            scan_id=data.get("scan_id"),
            created_at=str(data.get("created_at") or _utcnow()),
        )


@dataclass
class Project:
    """An isolated assessment workspace with one or more targets."""

    id: str
    name: str
    description: str = ""
    schema_version: int = SCHEMA_VERSION
    created_at: str = field(default_factory=_utcnow)
    updated_at: str = field(default_factory=_utcnow)
    targets: list[Target] = field(default_factory=list)
    scans: list[ScanRecord] = field(default_factory=list)
    reports: list[ReportRecord] = field(default_factory=list)
    findings_file: str = "findings.json"
    activity_file: str = "activity.json"

    def to_index(self) -> dict[str, Any]:
        """Serialise the light index written to ``project.json``."""
        return {
            "schema_version": self.schema_version,
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "targets": [target.to_dict() for target in self.targets],
            "scans": [scan.to_dict() for scan in self.scans],
            "reports": [report.to_dict() for report in self.reports],
            "findings_file": self.findings_file,
            "activity_file": self.activity_file,
        }

    @classmethod
    def from_index(cls, data: dict[str, Any]) -> Project:
        return cls(
            id=str(data["id"]),
            name=str(data.get("name") or "Untitled"),
            description=str(data.get("description") or ""),
            schema_version=int(data.get("schema_version") or SCHEMA_VERSION),
            created_at=str(data.get("created_at") or _utcnow()),
            updated_at=str(data.get("updated_at") or _utcnow()),
            targets=[Target.from_dict(entry) for entry in data.get("targets") or []],
            scans=[ScanRecord.from_dict(entry) for entry in data.get("scans") or []],
            reports=[ReportRecord.from_dict(entry) for entry in data.get("reports") or []],
            findings_file=str(data.get("findings_file") or "findings.json"),
            activity_file=str(data.get("activity_file") or "activity.json"),
        )


# -- store -----------------------------------------------------------------


class ProjectStore:
    """Create, read and mutate projects under a workspace.

    All writes go through :meth:`_atomic_write` so a crash cannot leave a
    half-written ``project.json`` behind. A re-entrant lock serialises
    in-process access from worker threads and the GUI.
    """

    def __init__(self, workspace: Path | str) -> None:
        self.workspace = Path(workspace).expanduser()
        self.root = self.workspace / "projects"
        self.tmp_root = self.workspace / ".tmp"
        self._lock = threading.RLock()

    # -- paths -----------------------------------------------------------

    def _locate(self, project_id: str) -> Path:
        for base in (self.root, self.tmp_root):
            candidate = base / project_id
            if (candidate / "project.json").is_file():
                return candidate
        raise ConfigurationError(f"Unknown project: {project_id!r}")

    def project_dir(self, project_id: str) -> Path:
        with self._lock:
            return self._locate(project_id)

    @staticmethod
    def _atomic_write(path: Path, text: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(f"{path.name}.{uuid.uuid4().hex}.tmp")
        try:
            temporary.write_text(text, encoding="utf-8")
            os.replace(temporary, path)
        finally:
            with contextlib.suppress(OSError):
                temporary.unlink()

    def _read_index(self, directory: Path) -> Project:
        data = json.loads((directory / "project.json").read_text(encoding="utf-8"))
        return Project.from_index(data)

    def _write_index(self, directory: Path, project: Project) -> None:
        self._atomic_write(
            directory / "project.json",
            json.dumps(project.to_index(), indent=2, default=str),
        )

    def _read_findings(self, directory: Path, project: Project) -> list[Finding]:
        path = directory / project.findings_file
        if not path.is_file():
            return []
        data = json.loads(path.read_text(encoding="utf-8"))
        return [Finding.from_dict(entry) for entry in data] if isinstance(data, list) else []

    def _write_findings(self, directory: Path, project: Project, findings: list[Finding]) -> None:
        self._atomic_write(
            directory / project.findings_file,
            json.dumps([finding.to_dict() for finding in findings], indent=2, default=str),
        )

    def _read_activity(self, directory: Path, project: Project) -> list[dict[str, Any]]:
        path = directory / project.activity_file
        if not path.is_file():
            return []
        data = json.loads(path.read_text(encoding="utf-8"))
        return list(data) if isinstance(data, list) else []

    def _write_activity(
        self, directory: Path, project: Project, entries: list[dict[str, Any]]
    ) -> None:
        self._atomic_write(
            directory / project.activity_file,
            json.dumps(entries, indent=2, default=str),
        )

    def _unique_id(self, base: Path, name: str) -> str:
        slug = _slug(name)
        candidate = slug
        counter = 1
        while (base / candidate / "project.json").is_file():
            counter += 1
            candidate = f"{slug}-{counter}"
        return candidate

    @staticmethod
    def _next_id(existing: list[Any], prefix: str) -> str:
        highest = 0
        for item in existing:
            identifier = getattr(item, "id", "")
            if isinstance(identifier, str) and identifier.startswith(f"{prefix}-"):
                suffix = identifier[len(prefix) + 1:]
                if suffix.isdigit():
                    highest = max(highest, int(suffix))
        return f"{prefix}-{highest + 1:03d}"

    def _normalise_target(self, target: Target) -> Target:
        if not target.id:
            target.id = f"tgt-{uuid.uuid4().hex[:8]}"
        if not target.label:
            target.label = Path(target.path).name or target.id
        if target.kind not in TARGET_KINDS:
            target.kind = "source"
        candidate = Path(target.path).expanduser()
        if target.kind == "apk" and candidate.is_file():
            with contextlib.suppress(OSError):
                target.size = candidate.stat().st_size
                target.sha256 = _sha256_file(candidate)
        if not candidate.exists():
            target.state = "missing"
        return target

    # -- CRUD ------------------------------------------------------------

    def list(self) -> list[Project]:
        """Return every project (persistent and ephemeral), most recent first."""
        with self._lock:
            projects: list[Project] = []
            for base in (self.root, self.tmp_root):
                if not base.is_dir():
                    continue
                for entry in base.iterdir():
                    index = entry / "project.json"
                    if not index.is_file():
                        continue
                    with contextlib.suppress(OSError, json.JSONDecodeError, KeyError):
                        projects.append(self._read_index(entry))
            projects.sort(key=lambda project: project.updated_at, reverse=True)
            return projects

    def get(self, project_id: str) -> Project | None:
        with self._lock:
            try:
                directory = self._locate(project_id)
            except ConfigurationError:
                return None
            return self._read_index(directory)

    def create(
        self,
        name: str,
        targets: list[Target] | None = None,
        *,
        description: str = "",
        ephemeral: bool = False,
        project_id: str | None = None,
    ) -> Project:
        """Create a project folder and its index, findings and activity files."""
        with self._lock:
            base = self.tmp_root if ephemeral else self.root
            identifier = project_id or self._unique_id(base, name or "Untitled")
            project = Project(
                id=identifier,
                name=(name.strip() or "Untitled"),
                description=description,
                targets=[self._normalise_target(target) for target in (targets or [])],
            )
            directory = base / identifier
            directory.mkdir(parents=True, exist_ok=True)
            (directory / "scans").mkdir(exist_ok=True)
            (directory / "reports").mkdir(exist_ok=True)
            self._write_findings(directory, project, [])
            self._write_activity(directory, project, [])
            self._write_index(directory, project)
            return project

    def update(self, project: Project) -> Project:
        """Persist a mutated project, refreshing ``updated_at``."""
        with self._lock:
            directory = self._locate(project.id)
            project.updated_at = _utcnow()
            self._write_index(directory, project)
            return project

    def delete(self, project_id: str) -> bool:
        with self._lock:
            try:
                directory = self._locate(project_id)
            except ConfigurationError:
                return False
            shutil.rmtree(directory)
            return True

    # -- targets ---------------------------------------------------------

    def add_target(
        self,
        project_id: str,
        *,
        kind: str,
        path: str,
        label: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> Target:
        with self._lock:
            directory = self._locate(project_id)
            project = self._read_index(directory)
            target = self._normalise_target(
                Target(id="", kind=kind, path=path, label=label or Path(path).name,
                       metadata=dict(metadata or {}))
            )
            project.targets.append(target)
            project.updated_at = _utcnow()
            self._write_index(directory, project)
            return target

    # -- scans -----------------------------------------------------------

    def add_scan(
        self,
        project_id: str,
        *,
        target_id: str,
        engine: str,
        action: str,
        status: str = "success",
        summary: dict[str, Any] | None = None,
        raw: dict[str, Any] | None = None,
        tool_version: str = "",
        started_at: str = "",
        supersede_findings: bool = True,
    ) -> ScanRecord:
        """Save an immutable report snapshot and optionally update the legacy stored findings."""
        with self._lock:
            directory = self._locate(project_id)
            project = self._read_index(directory)
            scan_id = self._next_id(project.scans, "scan")
            report_rel = ""
            if raw is not None:
                report_rel = f"scans/{scan_id}.json"
                self._atomic_write(
                    directory / report_rel,
                    json.dumps(raw, indent=2, default=str),
                )
            record = ScanRecord(
                id=scan_id,
                target_id=target_id,
                engine=engine,
                action=action,
                status=status if status in SCAN_STATUSES else "partial",
                summary=dict(summary or {}),
                report_file=report_rel,
                tool_version=tool_version,
                started_at=started_at,
            )
            if supersede_findings and record.status == "success":
                self._supersede_findings(directory, project, record)
            project.scans.append(record)
            project.updated_at = _utcnow()
            self._write_index(directory, project)
            return record

    def _supersede_findings(self, directory: Path, project: Project, scan: ScanRecord) -> None:
        findings = self._read_findings(directory, project)
        previous = {record.id for record in project.scans if record.target_id == scan.target_id
                    and record.engine == scan.engine and record.order_time() <= scan.order_time()}
        changed = False
        for finding in findings:
            if (finding.target_id == scan.target_id and finding.scan_id in previous
                    and finding.source != "manual" and finding.state == "active"):
                finding.state = "superseded"
                changed = True
        if changed:
            self._write_findings(directory, project, findings)

    # -- findings --------------------------------------------------------

    def add_findings(
        self, project_id: str, findings: list[Finding], *, replace: bool = True,
    ) -> list[Finding]:
        """Upsert findings by id; returns the findings actually inserted."""
        with self._lock:
            directory = self._locate(project_id)
            project = self._read_index(directory)
            existing = self._read_findings(directory, project)
            index_by_id = {finding.id: position for position, finding in enumerate(existing)}
            added: list[Finding] = []
            for finding in findings:
                if finding.state not in FINDING_STATES:
                    finding.state = "active"
                position = index_by_id.get(finding.id)
                if (not replace and position is not None
                        and existing[position].scan_id != finding.scan_id):
                    # The same base fingerprint from another scan has independent provenance.
                    finding = Finding.from_dict(dict(finding.to_dict(), id=finding_fingerprint(
                        finding.id, finding.scan_id, finding.path, finding.line,
                    )))
                    position = index_by_id.get(finding.id)
                if position is None:
                    existing.append(finding)
                    index_by_id[finding.id] = len(existing) - 1
                    added.append(finding)
                elif replace:
                    existing[position] = finding
                elif existing[position].scan_id == finding.scan_id:
                    current = existing[position]
                    if not current.validation_status:
                        current.validation_status = finding.validation_status
                    current.owasp = current.owasp or finding.owasp
            self._write_findings(directory, project, existing)
            project.updated_at = _utcnow()
            self._write_index(directory, project)
            return added

    def list_findings(
        self, project_id: str, *, include_superseded: bool = False
    ) -> list[Finding]:
        with self._lock:
            directory = self._locate(project_id)
            project = self._read_index(directory)
            findings = self._read_findings(directory, project)
            if include_superseded:
                return findings
            return [finding for finding in findings if finding.state != "superseded"]

    def delete_finding(self, project_id: str, finding_id: str) -> bool:
        """Remove one finding from a project; returns False when it is absent."""
        return bool(self.delete_findings(project_id, {finding_id}))

    def delete_findings(
        self, project_id: str, finding_ids: set[str], *, manual_only: bool = False,
    ) -> int:
        """Remove registry entries in one write, leaving saved scans intact."""
        with self._lock:
            directory = self._locate(project_id)
            project = self._read_index(directory)
            findings = self._read_findings(directory, project)
            remaining = [
                finding for finding in findings
                if finding.id not in finding_ids or (manual_only and finding.source != "manual")
            ]
            if len(remaining) == len(findings):
                return 0
            self._write_findings(directory, project, remaining)
            project.updated_at = _utcnow()
            self._write_index(directory, project)
            return len(findings) - len(remaining)

    # -- activity --------------------------------------------------------

    def add_activity(
        self,
        project_id: str,
        message: str,
        *,
        details: str = "",
        status: str = "info",
        params: Any = None,
        output: Any = None,
        log: str = "",
        elapsed: str = "",
    ) -> dict[str, Any]:
        with self._lock:
            directory = self._locate(project_id)
            project = self._read_index(directory)
            entries = self._read_activity(directory, project)
            entry = {
                "id": uuid.uuid4().hex[:12],
                "project_id": project_id,
                "timestamp": _utcnow(),
                "message": message,
                "details": details,
                "status": status,
                "params": params,
                "output": output,
                "log": log,
                "elapsed": elapsed,
            }
            entries.append(entry)
            self._write_activity(directory, project, entries)
            return entry

    def update_activity(
        self, project_id: str, entry_id: str, **fields: Any
    ) -> dict[str, Any] | None:
        """Patch an existing activity entry; returns it, or None when unknown."""
        with self._lock:
            directory = self._locate(project_id)
            project = self._read_index(directory)
            entries = self._read_activity(directory, project)
            for entry in entries:
                if entry.get("id") == entry_id:
                    for key, value in fields.items():
                        if key != "id":
                            entry[key] = value
                    self._write_activity(directory, project, entries)
                    return entry
            return None

    def clear_activity(self, project_id: str) -> None:
        with self._lock:
            directory = self._locate(project_id)
            project = self._read_index(directory)
            self._write_activity(directory, project, [])

    def list_activity(self, project_id: str) -> list[dict[str, Any]]:
        with self._lock:
            directory = self._locate(project_id)
            project = self._read_index(directory)
            return self._read_activity(directory, project)

    # -- reports ---------------------------------------------------------

    def add_report(
        self,
        project_id: str,
        *,
        format: str,
        path: str,
        scan_id: str | None = None,
    ) -> ReportRecord:
        with self._lock:
            directory = self._locate(project_id)
            project = self._read_index(directory)
            record = ReportRecord(
                id=self._next_id(project.reports, "report"),
                format=format,
                path=path,
                scan_id=scan_id,
            )
            project.reports.append(record)
            project.updated_at = _utcnow()
            self._write_index(directory, project)
            return record

    # -- ephemeral -> persistent ----------------------------------------

    def promote(self, project_id: str, name: str | None = None) -> Project:
        """Move an ephemeral (Quick Scan) project into the persistent root."""
        with self._lock:
            source = self.tmp_root / project_id
            if not (source / "project.json").is_file():
                raise ConfigurationError(f"Ephemeral project not found: {project_id}")
            project = self._read_index(source)
            if name:
                project.name = name.strip() or project.name
            target_id = project.id
            if (self.root / target_id).exists():
                target_id = self._unique_id(self.root, project.name)
                project.id = target_id
                entries = self._read_activity(source, project)
                for entry in entries:
                    entry["project_id"] = target_id
                self._write_activity(source, project, entries)
            destination = self.root / target_id
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(source), str(destination))
            project.updated_at = _utcnow()
            self._write_index(destination, project)
            return project

    # -- summary ---------------------------------------------------------

    def summary(self, project_id: str) -> dict[str, Any]:
        """Aggregate counts for the Home dashboard."""
        from .finding_records import aggregate_findings, saved_reports

        with self._lock:
            directory = self._locate(project_id)
            project = self._read_index(directory)
            stored = self._read_findings(directory, project)
        directory = directory.resolve()
        reports = saved_reports(project, directory)
        if reports:
            findings = aggregate_findings(directory, reports, stored)
        else:
            findings = [
                finding for finding in stored
                if finding.state == "active" or finding.source == "manual"
            ]
        severity: dict[str, int] = {}
        for finding in findings:
            severity[finding.severity] = severity.get(finding.severity, 0) + 1
        return {
            "id": project.id,
            "name": project.name,
            "description": project.description,
            "targets": [
                {"kind": target.kind, "label": target.label, "path": target.path}
                for target in project.targets
            ],
            "scans": len(project.scans),
            "findings": len(findings),
            "severity": severity,
            "reports": len(project.reports),
            "created_at": project.created_at,
            "updated_at": project.updated_at,
        }

    # -- legacy migration ------------------------------------------------

    def migrate_legacy(self) -> dict[str, int]:
        """Import the legacy global findings store into per-target projects.

        Idempotent: a ``.migrated`` marker prevents replay. The legacy file is
        backed up to ``*.bak`` and never deleted.
        """
        with self._lock:
            self.root.mkdir(parents=True, exist_ok=True)
            marker = self.root / ".migrated"
            if marker.is_file():
                return {"migrated": 0, "findings": 0}
            legacy = self.workspace / "findings" / "findings.json"
            if not legacy.is_file():
                marker.write_text("no legacy data\n", encoding="utf-8")
                return {"migrated": 0, "findings": 0}
            try:
                items = json.loads(legacy.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                items = []
            if not isinstance(items, list):
                items = []
            groups: dict[str, list[dict[str, Any]]] = {}
            for item in items:
                target = str(item.get("target") or "imported")
                groups.setdefault(target, []).append(item)
            migrated = 0
            for target_name, group in groups.items():
                kind = "apk" if target_name.lower().endswith((".apk", ".ipa")) else "source"
                project = self.create(
                    f"{target_name} (imported)",
                    [Target(id="", kind=kind, path=target_name, label=target_name)],
                )
                target_id = project.targets[0].id if project.targets else ""
                findings = [
                    self._legacy_finding(target_id=target_id, item=item) for item in group
                ]
                self.add_findings(project.id, findings)
                self.add_activity(
                    project.id,
                    "Imported from legacy findings store",
                    details=f"{len(findings)} finding(s)",
                    status="info",
                )
                migrated += 1
            with contextlib.suppress(OSError):
                legacy.rename(legacy.with_name(legacy.name + ".bak"))
            marker.write_text(f"migrated {migrated} project(s)\n", encoding="utf-8")
            return {"migrated": migrated, "findings": len(items)}

    @staticmethod
    def _legacy_finding(*, target_id: str, item: dict[str, Any]) -> Finding:
        title = str(item.get("title") or "Imported finding")
        severity = str(item.get("severity") or "info")
        return Finding(
            id=f"legacy-{uuid.uuid4().hex[:10]}",
            scan_id="legacy",
            target_id=target_id,
            rule_id="LEGACY",
            title=title,
            severity=severity,
            source="legacy",
            confidence="low",
            path="",
            line=None,
            state="active",
            message=str(item.get("description") or ""),
            remediation="",
            owasp={},
            created_at=str(item.get("created") or _utcnow()),
        )
