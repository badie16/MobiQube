"""Identify local Android projects and APKs from filesystem evidence."""
from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from .. import get_version
from ..exceptions import EngineError
from ..registry import register
from .base import Engine, action
from .project_checks import (
    DEBUGGABLE_RULE,
    HTTP_RULE,
    LOG_RULE,
    RULE_REFERENCES,
    check_manifest,
    check_sensitive_logs,
    check_source,
)
from .project_compare import compare_reports

_EXCLUDED_DIRS = {".git", ".gradle", ".idea", ".venv", "build", "node_modules", "vendor"}
_LANGUAGES = {".kt": "kotlin", ".java": "java"}
_REACT_NATIVE_EXTENSIONS = {".js", ".jsx", ".ts", ".tsx"}


def _react_native_evidence(root: Path) -> list[str]:
    package = root / "package.json"
    if package.is_symlink() or not package.is_file():
        return []
    try:
        metadata = json.loads(package.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, ValueError):
        return []
    if not isinstance(metadata, dict):
        return []
    for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        dependencies = metadata.get(section)
        if isinstance(dependencies, dict) and "react-native" in dependencies:
            return [f"package.json:{section}.react-native"]
    return []


def _android_evidence(root: Path) -> tuple[list[str], dict[str, str]]:
    manifests: list[str] = []
    modules: set[Path] = set()
    source_files: list[Path] = []

    for path in _project_files(root):
        relative = path.parent
        directory = root / relative
        if path.name == "AndroidManifest.xml":
            if relative.parts[-2:] == ("src", "main"):
                modules.add(relative.parent.parent)
            elif (directory / "build.gradle").is_file() or (
                directory / "build.gradle.kts"
            ).is_file() or directory == root:
                modules.add(relative)
            else:
                continue
            manifests.append(path.as_posix())
        elif path.suffix in _LANGUAGES and "src" in relative.parts:
            source_files.append(path)

    languages: dict[str, str] = {}
    for path in source_files:
        if any(parent.name == "src" and parent.parent in modules for parent in path.parents):
            languages.setdefault(_LANGUAGES[path.suffix], path.as_posix())
    return manifests, languages


def _project_files(root: Path) -> Iterator[Path]:
    for directory, children, filenames in root.walk():
        children[:] = sorted(
            child for child in children
            if child not in _EXCLUDED_DIRS and not (directory / child).is_junction()
        )
        for filename in sorted(filenames):
            path = directory / filename
            if not path.is_symlink() and path.is_file():
                yield path.relative_to(root)


@register
class ProjectEngine(Engine):
    """Identify project inputs without running builds or external tools."""

    name = "project"
    summary = "Identify Android source projects and APK files."

    @action("Identify a project directory or APK and show the supporting evidence.")
    def detect(self, path: str) -> dict[str, object]:
        try:
            target = Path(path).expanduser().resolve()
        except (OSError, RuntimeError, ValueError) as exc:
            raise EngineError(self.name, f"Invalid input path: {path}") from exc
        if target.is_dir():
            react_native = _react_native_evidence(target)
            manifests, languages = _android_evidence(target)
            if react_native:
                kind = "react_native"
            elif manifests:
                kind = "android"
            else:
                kind = "unknown"
            evidence = react_native + manifests + list(languages.values())
        elif target.is_file() and target.suffix.lower() == ".apk":
            try:
                with ZipFile(target) as archive:
                    manifest = archive.getinfo("AndroidManifest.xml")
                    if not manifest.file_size:
                        raise KeyError(manifest.filename)
            except (BadZipFile, OSError, KeyError) as exc:
                raise EngineError(self.name, "APK must be a ZIP with an Android manifest.") from exc
            kind, evidence, languages = "apk", ["AndroidManifest.xml"], {}
        else:
            raise EngineError(self.name, f"Expected an existing directory or APK: {target}")

        return {
            "path": str(target),
            "kind": kind,
            "languages": sorted(languages),
            "evidence": evidence,
        }

    @action("Check a local Android source project for selected configuration and source risks.")
    def scan(self, path: str) -> dict[str, object]:
        detection = self.detect(path)
        kind = detection["kind"]
        if kind not in ("android", "react_native"):
            raise EngineError(
                self.name, "Source scan requires an Android or React Native directory."
            )

        root = Path(str(detection["path"]))
        extensions = set(_LANGUAGES)
        if kind == "react_native":
            extensions.update(_REACT_NATIVE_EXTENSIONS)
        findings = []
        skipped_files = []
        checked: Counter[str] = Counter()
        skipped: Counter[str] = Counter()
        found: Counter[str] = Counter()
        checked_paths: set[Path] = set()
        for relative in _project_files(root):
            manifest = relative.name == "AndroidManifest.xml" and (
                relative.parent.parts[-2:] in (("src", "main"), ("src", "release"))
                or relative.parent == Path(".")
            )
            if not manifest and relative.suffix not in extensions:
                continue
            checks = (
                [(DEBUGGABLE_RULE, check_manifest)] if manifest else [(HTTP_RULE, check_source)]
            )
            if relative.suffix in _REACT_NATIVE_EXTENSIONS:
                checks.append((LOG_RULE, check_sensitive_logs))
            for rule_id, check in checks:
                try:
                    file_findings = check(root, relative)
                except (OSError, ValueError) as exc:
                    reason = (
                        "unreadable_file" if isinstance(exc, OSError) else "invalid_file_content"
                    )
                    skipped_files.append({
                        "path": relative.as_posix(), "rule_id": rule_id, "reason": reason,
                    })
                    skipped[rule_id] += 1
                    continue
                checked_paths.add(relative)
                checked[rule_id] += 1
                found[rule_id] += len(file_findings)
                findings.extend(file_findings)

        files_checked = len(checked_paths)
        rules = []
        for rule_id, reference in RULE_REFERENCES.items():
            if skipped[rule_id]:
                status = "partial" if checked[rule_id] else "skipped"
            else:
                status = "executed" if checked[rule_id] else "not_applicable"
            rules.append({
                "rule_id": rule_id,
                "status": status,
                "files_checked": checked[rule_id],
                "files_skipped": skipped[rule_id],
                "findings": found[rule_id],
                "owasp": reference.copy(),
            })
        return {
            "schema_version": 1,
            "tool_version": get_version(),
            "project": detection,
            "files_checked": files_checked,
            "findings": findings,
            "skipped_files": skipped_files,
            "summary": {
                "files_checked": files_checked,
                "files_skipped": len({entry["path"] for entry in skipped_files}),
                "findings": len(findings),
                "findings_by_status": dict(Counter(finding["status"] for finding in findings)),
            },
            "rules": rules,
        }

    @action("Compare two local project scan reports by finding ID and rule coverage.")
    def compare(self, before: str, after: str) -> dict[str, object]:
        try:
            return compare_reports(Path(before).expanduser(), Path(after).expanduser())
        except (OSError, RuntimeError, ValueError) as exc:
            raise EngineError(self.name, str(exc)) from exc
