"""Compare locally generated project scan reports without rerunning checks."""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path


def _load_report(path: Path) -> dict:
    try:
        report = json.loads(path.read_text(encoding="utf-8-sig"))
        if report["schema_version"] != 1:
            raise ValueError("Unsupported report schema")
        for key, fields in (
            ("findings", ("finding_id", "rule_id", "path")),
            ("rules", ("rule_id", "status")),
            ("skipped_files", ("rule_id", "path")),
        ):
            if not isinstance(report[key], list) or any(
                not isinstance(item[field], str) or not item[field]
                for item in report[key] for field in fields
            ):
                raise ValueError(f"Invalid {key}")
        ids = [item["finding_id"] for item in report["findings"]]
        if len(ids) != len(set(ids)):
            raise ValueError("Duplicate finding IDs")
        return report
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise ValueError(f"Invalid scan report {path}: {exc}") from exc


def _was_checked(report: dict, finding: dict) -> bool:
    rule_id = finding["rule_id"]
    coverage = next(
        (rule["status"] for rule in report["rules"] if rule["rule_id"] == rule_id), None
    )
    return coverage in {"executed", "partial"} and not any(
        entry["rule_id"] == rule_id and entry["path"] == finding["path"]
        for entry in report["skipped_files"]
    )


def compare_reports(before: Path, after: Path) -> dict[str, object]:
    old_report, new_report = _load_report(before), _load_report(after)
    old = {finding["finding_id"]: finding for finding in old_report["findings"]}
    new = {finding["finding_id"]: finding for finding in new_report["findings"]}
    comparisons = []
    for finding_id in dict.fromkeys([*old, *new]):
        previous, current = old.get(finding_id), new.get(finding_id)
        if previous is not None and current is not None:
            status = "persisting"
        elif previous is not None:
            status = "not_detected" if _was_checked(new_report, previous) else "not_tested"
        else:
            status = "new" if _was_checked(old_report, current) else "not_tested"
        comparisons.append({
            "finding_id": finding_id,
            "status": status,
            "before": previous,
            "after": current,
        })
    counts = Counter(item["status"] for item in comparisons)
    return {
        "schema_version": 1,
        "before_report": str(before),
        "after_report": str(after),
        "summary": {name: counts[name] for name in (
            "new", "persisting", "not_detected", "not_tested",
        )},
        "findings": comparisons,
    }
