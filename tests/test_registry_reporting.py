"""Regression checks for the formats exposed by Findings Registry."""
import csv
import json

import pytest

from mobiqube.reporting import generate


@pytest.mark.parametrize("fmt", ["pdf", "html", "json", "csv", "xlsx", "md"])
def test_registry_report_keeps_status_and_provenance(fmt, tmp_path):
    if fmt == "pdf":
        pytest.importorskip("fpdf")
    if fmt == "xlsx":
        openpyxl = pytest.importorskip("openpyxl")
    entry = {
        "title": "Review a configuration",
        "severity": "warning",
        "validation_status": "potential",
        "source": "source",
        "target": "Application",
        "scan_id": "scan-013",
        "description": "Original description\nSecond line.",
        "remediation": "Original remediation",
    }
    path = tmp_path / f"findings.{fmt}"
    generate([entry], fmt, path, meta={"registry": True, "project": "Fixture"})
    if fmt == "pdf":
        assert path.read_bytes().startswith(b"%PDF-")
    elif fmt == "json":
        assert json.loads(path.read_text())["findings"] == [entry]
    elif fmt == "csv":
        with path.open(newline="", encoding="utf-8") as source:
            row = next(csv.DictReader(source))
        assert all(row[key] == value for key, value in entry.items())
    elif fmt == "xlsx":
        workbook = openpyxl.load_workbook(path)
        headers, values = list(workbook["Findings"].values)
        names = [header.lower().replace(" ", "_") for header in headers]
        row = dict(zip(names, values, strict=True))
        assert all(row[key] == value for key, value in entry.items())
        workbook.close()
    else:
        text = path.read_text(encoding="utf-8")
        for key in ("title", "validation_status", "scan_id", "description", "remediation"):
            assert entry[key] in text
