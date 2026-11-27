from __future__ import annotations

import json
from zipfile import ZipFile

import pytest
from typer.testing import CliRunner

from mobiqube.cli import app


def _detect(tmp_path, target, action="detect"):
    return CliRunner().invoke(app, ["--workspace", str(tmp_path / "work"),
                                    "project", action, str(target)])


@pytest.mark.parametrize(
    ("extension", "language"), [("kt", "kotlin"), ("java", "java")],
)
def test_detect_native_project(tmp_path, extension, language):
    target = tmp_path / "project"
    source = target / "custom-module" / "src" / "main"
    source.mkdir(parents=True)
    (source / "AndroidManifest.xml").write_text("<manifest/>")
    (source / f"Main.{extension}").touch()

    result = _detect(tmp_path, target)
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == {
        "path": str(target),
        "kind": "android",
        "languages": [language],
        "evidence": ["custom-module/src/main/AndroidManifest.xml",
                     f"custom-module/src/main/Main.{extension}"],
    }


def test_detect_react_native_project(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies":{"react-native":"0.80.0"}}')
    android = tmp_path / "android/app/src/main"
    android.mkdir(parents=True)
    (android / "AndroidManifest.xml").write_text("<manifest/>")

    result = _detect(tmp_path, tmp_path)
    assert result.exit_code == 0, result.output
    detection = json.loads(result.stdout)
    assert detection["kind"] == "react_native"
    assert detection["evidence"] == ["package.json:dependencies.react-native",
                                     "android/app/src/main/AndroidManifest.xml"]


def test_detect_apk(tmp_path):
    target = tmp_path / "sample.APK"
    with ZipFile(target, "w") as archive:
        archive.writestr("AndroidManifest.xml", "<manifest/>")

    result = _detect(tmp_path, target)
    assert result.exit_code == 0, result.output
    detection = json.loads(result.stdout)
    assert detection["kind"] == "apk"
    assert detection["evidence"] == ["AndroidManifest.xml"]


def test_detect_unknown_ignores_dependencies_and_build_outputs(tmp_path):
    (tmp_path / "package.json").write_text("[")
    for directory in ("node_modules/library", "app/build/generated"):
        generated = tmp_path / directory / "src/main"
        generated.mkdir(parents=True)
        (generated / "AndroidManifest.xml").write_text("<manifest/>")

    result = _detect(tmp_path, tmp_path)
    assert result.exit_code == 0, result.output
    detection = json.loads(result.stdout)
    assert detection["kind"] == "unknown"
    assert detection["evidence"] == []


def test_detect_rejects_invalid_inputs(tmp_path):
    assert _detect(tmp_path, tmp_path / "missing").exit_code == 1
    target = tmp_path / "fake.apk"
    with ZipFile(target, "w") as archive:
        archive.writestr("README.txt", "Not an APK")
    result = _detect(tmp_path, target)
    assert result.exit_code == 1
    assert "Android manifest" in result.output


@pytest.mark.parametrize("filename", ["Api.kt", "Api.java", "api.tsx"])
def test_scan_reports_debug_flag_and_remote_http(tmp_path, filename):
    target = tmp_path / "app"
    android = target / "android/app/src/main"
    android.mkdir(parents=True)
    (android / "AndroidManifest.xml").write_text(
        '<manifest xmlns:a="http://schemas.android.com/apk/res/android">\n'
        '  <application a:debuggable="true" />\n</manifest>\n'
    )
    (target / "package.json").write_text('{"dependencies":{"react-native":"0.80.0"}}')
    (android / filename).write_text(
        '// "http://comment.example"\n'
        '"http://example.org/path"\n'
        '"https://example.org"\n'
        '"http://localhost:1234"\n'
        '"http://[::1]:1234"\n'
        '"http://10.0.2.2:1234"\n'
    )
    debug = android.parent / "debug"
    debug.mkdir()
    (debug / "AndroidManifest.xml").write_bytes((android / "AndroidManifest.xml").read_bytes())

    result = _detect(tmp_path, target, "scan")
    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    assert report["files_checked"] == 2
    assert report["skipped_files"] == []
    assert report["schema_version"] == 1
    assert report["summary"] == {
        "files_checked": 2,
        "files_skipped": 0,
        "findings": 2,
        "findings_by_status": {"potential": 1, "review": 1},
    }
    rules = {rule["rule_id"]: rule for rule in report["rules"]}
    assert rules["ANDROID_DEBUGGABLE"]["status"] == "executed"
    assert rules["CLEARTEXT_HTTP_LITERAL"]["status"] == "executed"
    assert rules["ANDROID_DEBUGGABLE"]["owasp"]["mastg"] == "MASTG-TEST-0226"
    assert rules["CLEARTEXT_HTTP_LITERAL"]["owasp"]["masvs"] == "MASVS-NETWORK-1"
    assert {(item["rule_id"], item["path"], item["line"], item["status"])
            for item in report["findings"]} == {
        ("ANDROID_DEBUGGABLE", "android/app/src/main/AndroidManifest.xml", 2, "review"),
        ("CLEARTEXT_HTTP_LITERAL", f"android/app/src/main/{filename}", 2, "potential"),
    }


def test_scan_reports_invalid_xml_and_ignores_disabled_debugging(tmp_path):
    target = tmp_path / "app"
    main = target / "src/main"
    main.mkdir(parents=True)
    (main / "AndroidManifest.xml").write_text(
        '<manifest xmlns:a="http://schemas.android.com/apk/res/android">'
        '<!-- <application a:debuggable="true" /> -->'
        '<application a:debuggable="false" /></manifest>'
    )
    release = main.parent / "release"
    release.mkdir()
    (release / "AndroidManifest.xml").write_text("<!DOCTYPE manifest><manifest />")

    result = _detect(tmp_path, target, "scan")
    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    assert report["files_checked"] == 1
    assert report["findings"] == []
    assert report["skipped_files"][0]["path"] == "src/release/AndroidManifest.xml"
    assert report["summary"]["files_skipped"] == 1
    assert {rule["rule_id"]: rule["status"] for rule in report["rules"]} == {
        "ANDROID_DEBUGGABLE": "partial",
        "CLEARTEXT_HTTP_LITERAL": "not_applicable",
        "REACT_NATIVE_SENSITIVE_LOG": "not_applicable",
    }


def test_scan_finding_ids_survive_line_shift_and_project_move(tmp_path):
    original = tmp_path / "original"
    original.mkdir()
    (original / "package.json").write_text('{"dependencies":{"react-native":"0.80.0"}}')
    source = original / "api.ts"
    source_text = '\n'.join(['"http://example.org?token=fixture-secret"'] * 2)
    source.write_text(source_text)

    before = _detect(tmp_path, original, "scan")
    assert before.exit_code == 0, before.output
    renamed = original.rename(tmp_path / "renamed")
    (renamed / source.name).write_text("\n\n" + source_text)
    after = _detect(tmp_path, renamed, "scan")
    assert after.exit_code == 0, after.output
    assert "fixture-secret" not in before.stdout and "fixture-secret" not in after.stdout
    previous = json.loads(before.stdout)["findings"]
    current = json.loads(after.stdout)["findings"]
    assert len({item["finding_id"] for item in previous}) == 2
    assert [(item["finding_id"], item["line"] + 2) for item in previous] == [
        (item["finding_id"], item["line"]) for item in current
    ]


def test_scan_rejects_apk(tmp_path):
    target = tmp_path / "app.apk"
    with ZipFile(target, "w") as archive:
        archive.writestr("AndroidManifest.xml", "<manifest/>")
    result = _detect(tmp_path, target, "scan")
    assert result.exit_code == 1
    assert "Source scan requires" in result.output


def test_sensitive_logs_and_report_comparison(tmp_path):
    target = tmp_path / "app"
    target.mkdir()
    (target / "package.json").write_text('{"dependencies":{"react-native":"0.80.0"}}')
    source = target / "session.ts"
    source.write_text(
        'import Storage from "@react-native-async-storage/async-storage";\n'
        'async function logSession() {\n'
        '  const token = await Storage.getItem("@auth_token");\n'
        '  // console.log(token);\n'
        '  console.warn("session", token);\n'
        '  const theme = await Storage.getItem("theme");\n'
        '  console.log(theme);\n'
        '}\n'
        'console.log("token");\n'
    )
    before = _detect(tmp_path, target, "scan")
    assert before.exit_code == 0, before.output
    assert [(item["rule_id"], item["line"]) for item in json.loads(before.stdout)["findings"]] == [
        ("REACT_NATIVE_SENSITIVE_LOG", 5),
    ]
    source.write_text('console.log("session event");\n')
    after = _detect(tmp_path, target, "scan")
    assert after.exit_code == 0, after.output
    assert json.loads(after.stdout)["findings"] == []
    before_path, after_path = tmp_path / "before.json", tmp_path / "after.json"
    before_path.write_text(before.stdout, encoding="utf-8")
    after_path.write_text(after.stdout, encoding="utf-8")

    result = CliRunner().invoke(app, ["--workspace", str(tmp_path / "work"),
                                    "project", "compare", str(before_path), str(after_path)])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["summary"] == {
        "new": 0, "persisting": 0, "not_detected": 1, "not_tested": 0,
    }


def test_compare_distinguishes_persistence_new_and_missing_coverage(tmp_path):
    def finding(finding_id, path):
        return {"finding_id": finding_id, "path": path, "rule_id": "RULE"}

    def write_report(filename, findings, skipped_files):
        path = tmp_path / filename
        path.write_text(json.dumps({
            "schema_version": 1,
            "findings": findings,
            "rules": [{"rule_id": "RULE", "status": "executed"}],
            "skipped_files": skipped_files,
        }), encoding="utf-8")
        return str(path)

    same = finding("same", "same.ts")
    before = write_report("before.json", [same, finding("skipped", "skipped.ts")], [])
    after = write_report("after.json", [same, finding("new", "new.ts")],
                         [{"rule_id": "RULE", "path": "skipped.ts"}])
    result = CliRunner().invoke(app, ["--workspace", str(tmp_path / "work"),
                                    "project", "compare", before, after])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["summary"] == {
        "new": 1, "persisting": 1, "not_detected": 0, "not_tested": 1,
    }
