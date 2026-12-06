"""Normalize MobSF's report shapes for the APK workspace without changing the raw report."""
from __future__ import annotations

from datetime import datetime

from .apk_widgets import AnalysisRow


def mapping(value) -> dict:
    return value if isinstance(value, dict) else {}


def sequence(value) -> list:
    return value if isinstance(value, list) else []


def records(value):
    return (item for item in sequence(value) if isinstance(item, dict))


def findings(report):
    scorecard = mapping(report.get("appsec"))
    return [
        AnalysisRow([severity, item.get("section"), item.get("title")], item, str(item.get("description") or ""))
        for severity in ("high", "warning", "info", "hotspot", "secure")
        for item in records(scorecard.get(severity))
    ]


def permissions(report):
    return [
        AnalysisRow([name, data.get("status"), data.get("info")], data)
        for name, value in mapping(report.get("permissions")).items()
        for data in (mapping(value),)
    ]


def certificate(report):
    return [
        AnalysisRow(list(item[:2]), item, str(item[2]) if len(item) > 2 else "")
        for item in sequence(mapping(report.get("certificate_analysis")).get("certificate_findings"))
        if isinstance(item, list | tuple) and len(item) >= 2
    ]


CERTIFICATE_FIELDS = {
    "Subject": "X.509 Subject",
    "Issuer": "Issuer",
    "Valid from": "Valid From",
    "Valid until": "Valid To",
    "Signature algorithm": "Signature Algorithm",
    "Key size": "Bit Size",
}
SIGNATURE_SCHEMES = ("v1", "v2", "v3", "v3.1", "v3.2", "v4")


def certificate_metadata(text: str) -> tuple[dict[str, str], dict[str, str]]:
    values: dict[str, set[str]] = {}
    for line in text.splitlines():
        name, separator, value = line.partition(":")
        if separator:
            values.setdefault(name.strip().casefold(), set()).add(value.strip())

    def unique(name: str) -> str:
        candidates = values.get(name.casefold(), set())
        return next(iter(candidates)) if len(candidates) == 1 else ""

    fields = {label: unique(source) for label, source in CERTIFICATE_FIELDS.items()}
    for label in ("Valid from", "Valid until"):
        if fields[label]:
            try:
                date = datetime.fromisoformat(fields[label])
                fields[label] = date.strftime("%d %b %Y, %H:%M:%S %Z").strip()
            except ValueError:
                pass
    if fields["Key size"].isdigit():
        fields["Key size"] += " bits"
    states = {"true": "Present", "false": "Absent"}
    schemes = {
        scheme: states.get(unique(f"{scheme} signature").casefold(), "Unknown")
        for scheme in SIGNATURE_SCHEMES
    }
    return fields, schemes


def manifest(report):
    return [
        AnalysisRow([item.get("severity"), item.get("title"), item.get("description")], item)
        for item in records(mapping(report.get("manifest_analysis")).get("manifest_findings"))
    ]


def network(report):
    return [
        AnalysisRow([item.get("severity"), item.get("scope"), item.get("description")], item)
        for item in records(mapping(report.get("network_security")).get("network_findings"))
    ]


def components(report):
    exported = sequence(report.get("exported_activities"))
    groups = (("activities", "Activity"), ("services", "Service"),
              ("receivers", "Receiver"), ("providers", "Provider"))
    return [
        AnalysisRow([kind, name, "Yes" if key == "activities" and name in exported else "Unknown"])
        for key, kind in groups for name in sequence(report.get(key))
    ]


def code(report):
    rows = []
    for name, value in mapping(mapping(report.get("code_analysis")).get("findings")).items():
        data = mapping(value)
        metadata = mapping(data.get("metadata"))
        standards = ", ".join(str(metadata[key]) for key in ("cwe", "owasp-mobile", "masvs") if metadata.get(key))
        files = data.get("files") or {}
        rows.append(AnalysisRow([metadata.get("severity"), name, standards, _count(files)], data))
    return rows


def binary(report):
    checks = ("nx", "pie", "stack_canary", "relocation_readonly", "rpath", "runpath", "fortify", "symbol")
    return [
        AnalysisRow([library.get("name"), sum(isinstance(library.get(check), dict) for check in checks)], library)
        for library in records(report.get("binary_analysis"))
    ]


def _count(value):
    return len(value) if isinstance(value, dict | list) else int(value is not None)


def api(report):
    return [
        AnalysisRow([name, mapping(data.get("metadata")).get("description"), _count(data.get("files"))], data)
        for name, value in mapping(report.get("android_api")).items()
        for data in (mapping(value),)
    ]


def strings(report):
    sources = mapping(report.get("strings"))
    return [
        AnalysisRow([name, value], {key: value} if key else None)
        for source, name in (("strings_apk_res", "Resources"), ("strings_so", "Native"), ("strings_code", "Code"))
        for item in sequence(sources.get(source))
        for key, value in (list(item.items()) if isinstance(item, dict) else [("", item)])
    ]


def secrets(report):
    return [AnalysisRow([f"Candidate {index}", "••••••••"], value)
            for index, value in enumerate(sequence(report.get("secrets")), 1)]


def malware(report):
    data = mapping(report.get("malware_permissions"))
    return [
        AnalysisRow([category, permission])
        for key, category in (("top_malware_permissions", "Frequently abused"),
                              ("other_abused_permissions", "Other abused permissions"))
        for permission in sequence(data.get(key))
    ]


def apkid(report):
    return [
        AnalysisRow([dex, len(mapping(data))], data)
        for dex, data in mapping(report.get("apkid")).items()
    ]


def behaviour(report):
    return [
        AnalysisRow([meta.get("severity"), rule, meta.get("description"), _count(data.get("files"))], data)
        for rule, value in mapping(report.get("behaviour")).items()
        for data in (mapping(value),) for meta in (mapping(data.get("metadata")),)
    ]


def niap(report):
    return [
        AnalysisRow([key, value.get("description") if isinstance(value, dict) else value], value)
        for key, value in mapping(report.get("niap_analysis")).items()
    ]


def permission_mapping(report):
    return [
        AnalysisRow([key, _count(value)], value)
        for key, value in mapping(report.get("permission_mapping")).items()
    ]


def trackers(report):
    return [
        AnalysisRow([item.get("name"), item.get("categories")], item)
        for item in records(mapping(report.get("trackers")).get("trackers"))
    ]


def endpoints(report):
    rows = [
        AnalysisRow([
            "Malware domain" if data.get("bad") == "yes" else "Domain",
            domain, mapping(data.get("geolocation")).get("country_short"),
        ], data)
        for domain, value in mapping(report.get("domains")).items()
        for data in (mapping(value),)
    ]
    for key, kind in (("urls", "URL"), ("emails", "Email")):
        for item in sequence(report.get(key)):
            values = sequence(item.get(key)) if isinstance(item, dict) else [item]
            path = item.get("path") if isinstance(item, dict) else ""
            rows.extend(AnalysisRow([kind, value, path], {"path": path} if path else None) for value in values)
    for item in sequence(report.get("firebase_urls")):
        if isinstance(item, dict):
            rows.append(AnalysisRow([
                "Firebase", item.get("url") or item.get("title") or item.get("description"),
                item.get("path"),
            ], item))
        else:
            rows.append(AnalysisRow(["Firebase", item, ""]))
    return rows


def sbom(report):
    sbom_data = mapping(report.get("sbom"))
    packages = {}
    for item in sequence(sbom_data.get("sbom_versioned")) + sequence(sbom_data.get("sbom_packages")):
        if isinstance(item, dict):
            name, version = str(item.get("name") or ""), str(item.get("version") or "")
        elif isinstance(item, str):
            name, separator, version = item.rpartition("@")
            if not separator or not name:
                name, version = item, ""
        else:
            continue
        if name:
            packages.setdefault((name, version), item)
    versioned = {name for name, version in packages if version}
    return [AnalysisRow([name, version], value) for (name, version), value in packages.items()
            if version or name not in versioned]


def ios(report):
    columns = (("Info.plist", "info_plist"), ("ATS", "ats_analysis"), ("Binary info", "binary_info"),
               ("Mach-O", "macho_analysis"), ("Dylib", "dylib_analysis"), ("Frameworks", "framework_analysis"),
               ("App Store", "appstore_details"))
    rows = []
    for section, key in columns:
        value = report.get(key)
        properties = value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else [("", value)]
        rows.extend(AnalysisRow([section, str(name), data]) for name, data in properties if data is not None)
    return rows
