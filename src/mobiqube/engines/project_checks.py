"""Rule checks for local Android source projects."""
from __future__ import annotations

import re
from collections import Counter
from hashlib import sha256
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import urlsplit
from xml.parsers import expat

_DEBUGGABLE = "http://schemas.android.com/apk/res/android debuggable"
DEBUGGABLE_RULE = "ANDROID_DEBUGGABLE"
HTTP_RULE = "CLEARTEXT_HTTP_LITERAL"
LOG_RULE = "REACT_NATIVE_SENSITIVE_LOG"
_OWASP = "https://mas.owasp.org"
RULE_REFERENCES = {
    DEBUGGABLE_RULE: {
        "masvs": "MASVS-RESILIENCE-4",
        "masvs_url": f"{_OWASP}/MASVS/controls/MASVS-RESILIENCE-4/",
        "mastg": "MASTG-TEST-0226",
        "mastg_url": f"{_OWASP}/MASTG/tests/android/MASVS-RESILIENCE/MASTG-TEST-0226/",
        "scope": "Source manifest only. Verify the merged release manifest separately.",
    },
    HTTP_RULE: {
        "masvs": "MASVS-NETWORK-1",
        "masvs_url": f"{_OWASP}/MASVS/controls/MASVS-NETWORK-1/",
        "mastg": "MASTG-TEST-0233",
        "mastg_url": f"{_OWASP}/MASTG/tests/android/MASVS-NETWORK/MASTG-TEST-0233/",
        "scope": "Source literals only. Confirm whether the application uses the URL.",
    },
    LOG_RULE: {
        "masvs": "MASVS-STORAGE-2",
        "masvs_url": f"{_OWASP}/MASVS/controls/MASVS-STORAGE-2/",
        "maswe": "MASWE-0005",
        "maswe_url": f"{_OWASP}/MASWE/MASVS-STORAGE/MASWE-0005/",
        "scope": "Direct logging of a local variable read from a sensitive AsyncStorage key.",
    },
}
_SOURCE_TOKEN = re.compile(
    r"//[^\n]*|/\*[\s\S]*?\*/|"
    r"(?P<quote>[\"'`])(?P<value>(?:\\[\s\S]|(?!(?P=quote))[^\\])*?)(?P=quote)"
)
_STORAGE_IMPORT = re.compile(
    r"\bimport\s+(\w+)\s+from\s+(['\"])@react-native-async-storage/async-storage\2"
)
_STORAGE_READ = re.compile(
    r"\bconst\s+(?P<variable>[\w$]+)\s*=\s*await\s+(?P<storage>\w+)\.getItem\s*"
    r"\(\s*(?P<quote>['\"])(?P<key>[^\n'\"]+)(?P=quote)\s*\)"
)
_SENSITIVE_KEY = re.compile(
    r"(?:^|[^a-z])(?:token|password|passwd|secret|jwt|api[_-]?key)(?:$|[^a-z])", re.I
)
_CONSOLE_CALL = re.compile(r"\bconsole\.(log|debug|info|warn|error)\s*\(([^();\n]*)\)")


def _blank_token(token: str) -> str:
    return re.sub(r"[^\n]", " ", token)


def _reject_doctype(*_args: object) -> None:
    raise ValueError("DOCTYPE is unsupported in Android manifests")


def _finding_id(rule_id: str, path: Path, signal: str, occurrence: int) -> str:
    key = "\0".join((rule_id, path.as_posix(), signal, str(occurrence)))
    return sha256(key.encode("utf-8")).hexdigest()


def check_manifest(root: Path, relative: Path) -> list[dict[str, object]]:
    parser = expat.ParserCreate(namespace_separator=" ")
    parser.StartDoctypeDeclHandler = _reject_doctype
    elements: list[str] = []
    findings: list[dict[str, object]] = []

    def start_element(name: str, attributes: dict[str, str]) -> None:
        if elements == ["manifest"] and name == "application" and (
            attributes.get(_DEBUGGABLE) == "true"
        ):
            findings.append({
                "rule_id": DEBUGGABLE_RULE,
                "finding_id": _finding_id(DEBUGGABLE_RULE, relative, "application", len(findings)),
                "status": "review",
                "path": relative.as_posix(),
                "line": parser.CurrentLineNumber,
                "message": "The application element explicitly enables Android debugging.",
                "remediation": "Disable release debugging and verify the merged manifest.",
            })
        elements.append(name)

    parser.StartElementHandler = start_element
    parser.EndElementHandler = lambda _name: elements.pop()
    try:
        with (root / relative).open("rb") as stream:
            parser.ParseFile(stream)
    except expat.ExpatError as exc:
        raise ValueError(f"Invalid XML: {exc}") from exc
    return findings


def _remote_http_literal(value: str) -> bool:
    if not value.lower().startswith("http://") or any(char in value for char in ("$", "{")):
        return False
    try:
        hostname = urlsplit(value).hostname
    except ValueError:
        return False
    if not hostname or any(char.isspace() for char in hostname):
        return False
    hostname = hostname.rstrip(".")
    if hostname in {"localhost", "10.0.2.2", "10.0.3.2"} or hostname.endswith(".localhost"):
        return False
    try:
        address = ip_address(hostname)
    except ValueError:
        return True
    return not (address.is_loopback or address.is_unspecified)


def check_source(root: Path, relative: Path) -> list[dict[str, object]]:
    source = (root / relative).read_text(encoding="utf-8-sig")
    findings = []
    occurrences: Counter[str] = Counter()
    line, offset = 1, 0
    for token in _SOURCE_TOKEN.finditer(source):
        start = token.start()
        line += source.count("\n", offset, start)
        offset = start
        value = token.group("value")
        if value is not None and _remote_http_literal(value):
            findings.append({
                "rule_id": HTTP_RULE,
                "finding_id": _finding_id(HTTP_RULE, relative, value, occurrences[value]),
                "status": "potential",
                "path": relative.as_posix(),
                "line": line,
                "message": "A string literal contains a cleartext HTTP URL.",
                "remediation": "Use HTTPS for production traffic and verify how the URL is used.",
            })
            occurrences[value] += 1
    return findings


def check_sensitive_logs(root: Path, relative: Path) -> list[dict[str, object]]:
    source = (root / relative).read_text(encoding="utf-8-sig")
    code = _SOURCE_TOKEN.sub(lambda match: _blank_token(match[0]), source)
    storage_names = {
        match[1] for match in _STORAGE_IMPORT.finditer(source)
        if code.startswith("import", match.start())
    }
    reads = [
        match for match in _STORAGE_READ.finditer(source)
        if code.startswith("const", match.start()) and match["storage"] in storage_names
        and _SENSITIVE_KEY.search(match["key"])
    ]
    findings = []
    occurrences: Counter[str] = Counter()
    for call in _CONSOLE_CALL.finditer(code):
        args = {arg.strip() for arg in call[2].split(",")}
        for read in reversed(reads):
            if read.end() > call.start() or read["variable"] not in args:
                continue
            if re.search(r"[{}]", code[read.end():call.start()]):
                continue
            signal = f"{read['key']}:{call[1]}"
            findings.append({
                "rule_id": LOG_RULE,
                "finding_id": _finding_id(LOG_RULE, relative, signal, occurrences[signal]),
                "status": "potential",
                "path": relative.as_posix(),
                "line": source.count("\n", 0, call.start()) + 1,
                "message": "A value read from a sensitive AsyncStorage key is passed to a log.",
                "remediation": "Remove the sensitive argument and log only a fixed event message.",
            })
            occurrences[signal] += 1
    return findings
