"""Read-only APK artifact access with bounded previews and scoped byte exports."""
from __future__ import annotations

import codecs
import os
import re
import shutil
import tempfile
from pathlib import Path

from ..engines.sast import _decode_axml

TEXT_LIMIT = 300_000
HEX_LIMIT = 64 * 1024
IMAGE_LIMIT = 4 * 1024 * 1024
XML_LIMIT = 1024 * 1024


def extraction_root(workspace: Path, scan_hash: str) -> Path:
    if not re.fullmatch(r"[0-9a-fA-F]{32,64}", scan_hash):
        raise ValueError("No valid extraction identifier is available for this scan.")
    workspace = workspace.resolve()
    base = (workspace / "mobsf_home" / "uploads" / scan_hash).resolve()
    if not base.is_relative_to(workspace):
        raise ValueError("The extraction directory is outside the workspace.")
    return base


def artifact_path(workspace: Path, scan_hash: str, internal_path: str) -> Path:
    base = extraction_root(workspace, scan_hash)
    relative = Path(internal_path)
    candidate = (base / relative).resolve()
    if relative.is_absolute() or not candidate.is_relative_to(base) or candidate == base:
        raise ValueError("The file path is outside this APK extraction.")
    if not candidate.is_file():
        raise FileNotFoundError(f"Extracted file is unavailable: {internal_path}")
    return candidate


def preview(workspace: Path, scan_hash: str, path: str, *, offset: int | None = None) -> dict:
    source = artifact_path(workspace, scan_hash, path)
    with source.open("rb") as stream:
        size = os.fstat(stream.fileno()).st_size
        result = {"path": path, "size": size}
        if offset is not None:
            if offset < 0 or offset >= size:
                raise ValueError("Offset is outside the file.")
            stream.seek(offset)
            return {**result, "binary": True, "offset": offset,
                    "data": stream.read(HEX_LIMIT), "truncated": size > HEX_LIMIT or offset != 0}
        signature = stream.read(16)
        stream.seek(0)
        image = (
            signature.startswith((b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff"))
            or (signature.startswith(b"RIFF") and signature[8:12] == b"WEBP")
        )
        if image and size <= IMAGE_LIMIT:
            return {**result, "image": stream.read(IMAGE_LIMIT), "truncated": False}
        if signature.startswith(b"\x03\x00\x08\x00") and size <= XML_LIMIT:
            decoded = _decode_axml(stream.read(XML_LIMIT))
            if decoded is not None:
                return {**result, "decoded": "android-binary-xml", "content": decoded, "truncated": False}
            stream.seek(0)
        if not image and not signature.startswith((b"dex\n", b"\x03\x00\x08\x00", b"PK\x03\x04", b"\x7fELF")):
            data = stream.read(TEXT_LIMIT)
            if not re.search(rb"[\x00-\x08\x0b\x0e-\x1f]", data):
                try:
                    decoder = codecs.getincrementaldecoder("utf-8-sig")()
                    return {**result, "content": decoder.decode(data, final=size <= len(data)),
                            "truncated": size > len(data)}
                except UnicodeDecodeError:
                    pass
            stream.seek(0)
        return {**result, "binary": True, "offset": 0, "data": stream.read(HEX_LIMIT),
                "truncated": size > HEX_LIMIT}


def save_original(workspace: Path, scan_hash: str, path: str, destination: Path) -> Path:
    source = artifact_path(workspace, scan_hash, path)
    destination = destination.resolve()
    if destination.is_relative_to((workspace / "mobsf_home" / "uploads").resolve()):
        raise ValueError("Choose a destination outside the APK extraction directories.")
    temporary = None
    try:
        with source.open("rb") as original, tempfile.NamedTemporaryFile(
            dir=destination.parent, delete=False
        ) as output:
            temporary = Path(output.name)
            shutil.copyfileobj(original, output, length=256 * 1024)
        os.replace(temporary, destination)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return destination
