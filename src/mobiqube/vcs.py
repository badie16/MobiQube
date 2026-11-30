"""Shell-free Git helpers used by the "Get from VCS" project flow.

Only the operations the desktop app needs are wrapped: list the branches and
tags of a remote, and clone a repository into a destination folder. Commands
are always executed as argument lists (``shell=False``) so a repository URL can
never be interpreted as a shell command.

Token handling: when an HTTPS token is supplied, ``GIT_ASKPASS`` points to a
temporary helper that reads the secret from an environment variable. The token
therefore never appears in the command line, in the clone output, or in the
project metadata. The ``origin`` remote is rewritten to the clean URL after the
clone and the helper is deleted.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

__all__ = ["VcsError", "git_available", "list_refs", "clone", "validate_url"]

_TOKEN_ENV = "MOBIQUBE_GIT_SECRET"  # noqa: S105 - env var name, not a secret
_ALLOWED_SCHEMES = frozenset({"https", "http", "ssh", "git", "file"})
_SCP_LIKE = re.compile(r"^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+:[^\s]+$")

_ASKPASS = (
    "import os, sys\n"
    "prompt = (sys.argv[1] if len(sys.argv) > 1 else '').lower()\n"
    "secret = os.environ.get('MOBIQUBE_GIT_SECRET', '')\n"
    "print('x-access-token' if 'username' in prompt else secret)\n"
)


class VcsError(Exception):
    """Raised when a Git operation cannot be completed."""


def git_available() -> bool:
    """Return True when a ``git`` executable is on PATH."""
    return shutil.which("git") is not None


def validate_url(url: str) -> str:
    """Validate a repository URL without touching the network.

    Accepts HTTPS/SSH/git/file URLs and the scp-like ``user@host:path`` form.
    Rejects empty values, option-like values (``-``) and unknown schemes.
    """
    value = (url or "").strip()
    if not value:
        raise VcsError("Repository URL is required.")
    if value.startswith("-"):
        raise VcsError("Repository URL cannot start with '-'.")
    if "://" in value:
        scheme = value.split("://", 1)[0].lower()
        if scheme not in _ALLOWED_SCHEMES:
            raise VcsError(
                f"Unsupported URL scheme '{scheme}'. Use https://, ssh:// or git@host:path."
            )
        return value
    if _SCP_LIKE.match(value):
        return value
    raise VcsError(
        "Enter an HTTPS URL (https://host/org/repo.git) or an SSH address "
        "(git@host:org/repo.git)."
    )


def _python_launcher(directory: Path) -> Path:
    """Create a GIT_ASKPASS launcher that prints the token from the environment."""
    script = directory / "askpass.py"
    script.write_text(_ASKPASS, encoding="utf-8")
    if os.name == "nt":
        launcher = directory / "askpass.cmd"
        launcher.write_text(
            f'@echo off\r\n"{sys.executable}" "{script}" %*\r\n', encoding="utf-8"
        )
    else:
        launcher = directory / "askpass.sh"
        launcher.write_text(
            f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n', encoding="utf-8"
        )
        launcher.chmod(0o700)
    return launcher


def _environment(token: str | None) -> tuple[dict[str, str], Path | None]:
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    if not token:
        return env, None
    directory = Path(tempfile.mkdtemp(prefix="mobiqube-git-"))
    env["GIT_ASKPASS"] = str(_python_launcher(directory))
    env[_TOKEN_ENV] = token
    return env, directory


def _cleanup(directory: Path | None) -> None:
    if directory is not None:
        shutil.rmtree(directory, ignore_errors=True)


def _scrub(text: str, token: str | None) -> str:
    if token and token in text:
        text = text.replace(token, "***")
    return text


def _run(
    args: list[str],
    env: dict[str, str],
    *,
    timeout: float,
    cwd: Path | None = None,
    token: str | None = None,
) -> str:
    try:
        completed = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            cwd=str(cwd) if cwd else None,
            timeout=timeout,
            shell=False,
            check=False,
        )
    except FileNotFoundError as exc:  # pragma: no cover - depends on the host
        raise VcsError("git is not installed or not on PATH.") from exc
    except subprocess.TimeoutExpired as exc:
        raise VcsError(f"git timed out after {int(timeout)}s.") from exc
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "git failed").strip()
        raise VcsError(_scrub(detail, token))
    return completed.stdout


def list_refs(
    url: str, token: str | None = None, *, timeout: float = 30
) -> dict[str, list[str]]:
    """Return the remote branches and tags (``{"heads": [...], "tags": [...]}``)."""
    clean = validate_url(url)
    env, directory = _environment(token)
    try:
        output = _run(
            ["git", "ls-remote", "--heads", "--tags", "--", clean],
            env,
            timeout=timeout,
            token=token,
        )
    finally:
        _cleanup(directory)
    heads: set[str] = set()
    tags: set[str] = set()
    for line in output.splitlines():
        if "\t" not in line:
            continue
        _, ref = line.split("\t", 1)
        if ref.startswith("refs/heads/"):
            heads.add(ref[len("refs/heads/"):])
        elif ref.startswith("refs/tags/"):
            tags.add(ref[len("refs/tags/"):].removesuffix("^{}"))
    return {"heads": sorted(heads), "tags": sorted(tags)}


def clone(
    url: str,
    destination: str | Path,
    branch: str | None = None,
    token: str | None = None,
    *,
    timeout: float = 900,
) -> dict[str, Any]:
    """Clone ``url`` into ``destination`` and return its resolved metadata.

    The destination must not exist or be empty. The returned ``url`` is the
    clean URL (never contains credentials), and ``commit``/``branch`` identify
    exactly what was audited.
    """
    clean = validate_url(url)
    target = Path(destination).expanduser()
    if target.exists() and any(target.iterdir()):
        raise VcsError(f"Destination folder is not empty: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)

    env, directory = _environment(token)
    args = ["git", "clone", "--quiet"]
    if branch:
        args += ["--branch", branch.strip(), "--single-branch"]
    args += ["--", clean, str(target)]
    try:
        _run(args, env, timeout=timeout, token=token)
        commit = _run(
            ["git", "-C", str(target), "rev-parse", "HEAD"],
            env,
            timeout=30,
            token=token,
        ).strip()
        current = _run(
            ["git", "-C", str(target), "rev-parse", "--abbrev-ref", "HEAD"],
            env,
            timeout=30,
            token=token,
        ).strip()
        # Never keep credentials embedded in the clone's origin remote.
        _run(
            ["git", "-C", str(target), "remote", "set-url", "origin", clean],
            env,
            timeout=30,
            token=token,
        )
    finally:
        _cleanup(directory)
    return {
        "path": str(target),
        "url": clean,
        "branch": current,
        "commit": commit,
        "cloned_at": _now(),
    }


def _now() -> str:
    from datetime import UTC, datetime

    return datetime.now(UTC).replace(microsecond=0).isoformat()
