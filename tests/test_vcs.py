"""Tests for the shell-free Git helpers behind "Get from VCS"."""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from mobiqube import vcs


def test_validate_url_accepts_common_forms():
    assert vcs.validate_url("https://github.com/org/app.git") == (
        "https://github.com/org/app.git"
    )
    assert vcs.validate_url("ssh://git@example.org/org/app.git") == (
        "ssh://git@example.org/org/app.git"
    )
    assert vcs.validate_url("git@github.com:org/app.git") == "git@github.com:org/app.git"
    assert vcs.validate_url("file:///tmp/repo") == "file:///tmp/repo"


@pytest.mark.parametrize(
    "url",
    ["", "   ", "-x", "ftp://host/repo", "github.com/org/app", "javascript:alert(1)"],
)
def test_validate_url_rejects_unsafe_values(url):
    with pytest.raises(vcs.VcsError):
        vcs.validate_url(url)


@pytest.mark.skipif(not vcs.git_available(), reason="git is not installed")
def test_clone_and_list_refs_from_a_local_repository(tmp_path):
    origin = tmp_path / "origin"
    origin.mkdir()

    def git(*args: str) -> None:
        subprocess.run(
            [
                "git",
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.org",
                *args,
            ],
            cwd=origin,
            check=True,
            capture_output=True,
            text=True,
        )

    git("init")
    git("checkout", "-b", "main")
    (origin / "README.md").write_text("hello", encoding="utf-8")
    git("add", ".")
    git("commit", "-m", "init")
    git("tag", "v1.0")

    uri = origin.as_uri()
    refs = vcs.list_refs(uri)
    assert "main" in refs["heads"]
    assert "v1.0" in refs["tags"]

    destination = tmp_path / "clone"
    info = vcs.clone(uri, destination)
    assert Path(info["path"]) == destination
    assert info["branch"] == "main"
    assert len(info["commit"]) == 40
    assert (destination / "README.md").read_text(encoding="utf-8") == "hello"
    assert info["url"] == uri
    assert "token" not in info


def test_clone_refuses_a_non_empty_destination(tmp_path):
    destination = tmp_path / "dest"
    destination.mkdir()
    (destination / "keep.txt").write_text("keep", encoding="utf-8")
    with pytest.raises(vcs.VcsError):
        vcs.clone("https://example.org/org/app.git", destination)
    assert (destination / "keep.txt").is_file()


def test_token_is_scrubbed_from_git_errors(monkeypatch, tmp_path):
    token = "s3cr3t-token-value"

    class Completed:
        returncode = 1
        stdout = ""
        stderr = f"fatal: authentication failed for https://x:{token}@example.org"

    monkeypatch.setattr(vcs.subprocess, "run", lambda *args, **kwargs: Completed())
    with pytest.raises(vcs.VcsError) as caught:
        vcs.clone("https://example.org/org/app.git", tmp_path / "dest", token=token)
    message = str(caught.value)
    assert token not in message
    assert "***" in message
