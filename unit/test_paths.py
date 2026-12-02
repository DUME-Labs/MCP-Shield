"""Where MCP-Shield keeps its files."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from mcp_shield import paths


def test_home_override_puts_everything_under_one_folder(tmp_path, monkeypatch):
    monkeypatch.setenv("MCP_SHIELD_HOME", str(tmp_path / "h"))
    home = (tmp_path / "h").resolve()
    assert paths.data_dir() == home / "data"
    assert paths.cache_dir() == home / "cache"
    assert paths.runtime_dir() == home / "run"
    assert paths.config_path() == home / "config" / "mcp-shield.toml"


def test_windows_default_is_outside_appdata(tmp_path, monkeypatch):
    """A4: a Store (MSIX) host such as Claude Desktop sees a redirected AppData, so a shared
    engine needs a folder every host sees the same way — the user profile, not AppData."""
    monkeypatch.delenv("MCP_SHIELD_HOME", raising=False)
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    base = tmp_path / ".mcp-shield"
    assert paths.data_dir() == base / "data"
    assert paths.cache_dir() == base / "cache"
    assert paths.runtime_dir() == base / "run"
    assert paths.config_path() == base / "config" / "mcp-shield.toml"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX default")
def test_posix_default_uses_platform_dirs(monkeypatch):
    monkeypatch.delenv("MCP_SHIELD_HOME", raising=False)
    assert ".mcp-shield" not in str(paths.data_dir())
