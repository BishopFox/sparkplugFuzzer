"""_resolve_tahu_path — --setup --tahu-path argument validation.

Tests cover the two accepted layouts (repo root or python/core directly)
plus the ValueError raised on a bogus path. Run-setup itself is not
exercised here — it shells out to pip / git and belongs in a future
integration-test layer with subprocess mocking."""

from __future__ import annotations

import os

import pytest


def _make_tahu_repo_root(tmp_path):
    """Build a minimal eclipse/tahu repo-root layout under tmp_path."""
    core = tmp_path / "python" / "core"
    core.mkdir(parents=True)
    (core / "sparkplug_b.py").write_text("# stub\n")
    (core / "array_packer.py").write_text("# stub\n")
    return tmp_path


def _make_python_core_dir(tmp_path):
    """Build only the python/core directory (no parent layout)."""
    core = tmp_path / "core"
    core.mkdir()
    (core / "sparkplug_b.py").write_text("# stub\n")
    return core


def test_repo_root_layout_returns_root(fuzzer_module, tmp_path):
    repo = _make_tahu_repo_root(tmp_path)
    result = fuzzer_module._resolve_tahu_path(str(repo))
    assert result == os.path.abspath(str(repo))


def test_python_core_layout_walks_up_two_levels(fuzzer_module, tmp_path):
    """User passes the `python/core` dir directly; helper synthesizes the
    repo-root layout that the rest of run_setup expects."""
    core = _make_python_core_dir(tmp_path)
    result = fuzzer_module._resolve_tahu_path(str(core))
    # core is tmp_path/core, two up is the parent of tmp_path
    assert result == os.path.abspath(str(tmp_path.parent))


def test_bogus_path_raises_value_error(fuzzer_module, tmp_path):
    bogus = tmp_path / "not_tahu"
    bogus.mkdir()
    (bogus / "README.md").write_text("not the right repo")
    with pytest.raises(ValueError, match="does not contain"):
        fuzzer_module._resolve_tahu_path(str(bogus))


def test_user_expansion(fuzzer_module, tmp_path, monkeypatch):
    """~ in the supplied path expands against $HOME."""
    monkeypatch.setenv("HOME", str(tmp_path))
    _make_tahu_repo_root(tmp_path / "tahu")
    result = fuzzer_module._resolve_tahu_path("~/tahu")
    assert result == str(tmp_path / "tahu")
