"""_resolve_output_paths — per-run layout v0.2."""

from __future__ import annotations

import argparse
import os


def _ns(**kw):
    """Tiny helper: argparse.Namespace with sane defaults for fields the
    helper reads (output_dir, log_file, host)."""
    base = dict(output_dir=None, log_file="sparkplug_fuzz.jsonl", host="localhost")
    base.update(kw)
    return argparse.Namespace(**base)


def test_default_output_dir_uses_timestamp_and_host(fuzzer_module, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    args = _ns(host="broker.local")
    out, log = fuzzer_module._resolve_output_paths(args)
    assert os.path.isdir(out)
    assert "sparkplug-runs" in out
    assert "broker.local" in os.path.basename(out)
    # Default log file lives inside the output dir
    assert log == os.path.join(out, "sparkplug_fuzz.jsonl")
    # args mutated in place
    assert args.output_dir == out
    assert args.log_file == log


def test_explicit_output_dir_is_honored_and_created(fuzzer_module, tmp_path):
    target = tmp_path / "run_acme"
    assert not target.exists()
    args = _ns(output_dir=str(target), log_file="custom.jsonl", host="h")
    out, log = fuzzer_module._resolve_output_paths(args)
    assert os.path.isdir(out)
    assert os.path.samefile(out, target)
    assert log == os.path.join(out, "custom.jsonl")


def test_absolute_log_path_overrides_output_dir(fuzzer_module, tmp_path):
    abs_log = str(tmp_path / "absolute.jsonl")
    target = tmp_path / "run_dir"
    args = _ns(output_dir=str(target), log_file=abs_log, host="h")
    out, log = fuzzer_module._resolve_output_paths(args)
    assert log == abs_log
    assert os.path.isdir(out)  # output_dir still created for any other artifacts


def test_host_sanitization_for_ipv6(fuzzer_module, tmp_path, monkeypatch):
    """IPv6 colons + IPv4 dots / weird chars all squashed to underscores so
    the timestamp dir is filesystem-safe."""
    monkeypatch.chdir(tmp_path)
    args = _ns(host="2001:db8::1")
    out, _ = fuzzer_module._resolve_output_paths(args)
    bn = os.path.basename(out)
    assert ":" not in bn
    # Dots are explicitly preserved (alphanumeric_._- range)
    args2 = _ns(host="192.168.1.1")
    out2, _ = fuzzer_module._resolve_output_paths(args2)
    assert "192.168.1.1" in os.path.basename(out2)


def test_host_sanitization_for_path_chars(fuzzer_module, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    args = _ns(host="weird/host with spaces")
    out, _ = fuzzer_module._resolve_output_paths(args)
    bn = os.path.basename(out)
    assert "/" not in bn
    assert " " not in bn
    # Replacement char is _
    assert "_" in bn


def test_user_expansion_in_explicit_output_dir(fuzzer_module, tmp_path, monkeypatch):
    """args.output_dir = ~/myrun should expand against $HOME."""
    monkeypatch.setenv("HOME", str(tmp_path))
    args = _ns(output_dir="~/myrun", host="h")
    out, _ = fuzzer_module._resolve_output_paths(args)
    assert out == str(tmp_path / "myrun")
    assert os.path.isdir(out)


def test_default_timestamp_resolves_to_seconds(fuzzer_module, tmp_path, monkeypatch):
    """Two same-minute runs against the same host previously collided in cwd
    and the second run silently overwrote the first's JSONL log. Default
    timestamp now carries seconds so back-to-back runs land in distinct dirs.
    """
    monkeypatch.chdir(tmp_path)
    args = _ns(host="broker.local")
    out, _ = fuzzer_module._resolve_output_paths(args)
    bn = os.path.basename(out)
    # Grab the timestamp portion before "_<host>" and confirm it carries
    # six digits of HHMMSS — the YYYY-MM-DD_HHMMSS shape.
    ts_part = bn.split("_broker.local")[0]
    # ts_part looks like "2026-05-05_153045"
    suffix = ts_part.rsplit("_", 1)[-1]
    assert len(suffix) == 6 and suffix.isdigit(), (
        f"expected HHMMSS suffix, got {ts_part!r}"
    )
