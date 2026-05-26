"""FuzzLogger — JSONL write, topic classification, paho throttle.

Tests stay clear of the protobuf-decoding paths (decode_payload requires
sparkplug_b_pb2) and only exercise the JSONL writer + topic helpers + the
paho-throttle wiring that v0.2 added."""

from __future__ import annotations

import json
import logging


def _close_log_file(fl):
    """Sparkplug FuzzLogger doesn't expose a public close on the JSONL file in
    every version; reach in by attribute name."""
    try:
        fl._file.close()
    except Exception:
        pass


def test_writes_one_record_per_line(fuzzer_module, tmp_path):
    log_path = tmp_path / "log.jsonl"
    fl = fuzzer_module.FuzzLogger(str(log_path), verbosity=0)
    try:
        fl._write_json({"event": "TX", "n": 1})
        fl._write_json({"event": "RX", "n": 2, "topic": "spBv1.0/G/NBIRTH/N"})
        fl._write_json({"event": "TX", "n": 3, "metric": "temp"})
    finally:
        _close_log_file(fl)

    lines = log_path.read_text().splitlines()
    assert len(lines) == 3
    rec1 = json.loads(lines[0])
    rec3 = json.loads(lines[2])
    assert rec1["event"] == "TX" and rec1["n"] == 1
    assert rec3["metric"] == "temp"


def test_state_topic_detection_legacy_prefix(fuzzer_module, tmp_path):
    fl = fuzzer_module.FuzzLogger(str(tmp_path / "x.jsonl"), verbosity=0)
    try:
        assert fl._is_state_topic("STATE/host01")
        assert fl._is_state_topic("STATE/host with spaces")
    finally:
        _close_log_file(fl)


def test_state_topic_detection_v3_prefix(fuzzer_module, tmp_path):
    fl = fuzzer_module.FuzzLogger(str(tmp_path / "x.jsonl"), verbosity=0)
    try:
        assert fl._is_state_topic("spBv1.0/STATE/host01")
    finally:
        _close_log_file(fl)


def test_state_topic_negative(fuzzer_module, tmp_path):
    fl = fuzzer_module.FuzzLogger(str(tmp_path / "x.jsonl"), verbosity=0)
    try:
        assert not fl._is_state_topic("spBv1.0/G/NBIRTH/N")
        assert not fl._is_state_topic("spBv1.0/G/DDATA/N/D")
    finally:
        _close_log_file(fl)


def test_paho_throttled_to_warning_by_default(fuzzer_module, tmp_path):
    """v0.2: paho.mqtt logger pinned at WARNING when verbosity=0 so per-packet
    transport debug doesn't drown out fuzz signal."""
    fl = fuzzer_module.FuzzLogger(str(tmp_path / "x.jsonl"), verbosity=0)
    try:
        assert logging.getLogger("paho.mqtt").level == logging.WARNING
    finally:
        _close_log_file(fl)


def test_paho_at_info_under_dash_v(fuzzer_module, tmp_path):
    fl = fuzzer_module.FuzzLogger(str(tmp_path / "x.jsonl"), verbosity=1)
    try:
        assert logging.getLogger("paho.mqtt").level == logging.INFO
    finally:
        _close_log_file(fl)


def test_paho_at_debug_under_dash_vv(fuzzer_module, tmp_path):
    fl = fuzzer_module.FuzzLogger(str(tmp_path / "x.jsonl"), verbosity=2)
    try:
        assert logging.getLogger("paho.mqtt").level == logging.DEBUG
    finally:
        _close_log_file(fl)


def test_handler_not_duplicated_on_reinit(fuzzer_module, tmp_path):
    """Re-instantiating FuzzLogger must not stack new console StreamHandlers
    onto the global sparkplug_fuzzer logger. Previously every instance added
    one, so running the fuzzer twice in-process emitted duplicated output."""
    logger = logging.getLogger("sparkplug_fuzzer")
    # Snapshot count before, instantiate three times, snapshot after.
    pre = sum(1 for h in logger.handlers
              if isinstance(h, logging.StreamHandler))
    fls = [
        fuzzer_module.FuzzLogger(str(tmp_path / f"a{i}.jsonl"), verbosity=0)
        for i in range(3)
    ]
    try:
        post = sum(1 for h in logger.handlers
                   if isinstance(h, logging.StreamHandler))
        # Either there was already one (from earlier tests in the session) or
        # this batch added at most one — never three new.
        assert post - pre <= 1, (
            f"FuzzLogger leaked stdout StreamHandlers: pre={pre} post={post}"
        )
    finally:
        for fl in fls:
            _close_log_file(fl)


def test_console_formatter_emits_z_suffix(fuzzer_module, tmp_path):
    """Spot-check that the console handler's formatter is configured to UTC
    with explicit Z. We render a record via the formatter directly rather
    than capturing stdout."""
    fl = fuzzer_module.FuzzLogger(str(tmp_path / "x.jsonl"), verbosity=0)
    try:
        # The console handler is the only one attached to the sparkplug_fuzzer logger
        handlers = logging.getLogger("sparkplug_fuzzer").handlers
        assert handlers, "FuzzLogger should attach a console handler"
        # Build a synthetic record and run it through the formatter.
        record = logging.LogRecord(
            name="sparkplug_fuzzer", level=logging.INFO, pathname="x", lineno=0,
            msg="hello", args=(), exc_info=None,
        )
        formatted = handlers[0].format(record)
        # The format ends with %(asctime)sZ %(levelname)s %(message)s — confirm
        # the literal Z is in there ahead of the level.
        assert "Z INFO " in formatted, f"formatter missing Z suffix: {formatted!r}"
    finally:
        _close_log_file(fl)
