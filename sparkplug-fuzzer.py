#!/usr/bin/env python3

# **************************************************************************
# *                                                                        *
# *   Sparkplug B MQTT Security Fuzzer                                     *
# *                                                                        *
# *   By David Colon and Shad Malloy                                       *
# *   Version: 0.2                                                         *
# *   Date:    2026-05-05                                                  *
# *                                                                        *
# *   Comprehensive protocol fuzzer for assessing Sparkplug B              *
# *   implementations. Systematically tests all 19 data types,             *
# *   all 9 message types, and 87+ protocol field paths across             *
# *   12 fuzz categories.                                                  *
# *                                                                        *
# *   Usage:                                                               *
# *     python3 sparkplug-fuzzer.py --setup                                *
# *     python3 sparkplug-fuzzer.py -H <broker_host> -p 1883 -v           *
# *                                                                        *
# **************************************************************************

import sys
import os
import re
import time
import random
import string
import struct
import json
import logging
import argparse
import datetime
import collections
import getpass
import hashlib
import math
import threading
import subprocess
import shutil


def _now_iso():
    """UTC ISO-8601 timestamp with trailing Z (datetime.utcnow is deprecated)."""
    return datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%S.%f") + "Z"


# Per-generator skip logger. Many fuzz cases intentionally raise during
# protobuf construction (wrong-type oneof, oversize field, etc.) — those
# must not abort the run but should be discoverable at -vv (DEBUG) level.
_gen_log = logging.getLogger("sparkplug_fuzzer.gen")


def _gen_skip(exc):
    """Record a fuzz-generator skip at DEBUG level."""
    _gen_log.debug("fuzz generator skip: %s: %s", type(exc).__name__, exc)


# ---------------------------------------------------------------------------
# Auto-setup: install pip deps, clone tahu, compile protobuf
# ---------------------------------------------------------------------------

TAHU_REPO = "https://github.com/eclipse/tahu.git"
# Pinned tag for `--setup` clones — supply-chain hardening. Bump to a current
# eclipse/tahu release when refreshing this tool. Air-gapped users supplying
# their own clone via --tahu-path are not subject to this pin.
TAHU_REF = "v1.0.19"

def _check_dependencies():
    """Return list of missing dependencies needed to run the fuzzer."""
    script_dir = os.path.dirname(os.path.abspath(__file__))
    missing = []
    try:
        import paho.mqtt.client  # noqa: F401
    except ImportError:
        missing.append("paho-mqtt")
    try:
        import google.protobuf  # noqa: F401
    except ImportError:
        missing.append("protobuf")
    if not os.path.isfile(os.path.join(script_dir, "sparkplug_b.py")):
        missing.append("sparkplug_b.py")
    if not os.path.isfile(os.path.join(script_dir, "array_packer.py")):
        missing.append("array_packer.py")
    if not os.path.isfile(os.path.join(script_dir, "sparkplug_b_pb2.py")):
        missing.append("sparkplug_b_pb2.py")
    return missing


def _resolve_tahu_path(tahu_path):
    """Validate a user-supplied --tahu-path and return the repo-root directory.

    Accepts either the eclipse/tahu repo root (with `python/core/` inside) or
    the `python/core` directory itself. Raises ValueError with a user-friendly
    message if neither layout matches.
    """
    resolved = os.path.abspath(os.path.expanduser(tahu_path))
    if os.path.isfile(os.path.join(resolved, "python", "core", "sparkplug_b.py")):
        return resolved
    if os.path.isfile(os.path.join(resolved, "sparkplug_b.py")):
        # Caller pointed at python/core directly — synthesize the repo-root
        # layout that the rest of run_setup() expects.
        return os.path.dirname(os.path.dirname(resolved))
    raise ValueError(
        f"--tahu-path '{tahu_path}' does not contain python/core/sparkplug_b.py"
    )


def run_setup(tahu_path=None):
    """Install pip packages, source Eclipse Tahu (clone OR use --tahu-path),
    copy helpers, compile proto.

    Args:
        tahu_path: Path to a local clone of eclipse/tahu (or its python/core
            subdir). When provided, skips git clone — needed for air-gapped
            environments. When None, falls back to the original
            `git clone --depth 1` behavior.
    """
    script_dir = os.path.dirname(os.path.abspath(__file__))
    os.chdir(script_dir)

    # 1. Install pip dependencies
    print("[setup] Installing pip dependencies...")
    req_file = os.path.join(script_dir, "requirements.txt")
    if os.path.isfile(req_file):
        subprocess.check_call([sys.executable, "-m", "pip", "install", "-r", req_file])
    else:
        subprocess.check_call([sys.executable, "-m", "pip", "install", "paho-mqtt", "protobuf>=5.28.2"])

    # 2. Source Eclipse Tahu (if helper files missing)
    sparkplug_helper = os.path.join(script_dir, "sparkplug_b.py")
    array_packer = os.path.join(script_dir, "array_packer.py")
    tahu_dir = os.path.join(script_dir, "tahu")
    used_local_tahu = False

    # Validate --tahu-path up-front so a bogus path errors out cleanly even
    # when the helpers already exist (in which case the path is acknowledged
    # but no copy is performed).
    if tahu_path:
        try:
            tahu_dir = _resolve_tahu_path(tahu_path)
        except ValueError as e:
            print(f"[setup] ERROR: {e}")
            sys.exit(1)
        used_local_tahu = True

    if not os.path.isfile(sparkplug_helper) or not os.path.isfile(array_packer):
        if tahu_path:
            print(f"[setup] Using local Tahu clone at {tahu_dir}")
        elif not os.path.isdir(tahu_dir):
            print("[setup] Cloning Eclipse Tahu repository...")
            subprocess.check_call(
                ["git", "clone", "--depth", "1", "--branch", TAHU_REF, TAHU_REPO, tahu_dir]
            )

        tahu_core = os.path.join(tahu_dir, "python", "core")
        src_sparkplug = os.path.join(tahu_core, "sparkplug_b.py")
        src_packer = os.path.join(tahu_core, "array_packer.py")

        if os.path.isfile(src_sparkplug):
            shutil.copy2(src_sparkplug, sparkplug_helper)
            print("[setup] Copied sparkplug_b.py")
        else:
            print("[setup] ERROR: sparkplug_b.py not found in tahu repo")
            sys.exit(1)

        if os.path.isfile(src_packer):
            shutil.copy2(src_packer, array_packer)
            print("[setup] Copied array_packer.py")
        else:
            print("[setup] ERROR: array_packer.py not found in tahu repo")
            sys.exit(1)

    # 3. Compile protobuf (if sparkplug_b_pb2.py missing)
    pb2_file = os.path.join(script_dir, "sparkplug_b_pb2.py")
    if not os.path.isfile(pb2_file):
        # Find the .proto file — check tahu repo first, then script dir
        proto_candidates = [
            os.path.join(script_dir, "sparkplug_b.proto"),
            os.path.join(tahu_dir, "sparkplug_b", "sparkplug_b.proto"),
        ]
        proto_file = None
        for p in proto_candidates:
            if os.path.isfile(p):
                proto_file = p
                break

        if proto_file is None:
            print("[setup] ERROR: sparkplug_b.proto not found")
            print("  Download from: https://github.com/eclipse/tahu/tree/master/sparkplug_b")
            sys.exit(1)

        # Copy proto to script dir if it's elsewhere
        local_proto = os.path.join(script_dir, "sparkplug_b.proto")
        if proto_file != local_proto:
            shutil.copy2(proto_file, local_proto)

        protoc = shutil.which("protoc")
        if protoc:
            print("[setup] Compiling sparkplug_b.proto with protoc...")
            subprocess.check_call(["protoc", "--python_out=.", "sparkplug_b.proto"],
                                  cwd=script_dir)
        else:
            # Fall back to grpcio-tools if protoc not installed
            print("[setup] protoc not found, using grpcio-tools...")
            subprocess.check_call([sys.executable, "-m", "pip", "install", "grpcio-tools"])
            from grpc_tools import protoc as grpc_protoc
            result = grpc_protoc.main([
                "grpc_tools.protoc",
                "--python_out=.",
                "-I.", "sparkplug_b.proto",
            ])
            if result != 0:
                print("[setup] ERROR: protobuf compilation failed")
                sys.exit(1)

    # 4. Clean up tahu clone (only if we cloned it ourselves; never delete a
    # user-supplied --tahu-path source).
    if os.path.isdir(tahu_dir) and not used_local_tahu:
        print("[setup] Cleaning up tahu clone...")
        shutil.rmtree(tahu_dir)
    elif used_local_tahu:
        print(f"[setup] Leaving local Tahu source untouched: {tahu_dir}")

    print("[setup] Done. All dependencies ready.")
    remaining = _check_dependencies()
    if remaining:
        print("[setup] WARNING: still missing: {}".format(", ".join(remaining)))
        sys.exit(1)


# ---------------------------------------------------------------------------
# Third-party imports (deferred so --setup can run first)
# ---------------------------------------------------------------------------

def _import_dependencies():
    """Import third-party modules into global scope."""
    global mqtt, sparkplug, sparkplug_b_pb2
    global addMetric, addNullMetric, initDatasetMetric, initTemplateMetric
    global MetricDataType, DataSetDataType, ParameterDataType

    import paho.mqtt.client as _mqtt
    import sparkplug_b as _sparkplug
    import sparkplug_b_pb2 as _sparkplug_b_pb2

    mqtt = _mqtt
    sparkplug = _sparkplug
    sparkplug_b_pb2 = _sparkplug_b_pb2

    from sparkplug_b import (
        addMetric as _addMetric,
        addNullMetric as _addNullMetric,
        initDatasetMetric as _initDatasetMetric,
        initTemplateMetric as _initTemplateMetric,
        MetricDataType as _MetricDataType,
        DataSetDataType as _DataSetDataType,
        ParameterDataType as _ParameterDataType,
    )
    addMetric = _addMetric
    addNullMetric = _addNullMetric
    initDatasetMetric = _initDatasetMetric
    initTemplateMetric = _initTemplateMetric
    MetricDataType = _MetricDataType
    DataSetDataType = _DataSetDataType
    ParameterDataType = _ParameterDataType

# ---------------------------------------------------------------------------
# Constants and data type definitions
# ---------------------------------------------------------------------------

SPARKPLUG_NS = "spBv1.0"

# All Sparkplug B metric data types with their protobuf value field and boundary values.
# Key: integer type code, Value: (name, proto_field, [boundary_values])
ALL_METRIC_TYPES = {
    1:  ("Int8",    "int_value",     [0, 1, -1, -128, 127, 128, -129, 255]),
    2:  ("Int16",   "int_value",     [0, -1, -32768, 32767, 32768, -32769, 65535]),
    3:  ("Int32",   "int_value",     [0, -1, -2147483648, 2147483647, 2147483648, -2147483649]),
    4:  ("Int64",   "long_value",    [0, -1, -2**63, 2**63 - 1, 2**63, -(2**63) - 1]),
    5:  ("UInt8",   "int_value",     [0, 1, 127, 128, 255, 256, -1]),
    6:  ("UInt16",  "int_value",     [0, 255, 256, 32767, 32768, 65535, 65536, -1]),
    7:  ("UInt32",  "int_value",     [0, 65535, 65536, 2147483647, 2147483648, 4294967295, -1]),
    8:  ("UInt64",  "long_value",    [0, 2**32, 2**32 - 1, 2**63 - 1, 2**63, 2**64 - 1, -1]),
    9:  ("Float",   "float_value",   [0.0, -0.0, 1.0, -1.0, 3.4028235e+38, 1.17549435e-38,
                                       float("inf"), float("-inf"), float("nan")]),
    10: ("Double",  "double_value",  [0.0, -0.0, 1.0, -1.0, 1.7976931348623157e+308,
                                       5e-324, float("inf"), float("-inf"), float("nan")]),
    11: ("Boolean", "boolean_value", [True, False]),
    12: ("String",  "string_value",  ["", "A", "A" * 1024, "A" * 65536]),
    13: ("DateTime","long_value",    [0, 1, int(time.time() * 1000), 2**63 - 1, 2**64 - 1]),
    14: ("Text",    "string_value",  ["", "short", "A" * 65536]),
    15: ("UUID",    "string_value",  ["", "00000000-0000-0000-0000-000000000000",
                                       "not-a-uuid", "A" * 1024]),
    16: ("DataSet", "dataset_value", []),  # handled by dataset generator
    17: ("Bytes",   "bytes_value",   [b"", b"\x00", b"\xff" * 1024, os.urandom(256)]),
    18: ("File",    "bytes_value",   [b"", b"\x00" * 1024, b"MZ" + b"\x00" * 100]),
    19: ("Template","template_value",[]),  # handled by template-specific cases
}

# Sparkplug B message types and their topic patterns
# True = requires device_id in topic, False = node-level only
MESSAGE_TYPES = {
    "NBIRTH": False, "NDEATH": False, "NDATA": False, "NCMD": False,
    "DBIRTH": True,  "DDEATH": True,  "DDATA": True,  "DCMD": True,
}

FUZZ_CATEGORIES = [
    "boundary", "string", "type_mismatch", "sequence", "timestamp",
    "alias", "orphan", "ordering", "recursive", "dataset",
    "malformed", "topic",
]

# Caps for user-supplied string-payload corpora loaded via --extra-string-payloads.
# These guard against accidental DoS (a 50 MB file would expand the `string`
# category from ~200 to millions of cases, blowing the run-time budget).
MAX_EXTRA_PAYLOADS_FILE_SIZE = 10 * 1024 * 1024  # 10 MB
MAX_EXTRA_PAYLOADS_COUNT = 10_000


def _load_extra_string_payloads(path):
    """Read additional STRING_FUZZ_VALUES entries from a user-supplied file.

    File format: one payload per line, UTF-8 encoded. Blank lines are dropped;
    other lines are kept verbatim (no whitespace stripping — leading/trailing
    space can be intentional in fuzz strings).

    Returns the list of payloads. Raises ValueError on too-large files or
    too-many-payloads (see MAX_EXTRA_PAYLOADS_*). Raises FileNotFoundError
    if the path does not exist. Raises UnicodeDecodeError if the file is not
    valid UTF-8 — the user is expected to supply a clean corpus.

    Designed for testing second-order injection downstream of the broker:
    Shellshock function-definition prefixes, Log4j JNDI lookups, custom
    SSTI sequences, regex-bypass strings, etc. — extends rather than
    replaces the built-in STRING_FUZZ_VALUES so the standard coverage
    stays intact.
    """
    resolved = os.path.abspath(os.path.expanduser(str(path)))
    size = os.path.getsize(resolved)
    if size > MAX_EXTRA_PAYLOADS_FILE_SIZE:
        raise ValueError(
            f"--extra-string-payloads file is {size} bytes; "
            f"limit is {MAX_EXTRA_PAYLOADS_FILE_SIZE}. Split the corpus or "
            f"raise MAX_EXTRA_PAYLOADS_FILE_SIZE if you really need this many."
        )
    with open(resolved, "r", encoding="utf-8") as fh:
        payloads = [line.rstrip("\n").rstrip("\r") for line in fh]
    payloads = [p for p in payloads if p]
    if len(payloads) > MAX_EXTRA_PAYLOADS_COUNT:
        raise ValueError(
            f"--extra-string-payloads file has {len(payloads)} non-empty lines; "
            f"limit is {MAX_EXTRA_PAYLOADS_COUNT}."
        )
    return payloads

# Payloads sent over MQTT as Sparkplug B field values to exercise the parser /
# downstream consumer on the broker side. The fuzzer never executes these
# strings locally — they only travel as serialized protobuf bytes in PUBLISH
# packets. The shell metacharacters, format strings, prototype-pollution JSON,
# etc. are intentional inputs that test whether the target system mishandles
# them after deserialization (e.g., a historian that pipes metric names into
# shell, a UI that renders values without escaping).
STRING_FUZZ_VALUES = [
    "",
    "A" * 256,
    "A" * 16384,
    "A" * 65536,
    "\x00",
    "\x00" * 100,
    "hello\x00world",
    "%s%s%s%s%s%s%s%s%s%s",
    "%n%n%n%n",
    "%x" * 50,
    "${7*7}",
    "{{7*7}}",
    "#{7*7}",
    "../../../etc/passwd",
    "..\\..\\..\\windows\\system32\\config\\sam",
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "'; DROP TABLE metrics; --",
    "\" OR 1=1 --",
    "UNION SELECT * FROM information_schema.tables--",
    "\r\nX-Injected: header",
    "\\", "'", "\"",
    "\t\n\r",
    "\x1b[31mRED\x1b[0m",
    "\ud800",  # lone surrogate
    "A\xc0\xc0B",  # invalid UTF-8 sequence
    "\xef\xbb\xbfBOM_PREFIX",
    "() { :; }; /bin/bash -c 'echo vulnerable'",  # shellshock
    "`touch /tmp/pwned`",
    "$(touch /tmp/pwned)",
    "|ls",
    ";ls",
    "&& ls",
    "{{constructor.constructor('return this')()}}", # prototype pollution
    "{\"__proto__\":{\"admin\":true}}",
]


def _build_topic(group, msg_type, node, device=None):
    """Build a Sparkplug B topic string."""
    topic = "{}/{}/{}/{}".format(SPARKPLUG_NS, group, msg_type, node)
    if device is not None:
        topic += "/{}".format(device)
    return topic


# Seconds to keep listening after issuing rebirth NCMDs, to capture the
# resulting NBIRTH/DBIRTH republishes (edge nodes typically rebirth in <1s).
REBIRTH_SETTLE_SECONDS = 3


# ---------------------------------------------------------------------------
# FuzzLogger — dual-output structured logging
# ---------------------------------------------------------------------------

PAYLOAD_HEX_INLINE_MAX = 65536  # bytes; longer payloads are elided to a sha256 ref


def _hex_or_ref(payload_bytes):
    """Hex-encode small payloads inline; for large ones return a sha256 ref.

    Keeps the JSONL log bounded when fuzz cases include >>64 KiB blobs.
    """
    if not payload_bytes:
        return ""
    raw = bytes(payload_bytes)
    if len(raw) <= PAYLOAD_HEX_INLINE_MAX:
        return raw.hex()
    return "sha256:{}+len={}".format(hashlib.sha256(raw).hexdigest(), len(raw))


class FuzzLogger:
    """Logs every TX/RX message as JSON-lines to file and human-readable to console.

    Console formatter uses UTC ISO-8601 timestamps with an explicit Z suffix so
    cross-correlation with broker logs is timezone-arithmetic-free. JSONL
    output records its own UTC timestamps via record timestamps
    (str(default) on datetime objects in publishers).

    paho.mqtt's logger is throttled to WARNING by default so per-packet client
    telemetry doesn't drown out fuzz signal. INFO under -v, DEBUG under -vv."""

    def __init__(self, log_file_path, verbosity=0):
        self.log_file_path = log_file_path
        self.verbosity = verbosity
        self._file = open(log_file_path, "w")
        self._tx_count = 0
        self._rx_count = 0
        self._publish_errors = 0
        self._counts_by_category = collections.Counter()

        self._console = logging.getLogger("sparkplug_fuzzer")
        self._console.setLevel(logging.DEBUG)
        # Guard against handler duplication: re-instantiating FuzzLogger
        # (resume, repeated runs, tests) used to attach a fresh
        # StreamHandler each time and emit duplicated console output.
        existing = next(
            (h for h in self._console.handlers
             if isinstance(h, logging.StreamHandler)
             and getattr(h, "stream", None) is sys.stdout),
            None,
        )
        if existing is None:
            handler = logging.StreamHandler(sys.stdout)
            # UTC timestamps with explicit Z suffix.
            formatter = logging.Formatter(
                "%(asctime)sZ %(levelname)s %(message)s",
                datefmt="%Y-%m-%dT%H:%M:%S",
            )
            formatter.converter = time.gmtime
            handler.setFormatter(formatter)
            self._console.addHandler(handler)
        else:
            handler = existing
        if verbosity >= 2:
            handler.setLevel(logging.DEBUG)
        elif verbosity >= 1:
            handler.setLevel(logging.INFO)
        else:
            handler.setLevel(logging.WARNING)

        # Throttle paho.mqtt's logger to keep transport telemetry from drowning
        # out fuzz signal. Visible only when the user explicitly asks (-v/-vv).
        if verbosity >= 2:
            logging.getLogger("paho.mqtt").setLevel(logging.DEBUG)
        elif verbosity >= 1:
            logging.getLogger("paho.mqtt").setLevel(logging.INFO)
        else:
            logging.getLogger("paho.mqtt").setLevel(logging.WARNING)

    def _write_json(self, record):
        self._file.write(json.dumps(record, default=str) + "\n")
        self._file.flush()

    def _is_state_topic(self, topic):
        """Check if topic is a STATE message.

        Matches both legacy `STATE/<host_id>` and Sparkplug 3.0
        `spBv1.0/STATE/<host_id>` layouts.
        """
        if topic.startswith("STATE/"):
            return True
        if topic.startswith(SPARKPLUG_NS + "/STATE/"):
            return True
        return False

    def decode_payload(self, topic, payload_bytes):
        """Attempt to decode a Sparkplug payload into a readable dict."""
        if self._is_state_topic(topic):
            try:
                return json.loads(payload_bytes)
            except Exception as e:
                return {"_decode_error": str(e)}
        try:
            p = sparkplug_b_pb2.Payload()
            p.ParseFromString(bytes(payload_bytes))
            result = {}
            if p.HasField("timestamp"):
                result["timestamp"] = p.timestamp
            if p.HasField("seq"):
                result["seq"] = p.seq
            if p.HasField("uuid"):
                result["uuid"] = p.uuid
            if p.body:
                result["body_len"] = len(p.body)
            metrics = []
            for m in p.metrics:
                md = {}
                if m.name:
                    md["name"] = m.name
                if m.alias:
                    md["alias"] = m.alias
                if m.HasField("datatype"):
                    md["datatype"] = m.datatype
                if m.HasField("is_null"):
                    md["is_null"] = m.is_null
                # extract value
                for vf in ("int_value", "long_value", "float_value", "double_value",
                           "boolean_value", "string_value"):
                    if m.HasField(vf):
                        val = getattr(m, vf)
                        if isinstance(val, float) and (math.isnan(val) or math.isinf(val)):
                            md[vf] = str(val)
                        else:
                            md[vf] = val
                        break
                if m.HasField("bytes_value"):
                    md["bytes_value_len"] = len(m.bytes_value)
                metrics.append(md)
            if metrics:
                result["metrics"] = metrics
            return result
        except Exception as e:
            return {"_decode_error": str(e)}

    def log_tx(self, case_id, category, topic, payload_bytes, description):
        decoded = self.decode_payload(topic, payload_bytes)
        record = {
            "ts": _now_iso(),
            "dir": "TX",
            "case_id": case_id,
            "category": category,
            "topic": topic,
            "payload_hex": _hex_or_ref(payload_bytes),
            "payload_len": len(payload_bytes) if payload_bytes else 0,
            "payload_decoded": decoded,
            "description": description,
        }
        self._write_json(record)
        self._tx_count += 1
        self._counts_by_category[category] += 1
        self._console.info("[TX] %s | %s | %s", case_id, topic, description)
        if self.verbosity >= 2:
            self._console.debug("  decoded: %s", json.dumps(decoded, default=str)[:500])

    def log_rx(self, topic, payload_bytes):
        decoded = self.decode_payload(topic, payload_bytes)
        record = {
            "ts": _now_iso(),
            "dir": "RX",
            "topic": topic,
            "payload_hex": _hex_or_ref(payload_bytes),
            "payload_len": len(payload_bytes) if payload_bytes else 0,
            "payload_decoded": decoded,
        }
        self._write_json(record)
        self._rx_count += 1
        self._console.debug("[RX] %s | len=%d", topic, len(payload_bytes) if payload_bytes else 0)

    def log_event(self, event_type, details=None):
        record = {
            "ts": _now_iso(),
            "dir": "EVENT",
            "event": event_type,
            "details": details or {},
        }
        self._write_json(record)
        if event_type == "PUBLISH_ERROR":
            self._publish_errors += 1
        self._console.info("[%s] %s", event_type, json.dumps(details or {}, default=str)[:300])

    def get_summary(self):
        return {
            "total_tx": self._tx_count,
            "total_rx": self._rx_count,
            "publish_errors": self._publish_errors,
            "by_category": dict(self._counts_by_category),
        }

    def close(self):
        self._file.close()


# ---------------------------------------------------------------------------
# DeviceTracker — passive network discovery
# ---------------------------------------------------------------------------

class DeviceTracker:
    """Subscribe to spBv1.0/# and build a live map of the Sparkplug network."""

    def __init__(self, logger):
        self.logger = logger
        self.groups = set()
        self.nodes = {}      # (group, node) -> {"born": bool, "metrics": [...]}
        self.devices = {}    # (group, node, device) -> {"born": bool, "metrics": [...]}
        self.host_apps = {}  # host_id -> "ONLINE"/"OFFLINE"
        self.raw_births = {} # (group, node[, device]) -> raw payload bytes

    def process_message(self, topic, payload_bytes):
        """Parse a received Sparkplug message and update internal state."""
        tokens = topic.split("/")

        # Handle STATE messages on both layouts:
        #   STATE/{host_id}                  (legacy / non-namespaced)
        #   spBv1.0/STATE/{host_id}          (Sparkplug 3.0 namespaced — 3 tokens)
        is_legacy_state = tokens[0] == "STATE" and len(tokens) >= 2
        is_ns_state = (len(tokens) >= 3 and tokens[0] == SPARKPLUG_NS
                       and tokens[1] == "STATE")
        if is_legacy_state or is_ns_state:
            host_id = tokens[1] if is_legacy_state else tokens[2]
            try:
                state = json.loads(payload_bytes)
                self.host_apps[host_id] = "ONLINE" if state.get("online") else "OFFLINE"
            except Exception:
                self.host_apps[host_id] = "UNKNOWN"
            return

        if len(tokens) < 4 or tokens[0] != SPARKPLUG_NS:
            return

        group = tokens[1]
        msg_type = tokens[2]
        node = tokens[3]
        device = tokens[4] if len(tokens) >= 5 else None

        self.groups.add(group)

        if msg_type == "NBIRTH":
            metrics = self._extract_metrics(payload_bytes)
            self.nodes[(group, node)] = {"born": True, "metrics": metrics}
            self.raw_births[(group, node)] = bytes(payload_bytes)
        elif msg_type == "NDEATH":
            if (group, node) in self.nodes:
                self.nodes[(group, node)]["born"] = False
        elif msg_type == "DBIRTH" and device:
            metrics = self._extract_metrics(payload_bytes)
            self.devices[(group, node, device)] = {"born": True, "metrics": metrics}
            self.raw_births[(group, node, device)] = bytes(payload_bytes)
        elif msg_type == "DDEATH" and device:
            if (group, node, device) in self.devices:
                self.devices[(group, node, device)]["born"] = False
        elif msg_type in ("NDATA", "DDATA", "NCMD", "DCMD"):
            # Track that these entities exist even without birth
            if device:
                if (group, node, device) not in self.devices:
                    self.devices[(group, node, device)] = {"born": False, "metrics": []}
            else:
                if (group, node) not in self.nodes:
                    self.nodes[(group, node)] = {"born": False, "metrics": []}

    def _extract_metrics(self, payload_bytes):
        """Extract metric definitions (name, alias, datatype) from a payload."""
        metrics = []
        try:
            p = sparkplug_b_pb2.Payload()
            p.ParseFromString(bytes(payload_bytes))
            for m in p.metrics:
                metrics.append({
                    "name": m.name if m.name else None,
                    "alias": m.alias if m.alias else None,
                    "datatype": m.datatype if m.HasField("datatype") else None,
                })
        except Exception as _e:
            _gen_skip(_e)
        return metrics

    def get_discovered_targets(self):
        """Return list of (group, node, device_or_None) for all known entities."""
        targets = []
        for (group, node) in self.nodes:
            targets.append((group, node, None))
        for (group, node, device) in self.devices:
            targets.append((group, node, device))
        return targets

    def get_metric_definitions(self, group, node, device=None):
        """Return metric definitions for a specific node or device."""
        if device:
            info = self.devices.get((group, node, device), {})
        else:
            info = self.nodes.get((group, node), {})
        return info.get("metrics", [])


# ---------------------------------------------------------------------------
# PayloadBuilder — valid and malformed payload construction
# ---------------------------------------------------------------------------

class PayloadBuilder:
    """Build both valid and intentionally malformed Sparkplug B payloads."""

    # --- High-level valid payload construction ---

    @staticmethod
    def node_birth(group, node, extra_metrics=None):
        """Build a valid NBIRTH payload. Returns (topic, payload_bytes)."""
        payload = sparkplug.getNodeBirthPayload()

        # Standard node controls
        addMetric(payload, "Node Control/Next Server", None, MetricDataType.Boolean, False)
        addMetric(payload, "Node Control/Rebirth", None, MetricDataType.Boolean, False)
        addMetric(payload, "Node Control/Reboot", None, MetricDataType.Boolean, False)

        # Default node metrics covering multiple types
        addMetric(payload, "Node Metric/String", None, MetricDataType.String, "fuzzer_node")
        addMetric(payload, "Node Metric/Boolean", None, MetricDataType.Boolean, True)
        addMetric(payload, "Node Metric/Int32", None, MetricDataType.Int32, 0)
        addMetric(payload, "Node Metric/Float", None, MetricDataType.Float, 0.0)
        addMetric(payload, "Node Metric/Double", None, MetricDataType.Double, 0.0)

        if extra_metrics:
            for m in extra_metrics:
                addMetric(payload, m["name"], m.get("alias"), m["datatype"], m["value"])

        topic = _build_topic(group, "NBIRTH", node)
        return (topic, bytearray(payload.SerializeToString()))

    @staticmethod
    def node_death(group, node):
        """Build a valid NDEATH payload. Returns (topic, payload_bytes)."""
        payload = sparkplug.getNodeDeathPayload()
        topic = _build_topic(group, "NDEATH", node)
        return (topic, bytearray(payload.SerializeToString()))

    @staticmethod
    def device_birth(group, node, device, extra_metrics=None):
        """Build a valid DBIRTH payload. Returns (topic, payload_bytes)."""
        payload = sparkplug.getDeviceBirthPayload()

        addMetric(payload, "Device Metric/String", None, MetricDataType.String, "fuzzer_device")
        addMetric(payload, "Device Metric/Boolean", None, MetricDataType.Boolean, True)
        addMetric(payload, "Device Metric/Int32", None, MetricDataType.Int32, 0)
        addMetric(payload, "Device Metric/Float", None, MetricDataType.Float, 0.0)

        if extra_metrics:
            for m in extra_metrics:
                addMetric(payload, m["name"], m.get("alias"), m["datatype"], m["value"])

        topic = _build_topic(group, "DBIRTH", node, device)
        return (topic, bytearray(payload.SerializeToString()))

    @staticmethod
    def device_death(group, node, device):
        """Build a valid DDEATH payload. Returns (topic, payload_bytes)."""
        payload = sparkplug_b_pb2.Payload()
        payload.timestamp = int(time.time() * 1000)
        topic = _build_topic(group, "DDEATH", node, device)
        return (topic, bytearray(payload.SerializeToString()))

    @staticmethod
    def node_data(group, node, metrics_list):
        """Build an NDATA payload. Returns (topic, payload_bytes)."""
        payload = sparkplug.getDdataPayload()
        for m in metrics_list:
            addMetric(payload, m.get("name"), m.get("alias"), m["datatype"], m["value"])
        topic = _build_topic(group, "NDATA", node)
        return (topic, bytearray(payload.SerializeToString()))

    @staticmethod
    def device_data(group, node, device, metrics_list):
        """Build a DDATA payload. Returns (topic, payload_bytes)."""
        payload = sparkplug.getDdataPayload()
        for m in metrics_list:
            addMetric(payload, m.get("name"), m.get("alias"), m["datatype"], m["value"])
        topic = _build_topic(group, "DDATA", node, device)
        return (topic, bytearray(payload.SerializeToString()))

    @staticmethod
    def node_cmd(group, node, metrics_list):
        """Build an NCMD payload. Returns (topic, payload_bytes)."""
        payload = sparkplug_b_pb2.Payload()
        payload.timestamp = int(time.time() * 1000)
        for m in metrics_list:
            metric = payload.metrics.add()
            if m.get("name"):
                metric.name = m["name"]
            if m.get("alias") is not None:
                metric.alias = m["alias"]
            metric.datatype = m["datatype"]
            PayloadBuilder._set_metric_value(metric, m["datatype"], m["value"])
        topic = _build_topic(group, "NCMD", node)
        return (topic, bytearray(payload.SerializeToString()))

    @staticmethod
    def device_cmd(group, node, device, metrics_list):
        """Build a DCMD payload. Returns (topic, payload_bytes)."""
        payload = sparkplug_b_pb2.Payload()
        payload.timestamp = int(time.time() * 1000)
        for m in metrics_list:
            metric = payload.metrics.add()
            if m.get("name"):
                metric.name = m["name"]
            if m.get("alias") is not None:
                metric.alias = m["alias"]
            metric.datatype = m["datatype"]
            PayloadBuilder._set_metric_value(metric, m["datatype"], m["value"])
        topic = _build_topic(group, "DCMD", node, device)
        return (topic, bytearray(payload.SerializeToString()))

    @staticmethod
    def state_message(host_id, online=True):
        """Build a STATE message (JSON). Returns (topic, payload_bytes)."""
        payload = json.dumps({
            "online": online,
            "timestamp": int(time.time() * 1000),
        }).encode("utf-8")
        return ("STATE/{}".format(host_id), payload)

    @staticmethod
    def _set_metric_value(metric, datatype, value):
        """Set the value field on a protobuf metric based on datatype."""
        if datatype in (MetricDataType.Int8, MetricDataType.Int16,
                        MetricDataType.Int32, MetricDataType.UInt8,
                        MetricDataType.UInt16, MetricDataType.UInt32):
            metric.int_value = int(value)
        elif datatype in (MetricDataType.Int64, MetricDataType.UInt64,
                          MetricDataType.DateTime):
            metric.long_value = int(value)
        elif datatype == MetricDataType.Float:
            metric.float_value = float(value)
        elif datatype == MetricDataType.Double:
            metric.double_value = float(value)
        elif datatype == MetricDataType.Boolean:
            metric.boolean_value = bool(value)
        elif datatype in (MetricDataType.String, MetricDataType.Text,
                          MetricDataType.UUID):
            metric.string_value = str(value)
        elif datatype in (MetricDataType.Bytes, MetricDataType.File):
            metric.bytes_value = bytes(value) if isinstance(value, (bytes, bytearray)) else b""

    # --- Low-level raw payload construction (bypasses sparkplug_b validation) ---

    @staticmethod
    def raw_payload(timestamp=None, seq=None, uuid_str=None, body=None, raw_metrics=None):
        """Build a Payload directly from sparkplug_b_pb2 with arbitrary field values."""
        payload = sparkplug_b_pb2.Payload()
        if timestamp is not None:
            payload.timestamp = timestamp
        if seq is not None:
            payload.seq = seq
        if uuid_str is not None:
            payload.uuid = uuid_str
        if body is not None:
            payload.body = body
        if raw_metrics:
            for rm in raw_metrics:
                metric = payload.metrics.add()
                for field_name, field_val in rm.items():
                    if field_name == "metadata":
                        for mk, mv in field_val.items():
                            setattr(metric.metadata, mk, mv)
                    elif field_name == "properties":
                        for pk, pv in field_val.items():
                            metric.properties.keys.append(pk)
                            prop_val = metric.properties.values.add()
                            prop_val.type = pv.get("type", 12)
                            if "string_value" in pv:
                                prop_val.string_value = pv["string_value"]
                            elif "int_value" in pv:
                                prop_val.int_value = pv["int_value"]
                    else:
                        try:
                            setattr(metric, field_name, field_val)
                        except (AttributeError, TypeError, ValueError):
                            pass
        return bytearray(payload.SerializeToString())

    @staticmethod
    def corrupt_bytes(payload_bytes, corruption_type):
        """Apply binary-level corruption to serialized protobuf bytes."""
        data = bytearray(payload_bytes)
        if corruption_type == "truncate_half":
            return bytes(data[:max(1, len(data) // 2)])
        elif corruption_type == "truncate_random":
            cut = random.randint(1, max(1, len(data) - 1))
            return bytes(data[:cut])
        elif corruption_type == "extra_bytes":
            return bytes(data) + os.urandom(random.randint(1, 100))
        elif corruption_type == "flip_bits":
            if len(data) > 0:
                idx = random.randint(0, len(data) - 1)
                data[idx] ^= random.randint(1, 255)
            return bytes(data)
        elif corruption_type == "all_zeros":
            return b"\x00" * len(data)
        elif corruption_type == "all_ff":
            return b"\xff" * len(data)
        elif corruption_type == "empty":
            return b""
        elif corruption_type == "single_byte":
            return bytes([random.randint(0, 255)])
        elif corruption_type == "reversed":
            return bytes(data[::-1])
        elif corruption_type == "duplicated":
            return bytes(data) + bytes(data)
        return bytes(data)


# ---------------------------------------------------------------------------
# Fuzz generators — each yields (topic, payload_bytes, description) tuples
# ---------------------------------------------------------------------------

def fuzz_boundary_values(group, node, device):
    """Test boundary values for every numeric/primitive metric data type."""
    for type_code, (type_name, proto_field, boundaries) in ALL_METRIC_TYPES.items():
        if type_code in (16, 19):  # DataSet and Template handled elsewhere
            continue
        for val in boundaries:
            desc = "Boundary {} = {} ({})".format(type_name, repr(val), proto_field)
            try:
                raw_metric = {
                    "name": "fuzz/boundary/{}".format(type_name),
                    "datatype": type_code,
                    proto_field: val,
                }
                # Use raw payload to bypass type checking
                payload_bytes = PayloadBuilder.raw_payload(
                    timestamp=int(time.time() * 1000),
                    raw_metrics=[raw_metric],
                )
                topic = _build_topic(group, "DDATA", node, device)
                yield (topic, payload_bytes, desc)
            except Exception as _e:
                # If protobuf rejects the value, log the skip like every
                # sibling generator (visible at -vv) rather than swallow it.
                _gen_skip(_e)

        # Also test via NDATA (node-level)
        for val in boundaries[:3]:  # subset for NDATA to avoid duplication
            desc = "Boundary NDATA {} = {}".format(type_name, repr(val))
            try:
                raw_metric = {
                    "name": "fuzz/boundary/{}".format(type_name),
                    "datatype": type_code,
                    proto_field: val,
                }
                payload_bytes = PayloadBuilder.raw_payload(
                    timestamp=int(time.time() * 1000),
                    raw_metrics=[raw_metric],
                )
                topic = _build_topic(group, "NDATA", node)
                yield (topic, payload_bytes, desc)
            except Exception as _e:
                _gen_skip(_e)

    # Boolean with non-boolean integer via raw proto
    for val in [0, 1, 2, 255, -1]:
        desc = "Boundary Boolean raw int_value={}".format(val)
        try:
            raw_metric = {"name": "fuzz/boundary/BoolAsInt", "datatype": 11, "int_value": val}
            payload_bytes = PayloadBuilder.raw_payload(
                timestamp=int(time.time() * 1000), raw_metrics=[raw_metric])
            topic = _build_topic(group, "DDATA", node, device)
            yield (topic, payload_bytes, desc)
        except Exception as _e:
            _gen_skip(_e)

    # is_null=True with value present
    for type_code in (3, 11, 12):
        type_name = ALL_METRIC_TYPES[type_code][0]
        proto_field = ALL_METRIC_TYPES[type_code][1]
        val = 42 if type_code != 12 else "not null"
        desc = "Boundary is_null=True with value present ({})".format(type_name)
        raw_metric = {
            "name": "fuzz/boundary/null_with_value",
            "datatype": type_code,
            "is_null": True,
            proto_field: val if type_code != 11 else True,
        }
        try:
            payload_bytes = PayloadBuilder.raw_payload(
                timestamp=int(time.time() * 1000), raw_metrics=[raw_metric])
            topic = _build_topic(group, "DDATA", node, device)
            yield (topic, payload_bytes, desc)
        except Exception as _e:
            _gen_skip(_e)

    # is_historical and is_transient flags
    for flag in ("is_historical", "is_transient"):
        desc = "Boundary {}=True on metric".format(flag)
        raw_metric = {
            "name": "fuzz/boundary/flags",
            "datatype": 3,
            "int_value": 42,
            flag: True,
        }
        try:
            payload_bytes = PayloadBuilder.raw_payload(
                timestamp=int(time.time() * 1000), raw_metrics=[raw_metric])
            topic = _build_topic(group, "DDATA", node, device)
            yield (topic, payload_bytes, desc)
        except Exception as _e:
            _gen_skip(_e)


def fuzz_string_injection(group, node, device):
    """Test string injection payloads across String, Text, UUID fields and MetaData."""
    string_types = [(12, "String"), (14, "Text"), (15, "UUID")]

    for val in STRING_FUZZ_VALUES:
        for type_code, type_name in string_types:
            desc = "String injection {} val={}".format(type_name, repr(val)[:80])
            try:
                raw_metric = {
                    "name": "fuzz/string/{}".format(type_name),
                    "datatype": type_code,
                    "string_value": val,
                }
                payload_bytes = PayloadBuilder.raw_payload(
                    timestamp=int(time.time() * 1000), raw_metrics=[raw_metric])
                topic = _build_topic(group, "DDATA", node, device)
                yield (topic, payload_bytes, desc)
            except Exception as _e:
                _gen_skip(_e)

    # Fuzz metric name field itself
    for val in STRING_FUZZ_VALUES:
        desc = "String injection in metric.name val={}".format(repr(val)[:80])
        try:
            raw_metric = {
                "name": val,
                "datatype": 12,
                "string_value": "normal_value",
            }
            payload_bytes = PayloadBuilder.raw_payload(
                timestamp=int(time.time() * 1000), raw_metrics=[raw_metric])
            topic = _build_topic(group, "DDATA", node, device)
            yield (topic, payload_bytes, desc)
        except Exception as _e:
            _gen_skip(_e)

    # Fuzz Payload.uuid field
    for val in STRING_FUZZ_VALUES[:10]:
        desc = "String injection in Payload.uuid val={}".format(repr(val)[:80])
        try:
            payload_bytes = PayloadBuilder.raw_payload(
                timestamp=int(time.time() * 1000), uuid_str=val, raw_metrics=[
                    {"name": "fuzz/uuid_test", "datatype": 12, "string_value": "test"}])
            topic = _build_topic(group, "DDATA", node, device)
            yield (topic, payload_bytes, desc)
        except Exception as _e:
            _gen_skip(_e)

    # Fuzz MetaData fields
    metadata_fields = ["content_type", "file_name", "file_type", "md5", "description"]
    for field in metadata_fields:
        for val in STRING_FUZZ_VALUES[:8]:
            desc = "String injection MetaData.{} val={}".format(field, repr(val)[:60])
            try:
                raw_metric = {
                    "name": "fuzz/metadata/{}".format(field),
                    "datatype": 12,
                    "string_value": "test",
                    "metadata": {field: val},
                }
                payload_bytes = PayloadBuilder.raw_payload(
                    timestamp=int(time.time() * 1000), raw_metrics=[raw_metric])
                topic = _build_topic(group, "DDATA", node, device)
                yield (topic, payload_bytes, desc)
            except Exception as _e:
                _gen_skip(_e)

    # Fuzz MetaData numeric fields
    for size_val in [0, 1, 2**32, 2**63 - 1]:
        desc = "MetaData.size = {}".format(size_val)
        try:
            raw_metric = {
                "name": "fuzz/metadata/size",
                "datatype": 17,
                "bytes_value": b"test",
                "metadata": {"size": size_val, "is_multi_part": True},
            }
            payload_bytes = PayloadBuilder.raw_payload(
                timestamp=int(time.time() * 1000), raw_metrics=[raw_metric])
            topic = _build_topic(group, "DDATA", node, device)
            yield (topic, payload_bytes, desc)
        except Exception as _e:
            _gen_skip(_e)

    # Fuzz STATE message with malformed JSON
    malformed_jsons = [
        "",
        "not json",
        '{"online": "yes"}',
        '{"online": true, "extra": "' + "A" * 65536 + '"}',
        '{"online": null}',
        "{",
        "[]",
        '{"online": true, "timestamp": -1}',
        '{"online": true, "timestamp": "' + "<script>alert(1)</script>" + '"}',
    ]
    for val in malformed_jsons:
        desc = "STATE malformed JSON: {}".format(repr(val)[:80])
        topic = "STATE/FuzzHost"
        yield (topic, val.encode("utf-8", errors="replace"), desc)


def fuzz_type_mismatches(group, node, device):
    """Test datatype field vs actual value field mismatches."""
    # Map declared type -> correct proto field
    type_to_correct_field = {
        1: "int_value", 2: "int_value", 3: "int_value",
        4: "long_value", 5: "int_value", 6: "int_value",
        7: "int_value", 8: "long_value",
        9: "float_value", 10: "double_value", 11: "boolean_value",
        12: "string_value", 13: "long_value", 14: "string_value",
        15: "string_value", 17: "bytes_value", 18: "bytes_value",
    }
    # Wrong field -> test value
    wrong_field_values = {
        "int_value": 42,
        "long_value": 123456789,
        "float_value": 3.14,
        "double_value": 2.71828,
        "boolean_value": True,
        "string_value": "mismatch",
        "bytes_value": b"\xde\xad\xbe\xef",
    }

    for declared_type, correct_field in type_to_correct_field.items():
        type_name = ALL_METRIC_TYPES[declared_type][0]
        for wrong_field, wrong_val in wrong_field_values.items():
            if wrong_field == correct_field:
                continue
            desc = "Type mismatch: datatype={} ({}) but value in {}".format(
                declared_type, type_name, wrong_field)
            try:
                raw_metric = {
                    "name": "fuzz/type_mismatch/{}_as_{}".format(type_name, wrong_field),
                    "datatype": declared_type,
                    wrong_field: wrong_val,
                }
                payload_bytes = PayloadBuilder.raw_payload(
                    timestamp=int(time.time() * 1000), raw_metrics=[raw_metric])
                topic = _build_topic(group, "DDATA", node, device)
                yield (topic, payload_bytes, desc)
            except Exception as _e:
                _gen_skip(_e)

    # Invalid datatype values (not in the 1-19 range)
    for bad_type in [0, 20, 50, 100, 255, 65535, 2**32 - 1]:
        desc = "Invalid datatype value: {}".format(bad_type)
        try:
            raw_metric = {
                "name": "fuzz/type_mismatch/bad_datatype",
                "datatype": bad_type,
                "int_value": 42,
            }
            payload_bytes = PayloadBuilder.raw_payload(
                timestamp=int(time.time() * 1000), raw_metrics=[raw_metric])
            topic = _build_topic(group, "DDATA", node, device)
            yield (topic, payload_bytes, desc)
        except Exception as _e:
            _gen_skip(_e)

    # Multiple value fields set simultaneously (violating oneof)
    desc = "Multiple value fields set: int_value AND string_value"
    try:
        payload = sparkplug_b_pb2.Payload()
        payload.timestamp = int(time.time() * 1000)
        m = payload.metrics.add()
        m.name = "fuzz/type_mismatch/multi_value"
        m.datatype = 3
        m.int_value = 42
        # protobuf oneof will overwrite, but we try to set raw bytes
        raw = bytearray(payload.SerializeToString())
        # Manually append a string_value field tag (field 15, wire type 2)
        raw.extend(b"\x7a\x05hello")
        topic = _build_topic(group, "DDATA", node, device)
        yield (topic, raw, desc)
    except Exception as _e:
        _gen_skip(_e)


def fuzz_sequence_numbers(group, node, device):
    """Test sequence number manipulation."""
    seq_values = [0, 1, 127, 128, 255, 256, 2**16, 2**32, 2**63 - 1, 2**64 - 1]

    for seq in seq_values:
        desc = "Sequence number seq={}".format(seq)
        try:
            raw_metric = {"name": "fuzz/seq_test", "datatype": 3, "int_value": 1}
            payload_bytes = PayloadBuilder.raw_payload(
                timestamp=int(time.time() * 1000), seq=seq, raw_metrics=[raw_metric])
            topic = _build_topic(group, "DDATA", node, device)
            yield (topic, payload_bytes, desc)
        except Exception as _e:
            _gen_skip(_e)

    # Duplicate sequence: send same seq twice
    for seq in [0, 100]:
        for i in range(2):
            desc = "Duplicate seq={} (send #{})".format(seq, i + 1)
            try:
                raw_metric = {"name": "fuzz/seq_dup", "datatype": 3, "int_value": i}
                payload_bytes = PayloadBuilder.raw_payload(
                    timestamp=int(time.time() * 1000), seq=seq, raw_metrics=[raw_metric])
                topic = _build_topic(group, "DDATA", node, device)
                yield (topic, payload_bytes, desc)
            except Exception as _e:
                _gen_skip(_e)

    # Sequence gap: skip from 0 to 5
    for seq in [0, 5]:
        desc = "Sequence gap: seq={}".format(seq)
        try:
            raw_metric = {"name": "fuzz/seq_gap", "datatype": 3, "int_value": seq}
            payload_bytes = PayloadBuilder.raw_payload(
                timestamp=int(time.time() * 1000), seq=seq, raw_metrics=[raw_metric])
            topic = _build_topic(group, "DDATA", node, device)
            yield (topic, payload_bytes, desc)
        except Exception as _e:
            _gen_skip(_e)

    # Backwards sequence: send 5 then 3
    for seq in [5, 3]:
        desc = "Backwards sequence: seq={}".format(seq)
        try:
            raw_metric = {"name": "fuzz/seq_back", "datatype": 3, "int_value": seq}
            payload_bytes = PayloadBuilder.raw_payload(
                timestamp=int(time.time() * 1000), seq=seq, raw_metrics=[raw_metric])
            topic = _build_topic(group, "DDATA", node, device)
            yield (topic, payload_bytes, desc)
        except Exception as _e:
            _gen_skip(_e)

    # bdSeq mismatch: NBIRTH with bdSeq that doesn't match NDEATH
    desc = "bdSeq mismatch: NBIRTH bdSeq=99"
    try:
        payload = sparkplug_b_pb2.Payload()
        payload.timestamp = int(time.time() * 1000)
        payload.seq = 0
        m = payload.metrics.add()
        m.name = "bdSeq"
        m.datatype = 4  # Int64
        m.long_value = 99
        topic = _build_topic(group, "NBIRTH", node)
        yield (topic, bytearray(payload.SerializeToString()), desc)
    except Exception as _e:
        _gen_skip(_e)

    # NDATA with seq values via node topic
    for seq in [0, 255, 256]:
        desc = "NDATA seq={}".format(seq)
        try:
            raw_metric = {"name": "fuzz/seq_ndata", "datatype": 3, "int_value": 1}
            payload_bytes = PayloadBuilder.raw_payload(
                timestamp=int(time.time() * 1000), seq=seq, raw_metrics=[raw_metric])
            topic = _build_topic(group, "NDATA", node)
            yield (topic, payload_bytes, desc)
        except Exception as _e:
            _gen_skip(_e)


def fuzz_timestamps(group, node, device):
    """Test timestamp anomalies."""
    now_ms = int(time.time() * 1000)
    ts_values = [
        (0, "epoch zero"),
        (1, "epoch + 1ms"),
        (now_ms, "current time"),
        (now_ms - 365 * 24 * 3600 * 1000, "1 year in past"),
        (now_ms + 365 * 24 * 3600 * 1000, "1 year in future"),
        (253402300799000, "year 9999"),
        (2**63 - 1, "max int64"),
        (2**64 - 1, "max uint64"),
    ]

    for ts, label in ts_values:
        desc = "Timestamp payload.timestamp={} ({})".format(ts, label)
        try:
            raw_metric = {"name": "fuzz/timestamp/payload", "datatype": 3, "int_value": 1}
            payload_bytes = PayloadBuilder.raw_payload(
                timestamp=ts, raw_metrics=[raw_metric])
            topic = _build_topic(group, "DDATA", node, device)
            yield (topic, payload_bytes, desc)
        except Exception as _e:
            _gen_skip(_e)

    # Metric-level timestamp different from payload timestamp
    for metric_ts, label in [(0, "metric_ts=0"), (2**63 - 1, "metric_ts=max"),
                              (now_ms - 86400000, "metric_ts=yesterday")]:
        desc = "Timestamp mismatch: payload={} metric={} ({})".format(now_ms, metric_ts, label)
        try:
            raw_metric = {
                "name": "fuzz/timestamp/mismatch",
                "datatype": 3,
                "int_value": 1,
                "timestamp": metric_ts,
            }
            payload_bytes = PayloadBuilder.raw_payload(
                timestamp=now_ms, raw_metrics=[raw_metric])
            topic = _build_topic(group, "DDATA", node, device)
            yield (topic, payload_bytes, desc)
        except Exception as _e:
            _gen_skip(_e)

    # DateTime metric type with extreme values
    for ts, label in ts_values:
        desc = "DateTime metric value={} ({})".format(ts, label)
        try:
            raw_metric = {
                "name": "fuzz/timestamp/datetime",
                "datatype": 13,  # DateTime
                "long_value": ts,
            }
            payload_bytes = PayloadBuilder.raw_payload(
                timestamp=now_ms, raw_metrics=[raw_metric])
            topic = _build_topic(group, "DDATA", node, device)
            yield (topic, payload_bytes, desc)
        except Exception as _e:
            _gen_skip(_e)


def fuzz_alias_collisions(group, node, device):
    """Test metric alias conflicts and edge cases."""
    # Two metrics with same alias but different names
    desc = "Alias collision: two metrics with alias=100, different names"
    try:
        raw_metrics = [
            {"name": "fuzz/alias/metric_a", "alias": 100, "datatype": 3, "int_value": 1},
            {"name": "fuzz/alias/metric_b", "alias": 100, "datatype": 3, "int_value": 2},
        ]
        payload_bytes = PayloadBuilder.raw_payload(
            timestamp=int(time.time() * 1000), raw_metrics=raw_metrics)
        topic = _build_topic(group, "DDATA", node, device)
        yield (topic, payload_bytes, desc)
    except Exception as _e:
        _gen_skip(_e)

    # Two metrics with same alias but different types
    desc = "Alias collision: alias=200, Int32 vs String"
    try:
        raw_metrics = [
            {"name": "fuzz/alias/int_metric", "alias": 200, "datatype": 3, "int_value": 42},
            {"name": "fuzz/alias/str_metric", "alias": 200, "datatype": 12, "string_value": "x"},
        ]
        payload_bytes = PayloadBuilder.raw_payload(
            timestamp=int(time.time() * 1000), raw_metrics=raw_metrics)
        topic = _build_topic(group, "DDATA", node, device)
        yield (topic, payload_bytes, desc)
    except Exception as _e:
        _gen_skip(_e)

    # Extreme alias values
    for alias_val in [0, 1, 2**32, 2**63 - 1, 2**64 - 1]:
        desc = "Alias extreme value: alias={}".format(alias_val)
        try:
            raw_metrics = [
                {"name": "fuzz/alias/extreme", "alias": alias_val, "datatype": 3, "int_value": 1},
            ]
            payload_bytes = PayloadBuilder.raw_payload(
                timestamp=int(time.time() * 1000), raw_metrics=raw_metrics)
            topic = _build_topic(group, "DDATA", node, device)
            yield (topic, payload_bytes, desc)
        except Exception as _e:
            _gen_skip(_e)

    # DDATA with alias not defined in any DBIRTH
    for alias_val in [999, 9999, 65535]:
        desc = "Undefined alias in DDATA: alias={}".format(alias_val)
        try:
            raw_metrics = [
                {"alias": alias_val, "datatype": 3, "int_value": 42},  # no name, alias-only
            ]
            payload_bytes = PayloadBuilder.raw_payload(
                timestamp=int(time.time() * 1000), raw_metrics=raw_metrics)
            topic = _build_topic(group, "DDATA", node, device)
            yield (topic, payload_bytes, desc)
        except Exception as _e:
            _gen_skip(_e)

    # Alias redefinition attempt in DDATA (should only be in BIRTH)
    desc = "Alias redefinition in DDATA: name + alias (birth-style in data msg)"
    try:
        raw_metrics = [
            {"name": "Redefined/Metric", "alias": 500, "datatype": 12,
             "string_value": "redefine"},
        ]
        payload_bytes = PayloadBuilder.raw_payload(
            timestamp=int(time.time() * 1000), raw_metrics=raw_metrics)
        topic = _build_topic(group, "DDATA", node, device)
        yield (topic, payload_bytes, desc)
    except Exception as _e:
        _gen_skip(_e)


def fuzz_orphaned_references(group, node, device):
    """Test references to non-existent entities."""
    fake_node = "NonExistentNode_" + "".join(random.choices(string.ascii_lowercase, k=6))
    fake_device = "NonExistentDevice_" + "".join(random.choices(string.ascii_lowercase, k=6))
    fake_group = "NonExistentGroup_" + "".join(random.choices(string.ascii_lowercase, k=6))

    # DDATA for device that never sent DBIRTH
    desc = "DDATA for non-existent device (no prior DBIRTH)"
    try:
        raw_metrics = [{"name": "orphan/metric", "datatype": 3, "int_value": 1}]
        payload_bytes = PayloadBuilder.raw_payload(
            timestamp=int(time.time() * 1000), raw_metrics=raw_metrics)
        topic = _build_topic(group, "DDATA", node, fake_device)
        yield (topic, payload_bytes, desc)
    except Exception as _e:
        _gen_skip(_e)

    # DDEATH for device that never sent DBIRTH
    desc = "DDEATH for non-existent device (no prior DBIRTH)"
    try:
        topic, payload_bytes = PayloadBuilder.device_death(group, node, fake_device)
        yield (topic, payload_bytes, desc)
    except Exception as _e:
        _gen_skip(_e)

    # NDATA for node that never sent NBIRTH
    desc = "NDATA for non-existent node (no prior NBIRTH)"
    try:
        raw_metrics = [{"name": "orphan/node_metric", "datatype": 3, "int_value": 1}]
        payload_bytes = PayloadBuilder.raw_payload(
            timestamp=int(time.time() * 1000), raw_metrics=raw_metrics)
        topic = _build_topic(fake_group, "NDATA", fake_node)
        yield (topic, payload_bytes, desc)
    except Exception as _e:
        _gen_skip(_e)

    # DCMD to non-existent device
    desc = "DCMD to non-existent device"
    try:
        topic, payload_bytes = PayloadBuilder.device_cmd(
            group, node, fake_device,
            [{"name": "output/control", "datatype": 11, "value": True}])
        yield (topic, payload_bytes, desc)
    except Exception as _e:
        _gen_skip(_e)

    # NCMD to non-existent node
    desc = "NCMD to non-existent node"
    try:
        topic, payload_bytes = PayloadBuilder.node_cmd(
            fake_group, fake_node,
            [{"name": "Node Control/Rebirth", "datatype": 11, "value": True}])
        yield (topic, payload_bytes, desc)
    except Exception as _e:
        _gen_skip(_e)

    # DDATA for non-existent group
    desc = "DDATA for non-existent group"
    try:
        raw_metrics = [{"name": "orphan/group_metric", "datatype": 3, "int_value": 1}]
        payload_bytes = PayloadBuilder.raw_payload(
            timestamp=int(time.time() * 1000), raw_metrics=raw_metrics)
        topic = _build_topic(fake_group, "DDATA", fake_node, fake_device)
        yield (topic, payload_bytes, desc)
    except Exception as _e:
        _gen_skip(_e)

    # Template reference to undefined template type
    desc = "Template referencing non-existent template definition"
    try:
        payload = sparkplug_b_pb2.Payload()
        payload.timestamp = int(time.time() * 1000)
        m = payload.metrics.add()
        m.name = "fuzz/orphan/template"
        m.datatype = 19  # Template
        m.template_value.template_ref = "NonExistentTemplateType"
        m.template_value.is_definition = False
        topic = _build_topic(group, "DDATA", node, device)
        yield (topic, bytearray(payload.SerializeToString()), desc)
    except Exception as _e:
        _gen_skip(_e)

    # NDEATH for a node in a different group than its NBIRTH
    desc = "NDEATH for wrong group (cross-group death)"
    try:
        topic, payload_bytes = PayloadBuilder.node_death(fake_group, node)
        yield (topic, payload_bytes, desc)
    except Exception as _e:
        _gen_skip(_e)


def fuzz_protocol_ordering(group, node, device):
    """Test protocol state machine violations."""
    test_node = "FuzzOrderNode"
    test_device = "FuzzOrderDevice"

    # DDATA before DBIRTH
    desc = "Ordering: DDATA before DBIRTH"
    try:
        raw_metrics = [{"name": "order/early_data", "datatype": 3, "int_value": 1}]
        payload_bytes = PayloadBuilder.raw_payload(
            timestamp=int(time.time() * 1000), raw_metrics=raw_metrics)
        topic = _build_topic(group, "DDATA", test_node, test_device)
        yield (topic, payload_bytes, desc)
    except Exception as _e:
        _gen_skip(_e)

    # DDEATH without prior DBIRTH
    desc = "Ordering: DDEATH without DBIRTH"
    try:
        topic, payload_bytes = PayloadBuilder.device_death(group, test_node, test_device)
        yield (topic, payload_bytes, desc)
    except Exception as _e:
        _gen_skip(_e)

    # NDATA before NBIRTH
    desc = "Ordering: NDATA before NBIRTH"
    try:
        raw_metrics = [{"name": "order/early_ndata", "datatype": 3, "int_value": 1}]
        payload_bytes = PayloadBuilder.raw_payload(
            timestamp=int(time.time() * 1000), raw_metrics=raw_metrics)
        topic = _build_topic(group, "NDATA", test_node)
        yield (topic, payload_bytes, desc)
    except Exception as _e:
        _gen_skip(_e)

    # Double NBIRTH without NDEATH
    desc = "Ordering: first NBIRTH (of double)"
    try:
        topic, payload_bytes = PayloadBuilder.node_birth(group, test_node)
        yield (topic, payload_bytes, desc)
    except Exception as _e:
        _gen_skip(_e)
    desc = "Ordering: second NBIRTH without NDEATH"
    try:
        topic, payload_bytes = PayloadBuilder.node_birth(group, test_node)
        yield (topic, payload_bytes, desc)
    except Exception as _e:
        _gen_skip(_e)

    # Double DBIRTH without DDEATH
    desc = "Ordering: first DBIRTH (of double)"
    try:
        topic, payload_bytes = PayloadBuilder.device_birth(group, test_node, test_device)
        yield (topic, payload_bytes, desc)
    except Exception as _e:
        _gen_skip(_e)
    desc = "Ordering: second DBIRTH without DDEATH"
    try:
        topic, payload_bytes = PayloadBuilder.device_birth(group, test_node, test_device)
        yield (topic, payload_bytes, desc)
    except Exception as _e:
        _gen_skip(_e)

    # NDEATH then NDATA (data after death)
    desc = "Ordering: NDEATH"
    try:
        topic, payload_bytes = PayloadBuilder.node_death(group, test_node)
        yield (topic, payload_bytes, desc)
    except Exception as _e:
        _gen_skip(_e)
    desc = "Ordering: NDATA after NDEATH (data after death)"
    try:
        raw_metrics = [{"name": "order/post_death", "datatype": 3, "int_value": 1}]
        payload_bytes = PayloadBuilder.raw_payload(
            timestamp=int(time.time() * 1000), raw_metrics=raw_metrics)
        topic = _build_topic(group, "NDATA", test_node)
        yield (topic, payload_bytes, desc)
    except Exception as _e:
        _gen_skip(_e)

    # DBIRTH before NBIRTH
    desc = "Ordering: DBIRTH before NBIRTH (wrong order)"
    test_node2 = "FuzzOrderNode2"
    test_device2 = "FuzzOrderDevice2"
    try:
        topic, payload_bytes = PayloadBuilder.device_birth(group, test_node2, test_device2)
        yield (topic, payload_bytes, desc)
    except Exception as _e:
        _gen_skip(_e)
    desc = "Ordering: NBIRTH after DBIRTH (late node birth)"
    try:
        topic, payload_bytes = PayloadBuilder.node_birth(group, test_node2)
        yield (topic, payload_bytes, desc)
    except Exception as _e:
        _gen_skip(_e)

    # DDEATH then DDATA (device data after device death)
    desc = "Ordering: DDEATH for device"
    try:
        topic, payload_bytes = PayloadBuilder.device_death(group, test_node, test_device)
        yield (topic, payload_bytes, desc)
    except Exception as _e:
        _gen_skip(_e)
    desc = "Ordering: DDATA after DDEATH (device data after death)"
    try:
        raw_metrics = [{"name": "order/post_ddeath", "datatype": 3, "int_value": 1}]
        payload_bytes = PayloadBuilder.raw_payload(
            timestamp=int(time.time() * 1000), raw_metrics=raw_metrics)
        topic = _build_topic(group, "DDATA", test_node, test_device)
        yield (topic, payload_bytes, desc)
    except Exception as _e:
        _gen_skip(_e)


def fuzz_recursive_properties(group, node, device):
    """Test deeply nested PropertySet chains and edge cases."""

    def _build_nested_property(depth):
        """Build a payload with PropertySet nested to given depth."""
        payload = sparkplug_b_pb2.Payload()
        payload.timestamp = int(time.time() * 1000)
        m = payload.metrics.add()
        m.name = "fuzz/recursive/depth_{}".format(depth)
        m.datatype = 3  # Int32
        m.int_value = depth

        # Build outermost PropertySet
        current_ps = m.properties
        for i in range(depth):
            current_ps.keys.append("level_{}".format(i))
            pv = current_ps.values.add()
            if i < depth - 1:
                # Nest deeper: set propertyset_value
                pv.type = 20  # PropertySet type
                current_ps = pv.propertyset_value
            else:
                # Leaf value
                pv.type = 12  # String
                pv.string_value = "leaf_at_depth_{}".format(depth)

        return bytearray(payload.SerializeToString())

    for depth in [1, 2, 5, 10, 25, 50, 100]:
        desc = "Recursive PropertySet depth={}".format(depth)
        try:
            payload_bytes = _build_nested_property(depth)
            topic = _build_topic(group, "DDATA", node, device)
            yield (topic, payload_bytes, desc)
        except Exception as _e:
            _gen_skip(_e)

    # Empty PropertySet (keys=[], values=[])
    desc = "Empty PropertySet (no keys, no values)"
    try:
        payload = sparkplug_b_pb2.Payload()
        payload.timestamp = int(time.time() * 1000)
        m = payload.metrics.add()
        m.name = "fuzz/recursive/empty_props"
        m.datatype = 3
        m.int_value = 0
        # Access .properties to initialize it but leave empty
        _ = m.properties
        topic = _build_topic(group, "DDATA", node, device)
        yield (topic, bytearray(payload.SerializeToString()), desc)
    except Exception as _e:
        _gen_skip(_e)

    # Mismatched keys/values lengths
    for n_keys, n_vals in [(3, 1), (1, 3), (5, 0), (0, 5)]:
        desc = "PropertySet keys/values mismatch: {} keys, {} values".format(n_keys, n_vals)
        try:
            payload = sparkplug_b_pb2.Payload()
            payload.timestamp = int(time.time() * 1000)
            m = payload.metrics.add()
            m.name = "fuzz/recursive/kv_mismatch"
            m.datatype = 3
            m.int_value = 0
            for i in range(n_keys):
                m.properties.keys.append("key_{}".format(i))
            for i in range(n_vals):
                pv = m.properties.values.add()
                pv.type = 12
                pv.string_value = "val_{}".format(i)
            topic = _build_topic(group, "DDATA", node, device)
            yield (topic, bytearray(payload.SerializeToString()), desc)
        except Exception as _e:
            _gen_skip(_e)

    # PropertySetList with varying sizes
    for n_sets in [0, 1, 10, 100]:
        desc = "PropertySetList with {} PropertySets".format(n_sets)
        try:
            payload = sparkplug_b_pb2.Payload()
            payload.timestamp = int(time.time() * 1000)
            m = payload.metrics.add()
            m.name = "fuzz/recursive/pslist_{}".format(n_sets)
            m.datatype = 3
            m.int_value = n_sets
            m.properties.keys.append("ps_list")
            pv = m.properties.values.add()
            pv.type = 21  # PropertySetList
            for i in range(n_sets):
                ps = pv.propertysets_value.propertyset.add()
                ps.keys.append("inner_key")
                inner_pv = ps.values.add()
                inner_pv.type = 12
                inner_pv.string_value = "set_{}".format(i)
            topic = _build_topic(group, "DDATA", node, device)
            yield (topic, bytearray(payload.SerializeToString()), desc)
        except Exception as _e:
            _gen_skip(_e)


def fuzz_dataset_inconsistencies(group, node, device):
    """Test DataSet structural violations."""

    def _build_dataset_payload(num_of_columns, columns, types, rows):
        """Build a payload with a DataSet metric."""
        payload = sparkplug_b_pb2.Payload()
        payload.timestamp = int(time.time() * 1000)
        m = payload.metrics.add()
        m.name = "fuzz/dataset/test"
        m.datatype = 16  # DataSet
        ds = m.dataset_value
        ds.num_of_columns = num_of_columns
        for c in columns:
            ds.columns.append(c)
        for t in types:
            ds.types.append(t)
        for row_data in rows:
            row = ds.rows.add()
            for val in row_data:
                elem = row.elements.add()
                # bool must precede int: bool subclasses int, so the int
                # branch would otherwise swallow boolean cells and emit an
                # invalid (int-typed) DataSet element.
                if isinstance(val, bool):
                    elem.boolean_value = val
                elif isinstance(val, int):
                    elem.int_value = val
                elif isinstance(val, float):
                    elem.float_value = val
                elif isinstance(val, str):
                    elem.string_value = val
        return bytearray(payload.SerializeToString())

    # num_of_columns mismatch with actual columns
    desc = "DataSet: num_of_columns=3 but 2 column names"
    try:
        pb = _build_dataset_payload(3, ["a", "b"], [3, 3], [[1, 2]])
        yield (_build_topic(group, "DDATA", node, device), pb, desc)
    except Exception as _e:
        _gen_skip(_e)

    desc = "DataSet: num_of_columns=1 but 3 column names"
    try:
        pb = _build_dataset_payload(1, ["a", "b", "c"], [3, 3, 3], [[1, 2, 3]])
        yield (_build_topic(group, "DDATA", node, device), pb, desc)
    except Exception as _e:
        _gen_skip(_e)

    # num_of_columns=0 with rows
    desc = "DataSet: num_of_columns=0 but rows present"
    try:
        pb = _build_dataset_payload(0, [], [], [[1, 2]])
        yield (_build_topic(group, "DDATA", node, device), pb, desc)
    except Exception as _e:
        _gen_skip(_e)

    # Row with more elements than columns
    desc = "DataSet: row has more elements than columns"
    try:
        pb = _build_dataset_payload(2, ["a", "b"], [3, 3], [[1, 2, 3, 4]])
        yield (_build_topic(group, "DDATA", node, device), pb, desc)
    except Exception as _e:
        _gen_skip(_e)

    # Row with fewer elements than columns
    desc = "DataSet: row has fewer elements than columns"
    try:
        pb = _build_dataset_payload(3, ["a", "b", "c"], [3, 3, 3], [[1]])
        yield (_build_topic(group, "DDATA", node, device), pb, desc)
    except Exception as _e:
        _gen_skip(_e)

    # Types array length mismatch with columns
    desc = "DataSet: types length != columns length"
    try:
        pb = _build_dataset_payload(3, ["a", "b", "c"], [3, 3], [[1, 2, 3]])
        yield (_build_topic(group, "DDATA", node, device), pb, desc)
    except Exception as _e:
        _gen_skip(_e)

    # Element type doesn't match declared column type
    desc = "DataSet: string element in Int32 column"
    try:
        pb = _build_dataset_payload(2, ["int_col", "str_col"], [3, 3], [["not_an_int", "also_not"]])
        yield (_build_topic(group, "DDATA", node, device), pb, desc)
    except Exception as _e:
        _gen_skip(_e)

    # Empty DataSet
    desc = "DataSet: completely empty (no columns, no rows)"
    try:
        pb = _build_dataset_payload(0, [], [], [])
        yield (_build_topic(group, "DDATA", node, device), pb, desc)
    except Exception as _e:
        _gen_skip(_e)

    # Very large DataSet
    desc = "DataSet: 1000 rows x 10 columns"
    try:
        cols = ["col_{}".format(i) for i in range(10)]
        types = [3] * 10
        rows = [[j * 10 + i for i in range(10)] for j in range(1000)]
        pb = _build_dataset_payload(10, cols, types, rows)
        yield (_build_topic(group, "DDATA", node, device), pb, desc)
    except Exception as _e:
        _gen_skip(_e)

    # Column names with special characters
    desc = "DataSet: special chars in column names"
    try:
        special_cols = ["<script>", "'; DROP TABLE--", "../etc/passwd", "\x00null\x00"]
        types = [12, 12, 12, 12]
        rows = [["a", "b", "c", "d"]]
        pb = _build_dataset_payload(4, special_cols, types, rows)
        yield (_build_topic(group, "DDATA", node, device), pb, desc)
    except Exception as _e:
        _gen_skip(_e)

    # Invalid type codes in types array
    desc = "DataSet: invalid type codes in types array"
    try:
        pb = _build_dataset_payload(2, ["a", "b"], [999, 65535], [[1, 2]])
        yield (_build_topic(group, "DDATA", node, device), pb, desc)
    except Exception as _e:
        _gen_skip(_e)

    # Very large num_of_columns with no data
    desc = "DataSet: num_of_columns=100000 but no columns/rows"
    try:
        pb = _build_dataset_payload(100000, [], [], [])
        yield (_build_topic(group, "DDATA", node, device), pb, desc)
    except Exception as _e:
        _gen_skip(_e)

    # Negative num_of_columns (via protobuf: uint64 wrapping)
    desc = "DataSet: num_of_columns=max uint64"
    try:
        pb = _build_dataset_payload(2**64 - 1, ["a"], [3], [[1]])
        yield (_build_topic(group, "DDATA", node, device), pb, desc)
    except Exception as _e:
        _gen_skip(_e)


def fuzz_malformed_protobuf(group, node, device):
    """Binary-level protobuf corruption."""
    # Start with a valid payload for corruption
    valid_metrics = [{"name": "fuzz/malformed/base", "datatype": 3, "int_value": 42}]
    try:
        valid_payload = PayloadBuilder.raw_payload(
            timestamp=int(time.time() * 1000), seq=0, raw_metrics=valid_metrics)
    except Exception:
        valid_payload = b"\x08\x00"  # minimal protobuf

    corruption_types = [
        "truncate_half", "truncate_random", "extra_bytes", "flip_bits",
        "all_zeros", "all_ff", "empty", "single_byte", "reversed", "duplicated",
    ]

    for corruption in corruption_types:
        desc = "Malformed protobuf: {} (base len={})".format(corruption, len(valid_payload))
        try:
            corrupted = PayloadBuilder.corrupt_bytes(valid_payload, corruption)
            topic = _build_topic(group, "DDATA", node, device)
            yield (topic, corrupted, desc)
        except Exception as _e:
            _gen_skip(_e)

    # Apply corruptions to NBIRTH, NDEATH, DBIRTH, DDEATH topics too
    for msg_type in ["NBIRTH", "NDEATH", "DBIRTH", "DDEATH"]:
        for corruption in ["truncate_half", "extra_bytes", "flip_bits", "empty"]:
            desc = "Malformed {} payload: {}".format(msg_type, corruption)
            try:
                corrupted = PayloadBuilder.corrupt_bytes(valid_payload, corruption)
                if msg_type in ("DBIRTH", "DDEATH"):
                    topic = _build_topic(group, msg_type, node, device)
                else:
                    topic = _build_topic(group, msg_type, node)
                yield (topic, corrupted, desc)
            except Exception as _e:
                _gen_skip(_e)

    # Specific malformed bytes
    special_payloads = [
        (b"\x00", "single null byte"),
        (b"\xff", "single 0xFF byte"),
        (b"\x00" * 1000, "1000 null bytes"),
        (b"\xff" * 1000, "1000 0xFF bytes"),
        (os.urandom(100), "100 random bytes"),
        (os.urandom(10000), "10000 random bytes"),
        (b"\x08\x80\x80\x80\x80\x80\x80\x80\x80\x80\x02", "overlong varint"),
        (b"\x0a\xff\xff\xff\xff\x0f", "varint with max length prefix"),
    ]
    for payload_bytes, label in special_payloads:
        desc = "Malformed raw payload: {}".format(label)
        topic = _build_topic(group, "DDATA", node, device)
        yield (topic, payload_bytes, desc)

    # Valid protobuf but wrong message class (Metric serialized as Payload)
    desc = "Malformed: Metric serialized as if it were a Payload"
    try:
        metric = sparkplug_b_pb2.Payload.Metric()
        metric.name = "fake_metric"
        metric.datatype = 3
        metric.int_value = 42
        topic = _build_topic(group, "DDATA", node, device)
        yield (topic, bytearray(metric.SerializeToString()), desc)
    except Exception as _e:
        _gen_skip(_e)

    # Payload.body with raw bytes (bypass metrics entirely)
    desc = "Malformed: Payload with body field, no metrics"
    try:
        payload_bytes = PayloadBuilder.raw_payload(
            timestamp=int(time.time() * 1000), body=os.urandom(256))
        topic = _build_topic(group, "DDATA", node, device)
        yield (topic, payload_bytes, desc)
    except Exception as _e:
        _gen_skip(_e)

    # Very large payload
    desc = "Malformed: very large payload (~1MB random metrics)"
    try:
        big_metrics = []
        for i in range(1000):
            big_metrics.append({
                "name": "fuzz/large/metric_{}".format(i),
                "datatype": 12,
                "string_value": "A" * 1000,
            })
        payload_bytes = PayloadBuilder.raw_payload(
            timestamp=int(time.time() * 1000), raw_metrics=big_metrics)
        topic = _build_topic(group, "DDATA", node, device)
        yield (topic, payload_bytes, desc)
    except Exception as _e:
        _gen_skip(_e)


def fuzz_topic_namespace(group, node, device):
    """Topic string fuzzing — malformed MQTT topics."""
    valid_payload_bytes = PayloadBuilder.raw_payload(
        timestamp=int(time.time() * 1000),
        raw_metrics=[{"name": "fuzz/topic/test", "datatype": 3, "int_value": 1}],
    )

    # Case variations
    for ns in ["SpBv1.0", "SPBV1.0", "spbv1.0", "SPBv1.0", "spBV1.0"]:
        desc = "Topic case variation: {}".format(ns)
        topic = "{}/{}/DDATA/{}/{}".format(ns, group, node, device)
        yield (topic, valid_payload_bytes, desc)

    # Wrong version numbers
    for ver in ["spBv2.0", "spBv1.1", "spBv0.9", "spBv99.99"]:
        desc = "Topic wrong version: {}".format(ver)
        topic = "{}/{}/DDATA/{}/{}".format(ver, group, node, device)
        yield (topic, valid_payload_bytes, desc)

    # Extra slashes
    slash_topics = [
        "spBv1.0//{}/DDATA/{}/{}".format(group, node, device),
        "spBv1.0/{}/DDATA//{}/{}".format(group, node, device),
        "spBv1.0/{}/DDATA/{}/{}//".format(group, node, device),
        "spBv1.0/{}/DDATA/{}/{}/".format(group, node, device),
        "/spBv1.0/{}/DDATA/{}/{}".format(group, node, device),
        "spBv1.0/{}/DDATA/{}/{}///extra".format(group, node, device),
    ]
    for topic in slash_topics:
        desc = "Topic extra slashes: {}".format(repr(topic)[:80])
        yield (topic, valid_payload_bytes, desc)

    # Missing components
    missing_topics = [
        "spBv1.0/DDATA/{}".format(node),  # no group
        "spBv1.0/{}/DDATA".format(group),  # no node
        "spBv1.0/{}/{}/{}".format(group, node, device),  # no msg_type
        "spBv1.0",  # namespace only
        "DDATA/{}/{}".format(node, device),  # no namespace or group
    ]
    for topic in missing_topics:
        desc = "Topic missing components: {}".format(repr(topic)[:80])
        yield (topic, valid_payload_bytes, desc)

    # Special characters in identifiers
    special_ids = [
        "group with spaces",
        "group/with/slashes",
        "group\x00null",
        "group+plus",
        "group#hash",
        "group$dollar",
        "node\ttab",
        "node\nnewline",
        "group<script>",
        "group'; DROP TABLE--",
        "A" * 1000,
        "A" * 10000,
        "\u00e9\u00e8\u00ea",  # UTF-8 accented chars
        "\u4e2d\u6587",  # Chinese characters
        "\U0001f600",  # emoji
    ]
    for sid in special_ids:
        desc = "Topic special group_id: {}".format(repr(sid)[:60])
        topic = "spBv1.0/{}/DDATA/{}/{}".format(sid, node, device)
        yield (topic, valid_payload_bytes, desc)

    for sid in special_ids[:8]:
        desc = "Topic special node_id: {}".format(repr(sid)[:60])
        topic = "spBv1.0/{}/DDATA/{}/{}".format(group, sid, device)
        yield (topic, valid_payload_bytes, desc)

    for sid in special_ids[:8]:
        desc = "Topic special device_id: {}".format(repr(sid)[:60])
        topic = "spBv1.0/{}/DDATA/{}/{}".format(group, node, sid)
        yield (topic, valid_payload_bytes, desc)

    # Empty components
    empty_topics = [
        "spBv1.0//DDATA/{}/{}".format(node, device),  # empty group
        "spBv1.0/{}/DDATA//{}".format(group, device),  # empty node
        "spBv1.0/{}/DDATA/{}/ ".format(group, node),    # space device
        "spBv1.0/{}/DDATA/{}/".format(group, node),     # empty device
    ]
    for topic in empty_topics:
        desc = "Topic empty component: {}".format(repr(topic)[:80])
        yield (topic, valid_payload_bytes, desc)

    # Invalid message types
    for msg in ["INVALID", "nbirth", "dData", "XBIRTH", "BIRTH", "DATA", "", "STATE"]:
        desc = "Topic invalid message type: {}".format(msg)
        topic = "spBv1.0/{}/{}/{}/{}".format(group, msg, node, device)
        yield (topic, valid_payload_bytes, desc)

    # Wildcard characters in topic (should be rejected by broker on publish)
    for topic in [
        "spBv1.0/+/DDATA/{}/{}".format(node, device),
        "spBv1.0/{}/DDATA/#".format(group),
        "spBv1.0/+/+/+/+",
    ]:
        desc = "Topic with wildcard chars: {}".format(repr(topic)[:80])
        yield (topic, valid_payload_bytes, desc)


# ---------------------------------------------------------------------------
# SparkplugFuzzer — main orchestration class
# ---------------------------------------------------------------------------

class SparkplugFuzzer:
    """Orchestrates the complete Sparkplug B fuzzing session."""

    def __init__(self, args):
        self.host = args.host
        # Default port depends on transport: 8883 for TLS, 1883 for plaintext.
        self.tls = bool(getattr(args, "tls", False))
        self.cafile = getattr(args, "cafile", None)
        self.insecure = bool(getattr(args, "insecure", False))
        self.port = args.port if args.port is not None else (8883 if self.tls else 1883)
        self.group_id = args.group
        self.node_id = args.node
        self.device_id = args.device
        self.username = args.username
        self.password = args.password
        self.categories = args.categories
        self.discovery_time = args.discovery_time
        self.delay = args.delay
        self.probe_anon_write = getattr(args, "probe_anon_write", False)
        self.request_rebirth = getattr(args, "request_rebirth", False)

        # Resolve --topology-diagram to an output path (args.output_dir is
        # already absolute by the time the fuzzer is constructed).
        td = getattr(args, "topology_diagram", None)
        if td == "__DEFAULT__":
            self.topology_path = os.path.join(args.output_dir, "topology.mmd")
        elif td:
            self.topology_path = td if os.path.isabs(td) else os.path.join(args.output_dir, td)
        else:
            self.topology_path = None

        self.logger = FuzzLogger(args.log_file, args.verbose)
        self.tracker = DeviceTracker(self.logger)
        self.client = None
        self.case_counter = 0
        self._connected = threading.Event()
        self._initial_connect = True
        self._own_topics = set()
        # Anon-write probe: detect redelivery of our probe publish back to our
        # own spBv1.0/# subscription (proof of accept+forward, unlike a PUBACK).
        self._authprobe_topic = None
        self._authprobe_seen = threading.Event()

        # Auth posture, populated during connect/discovery
        self.auth_provided = bool(self.username)
        self._discovery_rx_at_start = 0
        self._discovery_rx_at_end = 0
        self.auth_assessment = {
            "auth_provided": self.auth_provided,
            "anon_connect_accepted": None,    # set in _on_connect
            "anon_subscribe_accepted": None,  # set in discover()
            "anon_publish_accepted": None,    # set if probe runs
            "unauth_endpoints": [],           # populated in discover()
        }

    def _next_case_id(self, category):
        self.case_counter += 1
        return "{}-{:04d}".format(category.upper(), self.case_counter)

    def _publish(self, topic, payload_bytes, case_id, category, description):
        """Central publish — ALL publishes go through here for logging."""
        if not self._connected.wait(timeout=10):
            self.logger.log_event("PUBLISH_ERROR", {
                "case_id": case_id, "topic": topic,
                "error": "Not connected after 10s wait"})
            return
        self.logger.log_tx(case_id, category, topic, payload_bytes, description)
        try:
            info = self.client.publish(topic, payload_bytes, qos=0, retain=False)
        except (ValueError, TypeError) as e:
            # paho rejects wildcards (+/#), empty topics, and oversize topics
            # client-side with ValueError — this is expected during topic-fuzz.
            self.logger.log_event("PUBLISH_ERROR", {
                "case_id": case_id, "topic": topic,
                "error": "client_side_reject: {}".format(e)})
            return
        except Exception as e:
            self.logger.log_event("PUBLISH_ERROR", {
                "case_id": case_id, "topic": topic, "error": str(e)})
            return
        # Inspect the rc carried back on MQTTMessageInfo. rc=0 means queued;
        # NO_CONN / QUEUE_SIZE / etc. would otherwise be silent failures.
        rc = getattr(info, "rc", 0)
        if rc != 0:
            self.logger.log_event("PUBLISH_ERROR", {
                "case_id": case_id, "topic": topic,
                "error": "publish_rc={}".format(rc)})

    def _on_connect(self, client, userdata, flags, rc):
        if rc != 0:
            self.logger.log_event("CONNECT_FAIL", {"rc": rc})
            return
        # Record auth posture: connect with no credentials succeeded → broker
        # accepts anonymous CONNECTs.
        if not self.auth_provided:
            self.auth_assessment["anon_connect_accepted"] = True
            self.logger.log_event("AUTH_ANON_CONNECT_ACCEPTED", {
                "host": self.host, "port": self.port,
                "note": "Broker accepted CONNECT without username/password",
            })
        else:
            # Credentials were supplied, so anonymous CONNECT was never
            # exercised — don't imply the broker rejects it.
            self.auth_assessment["anon_connect_accepted"] = "not tested"
        self.logger.log_event("CONNECTED", {
            "host": self.host, "port": self.port,
            "auth_provided": self.auth_provided,
        })
        client.subscribe("spBv1.0/#", qos=0)
        client.subscribe("STATE/#", qos=0)

        # Re-establish Sparkplug presence after reconnection
        if not self._initial_connect:
            self.logger.log_event("RE_ESTABLISH_PRESENCE", {})
            try:
                topic, payload = PayloadBuilder.node_birth(
                    self.group_id, self.node_id)
                client.publish(topic, payload, qos=0, retain=False)
                topic, payload = PayloadBuilder.device_birth(
                    self.group_id, self.node_id, self.device_id)
                client.publish(topic, payload, qos=0, retain=False)
            except Exception as e:
                self.logger.log_event("RE_ESTABLISH_PRESENCE_FAIL",
                                      {"error": str(e)})
        self._initial_connect = False
        self._connected.set()

    def _on_message(self, client, userdata, msg):
        # Anon-write probe echo: the broker redelivered our probe publish,
        # proving it was accepted + forwarded. Consume it here so it doesn't
        # pollute the discovered-device tracker.
        if self._authprobe_topic and msg.topic == self._authprobe_topic:
            self._authprobe_seen.set()
            return
        # Filter out self-echo (our own fuzz messages reflected back)
        if msg.topic in self._own_topics:
            return
        self.logger.log_rx(msg.topic, msg.payload)
        self.tracker.process_message(msg.topic, msg.payload)

    def _on_disconnect(self, client, userdata, rc):
        self._connected.clear()
        self.logger.log_event("DISCONNECTED", {"rc": rc})
        if rc != 0:
            self.logger.log_event("UNEXPECTED_DISCONNECT", {"rc": rc, "reconnecting": True})
            try:
                client.reconnect()
            except Exception as e:
                self.logger.log_event("RECONNECT_FAIL", {"error": str(e)})

    def connect(self):
        """Establish MQTT connection with NDEATH as last-will."""
        death_payload = sparkplug.getNodeDeathPayload()
        death_topic = _build_topic(self.group_id, "NDEATH", self.node_id)
        death_bytes = bytearray(death_payload.SerializeToString())

        # paho-mqtt 2.x emits a DeprecationWarning unless we pin the callback
        # API version. Fall back to the no-arg constructor for 1.x.
        try:
            self.client = mqtt.Client(
                callback_api_version=mqtt.CallbackAPIVersion.VERSION1)
        except (AttributeError, TypeError):
            self.client = mqtt.Client()
        self.client.on_connect = self._on_connect
        self.client.on_message = self._on_message
        self.client.on_disconnect = self._on_disconnect

        if self.username:
            self.client.username_pw_set(self.username, self.password)

        if self.tls:
            # tls_set with ca_certs=None still uses the system trust store.
            self.client.tls_set(ca_certs=self.cafile)
            if self.insecure:
                self.client.tls_insecure_set(True)
                self.logger.log_event("TLS_INSECURE", {
                    "note": "Hostname/certificate verification disabled"})

        self.client.will_set(death_topic, death_bytes, qos=0, retain=False)
        self.client.connect(self.host, self.port, keepalive=60)
        self.client.loop_start()
        if not self._connected.wait(timeout=10):
            raise RuntimeError(
                "Failed to connect to {}:{} within 10s "
                "(check host/port/credentials)".format(self.host, self.port))

    def _request_rebirths(self, node_set):
        """Publish an NCMD Rebirth to each discovered node.

        A Sparkplug host requests a rebirth by writing `Node Control/Rebirth`
        = true to `spBv1.0/<group>/NCMD/<node>`; a well-behaved edge node then
        re-publishes its NBIRTH and all DBIRTHs. This recovers metric
        definitions the fuzzer would otherwise miss when it joins after the
        node's (non-retained) birth.
        """
        if not node_set:
            return
        print("Requesting rebirth from {} discovered node(s)...".format(len(node_set)))
        for (group, node) in sorted(node_set):
            try:
                payload = sparkplug.getCmdPayload()
                addMetric(payload, "Node Control/Rebirth", None,
                          MetricDataType.Boolean, True)
                topic = _build_topic(group, "NCMD", node)
                # Filter our own NCMD echo so it doesn't register as node traffic.
                self._own_topics.add(topic)
                self.client.publish(topic, bytearray(payload.SerializeToString()),
                                    qos=0, retain=False)
                self.logger.log_event("REBIRTH_REQUEST", {
                    "group": group, "node": node, "topic": topic})
            except Exception as e:
                self.logger.log_event("REBIRTH_REQUEST_ERROR", {
                    "group": group, "node": node, "error": str(e)})

    def discover(self):
        """Run discovery phase: listen for existing Sparkplug traffic."""
        self._discovery_rx_at_start = self.logger._rx_count
        self.logger.log_event("DISCOVERY_START", {
            "duration_seconds": self.discovery_time,
            "subscriptions": ["spBv1.0/#", "STATE/#"],
            "auth_provided": self.auth_provided,
        })
        print("Discovering network for {} seconds...".format(self.discovery_time))
        time.sleep(self.discovery_time)

        # Optional active step: ask discovered nodes to rebirth so we capture
        # the full NBIRTH/DBIRTH metric definitions. Sparkplug births are not
        # retained, so any node born before we connected is otherwise only
        # known through subsequent DATA (no metric definitions).
        if self.request_rebirth:
            node_set = set(self.tracker.nodes.keys()) | {
                (g, n) for (g, n, _d) in self.tracker.devices}
            self._request_rebirths(node_set)
            time.sleep(REBIRTH_SETTLE_SECONDS)

        targets = self.tracker.get_discovered_targets()
        self._discovery_rx_at_end = self.logger._rx_count
        rx_during_discovery = self._discovery_rx_at_end - self._discovery_rx_at_start

        self.logger.log_event("DISCOVERY_COMPLETE", {
            "groups": list(self.tracker.groups),
            "node_count": len(self.tracker.nodes),
            "device_count": len(self.tracker.devices),
            "host_apps": dict(self.tracker.host_apps),
            "targets": len(targets),
            "rx_during_discovery": rx_during_discovery,
        })
        if targets:
            print("Discovered {} targets:".format(len(targets)))
            for g, n, d in targets:
                if d:
                    print("  {}/{}/{}".format(g, n, d))
                else:
                    print("  {}/{}".format(g, n))
        else:
            print("No existing Sparkplug devices discovered.")

        self._evaluate_auth_posture(targets, rx_during_discovery)
        return targets

    def _evaluate_auth_posture(self, targets, rx_during_discovery):
        """Flag endpoints/topics that were observable without authentication.

        Uses only data already captured during the passive listen window.
        Optionally runs a QoS=1 publish probe if --probe-anon-write was set.
        """
        # Anonymous subscribe = we got Sparkplug/STATE traffic without creds
        if not self.auth_provided and rx_during_discovery > 0:
            self.auth_assessment["anon_subscribe_accepted"] = True
        elif not self.auth_provided:
            # Connected anonymously but heard no traffic — inconclusive
            self.auth_assessment["anon_subscribe_accepted"] = "inconclusive"
        else:
            # Credentials supplied — anonymous SUBSCRIBE was never exercised.
            self.auth_assessment["anon_subscribe_accepted"] = "not tested"

        # Build the unauth-endpoint list: every entity discovered during a
        # session where no credentials were supplied is, by definition,
        # readable without authentication.
        unauth = []
        if not self.auth_provided:
            for (g, n) in self.tracker.nodes:
                unauth.append({"kind": "node", "group": g, "node": n})
            for (g, n, d) in self.tracker.devices:
                unauth.append({"kind": "device", "group": g, "node": n, "device": d})
            for host_id, status in self.tracker.host_apps.items():
                unauth.append({"kind": "host_app", "host_id": host_id, "status": status})
        self.auth_assessment["unauth_endpoints"] = unauth

        # Optional active probe — single QoS=1 publish to a probe topic that
        # our own spBv1.0/# subscription already covers. A PUBACK alone is NOT
        # proof of acceptance: brokers PUBACK a QoS=1 message even when an ACL
        # denies it (the PUBACK acknowledges receipt, not authorization). So we
        # confirm acceptance by waiting for the broker to REDELIVER the message
        # back to us — only an accepted-and-forwarded publish does that.
        if self.probe_anon_write and not self.auth_provided:
            probe_topic = "spBv1.0/{}/NDATA/{}".format(
                self.group_id, self.node_id + "_authprobe")
            probe_payload = PayloadBuilder.raw_payload(
                timestamp=int(time.time() * 1000),
                raw_metrics=[{"name": "auth/probe", "datatype": 11,
                              "boolean_value": True}])
            self._authprobe_topic = probe_topic
            self._authprobe_seen.clear()
            try:
                info = self.client.publish(probe_topic, bytes(probe_payload),
                                           qos=1, retain=False)
                info.wait_for_publish(timeout=5)
                puback = bool(info.is_published())
                # Authorization is confirmed only by redelivery, not the PUBACK.
                accepted = self._authprobe_seen.wait(timeout=3)
                self.auth_assessment["anon_publish_accepted"] = accepted
                self.logger.log_event("AUTH_PROBE_RESULT", {
                    "topic": probe_topic,
                    "puback_received": puback,
                    "redelivered": accepted,
                    "accepted": accepted,
                    "note": ("accepted+forwarded (redelivered)" if accepted
                             else "no redelivery — ACL deny or broker did not "
                                  "forward (PUBACK alone is not acceptance)"),
                })
            except Exception as e:
                self.auth_assessment["anon_publish_accepted"] = False
                self.logger.log_event("AUTH_PROBE_ERROR", {"error": str(e)})
            finally:
                self._authprobe_topic = None

        self.logger.log_event("AUTH_ASSESSMENT", self.auth_assessment)
        self._print_auth_assessment()

    def _print_auth_assessment(self):
        a = self.auth_assessment
        print("\nAuthentication assessment:")
        print("  Credentials provided:       {}".format(a["auth_provided"]))
        print("  Anon CONNECT accepted:      {}".format(a["anon_connect_accepted"]))
        print("  Anon SUBSCRIBE accepted:    {}".format(a["anon_subscribe_accepted"]))
        if a["anon_publish_accepted"] is not None:
            print("  Anon PUBLISH accepted:      {}".format(a["anon_publish_accepted"]))
        if a["unauth_endpoints"]:
            print("  Endpoints observable without auth: {}".format(
                len(a["unauth_endpoints"])))
            for ep in a["unauth_endpoints"][:20]:
                if ep["kind"] == "host_app":
                    print("    [host]   {} ({})".format(ep["host_id"], ep["status"]))
                elif ep["kind"] == "node":
                    print("    [node]   {}/{}".format(ep["group"], ep["node"]))
                else:
                    print("    [device] {}/{}/{}".format(
                        ep["group"], ep["node"], ep["device"]))
            if len(a["unauth_endpoints"]) > 20:
                print("    ... and {} more".format(len(a["unauth_endpoints"]) - 20))

    def establish_presence(self):
        """Publish our own NBIRTH and DBIRTH to establish as a valid node."""
        # Build set of our own topics for self-echo filtering
        for mt in MESSAGE_TYPES:
            if MESSAGE_TYPES[mt]:
                self._own_topics.add(_build_topic(
                    self.group_id, mt, self.node_id, self.device_id))
            else:
                self._own_topics.add(_build_topic(
                    self.group_id, mt, self.node_id))

        topic, payload = PayloadBuilder.node_birth(self.group_id, self.node_id)
        self._publish(topic, payload, "SETUP-0001", "SETUP",
                      "Fuzzer NBIRTH - establishing node presence")
        time.sleep(0.1)

        topic, payload = PayloadBuilder.device_birth(
            self.group_id, self.node_id, self.device_id)
        self._publish(topic, payload, "SETUP-0002", "SETUP",
                      "Fuzzer DBIRTH - establishing device presence")
        time.sleep(0.1)

    def run_fuzz_category(self, category_name, generator_func):
        """Execute all fuzz cases from a generator."""
        self.logger.log_event("CATEGORY_START", {"category": category_name})
        print("Running fuzz category: {}".format(category_name))
        count = 0

        for topic, payload_bytes, description in generator_func(
                self.group_id, self.node_id, self.device_id):
            case_id = self._next_case_id(category_name)
            self._publish(topic, payload_bytes, case_id, category_name, description)
            count += 1
            if self.delay > 0:
                time.sleep(self.delay)

        self.logger.log_event("CATEGORY_COMPLETE", {
            "category": category_name, "cases_sent": count})
        print("  {} cases sent for '{}'".format(count, category_name))

    def run_targeted_fuzzing(self, targets):
        """Fuzz discovered devices: spoof births/deaths, send CMDs."""
        if not targets:
            return

        self.logger.log_event("TARGETED_START", {"target_count": len(targets)})
        print("Running targeted fuzzing against {} discovered targets...".format(len(targets)))

        for g, n, d in targets:
            # Skip our own node/device
            if g == self.group_id and n == self.node_id:
                continue

            # Spoof NDEATH for discovered node
            try:
                topic, payload = PayloadBuilder.node_death(g, n)
                case_id = self._next_case_id("TARGETED")
                self._publish(topic, payload, case_id, "TARGETED",
                              "Spoofed NDEATH for {}/{}".format(g, n))
                time.sleep(self.delay)
            except Exception as _e:
                _gen_skip(_e)

            # Spoof NBIRTH (impersonate discovered node)
            try:
                topic, payload = PayloadBuilder.node_birth(g, n)
                case_id = self._next_case_id("TARGETED")
                self._publish(topic, payload, case_id, "TARGETED",
                              "Spoofed NBIRTH for {}/{}".format(g, n))
                time.sleep(self.delay)
            except Exception as _e:
                _gen_skip(_e)

            if d:
                # Spoof DDEATH
                try:
                    topic, payload = PayloadBuilder.device_death(g, n, d)
                    case_id = self._next_case_id("TARGETED")
                    self._publish(topic, payload, case_id, "TARGETED",
                                  "Spoofed DDEATH for {}/{}/{}".format(g, n, d))
                    time.sleep(self.delay)
                except Exception as _e:
                    _gen_skip(_e)

                # Spoof DBIRTH
                try:
                    topic, payload = PayloadBuilder.device_birth(g, n, d)
                    case_id = self._next_case_id("TARGETED")
                    self._publish(topic, payload, case_id, "TARGETED",
                                  "Spoofed DBIRTH for {}/{}/{}".format(g, n, d))
                    time.sleep(self.delay)
                except Exception as _e:
                    _gen_skip(_e)

                # Send DCMD with fuzzed values for known metrics
                known_metrics = self.tracker.get_metric_definitions(g, n, d)
                for mdef in known_metrics:
                    if mdef.get("datatype") is None:
                        continue
                    dtype = mdef["datatype"]
                    type_info = ALL_METRIC_TYPES.get(dtype)
                    if not type_info or not type_info[2]:
                        continue
                    # Send DCMD with first boundary value for each known metric
                    val = type_info[2][0]
                    try:
                        ml = [{
                            "name": mdef.get("name"),
                            "alias": mdef.get("alias"),
                            "datatype": dtype,
                            "value": val,
                        }]
                        topic, payload = PayloadBuilder.device_cmd(g, n, d, ml)
                        case_id = self._next_case_id("TARGETED")
                        desc = "DCMD to {}/{}/{} metric={} val={}".format(
                            g, n, d, mdef.get("name") or mdef.get("alias"), repr(val)[:40])
                        self._publish(topic, payload, case_id, "TARGETED", desc)
                        time.sleep(self.delay)
                    except Exception as _e:
                        _gen_skip(_e)

            # Send NCMD with rebirth command
            try:
                ml = [{"name": "Node Control/Rebirth", "datatype": 11, "value": True}]
                topic, payload = PayloadBuilder.node_cmd(g, n, ml)
                case_id = self._next_case_id("TARGETED")
                self._publish(topic, payload, case_id, "TARGETED",
                              "NCMD Rebirth to {}/{}".format(g, n))
                time.sleep(self.delay)
            except Exception as _e:
                _gen_skip(_e)

        self.logger.log_event("TARGETED_COMPLETE", {"target_count": len(targets)})

    def write_topology_diagram(self):
        """Write a Mermaid diagram of the discovered Sparkplug topology.

        Renders broker -> group -> edge node -> device from what discovery
        captured, plus any host applications and the fuzzer's own injection
        node. Discovered nodes/devices are marked as fuzzed (targeted fuzzing
        exercises every discovered entity).
        """
        t = self.tracker

        def lbl(s):
            # Make text safe inside a Mermaid ["..."] label.
            return (str(s).replace('"', "'").replace("[", "(").replace("]", ")")
                    .replace("<", "").replace(">", ""))

        ids = {}

        def nid(prefix, key):
            if key not in ids:
                ids[key] = "{}{}".format(prefix, len(ids))
            return ids[key]

        groups = set(getattr(t, "groups", set()))
        groups |= {g for (g, _n) in t.nodes}
        groups |= {g for (g, _n, _d) in t.devices}

        lines = ["graph TD"]
        lines.append('    broker["MQTT broker<br/>{}:{}"]'.format(
            lbl(self.host), self.port))
        lines.append("    classDef fuzzed fill:#f8d7da,stroke:#b02a37,color:#000;")
        lines.append("    classDef hostapp fill:#cfe2ff,stroke:#084298,color:#000;")
        lines.append("    classDef inject fill:#fff3cd,stroke:#997404,color:#000;")

        fuzzed_ids = []
        for g in sorted(groups):
            gid = nid("g", ("group", g))
            lines.append('    broker --> {}["group: {}"]'.format(gid, lbl(g)))
            for (ng, nn), info in sorted(t.nodes.items()):
                if ng != g:
                    continue
                nidn = nid("n", ("node", ng, nn))
                born = "born" if info.get("born") else "seen"
                lines.append('    {} --> {}["node: {}<br/>{} · {} metrics"]'.format(
                    gid, nidn, lbl(nn), born, len(info.get("metrics", []))))
                fuzzed_ids.append(nidn)
                for (dg, dn, dd), dinfo in sorted(t.devices.items()):
                    if dg != g or dn != nn:
                        continue
                    didn = nid("d", ("device", dg, dn, dd))
                    lines.append('    {} --> {}["device: {}<br/>{} metrics"]'.format(
                        nidn, didn, lbl(dd), len(dinfo.get("metrics", []))))
                    fuzzed_ids.append(didn)

        host_ids = []
        for host_id, status in sorted(getattr(t, "host_apps", {}).items()):
            hidn = nid("h", ("host", host_id))
            lines.append('    broker --> {}["host app: {}<br/>{}"]'.format(
                hidn, lbl(host_id), lbl(status)))
            host_ids.append(hidn)

        # The fuzzer's own injection node (category fuzzing publishes here).
        inj = nid("inj", ("inject",))
        lines.append('    broker --> {}["fuzzer inject:<br/>{}/{}/{}"]'.format(
            inj, lbl(self.group_id), lbl(self.node_id), lbl(self.device_id)))

        if fuzzed_ids:
            lines.append("    class {} fuzzed;".format(",".join(fuzzed_ids)))
        if host_ids:
            lines.append("    class {} hostapp;".format(",".join(host_ids)))
        lines.append("    class {} inject;".format(inj))

        content = "\n".join(lines) + "\n"
        try:
            with open(self.topology_path, "w", encoding="utf-8") as fh:
                fh.write(content)
            print("Topology diagram: {}".format(self.topology_path))
            self.logger.log_event("TOPOLOGY_DIAGRAM_WRITTEN", {
                "path": self.topology_path,
                "groups": len(groups),
                "nodes": len(t.nodes),
                "devices": len(t.devices),
                "host_apps": len(getattr(t, "host_apps", {})),
            })
        except OSError as e:
            print("Could not write topology diagram: {}".format(e))
            self.logger.log_event("TOPOLOGY_DIAGRAM_ERROR", {"error": str(e)})

    def run(self):
        """Main execution flow."""
        print("=" * 60)
        print("Sparkplug B MQTT Security Fuzzer")
        print("Target: {}:{}".format(self.host, self.port))
        print("=" * 60)

        self.connect()
        targets = self.discover()
        self.establish_presence()

        # Map category names to generator functions
        category_map = collections.OrderedDict([
            ("boundary",      fuzz_boundary_values),
            ("string",        fuzz_string_injection),
            ("type_mismatch", fuzz_type_mismatches),
            ("sequence",      fuzz_sequence_numbers),
            ("timestamp",     fuzz_timestamps),
            ("alias",         fuzz_alias_collisions),
            ("orphan",        fuzz_orphaned_references),
            ("ordering",      fuzz_protocol_ordering),
            ("recursive",     fuzz_recursive_properties),
            ("dataset",       fuzz_dataset_inconsistencies),
            ("malformed",     fuzz_malformed_protobuf),
            ("topic",         fuzz_topic_namespace),
        ])

        if "all" in self.categories:
            selected = list(category_map.keys())
        else:
            selected = [c for c in self.categories if c in category_map]

        print("\nRunning {} fuzz categories...\n".format(len(selected)))
        for cat_name in selected:
            self.run_fuzz_category(cat_name, category_map[cat_name])

        # Targeted fuzzing against discovered devices
        self.run_targeted_fuzzing(targets)

        # Summary
        summary = self.logger.get_summary()
        print("\n" + "=" * 60)
        print("Fuzzing Complete")
        print("=" * 60)
        print("Total TX: {}".format(summary["total_tx"]))
        print("Total RX: {}".format(summary["total_rx"]))
        if summary["publish_errors"] > 0:
            print("Publish errors: {}".format(summary["publish_errors"]))
        print("By category:")
        for cat, count in sorted(summary["by_category"].items()):
            print("  {}: {}".format(cat, count))
        self._print_auth_assessment()
        print("Log file: {}".format(self.logger.log_file_path))

        if self.topology_path:
            self.write_topology_diagram()

        self.logger.log_event("FUZZING_COMPLETE", summary)
        self.client.disconnect()
        self.client.loop_stop()
        self.logger.close()


# ---------------------------------------------------------------------------
# CLI and entry point
# ---------------------------------------------------------------------------

def parse_args():
    parser = argparse.ArgumentParser(
        description="Sparkplug B MQTT Security Fuzzer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
Fuzz categories:
  boundary       Boundary values for all 19 metric data types
  string         String injection (empty, long, null bytes, format strings, XSS, SQLi)
  type_mismatch  Datatype field vs value field mismatches
  sequence       Sequence number manipulation (gaps, duplicates, rollover)
  timestamp      Timestamp anomalies (zero, max, far future/past)
  alias          Alias collisions, extremes, and undefined references
  orphan         References to non-existent nodes/devices/templates
  ordering       Protocol state machine violations (data before birth, etc.)
  recursive      Deeply nested PropertySet chains and mismatches
  dataset        DataSet structural violations (column/row mismatches)
  malformed      Binary-level protobuf corruption (truncate, flip, random)
  topic          Topic namespace fuzzing (case, slashes, special chars)
  all            Run all categories (default)

Examples:
  %(prog)s -H 10.0.1.30 -p 1883 -v
  %(prog)s -H broker.local -c boundary string malformed -l results.jsonl
  %(prog)s -H 192.168.1.100 --discovery-time 30 --delay 0.5 -vv

Monitor traffic:
  mosquitto_sub -h <host> -p 1883 -t 'spBv1.0/#' -F '%%I %%t %%x'
""",
    )

    parser.add_argument("-H", "--host", default="localhost",
                        help="MQTT broker host (default: localhost)")
    parser.add_argument("-p", "--port", type=int, default=None,
                        help="MQTT broker port (default: 1883, or 8883 if --tls)")
    parser.add_argument("-u", "--username", default=None,
                        help="MQTT username (or set MQTT_USERNAME env var)")
    parser.add_argument("-P", "--password", default=None,
                        help="MQTT password (or set MQTT_PASSWORD env var; "
                             "use '-' to read from stdin/getpass)")
    parser.add_argument("--tls", action="store_true",
                        help="Connect over TLS (default port 8883 if -p unset)")
    parser.add_argument("--cafile", default=None,
                        help="CA bundle for TLS server verification")
    parser.add_argument("--insecure", action="store_true",
                        help="Skip TLS hostname/certificate verification "
                             "(testing only)")
    parser.add_argument("-g", "--group", default="Sparkplug B Devices",
                        help="Sparkplug group ID for fuzzer node (default: 'Sparkplug B Devices')")
    parser.add_argument("-n", "--node", default="FuzzNode",
                        help="Sparkplug node ID for fuzzer (default: FuzzNode)")
    parser.add_argument("-d", "--device", default="FuzzDevice",
                        help="Sparkplug device ID for fuzzer (default: FuzzDevice)")
    parser.add_argument("-c", "--categories", nargs="+", default=["all"],
                        metavar="CAT",
                        help="Fuzz categories to run (default: all)")
    parser.add_argument("--discovery-time", type=int, default=10,
                        help="Seconds to listen for network discovery (default: 10)")
    parser.add_argument("--delay", type=float, default=0.1,
                        help="Delay between fuzz messages in seconds (default: 0.1)")
    parser.add_argument("-l", "--log", dest="log_file",
                        default="sparkplug_fuzz.jsonl",
                        help="Output log file name. If a relative path, it lands "
                             "inside --output-dir. Absolute paths are honored as-is. "
                             "(default: sparkplug_fuzz.jsonl)")
    parser.add_argument("--output-dir", default=None,
                        help="Per-run output directory. Created if absent. "
                             "Default: ./sparkplug-runs/<UTC-timestamp>_<sanitized-host>/")
    parser.add_argument("-v", "--verbose", action="count", default=0,
                        help="Increase verbosity (-v info, -vv debug)")
    parser.add_argument("--probe-anon-write", action="store_true",
                        help="During discovery, send one QoS=1 probe publish "
                             "to confirm whether the broker accepts "
                             "unauthenticated PUBLISH (default: off)")
    parser.add_argument("--request-rebirth", action="store_true",
                        help="After the passive listen window, publish an NCMD "
                             "Rebirth to each discovered node so it re-sends its "
                             "(non-retained) NBIRTH/DBIRTH. Captures full "
                             "node/device metrics missed when the fuzzer joins "
                             "after a birth. ACTIVE step — off by default.")
    parser.add_argument("--setup", action="store_true",
                        help="Install dependencies and set up Sparkplug B modules, then exit")
    parser.add_argument("--tahu-path", default=None,
                        help="Path to a local clone of https://github.com/eclipse/tahu "
                             "(or its python/core dir). Used by --setup in air-gapped "
                             "environments instead of git clone. The local source is "
                             "never deleted on cleanup.")
    parser.add_argument("--extra-string-payloads", default=None, metavar="FILE",
                        help="File with additional string-injection payloads "
                             "(one per line, UTF-8). Appended to the built-in "
                             "STRING_FUZZ_VALUES — does not replace them. Use for "
                             "Shellshock, Log4j JNDI, custom regex-bypass corpora, "
                             "etc. Max 10 MB / 10,000 payloads.")
    parser.add_argument("--topology-diagram", nargs="?", const="__DEFAULT__",
                        default=None, metavar="FILE",
                        help="After the run, write a Mermaid diagram of the "
                             "discovered Sparkplug topology (broker -> group -> "
                             "node -> device), marking fuzzed entities. Bare "
                             "flag writes topology.mmd in the output dir; give a "
                             "path to override (relative paths land in the output dir).")

    return parser.parse_args()


def _resolve_output_paths(args):
    """Resolve args.output_dir + args.log_file into final paths.

    If args.output_dir is unset, builds ./sparkplug-runs/<UTC-ts>_<host>/.
    Sanitizes host (replaces non-alphanumeric chars with _) so brokers
    addressed by IPv6 / weird characters don't break path resolution.

    If args.log_file is relative, it lands inside output_dir. Absolute paths
    are honored as-is (the output directory is still created so additional
    artifacts can be dropped there).

    Timestamp resolution is per-second so two back-to-back runs in the same
    minute don't share an output dir — that previously caused the second
    run to overwrite the first run's JSONL log silently."""
    if args.output_dir:
        output_dir = os.path.abspath(os.path.expanduser(args.output_dir))
    else:
        # Use tz-aware datetime (Python 3.2+) instead of deprecated utcnow().
        ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d_%H%M%S")
        sanitized_host = re.sub(r"[^A-Za-z0-9_.-]", "_", args.host)
        output_dir = os.path.abspath(os.path.join("sparkplug-runs", f"{ts}_{sanitized_host}"))
    os.makedirs(output_dir, exist_ok=True)

    log_path = args.log_file
    if not os.path.isabs(log_path):
        log_path = os.path.join(output_dir, log_path)

    args.output_dir = output_dir
    args.log_file = log_path
    return output_dir, log_path


def main():
    args = parse_args()

    # Handle --setup: install deps and exit
    if args.setup:
        run_setup(tahu_path=args.tahu_path)
        sys.exit(0)

    # Check dependencies before importing
    missing = _check_dependencies()
    if missing:
        print("Missing dependencies: {}".format(", ".join(missing)))
        print("Run: python3 {} --setup".format(sys.argv[0]))
        sys.exit(1)

    _import_dependencies()

    # Resolve credentials: env vars fill in when CLI flags are absent,
    # and -P "-" reads the password from stdin without echo.
    if args.username is None:
        env_user = os.environ.get("MQTT_USERNAME")
        if env_user:
            args.username = env_user
    if args.password is None:
        env_pass = os.environ.get("MQTT_PASSWORD")
        if env_pass is not None:
            args.password = env_pass
    if args.password == "-":
        args.password = getpass.getpass("MQTT password: ")

    # Validate categories
    valid_cats = FUZZ_CATEGORIES + ["all"]
    for cat in args.categories:
        if cat not in valid_cats:
            print("Unknown category '{}'. Valid: {}".format(cat, ", ".join(valid_cats)))
            sys.exit(1)

    # Resolve output dir + log path
    output_dir, log_path = _resolve_output_paths(args)
    print(f"[+] Output dir: {output_dir}")
    print(f"[+] Fuzz log: {log_path}")

    # Extend STRING_FUZZ_VALUES with any user-supplied corpus before instantiating
    # the fuzzer; the string-category iterators capture STRING_FUZZ_VALUES by
    # reference, so extending in place is observed by all later reads.
    if args.extra_string_payloads:
        try:
            extras = _load_extra_string_payloads(args.extra_string_payloads)
        except FileNotFoundError:
            print(f"[!] --extra-string-payloads: file not found: {args.extra_string_payloads}")
            sys.exit(1)
        except (ValueError, UnicodeDecodeError) as e:
            print(f"[!] --extra-string-payloads: {e}")
            sys.exit(1)
        STRING_FUZZ_VALUES.extend(extras)
        print(f"[+] Extra string payloads: loaded {len(extras)} from {args.extra_string_payloads}")

    fuzzer = SparkplugFuzzer(args)
    try:
        fuzzer.run()
    except KeyboardInterrupt:
        print("\nInterrupted. Shutting down...")
        fuzzer.logger.log_event("INTERRUPTED", {})
        if fuzzer.client:
            fuzzer.client.disconnect()
            fuzzer.client.loop_stop()
        fuzzer.logger.close()
    except Exception as e:
        print("Fatal error: {}".format(e))
        logging.exception("Fatal error")
        if fuzzer.client:
            fuzzer.client.disconnect()
            fuzzer.client.loop_stop()
        fuzzer.logger.close()
        sys.exit(1)


if __name__ == "__main__":
    main()
