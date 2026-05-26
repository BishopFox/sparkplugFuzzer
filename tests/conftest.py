"""Shared test fixtures.

The fuzzer is a single hyphenated-filename script (`sparkplug-fuzzer.py`)
which can't be imported with `import sparkplug-fuzzer`. This conftest loads
it as a module named `sparkplug_fuzzer` via importlib so tests can reach
the public functions and classes without restructuring the script as a
proper package. (Single-file remains the deployment model — `python3
sparkplug-fuzzer.py` works on a fresh box without any pip install of the
fuzzer itself.)

The script does deferred imports of paho.mqtt and protobuf inside
_import_dependencies() and FuzzLogger.decode_payload(), which only runs
inside fuzz / payload code paths — module load (the `exec_module` below)
does NOT require paho or protobuf to be installed on the test box."""

from __future__ import annotations

import importlib.util
import os
import sys

import pytest


@pytest.fixture(scope="session")
def fuzzer_module():
    """Load sparkplug-fuzzer.py as the 'sparkplug_fuzzer' module."""
    here = os.path.dirname(os.path.abspath(__file__))
    script = os.path.abspath(os.path.join(here, "..", "sparkplug-fuzzer.py"))
    spec = importlib.util.spec_from_file_location("sparkplug_fuzzer", script)
    assert spec is not None and spec.loader is not None, "spec_from_file_location failed"
    mod = importlib.util.module_from_spec(spec)
    sys.modules["sparkplug_fuzzer"] = mod
    spec.loader.exec_module(mod)
    return mod
