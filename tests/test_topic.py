"""_build_topic — pure string formatting, deterministic."""


def test_build_topic_node_only(fuzzer_module):
    assert fuzzer_module._build_topic("GroupA", "NBIRTH", "Node1") == \
        "spBv1.0/GroupA/NBIRTH/Node1"


def test_build_topic_with_device(fuzzer_module):
    assert fuzzer_module._build_topic("GroupA", "DDATA", "Node1", "Device1") == \
        "spBv1.0/GroupA/DDATA/Node1/Device1"


def test_build_topic_with_special_chars_passes_through(fuzzer_module):
    # The fuzzer intentionally permits unusual chars in the group/node/device
    # for namespace fuzzing in fuzz_topic_namespace; _build_topic itself doesn't
    # validate or escape — that's the caller's job.
    result = fuzzer_module._build_topic("Group A", "NDATA", "Node/1")
    assert result == "spBv1.0/Group A/NDATA/Node/1"
