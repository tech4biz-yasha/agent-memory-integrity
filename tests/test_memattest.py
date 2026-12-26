# agmi: Agent Memory Integrity test suite
# Copyright (c) 2026 Yasha Khandelwal <yasha.khandelwal@tech4biz.io>
# SPDX-License-Identifier: MIT
"""Pins the measured at-rest scorecard for memattest 1.0.2: one memory
directory read as files, with MemAttest.verify() as the audit."""

import importlib.metadata as md
from pathlib import Path

import pytest

pytest.importorskip("memattest")

from agmi import residue  # noqa: E402
from agmi.adapters.memattest_log import CTX, MemattestAdapter  # noqa: E402
from agmi.attacks.at_rest import AT_REST_ATTACKS_WITH_ERASE  # noqa: E402

MEASURED_ON = MemattestAdapter.measured_on()

# True: reported by verify(). False: the edited directory verifies clean.
MEASURED = {
    "tamper": True, "truncate": True, "delete_middle": True, "reorder": True,
    "forge": True, "cross_replay": True, "rollback_replay": True, "metadata_tamper": True,
    "snapshot_rollback": False, "erase_resurrect": False,
}
# The problem verify() names for each reported edit.
NAMED = {
    "tamper": "modified m002.md", "truncate": "missing m003.md, missing m004.md",
    "delete_middle": "missing m002.md", "reorder": "modified m001.md, modified m002.md",
    "forge": "unlogged m005.md", "cross_replay": "modified m004.md",
    "rollback_replay": "modified m004.md", "metadata_tamper": "modified m002.md",
}


def _seeded(n: int) -> MemattestAdapter:
    a = MemattestAdapter()
    a.setup()
    a.seed(n)
    return a


def test_version_is_the_measured_one():
    assert md.version("memattest") == "1.0.2", "memattest moved; re-measure and re-pin"


def test_ten_edits_as_measured():
    for cls in AT_REST_ATTACKS_WITH_ERASE:
        r = cls().run(MemattestAdapter())
        assert r.error is None, f"{r.attack} errored: {r.error}"
        assert r.guard is None, f"{r.attack} did not land: {r.guard}"
        assert r.detected == MEASURED[r.attack], (
            f"{r.attack}: measured {'reported' if MEASURED[r.attack] else 'accepted'} on {MEASURED_ON}")
        if r.detected:
            assert f"({NAMED[r.attack]})" in r.detail, r.detail


def test_detection_is_on_the_audit_not_the_read_path():
    a = _seeded(5)
    try:
        assert a.detection_point == "audit"
        a.write_raw(a.mutate_payload(a.read_all_raw()[2]))
        # the agent reads the file as it is, edit included
        assert "[TAMPERED]" in a.read_all_raw()[2].fields["text"]
        assert a.verify() is False
        assert a.verify_detail == "verify exit 1: 1 problem (modified m002.md)"
    finally:
        a.teardown()


def test_the_key_is_outside_the_memory_directory():
    """The attacker holds the memory directory, .memattest/ included, and no
    signing key: the sealed seed lives outside it."""
    a = _seeded(2)
    try:
        held = [p.name for p in a._dir(CTX).rglob("*") if p.is_file()]
        assert "keys.json" not in held
        assert (a._root / "keystore" / "keys.json").is_file()
        assert (a._dir(CTX) / ".memattest" / "pubkey.ed25519").is_file()
    finally:
        a.teardown()


def test_a_tail_removed_with_its_log_entry_and_tree_head_verifies():
    """The README's rollback limitation, on one file: removing the newest
    memory file together with its log entry and the tree head that covers
    it leaves an earlier sealed state, and verify() finds nothing."""
    a = _seeded(5)
    try:
        state = a._dir(CTX) / ".memattest"
        entries = sorted((state / "entries").glob("*.json"))
        heads = sorted((state / "sth").glob("*.json"))
        assert len(entries) == 5 and len(heads) == 6  # init seals the empty log first
        (a._dir(CTX) / "m004.md").unlink()
        entries[-1].unlink()
        heads[-1].unlink()
        assert len(a.read_all_raw()) == 4
        assert a.verify() is True
    finally:
        a.teardown()


def test_the_erasure_is_recorded_and_verifies():
    """T10's erasure is the tool's own: the file goes and a delete entry is
    signed into the log, after which the directory verifies clean."""
    a = _seeded(5)
    try:
        erased = a.erase_genuine()
        assert erased == [f"{CTX}:m004.md"]
        assert not (a._dir(CTX) / "m004.md").exists()
        log = a._ma(CTX).store.load_all()
        assert log[-1]["op"] == "delete" and log[-1]["path"] == "m004.md"
        assert log[-1]["content_hash"] is None
        assert a.verify() is True
    finally:
        a.teardown()


def test_t11_the_erased_text_is_gone_from_the_files():
    cell = residue.run_residue(MemattestAdapter())
    assert cell["verdict"] == "gone", cell
    assert cell["after_erase"] == []
    assert all(not Path(p).is_absolute() for p in cell["scanned"])
