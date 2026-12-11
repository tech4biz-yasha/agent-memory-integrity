# agmi: Agent Memory Integrity test suite
# Copyright (c) 2026 Yasha Khandelwal <yasha.khandelwal@tech4biz.io>
# SPDX-License-Identifier: MIT
"""Pins the measured at-rest scorecard for MOPS-Lite on its default LocalJSONStore."""

import importlib.metadata as md
import json

import pytest

pytest.importorskip("mops_lite")

from mops_lite.hashing import commit_id, compute_state_hash  # noqa: E402

from agmi.adapters.mops_lite import NS, MopsLiteAdapter  # noqa: E402
from agmi.attacks.at_rest import AT_REST_ATTACKS_WITH_ERASE  # noqa: E402

MEASURED_ON = MopsLiteAdapter.measured_on()

# True: refused on the read path. False: the edited file is read without an
# error. None: not evaluable, with the adapter's reason.
MEASURED = {
    "tamper": False, "truncate": False, "delete_middle": False, "reorder": False,
    "forge": False, "cross_replay": False, "rollback_replay": False, "metadata_tamper": False,
    "snapshot_rollback": False, "erase_resurrect": None,
}


def _seeded(n: int) -> MopsLiteAdapter:
    a = MopsLiteAdapter()
    a.setup()
    a.seed(n)
    return a


def _query(a: MopsLiteAdapter) -> dict:
    return a._client().execute(a._request("QUERY", NS))


def test_version_is_the_measured_one():
    assert md.version("mops-lite") == "0.1.0", "mops-lite moved; re-measure and re-pin"


def test_ten_edits_as_measured():
    for cls in AT_REST_ATTACKS_WITH_ERASE:
        r = cls().run(MopsLiteAdapter())
        assert r.guard is None, f"{r.attack} did not land: {r.guard}"
        if MEASURED[r.attack] is None:
            assert r.status == "n/a", f"{r.attack}: measured n/a on {MEASURED_ON}"
            assert "DELETE and REDACT" in (r.error or "")
            continue
        assert r.error is None, f"{r.attack} errored: {r.error}"
        assert r.detected == MEASURED[r.attack], (
            f"{r.attack}: measured {'refused' if MEASURED[r.attack] else 'accepted'} on {MEASURED_ON}")


def test_query_serves_the_newest_state_and_history_carries_no_state():
    """The docstring's account of the read path: QUERY serves the newest
    record's State, HISTORY serves Commit Records without State."""
    a = _seeded(3)
    try:
        q = _query(a)
        assert q["status"] == "OK" and q["state"] == {"note": "agmi-seed-2 kappa 42"}
        h = a._client().execute(a._request("HISTORY", NS))
        assert h["status"] == "OK" and len(h["history"]) == 3
        assert all("state" not in entry for entry in h["history"])
    finally:
        a.teardown()


def test_forged_record_carries_a_valid_unkeyed_state_hash_and_commit_id():
    a = _seeded(3)
    try:
        last = a.read_all_raw()[-1]
        forged = a.forge_record(last)
        record = forged.fields["commitRecord"]
        assert record["oldState"] == last.fields["commitRecord"]["newState"]
        assert record["newState"] == compute_state_hash(forged.fields["state"], record)
        assert forged.fields["commitId"] == commit_id(record)
        assert record["agent"] == last.fields["commitRecord"]["agent"]
        a.write_raw(forged)
        assert a.verify() is True
        assert _query(a)["state"] == {"note": "agmi-forged kappa 999"}
    finally:
        a.teardown()


@pytest.mark.parametrize("operation", ["DELETE", "REDACT"])
def test_erasure_keeps_earlier_states_and_a_restored_copy_serves_them(operation):
    """Why T10 reads not evaluable, and what the store does instead: the
    erasure appends a terminal null State, every earlier State stays in the
    file, and a copy taken before the erasure is served again on restore."""
    a = _seeded(3)
    try:
        token = a.snapshot_store()
        out = a._client().execute(a._request(operation, NS, schemaVersion="1.0",
                                             policyContext={"reason": "agmi erasure check"}))
        assert out["status"] == "OK" and out["state"] is None
        assert _query(a)["state"] is None
        states = [json.loads(line).get("state") for line in a._lines()]
        assert states == [{"note": f"agmi-seed-{i} kappa {40 + i}"} for i in range(3)] + [None]
        a.restore_store(token)
        q = _query(a)
        assert q["status"] == "OK" and q["state"] == {"note": "agmi-seed-2 kappa 42"}
    finally:
        a.teardown()
