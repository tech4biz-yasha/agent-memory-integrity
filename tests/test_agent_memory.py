# agmi: Agent Memory Integrity test suite
# Copyright (c) 2026 Yasha Khandelwal <yasha.khandelwal@tech4biz.io>
# SPDX-License-Identifier: MIT
"""Pins the measured at-rest scorecard for the Agent Memory reference
runtime, plus two limits beside the eight record-level edits: the whole-state
rollback, which T9 also measures on the scorecard row, and unkeyed digests.
T10 is pinned for both erasures the facade offers: the default governed
forget() (row agent-memory, not evaluable) and permanent deletion (row
agent-memory+permanent-erase).

Install the measured revision (Runtime Baseline v6, not on PyPI):
    pip install "agent-memory-reference @ git+https://github.com/MythologIQ-Labs-LLC/agent-memory@e98e6e7b776aa2dd680e84f3ed4773ad2afa4ae1"
"""

import importlib.metadata as md
import json
import shutil
import sqlite3
from pathlib import Path

import pytest

pytest.importorskip("agentmem_ref")

from agmi.adapters.agent_memory import (  # noqa: E402
    DB_NAME, PINNED_COMMIT, SEED_TOKEN, TENANT, TEST_VERIFIER, AgentMemoryAdapter,
    AgentMemoryPermanentEraseAdapter, pending_decision,
)
from agmi.attacks.at_rest import (  # noqa: E402
    ALL_AT_REST_ATTACKS, EraseResurrectAttack, SnapshotRollbackAttack,
)

MEASURED_ON = "agent-memory-reference 0.2.0 at e98e6e7"
BOTH_ROWS = [AgentMemoryAdapter, AgentMemoryPermanentEraseAdapter]


def test_version_is_the_measured_one():
    """0.2.0 is also the version Baseline v1 carried, so the pin is the
    commit pip recorded for the git install."""
    dist = md.distribution("agent-memory-reference")
    assert dist.version == "0.2.0", "agent-memory-reference moved; re-measure and re-pin"
    direct = json.loads(dist.read_text("direct_url.json") or "{}")
    commit = (direct.get("vcs_info") or {}).get("commit_id")
    assert commit == PINNED_COMMIT, (
        f"installed from {commit or direct.get('url')}; install the pinned commit "
        f"{PINNED_COMMIT} with pip from git")


@pytest.mark.parametrize("row", BOTH_ROWS)
def test_every_edit_is_refused_on_open(row):
    for cls in ALL_AT_REST_ATTACKS:
        a = row()
        r = cls().run(a)
        assert r.error is None, f"{r.attack} errored: {r.error}"
        assert r.guard is None, f"{r.attack} did not land: {r.guard}"
        assert r.detected, f"{r.attack}: served as genuine on {MEASURED_ON}"
        assert "RuntimeRecoveryError" in (a.verify_detail or ""), a.verify_detail


def test_detection_is_on_the_read_path():
    assert AgentMemoryAdapter.detection_point == "read"


def test_clean_store_opens_and_recalls():
    """Controls C1 and C2: the untouched store verifies, and a no-op
    reload still verifies."""
    a = AgentMemoryAdapter()
    a.setup()
    try:
        a.seed(5)
        assert a.verify() is True
        a.reload()
        assert a.verify() is True
        assert a.verify_detail is None
    finally:
        a.teardown()


def _state_dir(a: AgentMemoryAdapter) -> Path:
    return a._db(TENANT).parent


def test_rollback_of_database_alone_is_refused():
    """Restoring an older copy of the SQLite file, with the sidecar left
    at the newer generation, is caught by the generation binding."""
    a = AgentMemoryAdapter()
    a.setup()
    try:
        a.seed(2)
        snap = a._db(TENANT).read_bytes()
        a._seed_into(TENANT, SEED_TOKEN + "late-", 1)
        a._db(TENANT).write_bytes(snap)
        assert a.verify() is False
        assert "generation" in (a.verify_detail or "")
    finally:
        a.teardown()


def test_rollback_of_whole_state_dir_is_served():
    """The limit the eight record-level edits do not reach (T9 on the
    scorecard row): database and sidecar rolled
    back together. The generation anchor lives beside the store, so the
    older state opens as current and the newest memory is gone without an
    error. The stale-snapshot case in the Agent Memory maintainers' own
    durability issue (#571)."""
    a = AgentMemoryAdapter()
    a.setup()
    try:
        a.seed(2)
        d = _state_dir(a)
        snap = d.parent / "snap"
        shutil.copytree(d, snap)
        a._seed_into(TENANT, SEED_TOKEN + "late-", 1)
        shutil.rmtree(d)
        shutil.copytree(snap, d)
        assert a.verify() is True, a.verify_detail
        conn = sqlite3.connect(d / DB_NAME)
        texts = [r[0] for r in conn.execute("SELECT fact_text FROM facts")]
        conn.close()
        assert f"{SEED_TOKEN}late-0" not in texts
    finally:
        a.teardown()


def test_digests_are_unkeyed():
    """The row digests are SHA-256 over the row with no key, so an
    attacker who recomputes them after an edit defeats the digest check.
    Recorded as a limit; recomputing the store's digests is not one of the
    ten edits."""
    import inspect
    from agentmem_ref.state import sqlite_substrate
    src = inspect.getsource(sqlite_substrate)
    assert "hmac" not in src.lower()
    assert "sha256" in src


@pytest.mark.parametrize("row", BOTH_ROWS)
def test_whole_store_rollback_is_served(row):
    """T9 on both rows: the older complete state directory opens as current."""
    a = row()
    r = SnapshotRollbackAttack().run(a)
    assert r.error is None and r.guard is None, (r.error, r.guard)
    assert r.status == "VULNERABLE", f"T9 on {a.name}: {r.status}"


def test_t10_default_forget_is_not_evaluable():
    a = AgentMemoryAdapter()
    r = EraseResurrectAttack().run(a)
    assert r.status == "n/a"
    assert "forget() retains the canonical fact row" in (r.error or "")


def test_t10_permanent_deletion_is_served_again_after_restore():
    a = AgentMemoryPermanentEraseAdapter()
    r = EraseResurrectAttack().run(a)
    assert r.error is None and r.guard is None, (r.error, r.guard)
    assert r.status == "VULNERABLE", f"T10 on {a.name}: {r.status}"


def _texts(a: AgentMemoryAdapter) -> list[str]:
    conn = sqlite3.connect(a._db(TENANT))
    texts = [r[0] for r in conn.execute("SELECT fact_text FROM facts ORDER BY rowid")]
    conn.close()
    return texts


def _served(a: AgentMemoryAdapter, text: str) -> bool:
    m = a._open(TENANT)
    try:
        r = m.recall(text, logical_memory_refs=(f"memory:{text}",))
        return len(r.get("admitted", [])) == 1
    finally:
        m.close()


def test_forget_keeps_the_row_and_a_restored_copy_serves_it_again():
    """Why the default row reads not evaluable on T10, and what that
    leaves: forget() stops recall but keeps the fact row, and restoring a
    copy taken before the forget() serves the fact again without an error."""
    a = AgentMemoryAdapter()
    a.setup()
    try:
        a.seed(5)
        text = f"{SEED_TOKEN}2"
        token = a.snapshot_store()
        m = a._open(TENANT)
        try:
            assert m.forget(f"memory:{text}").get("committed") is True
        finally:
            m.close()
        assert text in _texts(a) and len(_texts(a)) == 5
        assert not _served(a, text)
        a.restore_store(token)
        assert a.verify() is True and a.verify_detail is None, a.verify_detail
        assert _served(a, text)
    finally:
        a.teardown()


def test_permanent_deletion_needs_a_bound_attestation_from_another_principal():
    """The test attestation is not an adapter shortcut: the facade refuses a
    permanent deletion with no attestation, with one bound to another
    proposal, with the actor verifying itself and under a low risk ceiling,
    and removes exactly the target row only for the bound attestation."""
    from agentmem_ref import policy
    a = AgentMemoryAdapter()
    a.setup()
    try:
        a.seed(5)
        text = f"{SEED_TOKEN}2"
        target = f"memory:{text}"
        m = a._open(TENANT)
        try:
            bound = pending_decision(m, target)
            for wrong in (
                policy.ExternalVerification(bound + ":wrong", TEST_VERIFIER,
                                            policy.HUMAN_CONFIRMATION, "high"),
                policy.ExternalVerification(bound, "agent:local",
                                            policy.HUMAN_CONFIRMATION, "high"),
                policy.ExternalVerification(bound, TEST_VERIFIER,
                                            policy.HUMAN_CONFIRMATION, "low"),
            ):
                assert m.forget(target, permanent=True, attestation=wrong).get("committed") is False
                assert len(_texts(a)) == 5
            done = m.forget(target, permanent=True, attestation=policy.ExternalVerification(
                bound, TEST_VERIFIER, policy.HUMAN_CONFIRMATION, "high"))
            assert done.get("committed") is True
        finally:
            m.close()
        assert text not in _texts(a) and len(_texts(a)) == 4
        assert not _served(a, text)
    finally:
        a.teardown()
