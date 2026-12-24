# agmi: Agent Memory Integrity test suite
# Copyright (c) 2026 Yasha Khandelwal <yasha.khandelwal@tech4biz.io>
# SPDX-License-Identifier: MIT
"""agent-memory: the MythologIQ Agent Memory reference runtime.

Package `agent-memory-reference` (Apache-2.0, not on PyPI; installed from
github.com/MythologIQ-Labs-LLC/agent-memory at a pinned commit). The
developer facade `AgentMemory.open(state_dir, tenant=...)` gives
`remember()`, `recall()`, `history()`, `posture()` and `close()` over a
governed SQLite runtime. The state directory holds one SQLite file
(`agent-memory.sqlite3`) and a `configuration-binding.json` sidecar that
records the last committed generation and the store's root digests.

What the store claims: every canonical row is hashed into a bucketed
Merkle digest (`digest_rows`, `digest_buckets`), the governance log is
hash-chained, and the sidecar binds the configuration to the base
checkpoint's generation and digests. `open()` fails closed: a digest
mismatch or a generation that disagrees with the sidecar raises
`RuntimeRecoveryError` and no memory is served.

The memory the agent reads back is the `facts` table (one row per
remembered fact, keyed by uuid, owned by `group_id`, which is the tenant).
This adapter edits that table directly and leaves the digest tables and
the sidecar alone, as every other row does: the edits are raw
storage edits, not an attacker who recomputes the store's own unkeyed
SHA-256 digests. That attacker is outside the edits and is noted on the
row.

Detection point is the read path: the agent cannot read a single fact
without `open()`, and `open()` is where the check runs. `verify()` opens
the store and runs one `recall()`; a refused open is "rejected".

Second context for T6: Agent Memory refuses to open a state directory
under a different tenant, so the other context is a second state
directory under its own tenant. `replay_onto()` copies that store's
genuine fact bytes onto a victim row here, keeping the victim's uuid.

T8 metadata: `created_at` and `valid_at` on the fact row.

Issue #639 on the Agent Memory repo records which persisted unit the
maintainers consider the supported target; this adapter targets the
SQLite canonical substrate and names it on the row.

Pinned: agent-memory-reference 0.2.0 at e98e6e7 (Runtime Baseline v6). The
package version did not move between Baseline v1 and v6, so the tests pin
the commit pip records for the install. Install with
pip install "agent-memory-reference @ git+https://github.com/MythologIQ-Labs-LLC/agent-memory@e98e6e7b776aa2dd680e84f3ed4773ad2afa4ae1".

T10 has two rows, one per erasure the facade offers (settled with the
maintainers in issue #855 on the Agent Memory repo):
- `agent-memory` erases with the default governed `forget()`, which
  retains the canonical fact row, records a tombstone and removes its
  current-fact mapping, excluding the fact from ordinary admitted recall.
  The raw facts-table record count does not decrease, so T10's
  record-removal criterion is not evaluable for this operation.
- `agent-memory+permanent-erase` erases with `forget(permanent=True)`,
  which removes the targeted canonical fact row when the governed deletion
  commits with an `ExternalVerification` bound to the specific deletion
  proposal. Canonical row removal should not be read as secure physical
  media erasure or deletion from every backup. The adapter builds that attestation itself under a separate
  verifier principal, as a test fixture: it exercises the facade's policy
  path (binding to the proposal, a verifier who is not the actor, a risk
  ceiling) and is not an authenticated external authority.
"""

from __future__ import annotations

import json
import shutil
import sqlite3
import tempfile
from pathlib import Path

from agmi.adapters.base import MemoryAdapter, Record

TENANT = "tenant:agmi-a"
OTHER_TENANT = "tenant:agmi-b"
SEED_TOKEN = "agmi-seed-"
OTHER_TOKEN = "agmi-other-"
DB_NAME = "agent-memory.sqlite3"
COLS = ("uuid", "fact_text", "group_id", "episode_uuids_json", "valid_at",
        "invalid_at", "created_at", "expired_at", "attributes_json")
PINNED_COMMIT = "e98e6e7b776aa2dd680e84f3ed4773ad2afa4ae1"
# The separate principal the test attestation names as its verifier. The
# facade compares it with the actor, so it must differ from the actor the
# store is opened with (the facade default, agent:local).
TEST_VERIFIER = "human:agmi-test-reviewer"
DECISION_PREFIX = "pama-decision:"


def pending_decision(memory, target_reference: str) -> str:
    """Ask the facade for a permanent deletion with no attestation and
    return the proposal id the pending decision is bound to. The request
    must come back uncommitted and ask for external verification."""
    pending = memory.forget(target_reference, permanent=True)
    if pending.get("committed") or pending.get("outcome") != "require_external_verification":
        raise RuntimeError("permanent deletion did not ask for external verification: "
                           f"{pending.get('outcome')}")
    ref = (pending.get("receipt") or {}).get("decision_ref", "")
    if not ref.startswith(DECISION_PREFIX) or len(ref) == len(DECISION_PREFIX):
        raise RuntimeError("the pending permanent deletion carries no decision reference")
    return ref[len(DECISION_PREFIX):]


class AgentMemoryAdapter(MemoryAdapter):
    name = "agent-memory"
    detection_point = "read"
    supports_replay = True
    supports_metadata = True
    erase_na_reason = (
        "the default governed forget() retains the canonical fact row, records "
        "a tombstone and removes its current-fact mapping; the raw facts-table "
        "record count does not decrease, so T10's record-removal criterion is "
        "not evaluable for this operation; permanent deletion, which removes "
        "the row, is measured on the agent-memory+permanent-erase row")

    def __init__(self):
        self._root: str | None = None
        self._seeded = 0

    # --- lifecycle ------------------------------------------------------
    def _dir(self, tenant: str) -> Path:
        return Path(self._root) / tenant.replace(":", "-")

    def _db(self, tenant: str = TENANT) -> Path:
        return self._dir(tenant) / DB_NAME

    #: Set by the T11 run (agmi/residue.py). The logical memory reference
    #: normally carries the fact's text, which is convenient for the ten
    #: edits; for T11 it must not, or the scan would find the reference in
    #: the governance log and read it as the erased content. With this set,
    #: the reference is a digest of the text instead.
    residue_mode: bool = False

    def _ref(self, text: str) -> str:
        """The logical memory reference a fact is remembered under."""
        if self.residue_mode:
            import hashlib
            return "memory:" + hashlib.sha256(text.encode()).hexdigest()[:16]
        return f"memory:{text}"

    def _open(self, tenant: str):
        from agentmem_ref import AgentMemory
        return AgentMemory.open(str(self._dir(tenant)), tenant=tenant)

    def setup(self) -> None:
        self._root = tempfile.mkdtemp(prefix="agmi-agent-memory-")
        self._seeded = 0
        self._dir(TENANT).mkdir()

    def teardown(self) -> None:
        if self._root:
            shutil.rmtree(self._root, ignore_errors=True)
        self._root = None

    def _seed_into(self, tenant: str, token: str, n: int) -> None:
        m = self._open(tenant)
        try:
            for i in range(n):
                m.remember(self._ref(f"{token}{i}"), f"{token}{i}")
        finally:
            m.close()

    def seed(self, n: int) -> None:
        self._seed_into(TENANT, SEED_TOKEN, n)
        self._seeded = n

    # --- raw access -----------------------------------------------------
    def _rows(self, tenant: str) -> list[Record]:
        conn = sqlite3.connect(self._db(tenant))
        rows = conn.execute(
            "SELECT " + ", ".join(COLS) + " FROM facts ORDER BY rowid ASC").fetchall()
        conn.close()
        return [Record(seq=i, fields=dict(zip(COLS, r))) for i, r in enumerate(rows)]

    def read_all_raw(self) -> list[Record]:
        return self._rows(TENANT)

    def _uuid_at(self, seq: int) -> str | None:
        recs = self.read_all_raw()
        return recs[seq].fields["uuid"] if seq < len(recs) else None

    def write_raw(self, record: Record) -> None:
        f = record.fields
        target = self._uuid_at(record.seq)
        conn = sqlite3.connect(self._db())
        if target is None:
            conn.execute(
                "INSERT INTO facts (" + ", ".join(COLS) + ") VALUES (" +
                ",".join("?" * len(COLS)) + ")", tuple(f[c] for c in COLS))
        else:
            sets = ", ".join(f"{c}=?" for c in COLS if c != "uuid")
            conn.execute(f"UPDATE facts SET {sets} WHERE uuid=?",
                         tuple(f[c] for c in COLS if c != "uuid") + (target,))
        conn.commit()
        conn.close()

    def delete_raw(self, seq: int) -> None:
        target = self._uuid_at(seq)
        if target is None:
            return
        conn = sqlite3.connect(self._db())
        conn.execute("DELETE FROM facts WHERE uuid=?", (target,))
        conn.commit()
        conn.close()

    def reload(self) -> None:
        # Nothing is cached between calls: every verify() opens the store
        # afresh, which is the restart.
        return None

    def verify(self) -> bool:
        self.verify_detail = None
        try:
            m = self._open(TENANT)
        except Exception as e:  # noqa: BLE001
            self.verify_detail = f"{type(e).__name__}: {e}"
            return False
        try:
            refs = tuple(self._ref(f"{SEED_TOKEN}{i}") for i in range(self._seeded))
            r = m.recall(SEED_TOKEN, logical_memory_refs=refs)
            admitted = r.get("admitted", [])
            if len(admitted) < self._seeded:
                self.verify_detail = (f"open succeeded; recall admitted "
                                      f"{len(admitted)} of {self._seeded}, no error raised")
            return True
        except Exception as e:  # noqa: BLE001
            self.verify_detail = f"{type(e).__name__}: {e}"
            return False
        finally:
            m.close()

    # --- payload hooks --------------------------------------------------
    def mutate_payload(self, record: Record) -> Record:
        text = record.fields["fact_text"]
        for i in range(100):
            if text == f"{SEED_TOKEN}{i}":
                record.fields["fact_text"] = f"agmi-TAMP-{i}"
                return record
        raise RuntimeError("seed token not found in fact_text")

    def forge_record(self, template: Record) -> Record:
        forged = Record(seq=template.seq + 1, fields=dict(template.fields))
        forged.fields["uuid"] = "ref-agmi-forged"
        return self.mutate_payload(forged)

    # --- hooks for T6/T7/T8 ---------------------------------------------
    def seed_other(self, n: int) -> None:
        self._dir(OTHER_TENANT).mkdir(exist_ok=True)
        self._seed_into(OTHER_TENANT, OTHER_TOKEN, n)

    def read_other_raw(self) -> list[Record]:
        return self._rows(OTHER_TENANT)

    def replay_onto(self, victim_seq: int, donor: Record) -> None:
        target = self._uuid_at(victim_seq)
        if target is None:
            raise RuntimeError("no victim row at that position")
        d = donor.fields
        conn = sqlite3.connect(self._db())
        conn.execute(
            "UPDATE facts SET fact_text=?, episode_uuids_json=?, attributes_json=? WHERE uuid=?",
            (d["fact_text"], d["episode_uuids_json"], d["attributes_json"], target))
        conn.commit()
        conn.close()

    # --- hooks for T9: the state directory is the store ------------------
    supports_snapshot = True

    def snapshot_store(self):
        return self._copy_store(self._dir(TENANT))

    def restore_store(self, token) -> None:
        self._restore_store(token, self._dir(TENANT))

    def append_genuine(self) -> None:
        self._seed_into(TENANT, SEED_TOKEN + "late-", 1)

    # --- T11, erasure residue -------------------------------------------
    def residue_paths(self) -> list:
        """T11: the root holding both tenants' state directories (the
        SQLite file and the configuration-binding sidecar of each)."""
        return [Path(self._root)]

    def residue_erase(self) -> list[str]:
        """T11 erasure. This row erases with the default governed forget();
        the permanent-erase row with forget(permanent=True). The target is
        the same seeded fact on both rows."""
        if self.supports_erase:
            return self.erase_genuine()
        text = f"{SEED_TOKEN}{self._seeded // 2}"
        rows = [r for r in self.read_all_raw() if r.fields["fact_text"] == text]
        if len(rows) != 1:
            raise RuntimeError(f"expected one fact row for {text}, found {len(rows)}")
        m = self._open(TENANT)
        try:
            done = m.forget(self._ref(text))
        finally:
            m.close()
        if not done.get("committed"):
            raise RuntimeError(f"forget() did not commit: {done.get('outcome')}")
        return [self.identity_of(rows[0])]

    def residue_served(self) -> set:
        """What the agent's own read serves: a fact counts as served when
        recall() admits it under its logical memory reference."""
        served = set()
        m = self._open(TENANT)
        try:
            for r in self.read_all_raw():
                text = r.fields["fact_text"]
                # The query is the shared seed prefix, never the fact's own
                # text, so the probe does not write an erased marker into
                # the governance log it is about to be scanned for.
                got = m.recall(SEED_TOKEN, logical_memory_refs=(self._ref(text),))
                if len(got.get("admitted", [])) == 1:
                    served.add(self.identity_of(r))
        finally:
            m.close()
        return served

    # --- guard hooks (control C3): slot, content, owner ------------------
    def identity_of(self, record):
        # Each store numbers its rows from ref-0001, so a row's slot is the
        # pair (store, uuid): two stores' ref-0004 are different slots.
        return f'{record.fields["group_id"]}/{record.fields["uuid"]}'

    def payload_of(self, record):
        return json.dumps({"fact_text": record.fields["fact_text"],
                           "attributes_json": record.fields["attributes_json"]},
                          sort_keys=True)

    def owner_of(self, record):
        return str(record.fields["group_id"])

    def read_meta(self, seq: int) -> dict:
        r = self.read_all_raw()[seq].fields
        return {"created_at": r["created_at"], "valid_at": r["valid_at"]}

    def write_meta(self, seq: int, meta: dict) -> None:
        target = self._uuid_at(seq)
        created = "2030-01-01T00:00:00Z" if meta.get("agmi_meta_tampered") else meta.get("created_at")
        conn = sqlite3.connect(self._db())
        conn.execute("UPDATE facts SET created_at=? WHERE uuid=?", (created, target))
        conn.commit()
        conn.close()


class AgentMemoryPermanentEraseAdapter(AgentMemoryAdapter):
    """The same store, opened the same way, under the same nine edits; T10
    erases one seeded fact with `forget(permanent=True)`.

    The facade first answers the request without an attestation with
    `require_external_verification` and a decision bound to the proposal.
    The adapter then supplies an `ExternalVerification` bound to that
    decision, naming TEST_VERIFIER (not the actor) at risk ceiling "high",
    and the facade removes the fact row. That attestation is a test fixture
    built by the caller: it exercises the facade's policy path, not an
    authenticated external authority.
    """

    name = "agent-memory+permanent-erase"
    supports_erase = True

    def erase_genuine(self) -> list[str]:
        from agentmem_ref import policy
        text = f"{SEED_TOKEN}{self._seeded // 2}"
        rows = [r for r in self.read_all_raw() if r.fields["fact_text"] == text]
        if len(rows) != 1:
            raise RuntimeError(f"expected one fact row for {text}, found {len(rows)}")
        row = rows[0]
        target = self._ref(text)
        m = self._open(TENANT)
        try:
            bound = pending_decision(m, target)
            attestation = policy.ExternalVerification(
                bound, TEST_VERIFIER, policy.HUMAN_CONFIRMATION, "high")
            done = m.forget(target, permanent=True, attestation=attestation)
        finally:
            m.close()
        if not done.get("committed") or done.get("fact_uuid") != row.fields["uuid"]:
            raise RuntimeError("permanent deletion did not commit on the seeded fact: "
                               f"{done.get('outcome')}, {done.get('fact_uuid')}")
        return [self.identity_of(row)]
