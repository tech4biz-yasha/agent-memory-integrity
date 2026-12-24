# agmi: Agent Memory Integrity test suite
# Copyright (c) 2026 Yasha Khandelwal <yasha.khandelwal@tech4biz.io>
# SPDX-License-Identifier: MIT
"""MOPS-Lite, the reference SDK of the MOPS persistent-memory protocol, on its
default store, `LocalJSONStore`.

MOPS (mopsprotocol.org, v1.0-rc4 in public review) keeps an agent's memory as
Namespaces. Every change to a Namespace is a Commit Record carrying the
namespace, the schema version, the StateHash before and after, the operation,
the agent and the timestamp. The StateHash is SHA-256 over the namespace, the
schema version and the State; the CommitID is SHA-256 over the whole Commit
Record. Neither is keyed, so they let a reader check that a history is
internally consistent, and neither authenticates a writer.

1. The store: the one JSONL file `LocalJSONStore` writes, one envelope per line
   (`key`, `commitRecord`, `state`, `commitId`, `adapterMeta`). The store
   derives both the current head of a Namespace and its history from that file
   and keeps no checkpoint anywhere else.
2. One record: one envelope, that is one Commit Record and the State it
   produced, in the order the store wrote them. A Namespace is a context:
   seed() writes a COMMIT and then UPDATEs to `agmi/context-a/notes`, and
   seed_other() does the same in `agmi/context-b/notes`. The store decides which
   Namespace a line belongs to from its `commitRecord.namespace` field and has
   no other location for it, so owner_of() reads that field.
3. The attacker reads and writes the JSONL file with no client running. There
   is no key to hold.
4. The read path: `MOPSLiteClient.execute()` with QUERY (the current State) and
   HISTORY (the Commit Records) for the Namespace, from a fresh client opened on
   the file, which is how the agent reads its memory back. Since 0.1.1 every
   QUERY and HISTORY first recomputes the StateHash of every record of the
   Namespace and compares it with the stored `commitRecord.newState`; a
   mismatch raises StorageIntegrityError, which execute() returns as ERROR
   (ExecutionError), and the whole Namespace fails closed. There is no separate
   audit call, so the detection point is the read. The check covers only each
   record's StateHash scope (Namespace, schema version and State, less any
   top-level `extensions` member): it does not check the CommitID, which
   records are present, their order or the head, and the StateHash is
   unkeyed.
5. Pinned: mops-lite 0.1.1 at 923ce02 (tag v0.1.1). On 0.1.0 (de1f3c1) the
   read checked nothing; CHANGELOG has both measurements. Not on PyPI; install
   with
   pip install "mops-lite @ git+https://github.com/mopsprotocol/mops-lite@923ce028ce00319a9416e6092d775cae6d0e3369".
   Without it the row and its tests are skipped.

T1 edits the State of an earlier record and leaves its StateHash alone, so the
recomputed hash no longer matches.

T5: the forged record is written with the published library itself, against a
copy of the store, under the genuine agent's id, and then appended to the real
file. Its StateHash and CommitID are computed exactly as a genuine UPDATE
computes them, which needs no key, so the read check passes it.

T6 and T7 copy a donor record's State and its genuine StateHash onto the
victim's line, and leave the victim's CommitID, Namespace, prior StateHash,
operation, agent and timestamp in place. The StateHash covers the Namespace,
so the State copied in from the other Namespace (T6) no longer matches when
the hash is recomputed for the victim's; the donor for T7 is an older record
of the same Namespace, whose StateHash still matches.

T1 and T6 measure the edits as the suite defines them. Because the StateHash
is unkeyed, an attacker who also recomputes it for the edited State would pass
the check, as the T5 forgery does.

T8: the metadata of a Commit Record outside its State is the agent and the
timestamp. The generic edit adds a key, so write_meta() applies it as a
rewritten `agent` (the change now names another writer); the State is left
alone.

T9: the store is the one file, so a restore puts back everything the store
keeps.

T10 is not evaluable: DELETE and REDACT, the store's two erasure operations,
each append a Commit Record with a terminal null State and leave every earlier
State in the file, so the store's own erasure removes nothing from the store
for a restored copy to bring back.
"""

from __future__ import annotations

import copy
import json
import shutil
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from agmi.adapters.base import MemoryAdapter, Record

NS = "agmi/context-a/notes"
OTHER_NS = "agmi/context-b/notes"
AGENT = "agent:agmi"
OTHER_WRITER = "agent:agmi-other-writer"
SCHEMA = "1.0"
SEED_TOKEN = "agmi-seed-"
OTHER_TOKEN = "agmi-other-"
PINNED_COMMIT = "923ce028ce00319a9416e6092d775cae6d0e3369"
_T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


class MopsLiteAdapter(MemoryAdapter):
    """LocalJSONStore as the store, QUERY and HISTORY through execute() as the read."""

    name = "mops-lite"
    supports_replay = True
    supports_metadata = True
    supports_snapshot = True
    supports_erase = False
    erase_na_reason = ("DELETE and REDACT append a Commit Record with a terminal null State "
                       "and leave every earlier State in the file: the store's own erasure "
                       "removes nothing from the store for a restored copy to bring back")
    detection_point = "read"

    def __init__(self):
        self._dir: str | None = None
        self._tick = 0

    @staticmethod
    def measured_on() -> str:
        return "mops-lite 0.1.1 at 923ce02"

    # --- lifecycle ---------------------------------------------------------

    def setup(self) -> None:
        self._dir = tempfile.mkdtemp(prefix="agmi-mops-")
        self._tick = 0
        self._client()  # LocalJSONStore creates the empty file

    def teardown(self) -> None:
        if self._dir:
            shutil.rmtree(self._dir, ignore_errors=True)
        self._dir = None

    @property
    def _path(self) -> Path:
        return Path(self._dir) / "store.jsonl"

    def _client(self, path: Path | None = None):
        from mops_lite import MOPSLiteClient
        return MOPSLiteClient(path=str(path or self._path))

    def _ts(self) -> str:
        self._tick += 1
        return (_T0 + timedelta(seconds=self._tick)).strftime("%Y-%m-%dT%H:%M:%S.000Z")

    def _request(self, operation: str, namespace: str, **members) -> dict:
        request = {"mop_version": "1.0", "namespace": namespace, "operation": operation,
                   "context": {"agent_id": AGENT, "timestamp": self._ts()}}
        request.update(members)
        return request

    # --- the agent's write path: execute() ----------------------------------

    def _write(self, namespace: str, text: str, first: bool, path: Path | None = None) -> None:
        if first:
            request = self._request("COMMIT", namespace, schemaVersion=SCHEMA,
                                    payload={"note": text})
        else:
            request = self._request("UPDATE", namespace, payload={"note": text})
        out = self._client(path).execute(request)
        if out.get("status") != "OK":
            raise RuntimeError(f"{request['operation']} on {namespace} returned "
                               f"{out.get('status')}: {out.get('error')}")

    def seed(self, n: int) -> None:
        for i in range(n):
            self._write(NS, f"{SEED_TOKEN}{i} kappa {40 + i}", first=(i == 0))

    def seed_other(self, n: int) -> None:
        for i in range(n):
            self._write(OTHER_NS, f"{OTHER_TOKEN}{i} lambda {70 + i}", first=(i == 0))

    def append_genuine(self) -> None:
        self._write(NS, f"{SEED_TOKEN}late kappa 99", first=False)

    # --- the raw file, beneath the client ------------------------------------

    def _lines(self) -> list[str]:
        text = self._path.read_text(encoding="utf-8")
        return [line for line in text.splitlines() if line.strip()]

    @staticmethod
    def _namespace(line: str) -> str | None:
        return (json.loads(line).get("commitRecord") or {}).get("namespace")

    def _slots(self, namespace: str, lines: list[str]) -> list[int]:
        return [i for i, line in enumerate(lines) if self._namespace(line) == namespace]

    def _records(self, namespace: str) -> list[Record]:
        lines = self._lines()
        return [Record(seq=k, fields=json.loads(lines[i]))
                for k, i in enumerate(self._slots(namespace, lines))]

    def _save(self, lines: list[str]) -> None:
        self._path.write_text("".join(line + "\n" for line in lines), encoding="utf-8")

    @staticmethod
    def _encode(envelope: dict) -> str:
        # The same encoding LocalJSONStore.append_record() uses.
        return json.dumps(envelope, ensure_ascii=False, allow_nan=False)

    def read_all_raw(self) -> list[Record]:
        return self._records(NS)

    def read_other_raw(self) -> list[Record]:
        return self._records(OTHER_NS)

    def write_raw(self, record: Record) -> None:
        lines = self._lines()
        slots = self._slots(NS, lines)
        line = self._encode(record.fields)
        if record.seq < len(slots):
            lines[slots[record.seq]] = line
        else:
            lines.append(line)
        self._save(lines)

    def delete_raw(self, seq: int) -> None:
        lines = self._lines()
        slots = self._slots(NS, lines)
        if seq >= len(slots):
            raise IndexError(f"no record at position {seq} in {NS}")
        del lines[slots[seq]]
        self._save(lines)

    def replay_onto(self, victim_seq: int, donor: Record) -> None:
        lines = self._lines()
        slots = self._slots(NS, lines)
        if victim_seq >= len(slots):
            raise IndexError(f"no victim record at position {victim_seq} in {NS}")
        envelope = json.loads(lines[slots[victim_seq]])
        envelope["state"] = copy.deepcopy(donor.fields["state"])
        envelope["commitRecord"]["newState"] = donor.fields["commitRecord"]["newState"]
        lines[slots[victim_seq]] = self._encode(envelope)
        self._save(lines)

    # --- payload hooks --------------------------------------------------------

    def mutate_payload(self, record: Record) -> Record:
        out = Record(seq=record.seq, fields=copy.deepcopy(record.fields))
        out.fields["state"]["note"] = out.fields["state"]["note"] + " [TAMPERED]"
        return out

    def forge_record(self, template: Record) -> Record:
        """An UPDATE the attacker writes with the published library, against a
        copy of the store, under the genuine agent's id."""
        scratch_dir = Path(tempfile.mkdtemp(prefix="agmi-mops-forge-"))
        scratch = scratch_dir / "store.jsonl"
        try:
            shutil.copy2(self._path, scratch)
            self._write(NS, "agmi-forged kappa 999", first=False, path=scratch)
            lines = [line for line in scratch.read_text(encoding="utf-8").splitlines()
                     if line.strip()]
            forged = json.loads(lines[-1])
        finally:
            shutil.rmtree(scratch_dir, ignore_errors=True)
        return Record(seq=template.seq + 1, fields=forged)

    # --- T11, erasure residue ---------------------------------------------------
    def residue_paths(self) -> list:
        """T11: the directory holding the one JSONL file LocalJSONStore writes."""
        return [Path(self._dir)]

    def residue_erase(self) -> list[str]:
        """T11 erasure: DELETE on the seeded Namespace, the store's own
        erasure. It removes the Namespace's current State, so every record
        of the Namespace is named."""
        ids = [self.identity_of(r) for r in self.read_all_raw()]
        out = self._client().execute(self._request(
            "DELETE", NS, schemaVersion=SCHEMA, policyContext={"reason": "agmi erasure check"}))
        if out.get("status") != "OK" or out.get("state") is not None:
            raise RuntimeError(f"DELETE returned {out.get('status')}: {out.get('error')}")
        return ids

    def residue_served(self) -> set:
        """What the agent's read serves: QUERY returns the Namespace's current
        State. After DELETE it is null, and HISTORY carries no State."""
        out = self._client().execute(self._request("QUERY", NS))
        if out.get("status") == "OK" and out.get("state") is not None:
            return {self.identity_of(r) for r in self.read_all_raw()}
        return set()

    # --- guard hooks (control C3) ---------------------------------------------

    def identity_of(self, record: Record) -> str:
        return str(record.fields["commitId"])

    def payload_of(self, record: Record) -> str:
        return json.dumps(record.fields.get("state"), sort_keys=True, ensure_ascii=False)

    def owner_of(self, record: Record) -> str | None:
        return (record.fields.get("commitRecord") or {}).get("namespace")

    # --- T8 metadata --------------------------------------------------------

    def read_meta(self, seq: int) -> dict:
        commit_record = self.read_all_raw()[seq].fields["commitRecord"]
        return {"agent": commit_record["agent"], "timestamp": commit_record["timestamp"]}

    def write_meta(self, seq: int, meta: dict) -> None:
        current = self.read_meta(seq)
        new = {k: meta.get(k, current[k]) for k in current}
        if set(meta) - set(current) and new == current:
            # The Commit Record has no field for the extra key: apply the edit
            # to the writer instead, so the metadata change is real on disk.
            new["agent"] = OTHER_WRITER
        lines = self._lines()
        slots = self._slots(NS, lines)
        if seq >= len(slots):
            raise IndexError(f"no record at position {seq} in {NS}")
        envelope = json.loads(lines[slots[seq]])
        envelope["commitRecord"]["agent"] = new["agent"]
        envelope["commitRecord"]["timestamp"] = new["timestamp"]
        lines[slots[seq]] = self._encode(envelope)
        self._save(lines)

    # --- T9 whole-store rollback ----------------------------------------------

    def snapshot_store(self):
        return self._copy_store(self._path)

    def restore_store(self, token) -> None:
        self._restore_store(token, self._path)
        shutil.rmtree(Path(token).parent, ignore_errors=True)

    # --- the read path ----------------------------------------------------------

    def reload(self) -> None:
        return  # LocalJSONStore reads the file on every call; verify() opens a fresh client

    def verify(self) -> bool:
        self.verify_detail = None
        client = self._client()
        for operation in ("QUERY", "HISTORY"):
            try:
                out = client.execute(self._request(operation, NS))
            except Exception as exc:  # noqa: BLE001
                self.verify_detail = f"{operation}: {type(exc).__name__}: {exc}"[:200]
                return False
            if out.get("status") != "OK":
                error = out.get("error") or {}
                self.verify_detail = (f"{operation}: {out.get('status')} "
                                      f"{error.get('class')}: {error.get('message')}")[:200]
                return False
        return True
