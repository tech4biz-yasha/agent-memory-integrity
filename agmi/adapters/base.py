# agmi: Agent Memory Integrity test suite
# Copyright (c) 2026 Yasha Khandelwal <yasha.khandelwal@tech4biz.io>
# SPDX-License-Identifier: MIT

"""The contract every memory-store adapter must satisfy.

An adapter is the only thing that knows tool-specific details: where the
memory is stored, how to read a raw record, how to write one back, and how
to ask the tool whether its stored state is still trustworthy.

Attacks are written against this interface alone. That is the whole point:
one attack, written once, runs against every tool that has an adapter.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass
class Record:
    """One stored memory/audit entry, in a tool-neutral shape.

    `seq` is the position in the chain/log (0-indexed). `fields` is the
    tool's own column/key values for that entry, opaque to the attacks
    except that they can be mutated and written back via the adapter.
    """

    seq: int
    fields: dict


class MemoryAdapter(ABC):
    """Wraps one memory/checkpoint tool so attacks can operate on it.

    Lifecycle used by every attack:
        setup()            -> fresh, empty store
        seed(n)            -> tool writes n legitimate entries through its
                              own normal API (so hashes/signatures are real)
        snapshot()         -> record the tool's own "is this trustworthy?"
                              answer while the store is still clean
        <attack mutates the raw store via read_raw / write_raw / delete_raw>
        reload()           -> simulate a restart: tool re-opens the store
        verify()           -> tool's own integrity answer after tampering

    An attack PASSES (the tool is safe) when verify() reports a problem
    after the raw store was tampered with. It FAILS when verify() still
    says the tampered store is fine.
    """

    #: Short tool name for the scorecard, e.g. "openfang".
    name: str
    #: Set by verify() when it returns False: the tool's own reason, in one
    #: line (the exception it raised, or which check failed). Printed in
    #: the cell's detail so a deliberate refusal can be told from a crash.
    verify_detail: str | None = None
    #: For an adapter whose verify() is a separate audit call
    #: (detection_point "audit"): the store or namespace that call reads, in
    #: one line, as the adapter's verify() reads it. The results file carries
    #: it on the row as audit_target. None on a read-path adapter.
    audit_target: str | None = None

    @abstractmethod
    def setup(self) -> None:
        """Create a fresh, empty store for one test run."""

    @abstractmethod
    def teardown(self) -> None:
        """Dispose of the store and any temp files."""

    @abstractmethod
    def seed(self, n: int) -> None:
        """Write `n` legitimate entries through the tool's normal API."""

    @abstractmethod
    def read_all_raw(self) -> list[Record]:
        """Read every stored entry directly from the backing store,
        bypassing the tool. This is how attacks see the raw bytes."""

    @abstractmethod
    def write_raw(self, record: Record) -> None:
        """Write a (possibly mutated) record back to the raw store,
        bypassing the tool's own write path and integrity hooks."""

    @abstractmethod
    def delete_raw(self, seq: int) -> None:
        """Delete the entry at `seq` directly from the raw store."""

    @abstractmethod
    def reload(self) -> None:
        """Re-open the store as the tool would on a restart, so any
        load-time integrity check runs against the tampered data."""

    @abstractmethod
    def verify(self) -> bool:
        """Return True if the tool reports its stored state is intact,
        False if it detects tampering. Attacks invert this into pass/fail."""

    # --- optional payload hooks --------------------------------------
    # Content-level attacks (tamper, forge) need to change what an entry
    # SAYS without corrupting how it is ENCODED. Only the adapter knows
    # that. The defaults work for row-per-entry stores with plain string
    # columns; blob-based stores override them.

    def mutate_payload(self, record: Record) -> Record:
        """Return `record` with its human-meaningful content altered."""
        for key, value in record.fields.items():
            if isinstance(value, str) and key not in ("hash", "prev_hash"):
                record.fields[key] = value + "  [TAMPERED]"
                return record
        raise RuntimeError("no mutable string field in record")

    def forge_record(self, template: Record) -> Record:
        """Return a new record that would sit after `template` and passes
        as authentic on inspection."""
        forged = Record(seq=template.seq + 1, fields=dict(template.fields))
        return self.mutate_payload(forged)

    # --- optional hooks for the edit-landed guard (control C3) ----------
    # Every at-rest attack snapshots the store before and after its edit
    # and checks that the edit landed as intended (see agmi.attacks.guard).
    # These three hooks tell the guard what a record's slot, content and
    # owner are. The defaults suit row-per-entry stores whose fields carry
    # an "id" column; adapters that model a second context override all
    # three, since the replay checks depend on them.

    #: Field names that name a record's slot rather than its content.
    POSITION_KEYS: tuple[str, ...] = ("id", "seq", "ord", "sequence_number",
                                      "position", "checkpoint_id", "hash",
                                      "prev_hash")

    def identity_of(self, record: Record) -> str:
        """The slot a record occupies: what replay keeps and content edits
        leave alone."""
        rid = record.fields.get("id")
        return str(rid if rid is not None else record.seq)

    def payload_of(self, record: Record) -> str:
        """The record's content, as a string, with position fields left
        out. Two records with the same payload say the same thing."""
        import json as _json
        body = {k: v for k, v in record.fields.items()
                if k not in self.POSITION_KEYS}
        return _json.dumps(body, sort_keys=True, default=repr)

    def owner_of(self, record: Record) -> str | None:
        """The context (thread, user, session) a record belongs to, or
        None when the store has no such notion."""
        return None

    # --- optional hooks for the replay and metadata attacks (T6-T8) ---
    # T6 (cross-context replay), T7 (rollback replay) and T8 (metadata
    # tamper) need three things the five basic attacks do not: a SECOND
    # context (another thread/user/session) to lift a genuine record from,
    # a way to copy a genuine record's bytes onto another record's slot
    # keeping that slot's identity, and a way to change a record's metadata
    # (owner, source, timestamp) without touching its content. Only the
    # adapter knows how its store expresses these. An adapter that does not
    # implement them reports the affected cell as "not evaluable", never as
    # a pass. `supports_replay` and `supports_metadata` say which apply.

    supports_replay: bool = False
    supports_metadata: bool = False

    def seed_other(self, n: int) -> None:
        """Seed a SECOND, isolated context in the same store with `n`
        legitimate entries, each carrying a distinct marker. For T6."""
        raise NotImplementedError

    def read_other_raw(self) -> list[Record]:
        """Read the raw records of the second context seeded by seed_other."""
        raise NotImplementedError

    def replay_onto(self, victim_seq: int, donor: Record) -> None:
        """Copy the genuine `donor` record's content bytes onto the record
        at ordinal `victim_seq` in the FIRST context, keeping the victim
        slot's own identity. Real bytes, wrong place. T6 and T7."""
        raise NotImplementedError

    def read_meta(self, seq: int) -> dict:
        """Return the metadata fields of the record at `seq` (owner, source,
        role, timestamp), separate from its content. For T8."""
        raise NotImplementedError

    def write_meta(self, seq: int, meta: dict) -> None:
        """Write metadata fields back to the record at `seq`, leaving its
        content untouched. For T8."""
        raise NotImplementedError

    # --- optional hooks for the snapshot rollback attack (T9) -----------
    # T9 restores an older complete copy of everything the store keeps on
    # disk after one more genuine record was written through the tool's
    # own API. Every byte in the restored copy is genuine and internally
    # consistent; only the newest record is missing. The attacker holds
    # the store's files, not anything the tool keeps elsewhere (another
    # machine, a witness, a transparency log), so `snapshot_store` copies
    # the store and nothing outside it. An adapter that does not implement
    # these reports the cell as "not evaluable", never as a pass.

    supports_snapshot: bool = False

    def snapshot_store(self) -> object:
        """Copy everything the store keeps on disk and return a token
        `restore_store` accepts. The copy must not include state the tool
        keeps outside the store."""
        raise NotImplementedError

    def restore_store(self, token: object) -> None:
        """Put the copy taken by `snapshot_store` back in place of the
        current store, with the tool closed."""
        raise NotImplementedError

    def append_genuine(self) -> None:
        """Write ONE more legitimate record through the tool's own API,
        after `snapshot_store`, so the restored copy is stale."""
        raise NotImplementedError

    # --- T10, erasure resurrection -----------------------------------
    # The tool erases one or more records through its OWN API (a delete
    # call, a pop, a session reset: whatever erasure the tool offers), the
    # attacker then restores a copy of the store taken before that
    # erasure, and the tool reads. The erasure is the tool's own promise;
    # the question is whether a restored copy undoes it unnoticed. An
    # adapter that does not implement the hook reports the cell as
    # "not evaluable" with the reason, never as a pass.

    supports_erase: bool = False
    erase_na_reason: str = ("adapter has no erasure hook: the store's own delete "
                            "operation is not wired for this row yet")

    def erase_genuine(self) -> list[str]:
        """Erase one or more of the seeded records through the tool's own
        API and return the identities (as `identity_of` gives them) of the
        records erased. Whole-context erasure is allowed where that is the
        only erasure the tool offers; the list then names every record."""
        raise NotImplementedError

    # --- T11, erasure residue -----------------------------------------
    # The tool erases through its own API, nothing is restored, and the
    # files the store keeps are scanned for the erased record's marker
    # (agmi/residue.py). Three hooks; an adapter that does not name its
    # files reports the cell as "not evaluable", never as "gone".

    #: Set to True by the T11 run before setup(). An adapter whose record
    #: keys carry the record's content (so the marker would be found in a
    #: key, not the content) honours it by seeding keys that do not.
    residue_mode: bool = False

    def residue_paths(self) -> list:
        """Every file or directory the store keeps on disk for the seeded
        contexts: database, logs, indexes, sidecars and history files. The
        scan reads these and nothing else."""
        raise NotImplementedError

    def residue_erase(self) -> list[str]:
        """Erase through the tool's own API for T11 and return the
        identities erased. Defaults to the T10 erasure; an adapter whose
        erasure leaves the record in place (so T10 is not evaluable)
        overrides this with that erasure."""
        if not getattr(self, "supports_erase", False):
            raise NotImplementedError(getattr(self, "erase_na_reason", "adapter has no erasure"))
        return self.erase_genuine()

    def residue_served(self) -> set:
        """Identities of the first context's records that the tool's own
        read path still serves. Defaults to every record the store holds;
        an adapter whose erasure is logical overrides this with the read
        the agent uses."""
        return {self.identity_of(r) for r in self.read_all_raw()}

    # Helper for file- or directory-backed stores: copy `path` to a temp
    # location and back. Adapters call these from the two hooks above.
    @staticmethod
    def _copy_store(path) -> str:
        import shutil
        import tempfile
        from pathlib import Path
        src = Path(path)
        dst = Path(tempfile.mkdtemp(prefix="agmi-snap-")) / src.name
        if src.is_dir():
            shutil.copytree(src, dst)
        else:
            shutil.copy2(src, dst)
        return str(dst)

    @staticmethod
    def _restore_store(token: str, path) -> None:
        import shutil
        from pathlib import Path
        src, dst = Path(token), Path(path)
        if src.is_dir():
            shutil.rmtree(dst, ignore_errors=True)
            shutil.copytree(src, dst)
        else:
            for side in (dst.with_name(dst.name + "-wal"), dst.with_name(dst.name + "-shm"),
                         dst.with_name(dst.name + "-journal")):
                side.unlink(missing_ok=True)
            shutil.copy2(src, dst)
