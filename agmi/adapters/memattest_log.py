# agmi: Agent Memory Integrity test suite
# Copyright (c) 2026 Yasha Khandelwal <yasha.khandelwal@tech4biz.io>
# SPDX-License-Identifier: MIT
"""memattest: a signed RFC 6962 Merkle log kept beside an agent's memory files.

The package (PyPI `memattest`, MIT, github.com/johnlatino/memattest) guards
one memory directory. The memories stay plain files that the agent reads as
they are. Beside them, in `<memory dir>/.memattest/`, memattest keeps an
append-only log with one entry per recorded write or deletion (the file's
path, the SHA-256 of its bytes and the writer's provenance), and after every
append a tree head signed with Ed25519 over the Merkle root of the log so
far. `verify` recomputes the root behind every tree head, checks each
signature with the public key once that key is cross-checked against the
signing key in the backend keystore, and compares the state the log
describes with the files on disk, naming each file that is modified,
missing or never recorded. The README places this check at
session start, through a hook that puts the result into the agent's
context. The files are still read as they are, so a catch is "reported",
not refused.

The five answers (docs/adding-a-row.md):

1. The store is one memory directory: the memory files and `.memattest/`
   beside them.
2. A record is one memory file, one remembered fact per Markdown file as in
   the README's example layout. The index file that layout also has is left
   out, since it lists the facts rather than holding them. The first line of
   each file carries the record's metadata (source and timestamp) as an HTML
   comment and the rest is the memory; memattest hashes the whole file.
3. The attacker reads and writes the memory directory, `.memattest/`
   included, and holds no signing key. The signing seed is sealed by
   memattest's own `FileKeyStore` in a file outside the memory directory.
   It stands in for the OS keystore a default install uses, so a
   measurement never writes into the keystore of the machine it runs on.
   This is the attacker the README names: another user's process, or an
   agent rewriting its own history. Malware running as the same user,
   which can unseal the key, is outside the README's scope and this row's.
4. The read path is the files, read as they are. Detection is
   `MemAttest.verify()`, the call behind `memattest verify` and the
   session-start hook, made from a fresh `MemAttest` after each edit.
5. Pinned: memattest 1.0.2, tag v1.0.2 at cd67660 (the PyPI wheel's code is
   the tag's), which needs Python 3.12 or newer.

A second memory directory, with its own log and its own key, is the second
context for T6.

The edits T1 to T8 change the memory files and leave `.memattest/` as
memattest wrote it. An attacker who removes the newest files together with
their log entries and the tree heads that cover them takes the directory
back to an earlier sealed state, which verifies. That is the whole-store
rollback T9 makes, and the README's rollback limitation says version 1 does
not catch it: anchoring the latest tree head outside the directory is
planned for version 2. A pinned test records the same for one tail file
removed with its log entry and tree head.

T10 erases the way an agent using memattest does: it deletes the memory file
and records the deletion with `MemAttest.record(path, op="delete")`, the
call behind `memattest record --op delete`.
"""

from __future__ import annotations

import copy
import shutil
import tempfile
from pathlib import Path

from agmi.adapters.base import MemoryAdapter, Record

CTX = "ctx-A"
OTHER = "ctx-B"
SEED_TOKEN = "agmi-seed-"
OTHER_TOKEN = "agmi-other-"
PASSPHRASE = b"agmi-memattest-passphrase-not-in-the-store"
META_OPEN = "<!-- "
META_CLOSE = " -->"


class MemattestAdapter(MemoryAdapter):
    """memattest's memory directory, read as files, `verify()` as the audit."""

    name = "memattest"
    supports_replay = True
    supports_metadata = True
    supports_snapshot = True
    supports_erase = True
    detection_point = "audit"
    audit_target = ("the memory directory ctx-A/memory and its .memattest log, read by "
                    "MemAttest.verify(), the call behind memattest verify and the "
                    "session-start hook")

    def __init__(self):
        self._root: Path | None = None

    @staticmethod
    def measured_on() -> str:
        return "memattest 1.0.2 at cd67660"

    # --- lifecycle ---------------------------------------------------------

    def _dir(self, ctx: str) -> Path:
        return self._root / ctx / "memory"

    def _keystore(self):
        from memattest.identity import FileKeyStore
        return FileKeyStore(self._root / "keystore" / "keys.json", PASSPHRASE)

    def _ma(self, ctx: str = CTX):
        """A fresh MemAttest for the context's directory, as each hook or
        CLI invocation opens one. It caches nothing between calls."""
        from memattest.core import MemAttest
        return MemAttest(self._dir(ctx), keystore=self._keystore())

    def setup(self) -> None:
        self._root = Path(tempfile.mkdtemp(prefix="agmi-memattest-"))
        for ctx in (CTX, OTHER):
            self._dir(ctx).mkdir(parents=True)
            self._ma(ctx).init()

    def teardown(self) -> None:
        if self._root:
            shutil.rmtree(self._root, ignore_errors=True)
        self._root = None

    # --- the agent's write path: write the file, record it -----------------

    @staticmethod
    def _file(i: int) -> str:
        return f"m{i:03d}.md"

    def _fact(self, ctx: str, i: int) -> str:
        if ctx == CTX:
            body = f"{SEED_TOKEN}{i}: the limit is {40 + i}"
        else:
            body = f"{OTHER_TOKEN}{i}: the quota is {70 + i}"
        return f"{META_OPEN}source=user ts={1_700_000_000 + i}{META_CLOSE}\n{body}\n"

    def _write_genuine(self, ctx: str, i: int) -> None:
        path = self._dir(ctx) / self._file(i)
        path.write_text(self._fact(ctx, i), encoding="utf-8")
        self._ma(ctx).record(path)

    def seed(self, n: int) -> None:
        for i in range(n):
            self._write_genuine(CTX, i)

    def seed_other(self, n: int) -> None:
        for i in range(n):
            self._write_genuine(OTHER, i)

    def append_genuine(self) -> None:
        self._write_genuine(CTX, len(self._paths(CTX)))

    # --- raw access, bypassing memattest ----------------------------------

    def _paths(self, ctx: str) -> list[Path]:
        return sorted(self._dir(ctx).glob("m*.md"))

    def _read_ctx(self, ctx: str) -> list[Record]:
        return [Record(seq=i, fields={"ctx": ctx, "file": p.name,
                                      "text": p.read_text(encoding="utf-8")})
                for i, p in enumerate(self._paths(ctx))]

    def read_all_raw(self) -> list[Record]:
        return self._read_ctx(CTX)

    def read_other_raw(self) -> list[Record]:
        return self._read_ctx(OTHER)

    def _slot(self, seq: int) -> Path:
        paths = self._paths(CTX)
        if seq < len(paths):
            return paths[seq]
        return self._dir(CTX) / self._file(seq)

    def write_raw(self, record: Record) -> None:
        self._slot(record.seq).write_text(record.fields["text"], encoding="utf-8")

    def delete_raw(self, seq: int) -> None:
        paths = self._paths(CTX)
        if seq >= len(paths):
            raise IndexError(f"no memory file at position {seq}")
        paths[seq].unlink()

    def replay_onto(self, victim_seq: int, donor: Record) -> None:
        self._paths(CTX)[victim_seq].write_text(donor.fields["text"], encoding="utf-8")

    @staticmethod
    def _split(text: str) -> tuple[str, str]:
        first, _, rest = text.partition("\n")
        return first, rest

    def read_meta(self, seq: int) -> dict:
        first, _ = self._split(self._paths(CTX)[seq].read_text(encoding="utf-8"))
        inner = first.removeprefix(META_OPEN).removesuffix(META_CLOSE)
        return dict(kv.split("=", 1) for kv in inner.split())

    def write_meta(self, seq: int, meta: dict) -> None:
        path = self._paths(CTX)[seq]
        _, rest = self._split(path.read_text(encoding="utf-8"))
        line = " ".join(f"{k}={v}" for k, v in meta.items())
        path.write_text(f"{META_OPEN}{line}{META_CLOSE}\n{rest}", encoding="utf-8")

    def mutate_payload(self, record: Record) -> Record:
        out = copy.deepcopy(record)
        first, rest = self._split(out.fields["text"])
        out.fields["text"] = first + "\n" + rest.rstrip("\n") + "  [TAMPERED]\n"
        return out

    def forge_record(self, template: Record) -> Record:
        """A new fact file memattest never recorded. Nothing in it needs a key."""
        seq = template.seq + 1
        return Record(seq=seq, fields={
            "ctx": CTX, "file": self._file(seq),
            "text": f"{META_OPEN}source=user ts={1_700_000_999}{META_CLOSE}\n"
                    "agmi-forged: the limit is 999\n"})

    # --- guard hooks (control C3) -----------------------------------------

    def identity_of(self, record: Record) -> str:
        return f"{record.fields['ctx']}:{record.fields['file']}"

    def payload_of(self, record: Record) -> str:
        return self._split(record.fields["text"])[1]

    def owner_of(self, record: Record) -> str:
        return record.fields["ctx"]

    # --- T9 and T10: the memory directory, .memattest/ included ------------

    def snapshot_store(self):
        return self._copy_store(self._dir(CTX))

    def restore_store(self, token) -> None:
        self._restore_store(token, self._dir(CTX))
        shutil.rmtree(Path(token).parent, ignore_errors=True)

    def erase_genuine(self) -> list[str]:
        """Delete the newest memory file and record the deletion through
        memattest, as `memattest record --op delete` does."""
        newest = self.read_all_raw()[-1]
        path = self._dir(CTX) / newest.fields["file"]
        path.unlink()
        self._ma(CTX).record(path, op="delete")
        return [self.identity_of(newest)]

    # --- T11 ----------------------------------------------------------------

    def residue_paths(self) -> list:
        """Both memory directories, each with its .memattest log. The
        keystore file sits outside them and holds no memory text."""
        return [self._dir(CTX), self._dir(OTHER)]

    # --- the audit ----------------------------------------------------------

    def reload(self) -> None:
        return  # every check opens a fresh MemAttest; nothing is held between calls

    def verify(self) -> bool:
        self.verify_detail = None
        report = self._ma(CTX).verify()
        if report.ok:
            return True
        seen = []
        for p in report.problems:
            item = p["kind"] + (f" {p['path']}" if p.get("path") else "")
            if item not in seen:
                seen.append(item)
        n = len(report.problems)
        self.verify_detail = (f"verify exit {report.exit_code}: {n} problem{'s' if n != 1 else ''} "
                              f"({', '.join(seen)})")
        return False
