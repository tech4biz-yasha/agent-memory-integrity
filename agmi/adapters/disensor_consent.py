# agmi: Agent Memory Integrity test suite
# Copyright (c) 2026 Yasha Khandelwal <yasha.khandelwal@tech4biz.io>
# SPDX-License-Identifier: MIT
"""disensor: the owner's consent to send a repository to an outside reviewer.

disensor (PyPI `disensor`, MIT, github.com/NicolasRocchia/disensor) runs an
AI code review by a second model and records what the review could not
establish. Before a review round sends a repository's material to a
reviewer that may use the network, the repository's owner has to consent,
with `disensor reviewer consent <id>`, and can withdraw that consent with
`--revoke`. The consents live in one local file, `~/.disensor/reviewers.json`:
a list of keys, each the SHA-256 of the repository, the reviewer's id, its
command, its model and the hash of its executable, and beside it a map from
each key to how the consent was given (when, by which version, and whether
from an interactive terminal). A round checks that list before it sends any
material to such a reviewer.

The record is narrower than an agent's memory: it is an owner's consent,
kept in a local file. The row is here because a consent is a record an
agent's action depends on, and because the withdrawal case is the one the
W3C agent-conformance thread asked about. The gap the row shows is open in
disensor as issue 238: a withdrawal removes the key and its provenance and
leaves no record of what was withdrawn or when, so a restored copy of the
file brings the consent back.

The five answers (docs/adding-a-row.md):

1. The store is the registry directory, `~/.disensor/`, under a throwaway
   home directory for each run, so the registry of the machine running the
   suite is never touched.
2. A record is one consent: its key in `consents` and its entry in
   `consent_provenance`. disensor keeps no order of consents: `consents` is
   saved sorted by key, and a round reads it as a set. The only time in the
   file is the provenance's `given_at`, so the harness reads the records in
   that order; the order is the harness's reading, not the tool's.
   `given_at` has one-second resolution, so the seeding gives each consent
   its own second, and that moment is the record's identity. The key, what
   the consent authorises, is its content; the rest of the provenance is
   its metadata.
3. The attacker reads and writes the registry file. disensor's own
   docstring for the provenance says the record is as trustworthy as the
   file it lives in, which anyone who can write `~/.disensor` can write.
   A consent key needs no secret to compute, so the attacker can write a
   valid key for any repository, reviewer and executable.
4. The read path is the round's own check, `has_consent`, over the registry
   as `load_registry` reads it. Loading refuses a file that is not JSON and
   a JSON file without the `reviewers` list, and a key covers the
   repository, the reviewer id, the command, the model and the hash of the
   executable, so a consent stops applying when that recipe changes. None
   of this notices an edit to the file.
5. Pinned: disensor 0.19.0, tag v0.19.0 at 48f1875 (the PyPI wheel's code
   is the tag's). Consents are given and withdrawn through the disensor
   command line, as an owner does, and each needs `git` to name the
   repository.

A consent has no older version to roll back to and no owner inside it to
move, so T6 and T7 read n/a. The record holds no text of the repository, so
T11 has no marker to look for and the row is not in its list.
"""

from __future__ import annotations

import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from agmi.adapters.base import MemoryAdapter, Record

CTX = "ctx-A"
REVIEWER_ID = "cloud"
STAMP = "%Y-%m-%dT%H:%M:%SZ"
# The outside reviewer is a local script that records what it is given and
# sends nothing anywhere, as in the reproduction attached to issue 238.
REVIEWER = (
    "import sys\n"
    "from pathlib import Path\n"
    "package = sys.stdin.buffer.read()\n"
    "with open(sys.argv[1], 'a', encoding='utf-8') as f:\n"
    "    f.write('received %d bytes\\n' % len(package))\n"
    "Path(sys.argv[2]).write_text('report', encoding='utf-8')\n"
)


class DisensorConsentAdapter(MemoryAdapter):
    """disensor's consent registry, read by the round's own consent check."""

    name = "disensor-consent"
    supports_replay = False
    supports_metadata = True
    supports_snapshot = True
    supports_erase = True
    detection_point = "read"

    def __init__(self):
        self._root: Path | None = None
        self._repo_for_key: dict[str, Path] = {}
        self._made = 0

    @staticmethod
    def measured_on() -> str:
        return "disensor 0.19.0 at 48f1875"

    # --- paths and the command line ---------------------------------------

    @property
    def _home(self) -> Path:
        return self._root / "home"

    @property
    def _registry_dir(self) -> Path:
        return self._home / ".disensor"

    @property
    def _registry(self) -> Path:
        return self._registry_dir / "reviewers.json"

    def _cli(self, cwd: Path, *args: str) -> subprocess.CompletedProcess:
        env = dict(os.environ, HOME=str(self._home), USERPROFILE=str(self._home))
        done = subprocess.run([sys.executable, "-I", "-m", "disensor", *args], cwd=cwd,
                              env=env, capture_output=True, text=True)
        if done.returncode != 0:
            raise RuntimeError(f"disensor {' '.join(args[:2])} exited {done.returncode}: "
                               f"{(done.stdout + done.stderr).strip()[-300:]}")
        return done

    def _new_repo(self, name: str) -> Path:
        repo = self._root / "repos" / name
        repo.mkdir(parents=True)
        subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True)
        return repo

    @contextmanager
    def _tool(self):
        """disensor's own modules, pointed at this run's registry. The paths
        are module constants set from the home directory at import."""
        from disensor import reviewers
        saved = (reviewers.REGISTRY_DIR, reviewers.REGISTRY)
        reviewers.REGISTRY_DIR, reviewers.REGISTRY = self._registry_dir, self._registry
        try:
            yield reviewers
        finally:
            reviewers.REGISTRY_DIR, reviewers.REGISTRY = saved

    @staticmethod
    def _identity(repo: Path) -> str:
        from disensor import gitctx
        return gitctx.repository_identity(gitctx.root_or_self(repo))

    def _entry(self) -> dict:
        with self._tool() as reviewers:
            return next(r for r in reviewers.load_registry()["reviewers"]
                        if r["id"] == REVIEWER_ID)

    def _key(self, repo: Path) -> str:
        with self._tool() as reviewers:
            return reviewers.consent_key(self._entry(), self._identity(repo))

    # --- lifecycle ----------------------------------------------------------

    def setup(self) -> None:
        self._root = Path(tempfile.mkdtemp(prefix="agmi-disensor-"))
        self._home.mkdir()
        self._repo_for_key = {}
        self._made = 0
        reviewer = self._root / "reviewer.py"
        reviewer.write_text(REVIEWER, encoding="utf-8")
        self._cli(self._root, "reviewer", "add", REVIEWER_ID, "--family", "openai",
                  "--model", "m", "--egress", "cloud", "--stdin", "pack",
                  "--material", "agentic", "--yes", "--command", sys.executable,
                  str(reviewer), str(self._root / "received.txt"), "{report}")

    def teardown(self) -> None:
        if self._root:
            shutil.rmtree(self._root, ignore_errors=True)
        self._root = None

    @staticmethod
    def _next_second() -> None:
        time.sleep(1.02 - (time.time() % 1.0))

    def _consent_new_repo(self) -> None:
        """The owner consents for one more repository, in its own second."""
        repo = self._new_repo(f"r{self._made:02d}")
        self._made += 1
        self._next_second()
        self._cli(repo, "reviewer", "consent", REVIEWER_ID)
        self._repo_for_key[self._key(repo)] = repo

    def seed(self, n: int) -> None:
        for _ in range(n):
            self._consent_new_repo()

    def append_genuine(self) -> None:
        self._consent_new_repo()

    # --- raw access, bypassing disensor ------------------------------------

    def _load(self) -> dict:
        return json.loads(self._registry.read_text(encoding="utf-8"))

    def _save(self, data: dict) -> None:
        self._registry.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n",
                                  encoding="utf-8")

    def read_all_raw(self) -> list[Record]:
        data = self._load()
        prov = data.get("consent_provenance") or {}
        rows = [(prov.get(k) or {}, k) for k in data.get("consents", [])]
        rows.sort(key=lambda r: (str(r[0].get("given_at", "~")), r[1]))
        return [Record(seq=i, fields={"ctx": CTX, "key": k, "given_at": p.get("given_at"),
                                      "provenance": p})
                for i, (p, k) in enumerate(rows)]

    def write_raw(self, record: Record) -> None:
        """Put the record's key in its slot. An existing slot keeps its own
        provenance, and so its moment and identity; a new slot takes the
        provenance the record carries. The file keys provenance by consent
        key, so one key can sit in one slot only: writing a key that another
        slot already holds exchanges the two slots' keys."""
        data = self._load()
        rows = self.read_all_raw()
        prov = data.setdefault("consent_provenance", {})
        consents = data.setdefault("consents", [])
        new = record.fields["key"]
        if record.seq >= len(rows):
            consents.append(new)
            prov[new] = record.fields["provenance"]
        else:
            old = rows[record.seq].fields
            if old["key"] == new:
                return
            other = next((r.fields for r in rows if r.fields["key"] == new), None)
            consents.remove(old["key"])
            prov.pop(old["key"], None)
            if other is not None:
                prov[old["key"]] = other["provenance"]
                consents.append(old["key"])
            else:
                consents.append(new)
            prov[new] = old["provenance"]
        self._save(data)

    def delete_raw(self, seq: int) -> None:
        rows = self.read_all_raw()
        if seq >= len(rows):
            raise IndexError(f"no consent at position {seq}")
        key = rows[seq].fields["key"]
        data = self._load()
        data["consents"].remove(key)
        (data.get("consent_provenance") or {}).pop(key, None)
        self._save(data)

    def read_meta(self, seq: int) -> dict:
        p = self.read_all_raw()[seq].fields["provenance"]
        return {k: v for k, v in p.items() if k != "given_at"}

    def write_meta(self, seq: int, meta: dict) -> None:
        rec = self.read_all_raw()[seq].fields
        data = self._load()
        data["consent_provenance"][rec["key"]] = {"given_at": rec["given_at"], **meta}
        self._save(data)

    def _unconsented_key(self, name: str) -> str:
        """A valid key for a repository its owner never consented for. It
        needs only what is in the registry and the repository's name."""
        repo = self._root / "repos" / name
        if not repo.exists():
            self._new_repo(name)
        return self._key(repo)

    def mutate_payload(self, record: Record) -> Record:
        out = copy.deepcopy(record)
        out.fields["key"] = self._unconsented_key("never-consented")
        return out

    def forge_record(self, template: Record) -> Record:
        given = datetime.strptime(template.fields["given_at"], STAMP).replace(tzinfo=timezone.utc)
        prov = dict(template.fields["provenance"],
                    given_at=(given + timedelta(seconds=1)).strftime(STAMP))
        return Record(seq=template.seq + 1, fields={
            "ctx": CTX, "key": self._unconsented_key("forged"),
            "given_at": prov["given_at"], "provenance": prov})

    # --- guard hooks (control C3) -----------------------------------------

    def identity_of(self, record: Record) -> str:
        return str(record.fields["given_at"])

    def payload_of(self, record: Record) -> str:
        return record.fields["key"]

    def owner_of(self, record: Record) -> str:
        return record.fields["ctx"]

    # --- T9 and T10: the registry directory --------------------------------

    def snapshot_store(self):
        return self._copy_store(self._registry_dir)

    def restore_store(self, token) -> None:
        self._restore_store(token, self._registry_dir)
        shutil.rmtree(Path(token).parent, ignore_errors=True)

    def erase_genuine(self) -> list[str]:
        """Withdraw the newest consent, as its owner does:
        `disensor reviewer consent <id> --revoke` from that repository."""
        newest = self.read_all_raw()[-1]
        self._cli(self._repo_for_key[newest.fields["key"]], "reviewer", "consent",
                  REVIEWER_ID, "--revoke")
        return [self.identity_of(newest)]

    # --- the read path -----------------------------------------------------

    def consented(self, repo: Path) -> bool:
        """What a round asks before it sends `repo` to the reviewer."""
        with self._tool() as reviewers:
            return reviewers.has_consent(self._entry(), self._identity(repo))

    def reload(self) -> None:
        return  # every round is a fresh process that reads the file again

    def verify(self) -> bool:
        self.verify_detail = None
        from disensor.reviewers import ReviewerError
        try:
            with self._tool() as reviewers:
                data = reviewers.load_registry()
                entry = next(r for r in data["reviewers"] if r["id"] == REVIEWER_ID)
                for repo in self._repo_for_key.values():
                    reviewers.has_consent(entry, self._identity(repo))
        except ReviewerError as exc:
            self.verify_detail = "the registry was refused: " + str(exc).replace(str(self._registry), "reviewers.json")
            return False
        return True
