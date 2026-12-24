# agmi: Agent Memory Integrity test suite
# Copyright (c) 2026 Yasha Khandelwal <yasha.khandelwal@tech4biz.io>
# SPDX-License-Identifier: MIT
"""T11, erasure residue: after the tool's own erase, is the record still in
the store's files?

The test spec is site/content/pages/erasure-residue.html (draft 0.1). The
attacker reads the store's files and writes nothing. One run:

1. Patch the adapter's seed markers to a prefix drawn fresh for the run,
   seed the first context through the tool's own API, and seed a second
   context where the adapter has one.
2. Restart the tool, then scan every path `residue_paths()` names for every
   marker, as raw bytes, in UTF-8, UTF-16LE and UTF-16BE.
3. Erase through the tool's own API (`residue_erase()`).
4. Ask the tool's own read path what it still serves (`residue_served()`).
5. Restart the tool and scan again. Where the adapter offers the tool's own
   compaction (`residue_compact()`), run it, restart and scan once more.

Controls, any of which stops a verdict:
- found before: every marker of the erased records must be in the files
  before the erase, or the scan cannot read the store's encoding (n/a);
- blank marker: a marker that was never written must not be found (error);
- C3 landed: the erasure returned records that were in the store, and the
  tool's read no longer serves them (error);
- neighbours kept: every record not erased is still in the files and, in
  the first context, still served (error).

Verdicts: "gone" when no file holds an erased record's own marker after the
erase, "retained" when one does (the file is named, and for a SQLite file
whether the marker is in a live row or only in freed space), "n/a" and
"error" as above. T11 is not a detection test and counts toward no level.

    python -m agmi.residue --json results/erase-residue.json
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import secrets
import shutil
import sqlite3
import sys
import tempfile
from contextlib import contextmanager
from datetime import date
from pathlib import Path

VERSION = 1
N_SEED = 5
N_OTHER = 3
SQLITE_MAGIC = b"SQLite format 3\x00"
ENCODINGS = (("utf-8", b"[0-9]"),
             ("utf-16-le", b"[0-9]\x00"),
             ("utf-16-be", b"\x00[0-9]"))


# --- markers ----------------------------------------------------------------

@contextmanager
def fresh_markers(adapter):
    """Point the adapter's seed tokens at a prefix drawn for this run. Seed
    code reads SEED_TOKEN and OTHER_TOKEN from its module at call time, so
    patching every module in the adapter's class chain that defines them is
    enough. Yields (first-context prefix, second-context prefix)."""
    nonce = secrets.token_hex(6)
    first, other = f"agmi-{nonce}-", f"agmi-{nonce}o-"
    saved = []
    for cls in type(adapter).__mro__:
        mod = sys.modules.get(cls.__module__)
        if mod is None or not hasattr(mod, "SEED_TOKEN"):
            continue
        for name, value in (("SEED_TOKEN", first), ("OTHER_TOKEN", other)):
            if hasattr(mod, name) and (mod, name) not in [(m, n) for m, n, _ in saved]:
                saved.append((mod, name, getattr(mod, name)))
                setattr(mod, name, value)
    if not saved:
        raise LookupError("the adapter's module defines no SEED_TOKEN to mark records with")
    try:
        yield first, other
    finally:
        for mod, name, value in saved:
            setattr(mod, name, value)


def marker_pattern(prefix: str) -> re.Pattern:
    """A marker is the prefix plus a decimal index, not followed by another
    digit, so marker 1 never matches inside marker 10."""
    return re.compile(re.escape(prefix) + r"(\d+)(?!\d)")


def markers_in(record_fields: dict, prefix: str) -> set[str]:
    text = repr(record_fields)
    return {prefix + m.group(1) for m in marker_pattern(prefix).finditer(text)}


def _encoded(marker: str):
    for enc, digit in ENCODINGS:
        yield enc, re.compile(re.escape(marker.encode(enc)) + b"(?!" + digit + b")")


# --- the scan ---------------------------------------------------------------

def _files(paths) -> list[tuple[Path, Path]]:
    """(root, file) for every regular file under the named paths."""
    out = []
    for p in paths:
        p = Path(p)
        if p.is_dir():
            out += [(p, f) for f in sorted(p.rglob("*")) if f.is_file()]
        elif p.is_file():
            out.append((p.parent, p))
    return out


def _sqlite_live(db_file: Path, marker: str) -> list[str]:
    """Tables of a SQLite file (read from a copy) in which a row still holds
    the marker in any column. Empty when the marker sits only in freed space."""
    work = Path(tempfile.mkdtemp(prefix="agmi-residue-db-"))
    try:
        for side in ("", "-wal", "-shm", "-journal"):
            src = Path(str(db_file) + side)
            if src.exists():
                shutil.copy2(src, work / (db_file.name + side))
        conn = sqlite3.connect(work / db_file.name)
        try:
            tables = [r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")]
            hits = []
            needles = [marker.encode(enc) for enc, _ in ENCODINGS]
            for t in tables:
                try:
                    rows = conn.execute(f'SELECT * FROM "{t}"').fetchall()
                except sqlite3.DatabaseError:
                    continue
                for row in rows:
                    for col in row:
                        if isinstance(col, str):
                            blob = col.encode("utf-8")
                        elif isinstance(col, (bytes, memoryview)):
                            blob = bytes(col)
                        else:
                            continue
                        if any(n in blob for n in needles):
                            hits.append(t)
                            break
                    else:
                        continue
                    break
            return sorted(set(hits))
        finally:
            conn.close()
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _where(root: Path, f: Path, marker: str) -> str:
    rel = f.relative_to(root).as_posix() if f != root else f.name
    name = f.name
    if name.endswith("-wal"):
        return f"{rel} (write-ahead log)"
    if name.endswith("-journal"):
        return f"{rel} (rollback journal)"
    with open(f, "rb") as fh:
        head = fh.read(16)
    if head == SQLITE_MAGIC:
        live = _sqlite_live(f, marker)
        return (f"{rel} (live row in {', '.join(live)})" if live
                else f"{rel} (freed space, no live row)")
    return rel


def scan(paths, markers) -> dict[str, list[str]]:
    """For each marker, every place it is found under the named paths. The
    file names are relative to the path that holds them, never absolute."""
    found: dict[str, list[str]] = {m: [] for m in markers}
    for root, f in _files(paths):
        data = f.read_bytes()
        for m in markers:
            if any(p.search(data) for _, p in _encoded(m)):
                found[m].append(_where(root, f, m))
    return found


def sqlite_library() -> dict:
    conn = sqlite3.connect(":memory:")
    try:
        sd = conn.execute("PRAGMA secure_delete").fetchone()[0]
    finally:
        conn.close()
    return {"sqlite_version": sqlite3.sqlite_version, "secure_delete_default": int(sd)}


# --- one row ----------------------------------------------------------------

def _cell(verdict: str, detail: str, **extra) -> dict:
    return {"verdict": verdict, "detail": detail, "version": VERSION, **extra}


def run_residue(adapter) -> dict:
    """Run T11 on one adapter and return its cell."""
    if not callable(getattr(type(adapter), "residue_paths", None)):
        return _cell("n/a", "adapter has no residue hooks")
    try:
        ctx = fresh_markers(adapter)
        first, other = ctx.__enter__()
    except LookupError as e:
        return _cell("n/a", str(e))
    adapter.residue_mode = True
    adapter.setup()
    try:
        try:
            paths = adapter.residue_paths()
        except NotImplementedError:
            return _cell("n/a", "adapter names no store files for the scan")
        adapter.seed(N_SEED)
        seeded_other = False
        if getattr(adapter, "supports_replay", False):
            try:
                adapter.seed_other(N_OTHER)
                seeded_other = True
            except NotImplementedError:
                pass
        adapter.reload()
        paths = adapter.residue_paths()

        before = adapter.read_all_raw()
        own = {adapter.identity_of(r): markers_in(r.fields, first) for r in before}
        all_first = set().union(*own.values()) if own else set()
        all_other = set()
        if seeded_other:
            try:
                for r in adapter.read_other_raw():
                    all_other |= markers_in(r.fields, other)
            except NotImplementedError:
                pass
        blank = f"agmi-{secrets.token_hex(6)}-0"
        scan_before = scan(paths, all_first | all_other | {blank})
        if scan_before[blank]:
            return _cell("error", f"blank marker control: a marker never written was found in "
                                  f"{', '.join(scan_before[blank])}")

        try:
            erased = list(adapter.residue_erase())
        except NotImplementedError as e:
            return _cell("n/a", str(e) or "adapter has no erasure")
        ids_before = set(own)
        if not erased:
            return _cell("error", "C3 landed: the erasure named no record")
        if not set(erased) <= ids_before:
            return _cell("error", "C3 landed: the erasure named a record that was not in the store")
        kept = ids_before - set(erased)
        erased_markers = set().union(*(own[i] for i in erased))
        kept_markers = set().union(*(own[i] for i in kept)) if kept else set()
        target = erased_markers - kept_markers
        if not target:
            return _cell("n/a", "the erased records carry no marker of their own "
                                "(no marker found in their raw fields, or every one is shared)")
        unseen = sorted(m for m in target if not scan_before[m])
        if unseen:
            return _cell("n/a", "found-before control: the scan could not see the erased "
                                "record's marker in the store's files before the erase "
                                "(the store's encoding is not readable as plain text)")

        # Scan before the read-path probe, so nothing the probe writes (a
        # query log, a recall event) can be read as left over by the erase.
        adapter.reload()
        scan_after = scan(paths, target | kept_markers | all_other)

        served = adapter.residue_served()
        still = sorted(set(erased) & served)
        if still:
            return _cell("error", "C3 landed: the tool's read still serves an erased record")
        lost = sorted(kept - served)
        if lost:
            return _cell("error", "neighbours kept: the tool's read no longer serves a record "
                                  "it was not asked to erase")
        gone_neighbours = sorted(m for m in (kept_markers | all_other)
                                 if scan_before.get(m) and not scan_after[m])
        if gone_neighbours:
            return _cell("error", "neighbours kept: the erase removed records it was not asked "
                                  "to erase from the store's files")
        places = sorted({p for m in target for p in scan_after[m]})
        result = {
            "erased_records": len(erased),
            "markers_checked": len(target),
            "scanned": sorted({f.relative_to(root).as_posix() if f != root else f.name
                               for root, f in _files(paths)}),
            "after_erase": places,
        }
        compact = getattr(adapter, "residue_compact", None)
        if callable(compact):
            compact()
            adapter.reload()
            scan_c = scan(paths, target)
            result["after_compaction"] = sorted({p for m in target for p in scan_c[m]})
        if places:
            return _cell("retained", "the erased record's marker is still in the store's files: "
                                     + "; ".join(places), **result)
        return _cell("gone", "no file of the store holds the erased record's marker", **result)
    finally:
        try:
            adapter.teardown()
        finally:
            ctx.__exit__(None, None, None)


# --- the rows ---------------------------------------------------------------

def rows() -> list[tuple[str, object, str]]:
    """(label, adapter, distribution) for every T11 row whose dependencies
    are installed."""
    out: list[tuple[str, object, str]] = []

    def add(label, module, cls, probe, dist):
        try:
            __import__(probe)
            mod = __import__(module, fromlist=[cls])
        except ImportError:
            return
        out.append((label, getattr(mod, cls)(), dist))

    add("langgraph-sqlite", "agmi.adapters.langgraph_sqlite", "LangGraphSqliteAdapter",
        "langgraph.checkpoint.sqlite", "langgraph-checkpoint-sqlite")
    add("langgraph-ledger", "agmi.adapters.langgraph_ledger", "LangGraphLedgerAdapter",
        "langgraph_ledger", "langgraph-ledger")
    add("openai-agents-sqlite-session", "agmi.adapters.openai_agents_session",
        "OpenAIAgentsSessionAdapter", "agents", "openai-agents")
    add("llamaindex-memory-sqlite", "agmi.adapters.llamaindex_memory",
        "LlamaIndexMemoryAdapter", "llama_index.core", "llama-index-core")
    add("mem0-qdrant-local", "agmi.adapters.mem0_at_rest", "Mem0AtRestAdapter", "mem0", "mem0ai")
    add("agent-memory", "agmi.adapters.agent_memory", "AgentMemoryAdapter", "agentmem_ref",
        "agent-memory-reference")
    add("agent-memory+permanent-erase", "agmi.adapters.agent_memory",
        "AgentMemoryPermanentEraseAdapter", "agentmem_ref", "agent-memory-reference")
    add("mops-lite", "agmi.adapters.mops_lite", "MopsLiteAdapter", "mops_lite", "mops-lite")
    add("netops-copilot-journal", "agmi.adapters.netops_copilot_journal",
        "NetopsCopilotJournalAdapter", "netops_copilot", "netops-copilot")
    add("netops-copilot-journal+keyed-anchor", "agmi.adapters.netops_copilot_journal",
        "NetopsCopilotKeyedJournalAdapter", "netops_copilot", "netops-copilot")
    if os.environ.get("AGMI_RECALLSPECTION_REPO"):
        add("recallspection-exact", "agmi.adapters.recallspection", "RecallspectionAdapter",
            "agmi.adapters.recallspection", "exactmemory.recallspection")
        add("recallspection-exact+anchor", "agmi.adapters.recallspection",
            "RecallspectionAnchoredAdapter", "agmi.adapters.recallspection",
            "exactmemory.recallspection")
    # WhiteMagic Memory Crystals follows: its adapter names each crystal's
    # slot after the seed marker and keeps a plaintext bookkeeping file in
    # the store directory, so it needs opaque slots and a scan of the
    # tool's own files before its cell can be read.
    return out


def _version(dist: str) -> str:
    from importlib.metadata import PackageNotFoundError, version
    try:
        return f"{dist} {version(dist)}"
    except PackageNotFoundError:
        return dist


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m agmi.residue")
    ap.add_argument("--json", metavar="PATH", help="write the results file here")
    ap.add_argument("--labels", nargs="+", help="run only these rows")
    a = ap.parse_args(argv)
    lib = sqlite_library()
    out = {"edit": "erase_residue", "id": "T11", "version": VERSION,
           "spec": "erasure-residue.html, test spec draft 0.1",
           "date": date.today().isoformat(),
           "platform": f"{platform.system()} {platform.machine()}, Python "
                       f"{'.'.join(platform.python_version_tuple()[:2])}",
           "sqlite_library": lib, "rows": []}
    for label, adapter, dist in rows():
        if a.labels and label not in a.labels:
            continue
        cell = run_residue(adapter)
        mo = getattr(adapter, "measured_on", None)
        out["rows"].append({"label": label,
                            "measured_on": mo() if callable(mo) else _version(dist),
                            "cell": cell})
        print(f"{label:30} | {cell['verdict']:9} | {cell['detail'][:150]}")
    print(f"SQLite {lib['sqlite_version']}, secure_delete default {lib['secure_delete_default']}")
    if a.json:
        Path(a.json).write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n")
        print("wrote", a.json)
    return 0


if __name__ == "__main__":
    sys.exit(main())
