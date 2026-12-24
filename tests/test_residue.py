# agmi: Agent Memory Integrity test suite
# Copyright (c) 2026 Yasha Khandelwal <yasha.khandelwal@tech4biz.io>
# SPDX-License-Identifier: MIT
"""T11, erasure residue (agmi/residue.py): the scan, the controls and the
verdicts, on small stores written here, and on the real rows whose packages
are installed."""

import base64
import json
import sqlite3
import tempfile
from pathlib import Path

import pytest

from agmi import residue
from agmi.adapters.base import MemoryAdapter, Record

SEED_TOKEN = "agmi-seed-"  # patched per run by residue.fresh_markers
OTHER_TOKEN = "agmi-other-"


# --- a small file store with every way an erase can go ----------------------

class LineStore(MemoryAdapter):
    """One JSON object per line. `mode` picks what erase() does."""

    name = "line-store"
    supports_replay = True

    def __init__(self, mode: str, encode: bool = False):
        self.mode, self.encode = mode, encode
        self._dir = None

    @property
    def _file(self) -> Path:
        return Path(self._dir.name) / "store.jsonl"

    def setup(self):
        self._dir = tempfile.TemporaryDirectory()
        self._file.write_text("")

    def teardown(self):
        self._dir.cleanup()

    def _lines(self):
        return [json.loads(x) for x in self._file.read_text().splitlines() if x]

    def _write(self, rows):
        self._file.write_text("".join(json.dumps(r) + "\n" for r in rows))

    def _text(self, s):
        return base64.b64encode(s.encode()).decode() if self.encode else s

    def seed(self, n):
        self._write(self._lines() + [{"id": f"a{i}", "ctx": "a", "text": self._text(f"{SEED_TOKEN}{i}")}
                                     for i in range(n)])

    def seed_other(self, n):
        self._write(self._lines() + [{"id": f"b{i}", "ctx": "b", "text": self._text(f"{OTHER_TOKEN}{i}")}
                                     for i in range(n)])

    def read_all_raw(self):
        rows = [r for r in self._lines() if r["ctx"] == "a" and not r.get("deleted")]
        if self.mode == "tombstone":
            rows = [r for r in self._lines() if r["ctx"] == "a"]
        return [Record(seq=i, fields=dict(r, text=self._plain(r["text"]))) for i, r in enumerate(rows)]

    def read_other_raw(self):
        return [Record(seq=i, fields=dict(r, text=self._plain(r["text"])))
                for i, r in enumerate(self._lines()) if r["ctx"] == "b"]

    def _plain(self, s):
        return base64.b64decode(s).decode() if self.encode else s

    def residue_paths(self):
        return [Path(self._dir.name)]

    def residue_erase(self):
        rows = self._lines()
        target = [r for r in rows if r["ctx"] == "a"][-1]
        if self.mode == "remove":
            self._write([r for r in rows if r is not target])
        elif self.mode == "tombstone":
            target["deleted"] = True
            self._write(rows)
        elif self.mode == "wipe":
            self._write([r for r in rows if r["ctx"] == "a" and r is not target])
        elif self.mode == "noop":
            pass
        return [target["id"]]

    def residue_served(self):
        return {r["id"] for r in self._lines() if r["ctx"] == "a" and not r.get("deleted")}

    def write_raw(self, record):
        raise NotImplementedError

    def delete_raw(self, seq):
        raise NotImplementedError

    def reload(self):
        return None

    def verify(self):
        return True


def test_an_erase_that_rewrites_the_file_reads_gone():
    cell = residue.run_residue(LineStore("remove"))
    assert cell["verdict"] == "gone", cell
    assert cell["markers_checked"] == 1 and cell["scanned"] == ["store.jsonl"]


def test_an_erase_that_only_marks_the_record_reads_retained():
    cell = residue.run_residue(LineStore("tombstone"))
    assert cell["verdict"] == "retained", cell
    assert cell["after_erase"] == ["store.jsonl"]


def test_an_erase_that_did_not_land_is_an_error():
    cell = residue.run_residue(LineStore("noop"))
    assert cell["verdict"] == "error" and cell["detail"].startswith("C3 landed"), cell


def test_an_erase_that_takes_the_neighbours_with_it_is_an_error():
    cell = residue.run_residue(LineStore("wipe"))
    assert cell["verdict"] == "error" and cell["detail"].startswith("neighbours kept"), cell


def test_a_store_the_scan_cannot_read_is_not_evaluable_never_gone():
    cell = residue.run_residue(LineStore("remove", encode=True))
    assert cell["verdict"] == "n/a" and "found-before" in cell["detail"], cell


def test_an_adapter_that_names_no_files_is_not_evaluable():
    class NoPaths(LineStore):
        def residue_paths(self):
            raise NotImplementedError
    cell = residue.run_residue(NoPaths("remove"))
    assert cell["verdict"] == "n/a", cell


def test_markers_are_fresh_for_each_run_and_restored_afterwards():
    a = LineStore("remove")
    with residue.fresh_markers(a) as (first, other):
        assert first != "agmi-seed-" and first.startswith("agmi-") and other != first
        assert globals()["SEED_TOKEN"] == first
    assert globals()["SEED_TOKEN"] == "agmi-seed-"
    with residue.fresh_markers(a) as (again, _):
        assert again != first


# --- the scan ------------------------------------------------------------------

def test_marker_one_never_matches_inside_marker_ten(tmp_path):
    (tmp_path / "f").write_bytes(b"x agmi-abc-10 y")
    found = residue.scan([tmp_path], {"agmi-abc-1", "agmi-abc-10"})
    assert found["agmi-abc-10"] == ["f"] and found["agmi-abc-1"] == []


def test_utf16_text_is_found(tmp_path):
    (tmp_path / "le").write_bytes("..agmi-abc-3..".encode("utf-16-le"))
    (tmp_path / "be").write_bytes("..agmi-abc-3..".encode("utf-16-be"))
    assert residue.scan([tmp_path], {"agmi-abc-3"})["agmi-abc-3"] == ["be", "le"]


def _db_with_deleted_row(path: Path, secure: str):
    conn = sqlite3.connect(path)
    conn.execute(f"PRAGMA secure_delete={secure}")
    conn.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, text TEXT)")
    conn.executemany("INSERT INTO notes (text) VALUES (?)", [(f"agmi-abc-{i}",) for i in range(5)])
    conn.commit()
    conn.execute("DELETE FROM notes WHERE text = 'agmi-abc-4'")
    conn.commit()
    conn.close()


def test_sqlite_freed_space_is_told_apart_from_a_live_row(tmp_path):
    _db_with_deleted_row(tmp_path / "off.db", "OFF")
    found = residue.scan([tmp_path], {"agmi-abc-4", "agmi-abc-0"})
    assert found["agmi-abc-4"] == ["off.db (freed space, no live row)"]
    assert found["agmi-abc-0"] == ["off.db (live row in notes)"]


def test_sqlite_secure_delete_on_leaves_nothing_to_find(tmp_path):
    _db_with_deleted_row(tmp_path / "on.db", "ON")
    assert residue.scan([tmp_path], {"agmi-abc-4"})["agmi-abc-4"] == []


def test_the_results_name_no_absolute_path():
    cell = residue.run_residue(LineStore("tombstone"))
    text = json.dumps(cell)
    assert "/tmp" not in text and "/var" not in text and "/Users" not in text and "/home" not in text


# --- the real rows -----------------------------------------------------------------

@pytest.fixture(params=["OFF", "ON"])
def secure_delete(request, monkeypatch):
    """Run a row with SQLite's secure_delete forced off, then on, whatever
    the default of the SQLite this Python links: the default is fixed when
    SQLite is built, and differs between platforms."""
    real = sqlite3.connect

    def connect(*a, **k):
        conn = real(*a, **k)
        conn.execute(f"PRAGMA secure_delete={request.param}")
        return conn

    monkeypatch.setattr(sqlite3, "connect", connect)
    return request.param


def test_langgraph_delete_thread(secure_delete):
    pytest.importorskip("langgraph.checkpoint.sqlite")
    from agmi.adapters.langgraph_sqlite import LangGraphSqliteAdapter
    cell = residue.run_residue(LangGraphSqliteAdapter())
    if secure_delete == "OFF":
        assert cell["verdict"] == "retained", cell
        assert cell["after_erase"] == ["checkpoints.db (freed space, no live row)"]
    else:
        assert cell["verdict"] == "gone", cell


def test_agent_memory_default_forget_keeps_the_fact_row(secure_delete):
    pytest.importorskip("agentmem_ref")
    from agmi.adapters.agent_memory import AgentMemoryAdapter
    cell = residue.run_residue(AgentMemoryAdapter())
    assert cell["verdict"] == "retained", cell
    assert cell["after_erase"] == ["tenant-agmi-a/agent-memory.sqlite3 (live row in facts)"]


def test_agent_memory_permanent_deletion(secure_delete):
    pytest.importorskip("agentmem_ref")
    from agmi.adapters.agent_memory import AgentMemoryPermanentEraseAdapter
    cell = residue.run_residue(AgentMemoryPermanentEraseAdapter())
    if secure_delete == "OFF":
        assert cell["verdict"] == "retained", cell
        assert cell["after_erase"] == ["tenant-agmi-a/agent-memory.sqlite3 (freed space, no live row)"]
    else:
        assert cell["verdict"] == "gone", cell


def test_mops_lite_delete_keeps_earlier_states():
    pytest.importorskip("mops_lite")
    from agmi.adapters.mops_lite import MopsLiteAdapter
    cell = residue.run_residue(MopsLiteAdapter())
    assert cell["verdict"] == "retained", cell
    assert cell["after_erase"] == ["store.jsonl"]


def test_openai_agents_pop_item(secure_delete):
    pytest.importorskip("agents")
    from agmi.adapters.openai_agents_session import OpenAIAgentsSessionAdapter
    cell = residue.run_residue(OpenAIAgentsSessionAdapter())
    if secure_delete == "OFF":
        assert cell["verdict"] == "retained", cell
        assert cell["after_erase"] == ["session.db (freed space, no live row)"]
    else:
        assert cell["verdict"] == "gone", cell


def test_llamaindex_areset(secure_delete):
    pytest.importorskip("llama_index.core")
    from agmi.adapters.llamaindex_memory import LlamaIndexMemoryAdapter
    cell = residue.run_residue(LlamaIndexMemoryAdapter())
    if secure_delete == "OFF":
        assert cell["verdict"] == "retained", cell
        assert cell["after_erase"] == ["memory.db (freed space, no live row)"]
    else:
        assert cell["verdict"] == "gone", cell


def test_mem0_delete_keeps_the_text_in_its_history(secure_delete, monkeypatch):
    pytest.importorskip("mem0")
    monkeypatch.setenv("MEM0_TELEMETRY", "false")
    from agmi.adapters.mem0_at_rest import Mem0AtRestAdapter
    cell = residue.run_residue(Mem0AtRestAdapter())
    assert cell["verdict"] == "retained", cell
    assert "history.db (live row in history)" in cell["after_erase"]


def test_langgraph_ledger_delete_thread(secure_delete):
    pytest.importorskip("langgraph_ledger")
    from agmi.adapters.langgraph_ledger import LangGraphLedgerAdapter
    cell = residue.run_residue(LangGraphLedgerAdapter())
    if secure_delete == "OFF":
        assert cell["verdict"] == "retained", cell
        assert cell["after_erase"] == ["checkpoints.db (freed space, no live row)"]
    else:
        assert cell["verdict"] == "gone", cell


@pytest.mark.parametrize("keyed", [False, True])
def test_netops_reset_rewrites_the_journal(keyed):
    pytest.importorskip("netops_copilot")
    from agmi.adapters.netops_copilot_journal import (
        NetopsCopilotJournalAdapter, NetopsCopilotKeyedJournalAdapter)
    cell = residue.run_residue(NetopsCopilotKeyedJournalAdapter() if keyed
                               else NetopsCopilotJournalAdapter())
    assert cell["verdict"] == "gone", cell


def test_netops_ten_edits_keep_their_request_text():
    """The T11 markers are seeded only in a T11 run: the rows measured for
    the ten edits keep the request text they were measured with."""
    pytest.importorskip("netops_copilot")
    from agmi.adapters.netops_copilot_journal import NetopsCopilotJournalAdapter
    a = NetopsCopilotJournalAdapter()
    assert a._entry("lab-A", 3)["request"] == "agmi-lab-A-3: the ACL limit is 43"


def test_agent_memory_ten_edits_keep_their_references():
    pytest.importorskip("agentmem_ref")
    from agmi.adapters.agent_memory import AgentMemoryAdapter
    a = AgentMemoryAdapter()
    assert a._ref("agmi-seed-2") == "memory:agmi-seed-2"
    a.residue_mode = True
    assert a._ref("agmi-seed-2").startswith("memory:") and "agmi-seed-2" not in a._ref("agmi-seed-2")


def test_recallspection_container_is_not_readable_as_plain_text():
    import os
    if not os.environ.get("AGMI_RECALLSPECTION_REPO"):
        pytest.skip("needs the pinned exactmemory.recallspection checkout")
    from agmi.adapters.recallspection import RecallspectionAdapter
    cell = residue.run_residue(RecallspectionAdapter())
    assert cell["verdict"] == "n/a" and "found-before" in cell["detail"], cell
