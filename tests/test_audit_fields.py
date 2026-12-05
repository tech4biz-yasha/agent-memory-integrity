# agmi: Agent Memory Integrity test suite
# Copyright (c) 2026 Yasha Khandelwal <yasha.khandelwal@tech4biz.io>
# SPDX-License-Identifier: MIT

"""The class (b) fields of an audit row.

A row whose verify() is a separate audit call names what that call reads
(audit_target, on the row) and records, for each cell where the call ran,
the microseconds from the edit to the call (audit_interval_us, on the cell,
a whole number: the results file carries no floats).
A read-path row carries neither. The interval is timing, so comparing two
runs never reads it.
"""

from __future__ import annotations

import importlib
import inspect
import json
import pkgutil
import sys
from pathlib import Path

import pytest

import agmi.adapters
from agmi.adapters.base import MemoryAdapter
from agmi.adapters.openfang import OpenFangAdapter
from agmi.attacks.at_rest import TamperAttack
from agmi.full_runner import _row
from agmi.render import compare

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results" / "scorecard.json"


def _adapter_classes() -> list[type]:
    """Every adapter class the package defines, from the modules this
    environment can import."""
    seen: dict[int, type] = {}
    for mod in pkgutil.iter_modules(agmi.adapters.__path__):
        try:
            m = importlib.import_module(f"agmi.adapters.{mod.name}")
        except Exception:  # noqa: BLE001 - a store not installed here
            continue
        for _, obj in inspect.getmembers(m, inspect.isclass):
            if (issubclass(obj, MemoryAdapter) and obj.__module__ == m.__name__
                    and not inspect.isabstract(obj)):
                seen[id(obj)] = obj
    return list(seen.values())


def test_every_audit_adapter_names_its_audit_target_and_no_read_adapter_does():
    classes = _adapter_classes()
    audit = [c for c in classes if getattr(c, "detection_point", "read") == "audit"]
    assert audit, "no audit adapter importable here"
    for c in classes:
        target = getattr(c, "audit_target", None)
        if getattr(c, "detection_point", "read") == "audit":
            assert isinstance(target, str) and target.strip(), f"{c.__name__} has no audit_target"
        else:
            assert target is None, f"{c.__name__} is read-path but names an audit_target"


def test_a_completed_cell_records_the_interval_from_edit_to_verify():
    res = TamperAttack().run(OpenFangAdapter(strict_tip=True))
    assert res.error is None and res.guard is None
    assert type(res.interval_us) is int and res.interval_us >= 0


def test_no_interval_when_the_edit_did_not_land():
    class NoEdit(TamperAttack):
        def tamper(self, adapter):  # the C3 guard refuses an edit that never happened
            self._ctx["pos"] = 0

    res = NoEdit().run(OpenFangAdapter(strict_tip=True))
    assert res.status == "ERROR"
    assert res.interval_us is None


def _row_for(label, point, interval):
    class A:
        name = "tamper"

    cells = {(label, "tamper"): "reported" if point == "audit" else "safe"}
    targets = {label: "the file x"} if point == "audit" else {}
    intervals = {(label, "tamper"): interval} if interval is not None else {}
    return _row(label, {label: point}, {}, targets, cells, {}, intervals, [A()], [])


def test_the_runner_writes_the_fields_on_an_audit_row_only():
    audit = _row_for("s-audit", "audit", 1480)
    assert audit["audit_target"] == "the file x"
    assert audit["cells"]["tamper"]["audit_interval_us"] == 1480
    assert list(audit) == ["label", "checked_at", "measured_on", "audit_target", "cells"]
    read = _row_for("s-read", "read", None)
    assert "audit_target" not in read
    assert "audit_interval_us" not in read["cells"]["tamper"]
    assert list(read) == ["label", "checked_at", "measured_on", "cells"]


def test_compare_ignores_the_interval():
    a = {"rows": [_row_for("s", "audit", 1480)]}
    b = {"rows": [_row_for("s", "audit", 97000)]}
    assert compare(a, b) == []


@pytest.fixture(scope="module")
def results():
    return json.loads(RESULTS.read_bytes())


def test_the_results_file_carries_the_fields_on_every_audit_row_and_nowhere_else(results):
    audit_rows = [r for r in results["rows"] if r.get("checked_at") == "audit"]
    assert audit_rows
    for r in results["rows"]:
        if r.get("checked_at") != "audit":
            assert "audit_target" not in r, r["label"]
            assert not any("audit_interval_us" in c for c in r["cells"].values()), r["label"]
            continue
        assert isinstance(r.get("audit_target"), str) and r["audit_target"].strip(), r["label"]
        for name, c in r["cells"].items():
            if c["status"] in ("reported", "VULNERABLE"):
                us = c.get("audit_interval_us")
                assert type(us) is int and us >= 0, f"{r['label']} / {name}"
            else:
                assert "audit_interval_us" not in c, f"{r['label']} / {name}"


def test_the_results_file_holds_no_floats(results):
    """The submission record and the v0.1 report canonicalise this file under
    RFC 8785 for a JSON subset with no floats; a float would break both."""
    def walk(v, where):
        assert not isinstance(v, float), f"float at {where}"
        if isinstance(v, dict):
            for k, x in v.items():
                walk(x, f"{where}/{k}")
        elif isinstance(v, list):
            for i, x in enumerate(v):
                walk(x, f"{where}[{i}]")
    walk(results, "")


def test_the_results_file_names_the_target_each_adapter_states(results):
    by_name = {}
    for c in _adapter_classes():
        if getattr(c, "detection_point", "read") == "audit":
            by_name[c.name] = c.audit_target
    # labels match adapter names except where the runner relabels a row
    relabel = {"inspeximus-rcpt+dir": "inspeximus-rows+sidecar",
               "inspeximus-rcpt+dir+home": "inspeximus-rows+sidecar+head"}
    checked = 0
    for r in results["rows"]:
        name = relabel.get(r["label"], r["label"])
        if r.get("checked_at") == "audit" and name in by_name:
            assert r["audit_target"] == by_name[name], r["label"]
            checked += 1
    assert checked


def test_the_report_carries_both_fields(results):
    pytest.importorskip("agent_evidence_vectors.w3creport")
    from agmi import report_v01
    report = report_v01.emit(results, RESULTS.read_bytes(), "results/scorecard.json")
    rows = {r["label"]: r for r in results["rows"]}
    seen = 0
    for chk in report["checks"]:
        ann = chk["annotations"]
        row = rows[ann["store"]]
        cell = row["cells"][ann["edit"]]
        assert ann.get("audit-target") == row.get("audit_target")
        assert ann.get("audit-interval-us") == cell.get("audit_interval_us")
        seen += "audit-interval-us" in ann
    assert seen


def test_a_store_page_shows_both_fields_on_an_audit_row_only():
    sys.path.insert(0, str(ROOT / "site"))
    try:
        render = importlib.import_module("render")
    finally:
        sys.path.pop(0)
    row = {"audit_target": "the file x",
           "cells": {"tamper": {"audit_interval_us": 412}, "truncate": {"audit_interval_us": 2000},
                     "forge": {"status": "n/a"}}}
    html = render.Site.audit_facts(row)
    assert "<dt>Audit reads</dt><dd>the file x</dd>" in html
    assert "<dt>Audit run</dt><dd>0.41 to 2.00 ms after each edit, over 2 edits</dd>" in html
    assert render.Site.audit_facts({"cells": {}}) == ""
