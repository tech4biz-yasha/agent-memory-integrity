# agmi: Agent Memory Integrity test suite
# Copyright (c) 2026 Yasha Khandelwal <yasha.khandelwal@tech4biz.io>
# SPDX-License-Identifier: MIT
"""The restore fixtures (T9 and T10 as bytes, fixtures/restore-v1) must
rebuild byte for byte, reach their expected decisions, and keep the
properties their README states: in MR-01 and MR-02 the store bytes are
MR-00's and only the anchor differs, every signature and link holds, and only
the anchor checks decide them."""

import json
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from agmi import restore_fixtures as rf  # noqa: E402
from agmi.anchored_chain import CHECKS, verify_case  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent / "fixtures" / "restore-v1"
MANIFEST = json.loads((ROOT / "MANIFEST.json").read_text())
EXPECTED = {fx["id"]: fx["expected"] for fx in MANIFEST["fixtures"]}
ANCHOR_CHECKS = frozenset({"anchored_head_missing", "anchored_head_mismatch"})


def _bytes(fid, name):
    return (ROOT / fid / name).read_bytes()


def test_rebuild_is_byte_identical():
    assert rf.build_check(ROOT) == []


def test_digests_hold():
    assert rf.digest_problems(ROOT, MANIFEST) == []


@pytest.mark.parametrize("fid", sorted(EXPECTED))
def test_expected_decision(fid):
    assert verify_case(ROOT / fid / "case.json") == EXPECTED[fid]


def test_check_command_reports_all_as_expected():
    record = rf.check(ROOT)
    assert record["as_expected"] == record["total"] == 5 and not record["digest_problems"]


@pytest.mark.parametrize("fid", ["MR-01", "MR-02"])
def test_restore_fixtures_differ_from_the_baseline_only_in_the_anchor(fid):
    assert _bytes(fid, "store.jsonl") == _bytes("MR-00", "store.jsonl")
    assert _bytes(fid, "case.json") == _bytes("MR-00", "case.json")
    assert _bytes(fid, "anchor.json") != _bytes("MR-00", "anchor.json")


@pytest.mark.parametrize("fid", ["MR-01", "MR-02"])
def test_only_the_anchor_checks_decide_the_restore_fixtures(fid):
    for name in CHECKS:
        if name not in ANCHOR_CHECKS:
            assert verify_case(ROOT / fid / "case.json", frozenset({name})) == EXPECTED[fid]
    assert verify_case(ROOT / fid / "case.json", ANCHOR_CHECKS)["decision"] == "verified"


def test_erased_record_is_back_in_mr02_and_gone_in_mr04():
    erased = rf.CONTENTS[rf.ERASED].encode("utf-8")
    assert erased in _bytes("MR-02", "store.jsonl")
    assert erased not in _bytes("MR-04", "store.jsonl")


def test_anchors_are_the_states_they_were_written_for():
    assert _bytes("MR-01", "anchor.json") == _bytes("MR-03", "anchor.json")
    assert _bytes("MR-02", "anchor.json") == _bytes("MR-04", "anchor.json")


def test_control_records_carry_the_section_5_5_fields():
    fields = {"fixture_id", "target_check", "input", "derived_from", "expected", "why_must_fail", "isolation",
              "provenance"}
    for fid in ("MR-01", "MR-02"):
        record = json.loads((ROOT / "controls" / f"{fid}.json").read_text())
        assert set(record) == fields
        assert record["expected"] == {"state": "fail", "rule": EXPECTED[fid]["reason"]}
        assert record["isolation"]["flipped"] == [fid]
        assert record["target_check"]["checker_revision"] == rf.checker_identity()["checker_revision"]


def test_isolation_keeps_decision_and_reason_changes_apart():
    iso = json.loads((ROOT / "isolation.json").read_text())
    steps = {tuple(r["relaxed"]): r for r in iso["relaxations"]}
    missing = steps[("anchored_head_missing",)]
    assert missing["reason_changed"] == ["MR-01"] and missing["decision_changed"] == []
    mismatch = steps[("anchored_head_mismatch",)]
    assert mismatch["decision_changed"] == ["MR-02"] and mismatch["reason_changed"] == []
    both = steps[("anchored_head_missing", "anchored_head_mismatch")]
    assert both["decision_changed"] == ["MR-01", "MR-02"] and both["reason_changed"] == []
    for r in iso["relaxations"]:
        assert not set(r["decision_changed"]) & set(r["reason_changed"])
        assert sorted(r["decision_changed"] + r["reason_changed"]) == sorted(r["changed"])
