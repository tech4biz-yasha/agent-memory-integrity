# agmi: Agent Memory Integrity test suite
# Copyright (c) 2026 Yasha Khandelwal <yasha.khandelwal@tech4biz.io>
# SPDX-License-Identifier: MIT
"""agmi's independent verifier for the anchored-record-chain corpus
(probityai/agent-evidence-vectors) must reach every expected decision and
reason, in both vendored copies: the corpus at commit 74b8b98 and the corpus
shipped in agent-evidence-vectors 0.41.0, which adds five removal cases, a
repeated JSON member and two RFC 8785 member-order cases. The corpus is
vendored under tests/vectors with its licence; its MANIFEST digests pin the
fixtures."""

import hashlib
import json
from pathlib import Path

import pytest

from agmi.anchored_chain import NotStrictJson, jcs, strict_loads, verify_case

VECTORS = Path(__file__).parent / "vectors"
ROOTS = {name: VECTORS / name for name in ("anchored-chain-74b8b98", "anchored-chain-aev-0.41.0")}
MANIFESTS = {name: json.loads((root / "MANIFEST.json").read_text()) for name, root in ROOTS.items()}
CASES = [(name, v["id"]) for name, m in MANIFESTS.items() for v in m["vectors"]]


def _entry(corpus, case_id):
    return next(v for v in MANIFESTS[corpus]["vectors"] if v["id"] == case_id)


@pytest.mark.parametrize("corpus", sorted(ROOTS))
def test_fixtures_match_manifest_digests(corpus):
    for v in MANIFESTS[corpus]["vectors"]:
        for name, digest in v["files"].items():
            data = (ROOTS[corpus] / v["path"] / name).read_bytes()
            assert hashlib.sha256(data).hexdigest() == digest, f"{corpus}: {v['id']}/{name}"


@pytest.mark.parametrize("corpus,case_id", sorted(CASES))
def test_decision_and_reason_match_the_corpus(corpus, case_id):
    v = _entry(corpus, case_id)
    got = verify_case(ROOTS[corpus] / v["path"] / "case.json")
    assert got == v["expected"], f"{corpus}/{case_id}: expected {v['expected']}, got {got}"


def test_every_draft_edit_has_a_case():
    for corpus in ROOTS:
        ids = {v["id"] for v in MANIFESTS[corpus]["vectors"]}
        for t in range(1, 10):
            assert any(i.startswith(f"t{t}-") for i in ids), f"{corpus}: no case for T{t}"


def test_member_order_is_utf16_code_units_not_code_points():
    # U+E000 sorts after U+1F600 by UTF-16 code unit (0xD83D < 0xE000), before it by code point.
    assert jcs({"\ue000": 1, "\U0001f600": 2}) == '{"\U0001f600":2,"\ue000":1}'.encode("utf-8")
    assert jcs({"b": [1, {"d": True, "c": None}], "a": "x"}) == b'{"a":"x","b":[1,{"c":null,"d":true}]}'


@pytest.mark.parametrize("raw", [b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":1e400}', b'{"a":', b'\xff'])
def test_strict_reader_refuses(raw):
    with pytest.raises(NotStrictJson):
        strict_loads(raw)


def test_skip_names_only_known_checks():
    case = ROOTS["anchored-chain-74b8b98"] / "cases" / "intact" / "case.json"
    with pytest.raises(ValueError):
        verify_case(case, frozenset({"no_such_check"}))
    assert verify_case(case, frozenset({"anchored_head_mismatch"})) == verify_case(case)
