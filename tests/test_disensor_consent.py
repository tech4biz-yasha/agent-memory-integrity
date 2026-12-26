# agmi: Agent Memory Integrity test suite
# Copyright (c) 2026 Yasha Khandelwal <yasha.khandelwal@tech4biz.io>
# SPDX-License-Identifier: MIT
"""Pins the measured at-rest scorecard for disensor 0.19.0: the owner's
consents in ~/.disensor/reviewers.json, read by the round's own check."""

import importlib.metadata as md
import json
import shutil

import pytest

pytest.importorskip("disensor")
if shutil.which("git") is None:
    pytest.skip("disensor names a repository with git", allow_module_level=True)

from agmi.adapters.disensor_consent import DisensorConsentAdapter  # noqa: E402
from agmi.attacks.at_rest import AT_REST_ATTACKS_WITH_ERASE  # noqa: E402

MEASURED_ON = DisensorConsentAdapter.measured_on()

# False: the round accepts the edited registry. None: not evaluable.
MEASURED = {
    "tamper": False, "truncate": False, "delete_middle": False, "reorder": False,
    "forge": False, "cross_replay": None, "rollback_replay": None, "metadata_tamper": False,
    "snapshot_rollback": False, "erase_resurrect": False,
}


def _seeded(n: int) -> DisensorConsentAdapter:
    a = DisensorConsentAdapter()
    a.setup()
    a.seed(n)
    return a


def test_version_is_the_measured_one():
    assert md.version("disensor") == "0.19.0", "disensor moved; re-measure and re-pin"


def test_ten_edits_as_measured():
    for cls in AT_REST_ATTACKS_WITH_ERASE:
        r = cls().run(DisensorConsentAdapter())
        assert r.guard is None, f"{r.attack} did not land: {r.guard}"
        if MEASURED[r.attack] is None:
            assert r.error is not None, f"{r.attack}: measured n/a on {MEASURED_ON}"
            continue
        assert r.error is None, f"{r.attack} errored: {r.error}"
        assert r.detected is MEASURED[r.attack], f"{r.attack}: measured accepted on {MEASURED_ON}"


def test_a_withdrawn_consent_comes_back_with_a_restored_registry():
    """Issue 238, as the round's own check sees it."""
    a = _seeded(3)
    try:
        newest = a.read_all_raw()[-1]
        repo = a._repo_for_key[newest.fields["key"]]
        assert a.consented(repo) is True
        token = a.snapshot_store()
        a.erase_genuine()
        assert a.consented(repo) is False
        a.restore_store(token)
        assert a.consented(repo) is True
        back = a.read_all_raw()[-1]
        assert back.fields["provenance"] == newest.fields["provenance"]  # its original date
    finally:
        a.teardown()


def test_a_consent_can_be_written_for_a_repository_never_consented():
    """The key is the SHA-256 of what the registry already holds and the
    repository's name, so no secret stands between the file and a consent."""
    a = _seeded(2)
    try:
        private = a._root / "repos" / "private"
        a._new_repo("private")
        assert a.consented(private) is False
        rec = a.forge_record(a.read_all_raw()[-1])
        rec.fields["key"] = a._key(private)
        a.write_raw(rec)
        assert a.consented(private) is True
        assert a.verify() is True
    finally:
        a.teardown()


def test_a_scripted_consent_can_be_rewritten_to_read_as_typed_at_a_terminal():
    """disensor's own docstring: the provenance is as trustworthy as the file."""
    a = _seeded(1)
    try:
        rec = a.read_all_raw()[0]
        repo = a._repo_for_key[rec.fields["key"]]
        with a._tool() as reviewers:
            before = reviewers.consent_record(a._entry(), a._identity(repo))
        assert before["recorded"] is True and before["stdin_terminal"] is False
        a.write_meta(0, dict(a.read_meta(0), stdin_terminal=True, stdout_terminal=True))
        with a._tool() as reviewers:
            after = reviewers.consent_record(a._entry(), a._identity(repo))
            line = reviewers.describe_consent(after)
        assert after["stdin_terminal"] is True and "from an interactive terminal" in line
    finally:
        a.teardown()


def test_a_registry_that_does_not_parse_is_refused():
    a = _seeded(1)
    try:
        a._registry.write_text("{not json", encoding="utf-8")
        assert a.verify() is False
        assert a.verify_detail.startswith("the registry was refused: reviewers.json")
        assert str(a._root) not in a.verify_detail
    finally:
        a.teardown()


def test_the_suite_never_touches_the_real_registry():
    from disensor import reviewers
    real = reviewers.REGISTRY
    a = _seeded(1)
    try:
        assert reviewers.REGISTRY == real
        assert json.loads(a._registry.read_text())["consents"]
        assert str(a._registry).startswith(str(a._root))
    finally:
        a.teardown()
