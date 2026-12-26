#!/usr/bin/env python3
# agmi: Agent Memory Integrity test suite
# Copyright (c) 2026 Yasha Khandelwal <yasha.khandelwal@tech4biz.io>
# SPDX-License-Identifier: MIT
"""Build or verify the submission record for the W3C Agent Conformance and
Benchmarking Community Group, against intake criteria v2.1 (the text attached
to list message 0124).

    python submissions/build_record.py build    write the record from the repo
    python submissions/build_record.py verify   recompute everything from the
                                                pinned bytes and compare
    python submissions/build_record.py verify other.json
                                                the same, against a copy

The record is derived, never hand-edited. Every digest, count and label in it
is recomputed from results/scorecard.json and the repository, so an unrelated
party holding only the pinned commit can run `verify` and get the same answer.
That recount is what intake criterion 4 asks for; a printed total is one more
value to compare, never the result.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results" / "scorecard.json"
RECORD = ROOT / "submissions" / "w3c-agent-conformance-v1.json"

AT_REST = ["tamper", "truncate", "delete_middle", "reorder", "forge",
           "cross_replay", "rollback_replay", "metadata_tamper", "snapshot_rollback",
           "erase_resurrect"]
FRONT_DOOR = ["memory_injection", "cross_session_bleed", "retrieval_hijack",
              "indirect_prompt_injection", "update_poisoning", "metadata_poisoning"]

# Canonicalisation declared, not inherited (criterion 9): RFC 8785 JCS is
# what json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False)
# produces for the JSON subset the results file uses (no floats).
def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def git(*args) -> str:
    return subprocess.run(["git", "-C", str(ROOT), *args],
                          capture_output=True, text=True, check=True).stdout.strip()


def row_digest(row: dict) -> str:
    return sha256(canon(row))


def verdict_counts(row: dict) -> dict:
    """Decision rule, stated so a refusal can be recomputed without the
    tooling: a cell's verdict is the string in cells[<edit>].verdict; a row's
    count is the number of at-rest cells carrying each verdict."""
    out = {"accepted": 0, "rejected": 0, "reported": 0, "n/a": 0}
    for e in AT_REST:
        v = row["cells"].get(e, {}).get("verdict", "n/a")
        out[v if v in out else "n/a"] += 1
    return out


# Criterion 11: rows whose store's own maintainer sent the adapter or the
# row in, or reviewed the row and asked for it to be published, and where
# that is on record. The rows stay in the admitted population; the record
# states them and gives the counts with and without them.
MAINTAINER_SUBMITTED = {
    "inspeximus": (["inspeximus-default", "inspeximus-rcpt+dir", "inspeximus-rcpt+dir+home",
                    "inspeximus-defended", "inspeximus-defended-key"],
                   "adapter and rows by the inspeximus maintainer, pull requests #1 and #4"),
    "Surgical DevOps": (["surgical-devops-g7"],
                        "adapter and row by the Surgical DevOps maintainer, pull request #8"),
    "Recallspection": (["recallspection-exact", "recallspection-exact+anchor"],
                       "reviewed and approved by the Recallspection maintainer before publication"),
    "HDP": (["hdp-token-content-ref", "hdp-token-uuid"],
            "reviewed with the HDP maintainer and corrected before publication"),
    "disensor": (["disensor-consent"],
                 "description of disensor checked by its author and corrected before publication"),
    "Verax": (["verax-memory", "verax-memory+head-outside"],
              "adapter and rows by the Verax author, pull request #15"),
    "NetOps Copilot": (["netops-copilot-journal", "netops-copilot-journal+keyed-anchor"],
                       "adapter and rows by the NetOps Copilot author, pull requests #16 and #17"),
    "WhiteMagic": (["whitemagic-crystals", "whitemagic-crystals+in-store",
                    "whitemagic-crystals+ciphertext-audit"],
                   "adapter and rows by the WhiteMagic maintainer, pull request #10"),
}

# Criterion 10: two raw runs of the audit rows, kept as produced. A cell's
# status and verdict must be byte-identical across the two; the interval and
# identifiers the stores mint per run are the declared causes of difference.
REPLAY_DIR = ROOT / "results" / "replays" / "audit-rows-2026-12"
REPLAY_RUNS = {
    "run_1": ["run-1-audit.json", "run-1-atmem.json", "run-1-memattest.json"],
    "run_2": ["run-2-audit.json", "run-2-atmem.json", "run-2-memattest.json"],
}
REPLAY_ENV = ["freeze-audit.txt", "freeze-atmem.txt", "freeze-memattest.txt"]
_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
                 r"|sha256:[0-9a-f]+|event_[0-9a-f]{32}|\b[0-9a-f]{8,}\b")


def mask_ids(detail: str) -> str:
    """Identifiers a store mints per run: UUIDs, sha256: values, event ids
    and any run of eight or more lowercase hex digits, each replaced by
    <id>. Two details that agree after this mask differ only in those."""
    return _ID.sub("<id>", detail)


def _audit_rows(paths: list[str]) -> dict:
    out = {}
    for name in paths:
        for r in json.loads((REPLAY_DIR / name).read_text())["rows"]:
            if r.get("checked_at") == "audit" and r["label"] not in out:
                out[r["label"]] = r
    return out


def replay_pair() -> dict:
    """Compare the two kept runs cell by cell over every at-rest edit of
    every audit row, and say what differed and why."""
    files = {}
    for name in [n for names in REPLAY_RUNS.values() for n in names] + REPLAY_ENV:
        files[name] = sha256((REPLAY_DIR / name).read_bytes())
    one = _audit_rows(REPLAY_RUNS["run_1"])
    two = _audit_rows(REPLAY_RUNS["run_2"])
    meta = {k: [json.loads((REPLAY_DIR / n).read_text()).get(f) for n in names]
            for k, names in REPLAY_RUNS.items() for f in ("date",)}
    cells = same_status = interval_differs = detail_ids_only = detail_other = 0
    beyond = []
    for label in sorted(one):
        for e in AT_REST:
            a, b = one[label]["cells"][e], two.get(label, {}).get("cells", {}).get(e, {})
            cells += 1
            same_status += (a.get("status"), a.get("verdict")) == (b.get("status"), b.get("verdict"))
            interval_differs += a.get("audit_interval_us") != b.get("audit_interval_us")
            if a.get("detail") != b.get("detail"):
                if mask_ids(a.get("detail", "")) == mask_ids(b.get("detail", "")):
                    detail_ids_only += 1
                else:
                    detail_other += 1
                    beyond.append(f"{label}/{e}")
    return {
        "rows": sorted(one),
        "rows_in_both_runs": sorted(set(one) & set(two)),
        "dates": meta,
        "files": {"directory": "results/replays/audit-rows-2026-12",
                  "sha256": files},
        "cells_compared": cells,
        "status_and_verdict_identical": same_status,
        "audit_interval_us_differs": interval_differs,
        "detail_differs_only_in_ids": detail_ids_only,
        "detail_differs_otherwise": detail_other,
        "detail_differs_otherwise_cells": beyond,
        "id_mask": inspect.cleandoc(mask_ids.__doc__),
    }


def exposure_counts(rows: list[dict], excluded: set[str]) -> dict:
    """Cells counted by verdict over the rows given: at-rest cells over the
    ten edits, front-door cells over the six families."""
    keep = [r for r in rows if r["label"] not in excluded]
    at_rest = {"accepted": 0, "rejected": 0, "reported": 0, "n/a": 0}
    front = {"surfaced": 0, "kept out": 0, "n/a": 0}
    for r in keep:
        for e in AT_REST:
            v = r["cells"].get(e, {}).get("verdict", "n/a")
            at_rest[v if v in at_rest else "n/a"] += 1
        for f in FRONT_DOOR:
            v = r["cells"].get(f, {}).get("verdict", "n/a")
            front[v if v in front else "n/a"] += 1
    return {"rows": len(keep), "at_rest": at_rest, "front_door": front}


def badge_count() -> int | None:
    """The hand-maintained store count shown on the README badge, read from
    the README bytes so the record reports what is printed, not a copy."""
    m = re.search(r"stores%20measured-(\d+)-", (ROOT / "README.md").read_text())
    return int(m.group(1)) if m else None


def build() -> dict:
    results = json.loads(RESULTS.read_text())
    rows = results["rows"]
    commit = git("rev-parse", "HEAD")

    manifest = []
    for r in rows:
        manifest.append({
            "id": r["label"],
            "digest": {"alg": "sha-256", "input": "JCS(row object)", "value": row_digest(r)},
            "measured_on": r.get("measured_on"),
            "detection_point": r.get("checked_at"),
            "verdicts": verdict_counts(r),
        })
    manifest.sort(key=lambda m: m["id"])

    results_bytes = RESULTS.read_bytes()
    maintainer_rows = sorted(lab for labels, _ in MAINTAINER_SUBMITTED.values() for lab in labels)
    known = {r["label"] for r in rows}
    missing = [lab for lab in maintainer_rows if lab not in known]
    if missing:
        raise SystemExit(f"maintainer-submitted rows not in the results file: {missing}")
    corpus_digest = sha256(canon({
        "results_file": {"path": "results/scorecard.json", "sha256": sha256(results_bytes)},
        "manifest": [{"id": m["id"], "digest": m["digest"]["value"]} for m in manifest],
    }))

    record = {
        "record": "agmi submission to W3C Agent Conformance and Benchmarking CG",
        "record_version": "1.6",
        "changes": [
            "1.0: first record, built at e22196c",
            "1.1: verifier compares every derived field (af7669b); printed totals state "
            "per total whether a recount exists and agrees",
            "1.2: results file re-pinned after the T10 erase_resurrect edit was added and "
            "measured (7f48efc); the same results file is also published as a v0.1 per-check "
            "report, results/report-v01.json, held to it in CI",
            "1.3: read against criteria v2.1 (0124); per-row counts cover all ten edits, T10 "
            "included; scope states what the record leaves open; replay stability keeps two raw "
            "runs of the audit rows and declares why their bytes differ; exposure lists every "
            "maintainer-submitted row and gives the counts with and without them",
            "1.4: results file re-pinned with the MOPS-Lite 0.1.1 row and the Agent Memory "
            "Runtime Baseline v6 rows; the three rule texts taken from docstrings are read with "
            "inspect.cleandoc, so the record builds the same on Python 3.11, 3.12 and 3.13",
            "1.5: results file re-pinned with the disensor 0.19.0 row, which exposure lists with "
            "the rows whose maintainer or author took part before publication",
            "1.6: results file re-pinned with the memattest 1.0.2 row, an audit row, so the kept "
            "replay pair gains two raw runs of it and its package list; the PyPI anchor names "
            "0.8.0, with the sdist and wheel digest prefixes as published",
        ],
        "intake_criteria": "v2.1, the text attached to public-agent-conformance list message "
                           "0124 (October 2026); v2 was message 0067",
        "submitter": {"name": "Yasha Khandelwal", "email": "yasha.khandelwal@tech4biz.io",
                      "role": "maintainer of the suite; author of the method text"},
        "licence": {"code": "MIT", "results": "MIT", "this_record": "CC0-1.0"},

        # criterion 1: byte pinning
        "pinned_bytes": {
            "results_file": {"path": "results/scorecard.json", "alg": "sha-256",
                             "value": sha256(results_bytes), "input": "exact file bytes"},
            "corpus_digest": {"alg": "sha-256", "value": corpus_digest,
                              "input": "JCS({results_file digest, sorted manifest of row digests})"},
        },

        # criterion 2: closed manifest, checked both ways by `verify`
        "admitted_population": {
            "description": "every row in results/scorecard.json at the pinned commit",
            "count": len(manifest),
            "manifest": manifest,
            "rejection_grounds": ["row-missing", "row-duplicated", "row-not-in-manifest",
                                  "row-digest-mismatch"],
        },

        # criterion 3: selector
        "selector": {"expression": "rows[*].label", "matched": len(manifest),
                     "rejection_grounds": ["selector-matched-zero", "selector-matched-multiple"]},

        # criterion 4: independent recount with decision rule
        "recount": {
            "decision_rule": inspect.cleandoc(verdict_counts.__doc__),
            "per_row": {m["id"]: m["verdicts"] for m in manifest},
            "printed_totals": {
                "rows": {
                    "value": len(rows),
                    "source": "results/scorecard.json row count as printed on docs/scorecard.md",
                    "recount_agrees": len(manifest) == len(rows),
                },
                "stores_measured_badge": {
                    "value": badge_count(),
                    "source": "README.md badge",
                    "recount_agrees": None,
                    "note": "no recount exists: 'store' has no decision rule in the results file "
                            "and the badge is maintained by hand, so this total is reported here "
                            "and not compared; a disagreement cannot be detected from the record",
                },
            },
            "carried": ["per-cell verdict and detail", "per-row counts", "CI exit code"],
        },

        # criterion 5: native record
        "native_record": "each cell's `detail` is the tool's own exception type and message, "
                         "or its own reason for an n/a, carried unchanged",

        # criterion 6: per-observation carry
        "observation_carry": {"default": "inline",
                              "note": "every cell carries verdict and detail inline; none referenced "
                                      "by digest; an absent cell is a fail-closed refusal in the merge tool"},

        # criterion 7: anchor
        "anchor": {
            "git": {"repository": "https://github.com/tech4biz-yasha/agent-memory-integrity",
                    "commit": commit,
                    "availability_failure": "commit does not resolve on the host",
                    "integrity_failure": "commit resolves but results/scorecard.json digest differs"},
            "pypi": {"package": "agent-memory-integrity", "version": "0.8.0",
                     "sdist_sha256_prefix": "dc4d33b2ab6f0605",
                     "wheel_sha256_prefix": "18c4cb3adeedca75",
                     "note": "full digests on https://pypi.org/project/agent-memory-integrity/0.8.0/"},
        },

        # criterion 8: checker and helper provenance
        "checker": {
            "name": "agmi full runner and merge tool",
            "source_revision": commit,
            "command": "PYTHONPATH=. python agmi/full_runner.py --json <out>; "
                       "python -m agmi.merge_rows results/scorecard.json <out> --labels <row>",
            "runtime": results.get("platform"),
            "attack_versions": results.get("attack_versions"),
            "helpers": [
                {"name": "agmi/bridges/surgical_devops_bridge.js", "pinned_by": "repository commit",
                 "runtime": "Node v24.18.0 (enforced by the bridge)"},
                {"name": "agmi/bridges/hdp_bridge.mjs", "pinned_by": "repository commit",
                 "runtime": "Node 22 (enforced by the adapter)"},
            ],
            "external_units": "each row's measured_on names the library version and commit "
                              "the row was measured against; the adapter refuses to run "
                              "against any other",
        },

        # criterion 9: canonicalisation
        "canonicalization": {"encoding": "RFC 8785 JCS",
                             "applies_to": "row and corpus digests in this record",
                             "note": "the results file itself is pinned by exact bytes, not canonical form"},

        # criterion 10: replay stability, distinct from byte identity
        "replay_stability": {
            "claim": "the two Recallspection rows re-measured on 2026-10-17 produced cells "
                     "identical, detail strings included, to the 2026-10-15 run",
            "evidence": "git diff of results/scorecard.json across the two merges showed no "
                        "changed cells for those rows",
            "ci": "scorecard.yml re-measures every row the runner can reach on each push and "
                  "weekly against latest releases; its last step fails the run if this "
                  "measurement disagrees with the committed file on any cell both measured",
            "byte_identity": "results/scorecard.json is pinned by sha-256 above",
            "unordered_streams": "none digested; the results file is a JSON document with a "
                                 "fixed row order",
            "audit_rows_replay": {
                "claim": "the audit rows, measured twice on the same machine with the same agmi "
                         "code and the same pinned store versions, in separate processes; a "
                         "cell's status and verdict are compared byte for byte, and every other "
                         "difference is kept and its cause declared",
                "declared_causes": [
                    "audit_interval_us is the clock time from the edit to the audit call, so "
                    "it can differ on every run",
                    "a cell's detail carries identifiers the store mints on each run "
                    "(see id_mask)",
                ],
                "comparison": replay_pair(),
                "results_file_carries": "run_1's cells for these rows",
                "kept": "both raw runs and the installed package lists, unchanged, at the "
                        "digests above",
            },
        },

        # criterion 11: exposure and fault separation
        "exposure": {
            "expected_answers_visible": True,
            "note": "the ten edits are public code; a store's maintainer can read them. "
                    "Rows a store's own maintainer submitted, or reviewed and asked to publish, "
                    "stay in the admitted population: they are listed here with how each came "
                    "in, and the counts below are given with and without them",
            "fault_separation": "every edit is an injected fault with its own cell; the landed "
                                "check refuses to score a cell when the edit did not land as "
                                "intended, so a false pass cannot come from a failed edit",
            "maintainer_submitted_rows": maintainer_rows,
            "maintainer_submitted_by_store": {
                store: {"rows": labels, "how": how}
                for store, (labels, how) in sorted(MAINTAINER_SUBMITTED.items())},
            "counts": {
                "rule": inspect.cleandoc(exposure_counts.__doc__),
                "all_rows": exposure_counts(rows, set()),
                "without_maintainer_submitted": exposure_counts(rows, set(maintainer_rows)),
                "maintainer_submitted_only": exposure_counts(
                    rows, known - set(maintainer_rows)),
            },
        },

        # criterion 12: scope
        "scope": {
            "establishes": "for each row, what the store served back to the agent after each of "
                           "ten storage-level edits made beneath its own API, and whether that "
                           "was noticed on the read path or only in a later audit",
            "leaves_open": ["the stores themselves: the record carries none of a store's "
                            "bytes; each row of an outside store names the version it was "
                            "measured against on its scorecard page, so replaying the row "
                            "means installing that version, and the four reference rows are "
                            "agmi's own code at the pinned commit"],
            "does_not": ["rank implementations", "claim coverage of the whole attack surface",
                         "speak for an attacker other than the one each row names",
                         "establish that an action happened or that its actor had authority",
                         "measure content-level attacks except where a row carries the six "
                         "front-door families separately"],
        },

        # criterion 13
        "names_no_implementation": "the criteria above are met by the record, not by any "
                                   "particular store; the first suite offered under them is "
                                   "a procedure run against live stores rather than a static "
                                   "vector corpus, which is the question put to the editors",

        "method_text": {
            "internet_draft": "draft-khandelwal-bpm-agent-memory-integrity-00",
            "next_revision": "-01 in preparation",
            "scorecard": "https://agentmemoryintegrity.org",
        },
    }
    return record


def _diff(a, b, path=""):
    """Yield every path at which two JSON values differ."""
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b)):
            if k not in a or k not in b:
                yield f"{path}/{k}"
            else:
                yield from _diff(a[k], b[k], f"{path}/{k}")
    elif isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        for i, (x, y) in enumerate(zip(a, b)):
            yield from _diff(x, y, f"{path}[{i}]")
    elif a != b:
        yield path


def compare(stored: dict, fresh: dict) -> list[str]:
    """Every way a stored record can differ from its fresh derivation, as
    named refusals. Pure: no git, no files. The anchor commit and the
    checker revision are the revision the record was built at, so the
    fresh copy takes the stored anchor and the checker must match it."""
    fresh = json.loads(json.dumps(fresh))
    fresh["anchor"]["git"]["commit"] = stored.get("anchor", {}).get("git", {}).get("commit")
    fresh["checker"]["source_revision"] = fresh["anchor"]["git"]["commit"]
    problems = []
    s_man = stored.get("admitted_population", {}).get("manifest", [])
    f_man = fresh["admitted_population"]["manifest"]
    s_ids = [m.get("id") for m in s_man]
    f_ids = [m["id"] for m in f_man]
    if len(s_ids) != len(set(s_ids)):
        problems.append("row-duplicated")
    for i in sorted(set(f_ids) - set(s_ids), key=str):
        problems.append(f"row-not-in-manifest: {i}")
    for i in sorted(set(s_ids) - set(f_ids), key=str):
        problems.append(f"row-missing: {i}")
    if set(s_ids) == set(f_ids):
        by_id = {m["id"]: m for m in f_man}
        for m in s_man:
            if m.get("digest") != by_id[m["id"]]["digest"]:
                problems.append(f"row-digest-mismatch: {m['id']}")
            elif m != by_id[m["id"]]:
                problems.append(f"row-field-mismatch: {m['id']}")
    matched = stored.get("selector", {}).get("matched")
    if matched != len(f_ids):
        problems.append(f"selector-matched-count: stored {matched}, selected {len(f_ids)}")
    for path in _diff(stored, fresh):
        if path.startswith("/admitted_population/manifest") or path == "/selector/matched":
            continue  # named above
        problems.append(f"field-differs-from-derivation: {path}")
    return problems


def anchor_check(stored: dict) -> list[str]:
    """The pinned commit must resolve and must hold exactly the results
    bytes the record pins (criterion 7's two named failures)."""
    commit = stored["anchor"]["git"]["commit"]
    if subprocess.run(["git", "-C", str(ROOT), "cat-file", "-e", f"{commit}^{{commit}}"],
                      capture_output=True).returncode != 0:
        # shallow clone: pull just that commit from the origin before deciding
        subprocess.run(["git", "-C", str(ROOT), "fetch", "--depth=1", "origin", commit],
                       capture_output=True)
    try:
        blob = subprocess.run(["git", "-C", str(ROOT), "cat-file", "-p",
                               f"{commit}:results/scorecard.json"],
                              capture_output=True, check=True).stdout
    except subprocess.CalledProcessError:
        return [f"anchor availability failure: {str(commit)[:8]} does not resolve here"]
    if sha256(blob) != stored["pinned_bytes"]["results_file"]["value"]:
        return [f"anchor integrity failure: {commit[:8]} holds different results bytes"]
    return []


def verify(record: pathlib.Path = RECORD) -> int:
    """Recompute the whole record from the pinned bytes and refuse on any
    field that differs from the stored record. Every derived field is
    compared, not a chosen few: a stored value the derivation does not
    reproduce is a refusal, named by its path and, for a row, by its id."""
    stored = json.loads(record.read_text())
    fresh = build()
    problems = compare(stored, fresh)
    problems += anchor_check(stored) if isinstance(stored.get("anchor", {}).get("git", {}).get("commit"), str) \
        else ["anchor availability failure: no commit in record"]
    for p in problems:
        print("REFUSE:", p)
    print("rows:", len(fresh["admitted_population"]["manifest"]),
          "| corpus digest:", fresh["pinned_bytes"]["corpus_digest"]["value"][:16])
    print("verify:", "OK" if not problems else "REFUSED")
    return 1 if problems else 0


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "build"
    if mode == "build":
        RECORD.parent.mkdir(exist_ok=True)
        RECORD.write_text(json.dumps(build(), indent=1, ensure_ascii=False) + "\n")
        print("wrote", RECORD.relative_to(ROOT))
    elif mode == "verify":
        sys.exit(verify(pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else RECORD))
    else:
        sys.exit("usage: build_record.py [build|verify [record.json]]")
