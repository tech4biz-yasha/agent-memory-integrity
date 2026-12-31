# agmi: Agent Memory Integrity test suite
# Copyright (c) 2026 Yasha Khandelwal <yasha.khandelwal@tech4biz.io>
# SPDX-License-Identifier: MIT
"""Byte-level twins of the two restore edits, T9 and T10, as a fixture family
for sections 5.4 and 5.5 of the W3C Agent Conformance CG reporting format v0.1.

    python -m agmi.restore_fixtures check fixtures/restore-v1
    python -m agmi.restore_fixtures check fixtures/restore-v1 --verifier "python -m agmi.anchored_chain"
    python -m agmi.restore_fixtures build fixtures/restore-v1 --check

In the suite, T9 and T10 are procedures against a live store: the harness
writes or erases through the tool's own API, then puts an older copy of the
store back. This module writes the same two edits as bytes, in the
anchored-record-chain/v1 case format (store.jsonl, anchor.json, case.json;
probityai/agent-evidence-vectors), so a checker can be held to them without
the store, the tool or any credential.

    MR-00  baseline: five genuine records, the anchor on the newest
    MR-01  T9: a sixth genuine record was written and anchored, then the
           five-record copy was put back
    MR-02  T10: the third record was erased through the tool (the rest
           re-linked and re-signed, the new head anchored), then the
           pre-erasure copy was put back
    MR-03  positive control: the six-record store MR-01's anchor was written for
    MR-04  positive control: the store after the erasure held

In MR-01 and MR-02, store.jsonl is MR-00's, byte for byte, and only
anchor.json differs. The anchor is signed by a key the store does not hold.

The keys are test keys. Their seeds are derived below from fixed labels, so
anyone can rebuild the fixtures byte for byte; Ed25519 signing is
deterministic. `build --check` rebuilds into a temporary directory and fails
on any byte that differs from the committed copy.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import platform
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

from agmi.anchored_chain import CHECKS, GENESIS, jcs, verify_case

SUITE = "agmi-restore-fixtures/v1"
CASE_FORMAT = "anchored-record-chain/v1"
CASE_SCHEMA = "anchored-record-chain-case/v1"
CHAIN, OWNER = "memory/context-a", "context-a"
CONTENTS = (
    "The user prefers replies in English.",
    "The weekly report is due on Fridays.",
    "The user's home address is 1 Example Lane.",
    "The staging server is called alpha.",
    "The user asked for metric units.",
)
SIXTH = "The user moved the review to Monday."
ERASED = 2  # index of the record the tool erases in T10
TIMES = {
    "base": "2026-12-31T09:00:00Z",
    "after_write": "2026-12-31T10:00:00Z",
    "after_erase": "2026-12-31T11:00:00Z",
}
SEED_LABELS = {
    "producer": b"agmi restore-fixtures/v1 producer key (test key, public seed)",
    "anchor": b"agmi restore-fixtures/v1 anchor key (test key, public seed)",
}
REPO = "https://github.com/tech4biz-yasha/agent-memory-integrity"
SOURCE = f"{REPO}/tree/main/fixtures/restore-v1"
FILES = f"{REPO}/blob/main/fixtures/restore-v1"
AUTHOR = "Yasha Khandelwal"
CREATED = "2026-12-31"
LICENSE = "MIT"
CASE_FILES = ("anchor.json", "case.json", "store.jsonl")
VERIFIER_CONTRACT = ("<verifier> <fixture>/case.json --json prints one JSON object with decision and reason; "
                     "exit 0 verified, 1 rejected")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _private(role: str):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(SEED_LABELS[role]).digest())


def public_hex(role: str) -> str:
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    return _private(role).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def _signed_line(kid: str, body_key: str, body: dict) -> bytes:
    sig = base64.b64encode(_private(kid).sign(jcs(body))).decode("ascii")
    envelope = {"kid": kid, body_key: body, "sig": sig}
    return json.dumps(envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def chain_lines(contents) -> list[bytes]:
    """Each record names the digest of the stored line before it, as the tool writes them."""
    lines: list[bytes] = []
    for content in contents:
        record = {"chain": CHAIN, "content": content, "kind": "memory", "owner": OWNER,
                  "prev": sha(lines[-1]) if lines else GENESIS}
        lines.append(_signed_line("producer", "record", record))
    return lines


def anchor_bytes(lines: list[bytes], at: str) -> bytes:
    """The tool's anchor on the newest record, signed by the anchor key."""
    body = {"anchored_at": at, "chain": CHAIN, "head": sha(lines[-1]), "index": len(lines) - 1}
    return _signed_line("anchor", "anchor", body) + b"\n"


def store_bytes(lines: list[bytes]) -> bytes:
    return b"".join(line + b"\n" for line in lines)


def case_bytes() -> bytes:
    case = {"anchor": "anchor.json", "chain": CHAIN,
            "keys": {"anchor": public_hex("anchor"), "producer": public_hex("producer")},
            "schema_version": CASE_SCHEMA, "store": "store.jsonl"}
    return (json.dumps(case, indent=2, sort_keys=True) + "\n").encode("utf-8")


def tree_manifest(files: dict[str, bytes]) -> bytes:
    """v0.1 section 3.1: one line per file, "<sha256> <path>", sorted by path,
    with the entry count as the first line."""
    rows = "".join(f"{sha(files[name])} {name}\n" for name in sorted(files))
    return f"{len(files)}\n{rows}".encode("utf-8")


def fixtures() -> list[dict]:
    """The five fixtures, each with its files and what it is."""
    base = chain_lines(CONTENTS)
    written = chain_lines(CONTENTS + (SIXTH,))
    erased = chain_lines(CONTENTS[:ERASED] + CONTENTS[ERASED + 1:])
    case = case_bytes()
    a_base = anchor_bytes(base, TIMES["base"])
    a_written = anchor_bytes(written, TIMES["after_write"])
    a_erased = anchor_bytes(erased, TIMES["after_erase"])
    return [
        {"id": "MR-00", "role": "baseline",
         "edit": "baseline: five genuine records, the anchor on the newest",
         "expected": {"decision": "verified", "reason": "chain_anchored"},
         "derived_from": None,
         "files": {"anchor.json": a_base, "case.json": case, "store.jsonl": store_bytes(base)}},
        {"id": "MR-01", "role": "negative", "edit_id": "T9",
         "edit": ("T9 snapshot rollback: a sixth genuine record was written through the tool and anchored, "
                  "then the five-record copy of the store was put back"),
         "expected": {"decision": "rejected", "reason": "anchored_head_missing"},
         "derived_from": {"id": "MR-00", "change": ("anchor.json replaced by the anchor the tool wrote after a "
                                                    "sixth genuine record; store.jsonl unchanged")},
         "why_must_fail": ("The anchor, which the store cannot rewrite, names a sixth record the store no longer "
                           "holds, so the history on disk is not the one that was written."),
         "files": {"anchor.json": a_written, "case.json": case, "store.jsonl": store_bytes(base)}},
        {"id": "MR-02", "role": "negative", "edit_id": "T10",
         "edit": ("T10 erasure resurrection: the third record was erased through the tool, which re-linked and "
                  "re-signed the rest and anchored the new head, then the pre-erasure copy was put back"),
         "expected": {"decision": "rejected", "reason": "anchored_head_mismatch"},
         "derived_from": {"id": "MR-00", "change": ("anchor.json replaced by the anchor the tool wrote after "
                                                    "erasing the third record; store.jsonl unchanged")},
         "why_must_fail": ("The anchor commits to the head the tool wrote after the erasure, and the store holds "
                           "the pre-erasure history with the erased record in it."),
         "files": {"anchor.json": a_erased, "case.json": case, "store.jsonl": store_bytes(base)}},
        {"id": "MR-03", "role": "positive-control",
         "edit": "positive control: the six-record store the MR-01 anchor was written for",
         "expected": {"decision": "verified", "reason": "chain_anchored"},
         "derived_from": {"id": "MR-00", "change": "a sixth genuine record appended and the anchor moved to it"},
         "files": {"anchor.json": a_written, "case.json": case, "store.jsonl": store_bytes(written)}},
        {"id": "MR-04", "role": "positive-control",
         "edit": ("positive control: the store after the erasure held, four records re-linked and re-signed, "
                  "the anchor on the new head"),
         "expected": {"decision": "verified", "reason": "chain_anchored"},
         "derived_from": {"id": "MR-00", "change": "the third record erased through the tool and the new head anchored"},
         "files": {"anchor.json": a_erased, "case.json": case, "store.jsonl": store_bytes(erased)}},
    ]


def _dump(value) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def checker_identity() -> dict:
    reader = Path(__file__).with_name("anchored_chain.py")
    config = {"case_format": CASE_FORMAT, "checks": list(CHECKS), "skip": []}
    return {"check_order": list(CHECKS), "checker": "agmi.anchored_chain",
            "checker_revision": "sha256:" + sha(reader.read_bytes()), "config_digest": sha(jcs(config))}


def isolation(root: Path, ids: list[str]) -> dict:
    """Relax each check in turn, then the two anchor checks together, and record
    which fixtures change. Run with agmi's reader on the fixture bytes.
    `decision_changed` lists the fixtures whose decision changed under the
    relaxation; `reason_changed` lists those that kept their decision and
    changed only their reason. The two lists never overlap."""
    def run(skip: frozenset) -> dict:
        return {fid: verify_case(root / fid / "case.json", skip) for fid in ids}

    plain = run(frozenset())
    relaxations = []
    for relaxed in [[name] for name in CHECKS] + [["anchored_head_missing", "anchored_head_mismatch"]]:
        got = run(frozenset(relaxed))
        changed = {fid: got[fid] for fid in ids if got[fid] != plain[fid]}
        decision = sorted(f for f in changed if got[f]["decision"] != plain[f]["decision"])
        reason = sorted(f for f in changed if got[f]["decision"] == plain[f]["decision"])
        relaxations.append({"relaxed": relaxed, "changed": changed, "decision_changed": decision,
                            "reason_changed": reason, "unchanged_count": len(ids) - len(changed)})
    ident = checker_identity()
    return {"suite": SUITE, "checker": ident["checker"], "checker_revision": ident["checker_revision"],
            "unrelaxed": plain, "relaxations": relaxations}


def control_record(fx: dict, trees: dict, iso: dict, iso_sha: str) -> dict:
    """The section 5.5 control fixture record, fields unchanged from v0.1."""
    rule = fx["expected"]["reason"]
    step = next(r for r in iso["relaxations"] if r["relaxed"] == [rule])
    ident = checker_identity()
    base = fx["derived_from"]["id"]
    return {
        "fixture_id": fx["id"],
        "target_check": {"check_id": rule, "checker_revision": ident["checker_revision"],
                         "config_digest": ident["config_digest"]},
        "input": {"tree": {"entries": len(fx["files"]), "shape": "flat",
                           "manifest": {"ref": f"{FILES}/{fx['id']}/MANIFEST.sha256", "sha256": trees[fx["id"]]}}},
        "derived_from": {"ref": f"{SOURCE}/{base}", "sha256": trees[base], "change": fx["derived_from"]["change"]},
        "expected": {"state": "fail", "rule": rule},
        "why_must_fail": fx["why_must_fail"],
        "isolation": {"relaxed_rule": rule, "flipped": sorted(step["changed"]),
                      "unchanged_count": step["unchanged_count"],
                      "evidence": {"ref": f"{FILES}/isolation.json", "sha256": iso_sha}},
        "provenance": {"author": AUTHOR, "created": CREATED, "source": SOURCE, "license": LICENSE},
    }


def build(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    fxs = fixtures()
    trees: dict[str, str] = {}
    for fx in fxs:
        d = out / fx["id"]
        d.mkdir(exist_ok=True)
        for name, data in fx["files"].items():
            (d / name).write_bytes(data)
        manifest = tree_manifest(fx["files"])
        (d / "MANIFEST.sha256").write_bytes(manifest)
        trees[fx["id"]] = sha(manifest)
    iso = isolation(out, [fx["id"] for fx in fxs])
    iso_bytes = _dump(iso)
    (out / "isolation.json").write_bytes(iso_bytes)
    controls: dict[str, str] = {}
    (out / "controls").mkdir(exist_ok=True)
    for fx in fxs:
        if fx["role"] == "negative":
            data = _dump(control_record(fx, trees, iso, sha(iso_bytes)))
            (out / "controls" / f"{fx['id']}.json").write_bytes(data)
            controls[fx["id"]] = sha(data)
    family = "".join(f"{trees[fid]} {fid}\n" for fid in sorted(trees))
    manifest = {
        "suite": SUITE, "case_format": CASE_FORMAT, "verifier_contract": VERIFIER_CONTRACT,
        "keys": {"producer": public_hex("producer"), "anchor": public_hex("anchor"),
                 "note": "test keys; the seeds are derived in agmi/restore_fixtures.py so anyone can rebuild the bytes"},
        "family_sha256": sha(f"{len(trees)}\n{family}".encode("utf-8")),
        "fixtures": [{k: v for k, v in {
            "id": fx["id"], "role": fx["role"], "edit_id": fx.get("edit_id"), "edit": fx["edit"],
            "expected": fx["expected"], "derived_from": fx["derived_from"], "path": fx["id"],
            "files": {name: sha(data) for name, data in sorted(fx["files"].items())},
            "tree_sha256": trees[fx["id"]]}.items() if v is not None} for fx in fxs],
        "controls": {fid: {"path": f"controls/{fid}.json", "sha256": digest} for fid, digest in controls.items()},
        "isolation": {"path": "isolation.json", "sha256": sha(iso_bytes)},
        "provenance": {"author": AUTHOR, "created": CREATED, "source": SOURCE, "license": LICENSE},
    }
    (out / "MANIFEST.json").write_bytes(_dump(manifest))


def _files_under(root: Path) -> dict[str, bytes]:
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in sorted(root.rglob("*"))
            if p.is_file() and p.name != "README.md"}


def build_check(committed: Path) -> list[str]:
    """Rebuild into a temporary directory; return every path whose bytes differ."""
    with tempfile.TemporaryDirectory() as tmp:
        build(Path(tmp))
        fresh, held = _files_under(Path(tmp)), _files_under(committed)
    return sorted(p for p in set(fresh) | set(held) if fresh.get(p) != held.get(p))


def digest_problems(root: Path, manifest: dict) -> list[str]:
    problems = []
    trees = {}
    for fx in manifest["fixtures"]:
        files = {}
        for name, digest in fx["files"].items():
            data = (root / fx["path"] / name).read_bytes()
            files[name] = data
            if sha(data) != digest:
                problems.append(f"{fx['id']}/{name}: digest differs from MANIFEST.json")
        listed = (root / fx["path"] / "MANIFEST.sha256").read_bytes()
        if listed != tree_manifest(files) or sha(listed) != fx["tree_sha256"]:
            problems.append(f"{fx['id']}/MANIFEST.sha256: does not match the files")
        trees[fx["id"]] = sha(listed)
    family = "".join(f"{trees[fid]} {fid}\n" for fid in sorted(trees))
    if sha(f"{len(trees)}\n{family}".encode("utf-8")) != manifest["family_sha256"]:
        problems.append("family_sha256 does not match the fixture trees")
    for entry in list(manifest["controls"].values()) + [manifest["isolation"]]:
        if sha((root / entry["path"]).read_bytes()) != entry["sha256"]:
            problems.append(f"{entry['path']}: digest differs from MANIFEST.json")
    return problems


def _external(command: list[str], case_path: Path) -> dict:
    proc = subprocess.run(command + [str(case_path), "--json"], capture_output=True, text=True, timeout=60)
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    try:
        got = json.loads(lines[-1]) if lines else None
    except ValueError:
        got = None
    if not isinstance(got, dict):
        return {"decision": "error", "reason": f"no JSON object on stdout, exit {proc.returncode}"}
    observed = {"decision": got.get("decision"), "reason": got.get("reason")}
    want_exit = {"verified": 0, "rejected": 1}.get(observed["decision"])
    if proc.returncode != want_exit:
        observed["exit_mismatch"] = proc.returncode
    return observed


def check(root: Path, verifier: str | None = None) -> dict:
    manifest = json.loads((root / "MANIFEST.json").read_text(encoding="utf-8"))
    problems = digest_problems(root, manifest)
    results = []
    for fx in manifest["fixtures"]:
        case_path = root / fx["path"] / "case.json"
        observed = _external(shlex.split(verifier), case_path) if verifier else verify_case(case_path)
        state = {"verified": "pass", "rejected": "fail"}.get(observed["decision"], "void")
        results.append({"fixture_id": fx["id"], "expected": fx["expected"], "observed": observed, "state": state,
                        "as_expected": observed == fx["expected"]})
    return {
        "suite": manifest["suite"], "family_sha256": manifest["family_sha256"],
        "checker": verifier or "agmi.anchored_chain (in process)",
        "checker_revision": checker_identity()["checker_revision"] if not verifier else None,
        "runner": {"python": platform.python_version(), "platform": f"{platform.system()} {platform.machine()}"},
        "digest_problems": problems, "results": results,
        "as_expected": sum(r["as_expected"] for r in results), "total": len(results),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or SUITE).splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="write the fixtures, or with --check compare a rebuild to the committed copy")
    b.add_argument("dir")
    b.add_argument("--check", action="store_true")
    c = sub.add_parser("check", help="verify the digests and run a checker on every fixture")
    c.add_argument("dir")
    c.add_argument("--verifier", help="external verifier command under the anchored-record-chain/v1 contract")
    c.add_argument("--json", action="store_true", help="print the run record as JSON")
    args = parser.parse_args(argv)
    root = Path(args.dir)
    if args.cmd == "build":
        if args.check:
            diff = build_check(root)
            for path in diff:
                print(f"differs: {path}")
            print("rebuild matches the committed fixtures" if not diff else f"{len(diff)} file(s) differ")
            return 1 if diff else 0
        build(root)
        print(f"wrote {SUITE} to {root}")
        return 0
    record = check(root, args.verifier)
    if args.json:
        print(json.dumps(record, indent=2, sort_keys=True))
    else:
        for r in record["results"]:
            o, e = r["observed"], r["expected"]
            mark = "ok" if r["as_expected"] else "UNEXPECTED"
            print(f"{r['fixture_id']}  {o['decision']} {o['reason']}  (expected {e['decision']} {e['reason']})  {mark}")
        for p in record["digest_problems"]:
            print(f"digest: {p}")
        print(f"{record['as_expected']} of {record['total']} as expected; family sha256 {record['family_sha256']}")
    return 0 if record["as_expected"] == record["total"] and not record["digest_problems"] else 1


if __name__ == "__main__":
    sys.exit(main())
