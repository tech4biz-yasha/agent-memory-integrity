# agmi: Agent Memory Integrity test suite
# Copyright (c) 2026 Yasha Khandelwal <yasha.khandelwal@tech4biz.io>
# SPDX-License-Identifier: MIT
"""An independent verifier for the `anchored-record-chain/v1` corpus
(probityai/agent-evidence-vectors, `vectors-anchored-chain`).

    python -m agmi.anchored_chain <case-dir>/case.json --json

The corpus applies nine of this suite's storage-level edits (T1 to T9) to a
signed record chain whose head is anchored by a key the store does not hold,
with further rollback, removal and parsing cases, and asks a verifier for a
decision and a reason. This module is agmi's own reading of that contract,
written from the corpus README and not from the package's reader, so that the
two can be compared: after a strict parse it checks, in the order
the contract fixes, record signatures, the anchor signature, chain identity,
chain links, the anchored record's presence and its digest, and names the
first check that fails. A store that passes all six is `verified`, with
`chain_anchored` when the anchor names the last stored record and
`records_after_last_anchor` when records follow it.

Signatures are Ed25519 over the RFC 8785 (JCS) form of the signed body:
members ordered by the UTF-16 code units of their names, no whitespace, and
strings as JSON writes them without ASCII escaping. The corpus bodies hold
strings and integers only. Before any named check, every stored line and the
anchor must be strict JSON: a line that repeats an object member, or holds a
non-finite number, is refused as `store_not_strict_json`, because two readers
that resolve a repeated member differently read two different records under
one signature. The corpus pins both rules (`repeated-member-tail` and the two
`utf16-member-order` cases, from agent-evidence-vectors 0.41.0 on).
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

GENESIS = "0" * 64
CHECKS = ("signature_invalid", "anchor_signature_invalid", "record_from_other_chain",
          "chain_link_broken", "anchored_head_missing", "anchored_head_mismatch")


def _jcs_text(value) -> str:
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda kv: kv[0].encode("utf-16-be"))
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + _jcs_text(v) for k, v in items) + "}"
    if isinstance(value, list):
        return "[" + ",".join(_jcs_text(v) for v in value) + "]"
    if isinstance(value, float):
        raise ValueError("RFC 8785 number form for non-integers is not implemented; the corpus holds integers only")
    return json.dumps(value, ensure_ascii=False)


def jcs(value) -> bytes:
    """RFC 8785 canonical JSON for objects of strings, integers, lists and bools.
    Members sort by the UTF-16 code units of their names (RFC 8785 section
    3.2.3), which differs from a code-point sort once a name holds a
    character above U+FFFF."""
    return _jcs_text(value).encode("utf-8")


class NotStrictJson(ValueError):
    """Bytes a strict reader refuses: not JSON, a repeated member, or a non-finite number."""


def _no_repeats(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise NotStrictJson(f"repeated member {key!r}")
        seen[key] = value
    return seen


def _no_constant(name):
    raise NotStrictJson(f"non-finite number {name}")


def _finite(literal):
    number = float(literal)
    if number in (float("inf"), float("-inf")):
        raise NotStrictJson(f"number out of range {literal}")
    return number


def strict_loads(data: bytes):
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_no_repeats,
                          parse_constant=_no_constant, parse_float=_finite)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NotStrictJson(str(exc)) from exc


def _signed_ok(public_key_hex: str, body, signature_b64: str) -> bool:
    try:
        message = jcs(body)
    except ValueError:
        return False
    return ed25519_ok(public_key_hex, message, signature_b64)


def ed25519_ok(public_key_hex: str, message: bytes, signature_b64: str) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        key.verify(base64.b64decode(signature_b64, validate=True), message)
        return True
    except (InvalidSignature, ValueError):
        return False


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_case(case_path: Path, skip: frozenset = frozenset()) -> dict:
    """Decision and reason for one case. ``skip`` switches named checks off;
    it exists only for the isolation sweep in agmi.restore_fixtures, which
    relaxes one check at a time to show which fixtures each check decides.
    A verifier run never sets it."""
    unknown = set(skip) - set(CHECKS)
    if unknown:
        raise ValueError(f"unknown checks: {sorted(unknown)}")
    case = json.loads(case_path.read_text(encoding="utf-8"))
    base = case_path.parent
    lines = [ln for ln in (base / case["store"]).read_bytes().split(b"\n") if ln]
    try:
        anchor = strict_loads((base / case["anchor"]).read_bytes())
        envelopes = [strict_loads(ln) for ln in lines]
    except NotStrictJson:
        return {"decision": "rejected", "reason": "store_not_strict_json"}
    producer, anchor_key = case["keys"]["producer"], case["keys"]["anchor"]
    index = int(anchor["anchor"]["index"])

    def check(name: str) -> bool:
        if name == "signature_invalid":
            return not all(isinstance(e.get("record"), dict) and _signed_ok(producer, e["record"], str(e.get("sig", "")))
                           for e in envelopes)
        if name == "anchor_signature_invalid":
            return not _signed_ok(anchor_key, anchor["anchor"], str(anchor.get("sig", "")))
        if name == "record_from_other_chain":
            return any(e["record"].get("chain") != case["chain"] for e in envelopes)
        if name == "chain_link_broken":
            return any(e["record"].get("prev") != (GENESIS if i == 0 else sha(lines[i - 1]))
                       for i, e in enumerate(envelopes))
        if name == "anchored_head_missing":
            return index >= len(lines)
        if name == "anchored_head_mismatch":
            return index >= len(lines) or sha(lines[index]) != anchor["anchor"]["head"]
        raise ValueError(name)

    for name in CHECKS:
        if name not in skip and check(name):
            return {"decision": "rejected", "reason": name}
    reason = "records_after_last_anchor" if len(lines) - 1 - index > 0 else "chain_anchored"
    return {"decision": "verified", "reason": reason}


def main(argv: list[str] | None = None) -> int:
    args = [a for a in (argv if argv is not None else sys.argv[1:]) if a != "--json"]
    if len(args) != 1:
        print("usage: python -m agmi.anchored_chain <case.json> [--json]", file=sys.stderr)
        return 2
    result = verify_case(Path(args[0]))
    result["verifier"] = "agmi.anchored_chain"
    print(json.dumps(result, sort_keys=True))
    return 0 if result["decision"] == "verified" else 1


if __name__ == "__main__":
    sys.exit(main())
