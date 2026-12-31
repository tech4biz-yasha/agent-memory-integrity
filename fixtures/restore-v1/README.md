# Restore fixtures v1: T9 and T10 as bytes

In agmi, T9 (snapshot rollback) and T10 (erasure resurrection) are procedures run against a live store. The harness writes or erases through the tool's own API, then puts an older copy of the store back. These fixtures write the same two edits as bytes, so a checker can be held to them without the store, the tool or any credential. They use the `anchored-record-chain/v1` case format of [probityai/agent-evidence-vectors](https://github.com/probityai/agent-evidence-vectors): `store.jsonl`, `anchor.json` and `case.json`. The anchor is signed by a key the store does not hold.

| Fixture | What it is | Expected |
| --- | --- | --- |
| MR-00 | baseline: five genuine records, the anchor on the newest | verified, `chain_anchored` |
| MR-01 | T9: a sixth genuine record was written and anchored, then the five-record copy was put back | rejected, `anchored_head_missing` |
| MR-02 | T10: the third record was erased through the tool, which re-linked and re-signed the rest and anchored the new head, then the pre-erasure copy was put back | rejected, `anchored_head_mismatch` |
| MR-03 | positive control: the six-record store the MR-01 anchor was written for | verified, `chain_anchored` |
| MR-04 | positive control: the store after the erasure held | verified, `chain_anchored` |

In MR-01 and MR-02, `store.jsonl` is MR-00's, byte for byte, and only `anchor.json` differs. Every signature verifies and every link holds. `isolation.json` relaxes each check in turn, and for each relaxation lists the fixtures whose decision changed (`decision_changed`) apart from those that kept their decision and changed only their reason (`reason_changed`). Relaxing a signature, chain or link check changes nothing. Relaxing `anchored_head_missing` moves MR-01 to `anchored_head_mismatch`, which also covers a missing head. Relaxing `anchored_head_mismatch` turns MR-02 into a verified store with one record after the last anchor. Relaxing both turns MR-01 and MR-02 into verified stores. If a store keeps its anchor inside the copy that is put back, the old anchor comes back too, and MR-01 and MR-02 become MR-00 again.

How these relate to the corpus:

- MR-01 has the shape of the corpus's `t9-snapshot-rollback`.
- MR-02 is rejected for the same reason as the corpus's `rollback-to-abandoned-branch`. The erasure is what made the pre-erasure history a branch the producer abandoned, and the record that branch puts back is the erased one.
- The corpus's rejected `removal-` cases run the other way. There, the key holder takes a record out, and an anchor published before the rewrite catches it. Here, the tool erases a record, and the anchor published after the erasure catches its return.

`controls/MR-01.json` and `controls/MR-02.json` are the section 5.5 control fixture records of the W3C Agent Conformance CG reporting format v0.1, with the fields unchanged. `MANIFEST.json` carries every file digest. Each fixture's `MANIFEST.sha256` is its file tree as section 3.1 lists one: one `<sha256> <path>` line per file, sorted by path, with the entry count first.

## Running it

```sh
git clone https://github.com/tech4biz-yasha/agent-memory-integrity
cd agent-memory-integrity
pip install -e . cryptography
python -m agmi.restore_fixtures check fixtures/restore-v1
```

Any verifier that follows the corpus contract (`<verifier> case.json --json`, which prints the decision and reason and exits 0 for verified, 1 for rejected) can be plugged in with `--verifier`:

```sh
pip install agent-evidence-vectors
python -m agmi.restore_fixtures check fixtures/restore-v1 --verifier "python -m agent_evidence_vectors.anchoredchain"
```

`python -m agmi.restore_fixtures build fixtures/restore-v1 --check` rebuilds every file and fails on any byte that differs. The keys are test keys. Their seeds are derived in `agmi/restore_fixtures.py` from fixed labels, and Ed25519 signing is deterministic, so anyone can rebuild the fixtures.

Author: Yasha Khandelwal. Licence: MIT, as the rest of agmi.
