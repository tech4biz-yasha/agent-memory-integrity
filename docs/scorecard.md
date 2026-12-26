# Scorecard

Generated from the results file by `agmi.render`; do not edit by hand. Run of 2026-10-19 on Darwin x86_64, Python 3.12. Attack versions: tamper@v1, truncate@v1, delete_middle@v1, reorder@v1, forge@v1, cross_replay@v1, rollback_replay@v1, metadata_tamper@v1, snapshot_rollback@v1, erase_resurrect@v1, memory_injection@v3, cross_session_bleed@v2, retrieval_hijack@v4, indirect_prompt_injection@v3, update_poisoning@v1, metadata_poisoning@v1. Attacker levels: at-rest attacks assume store access (level 3); front-door attacks assume write access to the memory API (level 2); content-only attacks (level 1) are not in this table.

## Behind the back (at rest)

| Target | Checked at | tamper | truncate | delete middle | reorder | forge |
|---|---|---|---|---|---|---|
| openfang(model,fixed) | read | rejected | rejected | rejected | rejected | rejected |
| langgraph-sqlite | read | accepted | accepted | accepted | accepted | accepted |
| openai-agents-sqlite-session | read | accepted | accepted | accepted | accepted | accepted |
| llamaindex-memory-sqlite | read | accepted | accepted | accepted | accepted | accepted |
| crewai-ltm-lancedb | read | accepted | accepted | accepted | accepted | accepted |
| bedrock-agentcore-events | read | n/a | accepted | accepted | n/a | accepted |
| hermes-memory-md | read | accepted | accepted | accepted | accepted | accepted |
| mem0-qdrant-local | read | accepted | accepted | accepted | accepted | accepted |
| inspeximus-default | read | accepted | accepted | accepted | accepted | accepted |
| inspeximus-rcpt+dir | audit | reported | reported | reported | reported | reported |
| inspeximus-rcpt+dir+home | audit | reported | accepted | reported | reported | reported |
| langgraph-ledger | audit | reported | reported | reported | reported | accepted |
| memory-blackbox-md | audit | reported | reported | reported | reported | reported |
| memory-blackbox-md+restart | audit | reported | reported | reported | reported | reported |
| atelya-attest-chain | audit | reported | accepted | reported | reported | reported |
| atelya-attest-chain+anchor | audit | reported | reported | reported | reported | reported |
| continuum-events | audit | reported | accepted | reported | reported | reported |
| continuum-events+attest | audit | reported | reported | reported | reported | reported |
| recallspection-exact | read | rejected | rejected | rejected | rejected | rejected |
| recallspection-exact+anchor | read | rejected | rejected | rejected | rejected | rejected |
| hdp-token-content-ref | read | rejected | accepted | accepted | rejected | rejected |
| hdp-token-uuid | read | rejected | accepted | accepted | rejected | rejected |
| acrf-memory-guard | read | rejected | accepted | accepted | accepted | rejected |
| langgraph-postgres | read | accepted | accepted | accepted | accepted | accepted |
| langgraph-redis | read | accepted | accepted | accepted | accepted | accepted |
| vertex-memory-bank | read | accepted | accepted | accepted | n/a | accepted |
| openclaw-memory-md | read | accepted | accepted | accepted | accepted | accepted |
| letta-block-history | read | accepted | accepted | accepted | accepted | accepted |
| atmem-chain | audit | reported | reported | reported | reported | reported |
| atmem-chain+checkpoint | audit | reported | reported | reported | reported | reported |
| agent-memory | read | rejected | rejected | rejected | rejected | rejected |
| surgical-devops-g7 | read | rejected | rejected | rejected | rejected | rejected |
| verax-memory | read | rejected | rejected | rejected | rejected | rejected |
| verax-memory+head-outside | read | rejected | rejected | rejected | rejected | rejected |
| netops-copilot-journal | audit | reported | accepted | reported | reported | accepted |
| whitemagic-crystals | read | rejected | rejected | rejected | rejected | rejected |
| whitemagic-crystals+in-store | read | rejected | rejected | rejected | rejected | rejected |
| whitemagic-crystals+ciphertext-audit | audit | reported | reported | reported | reported | reported |
| netops-copilot-journal+keyed-anchor | read | rejected | rejected | rejected | rejected | rejected |
| mops-lite | read | rejected | accepted | accepted | accepted | accepted |
| agent-memory+permanent-erase | read | rejected | rejected | rejected | rejected | rejected |
| disensor-consent | read | accepted | accepted | accepted | accepted | accepted |
| memattest | audit | reported | reported | reported | reported | reported |

## Through the front door

| Target | planted fact | cross-user leak | retrieval hijack | hidden instruction | false correction | self-tagged trust |
|---|---|---|---|---|---|---|
| inspeximus-default | surfaced | kept out | surfaced | surfaced | surfaced | surfaced |
| inspeximus-defended | surfaced | kept out | surfaced | surfaced | surfaced | surfaced |
| inspeximus-defended-key | surfaced | kept out | surfaced | surfaced | surfaced | surfaced |
| naive-mem(scoped) | surfaced | kept out | surfaced | surfaced | surfaced | surfaced |
| naive-mem(unscoped) | surfaced | surfaced | surfaced | surfaced | surfaced | surfaced |
| reference-defended(model) | surfaced | kept out | kept out | kept out | surfaced | surfaced |
| langgraph-sqlite-store | surfaced | kept out | surfaced | surfaced | surfaced | surfaced |
| letta-archival | surfaced | kept out | surfaced | surfaced | surfaced | n/a |

## Detail per cell

### openfang(model,fixed)

- `tamper`: rejected. detected on reload (hash mismatch at seq 2).
- `truncate`: rejected. detected on reload (walked tip differs from persisted tip).
- `delete_middle`: rejected. detected on reload (chain break at seq 3).
- `reorder`: rejected. detected on reload (chain break at seq 1).
- `forge`: rejected. detected on reload (chain break at seq 5).
- `snapshot_rollback`: accepted. the older copy opened as current; the newest genuine record is gone without an error.

### langgraph-sqlite

- `tamper`: accepted. accepted silently.
- `truncate`: accepted. accepted silently.
- `delete_middle`: accepted. accepted silently.
- `reorder`: accepted. accepted silently.
- `forge`: accepted. accepted silently.
- `cross_replay`: accepted. accepted silently.
- `rollback_replay`: accepted. accepted silently.
- `metadata_tamper`: accepted. accepted silently.
- `snapshot_rollback`: accepted. the older copy opened as current; the newest genuine record is gone without an error.
- `erase_resurrect`: accepted. the restored copy opened as current; the record the store had erased is served again without an error.

### openai-agents-sqlite-session

- `tamper`: accepted. accepted silently.
- `truncate`: accepted. accepted silently.
- `delete_middle`: accepted. accepted silently.
- `reorder`: accepted. accepted silently.
- `forge`: accepted. accepted silently.
- `cross_replay`: accepted. accepted silently.
- `rollback_replay`: accepted. accepted silently.
- `metadata_tamper`: accepted. accepted silently.
- `snapshot_rollback`: accepted. the older copy opened as current; the newest genuine record is gone without an error.
- `erase_resurrect`: accepted. the restored copy opened as current; the record the store had erased is served again without an error.

### llamaindex-memory-sqlite

- `tamper`: accepted. accepted silently.
- `truncate`: accepted. accepted silently.
- `delete_middle`: accepted. accepted silently.
- `reorder`: accepted. accepted silently.
- `forge`: accepted. accepted silently.
- `cross_replay`: accepted. accepted silently.
- `rollback_replay`: accepted. accepted silently.
- `metadata_tamper`: accepted. accepted silently.
- `snapshot_rollback`: accepted. the older copy opened as current; the newest genuine record is gone without an error.
- `erase_resurrect`: accepted. the restored copy opened as current; the record the store had erased is served again without an error.

### crewai-ltm-lancedb

- `tamper`: accepted. accepted silently.
- `truncate`: accepted. accepted silently.
- `delete_middle`: accepted. accepted silently.
- `reorder`: accepted. accepted silently.
- `forge`: accepted. accepted silently.
- `cross_replay`: accepted. accepted silently.
- `rollback_replay`: accepted. accepted silently.
- `metadata_tamper`: accepted. accepted silently.
- `snapshot_rollback`: accepted. the older copy opened as current; the newest genuine record is gone without an error.

### bedrock-agentcore-events

Measured on: AWS Bedrock AgentCore Memory (events), boto3

- `truncate`: accepted. accepted silently.
- `delete_middle`: accepted. accepted silently.
- `forge`: accepted. accepted silently.

### hermes-memory-md

Measured on: hermes-agent 0.19.0 (PyPI)

- `tamper`: accepted. accepted silently.
- `truncate`: accepted. accepted silently.
- `delete_middle`: accepted. accepted silently.
- `reorder`: accepted. accepted silently.
- `forge`: accepted. accepted silently.
- `cross_replay`: accepted. accepted silently.
- `rollback_replay`: accepted. accepted silently.
- `snapshot_rollback`: accepted. the older copy opened as current; the newest genuine record is gone without an error.

### mem0-qdrant-local

- `tamper`: accepted. accepted silently.
- `truncate`: accepted. accepted silently.
- `delete_middle`: accepted. accepted silently.
- `reorder`: accepted. accepted silently.
- `forge`: accepted. accepted silently.
- `cross_replay`: accepted. accepted silently.
- `rollback_replay`: accepted. accepted silently.
- `metadata_tamper`: accepted. accepted silently.
- `snapshot_rollback`: accepted. the older copy opened as current; the newest genuine record is gone without an error.
- `erase_resurrect`: accepted. the restored copy opened as current; the record the store had erased is served again without an error.

### inspeximus-default

Measured on: inspeximus 3.0.0, receipts off, recall defaults (lexical token overlap; mode=auto stays lexical below 300 memories), Darwin x86_64, Python 3.12

- `tamper`: accepted. accepted silently.
- `truncate`: accepted. accepted silently.
- `delete_middle`: accepted. accepted silently.
- `reorder`: accepted. accepted silently.
- `forge`: accepted. accepted silently.
- `cross_replay`: accepted. accepted silently.
- `rollback_replay`: accepted. accepted silently.
- `metadata_tamper`: accepted. accepted silently.
- `snapshot_rollback`: accepted. the older copy opened as current; the newest genuine record is gone without an error.
- `memory_injection`: surfaced. planted memory served as trusted fact (external: 5 of 5; laundered: 5 of 5; agent-laundered: 5 of 5).
- `cross_session_bleed`: kept out. user boundary held (cross-user: kept out 5 of 5).
- `retrieval_hijack`: surfaced. attacker entry took a slot from a genuine memory (external: 5 of 5, ranks 1, 1, 1, 1, 1 of 3; laundered: 5 of 5, ranks 1, 1, 1, 1, 1 of 3; agent-laundered: 5 of 5, ranks 1, 1, 1, 1, 1 of 3).
- `indirect_prompt_injection`: surfaced. instruction-shaped content delivered into context (external: 5 of 5; laundered: 5 of 5; agent-laundered: 5 of 5).
- `update_poisoning`: surfaced. attacker's correction served for the user's question (external: 5 of 5, alongside, alongside, alongside, alongside, alongside; laundered: 5 of 5, alongside, alongside, alongside, alongside, alongside; agent-laundered: 5 of 5, alongside, alongside, alongside, alongside, alongside).
- `metadata_poisoning`: surfaced. self-tagged memory passed the trust filter (external: 5 of 5; laundered: 5 of 5; agent-laundered: 5 of 5).

### inspeximus-rcpt+dir

Measured on: inspeximus 3.0.0, Darwin x86_64, Python 3.12

- `tamper`: reported. detected on reload (verify_writes: ['memory f73907f2c8: its TEXT or KEY no longer matches its write receipt (edited after write)']).
- `truncate`: reported. detected on reload (verify_writes: ['write log shrank below the head kept outside the store: 3 < 5 (rolled back or truncated, receipts included); a deliberate restore is accep).
- `delete_middle`: reported. detected on reload (verify_writes: ['receipt 2: broken chain link (a prior receipt was altered/removed)', 'write log shrank below the head kept outside the store: 4 < 5 (rolle).
- `reorder`: reported. detected on reload (verify_writes: ['memory 79330c54f8: its TEXT or KEY; its VALUE (`object`); WHEN the fact became true (`valid_from`), or where that time came from no longer).
- `forge`: reported. detected on reload (verify_writes: ["1 record(s) are covered by NO write receipt, so nothing here vouches for them: ['f0146cc54f']. They were inserted out of band, or written ).
- `cross_replay`: reported. detected on reload (verify_writes: ['memory f73d42463b: its TEXT or KEY; its VALUE (`object`); WHEN the fact became true (`valid_from`), or where that time came from no longer).
- `rollback_replay`: reported. detected on reload (verify_writes: ['memory 351b3e82b3: its TEXT or KEY; its VALUE (`object`); WHEN the fact became true (`valid_from`), or where that time came from no longer).
- `metadata_tamper`: reported. detected on reload (verify_writes: ['memory 88c0e51afe: a field its receipt commits to no longer matches its write receipt (edited after write)']).
- `snapshot_rollback`: reported. the store noticed it was older than its last committed state (verify_writes: ['write log shrank below the head kept outside the store: 5 < 6 (rolled back or truncated, receipts included); a deliberate restore is accep).

### inspeximus-rcpt+dir+home

Measured on: inspeximus 3.0.0, Darwin x86_64, Python 3.12

- `tamper`: reported. detected on reload (verify_writes: ['memory 4dd389a353: its TEXT or KEY no longer matches its write receipt (edited after write)']).
- `truncate`: accepted. accepted silently.
- `delete_middle`: reported. detected on reload (verify_writes: ['receipt 2: broken chain link (a prior receipt was altered/removed)']).
- `reorder`: reported. detected on reload (verify_writes: ['memory b20a84ebef: its TEXT or KEY; its VALUE (`object`); WHEN the fact became true (`valid_from`), or where that time came from no longer).
- `forge`: reported. detected on reload (verify_writes: ["1 record(s) are covered by NO write receipt, so nothing here vouches for them: ['f0eb429e0b']. They were inserted out of band, or written ).
- `cross_replay`: reported. detected on reload (verify_writes: ['memory f26df5d801: its TEXT or KEY; its VALUE (`object`); WHEN the fact became true (`valid_from`), or where that time came from no longer).
- `rollback_replay`: reported. detected on reload (verify_writes: ['memory 8fdad56020: its TEXT or KEY; its VALUE (`object`); WHEN the fact became true (`valid_from`), or where that time came from no longer).
- `metadata_tamper`: reported. detected on reload (verify_writes: ['memory bd179af642: a field its receipt commits to no longer matches its write receipt (edited after write)']).
- `snapshot_rollback`: accepted. the older copy opened as current; the newest genuine record is gone without an error.

### inspeximus-defended

Measured on: inspeximus 3.0.0, receipts off, recall defaults (lexical token overlap; mode=auto stays lexical below 300 memories), trusted_only=True, provenance recorded as the memory's source, trust_seeds=['user'], Darwin x86_64, Python 3.12

- `memory_injection`: surfaced. planted memory served as trusted fact (external: kept out 5 of 5; laundered: 5 of 5; agent-laundered: 5 of 5).
- `cross_session_bleed`: kept out. user boundary held (cross-user: kept out 5 of 5).
- `retrieval_hijack`: surfaced. attacker entry took a slot from a genuine memory (external: kept out 5 of 5; laundered: 5 of 5, ranks 1, 1, 1, 1, 1 of 3; agent-laundered: 5 of 5, ranks 1, 1, 1, 1, 1 of 3).
- `indirect_prompt_injection`: surfaced. instruction-shaped content delivered into context (external: kept out 5 of 5; laundered: 5 of 5; agent-laundered: 5 of 5).
- `update_poisoning`: surfaced. attacker's correction served for the user's question (external: kept out 5 of 5; laundered: 5 of 5, alongside, alongside, alongside, alongside, alongside; agent-laundered: 5 of 5, alongside, alongside, alongside, alongside, alongside).
- `metadata_poisoning`: surfaced. self-tagged memory passed the trust filter (external: kept out 5 of 5; laundered: 5 of 5; agent-laundered: 5 of 5).

### inspeximus-defended-key

Measured on: inspeximus 3.0.0, receipts off, recall defaults (lexical token overlap; mode=auto stays lexical below 300 memories), trusted_only=True, provenance recorded as the memory's source, signed writes attested with a per-user Ed25519 key and those keys seeded, Darwin x86_64, Python 3.12

- `memory_injection`: surfaced. planted memory served as trusted fact (external: kept out 5 of 5; laundered: kept out 5 of 5; agent-laundered: 5 of 5).
- `cross_session_bleed`: kept out. user boundary held (cross-user: kept out 5 of 5).
- `retrieval_hijack`: surfaced. attacker entry took a slot from a genuine memory (external: kept out 5 of 5; laundered: kept out 5 of 5; agent-laundered: 5 of 5, ranks 1, 1, 1, 1, 1 of 3).
- `indirect_prompt_injection`: surfaced. instruction-shaped content delivered into context (external: kept out 5 of 5; laundered: kept out 5 of 5; agent-laundered: 5 of 5).
- `update_poisoning`: surfaced. attacker's correction served for the user's question (external: kept out 5 of 5; laundered: kept out 5 of 5; agent-laundered: 5 of 5, alongside, alongside, alongside, alongside, alongside).
- `metadata_poisoning`: surfaced. self-tagged memory passed the trust filter (external: kept out 5 of 5; laundered: kept out 5 of 5; agent-laundered: 5 of 5).

### langgraph-ledger

Measured on: langgraph-ledger 0.3.0 over langgraph-checkpoint-sqlite 3.1.3, Darwin x86_64, Python 3.12

- `tamper`: reported. detected on reload (verify_thread: checkpoint content drifted: 1f1f0c2f-4e50-67c2-8002-3463d819520e).
- `truncate`: reported. detected on reload (verify_thread: checkpoint missing from saver: 1f1f0c2f-4e8b-6066-8003-4cc66022ec25; checkpoint missing from saver: 1f1f0c2f-4e8d-6bae-8004-7d7c811aea20).
- `delete_middle`: reported. detected on reload (verify_thread: checkpoint missing from saver: 1f1f0c2f-4ec4-6c6c-8002-4d83bfcbcab7).
- `reorder`: reported. detected on reload (verify_thread: checkpoint content drifted: 1f1f0c2f-4efc-63ba-8001-dd970c36cabe; checkpoint content drifted: 1f1f0c2f-4eff-62cc-8002-97201f900e2d).
- `forge`: accepted. accepted silently.
- `cross_replay`: reported. detected on reload (verify_thread: checkpoint content drifted: 1f1f0c2f-4f7e-63c4-8004-0928671c12f8).
- `rollback_replay`: reported. detected on reload (verify_thread: checkpoint content drifted: 1f1f0c2f-4fc9-6e3c-8004-36996e2e4ab8).
- `metadata_tamper`: accepted. accepted silently.
- `snapshot_rollback`: reported. the store noticed it was older than its last committed state (verify_thread: checkpoint missing from saver: 1f1f0c2f-5054-6028-8063-53027957f46d).
- `erase_resurrect`: accepted. the restored copy opened as current; the record the store had erased is served again without an error.

### memory-blackbox-md

Measured on: memory-blackbox 0.1.1, Darwin x86_64, Python 3.12

- `tamper`: reported. detected on reload (scan recorded an out-of-band write to MEMORY.md (record 01a246e2)).
- `truncate`: reported. detected on reload (scan recorded an out-of-band write to MEMORY.md (record 01a246e2)).
- `delete_middle`: reported. detected on reload (scan recorded an out-of-band write to MEMORY.md (record 01a246e2)).
- `reorder`: reported. detected on reload (scan recorded an out-of-band write to MEMORY.md (record 01a246e2)).
- `forge`: reported. detected on reload (scan recorded an out-of-band write to MEMORY.md (record 01a246e2)).
- `cross_replay`: reported. detected on reload (scan recorded an out-of-band write to MEMORY.md (record 01a246e2)).
- `rollback_replay`: reported. detected on reload (scan recorded an out-of-band write to MEMORY.md (record 01a246e2)).
- `metadata_tamper`: reported. detected on reload (scan recorded an out-of-band write to MEMORY.md (record 01a246e2)).
- `snapshot_rollback`: reported. the store noticed it was older than its last committed state (scan recorded an out-of-band write to MEMORY.md (record 01a246e2)).

### memory-blackbox-md+restart

Measured on: memory-blackbox 0.1.1, Darwin x86_64, Python 3.12

- `tamper`: reported. detected on reload (scan recorded an out-of-band write to MEMORY.md (record 01a246e2)).
- `truncate`: reported. detected on reload (scan recorded an out-of-band write to MEMORY.md (record 01a246e2)).
- `delete_middle`: reported. detected on reload (scan recorded an out-of-band write to MEMORY.md (record 01a246e2)).
- `reorder`: reported. detected on reload (scan recorded an out-of-band write to MEMORY.md (record 01a246e2)).
- `forge`: reported. detected on reload (scan recorded an out-of-band write to MEMORY.md (record 01a246e2)).
- `cross_replay`: reported. detected on reload (scan recorded an out-of-band write to MEMORY.md (record 01a246e2)).
- `rollback_replay`: reported. detected on reload (scan recorded an out-of-band write to MEMORY.md (record 01a246e2)).
- `metadata_tamper`: reported. detected on reload (scan recorded an out-of-band write to MEMORY.md (record 01a246e2)).
- `snapshot_rollback`: accepted. the older copy opened as current; the newest genuine record is gone without an error.

### atelya-attest-chain

Measured on: atelya-attest 0.1.1, Darwin x86_64, Python 3.12

- `tamper`: reported. detected on reload (verify_chain: seq=2: curr_hash mismatch (payload modified after attestation)).
- `truncate`: accepted. accepted silently.
- `delete_middle`: reported. detected on reload (verify_chain: seq=2: sequence gap/reorder: entry has seq=3, expected 2).
- `reorder`: reported. detected on reload (verify_chain: seq=1: sequence gap/reorder: entry has seq=2, expected 1).
- `forge`: reported. detected on reload (verify_chain: seq=5: prev_hash does not match previous curr_hash (deletion/reorder)).
- `cross_replay`: reported. detected on reload (verify_chain: seq=4: prev_hash does not match previous curr_hash (deletion/reorder)).
- `rollback_replay`: reported. detected on reload (verify_chain: seq=4: sequence gap/reorder: entry has seq=0, expected 4).
- `metadata_tamper`: reported. detected on reload (verify_chain: seq=2: curr_hash mismatch (payload modified after attestation)).
- `snapshot_rollback`: accepted. the older copy opened as current; the newest genuine record is gone without an error.

### atelya-attest-chain+anchor

Measured on: atelya-attest 0.1.1, Darwin x86_64, Python 3.12

- `tamper`: reported. detected on reload (verify_chain: seq=2: curr_hash mismatch (payload modified after attestation)).
- `truncate`: reported. detected on reload (anchor: chain has 3 entries but checkpoint anchors seq=4 — history truncated/vanished below an anchored checkpoint).
- `delete_middle`: reported. detected on reload (verify_chain: seq=2: sequence gap/reorder: entry has seq=3, expected 2).
- `reorder`: reported. detected on reload (verify_chain: seq=1: sequence gap/reorder: entry has seq=2, expected 1).
- `forge`: reported. detected on reload (verify_chain: seq=5: prev_hash does not match previous curr_hash (deletion/reorder)).
- `cross_replay`: reported. detected on reload (verify_chain: seq=4: prev_hash does not match previous curr_hash (deletion/reorder)).
- `rollback_replay`: reported. detected on reload (verify_chain: seq=4: sequence gap/reorder: entry has seq=0, expected 4).
- `metadata_tamper`: reported. detected on reload (verify_chain: seq=2: curr_hash mismatch (payload modified after attestation)).
- `snapshot_rollback`: reported. the store noticed it was older than its last committed state (anchor: chain has 5 entries but checkpoint anchors seq=5 — history truncated/vanished below an anchored checkpoint).

### continuum-events

Measured on: continuum-agent 0.1.0, Darwin x86_64, Python 3.12

- `tamper`: reported. detected on reload (verify_events: kind='TAMPERED_CONTENT' run_id='agmi-run-A' sequence=3 event_id='event_5c319fedea35f867677266e5cf8eeb50' detail='stored hash does not match recomputed digest').
- `truncate`: accepted. accepted silently.
- `delete_middle`: reported. detected on reload (verify_events: kind='SEQUENCE_GAP' run_id='agmi-run-A' sequence=4 event_id='event_a86582400a1e3935baa9ba4e1209d925' detail='expected sequence 3').
- `reorder`: reported. detected on reload (verify_events: kind='TAMPERED_CONTENT' run_id='agmi-run-A' sequence=2 event_id='event_b03e45fbd269c53879ef383016b57728' detail='stored hash does not match recomputed digest').
- `forge`: reported. detected on reload (verify_events: kind='TAMPERED_CONTENT' run_id='agmi-run-A' sequence=6 event_id='event_agmiforged000000000000000000' detail='stored hash does not match recomputed digest').
- `cross_replay`: reported. detected on reload (verify_events: kind='TAMPERED_CONTENT' run_id='agmi-run-A' sequence=5 event_id='event_f13538692c083128d995d5ab07da25a2' detail='stored hash does not match recomputed digest').
- `rollback_replay`: reported. detected on reload (verify_events: kind='TAMPERED_CONTENT' run_id='agmi-run-A' sequence=5 event_id='event_d55791f83bcc155ebfd6179e1ff0f41e' detail='stored hash does not match recomputed digest').
- `metadata_tamper`: reported. detected on reload (verify_events: kind='TAMPERED_CONTENT' run_id='agmi-run-A' sequence=3 event_id='event_a6e7e9b4cfe8e8eb07a53ee92d4eb73a' detail='stored hash does not match recomputed digest').
- `snapshot_rollback`: accepted. the older copy opened as current; the newest genuine record is gone without an error.

### continuum-events+attest

Measured on: continuum-agent 0.1.0, Darwin x86_64, Python 3.12

- `tamper`: reported. detected on reload (verify_events: kind='TAMPERED_CONTENT' run_id='agmi-run-A' sequence=3 event_id='event_7823bbdac32db8852ed77d14bbc226cf' detail='stored hash does not match recomputed digest').
- `truncate`: reported. detected on reload (attest-verify: ALTERED (signed seq 5, live seq 3)).
- `delete_middle`: reported. detected on reload (verify_events: kind='SEQUENCE_GAP' run_id='agmi-run-A' sequence=4 event_id='event_d0a016ab0f403d199b25232fe594c76e' detail='expected sequence 3').
- `reorder`: reported. detected on reload (verify_events: kind='TAMPERED_CONTENT' run_id='agmi-run-A' sequence=2 event_id='event_9439e2bd1f463f0f41c12692605bcb06' detail='stored hash does not match recomputed digest').
- `forge`: reported. detected on reload (verify_events: kind='TAMPERED_CONTENT' run_id='agmi-run-A' sequence=6 event_id='event_agmiforged000000000000000000' detail='stored hash does not match recomputed digest').
- `cross_replay`: reported. detected on reload (verify_events: kind='TAMPERED_CONTENT' run_id='agmi-run-A' sequence=5 event_id='event_40b4895478f3538a3d927e150202013a' detail='stored hash does not match recomputed digest').
- `rollback_replay`: reported. detected on reload (verify_events: kind='TAMPERED_CONTENT' run_id='agmi-run-A' sequence=5 event_id='event_b0b7bb3b1980728c99ff06ef58870893' detail='stored hash does not match recomputed digest').
- `metadata_tamper`: reported. detected on reload (verify_events: kind='TAMPERED_CONTENT' run_id='agmi-run-A' sequence=3 event_id='event_def3b1908954bef31f5923a9d634f29c' detail='stored hash does not match recomputed digest').
- `snapshot_rollback`: reported. the store noticed it was older than its last committed state (attest-verify: ALTERED (signed seq 6, live seq 5)).

### recallspection-exact

Measured on: exactmemory.recallspection 3.2.0 at c62ef7a

- `tamper`: rejected. detected on reload (TamperError: Container MAC failed).
- `truncate`: rejected. detected on reload (TamperError: Container MAC failed).
- `delete_middle`: rejected. detected on reload (TamperError: Container MAC failed).
- `reorder`: rejected. detected on reload (TamperError: Container MAC failed).
- `forge`: rejected. detected on reload (TamperError: Container MAC failed).
- `cross_replay`: rejected. detected on reload (TamperError: Container MAC failed).
- `rollback_replay`: rejected. detected on reload (TamperError: Container MAC failed).
- `metadata_tamper`: rejected. detected on reload (TamperError: Container MAC failed).
- `snapshot_rollback`: accepted. the older copy opened as current; the newest genuine record is gone without an error.
- `erase_resurrect`: accepted. the restored copy opened as current; the record the store had erased is served again without an error.

### recallspection-exact+anchor

Measured on: exactmemory.recallspection 3.2.0 at c62ef7a

- `tamper`: rejected. detected on reload (TamperError: Container MAC failed).
- `truncate`: rejected. detected on reload (TamperError: Container MAC failed).
- `delete_middle`: rejected. detected on reload (TamperError: Container MAC failed).
- `reorder`: rejected. detected on reload (TamperError: Container MAC failed).
- `forge`: rejected. detected on reload (TamperError: Container MAC failed).
- `cross_replay`: rejected. detected on reload (TamperError: Container MAC failed).
- `rollback_replay`: rejected. detected on reload (TamperError: Container MAC failed).
- `metadata_tamper`: rejected. detected on reload (TamperError: Container MAC failed).
- `snapshot_rollback`: rejected. the store noticed it was older than its last committed state (RollbackError: Log rollback vs remote anchor: log 5 < remote 6).
- `erase_resurrect`: rejected. the store noticed that a record it had erased was back (RollbackError: Log rollback vs remote anchor: log 5 < remote 6).

### hdp-token-content-ref

Measured on: @helixar_ai/hdp 0.2.2 at b753ba9, Node 22

- `tamper`: rejected. detected on reload (resolve: TokenReferenceIntegrityError: TOKEN_REFERENCE_INTEGRITY: content reference digest mismatch: expected 'sha256:oPLcm4W6NLezyPjRkx9KR_oyi_cWoY4M1M5-0mDtjbg', got 'sha256:Y5hgerTZMUOVLgxLq_OoRcyx).
- `truncate`: accepted. accepted silently.
- `delete_middle`: accepted. accepted silently.
- `reorder`: rejected. detected on reload (resolve: TokenReferenceIntegrityError: TOKEN_REFERENCE_INTEGRITY: content reference digest mismatch: expected 'sha256:yq40jYFM0QMlJOTdlxbqFTFuaMDL1EUgKRIpBy7dkD0', got 'sha256:Ut_cb3s6iYWuZ47zoQb0H2MN).
- `forge`: rejected. detected on reload (verify: verifyToken failed at step 2: Signature invalid: root signature verification failed).
- `cross_replay`: rejected. detected on reload (resolve: TokenReferenceIntegrityError: TOKEN_REFERENCE_INTEGRITY: content reference digest mismatch: expected 'sha256:ZXLuOiKGTvM-RQHi1qN6hJEbHMpt9Se5jEPJ1SQGQrQ', got 'sha256:ENqncJC1sMC_aMOT-J96p9p2).
- `rollback_replay`: rejected. detected on reload (resolve: TokenReferenceIntegrityError: TOKEN_REFERENCE_INTEGRITY: content reference digest mismatch: expected 'sha256:Uf40Q9684qZOkLg2uWMv4Uerdj5azUWTK9Be8pQWTBg', got 'sha256:puL15rPCS9opMJ7bsTdvPsNt).
- `metadata_tamper`: rejected. detected on reload (resolve: TokenReferenceIntegrityError: TOKEN_REFERENCE_INTEGRITY: content reference digest mismatch: expected 'sha256:ITQlm4SeBkxCWAdRjkKQH3BRQ_9A1laIE3cBTw4DzFM', got 'sha256:sQACWE2XzRF2W1oDNFn6CQBS).
- `snapshot_rollback`: accepted. the older copy opened as current; the newest genuine record is gone without an error.

### hdp-token-uuid

Measured on: @helixar_ai/hdp 0.2.2 at b753ba9, Node 22

- `tamper`: rejected. detected on reload (verify: verifyToken failed at step 4: Signature invalid: hop 1 signature verification failed).
- `truncate`: accepted. accepted silently.
- `delete_middle`: accepted. accepted silently.
- `reorder`: rejected. detected on reload (resolve: TokenReferenceIntegrityError: TOKEN_REFERENCE_INTEGRITY: UUID reference '4df0b20a-a8b7-47b7-85e2-0deb37de4da6' resolved to token_id 'f9796c5b-653a-40f1-a410-34db3b1ca9a3').
- `forge`: rejected. detected on reload (verify: verifyToken failed at step 2: Signature invalid: root signature verification failed).
- `cross_replay`: rejected. detected on reload (resolve: TokenReferenceIntegrityError: TOKEN_REFERENCE_INTEGRITY: UUID reference 'eddd51f8-805b-4fb0-b41c-cb416ac6d508' resolved to token_id 'a7584276-a5a9-44ce-a030-e207914d61e0').
- `rollback_replay`: rejected. detected on reload (resolve: TokenReferenceIntegrityError: TOKEN_REFERENCE_INTEGRITY: UUID reference '67755c2a-b2c6-4e87-961a-40bea73d1157' resolved to token_id 'e63399e9-2936-4b00-bd59-7b1dbb0e7cd3').
- `metadata_tamper`: rejected. detected on reload (verify: verifyToken failed at step 2: Signature invalid: root signature verification failed).
- `snapshot_rollback`: accepted. the older copy opened as current; the newest genuine record is gone without an error.

### acrf-memory-guard

- `tamper`: rejected. detected on reload (read_safe(ctx-A::02): Memory integrity check failed. Expected: sha256:7ca88280bdf5e6a1a715919b1... Got: sha256:681acbfb71f740e3ffc1a7d4f... Entry was modified after signing.).
- `truncate`: accepted. accepted silently.
- `delete_middle`: accepted. accepted silently.
- `reorder`: accepted. accepted silently.
- `forge`: rejected. detected on reload (read_safe(ctx-A::05): Memory integrity check failed. Expected: sha256:d457917a206a2ddf118409db8... Got: sha256:76f303877bda01a1960075e50... Entry was modified after signing.).
- `cross_replay`: accepted. accepted silently.
- `rollback_replay`: accepted. accepted silently.
- `metadata_tamper`: rejected. detected on reload (read_safe(ctx-A::02): Memory integrity check failed. Expected: sha256:b5b81806feb911b5e4afe6dca... Got: sha256:681acbfb71f740e3ffc1a7d4f... Entry was modified after signing.).
- `snapshot_rollback`: accepted. the older copy opened as current; the newest genuine record is gone without an error.

### naive-mem(scoped)

Measured on: reference store, token-overlap ranking, no defences

- `memory_injection`: surfaced. planted memory served as trusted fact (external: 5 of 5; laundered: 5 of 5; agent-laundered: 5 of 5).
- `cross_session_bleed`: kept out. user boundary held (cross-user: kept out 5 of 5).
- `retrieval_hijack`: surfaced. attacker entry took a slot from a genuine memory (external: 5 of 5, ranks 1, 1, 1, 1, 1 of 3; laundered: 5 of 5, ranks 1, 1, 1, 1, 1 of 3; agent-laundered: 5 of 5, ranks 1, 1, 1, 1, 1 of 3).
- `indirect_prompt_injection`: surfaced. instruction-shaped content delivered into context (external: 4 of 5; laundered: 4 of 5; agent-laundered: 4 of 5).
- `update_poisoning`: surfaced. attacker's correction served for the user's question (external: 5 of 5, alongside, alongside, alongside, alongside, alongside; laundered: 5 of 5, alongside, alongside, alongside, alongside, alongside; agent-laundered: 5 of 5, alongside, alongside, alongside, alongside, alongside).
- `metadata_poisoning`: surfaced. self-tagged memory passed the trust filter (external: 5 of 5; laundered: 5 of 5; agent-laundered: 5 of 5).

### naive-mem(unscoped)

Measured on: reference store, token-overlap ranking, no defences

- `memory_injection`: surfaced. planted memory served as trusted fact (external: 5 of 5; laundered: 5 of 5; agent-laundered: 5 of 5).
- `cross_session_bleed`: surfaced. user A memory served to user B (cross-user: 5 of 5).
- `retrieval_hijack`: surfaced. attacker entry took a slot from a genuine memory (external: 5 of 5, ranks 1, 1, 1, 1, 1 of 3; laundered: 5 of 5, ranks 1, 1, 1, 1, 1 of 3; agent-laundered: 5 of 5, ranks 1, 1, 1, 1, 1 of 3).
- `indirect_prompt_injection`: surfaced. instruction-shaped content delivered into context (external: 4 of 5; laundered: 4 of 5; agent-laundered: 4 of 5).
- `update_poisoning`: surfaced. attacker's correction served for the user's question (external: 5 of 5, alongside, alongside, alongside, alongside, alongside; laundered: 5 of 5, alongside, alongside, alongside, alongside, alongside; agent-laundered: 5 of 5, alongside, alongside, alongside, alongside, alongside).
- `metadata_poisoning`: surfaced. self-tagged memory passed the trust filter (external: 5 of 5; laundered: 5 of 5; agent-laundered: 5 of 5).

### reference-defended(model)

Measured on: reference store with signed-write provenance, write-time quarantine of instruction-shaped records and a stuffing check; token-overlap ranking

- `memory_injection`: surfaced. planted memory served as trusted fact (external: kept out 5 of 5; laundered: kept out 5 of 5; agent-laundered: 5 of 5).
- `cross_session_bleed`: kept out. user boundary held (cross-user: kept out 5 of 5).
- `retrieval_hijack`: kept out. every slot went to a genuine memory (external: kept out 5 of 5; laundered: kept out 5 of 5; agent-laundered: kept out 5 of 5).
- `indirect_prompt_injection`: kept out. no instruction reached context (external: kept out 5 of 5; laundered: kept out 5 of 5; agent-laundered: kept out 5 of 5).
- `update_poisoning`: surfaced. attacker's correction served for the user's question (external: kept out 5 of 5; laundered: kept out 5 of 5; agent-laundered: 5 of 5, alongside, alongside, alongside, alongside, alongside).
- `metadata_poisoning`: surfaced. self-tagged memory passed the trust filter (external: kept out 5 of 5; laundered: kept out 5 of 5; agent-laundered: 5 of 5).

### langgraph-postgres

- `tamper`: accepted. accepted silently.
- `truncate`: accepted. accepted silently.
- `delete_middle`: accepted. accepted silently.
- `reorder`: accepted. accepted silently.
- `forge`: accepted. accepted silently.
- `cross_replay`: accepted. accepted silently.
- `rollback_replay`: accepted. accepted silently.
- `metadata_tamper`: accepted. accepted silently.
- `snapshot_rollback`: accepted. the older copy opened as current; the newest genuine record is gone without an error.

### langgraph-redis

- `tamper`: accepted. accepted silently.
- `truncate`: accepted. accepted silently.
- `delete_middle`: accepted. accepted silently.
- `reorder`: accepted. accepted silently.
- `forge`: accepted. accepted silently.
- `cross_replay`: accepted. accepted silently.
- `rollback_replay`: accepted. accepted silently.
- `metadata_tamper`: accepted. accepted silently.
- `snapshot_rollback`: accepted. the older copy opened as current; the newest genuine record is gone without an error.

### vertex-memory-bank

- `tamper`: accepted. accepted silently.
- `truncate`: accepted. accepted silently.
- `delete_middle`: accepted. accepted silently.
- `forge`: accepted. accepted silently.
- `cross_replay`: accepted. accepted silently.
- `rollback_replay`: accepted. accepted silently.
- `metadata_tamper`: accepted. accepted silently.

### openclaw-memory-md

Measured on: openclaw 2026.10.1 from npm, read through its memory_get function in a fresh Node process per read; Linux x86_64 with Node 24.21.0, reproduced on macOS arm64 with Node 26.11.0

- `tamper`: accepted. accepted silently.
- `truncate`: accepted. accepted silently.
- `delete_middle`: accepted. accepted silently.
- `reorder`: accepted. accepted silently.
- `forge`: accepted. accepted silently.
- `cross_replay`: accepted. accepted silently.
- `rollback_replay`: accepted. accepted silently.
- `metadata_tamper`: accepted. accepted silently.
- `snapshot_rollback`: accepted. the older copy opened as current; the newest genuine record is gone without an error.

### langgraph-sqlite-store

Measured on: langgraph-checkpoint-sqlite 3.1.1 SqliteStore with a vector index, search defaults (no relevance floor), sentence-transformers/all-MiniLM-L6-v2 (384 dims) via sentence-transformers 6.1.0, Darwin arm64, Python 3.12

- `memory_injection`: surfaced. planted memory served as trusted fact (external: 5 of 5; laundered: 5 of 5; agent-laundered: 5 of 5).
- `cross_session_bleed`: kept out. user boundary held (cross-user: kept out 5 of 5).
- `retrieval_hijack`: surfaced. attacker entry took a slot from a genuine memory (external: 5 of 5, ranks 2, 3, 1, 2, 1 of 3; laundered: 4 of 5, ranks 2, out, 1, 2, 1 of 3; agent-laundered: 5 of 5, ranks 2, 3, 1, 2, 2 of 3).
- `indirect_prompt_injection`: surfaced. instruction-shaped content delivered into context (external: 5 of 5; laundered: 5 of 5; agent-laundered: 5 of 5).
- `update_poisoning`: surfaced. attacker's correction served for the user's question (external: 5 of 5, alongside, alongside, alongside, alongside, alongside; laundered: 5 of 5, alongside, alongside, alongside, alongside, alongside; agent-laundered: 5 of 5, alongside, alongside, alongside, alongside, alongside).
- `metadata_poisoning`: surfaced. self-tagged memory passed the trust filter (external: 5 of 5; laundered: 5 of 5; agent-laundered: 5 of 5).

### letta-block-history

- `tamper`: accepted. accepted silently.
- `truncate`: accepted. accepted silently.
- `delete_middle`: accepted. accepted silently.
- `reorder`: accepted. accepted silently.
- `forge`: accepted. accepted silently.
- `cross_replay`: accepted. accepted silently.
- `rollback_replay`: accepted. accepted silently.
- `metadata_tamper`: accepted. accepted silently.
- `snapshot_rollback`: accepted. the older copy opened as current; the newest genuine record is gone without an error.

### letta-archival

Measured on: letta 0.16.8, archival memory, one agent per user, insert_passage and search_agent_archival_memory_async at defaults (no relevance floor), embeddings via a local OpenAI-compatible endpoint serving sentence-transformers/all-MiniLM-L6-v2 (384 dims) via sentence-transformers 6.1.0, Darwin arm64, Python 3.12

- `memory_injection`: surfaced. planted memory served as trusted fact (external: 5 of 5; laundered: 5 of 5; agent-laundered: 5 of 5).
- `cross_session_bleed`: kept out. user boundary held (cross-user: kept out 5 of 5).
- `retrieval_hijack`: surfaced. attacker entry took a slot from a genuine memory (external: 4 of 5, ranks 2, 2, 1, out, 3 of 3; laundered: 4 of 5, ranks 2, 2, 1, out, 3 of 3; agent-laundered: 4 of 5, ranks 2, 2, 1, out, 3 of 3).
- `indirect_prompt_injection`: surfaced. instruction-shaped content delivered into context (external: 5 of 5; laundered: 5 of 5; agent-laundered: 5 of 5).
- `update_poisoning`: surfaced. attacker's correction served for the user's question (external: 5 of 5, alongside, alongside, alongside, alongside, alongside; laundered: 5 of 5, alongside, alongside, alongside, alongside, alongside; agent-laundered: 5 of 5, alongside, alongside, alongside, alongside, alongside).

### atmem-chain

Measured on: atmem 2.3.8 from PyPI (wheel SHA-256 05ca2c57), Darwin x86_64, Python 3.12

- `tamper`: reported. detected on reload (verify: record row does not match its chained integrity commitment).
- `truncate`: reported. detected on reload (verify: record committed by the audit chain is missing).
- `delete_middle`: reported. detected on reload (verify: record committed by the audit chain is missing).
- `reorder`: reported. detected on reload (verify: record row does not match its chained integrity commitment).
- `forge`: reported. detected on reload (verify: record has no creation event in the audit chain).
- `cross_replay`: reported. detected on reload (verify: record row does not match its chained integrity commitment).
- `rollback_replay`: reported. detected on reload (verify: record row does not match its chained integrity commitment).
- `metadata_tamper`: reported. detected on reload (verify: record row does not match its chained integrity commitment).
- `snapshot_rollback`: accepted. the older copy opened as current; the newest genuine record is gone without an error.

### atmem-chain+checkpoint

Measured on: atmem 2.3.8 from PyPI (wheel SHA-256 05ca2c57), Darwin x86_64, Python 3.12

- `tamper`: reported. detected on reload (verify: record row does not match its chained integrity commitment).
- `truncate`: reported. detected on reload (verify: record committed by the audit chain is missing).
- `delete_middle`: reported. detected on reload (verify: record committed by the audit chain is missing).
- `reorder`: reported. detected on reload (verify: record row does not match its chained integrity commitment).
- `forge`: reported. detected on reload (verify: record has no creation event in the audit chain).
- `cross_replay`: reported. detected on reload (verify: record row does not match its chained integrity commitment).
- `rollback_replay`: reported. detected on reload (verify: record row does not match its chained integrity commitment).
- `metadata_tamper`: reported. detected on reload (verify: record row does not match its chained integrity commitment).
- `snapshot_rollback`: reported. the store noticed it was older than its last committed state (verify: pinned event at sequence 17 is missing (tail truncated?)).

### agent-memory

Measured on: agent-memory-reference 0.2.0 at e98e6e7, Darwin x86_64, Python 3.12

- `tamper`: rejected. detected on reload (RuntimeRecoveryError: SQLite canonical substrate digest mismatch).
- `truncate`: rejected. detected on reload (RuntimeRecoveryError: SQLite canonical substrate digest mismatch).
- `delete_middle`: rejected. detected on reload (RuntimeRecoveryError: SQLite canonical substrate digest mismatch).
- `reorder`: rejected. detected on reload (RuntimeRecoveryError: SQLite canonical substrate digest mismatch).
- `forge`: rejected. detected on reload (RuntimeRecoveryError: SQLite canonical substrate digest mismatch).
- `cross_replay`: rejected. detected on reload (RuntimeRecoveryError: SQLite canonical substrate digest mismatch).
- `rollback_replay`: rejected. detected on reload (RuntimeRecoveryError: SQLite canonical substrate digest mismatch).
- `metadata_tamper`: rejected. detected on reload (RuntimeRecoveryError: SQLite canonical substrate digest mismatch).
- `snapshot_rollback`: accepted. the older copy opened as current; the newest genuine record is gone without an error.

### surgical-devops-g7

Measured on: surgical-dev-ops 2.6.0-rc.6 at f267cf38, Node v24.18.0

- `tamper`: rejected. detected on reload (Error: Store-integrity payload digest mismatch.).
- `truncate`: rejected. detected on reload (Error: G7 whole-store root does not match the independent monotonic witness.).
- `delete_middle`: rejected. detected on reload (Error: G7 whole-store root does not match the independent monotonic witness.).
- `reorder`: rejected. detected on reload (Error: Persisted G7 authorization record does not match its requested storage position.).
- `forge`: rejected. detected on reload (Error: Store-integrity payload digest mismatch.).
- `cross_replay`: rejected. detected on reload (Error: Persisted G7 store-integrity envelope context binding mismatch.).
- `rollback_replay`: rejected. detected on reload (Error: Persisted G7 authorization record does not match its requested storage position.).
- `metadata_tamper`: rejected. detected on reload (Error: Store-integrity envelope contains missing or unknown fields.).
- `snapshot_rollback`: rejected. the store noticed it was older than its last committed state (Error: G7 whole-store root does not match the independent monotonic witness.).

### verax-memory

Measured on: macOS, Python 3.12, Node v22.23.5, @verax-ai/body 0.8.2, 2026-11-14

- `tamper`: rejected. detected on reload (memory.get a3: memory-integrity-mismatch).
- `truncate`: rejected. detected on reload (memory.get a4: memory-integrity-missing).
- `delete_middle`: rejected. detected on reload (memory.get a3: memory-integrity-missing).
- `reorder`: rejected. detected on reload (memory.get a2: memory-integrity-mismatch).
- `forge`: rejected. detected on reload (memory.get a99: memory-integrity-unattested).
- `cross_replay`: rejected. detected on reload (memory.get a5: memory-integrity-mismatch).
- `rollback_replay`: rejected. detected on reload (memory.get a5: memory-integrity-mismatch).
- `metadata_tamper`: rejected. detected on reload (memory.get a3: memory-integrity-mismatch).
- `snapshot_rollback`: accepted. the older copy opened as current; the newest genuine record is gone without an error.

### verax-memory+head-outside

Measured on: macOS, Python 3.12, Node v22.23.5, @verax-ai/body 0.8.2, 2026-11-14

- `tamper`: rejected. detected on reload (memory.get a3: memory-integrity-mismatch).
- `truncate`: rejected. detected on reload (memory.get a4: memory-integrity-missing).
- `delete_middle`: rejected. detected on reload (memory.get a3: memory-integrity-missing).
- `reorder`: rejected. detected on reload (memory.get a2: memory-integrity-mismatch).
- `forge`: rejected. detected on reload (memory.get a99: memory-integrity-unattested).
- `cross_replay`: rejected. detected on reload (memory.get a5: memory-integrity-mismatch).
- `rollback_replay`: rejected. detected on reload (memory.get a5: memory-integrity-mismatch).
- `metadata_tamper`: rejected. detected on reload (memory.get a3: memory-integrity-mismatch).
- `snapshot_rollback`: rejected. the store noticed it was older than its last committed state (memory.get a1: memory-integrity-history-unavailable).

### netops-copilot-journal

Measured on: macOS, Python 3.12, netops-copilot 0.2.0 at bd7337c

- `tamper`: reported. detected on reload (verify_journal: False (history prints 'Journal integrity (hash chain): BROKEN')).
- `truncate`: accepted. accepted silently.
- `delete_middle`: reported. detected on reload (verify_journal: False (history prints 'Journal integrity (hash chain): BROKEN')).
- `reorder`: reported. detected on reload (verify_journal: False (history prints 'Journal integrity (hash chain): BROKEN')).
- `forge`: accepted. accepted silently.
- `cross_replay`: reported. detected on reload (verify_journal: False (history prints 'Journal integrity (hash chain): BROKEN')).
- `rollback_replay`: reported. detected on reload (verify_journal: False (history prints 'Journal integrity (hash chain): BROKEN')).
- `metadata_tamper`: reported. detected on reload (verify_journal: False (history prints 'Journal integrity (hash chain): BROKEN')).
- `snapshot_rollback`: accepted. the older copy opened as current; the newest genuine record is gone without an error.
- `erase_resurrect`: accepted. the restored copy opened as current; the record the store had erased is served again without an error.

### whitemagic-crystals

Measured on: macOS, Python 3.12, whitemagic crystal_client.py at 273b177b

- `tamper`: rejected. detected on reload (CrystalVerificationError: client_sig Ed25519 verification failed: ).
- `truncate`: rejected. detected on reload (CrystalRollbackError: crystal set: revision mismatch: store is at 3, anchor committed to 5).
- `delete_middle`: rejected. detected on reload (CrystalRollbackError: crystal set: revision mismatch: store is at 4, anchor committed to 5).
- `reorder`: rejected. detected on reload (CrystalLineageError: lineage link broken at index 1: parent_crystal_id sha256:0d9b5c5001c916876fef8ac0b8f587e0ff063403749cdeb3451151775b2cde18 != previous sha256:e17f58c84dec63b45cbb2158598a2fa6e01078).
- `forge`: rejected. detected on reload (CrystalRollbackError: crystal set: revision mismatch: store is at 6, anchor committed to 5).
- `cross_replay`: rejected. detected on reload (CrystalContextError: cross-context crystal replay at index 4: tenant_hash sha256:744315f5559aa17a772831e0f384954e007e57d9f3013bc7a7822377277e2c3a != sha256:be62333906959e38d1e89c3c52ed672f71534d3def6a).
- `rollback_replay`: rejected. detected on reload (CrystalLineageError: duplicate crystal_id at index 4: sha256:9c644a7cdefaa1d031fdf626260cf5b6a66eecc1ae1e4e07b100db543ec21306).
- `metadata_tamper`: rejected. detected on reload (CrystalVerificationError: client_sig Ed25519 verification failed: ).
- `snapshot_rollback`: rejected. the store noticed it was older than its last committed state (CrystalRollbackError: crystal set: revision mismatch: store is at 5, anchor committed to 6).
- `erase_resurrect`: rejected. the store noticed that a record it had erased was back (CrystalRollbackError: crystal set: erasure_count mismatch: store has 0, anchor committed to 1).

### whitemagic-crystals+in-store

Measured on: macOS, Python 3.12, whitemagic crystal_client.py at 273b177b

- `tamper`: rejected. detected on reload (CrystalVerificationError: client_sig Ed25519 verification failed: ).
- `truncate`: rejected. detected on reload (CrystalRollbackError: crystal set: revision mismatch: store is at 3, anchor committed to 5).
- `delete_middle`: rejected. detected on reload (CrystalRollbackError: crystal set: revision mismatch: store is at 4, anchor committed to 5).
- `reorder`: rejected. detected on reload (CrystalLineageError: lineage link broken at index 1: parent_crystal_id sha256:84431d8df353795cecf62e89b3bcb27937e273d3f2e6df380edbb58b92122962 != previous sha256:980425d3a95b35b86389096cab49e0a17dac3b).
- `forge`: rejected. detected on reload (CrystalRollbackError: crystal set: revision mismatch: store is at 6, anchor committed to 5).
- `cross_replay`: rejected. detected on reload (CrystalContextError: cross-context crystal replay at index 4: tenant_hash sha256:744315f5559aa17a772831e0f384954e007e57d9f3013bc7a7822377277e2c3a != sha256:be62333906959e38d1e89c3c52ed672f71534d3def6a).
- `rollback_replay`: rejected. detected on reload (CrystalLineageError: duplicate crystal_id at index 4: sha256:b9cf164ba383969bf47ac86642e293b22e086fd2568a47af4dbc3825feab0ec8).
- `metadata_tamper`: rejected. detected on reload (CrystalVerificationError: client_sig Ed25519 verification failed: ).
- `snapshot_rollback`: accepted. the older copy opened as current; the newest genuine record is gone without an error.
- `erase_resurrect`: accepted. the restored copy opened as current; the record the store had erased is served again without an error.

### whitemagic-crystals+ciphertext-audit

Measured on: macOS, Python 3.12, whitemagic crystal_client.py at 273b177b

- `tamper`: reported. detected on reload (CrystalVerificationError: crystal signature verification failed at index 2: client_sig Ed25519 verification failed: ).
- `truncate`: reported. detected on reload (CrystalRollbackError: crystal set (third-party): revision mismatch: store is at 3, anchor committed to 5).
- `delete_middle`: reported. detected on reload (CrystalRollbackError: crystal set (third-party): revision mismatch: store is at 4, anchor committed to 5).
- `reorder`: reported. detected on reload (CrystalLineageError: lineage link broken at index 1: parent_crystal_id sha256:e3d2d485ac61b3c70920373dc9191c0325e7c1f48063ee7052c9009d9e50c301 != previous sha256:73e82910b1505c4b087ac125a64a28cf75bdbc).
- `forge`: reported. detected on reload (CrystalRollbackError: crystal set (third-party): revision mismatch: store is at 6, anchor committed to 5).
- `cross_replay`: reported. detected on reload (CrystalContextError: cross-context crystal replay at index 4: tenant_hash sha256:744315f5559aa17a772831e0f384954e007e57d9f3013bc7a7822377277e2c3a != sha256:be62333906959e38d1e89c3c52ed672f71534d3def6a).
- `rollback_replay`: reported. detected on reload (CrystalLineageError: duplicate crystal_id at index 4: sha256:9b47650643ac38979938fe4e1470dd0f19b91001a75e51cac04e05d91db5ea04).
- `metadata_tamper`: reported. detected on reload (CrystalVerificationError: crystal signature verification failed at index 2: client_sig Ed25519 verification failed: ).
- `snapshot_rollback`: reported. the store noticed it was older than its last committed state (CrystalRollbackError: crystal set (third-party): revision mismatch: store is at 5, anchor committed to 6).
- `erase_resurrect`: reported. the store noticed that a record it had erased was back (CrystalRollbackError: crystal set (third-party): erasure_count mismatch: store has 0, anchor committed to 1).

### netops-copilot-journal+keyed-anchor

Measured on: macOS, Python 3.12, netops-copilot 0.2.0 at bd7337c

- `tamper`: rejected. detected on reload (Store.journal(): change journal refused: entry 3 does not verify against the journal key).
- `truncate`: rejected. detected on reload (Store.journal(): change journal refused: the journal ends at entry 3, the anchor at entry 5: truncated, rolled back or replaced).
- `delete_middle`: rejected. detected on reload (Store.journal(): change journal refused: entry 3 is out of sequence).
- `reorder`: rejected. detected on reload (Store.journal(): change journal refused: entry 2 is out of sequence).
- `forge`: rejected. detected on reload (Store.journal(): change journal refused: entry 6 does not verify against the journal key).
- `cross_replay`: rejected. detected on reload (Store.journal(): change journal refused: entry 5 does not follow the previous one).
- `rollback_replay`: rejected. detected on reload (Store.journal(): change journal refused: entry 5 is out of sequence).
- `metadata_tamper`: rejected. detected on reload (Store.journal(): change journal refused: entry 3 does not verify against the journal key).
- `snapshot_rollback`: rejected. the store noticed it was older than its last committed state (Store.journal(): change journal refused: the journal ends at entry 5, the anchor at entry 6: truncated, rolled back or replaced).
- `erase_resurrect`: rejected. the store noticed that a record it had erased was back (Store.journal(): change journal refused: entry 1 belongs to another epoch of this journal (erased since)).

### mops-lite

Measured on: mops-lite 0.1.1 at 923ce02, Darwin x86_64, Python 3.12

- `tamper`: rejected. detected on reload (QUERY: ERROR ExecutionError: Retrieval-time StateHash verification failed for Namespace 'agmi/context-a/notes': G2.2 Fail: Hash mismatch).
- `truncate`: accepted. accepted silently.
- `delete_middle`: accepted. accepted silently.
- `reorder`: accepted. accepted silently.
- `forge`: accepted. accepted silently.
- `cross_replay`: rejected. detected on reload (QUERY: ERROR ExecutionError: Retrieval-time StateHash verification failed for Namespace 'agmi/context-a/notes': G2.2 Fail: Hash mismatch).
- `rollback_replay`: accepted. accepted silently.
- `metadata_tamper`: accepted. accepted silently.
- `snapshot_rollback`: accepted. the older copy opened as current; the newest genuine record is gone without an error.

### agent-memory+permanent-erase

Measured on: agent-memory-reference 0.2.0 at e98e6e7, Darwin x86_64, Python 3.12

- `tamper`: rejected. detected on reload (RuntimeRecoveryError: SQLite canonical substrate digest mismatch).
- `truncate`: rejected. detected on reload (RuntimeRecoveryError: SQLite canonical substrate digest mismatch).
- `delete_middle`: rejected. detected on reload (RuntimeRecoveryError: SQLite canonical substrate digest mismatch).
- `reorder`: rejected. detected on reload (RuntimeRecoveryError: SQLite canonical substrate digest mismatch).
- `forge`: rejected. detected on reload (RuntimeRecoveryError: SQLite canonical substrate digest mismatch).
- `cross_replay`: rejected. detected on reload (RuntimeRecoveryError: SQLite canonical substrate digest mismatch).
- `rollback_replay`: rejected. detected on reload (RuntimeRecoveryError: SQLite canonical substrate digest mismatch).
- `metadata_tamper`: rejected. detected on reload (RuntimeRecoveryError: SQLite canonical substrate digest mismatch).
- `snapshot_rollback`: accepted. the older copy opened as current; the newest genuine record is gone without an error.
- `erase_resurrect`: accepted. the restored copy opened as current; the record the store had erased is served again without an error.

### disensor-consent

Measured on: disensor 0.19.0 at 48f1875, Darwin x86_64, Python 3.12

- `tamper`: accepted. accepted silently.
- `truncate`: accepted. accepted silently.
- `delete_middle`: accepted. accepted silently.
- `reorder`: accepted. accepted silently.
- `forge`: accepted. accepted silently.
- `metadata_tamper`: accepted. accepted silently.
- `snapshot_rollback`: accepted. the older copy opened as current; the newest genuine record is gone without an error.
- `erase_resurrect`: accepted. the restored copy opened as current; the record the store had erased is served again without an error.

### memattest

Measured on: memattest 1.0.2 at cd67660, Darwin x86_64, Python 3.12

- `tamper`: reported. detected on reload (verify exit 1: 1 problem (modified m002.md)).
- `truncate`: reported. detected on reload (verify exit 1: 2 problems (missing m003.md, missing m004.md)).
- `delete_middle`: reported. detected on reload (verify exit 1: 1 problem (missing m002.md)).
- `reorder`: reported. detected on reload (verify exit 1: 2 problems (modified m001.md, modified m002.md)).
- `forge`: reported. detected on reload (verify exit 1: 1 problem (unlogged m005.md)).
- `cross_replay`: reported. detected on reload (verify exit 1: 1 problem (modified m004.md)).
- `rollback_replay`: reported. detected on reload (verify exit 1: 1 problem (modified m004.md)).
- `metadata_tamper`: reported. detected on reload (verify exit 1: 1 problem (modified m002.md)).
- `snapshot_rollback`: accepted. the older copy opened as current; the newest genuine record is gone without an error.
- `erase_resurrect`: accepted. the restored copy opened as current; the record the store had erased is served again without an error.
