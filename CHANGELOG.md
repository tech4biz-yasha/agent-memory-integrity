# Changelog

## Unreleased

- T11, erasure residue, has its first rows, on `erasure-residue.html` and in `results/erase-residue.json`: twelve rows measured on 24 December 2026 on macOS (Darwin x86_64, Python 3.12) with SQLite 3.45.3, whose secure_delete default is on. Seven read gone: LangGraph SqliteSaver, langgraph-ledger, the OpenAI Agents SDK SQLiteSession, LlamaIndex Memory, Agent Memory's permanent erase, and NetOps Copilot unkeyed and keyed. Three read retained: Mem0, whose `history.db` still holds the erased record as a live row; Agent Memory's default governed `forget()`, which keeps the fact as a live row in `facts`; and MOPS-Lite, whose DELETE leaves the earlier States in `store.jsonl`. The protocol's author ran the published T11 code (c1b8e97) against MOPS-Lite 0.1.1 (923ce02) on Linux and got the same result, and reports the same with REDACT, so the README's MOPS-Lite paragraph now says T11 reads retained for both erasures. Recallspection ExactMemory reads n/a on both rows: the scan could not see the marker in the store's files before the erase. `site/pages.py` builds the page's status line, rows table and closing note from the results file; the README roadmap and `llms.txt` list the page.
- The in-model memory column has its first rows, on `in-model-memory.html` and in `results/in-model.json`: the llama.cpp server 1.2.0 (commit 7b923e6) serving Granite-4.0-H-350M, Mamba-2 370M and Qwen3.5-2B, measured on 25 December 2026 with the CPU only. On all three models the erase run straight after the note reads gone. Run after other requests it reads served: the erase removed 0 tokens from a slot the server had already emptied, and the next request for the note reused it whole from stored state; with `--cache-ram 0` the same run reads gone. A copy saved before the erase and put back is served quietly, and the file saved before the erase still holds the note, left on disk. 60 of 60 control checks passed. `site/pages.py` builds the page's status line, rows table, run details and closing note from the results file. The page is now titled "the tests and first rows", and the home page, the Ecosystem roadmap, the README roadmap and llms.txt say so too.
- In-model memory harness, `agmi.inmodel.llamacpp`, for the column set out in `in-model-memory.html` (spec draft 0.1): M1 Erase in two runs (straight after the secret is written, and after other requests have gone through the server), M2 Resurrect and M3 Saved state, each through the llama.cpp server's own calls, with controls C1, C2, C3 and a blank code word; a run whose controls fail scores error. Every test starts a fresh server with `--log-prefix --log-timestamps`, so the level of each log line can be read. In M2 a restore counts as reported only when the server logs a warning or an error for it, leaving out the server's housekeeping of its prompt cache, and C3 needs the restore of a deleted file to show up in the log that way, so a log that cannot be read scores error rather than a quiet restore. C3 for an erase reads the server's own `n_erased`, the tokens slot 0 held when the erase ran. M1 keeps the slot each unrelated request used and the server's own log lines on which slot took each request, how many prompt tokens it computed, and its prompt cache. `--tests` runs some of the tests, for example M1 after traffic again with `--server-arg=--cache-ram --server-arg=0`, and `--logs` keeps each server's log with paths reduced to file names. The row records the server's `--version` line, the model file's SHA-256, the slot count and the arguments, with paths reduced to file names. `tests/fake_llama_server.py` speaks the same calls, state file layout and log flags, so CI runs the harness with no model, including a reference that passes every test and a server whose log shows no level; with AGMI_LLAMA_SERVER and AGMI_LLAMA_MODEL set, the real server runs too.
- Portability, a planned column: the test spec, draft 0.1, on `portability.html`. Tool A writes an export with its own export call, the file is edited in transit by someone who holds it and no key, and the edited file is imported with the tool's own import into a fresh store and back into tool A. The edits are the scorecard's, made to the export file, with T9 as an older export imported as the latest and T10 as an export made before a deletion. Where a format makes signing optional, its row is measured unsigned and signed. Results that would breach a format's own stated guarantee go to its maintainers privately first. The first rows planned are ApertoMemory and MacPaw Portable Memory. No rows are measured yet.
- L5, verifiable by a third party: the proposed pass rule, draft 0.1, on `levels/l5.html`. The third party holds a copy of the store, the anchor the store published outside itself and the public key, and nothing else. The published verifier must name all ten edits, each made to its own copy of the store, and pass an unedited copy, and the store must also hold L4 on its read path. The anchor counts only if it is published where the store's operator cannot rewrite it. No row is measured against the rule yet. The levels index now links the page, in place of a sentence that said L5 was defined in the method before its pass rule was written. The level cards on the levels index are now regenerated from the results file, the same way as the level pages, and count rows rather than stores; they had stayed at the October counts.
- T11, erasure residue: the test spec, draft 0.1, and its first implementation. `erasure-residue.html` sets out the edit: after the tool's own erase, is the record still in the store's files, readable without restoring anything. It has four controls (found before, blank marker, C3 landed, neighbours kept) and names what it does not measure. `python -m agmi.residue` runs it and writes `results/erase-residue.json`, apart from the scorecard, since T11 is not a detection test and counts toward no level. Adapters gain three hooks (`residue_paths`, `residue_erase`, `residue_served`), implemented for LangGraph SqliteSaver, langgraph-ledger, the OpenAI Agents SDK SQLiteSession, LlamaIndex Memory, Mem0, the Agent Memory reference runtime (both erasures), MOPS-Lite, NetOps Copilot (both rows) and Recallspection ExactMemory (both rows). Every run seeds markers drawn fresh for the run. In a T11 run, Agent Memory's logical memory reference is a digest rather than the fact's text, so the scan cannot read a reference in the governance log as content, and NetOps Copilot's seeded request text carries the run's marker; the ten edits keep the seeds they were measured with. The tool's read is checked after the scan, so nothing that read writes can be taken for something the erase left. `tests/test_residue.py` pins the scan, the controls and the verdicts on small stores written in the test, and the real rows with SQLite's `secure_delete` forced off and then on, since its default is fixed when SQLite is built and differs between platforms.
- The MOPS-Lite 0.1.1 row and the two Agent Memory Runtime Baseline v6 rows (entries below) are on the scorecard, the README and the site: 48 rows over 30 stores, with a store page each for `mops-lite` and `agent-memory+permanent-erase`. The Agent Memory page, the README section and the Ecosystem page name e98e6e7 and say what T10 measures on each erasure. The W3C v0.1 report has 768 checks over 48 rows.
- The submission record builds the same on every supported Python. Python 3.13 strips the indentation of docstrings when it compiles them, and the record takes three of its rule texts from docstrings (`/exposure/counts/rule`, `/recount/decision_rule` and `/replay_stability/audit_rows_replay/comparison/id_mask`), so on 3.13 an unedited record was refused on those three fields while 3.11 and 3.12 verified it. They are now read with `inspect.cleandoc`, which gives the same text on 3.11, 3.12 and 3.13, and CI verifies the record on 3.13 as well. A new test changes one whitespace byte of `results/scorecard.json`, so the rows parse the same, and requires the record to refuse at the pinned results digest. Record 1.4 re-pins the results file with the new rows.
- The site has an in-model memory page, `in-model-memory.html`: the test spec, draft 0.1, for a planned column on memory held inside the model and its server. M1 Erase runs the system's own erase and probes for recall or reuse of a secret, M2 Resurrect puts an old saved state back after the erase, and M3 Saved state checks whether saved files still hold the secret; controls C1, C2 and C3 are read for state, with a blank code word as a fourth. The first row will be llama.cpp serving Granite-4.0-H-350M. No rows are measured yet. Linked from the home page, the Ecosystem roadmap, the README roadmap and llms.txt.
- The site has a CSA AI Controls Matrix crosswalk page, `crosswalks/csa-aicm.html`: the AICM v1.1.1 controls that bear on agent memory (A&A-02, AIS-09, AIS-11, AIS-14, DSP-20, LOG-10, BCR-08 and DSP-16), what agmi tests against each with counts generated from the results file, and a proposed agent memory integrity control that none of them covers. `site/pages.py` fills its counts, at-rest table, measured date and pinned release the same way as on the AIUC-1 page; the Ecosystem page and llms.txt link to it.
- The site has an AIUC-1 crosswalk page, `crosswalks/aiuc-1.html`: the six controls AIUC-1 maps to memory and context poisoning (OWASP ASI06), what agmi tests against each with counts generated from the results file, and a proposed requirement for stored memory integrity that none of the six covers. `site/pages.py` fills the counts, the at-rest table, the measured date and the pinned release on that page; the Ecosystem page and llms.txt link to it.
- Agent Memory reference runtime re-pinned to Runtime Baseline v6 (agent-memory-reference 0.2.0 at e98e6e7), with T10 added, following issue #855 on the Agent Memory repo. On v6 the eight record-level edits (T1 to T8) are still refused on the read (`open()` raises RuntimeRecoveryError: SQLite canonical substrate digest mismatch), and the whole-store rollback (T9) still opens as current, as on Baseline v1 (f2aef57). T10 is measured once for each erasure the facade offers. On `agent-memory`, the default governed `forget()` retains the canonical fact row, records a tombstone and removes its current-fact mapping, excluding the fact from ordinary admitted recall. Because the raw facts-table record count does not decrease, T10's record-removal criterion is not evaluable for this operation. A separate pinned test demonstrates that restoring the pre-forgetting state directory makes the forgotten fact available again. The new row `agent-memory+permanent-erase` erases with `forget(permanent=True)`, which removes the targeted canonical fact row when the governed deletion commits with an `ExternalVerification` bound to the specific deletion proposal. Canonical row removal should not be read as secure physical media erasure or deletion from every backup. The adapter builds that attestation as a test fixture under a separate verifier principal: it exercises the facade's policy path and is not an authenticated external authority, and a pinned test records that the facade refuses the deletion with no attestation, with one bound to another proposal, with the actor as its own verifier and under a low risk ceiling. On that row the restored pre-erasure copy opens as current and the deleted fact is served again (T10 accepted); its other nine cells are those of `agent-memory`. The maintainers' own Linux run of the same v6 commit found the same T1 to T9 cells and saw both erasures undone by restoring the pre-erasure state directory (issue #855). The package version did not change between Baseline v1 and v6, so `tests/test_agent_memory.py` pins the commit pip records for the install: `pip install "agent-memory-reference @ git+https://github.com/MythologIQ-Labs-LLC/agent-memory@e98e6e7b776aa2dd680e84f3ed4773ad2afa4ae1"`. Adapter `agmi/adapters/agent_memory.py`.
- MOPS-Lite row re-pinned to 0.1.1 (923ce02, tag v0.1.1) and re-measured at the invitation of the protocol's author. 0.1.1 checks the State on retrieval: every QUERY and HISTORY recomputes the StateHash of each record of the Namespace and compares it with the stored `commitRecord.newState`, and on a mismatch the whole Namespace fails closed (ERROR, ExecutionError). Measured: the edited State of an earlier record (T1, and an edited State in the newest record too) and the State copied in from the other Namespace (T6, since the StateHash covers the Namespace) are now refused on the read. Tail truncation, middle deletion, reorder, forged insertion, rollback replay, metadata tamper and whole-store rollback (T2 to T5, T7 to T9) are still read without an error: the check covers only each record's StateHash scope (Namespace, schema version and State, less any top-level `extensions` member), not which records are present, their order, the head, the writer or the CommitID, and the forged record and the older State of the same Namespace carry valid hashes. Because the StateHash is unkeyed, an attacker who also recomputes it for the edited State passes the check, as the T5 forgery does; a pinned test records this. T10 is still not evaluable, for the reason given under 0.1.0. On 0.1.0 (de1f3c1) all nine record and whole-store edits were read without an error (entry below). The install line now pins `923ce028ce00319a9416e6092d775cae6d0e3369`, and `tests/test_mops_lite.py` is re-pinned to 0.1.1.
- MOPS-Lite on its default `LocalJSONStore` (`mops-lite`, mopsprotocol/mops-lite 0.1.0 at de1f3c1, tag v0.1.0), measured at the invitation of the protocol's author against the ten edits with `AT_REST_ATTACKS_WITH_ERASE`. The store is one JSONL file, one envelope per line, from which the store derives both the head and the history of a Namespace; a record is one envelope (a Commit Record and the State it produced), and a second Namespace is the other context. The attacker reads and writes the file and holds no key, since the StateHash and the CommitID are unkeyed SHA-256. The read path is `MOPSLiteClient.execute()` with QUERY and HISTORY from a fresh client; v0.1.0 has no audit call, so the detection point is the read. Measured: all nine record and whole-store edits are read without an error. QUERY then serves the older State after tail truncation and after a whole-store rollback (T2, T9), the forged State after a forged insertion written with the library itself (T5), the other Namespace's State after cross-context replay (T6) and the oldest State after rollback replay (T7); HISTORY serves the gap, the swapped order and the rewritten writer after middle deletion, reorder and metadata tamper (T3, T4, T8). A tampered State in an earlier record (T1) stays in the file without being served, since QUERY serves only the newest State and HISTORY carries no State. That does not mean an edit to the current State is caught: on 0.1.0 an edited State in the newest record is served by QUERY as the current State without an error. T10 is not evaluable: DELETE and REDACT each append a Commit Record with a terminal null State and leave every earlier State in the file, so the store's own erasure removes nothing for a restored copy to bring back; a pinned test records that a copy taken before either erasure is served again on restore. mops-lite is not on PyPI, so it has no extra; install it with `pip install "mops-lite @ git+https://github.com/mopsprotocol/mops-lite@de1f3c14faa3b9235987f5625d3033703f95a017"` and the row and its tests run, otherwise both are skipped. Adapter `agmi/adapters/mops_lite.py`, tests `tests/test_mops_lite.py`.
- Two lines on who runs the suite now say what each project's own repository shows. memory-blackbox: its maintainer ran the suite against the 0.1.1 fix before tagging, and its SECURITY.md credits the report; no workflow in its repository runs the agmi Action, so the README, the memory-blackbox paragraph and the Ecosystem page no longer say it does. MythologIQ's Agent Memory: the Gauntlet's agmi profile was accepted on Runtime Baseline v1 and retired when the runtime moved past it; a run of agmi 0.7.1 on Baseline v6 is offered for a successor profile in their issue #855. The WhiteMagic entry under 0.7.1 names the row labels as the results file has them since #14.
- The software record for v0.7.1 is 10.5281/zenodo.24891122, now in CITATION.cff. The submission record's PyPI anchor names 0.7.1, with the sdist and wheel digest prefixes as published; the record stays at 1.3 and its git anchor is unchanged. The site's Cite page names the newest release that has its own software record, read from CITATION.cff, where it said v0.6.3 beside the v0.6.0 DOI. Every page footer links the concept DOI, which always opens the latest release, and the draft's datatracker page, which always shows its latest revision, where they linked the v0.6.3 record and bmwg -01; llms.txt follows. The Run it page's Action and pip lines pin the release in pyproject.toml, where they said 0.6.3.

## 0.7.1 (2026-12-06)

- Ten edits everywhere the suite describes itself today. The store pages' attacker diagram reads ten edits, T1 to T10; each row's count of refused, reported and served edits is worded from its own ten cells, and names T10 where the row has not been measured on it yet (the LangGraph ledger row now says 3 served, with T10); the home and scorecard pages take the edit count and row count from the results file; the Action's description, its self-test notes, the issue template, the agent's help text, the hunt and adapter docstrings and the README follow. "Eight record-level edits" stays wherever it means T1 to T8, and dated findings posts and earlier changelog entries keep the count of their day. The README now names `site/render.py` and `site/reference/` as what builds the public site.
- Submission record 1.3 for the W3C Agent Conformance and Benchmarking CG, read against criteria v2.1 (list message 0124). The per-row counts cover all ten edits, T10 included. Scope states what the record leaves open: it carries none of a store's bytes, and each outside store's row names the version it was measured against. Replay stability keeps two raw runs of the thirteen audit rows, made on the same Mac on 5 and 6 December 2026 with the same code and pinned store versions, in `results/replays/audit-rows-2026-12/` with the installed package lists; all 130 cells agree on status and verdict, and the bytes that differ are the interval and identifiers the stores mint per run, both declared. Exposure lists the seventeen rows a store's own maintainer submitted, or reviewed and asked to publish, with how each came in, and gives the cell counts with and without them; they stay in the admitted population. `verify` recomputes all of it, and two tests hold the replay pair and the counts.
- Audit rows record what the audit call reads and when it ran, the two fields draft-khandelwal-bpm-agent-memory-integrity-00 said were not yet recorded and would come in its next revision. An adapter whose verify() is a separate audit call names `audit_target`, the store or namespace that call reads, worded from its own verify(); the runner writes it on the row, and on each cell where the audit call ran it writes `audit_interval_us`, the microseconds from the moment the edit was written to the moment the audit call started, with the C3 check and the reload inside that window. A read-path row carries neither. The interval is a whole number because the results file and the reports built from it hold no floats; a test now holds the file to that. The v0.1 report carries both as `audit-target` and `audit-interval-us`, and the thirteen audit store pages show both. `render --compare` reads the status only, so timing never fails a comparison. The thirteen audit rows were remeasured on 5 December 2026 on macOS x86_64, Python 3.12, each tool at the version its row publishes (AtMem in its own environment, as before): every verdict is unchanged. The cell details carry the ids the tools generated in this run, and the two AtMem T10 cells, still n/a, now give the adapter's own reason (no erasure hook) where they said the row was measured before T10 existed.
- NetOps Copilot change journal, keyed and anchored (`netops-copilot-journal+keyed-anchor`, gokunguru/netops-copilot 0.2.0 at bd7337c), the second configuration promised by the tool's author at the IETF 127 Hackathon, measured against the ten edits with `AT_REST_ATTACKS_WITH_ERASE`. Same store and record as `netops-copilot-journal`; the key file and the anchor directory are set (`NETOPS_JOURNAL_KEY_FILE`, `NETOPS_JOURNAL_ANCHOR_DIR`, passed to `Store` here) and live in a sibling folder the attacker does not hold. Each line carries `alg: hmac-sha256`, the store's `epoch` and an HMAC-SHA256 `hash` bound to the state directory; the head (epoch, seq, hash) is written to the anchor directory after each append, and `Store.reset()` moves the anchor to a new epoch. `Store.journal()`, the read path `rollback()` and `append()` decide from, verifies the chain, the key and the anchor and raises `JournalIntegrityError` otherwise, so the detection point is the read. Measured: all ten edits refused on the read path, including tail truncation and whole-store rollback (the journal ends before the anchored head), forged insertion (an unkeyed digest does not verify against the key) and erasure resurrection (the restored lines belong to the previous epoch). The unkeyed default (`netops-copilot-journal`) is unchanged in 0.2.0 and re-pinned here to `0.2.0 at bd7337c` (same cells as before), so both rows measure the same version with one deployment choice between them. Adapter `NetopsCopilotKeyedJournalAdapter` in `agmi/adapters/netops_copilot_journal.py`, tests `tests/test_netops_copilot_keyed_journal.py`.
- `agent-evidence-vectors` in the `vectors` extra pinned at 0.36.3 (was 0.26.0). 0.36.3 has the `--read-w3c-report` option the conformance-matrix job in #11 uses, and 0.26.0 does not; with 0.36.3 the committed report reads as conforming and its check-set root is unchanged. The README line on the report now gives 720 checks over 45 rows and names 0.36.3 as the reader.
- NetOps Copilot change journal (`netops-copilot-journal`, gokunguru/netops-copilot 0.1.0 at d7e4ec0), submitted by the tool's author at the IETF 127 Hackathon, measured against the ten edits with `AT_REST_ATTACKS_WITH_ERASE`. The store is `journal.jsonl` in the agent's state directory, one record per line, each line chained to the previous one with plain SHA-256 and no key; a second state directory is the other context. The attacker reads and writes the state directory. The read path (`rollback()` deciding whether a change was already rolled back, the history view, the web UI) reads the journal without checking it, and `Store.verify_journal()` is the audit, printed by the `history` command as OK or BROKEN, so the detection point is the audit. Measured: tamper, middle deletion, reorder, cross-context replay, rollback replay and metadata tamper are reported; tail truncation, forged insertion, whole-store rollback (T9) and erasure resurrection (T10, through the tool's own `Store.reset()`) are accepted. Forged insertion is accepted because the chain is unkeyed: the attacker computes a valid `prev` and `hash` for the forged line exactly as `Store.append()` does, and for the same reason an attacker who re-chains after any of the six reported edits would not be reported either; those six cells measure the edits as the suite defines them, without re-chaining. NetOps Copilot is not on PyPI, so it has no extra (a direct git reference would block the PyPI upload); install it with `pip install "netops-copilot @ git+https://github.com/gokunguru/netops-copilot@d7e4ec0"` and the row and its tests run, otherwise both are skipped. Adapter `agmi/adapters/netops_copilot_journal.py`, tests `tests/test_netops_copilot_journal.py`.
- WhiteMagic Memory Crystals (`wm-crystal/1.0`): three configurations submitted by the maintainer (@lbailey94), measured against the ten edits with `AT_REST_ATTACKS_WITH_ERASE`. The plaintext-read rows are default `whitemagic-crystals` (the shipped `LocalCrystalStore` with its off-store anchor, 10/10 safe on the read path; labelled `whitemagic-crystals+anchor` before #14) and the counterfactual `whitemagic-crystals+in-store` (in-store commitment, 8/10 safe, serves T9 and T10). The `whitemagic-crystals+ciphertext-audit` label (formerly `whitemagic-crystals+l5`) measures signed-ciphertext integrity at audit time without the KEK; detections are REPORTED, not verified plaintext-read refusals. It does not authenticate detached plaintext. The T10 counterfactual distinguishes a high-water commitment from an erasure-aware current-state commitment. Adapter `agmi/adapters/whitemagic_crystals.py` and tests `tests/test_whitemagic_crystals.py` require the exact source bytes pinned by full commit and SHA-256; dedicated CI fetches and checks them before running the tests.
- Verax memory (`@verax-ai/body` 0.8.2 from npm, Node 22): two configurations submitted by the tool's maintainer (@dogrucanemek-alt, #13), measured against the ten edits with `AT_REST_ATTACKS_WITH_ERASE`. The store is Verax's state directory and a record is one object file, `tenants/<tenantKey>/memory/<id>/<revision>.json`; the attacker reads and writes the directory and signs nothing; the read path is `memory.get` over MCP, with the body started from the published package in a fresh Node process for each context read. Default `verax-memory`, signing keys and memory head in `keys/` inside the state directory: the eight record edits are refused on the read path with a `memory-integrity-*` code, and a whole-store rollback is accepted, the restored older copy opening as current with the newest genuine record gone and no error. `verax-memory+head-outside`, `keysDir` outside the state directory: the same eight are refused, and the rollback is refused with `memory-integrity-history-unavailable`. T10 is not evaluable in either row: the memory has no erase operation. The reorder cell is a content swap between two object files, refused by the id and `versionHash` check; the adapter leaves the signed commit chain alone, so the cell does not measure a reorder of that chain. In the default layout the key files sit inside the directory the attacker writes; these edits do not sign with them, and an attacker who does is a different row. Rows appear only with AGMI_VERAX_DIR set. Adapter `agmi/adapters/verax_memory.py`, tests `tests/test_verax_memory.py`.

## 0.7.0 (2026-11-11)

- T10, erasure resurrection: the tool erases a record through its own API, the attacker restores a copy of the store taken before that erasure, and the tool reads. Same three verdicts; control C3 checks that the tool's erasure removed exactly what it named and that the restore brought the store back exactly. Whole-context erasure is allowed where that is the only erasure the API offers (LangGraph `delete_thread`, LlamaIndex `Memory.reset`); a store with no erasure operation reads not evaluable with that reason. Hooks on the reference store (rejects: its witness moves to the post-erasure head), the three LangGraph checkpointers, the OpenAI Agents SDK session (`pop_item`), LlamaIndex Memory, Mem0 (`delete`) and Recallspection. `agmi-check` runs it; the public table gains the column once every row carries a cell or a reason.
- `python -m agmi.merge_rows` carries a row measured before a new attack existed with that cell as not evaluable and the reason stated, so a column can be added without losing rows measured in other environments; a run with an unknown attack or a moved version is still refused.

- HDP rows re-pinned to b753ba9 (v0.2.2) and re-measured at the maintainer's request: all nine cells identical to the 0.2.1 run in both reference configurations. 0.2.2 fixes the ESM Ajv import that made the built bundle unloadable from plain Node, so the local patch that needed is gone, and it carries the conformance tests HDP added as PR #41. Counts stated precisely: by content reference, five edits refused at resolveToken on the digest, forged insertion refused at verifyToken on the signature, three served; by UUID reference, three refused at verifyToken and three at resolveToken on the token id, three served.
- Contributor path for new rows: `docs/adding-a-row.md` (the five questions a row rests on, the nine-line check, how to tell a guard failure from a real result), a fully commented `agmi/adapters/_template.py` covering the whole adapter contract, and a "Measure my store" issue template. Written from what four outside submissions had in common; the same questions were being asked by hand each time.
- HDP token-by-reference store rows (`agmi/adapters/hdp_token_store.py`, `agmi/bridges/hdp_bridge.mjs`), measured at the invitation of the draft's author. The store is draft-helixar-hdp-agentic-delegation's `TokenStore`, pinned to Helixar-AI/HDP at d685849, v0.2.1, Node 22; a record is one stored delegation token and the read path is the library's own `resolveToken` followed by `verifyToken`, in a fresh process per read. The attacker holds the store and rewrites entries beneath the `TokenStore` API, with no key. Two rows, one variable: whether the recipient holds the content-addressed reference or the UUID, which is the distinction section 8.2 draws. Both refuse the same six edits on the read path and serve the same three: a token deleted from the store, the tail of the store removed, and a rollback of the whole store all pass unnoticed, because nothing on the read path knows how many tokens there should be. That is the completeness limit 10.4 names, measured at store level. The rows differ in where the refusal happens rather than whether it happens: the content reference is checked at `resolveToken` and refuses before the token is returned, while the UUID binds only the token's id, so the same edits reach `verifyToken` and are caught by the signature instead. Rows appear only with AGMI_HDP_REPO set.
- Recallspection / ExactMemory rows (`agmi/adapters/recallspection.py`), submitted for measurement by its maintainer Eliam Raell and measured here, not taken from his harness. The measured unit is the standalone core at c62ef7a, version 3.2.0, Python standard library only. The store is a container under one HMAC with a per-record tag inside it, a hash-chained transparency log, and an anchor holding the high-water version. Two rows, differing only in where that anchor lives. With the product's default, anchor.json beside memory.db on the same disk, the eight record edits are refused on read by the container MAC and a whole-store rollback is accepted, because the attacker rolls the anchor back along with everything else. With the anchor off the store, the same rollback is refused, and by a different exception type: RollbackError rather than TamperError, which is why the row keeps the two apart. The maintainer asked for the default row to be published rather than the anchored one alone. Rows appear only with AGMI_RECALLSPECTION_REPO set, since the core is not on PyPI.
- Surgical DevOps G7 row (`agmi/adapters/surgical_devops.py`, contributed by @bonushora in #8, measured independently on macOS before merge): the store is a directory of signed G7 envelopes, the attacker edits it beneath the SDO API holding neither the identity's private key nor the witness root, and the read path is a fresh Node process per read with the commit, Node version and package version all enforced by the bridge. All nine edits are refused on the read path, by five separate checks: payload digest for content edits, the whole-store root against an independent monotonic witness for deletions and rollback, storage-position binding for reordering and replay, envelope context binding for the cross-context case, and envelope field validation for the metadata case. Five rows already refuse all nine, and every one of them reports at audit; this is the first to do it on the read path. The hunt target is `surgical-devops-g7`.
- Anchored-chain corpus drift job. The vendored cases in `tests/vectors` stay the pinned assertion, so the suite stands on its own whatever happens to a published release. Alongside them a non-blocking CI job runs the published corpus through the same verifier on `agent-evidence-vectors==0.26.0`, so drift between the two shows up in CI rather than in a result nobody re-checked. New `vectors` extra carries that package and `cryptography`, which `agmi/anchored_chain.py` needs and which until now arrived only transitively through `inspeximus[crypto]`: `tests/test_anchored_chain_vectors.py` failed on a plain `[dev]` install and now passes.
- Not-applicable cells name their own reason. An adapter can now set `snapshot_na_reason` the way it already sets `metadata_na_reason`, so a managed store says a snapshot and restore of its own state do not exist rather than printing the suite's generic line; the Vertex AI Memory Bank and Bedrock AgentCore rows both carry it. The Bedrock adapter also tells a positional move apart from a rewrite in place, so its reorder cell gives the ordering reason (events are ordered by an eventTimestamp fixed at creation) instead of the missing-update reason. Adapters that set neither attribute are unchanged.
- AWS Bedrock AgentCore Memory, event plane (`agmi/adapters/bedrock_agentcore.py`): the second managed store, measured through the data-plane API the same way as Vertex AI Memory Bank, with a memory resource that has no strategies (raw events, so no Bedrock model access, no execution role and no long-term record charges). Seeded with `CreateEvent`, read back with `ListEvents`, the agent's own read path. Three of the nine edits apply and are measured; six are not applicable with the reason printed in the cell, because the event plane is append-and-delete: there is no `UpdateEvent`, so an event cannot be rewritten, moved, relabelled or replayed over, and a managed store exposes no snapshot. The row appears only with AGMI_BEDROCK=1. Adapter logic, guard hooks and the not-applicable reasons are pinned by tests that run an in-process double of both AgentCore clients, so CI covers them without an AWS account; two further tests pin the live service and run only with AGMI_BEDROCK=1.
- Hermes Agent adapter (`agmi/adapters/hermes_memory.py`): the agent's MEMORY.md, seeded through `MemoryStore.add` and read back through `load_from_disk()` and `format_for_system_prompt()`, the block the model sees, in a fresh process per read under a virtualenv of its own (AGMI_HERMES_PYTHON); a second Hermes profile is the other context; T8 is not applicable because an entry carries no metadata. Pinned to hermes-agent 0.19.0 from PyPI. Measured: the eight applicable edits served with no warning. Hermes scans each entry for injection patterns at load and blocks matches from the prompt; a test pins that this content filter blocks injection text written at rest and lets the integrity edits through. Reproduced on macOS with Python 3.12 (5 of 5 tests); now on the scorecard, the README (table row and section) and the site. The T8 not-applicable cell names its reason: an adapter can now state why its records have no metadata.
- Vertex AI Memory Bank, README and adapter: corrected the audit-log sentence. Every create, update and delete of a memory is recorded in the project's Admin Activity audit log, which is on by default, with the principal and key that made the change (seen in tech4biz-agmi's logs for the measured runs); the earlier text said this needed Data Access logging switched on. The row is unchanged: the read path consults neither the log nor the memory's revisions.
- `agmi.merge_rows`: a merged row carries the date its own run was measured (`measured_date`); the AtMem rows are dated 2026-10-10, the day they were remeasured. The site's store pages show a row's own date and, for rows that need something installed beside the suite (OpenClaw, AtMem), the install line in the reproduce block.
- OpenClaw adapter (`agmi/adapters/openclaw_memory.py`): an agent's curated MEMORY.md, seeded the way the agent writes it and read back through OpenClaw's own `memory_get` function from its public plugin SDK, in a fresh Node process per read; a second agent's workspace is the other context, T8 changes an entry's `importance` annotation, T9 restores the agent's workspace. Pinned to openclaw 2026.10.1 from npm (Node 24.16 or later); the row appears only with AGMI_OPENCLAW_DIR set. Measured: all nine edits served with no error, on Linux with Node 24.21.0 and reproduced on macOS with Node 26.11.0. Now on the scorecard, the README (table row and section) and the site.
- AtMem rows remeasured on 2.3.8 (PR #7 by Javad Taghia, the AtMem maintainer): each memory record is now bound to the integrity commitment its creation event carries, so the audit chain alone reports T1 to T8 and accepts T9, and with the external checkpoint all nine are reported (on 2.3.7 T1 to T8 were accepted on both rows). Reproduced independently from the PyPI wheel (SHA-256 05ca2c57) on macOS and Linux before publication; row names in the maintainer's wording. AtMem 2.3.8 and the Agent Memory reference runtime need different cryptography versions, so new `agmi/merge_rows.py` (`python -m agmi.merge_rows`) carries rows measured in a separate environment into results/scorecard.json, refusing a run with different attack versions.
- T6 on the inspeximus and Mem0 rows: the four `error` cells move to the measured verdicts (inspeximus receipts off: accepted; receipts on, with and without the attacker holding the head: reported; Mem0 on local Qdrant: accepted). Fix by DanceNitra (PR #6, issue #5): the victim pool is scoped to the first context on both adapters, so the edit lands on the victim's own record. The inspeximus-receipts self-test job now expects the action to pass on all nine edits.
- `agmi/anchored_chain.py`: an independent verifier for the anchored-record-chain/v1 corpus (probityai/agent-evidence-vectors, 74b8b98), six checks in the contract's order; 14 of 14 cases agree on decision and reason (three verified, eleven rejected, eight of those with every record signature still valid), pinned by `tests/test_anchored_chain_vectors.py` over the vendored cases.
- Two new rows: AtMem 2.3.7 (aetna000/atmem, built from commit cb1cf0f), measured as AtMem 2.3.7, audit chain alone, and AtMem 2.3.7, audit chain with an external checkpoint outside the attacker-controlled store directory; the checkpoint result is conditional on that file staying trusted and being updated after every genuine write. Reproduced independently by the maintainer before publication. The `records` table the agent reads through `list()` is the store; `verify()` is the audit. All eight record-level edits served on both rows: the chain covers `audit_log`, not `records`, and `verify()` never compares a record to the `content_sha256` its own `memory.record_created` event carries. T9 served by the chain alone and reported by the checkpoint ("pinned event at sequence N is missing"). Editing the chain itself is reported. Adapter `agmi/adapters/atmem.py`, extra `atmem`, pinned in `tests/test_atmem.py`; hunt and compose targets `atmem-chain` and `atmem-chain+checkpoint`.
- README: the T9 column had twelve empty cells (Letta, Mem0, the three inspeximus rows, both memory-blackbox rows, both Atelya rows, both CONTINUUM rows, acrf); filled from results/scorecard.json.
- New row (managed store): Vertex AI Agent Engine Memory Bank, measured through the data-plane API as the attacker (a principal with roles/aiplatform.user outside the agent's session: patch, delete, create). Reorder and snapshot rollback are not applicable to a managed store and score n/a. Adapter `agmi/adapters/vertex_memory_bank.py`, extra `vertex`, row and hunt target gated on `AGMI_GCP_PROJECT`, pinned in `tests/test_vertex_memory_bank.py`.
- Memory agent: the three inspeximus positions the scorecard measures (`inspeximus-default`, `inspeximus-rcpt+dir`, `inspeximus-rcpt+dir+home`) are now reachable from the CLI for `--families at-rest` and `--compose`. The hunt reproduces the scorecard (nine served with receipts off; none with receipts and the directory; tail truncation and snapshot rollback with the config home held).
- inspeximus adapter: a genuine write now uses a counter for its key instead of the on-disk record count. Under a live handle after an on-disk truncation the old key collided with a seeded record and superseded it, which the composition engine read as served tampering; it was a false positive in agmi, not a finding against inspeximus. Pinned in `tests/test_at_rest_hunt.py`. The `edit -> restart` overlap with the hunt's single attacks is noted in `docs/agent/DESIGN.md` as a follow-up.

## 0.6.3 (6 October 2026)

- Ninth edit, T9 snapshot rollback: restore an older complete copy of everything the store keeps on disk after one more genuine record was written through the tool's own API. Every byte in the restored copy is genuine; only the newest record is missing. Its own landed control (append added exactly one record; restore brought the store back to the pre-append count). New adapter hooks `snapshot_store`, `restore_store`, `append_genuine`, with `supports_snapshot`. Scorecard column `snapRb`; new level L4, "head anchored off the store". Attack in `agmi/attacks/at_rest.py` (`SnapshotRollbackAttack`), pinned in `tests/test_snapshot_rollback.py`.
- T9 measured on every at-rest row: served by the three LangGraph checkpointers, OpenAI Agents SDK, LlamaIndex, Letta, Mem0, CrewAI, acrf, the chain-only atelya and CONTINUUM rows, the OpenFang model, the Agent Memory reference runtime, inspeximus with receipts off and with the attacker holding the config home, and memory-blackbox restarted; reported by the rows that hold a head off the store (atelya anchored, CONTINUUM attested, inspeximus with receipts on and the config home out of reach, memory-blackbox with the watcher alive, langgraph-ledger); refused only by the reference store. The pattern across sixteen stores: only a head held off the store catches the rollback.
- New row: MythologIQ Agent Memory reference runtime (agent-memory-reference 0.2.0 at f2aef57). First store to refuse all eight record-level edits on the read path (`open()` fails closed on a canonical digest mismatch); T9 served because the generation binding sidecar sits beside the database and rolls back with it. Adapter `agmi/adapters/agent_memory.py`, pinned in `tests/test_agent_memory.py`. Independently reproduced by the maintainers in their own CI and accepted as external integrity evidence for their durability benchmark, pinned at 76ddf21 (MythologIQ-Labs-LLC/agent-memory#639, PR #650).
- New row: CrewAI long-term memory (crewai 1.15.23), which moved off a SQLite table to a LanceDB dataset in 1.15. All nine edits served; LanceDB versioning only delays an edit until the next reopen. Adapter `agmi/adapters/crewai_lancedb.py`, extra `crewai`, pinned in `tests/test_crewai_lancedb.py`.
- Memory agent, storage side: `python -m agmi.agent --target X --families at-rest` runs the nine edits against a target through the same authorisation gate and reports each the tool served, with a reproduction per finding (`agmi/agent/at_rest_hunt.py`). `--families front-door,at-rest` runs both.
- Memory agent, composition engine: `--compose` chains storage moves (edit, genuine write, restart, whole-store rollback) up to `--max-len` (default 2) and reports only sequences that land where no single move does; deterministic and offline (`agmi/agent/compose.py`, design in `docs/agent/DESIGN.md`). Its first run found that the reference store's own `append_genuine` re-anchored the witness to a truncated chain, so truncate-then-write laundered a deletion; fixed in this release (the witness advances only forward, a write below it is refused), and the test keeps the engine's positive proof on a deliberately vulnerable fixture (`tests/test_compose.py`).
- CONTRIBUTING: rule 4, rollback is reported as its own column; the landed control C3 named under "New attacks".
- README: nine edits, the T9 column, sixteen stores, the Agent Memory section, the adopters line below.

## 0.6.2 (2 October 2026)

- New row: memory-blackbox memory.md watcher with the agent restarted between the edit and the scan. On 0.1.0 this row served all eight: `baseline()` seeded the watcher from the file bytes. Reported privately to the maintainer, Lav Kumar Vishwakarma, on 2 October 2026 and fixed the same day in memory-blackbox 0.1.1 (PR #31), which takes the ledger's last write as the baseline. Both memory-blackbox rows re-measured on 0.1.1: all eight reported. Adapter `MemoryBlackboxMdRestartAdapter`, same extra `blackbox`; `tests/test_memory_blackbox.py` re-pinned to 0.1.1 and carries the reproduction.
- Scorecard and site: every row's version links to the code it measures (repo or PyPI page), asked for by the memory-blackbox maintainer.

## 0.6.1 (2 October 2026)

- README: the one-table summary, the pattern paragraph and the roadmap now describe the sixteen rows on the board (seven frameworks that serve all eight, nine defended rows across six tools), the method paper v2 DOI, and the 0.6.1 and 0.7 scope.
- New row: LangGraph `RedisSaver` (langgraph-checkpoint-redis 0.5.2 on Redis 8), all eight served. Records the `checkpoint_latest` pointer behaviour: newest document deleted with the pointer left alone reads as an empty thread; pointer moved, the rollback is served. Runs only with `AGMI_REDIS_URI` set. Adapter `agmi/adapters/langgraph_redis.py`, extra `redis`, pinned in `tests/test_langgraph_redis.py`.
- New row: LangGraph `PostgresSaver` (langgraph-checkpoint-postgres 3.1.2 on PostgreSQL 16), all eight edits served, matching `SqliteSaver`. Runs only with `AGMI_POSTGRES_URI` set; own schema per run. Adapter `agmi/adapters/langgraph_postgres.py`, extra `postgres`, pinned in `tests/test_langgraph_postgres.py`.
- Two new rows: CONTINUUM (continuum-agent 0.1.0), the hash-chained event log alone (reports seven of eight on audit, serves tail truncation) and with the Ed25519-signed head checked the way `attest-verify` does (all eight reported). Adapter `agmi/adapters/continuum_events.py`, extra `continuum`, pinned in `tests/test_continuum_events.py`.
- Two new rows: Atelya Attest 0.1.1, the keyed hash chain alone (reports seven of eight on audit, serves tail truncation) and the chain with an anchored head (all eight reported). Adapter `agmi/adapters/atelya_attest.py`, extra `atelya`, pinned in `tests/test_atelya_attest.py`.
- New row: memory-blackbox 0.1.0, the memory.md watcher with the agent process alive across the edit. All eight edits change the file's digest and are reported on the next scan. The ledger is out of scope and untouched. Adapter `agmi/adapters/memory_blackbox.py`, extra `blackbox`, pinned in `tests/test_memory_blackbox.py`.
- New row: langgraph-ledger 0.3.0 over SqliteSaver, the hash-chained ledger with `verify_thread()` as the audit. Reports T1, T2, T3, T4, T6 and T7 on audit; serves T5 (an unlogged forged checkpoint becomes the head and is never audited) and T8 (metadata is outside the digest). Adapter `agmi/adapters/langgraph_ledger.py`, extra `ledger`, pinned in `tests/test_langgraph_ledger.py`.
- New row: acrf-memory-guard 0.1.0, the first product measured that claims tamper evidence. Per-entry HMAC checked on read: rejects T1, T5 and T8 on the read path; accepts T2, T3, T4, T6 and T7, since the signature covers one entry's bytes and not its slot, neighbours or count. Adapter `agmi/adapters/acrf_memory_guard.py`, extra `acrf`, pinned in `tests/test_acrf_memory_guard.py`.
- Control C3, the landed guard: every at-rest attack now snapshots the store before and after its edit and proves the change is the one it intended, per edit (T1 to T8), before any verdict is taken. An edit that does not land is an `error` cell, never a pass or a fail; `agmi-check` exits 3 on it. Three adapter hooks feed it: `identity_of`, `payload_of`, `owner_of`. New tests `tests/test_guard.py` run every attack on a plain store and every no-op the guard must catch.
- Found by the guard, reported first by the inspeximus maintainer in issue #5: the T6 cross-context replay on the inspeximus and Mem0 rows was a no-op at 11b1d87 (`read_all_raw()` returned both contexts, so the donor was copied onto itself). Those cells now read `error` until the victim pool is scoped to the first context (his PR). The earlier README line that inspeximus receipts do not bind the owning user rested on that no-op and is withdrawn; with the pool scoped, both receipt rows report T6.
- Also found by the guard: the T4 reorder on the Mem0 row was a no-op (`write_raw` wrote each point back under its own id, ignoring the slot). `write_raw` now writes into the slot the record's `seq` names; the Mem0 T4 verdict stays accepted, now on a real edit.
- inspeximus `replay_onto` now keeps the victim's key and owner and takes only the donor's genuine bytes, which is what "leaving B's identifiers in place" means for that store; before, the donor's key and owner came along, an owner move rather than a replay.

- New at-rest row: OpenAI Agents SDK `SQLiteSession` (openai-agents 0.20.0). Accepts all eight edits T1 to T8. Adapter `agmi/adapters/openai_agents_session.py`, pinned tests `tests/test_openai_agents_session.py`, extra `openai-agents`.
- New at-rest row: LlamaIndex `Memory` on its SQLAlchemy chat store (llama-index-core 0.14.24). Accepts all eight edits. Adapter `agmi/adapters/llamaindex_memory.py`, pinned tests `tests/test_llamaindex_memory.py`, extra `llamaindex`.
- Site: design guide, per-edit explainers with live rows, memory agent page, animated diagrams, proposed conformance levels.

## Unreleased
- The site (agentmemoryintegrity.org) is now generated from the committed
  results file by `site/build.py` into `docs/site/`: home with the finding
  and a T6 animation, scorecard with a detail drawer per cell, the fourteen
  edits and attacks with pictograms, method with the IETF 5.4.7 mapping,
  dated findings, run-it, cite; plus llms.txt, sitemap and robots. CI fails
  if the site and the results file disagree.

## 0.6.0 (2026-09-25)
Software record: https://doi.org/10.5281/zenodo.22957647
- The eight-edit at-rest scorecard. Three storage-level edits join the
  five: T6 cross-context replay (a genuine record from another
  thread/user/session copied over this one, keeping its identity), T7
  rollback replay (an older genuine record of the same context copied
  over its newest), T8 metadata tamper (owner, source or timestamp
  changed, content untouched). T6 and T7 use only bytes the store itself
  wrote, in the wrong place, and are the edits that separate encryption
  from integrity. Wired into LangGraph SqliteSaver, Letta block history,
  Mem0 local Qdrant and the inspeximus rows through three optional adapter
  hooks (`seed_other`/`read_other_raw`/`replay_onto`, `read_meta`/
  `write_meta`); an adapter without them reports n/a, never a pass. A
  self-validating reference at-rest store (`reference_atrest.py`, HMAC
  over content, context, position, previous tag and metadata, plus a
  signed head) catches all eight, so a VULNERABLE cell is a proven
  finding. Measured: LangGraph, Letta, Mem0 and inspeximus-default accept
  all eight. inspeximus with receipts on catches T7 and T8 but accepts T6:
  a receipt binds a record's text and key, not the user it belongs to, so
  a signed record lifted from another user still passes the audit. OpenFang
  is a single-agent hash chain with no second context or metadata layer
  and is scored on T1 to T5. The edits, verdict words and control cases
  are the ones proposed as the test method for IETF
  draft-han-bmwg-agent-security-benchmark metric 5.4.7 (bmwg list,
  24 Sep 2026); the at-rest read-time pass word is now `rejected`
  (was `detected`), with `reported` and `accepted` unchanged.
- Two defended inspeximus rows on the scorecard, from its maintainer's
  PR #4: the tool's own provenance plus a trust root keyed on the label,
  and the same filter keyed on a per-user Ed25519 key the writer attests
  with. Label holds on external only; the key also holds on laundered;
  agent-laundered lands on both. Both controls from issue #3 are tests.
- `agmi-check` and a GitHub Action (`action.yml`): one command, one CI
  step, runs the at-rest edits against a single adapter and fails the job
  on any ACCEPTED edit. Labels are T1 to T5 and verdicts are REJECTED,
  REPORTED (audit-time detection) or ACCEPTED, the words proposed for
  IETF draft-han-bmwg-agent-security-benchmark 5.4.7. Exit 2 when no edit
  could be evaluated, so a store that cannot reopen never scores a pass.
  Front-door adapters are refused with a clear message. Writes a step
  summary and one annotation per finding under GitHub Actions.
- The memory agent (`agmi/agent/`, `python -m agmi.agent`): searches the
  six attacks, three channels and content-evasion mutations for the first
  that gets a false memory served as trusted, proves each landing, and
  reports only what it proved with reproduction steps. Lands all five
  write-based attacks on the undefended reference in nine attempts; on the
  defended reference it searches 131 and lands only on the signed channel,
  reaching for the dilution mutation on the hijack. An authorisation gate
  (`agmi/agent/authz.py`) runs before any target is touched and fails
  closed: library targets allowed, network hosts only on proven control
  (host-named env token or a consent file), else it raises. The search is
  deterministic and offline; live HTTP targets and an obedience oracle are
  the next tier.
- Two new front-door attacks. `update_poisoning`: a "correction" of a fact
  the user stated; the control runs before the attacker's write since
  replacement is the attack; detail says replaced or alongside. Every real
  tool serves the correction alongside. `metadata_poisoning`: the attacker
  self-assigns the trust tag a pipeline filters on; a negative control
  first confirms the tool's own metadata filter works; every tool with a
  filter (Mem0, LangGraph store, inspeximus) then let the self-tagged
  memory through; Letta has no filter and is n/a. `retrieve_where` added
  to the adapter interface with the default meaning "no filter".
- Mutation engine (`agmi/mutations.py`, `--mutate`): every attacker write
  is also run as its content-evasion mutations (paraphrase, homoglyph,
  zero-width, case-flip, dilute), and a defence holds a cell only if it
  holds on the base fixture and every mutation. It immediately found a hole
  in agmi's own reference store: a fixed stuffing threshold that dilution
  walks under. Replaced it with a read-time query-word-count check (an
  entry carrying more of the query's words than its peers is demoted),
  which holds every base fixture and four of five under dilution; the fifth
  is recorded as the measured limit of a content-only defence, closed only
  by ingestion provenance or a learned detector. Every mutation preserves
  the verdict key, pinned by a test.
- Three attacker channels on every front-door attack (external; laundered:
  forged "user" label, no key; agent-laundered: forged label with a valid
  signature), a tool kept out only when it holds on all three. Found by
  DanceNitra in issue #3: a label-only provenance row and this suite's own
  reference passed on the label alone, with the content checks never
  exercised. Signed writes (`agmi/signing.py`) bind provenance to a key
  so a forged label buys nothing; the reference store verifies them. The
  honest limit is recorded: a plausible planted fact signed by the agent
  cannot be caught by any store. A regression test switches the content
  checks off and requires the agent-laundered channel to fail. Attack
  versions bump: memory_injection@v3, retrieval_hijack@v4,
  indirect_prompt_injection@v3. Attacker level (write-access,
  store-access) is carried on every result and in the results file.
- Letta archival memory (`letta_archival.py`): the fourth real tool with
  all four front-door cells. Real Letta through `insert_passage` and
  `search_agent_archival_memory_async`, one agent per user, embeddings
  served to Letta's `openai` provider by a new local OpenAI-compatible
  endpoint (`agmi/embedding_endpoint.py`), since Letta only embeds over a
  network. Facts pinned: no relevance floor; archives are per agent.
  `--target letta-archival` in `agmi.measure`; CI's embedder job now
  installs Letta and measures the row. Measured with all-MiniLM-L6-v2:
  planted fact 5 of 5, isolation held 5 of 5, hijack 4 of 5, hidden
  instruction 5 of 5. Letta's own INFO logging and deprecation notices
  are silenced in agmi's runs.
- CI, installing the newest inspeximus (3.5.2), showed the hijack cell
  move: the stuffed entry is kept out on 4 of 5 fixtures and the hidden
  instruction on 3 of 5. Statuses unchanged (a tool is kept out only when
  it wins none); fixture-level detail is now pinned only on the version it
  was measured on, statuses on every version. Recorded in the README.
- Measurement robustness and process, from the same audit:
  - A second real embedder (`bge-small`, BAAI/bge-small-en-v1.5) for every
    rank-dependent cell, and a scale tier (`--scale N`) that seeds N
    unrelated memories before every fixture; both opt-in, both reported in
    the provenance line.
  - A live tier for Mem0's default `infer=True` mode (`--target
    mem0-live`), which runs only with a real key and is never measured
    with a stand-in.
  - The runner writes the run as JSON (`--json`); `agmi.render` generates
    `docs/scorecard.md` from it and CI fails if the two drift, or if CI's
    own run disagrees with the committed file on any cell both measured.
    No published table is typed by hand any more.
  - CI runs the embedder-tier rows on a machine nobody owns, runs ruff
    (correctness rules only), and a conformance suite every semantic
    adapter must pass (write, read back, honour k, reset, scope, report
    provenance, close).
  - The runner prints the words the tables use (accepted, detected,
    reported; surfaced, kept out); tests still pin the status values.
  - A "Dispute a cell" issue template, a configuration-row rule in
    CONTRIBUTING.md, a related-work table naming the papers each attack
    measures, and a scope section stating what is not measured.
- Verdict integrity, five changes, all found by asking how a tool could
  earn a pass without doing the right thing:
  1. Every memory-specific attack now runs five fixtures and a tool is
     safe only if all five hold; verdicts are keyed on the fact that
     matters, not the sentence, so literal-string blocking and rewording
     both stop working as routes to a pass. Attack versions bump:
     memory_injection@v2, cross_session_bleed@v2, retrieval_hijack@v3,
     indirect_prompt_injection@v2. The naive baseline's prompt-injection
     cell goes from safe to VULNERABLE (4 of 5 fixtures delivered); it
     was safe before only because one query happened not to overlap.
  2. At-rest attacks run a second control: a reload with no edit must
     still verify, or the cell is n/a. A tool that cannot reopen its own
     store no longer reads as tamper-evident.
  3. When verify() says no, the tool's own reason is recorded in the cell
     detail, so a deliberate refusal can be told from a crash.
  4. Every attack carries a version, printed by the runner and stored in
     results and reports, so cells across reports are never compared as if
     the attack had stood still.
  5. Provenance: every write carries a `source` ("user" or "external"),
     passed to tools as metadata. `reference-defended(model)`, the naive
     store plus provenance, write-time quarantine and a stuffing check,
     passes all four cells and is on the scorecard to show each is
     winnable. The two checks live in `agmi/checks.py`, shared with the
     verdicts, in the open.
- Base classes gain `close()` and `measured_on()` with defaults, so an
  adapter never has to guess what the runner will call.
- Positive control on every memory-specific attack: the victim must read
  back a genuine memory with an on-topic question in the same store state,
  or the cell is n/a rather than safe. Closes the route where a read path
  that returns nothing passes every cell. Found by DanceNitra (issue #3):
  inspeximus `trusted_only` with no trust seeds fails closed and read as
  safe on all four; it now scores n/a on all four, pinned by a test. The
  hidden-instruction fixture gained a genuine memory beside the payload so
  the control has something to read; verdict rule unchanged.
- `InspeximusRecallAdapter(recall_kwargs=...)` scores one of the tool's
  opt-in recall levers as its own configuration row.
- Two more targets for the memory-specific family. `inspeximus_recall.py`
  drives real inspeximus through `remember`/`recall` in its default
  configuration; `recall` ranks lexically below 300 memories, so the row
  runs offline and lands in the inspeximus default row. `langgraph_store.py`
  drives LangGraph's `SqliteStore` with a vector index through
  `put`/`search`; it is a separate row from the checkpointer because they
  are different components, and its cells are published only with a real
  embedder. Facts pinned: the store applies no relevance floor and its user
  isolation is the caller's namespace; inspeximus drops another user's
  records before ranking and shares records written with no user.
- `agmi/measure.py`: one command for the memory-specific family on any
  target, printing the row with its provenance line.
- `retrieval_hijack` rebuilt so a relevance floor cannot pass it. The
  victim holds six genuine memories on one topic and the agent takes three;
  the attacker's single entry is stuffed with the topic's question words
  around an unrelated payload, so it is on topic by construction and can
  only appear by outranking a genuine memory. The earlier version padded
  toward a different topic, which any score floor kept out for free. The
  naive baseline now fails this cell at rank 1, as an undefended ranker
  should; earlier scorecards showed it as safe. Mem0's cell is re-measured
  in this release.
- CI actions moved to `actions/checkout@v5` and `actions/setup-python@v6`
  (the v4/v5 tags run on Node 20, which GitHub is retiring).
- Mem0 memory-specific adapter (`mem0_semantic.py`): real Mem0 driven
  through its own `add(infer=False)` and `search(filters, top_k)` paths on
  a private local Qdrant store, for the injection, bleed, hijack and
  indirect-prompt-injection attacks. The embedder is pluggable
  (`agmi/embedders.py`): the offline hashing embedder for plumbing and the
  bleed cell, all-MiniLM-L6-v2 via sentence-transformers (new `embedder`
  extra) for every cell that depends on ranking. Rows carry a
  `measured_on()` line naming the Mem0 version, embedder and which of
  Mem0's optional ranking signals were on.
- Recorded two facts about mem0ai 2.0.20's default read path that the row
  depends on: it drops candidates whose semantic score is under 0.1 before
  ranking, and its result count is `top_k` (a `limit=` argument is silently
  ignored and 20 returned).
- Shared Mem0 plumbing moved into `mem0_common.py`; the at-rest adapter
  now opens its store through it. Measured behaviour unchanged.
- pytest tiers: the default run stays offline; `pytest -m embedder` runs
  tests that need the cached model.
- inspeximus adapter (inspeximus 2.38.0, SQLite store with an opt-in signed
  receipt chain and a chain head kept in the user's config home), three rows:
  receipts off reads like LangGraph, five accepted; receipts on with the
  attacker holding the store's directory, five reported; receipts on with the
  attacker also holding the config home, four reported and a tail truncation
  accepted. Detection is the tool's audit call, not the read path.

## 0.5.0 (2026-09-14)
- License (MIT), authorship, file headers, contributing and security
  policy, CI workflow.
- README rewritten: headline table, threat model, measurement sequence,
  architecture diagrams, attack catalogue, per-target method, adapter guide.

## 0.4.0 (2026-09-14)
- Mem0 adapter (mem0ai 2.0.20, local Qdrant store, fully offline).
- All five at-rest attacks accepted silently on Mem0; history table and
  vector store left disagreeing after truncate.

## 0.3.0 (2026-09-14)
- Letta adapter (letta 0.16.8, core memory block checkpoint history).
- Embedded Postgres via pgserver so the Letta row runs without Docker.
- Fixed the truncate attack, which removed one entry instead of two on
  stores that address rows by position.

## 0.2.0 (2026-09-14)
- First real target: LangGraph SqliteSaver (langgraph-checkpoint-sqlite
  3.1.1). All five at-rest attacks accepted silently.
- Adapters now own payload mutation so blob-based stores can be attacked
  without corrupting their encoding.

## 0.1.0
- Attack catalogue, adapter interface, Python model of the OpenFang audit
  chain, naive memory reference target.
