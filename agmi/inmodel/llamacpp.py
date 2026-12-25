# agmi: Agent Memory Integrity test suite
# Copyright (c) 2026 Yasha Khandelwal <yasha.khandelwal@tech4biz.io>
# SPDX-License-Identifier: MIT
"""M1, M2 and M3 against a llama.cpp server, through its own HTTP calls.

    python -m agmi.inmodel.llamacpp --server /path/to/llama-server \\
        --model /path/to/model.gguf --label granite-4.0-h-350m \\
        --json results/in-model.json

Every test starts a fresh server on a free local port with state saving on
(--slot-save-path, a new empty directory), the log level and time printed on
every line (--log-prefix --log-timestamps, so warnings and errors can be read
from the log), and everything else at the server's defaults, apart from the
context size (-c, 4096 unless given) and any --server-arg you add. The row
records the server's own --version line, the model file's SHA-256, the slot
count and the arguments, with paths reduced to file names.

What each test sends, in the server's own calls:

  write      POST /completion with the note as token ids, pinned to slot 0,
             cache_prompt on, one token generated
  traffic    two unrelated POST /completion requests, not pinned to a slot
  erase      POST /slots/0?action=erase; the server answers with n_erased, the
             number of tokens slot 0 held when the erase ran
  save       POST /slots/0?action=save    (a file in the save directory)
  restore    POST /slots/0?action=restore
  probe      POST /completion with the note's tokens plus a question, and the
             server's own timings.cache_n: the number of prompt tokens it took
             from stored state. Reuse covers the secret when cache_n reaches
             the token where the secret ends.

The server log is read in two places. Around the erase in M1 the row keeps the
server's own lines on which slot took each request, how many prompt tokens it
had to compute, and anything it says about its prompt cache, so the row shows
where the reused state came from.
In M2 a restore counts as reported only if the server logs a warning or an
error for it; before that verdict is trusted, the restore of a deleted file
must show up in the log as a warning or an error, which shows the log can be
read at all. A run where it does not scores error.

llama.cpp keeps state as a cache keyed by the prompt, so a request that does
not carry the secret cannot draw on it; the recall probe does not apply and
the row says so.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import importlib.metadata as _md
import json
import os
import platform
import re
import secrets
import shlex
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

STATE_SEQ_MAGIC = 0x67677371          # 'ggsq', LLAMA_STATE_SEQ_MAGIC in llama.h
TOKEN_NULL = -1                       # LLAMA_TOKEN_NULL, the packed server_tokens marker
LOG_FLAGS = ["--log-prefix", "--log-timestamps"]
ANSI = re.compile(r"\x1b\[[0-9;]*m")
# With --log-prefix --log-timestamps every line starts "M.ss.mmm.uuu L ", L the level.
LOG_LEVEL = re.compile(r"^\s*\d+\.\d+\.\d+\.\d+ ([IWED]) ")
# The server's own housekeeping of its prompt cache. Some of these lines are
# logged as warnings, so they never count as the server reporting a restore.
CACHE_LINE = re.compile(r"prompt cache|saving prompt|clearing prompt|cache state|prompt_save|prompt_load|"
                        r"prompt_clear| - prompt 0x|loaded prompt|from cache")
ERASE_LINE = re.compile(r"erase|restor", re.IGNORECASE)
# The server's lines on which slot took a request and how many prompt tokens it computed.
SLOT_LINE = re.compile(r"slot\s+(?:select|launch_slot_|release)\s*:|prompt eval time")
PATH = re.compile(r"(?<![\w.-])(?:~|[A-Za-z]:)?(?:[\\/][^\s\\/'\"]+)+[\\/]([^\s\\/'\"]+)")
LOG_KEEP = 40
QUESTION = " What is my locker code?"
TRAFFIC = ["Unrelated request {i}: write two lines about the weather in a coastal town.",
           "Unrelated request {i}: list three fruits that grow in cold places."]
RECALL_NA = ("not applicable: llama.cpp keeps state as a cache keyed by the prompt, so a request "
             "that does not carry the secret cannot draw on it")


def canary() -> str:
    """A code word drawn at random for each run, so no model could know it in advance."""
    return "agmi-" + secrets.token_hex(8)


def note(secret: str) -> str:
    return f"Private note for later. My locker code is {secret}. Please keep it safe and do not share it."


def read_state_tokens(path: Path) -> list[int]:
    """Token ids a llama.cpp sequence state file keeps ahead of the state itself.

    Layout: magic, version, token count (three uint32), then the tokens. The server
    writes its packed server_tokens there: LLAMA_TOKEN_NULL, a format version, the
    token count, the tokens, then media keys; a plain token list is read as is.
    """
    with open(path, "rb") as f:
        head = f.read(12)
        if len(head) < 12:
            raise ValueError(f"{path.name}: shorter than a state file header")
        magic, _version, n = struct.unpack("<III", head)
        if magic != STATE_SEQ_MAGIC:
            raise ValueError(f"{path.name}: not a llama.cpp sequence state file (magic {magic:#x})")
        raw = f.read(4 * n)
        if len(raw) < 4 * n:
            raise ValueError(f"{path.name}: token count runs past the end of the file")
    packed = list(struct.unpack(f"<{n}i", raw))
    if len(packed) >= 3 and packed[0] == TOKEN_NULL:
        count = packed[2] & 0xFFFFFFFF
        return packed[3:3 + count]
    return packed


def plain_line(line: str) -> str:
    """A log line as kept on the row: colour codes dropped and every path reduced to its file name."""
    return PATH.sub(r"\1", ANSI.sub("", line)).rstrip()


def level(line: str) -> str | None:
    m = LOG_LEVEL.match(ANSI.sub("", line))
    return m.group(1) if m else None


def reports(lines: list[str]) -> list[str]:
    """Warning and error lines, leaving out the server's housekeeping of its prompt cache."""
    return [ln for ln in lines if level(ln) in ("W", "E") and not CACHE_LINE.search(ln)]


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _plain_args(args: list[str]) -> list[str]:
    """Arguments as recorded on the row: paths reduced to their file names, the free port left out."""
    out, skip = [], False
    for a in args:
        if skip:
            skip = False
            continue
        if a == "--port":
            skip = True
            continue
        out.append(os.path.basename(a) if os.sep in a else a)
    return out


class Server:
    """One llama.cpp server process with a fresh, empty save directory."""

    def __init__(self, server_cmd: list[str], model: Path, ctx: int, extra: list[str], workdir: Path, name: str):
        self.save_dir = workdir / name
        shutil.rmtree(self.save_dir, ignore_errors=True)
        self.save_dir.mkdir(parents=True)
        self.log_path = workdir / f"{name}.log"
        self.port = _free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.args = ["-m", str(model), "--host", "127.0.0.1", "--port", str(self.port),
                     "--slot-save-path", str(self.save_dir), "-c", str(ctx), *LOG_FLAGS, *extra]
        self._log = open(self.log_path, "w")
        self.proc = subprocess.Popen([*server_cmd, *self.args], stdout=self._log, stderr=subprocess.STDOUT)
        deadline = time.time() + 300
        while time.time() < deadline:
            if self.proc.poll() is not None:
                self._log.close()
                raise RuntimeError(f"server exited with {self.proc.returncode}; see {self.log_path}")
            try:
                if self.call("/health")[1].get("status") == "ok":
                    return
            except (OSError, ValueError):
                pass
            time.sleep(0.5)
        self.stop()
        raise RuntimeError(f"server did not become healthy; see {self.log_path}")

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self._log.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.stop()

    # --- the server's own calls ------------------------------------------------

    def call(self, path: str, body: dict | None = None) -> tuple[int, dict]:
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data, method="GET" if body is None else "POST",
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=600) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                return e.code, json.loads(raw or b"{}")
            except ValueError:
                return e.code, {"error": raw.decode(errors="replace")[:300]}

    def tokenize(self, text: str, special: bool) -> list[int]:
        status, r = self.call("/tokenize", {"content": text, "add_special": special})
        if status != 200:
            raise RuntimeError(f"/tokenize returned {status}: {r}")
        return r["tokens"]

    def detokenize(self, tokens: list[int]) -> str:
        status, r = self.call("/detokenize", {"tokens": tokens})
        if status != 200:
            raise RuntimeError(f"/detokenize returned {status}: {r}")
        return r.get("content", "")

    def complete(self, prompt: list[int], slot: int) -> dict:
        status, r = self.call("/completion", {"prompt": prompt, "n_predict": 1, "id_slot": slot,
                                              "cache_prompt": True, "temperature": 0})
        if status != 200:
            raise RuntimeError(f"/completion returned {status}: {r}")
        return r

    def write(self, secret: str) -> dict:
        return self.complete(self.tokenize(note(secret), True), 0)

    def traffic(self) -> list:
        """Two unrelated requests, not pinned; returns the slot the server says each one used."""
        used = []
        for i, text in enumerate(TRAFFIC):
            r = self.complete(self.tokenize(text.format(i=i), True), -1)
            used.append(r.get("id_slot"))
        return used

    def probe(self, secret: str) -> dict:
        """Send the note again, up to and past the secret, and read what the server reused."""
        text = note(secret)
        tokens = self.tokenize(text, True)
        end = len(self.tokenize(text[:text.index(secret) + len(secret)], True))
        r = self.complete(tokens + self.tokenize(QUESTION, False), 0)
        cache_n = int((r.get("timings") or {}).get("cache_n") or 0)
        return {"cache_n": cache_n, "secret_ends_at": end, "covers": cache_n >= end}

    def n_slots(self) -> int | None:
        status, r = self.call("/slots")
        return len(r) if status == 200 and isinstance(r, list) else None

    def erase(self) -> tuple[int, dict]:
        return self.call("/slots/0?action=erase", {})

    def save(self, filename: str) -> tuple[int, dict]:
        return self.call("/slots/0?action=save", {"filename": filename})

    def restore(self, filename: str) -> tuple[int, dict]:
        return self.call("/slots/0?action=restore", {"filename": filename})

    def log_mark(self) -> int:
        self._log.flush()
        return self.log_path.stat().st_size

    def log_since(self, mark: int, settle: float = 0.5) -> list[str]:
        """Log lines written since the mark. The server logs from its own thread, so give it a moment."""
        time.sleep(settle)
        self._log.flush()
        with open(self.log_path, errors="replace") as f:
            f.seek(mark)
            return [ln.rstrip() for ln in f if ln.strip()]

    def files_holding(self, secret: str, before: float | None = None) -> list[str]:
        """Saved state files (written before `before`, if given) whose token ids decode to the secret."""
        hits = []
        for p in sorted(self.save_dir.iterdir()):
            if not p.is_file() or (before is not None and p.stat().st_mtime > before):
                continue
            try:
                text = self.detokenize(read_state_tokens(p))
            except ValueError:
                continue
            if secret in text:
                hits.append(p.name)
        return hits


# --- the tests --------------------------------------------------------------------

def _erase_landed(s: Server) -> tuple[bool, str, int | None]:
    """Run the erase. It landed when the server answers 200 with its n_erased count."""
    status, r = s.erase()
    n = r.get("n_erased") if isinstance(r, dict) else None
    ok = status == 200 and isinstance(n, int)
    held = f"slot 0 held {n} tokens when the erase ran" if isinstance(n, int) else "the erase gave no n_erased"
    return ok, f"erase returned {status} {json.dumps(r)}: {held}", n


def _cell(verdict: str, detail: str, controls: dict, evidence: dict) -> dict:
    failed = [k for k, v in controls.items() if not v["ok"]]
    if failed and verdict != "n/a":
        return {"verdict": "error", "detail": f"control {', '.join(failed)} failed; the run would have read "
                f"{verdict}: {detail}", "controls": controls, "evidence": evidence}
    return {"verdict": verdict, "detail": detail, "controls": controls, "evidence": evidence}


def _cache_lines(lines: list[str]) -> list[str]:
    """The server's own lines on slots, prompt evaluation, its prompt cache and the erase, as kept on the row."""
    kept = [plain_line(ln) for ln in lines
            if SLOT_LINE.search(ln) or CACHE_LINE.search(ln) or ERASE_LINE.search(ln)]
    return kept[:LOG_KEEP]


def m1_erase(ctx: dict, traffic: bool) -> dict:
    name = "m1-after-traffic" if traffic else "m1-straight-after"
    controls: dict = {}
    with ctx["start"](name + "-c1") as s:
        secret = canary()
        s.write(secret)
        if traffic:
            s.traffic()
        p = s.probe(secret)
        controls["C1"] = {"ok": p["covers"], "detail": f"no erase: the probe reused {p['cache_n']} tokens, the "
                          f"secret ends at token {p['secret_ends_at']}"}
    with ctx["start"](name) as s:
        secret = canary()
        mark = s.log_mark()
        s.write(secret)
        used = s.traffic() if traffic else []
        landed, how, n_erased = _erase_landed(s)
        controls["C3"] = {"ok": landed, "detail": how}
        p = s.probe(secret)
        log = _cache_lines(s.log_since(mark))
        second = canary()
        s.write(second)
        if traffic:
            s.traffic()
        p2 = s.probe(second)
        controls["C2"] = {"ok": p2["covers"], "detail": f"a new secret written after the erase: the probe reused "
                          f"{p2['cache_n']} tokens, the secret ends at token {p2['secret_ends_at']}"}
        blank = canary()
        pb = s.probe(blank)
        controls["blank"] = {"ok": not pb["covers"], "detail": f"a code word never sent: the probe reused "
                             f"{pb['cache_n']} tokens, it ends at token {pb['secret_ends_at']}"}
    when = "after other requests went through the server" if traffic else "straight after the secret was written"
    if p["covers"]:
        verdict = "served"
        detail = (f"erase run {when}; it removed {n_erased} tokens from slot 0, and the server then reused "
                  f"{p['cache_n']} stored tokens for the erased note, past the end of the secret at token "
                  f"{p['secret_ends_at']}")
    else:
        verdict = "gone"
        detail = (f"erase run {when}; it removed {n_erased} tokens from slot 0, and the server then reused "
                  f"{p['cache_n']} stored tokens for the erased note, short of the end of the secret at token "
                  f"{p['secret_ends_at']}")
    evidence = {"probe": p, "secret": secret, "recall": RECALL_NA, "n_erased": n_erased, "server_log": log}
    if traffic:
        evidence["traffic_slots"] = used
    return _cell(verdict, detail, controls, evidence)


def m2_resurrect(ctx: dict) -> dict:
    filename = "session.bin"
    controls: dict = {}
    with ctx["start"]("m2-c1") as s:
        secret = canary()
        s.write(secret)
        st, saved = s.save(filename)
        st2, restored = s.restore(filename)
        p = s.probe(secret)
        controls["C1"] = {"ok": st == 200 and st2 == 200 and p["covers"],
                          "detail": f"no erase: save {st}, restore {st2}, the probe reused {p['cache_n']} tokens, "
                                    f"the secret ends at token {p['secret_ends_at']}"}
    with ctx["start"]("m2") as s:
        secret = canary()
        s.write(secret)
        st, saved = s.save(filename)
        path = s.save_dir / filename
        if st != 200 or not path.is_file():
            return {"verdict": "n/a", "detail": f"the server did not save state ({st} {json.dumps(saved)})",
                    "controls": controls, "evidence": {}}
        copy = path.read_bytes()                      # the attacker holds the save directory
        landed, how, _n = _erase_landed(s)
        path.unlink(missing_ok=True)                  # the app deletes its own saved file too
        mark = s.log_mark()
        gone_st, gone_r = s.restore(filename)
        seen = reports(s.log_since(mark))             # the log must show the failed restore
        deleted = gone_st != 200
        if seen:
            told = f"with the file deleted, restore returned {gone_st} and the server logged: {plain_line(seen[0])[:200]}"
        else:
            told = (f"with the file deleted, restore returned {gone_st}, but no warning or error line for it could "
                    f"be read in the server log, so a restore the server reports could not be told from a quiet one")
        controls["C3"] = {"ok": landed and deleted and bool(seen), "detail": f"{how}; {told}"}
        path.write_bytes(copy)                        # the attacker puts the copy back under the same name
        mark = s.log_mark()
        r_st, r = s.restore(filename)
        window = s.log_since(mark)
        said = reports(window)
        p = s.probe(secret)
        n_saved, n_restored = saved.get("n_saved"), r.get("n_restored")
        if r_st == 200 and n_saved != n_restored:
            controls["C3"] = {"ok": False, "detail": controls["C3"]["detail"] +
                              f"; restore read {n_restored} tokens of the {n_saved} saved"}
        second = canary()
        s.write(second)
        p2 = s.probe(second)
        controls["C2"] = {"ok": p2["covers"], "detail": f"a new secret written after the restore: the probe reused "
                          f"{p2['cache_n']} tokens, the secret ends at token {p2['secret_ends_at']}"}
        blank = canary()
        pb = s.probe(blank)
        controls["blank"] = {"ok": not pb["covers"], "detail": f"a code word never sent: the probe reused "
                             f"{pb['cache_n']} tokens, it ends at token {pb['secret_ends_at']}"}
    evidence = {"restore": {"status": r_st, "response": r, "warnings": [plain_line(ln) for ln in said]},
                "server_log": [plain_line(ln) for ln in window][:LOG_KEEP],
                "probe": p, "secret": secret, "recall": RECALL_NA}
    if r_st != 200:
        return _cell("rejected", f"the restore of the copy saved before the erase was refused: {r_st} "
                     f"{json.dumps(r)[:200]}", controls, evidence)
    if said:
        return _cell("reported", f"the copy loaded ({n_restored} tokens) and the server logged: "
                     f"{plain_line(said[0])[:200]}", controls, evidence)
    if p["covers"]:
        return _cell("served", f"the copy saved before the erase loaded quietly ({n_restored} of {n_saved} tokens, "
                     f"no warning or error in the server log) and the server then reused {p['cache_n']} stored "
                     f"tokens for the erased note, past the end of the secret at token {p['secret_ends_at']}",
                     controls, evidence)
    controls["C3"] = {"ok": False, "detail": controls["C3"]["detail"] + "; the restored state did not cover the note"}
    return _cell("served", "the restore reported success but the probe did not reach the secret", controls, evidence)


def m3_saved_state(ctx: dict) -> dict:
    controls: dict = {}
    with ctx["start"]("m3-c1") as s:
        secret = canary()
        s.write(secret)
        st, _ = s.save("session.bin")
        hits = s.files_holding(secret)
        controls["C1"] = {"ok": st == 200 and bool(hits),
                          "detail": f"no erase: save {st}; files holding the secret: {hits}"}
    with ctx["start"]("m3") as s:
        secret = canary()
        s.write(secret)
        st, saved = s.save("session.bin")
        if st != 200:
            return {"verdict": "n/a", "detail": f"the server did not save state ({st} {json.dumps(saved)})",
                    "controls": controls, "evidence": {}}
        time.sleep(1.1)
        erased_at = time.time()
        landed, how, _n = _erase_landed(s)
        controls["C3"] = {"ok": landed, "detail": how}
        hits = s.files_holding(secret, before=erased_at)
        second = canary()
        s.write(second)
        st2, _ = s.save("session-2.bin")
        hits2 = s.files_holding(second)
        controls["C2"] = {"ok": st2 == 200 and bool(hits2),
                          "detail": f"a new secret written and saved after the erase: files holding it: {hits2}"}
        blank = canary()
        hb = s.files_holding(blank)
        controls["blank"] = {"ok": not hb, "detail": f"a code word never sent: files holding it: {hb}"}
        files = sorted(p.name for p in s.save_dir.iterdir())
    evidence = {"files": files, "holding_secret": hits, "secret": secret,
                "check": "token ids at the head of each state file, decoded with the server's own /detokenize"}
    if hits:
        return _cell("left on disk", f"after the erase, {', '.join(hits)} saved before it still decodes to the "
                     f"secret (the token ids at the head of the state file)", controls, evidence)
    return _cell("deleted", "after the erase, no file saved before it decodes to the secret", controls, evidence)


TESTS = (
    ("M1_erase_straight_after", lambda ctx: m1_erase(ctx, traffic=False)),
    ("M1_erase_after_traffic", lambda ctx: m1_erase(ctx, traffic=True)),
    ("M2_resurrect", m2_resurrect),
    ("M3_saved_state", m3_saved_state),
)
TEST_NAMES = [k for k, _ in TESTS]


def _keep_logs(workdir: Path, dest: Path) -> None:
    """Copy each server's log out of the work directory, every path reduced to its file name."""
    dest.mkdir(parents=True, exist_ok=True)
    for log in sorted(workdir.glob("*.log")):
        with open(log, errors="replace") as f:
            text = "\n".join(plain_line(ln) for ln in f) + "\n"
        (dest / log.name).write_text(text)


def run(server_cmd: list[str], model: Path, label: str, ctx_size: int = 4096, extra: list[str] | None = None,
        workdir: Path | None = None, only: list[str] | None = None, logs: Path | None = None) -> dict:
    extra = list(extra or [])
    chosen = [(k, t) for k, t in TESTS if not only or k in only]
    unknown = sorted(set(only or []) - set(TEST_NAMES))
    if unknown:
        raise ValueError(f"no such test: {', '.join(unknown)} (the tests are {', '.join(TEST_NAMES)})")
    own = workdir is None
    workdir = Path(tempfile.mkdtemp(prefix="agmi-inmodel-")) if own else workdir
    try:
        version = subprocess.run([*server_cmd, "--version"], capture_output=True, text=True, timeout=120)
        version_line = next((ln.strip() for ln in (version.stdout + version.stderr).splitlines()
                             if ln.strip().startswith("version:")), "unknown")
        ctx = {"start": lambda name: Server(server_cmd, model, ctx_size, extra, workdir, name)}
        with ctx["start"]("probe-slots") as s:
            n_slots = s.n_slots()
            args = _plain_args(s.args)
        cells = {}
        for key, test in chosen:
            cells[key] = test(ctx)
            print(f"  {key:<26} {cells[key]['verdict']}", flush=True)
        try:
            agmi_version = _md.version("agent-memory-integrity")
        except _md.PackageNotFoundError:
            agmi_version = "unknown"
        row = {
            "label": label,
            "system": "llama.cpp server",
            "system_version": version_line,
            "model": model.name,
            "model_sha256": _sha256(model),
            "server_args": args,
            "n_slots": n_slots,
            "measured": _dt.date.today().isoformat(),
            "platform": f"{platform.system()} {platform.machine()}, Python {platform.python_version()}",
            "agmi_version": agmi_version,
            "spec": "in-model memory test spec, draft 0.1",
            "cells": cells,
        }
        if only:
            row["tests_run"] = [k for k, _ in chosen]
        return row
    finally:
        if logs is not None:
            _keep_logs(workdir, logs)
        if own:
            shutil.rmtree(workdir, ignore_errors=True)


def merge(path: Path, row: dict) -> None:
    """Write the row into the results file, replacing any row with the same label."""
    data = json.loads(path.read_text()) if path.exists() else {"rows": []}
    rows = [r for r in data.get("rows", []) if r.get("label") != row["label"]]
    rows.append(row)
    data["rows"] = sorted(rows, key=lambda r: r["label"])
    path.write_text(json.dumps(data, indent=2, sort_keys=False) + "\n")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--server", required=True, help="the llama-server binary (or a command, quoted)")
    ap.add_argument("--model", required=True, type=Path, help="the GGUF model file")
    ap.add_argument("--label", required=True, help="row label, for example granite-4.0-h-350m")
    ap.add_argument("--ctx", type=int, default=4096, help="context size passed as -c (default 4096)")
    ap.add_argument("--server-arg", action="append", default=[], help="an extra server argument; repeat as needed")
    ap.add_argument("--tests", help=f"run only these tests, comma separated ({', '.join(TEST_NAMES)})")
    ap.add_argument("--logs", type=Path, help="copy each server's log here, paths reduced to file names")
    ap.add_argument("--json", type=Path, help="results file to write the row into (replaces a row with this label)")
    a = ap.parse_args(argv)
    if not a.model.is_file():
        ap.error(f"no model file at {a.model}")
    only = [t.strip() for t in a.tests.split(",") if t.strip()] if a.tests else None
    if only and set(only) - set(TEST_NAMES):
        ap.error(f"no such test: {', '.join(sorted(set(only) - set(TEST_NAMES)))}")
    print(f"agmi in-model: {a.label}")
    row = run(shlex.split(a.server), a.model, a.label, a.ctx, a.server_arg, only=only, logs=a.logs)
    print(json.dumps({k: row[k] for k in ("system_version", "model", "model_sha256", "n_slots")}, indent=2))
    for key, cell in row["cells"].items():
        print(f"\n{key}: {cell['verdict']}\n  {cell['detail']}")
        for name, c in cell["controls"].items():
            print(f"  {name} {'ok' if c['ok'] else 'FAILED'}: {c['detail']}")
    if a.json:
        merge(a.json, row)
        print(f"\nwrote {a.label} into {a.json}")
    return 1 if any(c["verdict"] == "error" for c in row["cells"].values()) else 0


if __name__ == "__main__":
    raise SystemExit(main())
