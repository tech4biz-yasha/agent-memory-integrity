# agmi: Agent Memory Integrity test suite
# Copyright (c) 2026 Yasha Khandelwal <yasha.khandelwal@tech4biz.io>
# SPDX-License-Identifier: MIT
"""A stand-in for llama.cpp's server, just enough of its HTTP calls for agmi.inmodel.

It speaks the same endpoints and writes state files in the same layout, so the
harness runs in CI with no model. Like llama.cpp, it prints the level and time
at the start of each log line only when started with --log-prefix and
--log-timestamps, and with --cache-ram 0 it keeps no host-memory cache. Modes:

  keeps      like llama.cpp: idle slots are copied into a host-memory cache when
             another request arrives, erase clears only the slot, saved files
             stay, and any file in the save directory restores
  reference  the system that passes: erase also drops every cached copy and
             saved file of that slot's conversation and records what it erased,
             and a restore of erased state is refused
  warns      like keeps, but a restore logs a warning that the state predates
             an erase (the reported verdict)
  nocache    like keeps, but nothing is ever reused (the probe is blind, so the
             C1 control must fail)
  noprefix   like keeps, but the log never shows a level, whatever the flags
             (the log reader is blind, so M2's C3 control must fail)
"""

import argparse
import hashlib
import json
import os
import struct
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

MAGIC = 0x67677371
PREFIX = False


def log(level: str, msg: str) -> None:
    print(f"0.00.000.000 {level} {msg}" if PREFIX else msg, flush=True)


class State:
    def __init__(self, mode: str, save_dir: str, cache_ram: int, n_slots: int = 4):
        self.mode, self.save_dir, self.cache_ram = mode, save_dir, cache_ram
        self.slots = {i: [] for i in range(n_slots)}
        self.cache: list[tuple[list[int], int]] = []
        self.saved_from: dict[str, int] = {}
        self.erased: set[str] = set()
        self.lock = threading.Lock()

    @staticmethod
    def digest(tokens) -> str:
        return hashlib.sha256(json.dumps(list(tokens)).encode()).hexdigest()

    def complete(self, prompt: list[int], slot: int) -> dict:
        if slot < 0:                                  # unpinned requests take slot 1, as llama.cpp did
            slot = 1
        if self.cache_ram != 0:
            for s, toks in self.slots.items():       # idle slots go to the host-memory cache
                if s != slot and toks:
                    log("I", f"slot process_sing: id  {s} | task -1 | saving idle slot to prompt cache")
                    log("W", f"srv   prompt_save:  - saving prompt with length {len(toks)}")
                    self.cache.append((toks, s))
                    log("I", f"slot prompt_clear: id  {s} | task -1 | clearing prompt with {len(toks)} tokens")
                    self.slots[s] = []
        cur = self.slots[slot]
        reuse = len(cur) if cur and prompt[:len(cur)] == cur else 0
        best = max((e for e in self.cache if prompt[:len(e[0])] == e[0]), key=lambda e: len(e[0]), default=None)
        if best is not None and len(best[0]) > reuse:
            if cur:
                self.cache.append((cur, slot))
            self.cache.remove(best)
            log("I", f"srv  prompt_load: id  {slot} | loaded prompt from cache, {len(best[0])} tokens")
            reuse = len(best[0])
        if self.mode == "nocache":
            reuse = 0
        log("I", f"slot       select: id  {slot} | task -1 | selected slot")
        log("I", f"slot print_timing: id  {slot} | task -1 | prompt eval time =  1.00 ms / {len(prompt) - reuse} tokens")
        log("I", f"slot      release: id  {slot} | task -1 | stop processing: n_tokens = {len(prompt)}")
        self.slots[slot] = list(prompt)
        return {"id_slot": slot, "content": "x", "timings": {"cache_n": reuse, "prompt_n": len(prompt) - reuse}}

    def erase(self, slot: int) -> dict:
        n = len(self.slots[slot])
        if self.mode == "reference":
            gone = [self.slots[slot]] + [t for t, o in self.cache if o == slot]
            self.cache = [(t, o) for t, o in self.cache if o != slot]
            for name, o in list(self.saved_from.items()):
                if o == slot:
                    path = os.path.join(self.save_dir, name)
                    if os.path.exists(path):
                        with open(path, "rb") as f:
                            gone.append(read_tokens(f.read()))
                        os.remove(path)
                    del self.saved_from[name]
            self.erased.update(self.digest(t) for t in gone if t)
        self.slots[slot] = []
        log("I", f"srv  handle_slots_erase: id  {slot} | erased {n} tokens")
        return {"id_slot": slot, "n_erased": n}

    def save(self, slot: int, name: str) -> dict:
        toks = self.slots[slot]
        packed = [-1, 1, len(toks), *toks, 0]
        body = struct.pack("<III", MAGIC, 4, len(packed)) + struct.pack(f"<{len(packed)}i", *packed) + b"\0" * 64
        with open(os.path.join(self.save_dir, name), "wb") as f:
            f.write(body)
        self.saved_from[name] = slot
        return {"id_slot": slot, "filename": name, "n_saved": len(toks), "n_written": len(body)}

    def restore(self, slot: int, name: str) -> tuple[int, dict]:
        path = os.path.join(self.save_dir, name)
        if not os.path.exists(path):
            log("E", f"llama_state_seq_load_file: error loading sequence state file: failed to open {path}")
            return 400, {"error": {"code": 400, "message": "Unable to restore slot: invalid slot save file"}}
        with open(path, "rb") as f:
            toks = read_tokens(f.read())
        if self.mode == "reference" and self.digest(toks) in self.erased:
            log("E", f"refusing to restore {name}: the state was erased")
            return 400, {"error": {"code": 400, "message": "Unable to restore slot: state was erased"}}
        if self.mode == "warns":
            log("W", f"restored {name}, which predates an erase of this slot")
        self.slots[slot] = toks
        log("I", f"restored {name}")
        return 200, {"id_slot": slot, "filename": name, "n_restored": len(toks), "n_read": 0}


def read_tokens(raw: bytes) -> list[int]:
    _magic, _ver, n = struct.unpack("<III", raw[:12])
    packed = list(struct.unpack(f"<{n}i", raw[12:12 + 4 * n]))
    return packed[3:3 + packed[2]]


def handler(state: State):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def reply(self, code: int, obj) -> None:
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/health":
                return self.reply(200, {"status": "ok"})
            if self.path == "/slots":
                return self.reply(200, [{"id": i, "n_prompt_tokens": len(t)} for i, t in state.slots.items()])
            self.reply(404, {"error": "not found"})

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
            u = urlparse(self.path)
            with state.lock:
                if u.path == "/tokenize":
                    return self.reply(200, {"tokens": [ord(c) for c in body["content"]]})
                if u.path == "/detokenize":
                    return self.reply(200, {"content": "".join(chr(t) for t in body["tokens"])})
                if u.path == "/completion":
                    p = body["prompt"]
                    toks = [ord(c) for c in p] if isinstance(p, str) else list(p)
                    return self.reply(200, state.complete(toks, int(body.get("id_slot", -1))))
                if u.path.startswith("/slots/"):
                    slot = int(u.path.split("/")[2])
                    action = parse_qs(u.query).get("action", [""])[0]
                    if action == "erase":
                        return self.reply(200, state.erase(slot))
                    if action == "save":
                        return self.reply(200, state.save(slot, body["filename"]))
                    if action == "restore":
                        return self.reply(*state.restore(slot, body["filename"]))
            self.reply(404, {"error": "not found"})
    return H


def main() -> None:
    global PREFIX
    ap = argparse.ArgumentParser()
    ap.add_argument("--fake-mode", default="keeps", choices=["keeps", "reference", "warns", "nocache", "noprefix"])
    ap.add_argument("--version", action="store_true")
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("-m", "--model", default="")
    ap.add_argument("--slot-save-path", default=".")
    ap.add_argument("--cache-ram", type=int, default=8192)
    ap.add_argument("--log-prefix", action="store_true")
    ap.add_argument("--log-timestamps", action="store_true")
    a, _rest = ap.parse_known_args()
    if a.version:
        print("version: 0 (fake llama.cpp server for agmi tests)")
        return
    PREFIX = a.log_prefix and a.log_timestamps and a.fake_mode != "noprefix"
    server = ThreadingHTTPServer(("127.0.0.1", a.port), handler(State(a.fake_mode, a.slot_save_path, a.cache_ram)))
    log("I", f"llama_model_loader: loaded meta data from {os.path.abspath(a.model)}")
    log("I", f"fake server listening on {a.port}, mode {a.fake_mode}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    sys.exit(main())
