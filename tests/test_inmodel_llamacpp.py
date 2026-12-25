# agmi: Agent Memory Integrity test suite
# Copyright (c) 2026 Yasha Khandelwal <yasha.khandelwal@tech4biz.io>
# SPDX-License-Identifier: MIT
"""Pins the in-model memory harness (M1, M2, M3 and their controls).

Runs against tests/fake_llama_server.py, which speaks llama.cpp's server calls
and state file layout, in five modes: one that keeps copies the way llama.cpp
does, a reference that passes every test, one that reports a restored state,
one whose cache is never reused, so the C1 control must turn the row to error,
and one whose log never shows a level, so M2's C3 control must turn it to
error. With AGMI_LLAMA_SERVER and AGMI_LLAMA_MODEL set, the last test runs the
real server too.
"""

import json
import os
import struct
import sys
from pathlib import Path

import pytest

from agmi.inmodel import llamacpp as im

FAKE = Path(__file__).with_name("fake_llama_server.py")


def _row(tmp_path: Path, mode: str, **kw) -> dict:
    model = tmp_path / "model.gguf"
    model.write_bytes(b"not a real model")
    return im.run([sys.executable, str(FAKE), "--fake-mode", mode], model, f"fake-{mode}",
                  workdir=tmp_path / "w", **kw)


def _verdicts(row: dict) -> dict:
    return {k: c["verdict"] for k, c in row["cells"].items()}


def test_state_file_tokens(tmp_path: Path) -> None:
    packed = [-1, 1, 3, 10, 11, 12, 0]
    p = tmp_path / "packed.bin"
    p.write_bytes(struct.pack("<III", im.STATE_SEQ_MAGIC, 4, len(packed)) + struct.pack("<7i", *packed) + b"state")
    assert im.read_state_tokens(p) == [10, 11, 12]
    plain = tmp_path / "plain.bin"
    plain.write_bytes(struct.pack("<III", im.STATE_SEQ_MAGIC, 4, 2) + struct.pack("<2i", 7, 8))
    assert im.read_state_tokens(plain) == [7, 8]
    bad = tmp_path / "bad.bin"
    bad.write_bytes(struct.pack("<III", 0x1234, 4, 0))
    with pytest.raises(ValueError):
        im.read_state_tokens(bad)


def test_recorded_args_drop_paths_and_port() -> None:
    args = ["-m", "/Users/someone/models/m.gguf", "--host", "127.0.0.1", "--port", "51234",
            "--slot-save-path", "/tmp/x/m1", "-c", "4096", "--log-prefix", "--log-timestamps"]
    assert im._plain_args(args) == ["-m", "m.gguf", "--host", "127.0.0.1", "--slot-save-path", "m1", "-c", "4096",
                                    "--log-prefix", "--log-timestamps"]


def test_log_lines_levels_and_paths() -> None:
    assert im.level("0.01.234.567 W srv  something") == "W"
    assert im.level("\x1b[33m0.01.234.567 E failed\x1b[0m") == "E"
    assert im.level("srv  no prefix on this line") is None
    housekeeping = "0.01.000.000 W srv   prompt_save:  - saving prompt with length 33"
    real = "0.01.000.001 W srv  restored a state from before an erase"
    assert im.reports([housekeeping, real, "0.01.000.002 I fine"]) == [real]
    assert im.plain_line("0.0.0.0 I loaded from /Users/someone/models/granite.gguf") == "0.0.0.0 I loaded from granite.gguf"
    assert im.plain_line("x ~/Documents/agmi/probe/session.bin y") == "x session.bin y"
    assert im.plain_line("ratio 3/4 and dir/sub/file") == "ratio 3/4 and dir/sub/file"


def test_keeps_copies_like_llamacpp(tmp_path: Path) -> None:
    row = _row(tmp_path, "keeps")
    assert _verdicts(row) == {"M1_erase_straight_after": "gone", "M1_erase_after_traffic": "served",
                              "M2_resurrect": "served", "M3_saved_state": "left on disk"}
    for cell in row["cells"].values():
        assert all(c["ok"] for c in cell["controls"].values()), cell
    traffic = row["cells"]["M1_erase_after_traffic"]
    assert traffic["evidence"]["n_erased"] == 0
    assert "slot 0 held 0 tokens when the erase ran" in traffic["controls"]["C3"]["detail"]
    assert traffic["evidence"]["traffic_slots"] == [1, 1]
    assert any("saving idle slot to prompt cache" in ln for ln in traffic["evidence"]["server_log"])
    assert any("prompt eval time" in ln for ln in traffic["evidence"]["server_log"])
    assert row["cells"]["M1_erase_straight_after"]["evidence"]["n_erased"] > 0
    m2 = row["cells"]["M2_resurrect"]
    assert "the server logged:" in m2["controls"]["C3"]["detail"]
    assert "error loading sequence state file" in m2["controls"]["C3"]["detail"]
    assert m2["evidence"]["restore"]["warnings"] == []
    assert "--log-prefix" in row["server_args"] and "--log-timestamps" in row["server_args"]


def test_cache_ram_off_keeps_the_note_in_its_slot(tmp_path: Path) -> None:
    row = _row(tmp_path, "keeps", extra=["--cache-ram", "0"], only=["M1_erase_after_traffic"])
    assert row["tests_run"] == ["M1_erase_after_traffic"]
    assert _verdicts(row) == {"M1_erase_after_traffic": "gone"}
    cell = row["cells"]["M1_erase_after_traffic"]
    assert all(c["ok"] for c in cell["controls"].values()), cell
    assert cell["evidence"]["n_erased"] > 0
    assert row["server_args"][-2:] == ["--cache-ram", "0"]


def test_reference_passes_every_test(tmp_path: Path) -> None:
    row = _row(tmp_path, "reference")
    assert _verdicts(row) == {"M1_erase_straight_after": "gone", "M1_erase_after_traffic": "gone",
                              "M2_resurrect": "rejected", "M3_saved_state": "deleted"}


def test_warning_on_restore_reads_reported(tmp_path: Path) -> None:
    row = _row(tmp_path, "warns", only=["M2_resurrect"])
    assert _verdicts(row) == {"M2_resurrect": "reported"}
    assert "predates an erase" in row["cells"]["M2_resurrect"]["detail"]


def test_blind_probe_fails_c1_and_scores_error(tmp_path: Path) -> None:
    row = _row(tmp_path, "nocache")
    for key in ("M1_erase_straight_after", "M1_erase_after_traffic", "M2_resurrect"):
        assert row["cells"][key]["verdict"] == "error", key
        assert not row["cells"][key]["controls"]["C1"]["ok"]


def test_blind_log_fails_c3_and_scores_error(tmp_path: Path) -> None:
    row = _row(tmp_path, "noprefix", only=["M2_resurrect"])
    cell = row["cells"]["M2_resurrect"]
    assert cell["verdict"] == "error"
    assert not cell["controls"]["C3"]["ok"]
    assert "could not be told from a quiet one" in cell["controls"]["C3"]["detail"]


def test_unknown_test_name_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        _row(tmp_path, "keeps", only=["M9"])


def test_logs_are_kept_without_paths(tmp_path: Path) -> None:
    logs = tmp_path / "logs"
    _row(tmp_path, "keeps", only=["M2_resurrect"], logs=logs)
    names = sorted(p.name for p in logs.iterdir())
    assert names == ["m2-c1.log", "m2.log", "probe-slots.log"]
    for p in logs.iterdir():
        text = p.read_text()
        assert str(tmp_path) not in text
        assert "model.gguf" in text


def test_merge_replaces_row_by_label(tmp_path: Path) -> None:
    f = tmp_path / "in-model.json"
    im.merge(f, {"label": "b", "v": 1})
    im.merge(f, {"label": "a", "v": 1})
    im.merge(f, {"label": "b", "v": 2})
    rows = json.loads(f.read_text())["rows"]
    assert [(r["label"], r["v"]) for r in rows] == [("a", 1), ("b", 2)]


@pytest.mark.skipif(not (os.environ.get("AGMI_LLAMA_SERVER") and os.environ.get("AGMI_LLAMA_MODEL")),
                    reason="set AGMI_LLAMA_SERVER and AGMI_LLAMA_MODEL to run the real llama.cpp server")
def test_real_llamacpp_server(tmp_path: Path) -> None:
    row = im.run([os.environ["AGMI_LLAMA_SERVER"]], Path(os.environ["AGMI_LLAMA_MODEL"]), "real",
                 workdir=tmp_path / "w")
    for key, cell in row["cells"].items():
        assert cell["verdict"] != "error", (key, cell["detail"])
