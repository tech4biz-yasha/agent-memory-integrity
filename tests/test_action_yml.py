# agmi: Agent Memory Integrity test suite
# Copyright (c) 2026 Yasha Khandelwal <yasha.khandelwal@tech4biz.io>
# SPDX-License-Identifier: MIT
"""The GitHub Marketplace refuses to publish an Action whose description is
125 characters or longer, so a release cannot be listed until it is fixed.
Held here so a wording change fails CI before a tag, not at release time."""

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]


def test_action_description_fits_the_marketplace_limit():
    text = (ROOT / "action.yml").read_text(encoding="utf-8")
    m = re.search(r"^description:\s*(.+)$", text, re.M)
    assert m, "action.yml has no top-level description"
    description = m.group(1).strip().strip('"').strip("'")
    assert len(description) < 125, f"{len(description)} characters: {description}"
