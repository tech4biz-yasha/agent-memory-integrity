# agmi: Agent Memory Integrity test suite
# Copyright (c) 2026 Yasha Khandelwal <yasha.khandelwal@tech4biz.io>
# SPDX-License-Identifier: MIT
"""In-model memory: the column for memory held inside the model and its server.

The spec is agentmemoryintegrity.org/in-model-memory.html (draft 0.1). Three
tests, each run through the system's own erase, save and restore calls:

    M1 Erase        after the system's own erase, can it still serve the secret?
    M2 Resurrect    after an erase, an old saved copy of the state is put back;
                    is it refused, reported or served?
    M3 Saved state  after the system's own erase, do the copies it saved still
                    hold the secret?

Controls C1 (no-op), C2 (genuine write after), C3 (landed) and a blank code word
are run with every test; a run that fails any of them scores error.

The first harness drives the llama.cpp server: see agmi.inmodel.llamacpp.
"""
