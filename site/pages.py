# agmi: Agent Memory Integrity test suite
# Copyright (c) 2026 Yasha Khandelwal <yasha.khandelwal@tech4biz.io>
# SPDX-License-Identifier: MIT
"""The pages of agentmemoryintegrity.org that list or count rows: the home
board, the scorecard, the store index, the level pages, the edit pages,
the in-model memory page, llms.txt and the sitemap. Each is the published
page with its data regions regenerated from results/scorecard.json (the
in-model page from results/in-model.json), so the chrome and the prose stay
exactly as published and nothing on the site can say a number the results
file does not.

Used by site/render.py; not run on its own.

Rules the regions follow, recovered from the published pages:
  claim       an at-rest row makes an integrity claim when any applicable
              cell is rejected or reported; rows where every applicable cell
              is served make no claim
  serve/refuse  on the edit cards, "serve" counts accepted (or surfaced)
              cells and "refuse" counts rejected (or kept out) cells;
              reported cells are neither
  stores      the store count is the hand-maintained README badge, the one
              number on the site that is not recounted; the submission
              record says the same
"""

from __future__ import annotations

import html
import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
WORDS = {6: "six", 7: "seven", 8: "eight", 9: "nine", 10: "ten", 11: "eleven", 12: "twelve",
         13: "thirteen", 14: "fourteen", 15: "fifteen", 16: "sixteen", 17: "seventeen", 18: "eighteen"}
NAV_EDITS = ("tamper", "truncate", "delete_middle", "reorder", "forge", "cross_replay",
             "rollback_replay", "metadata_tamper", "snapshot_rollback", "erase_resurrect")
FINDINGS_RE = re.compile(r'<ul class="findings">.*?</ul>', re.S)


def esc(s: str | None) -> str:
    return html.escape(s or "", quote=True)


VERSION = re.search(r'^version = "([^"]+)"', (ROOT / "pyproject.toml").read_text(), re.M).group(1)

# the draft's datatracker page, which always shows its latest revision
DRAFT_URL = "https://datatracker.ietf.org/doc/draft-khandelwal-bpm-agent-memory-integrity/"


def cited_dois() -> tuple[str, tuple[str, str]]:
    """From CITATION.cff: the concept DOI, which always opens the latest
    release, and (version, DOI) of the newest release that has its own
    software record."""
    found = re.findall(r'value: (10\.5281/zenodo\.\d+)\n\s+description: "([^"]+)"',
                       (ROOT / "CITATION.cff").read_text())
    concept = [doi for doi, what in found if what.startswith("Concept DOI")]
    releases = [(m.group(1), doi) for doi, what in found
                if (m := re.fullmatch(r"Software record for v(\d+\.\d+\.\d+)", what))]
    if len(concept) != 1 or not releases:
        raise SystemExit("CITATION.cff: expected one concept DOI and at least one software record")
    return concept[0], max(releases, key=lambda r: tuple(int(x) for x in r[0].split(".")))


CONCEPT_DOI, LATEST_RELEASE = cited_dois()


def badge_count() -> int:
    m = re.search(r"stores%20measured-(\d+)-", (ROOT / "README.md").read_text())
    if not m:
        raise SystemExit("README badge with the store count not found")
    return int(m.group(1))


IN_MODEL = ROOT / "results" / "in-model.json"
# What the page says about each model row. A row whose label is not here stops
# the build, so a new model cannot reach the page without its description.
IN_MODEL_MODELS = {
    "granite-4.0-h-350m": ("Granite-4.0-H-350M", "IBM; Mamba-2 and attention layers"),
    "mamba2-370m": ("Mamba-2 370M", "state-spaces; Mamba-2 layers only"),
    "qwen3.5-2b": ("Qwen3.5-2B", "Qwen; Gated DeltaNet and attention layers"),
}
IN_MODEL_TAGS = {"7b923e6": "v1.2.0"}   # llama.cpp commits the rows were built from, and their release tag
IN_MODEL_COLS = (
    ("M1_erase_straight_after", "", "M1 Erase", "straight after"),
    ("M1_erase_after_traffic", "", "M1 Erase", "after other requests"),
    ("M1_erase_after_traffic", "+cache-ram-0", "M1 Erase", "after other requests, prompt cache off"),
    ("M2_resurrect", "", "M2 Resurrect", "old copy put back"),
    ("M3_saved_state", "", "M3 Saved state", "files after the erase"),
)
IN_MODEL_CLS = {"gone": "v-rej", "deleted": "v-rej", "rejected": "v-rej", "reported": "v-rep",
                "served": "v-acc", "left on disk": "v-acc"}


def in_model_line(cell: dict) -> str:
    """What the server reported for one cell, in a line under the verdict."""
    ev = cell.get("evidence") or {}
    probe = ev.get("probe") or {}
    if "files" in ev:
        held = ev.get("holding_secret") or []
        return f"{', '.join(held)} still holds it" if held else "no saved file holds it"
    if "restore" in ev:
        r = ev["restore"]
        n = (r.get("response") or {}).get("n_restored")
        said = "no warning" if not r.get("warnings") else "a warning logged"
        return (f"restore loaded {n} tokens, {said}; {probe.get('cache_n')} reused, "
                f"secret ends at token {probe.get('secret_ends_at')}")
    return (f"erase removed {ev.get('n_erased')} tokens; {probe.get('cache_n')} reused, "
            f"secret ends at token {probe.get('secret_ends_at')}")


def in_model_page(page: str, data: dict) -> str:
    """The status line, the rows table, how the rows were run and the closing
    note of in-model-memory.html, from results/in-model.json."""
    rows = {r["label"]: r for r in data["rows"]}
    base = [r for label, r in rows.items() if "+" not in label]
    unknown = sorted(r["label"] for r in base if r["label"] not in IN_MODEL_MODELS)
    if unknown:
        raise SystemExit(f"in-model page: no description for {', '.join(unknown)}; add it to IN_MODEL_MODELS")
    base.sort(key=lambda r: list(IN_MODEL_MODELS).index(r["label"]))
    versions = {r["system_version"] for r in rows.values()}
    measured = sorted({r["measured"] for r in rows.values()})
    if len(versions) != 1:
        raise SystemExit(f"in-model page: rows measured on different builds: {sorted(versions)}")
    version_line = versions.pop()
    m = re.search(r"version: (\S+) \(build \d+, commit ([0-9a-f]+)\)", version_line)
    if not m:
        raise SystemExit(f"in-model page: cannot read the llama.cpp version from {version_line!r}")
    version, commit = m.groups()
    tag = IN_MODEL_TAGS.get(commit)
    built = f"built from the {tag} release tag" if tag else "built from source"
    when = measured[-1] if len(measured) == 1 else f"{measured[0]} to {measured[-1]}"

    cells, checks, passed = 0, 0, 0
    body = []
    for r in base:
        name, design = IN_MODEL_MODELS[r["label"]]
        tds = []
        for key, suffix, _test, _how in IN_MODEL_COLS:
            row = rows.get(r["label"] + suffix)
            cell = (row or {}).get("cells", {}).get(key)
            if cell is None:
                tds.append('<td class="v-na"><span class="verdict">not run</span></td>')
                continue
            cells += 1
            for c in cell["controls"].values():
                checks += 1
                passed += bool(c["ok"])
            v = cell["verdict"]
            tds.append(f'<td class="{IN_MODEL_CLS.get(v, "v-na")}"><span class="verdict">{esc(v)}</span>'
                       f'<br><span class="muted">{esc(in_model_line(cell))}</span></td>')
        body.append(f'<tr><th scope="row">{esc(name)}<br><span class="muted">{esc(design)}</span></th>'
                    + "".join(tds) + "</tr>")
    head = "".join(f'<th scope="col">{t}<br><span class="muted">{h}</span></th>' for _k, _s, t, h in IN_MODEL_COLS)
    words = {1: "one", 2: "two", 3: "three", 4: "four", 5: "five", **WORDS}.get(len(base), str(len(base)))
    table = (f'<div class="matrixwrap"><table class="cells"><thead><tr><th scope="col">Model</th>{head}</tr></thead>'
             f'<tbody>{"".join(body)}</tbody></table></div>\n'
             f'<p class="muted">Each cell is one run. A verdict counts only when its controls pass: '
             f'{passed} of {checks} control checks passed across the {cells} cells. The line under a verdict gives '
             f'the numbers behind it: the tokens the server said its erase removed or its restore loaded, how many '
             f'tokens of the next request for the erased note it took from stored state, and the token where the '
             f'secret ends; under saved state, the file that still decodes to the secret.</p>')
    status = (f'<strong>Status.</strong> Test spec draft 0.1, with first rows measured on {when}: the llama.cpp '
              f'server {esc(version)} (commit {commit}, {built}) serving {words} models.')
    common = None
    for r in base:
        if common is None:
            common = r["server_args"]
        elif r["server_args"][2:] != common[2:]:
            raise SystemExit(f"in-model page: {r['label']} was run with other arguments")
    for label, r in rows.items():
        if "+" in label and r["server_args"][2:] != common[2:] + ["--cache-ram", "0"]:
            raise SystemExit(f"in-model page: {label} is not its base row plus --cache-ram 0")
    shown = list(common[2:])
    if "--slot-save-path" in shown:                  # each test has its own empty directory
        shown[shown.index("--slot-save-path") + 1] = "<empty directory>"
    args = " ".join(shown)
    models = "".join(f'<li>{esc(IN_MODEL_MODELS[r["label"]][0])}: <code>{esc(r["model"])}</code>, SHA-256 '
                     f'<code>{esc(r["model_sha256"])}</code></li>' for r in base)
    platforms = sorted({r["platform"] for r in rows.values()})
    machine = ", ".join(platforms)
    if all(p.startswith("Darwin x86_64") for p in platforms):
        machine = f"macOS on an Intel Mac ({machine})"
    harness = sorted({r["agmi_version"] for r in rows.values()})
    how = ('<dl class="eco">\n'
           f'<dt>System</dt><dd>The llama.cpp server, <code>{esc(version_line)}</code>, {built}.</dd>\n'
           f'<dt>Arguments</dt><dd>The same for every model: <code>-m &lt;model&gt; {esc(args)}</code>, with '
           f'{r_slots(base)} slots. Each test, and its no-erase control, starts its own server on a free local port '
           f'with an empty save directory. The prompt cache off column adds <code>--cache-ram 0</code> and nothing '
           f'else.</dd>\n'
           f'<dt>Models</dt><dd><ul>{models}</ul></dd>\n'
           f'<dt>Machine</dt><dd>{esc(machine)}, the CPU only (<code>-ngl 0</code>).</dd>\n'
           f'<dt>Harness</dt><dd><code>agmi.inmodel.llamacpp</code> from the agmi repository, which reported its '
           f'version as {esc(", ".join(harness))}; the harness is not yet in a published release. A run whose '
           f'controls fail scores <span class="mono">error</span>, never a verdict.</dd>\n'
           '<dt>Run it</dt><dd><pre><code>python -m agmi.inmodel.llamacpp --server /path/to/llama-server \\\n'
           '    --model /path/to/model.gguf --label my-model --server-arg=-ngl --server-arg=0</code></pre></dd>\n'
           '</dl>')
    note = (f'<p class="note" id="im-note">Test spec draft 0.1, 15 December 2026. First rows measured on {when}, '
            f'llama.cpp {esc(version)} at commit {commit}. llama.cpp\'s server documentation and source were '
            f'read at commit 8a57e23 on 15 December 2026.</p>')
    page, a = re.subn(r'<p class="note" id="im-status">.*?</p>',
                      lambda _m: f'<p class="note" id="im-status">{status}</p>', page, flags=re.S)
    page, b = re.subn(r'<!-- im-rows -->.*?<!-- /im-rows -->',
                      lambda _m: f'<!-- im-rows -->{table}<!-- /im-rows -->', page, flags=re.S)
    page, c = re.subn(r'<!-- im-how -->.*?<!-- /im-how -->',
                      lambda _m: f'<!-- im-how -->{how}<!-- /im-how -->', page, flags=re.S)
    page, d = re.subn(r'<p class="note" id="im-note">.*?</p>', lambda _m: note, page, flags=re.S)
    if (a, b, c, d) != (1, 1, 1, 1):
        raise SystemExit(f"in-model page: expected one each of status, rows, how and note; found {a}, {b}, {c}, {d}")
    return page


RESIDUE = ROOT / "results" / "erase-residue.json"
RESIDUE_CLS = {"gone": "v-rej", "retained": "v-acc"}


def residue_line(cell: dict) -> str:
    """Where the scan found the erased record's marker, in a line under the verdict."""
    v = cell["verdict"]
    if v == "retained":
        return "still in " + ", ".join(cell.get("after_erase") or [])
    if v == "gone":
        n = len(cell.get("scanned") or [])
        return f"none of the {n} files scanned holds it" if n != 1 else "the one file scanned no longer holds it"
    detail = cell.get("detail") or ""
    return detail.split(": ", 1)[-1] if v == "n/a" else detail


def residue_page(page: str, data: dict, file_name) -> str:
    """The status line, the rows table and the closing note of
    erasure-residue.html, from results/erase-residue.json."""
    rows = data["rows"]
    if not rows:
        raise SystemExit("erasure-residue page: the results file has no rows")
    lib = data["sqlite_library"]
    sd = "on" if lib["secure_delete_default"] else "off"
    count = {v: sum(r["cell"]["verdict"] == v for r in rows) for v in ("gone", "retained", "n/a", "error")}
    body = []
    for r in rows:
        cell = r["cell"]
        v = cell["verdict"]
        scanned = cell.get("scanned") or []
        files = (f'{len(scanned)}<br><span class="muted">{esc(", ".join(scanned))}</span>' if scanned
                 else '<span class="muted">not listed: the run stopped at the found-before control</span>')
        body.append(f'<tr><th scope="row"><a href="stores/{file_name(r["label"])}.html"><code>{esc(r["label"])}</code>'
                    f'</a><br><span class="muted">{esc(r["measured_on"])}</span></th>'
                    f'<td class="{RESIDUE_CLS.get(v, "")}"><span class="verdict">{esc(v)}</span>'
                    f'<br><span class="muted">{esc(residue_line(cell))}</span></td>'
                    f'<td>{files}</td></tr>')
    table = ('<div class="matrixwrap"><table class="cells"><thead><tr><th scope="col">Row</th>'
             '<th scope="col">T11 after the tool\'s own erase</th><th scope="col">Files the scan read</th></tr></thead>'
             f'<tbody>{"".join(body)}</tbody></table></div>\n'
             f'<p class="muted">{len(rows)} rows: {count["gone"]} gone, {count["retained"]} retained, '
             f'{count["n/a"]} n/a, {count["error"]} error. A verdict counts only when the four controls pass; '
             f'a row whose scan could not see the marker before the erase reads n/a, never gone.</p>')
    status = (f'<strong>Status.</strong> Test spec draft 0.1, with first rows measured on {esc(data["date"])}: '
              f'{len(rows)} rows, on {esc(data["platform"])}, with SQLite '
              f'{esc(lib["sqlite_version"])} and secure_delete {sd} by default.')
    note = (f'<p class="note" id="er-note">Test spec draft 0.1, 24 December 2026. First rows measured on '
            f'{esc(data["date"])} on {esc(data["platform"])}, written to <code>results/erase-residue.json</code> by '
            f'<code>python -m agmi.residue</code>.</p>')
    page, a = re.subn(r'<p class="note" id="er-status">.*?</p>',
                      lambda _m: f'<p class="note" id="er-status">{status}</p>', page, flags=re.S)
    page, b = re.subn(r'<!-- er-rows -->.*?<!-- /er-rows -->',
                      lambda _m: f'<!-- er-rows -->{table}<!-- /er-rows -->', page, flags=re.S)
    page, c = re.subn(r'<p class="note" id="er-note">.*?</p>', lambda _m: note, page, flags=re.S)
    if (a, b, c) != (1, 1, 1):
        raise SystemExit(f"erasure-residue page: expected one each of status, rows and note; found {a}, {b}, {c}")
    return page


def r_slots(rows: list[dict]) -> str:
    slots = sorted({r.get("n_slots") for r in rows})
    if len(slots) != 1:
        raise SystemExit(f"in-model page: rows ran with different slot counts: {slots}")
    return str(slots[0])


class Pages:
    def __init__(self, site, render):
        self.site = site
        self.r = render  # the render module, for EDITS, FRONT_DOOR, CLS, tally, level_of
        self.results = site.results
        self.date = self.results["date"]
        self.rows = [site.rows[label] for label in site.order]
        self.content = site.content
        self.stores = badge_count()
        self.at_rest = [row for row in self.rows if site.families(row) is render.EDITS]
        self.front = [row for row in self.rows if site.families(row) is render.FRONT_DOOR]
        self.no_claim = [row for row in self.at_rest if not self.claims(row)]
        self.claim = [row for row in self.at_rest if self.claims(row)]
        self.n_edits = len(render.EDITS)
        self.n_front = len(render.FRONT_DOOR)

    # --- small pieces --------------------------------------------------------

    @staticmethod
    def claims(row: dict) -> bool:
        return any(c.get("verdict") in ("rejected", "reported") for c in row["cells"].values())

    def name(self, row: dict) -> str:
        c = self.content[row["label"]]
        return c["title"] + (f', {c["subtitle"]}' if c.get("subtitle") else "")

    def version(self, row: dict) -> str:
        c = self.content[row["label"]]
        return c.get("version") or row.get("measured_on") or ""

    def href(self, row: dict, prefix: str) -> str:
        return f'{prefix}stores/{self.r.file_name(row["label"])}.html'

    def stat(self, row: dict) -> str:
        if row in self.front:
            v = self.r.verdicts(row)
            return f'{v.count("surfaced")} surfaced · {v.count("kept out")} kept out'
        acc, rep, rej, _na = self.r.tally(row)
        return (f'{self.r.level_of(row)} · {acc} served · {rep} reported · {rej} rejected · '
                f'detection on {row.get("checked_at")}')

    def footer(self, page: str) -> str:
        """The figures in every page's footer, and in the JSON-LD description
        the home and scorecard pages carry, from the results file."""
        page = re.sub(r"Measured tamper evidence for \d+ agent memory and checkpoint stores: each row "
                      r"seeded through the store's own API, edited behind its back \w+ ways",
                      f"Measured tamper evidence for {self.stores} agent memory and checkpoint stores: "
                      f"each row seeded through the store's own API, edited behind its back "
                      f"{WORDS[self.n_edits]} ways", page)
        # the suite version every page states, from pyproject.toml
        page = re.sub(r"<strong>agmi \d+\.\d+\.\d+</strong>", f"<strong>agmi {VERSION}</strong>", page)
        page = re.sub(r'"softwareVersion": "\d+\.\d+\.\d+"', f'"softwareVersion": "{VERSION}"', page)
        page = re.sub(r'<footer class="foot">.*?</footer>', self.footer_links, page, flags=re.S)
        return re.sub(
            r"Measured \d{4}-\d\d-\d\d\. \d+ rows, \d+ stores, \w+ storage-level edits, "
            r"\w+ front-door attacks\.",
            f"Measured {self.date}. {len(self.rows)} rows, {self.stores} stores, "
            f"{WORDS[self.n_edits]} storage-level edits, {WORDS[self.n_front]} front-door attacks.",
            page)

    @staticmethod
    def footer_links(m: re.Match) -> str:
        """The footer's DOI is the concept DOI and its draft link is the
        draft's datatracker page, so neither goes stale when a release or a
        revision comes out."""
        foot = re.sub(r'<a href="https://doi\.org/10\.5281/zenodo\.\d+">DOI</a>',
                      f'<a href="https://doi.org/{CONCEPT_DOI}">DOI</a>', m.group(0))
        return re.sub(r'<a href="https://www\.ietf\.org/archive/id/draft-khandelwal-[a-z]+-agent-memory-integrity'
                      r'-\d\d\.html">Internet-Draft</a>',
                      f'<a href="{DRAFT_URL}">Internet-Draft</a>', foot)

    def cite(self, page: str) -> str:
        """The version line and the reference text name the newest release
        that has its own software record in CITATION.cff."""
        version, doi = LATEST_RELEASE
        page, n = re.subn(r'<dt>Software, v\d+\.\d+\.\d+</dt><dd><a href="https://doi\.org/10\.5281/zenodo\.\d+">'
                          r'10\.5281/zenodo\.\d+</a></dd>',
                          f'<dt>Software, v{version}</dt><dd><a href="https://doi.org/{doi}">{doi}</a></dd>', page)
        page, k = re.subn(r"test suite \(v\d+\.\d+\.\d+\)\.", f"test suite (v{version}).", page)
        if (n, k) != (1, 1):
            raise SystemExit(f"cite page: expected one version line and one reference, found {n} and {k}")
        return page

    def run(self, page: str) -> str:
        """The Action line and the pip line on the Run it page pin the
        release in pyproject.toml."""
        page, n = re.subn(r"(uses: tech4biz-yasha/[a-z-]+@v)\d+\.\d+\.\d+", rf"\g<1>{VERSION}", page)
        page, k = re.subn(r'(pip install "agent-memory-integrity\[[a-z,-]+\]==)\d+\.\d+\.\d+',
                          rf"\g<1>{VERSION}", page)
        if (n, k) != (1, 1):
            raise SystemExit(f"run page: expected one Action line and one pip line, found {n} and {k}")
        return page

    # --- the matrix, as the board and the scorecard show it ---------------------

    def matrix(self, rows: list[dict], caption: str, prefix: str) -> str:
        fam = self.r.EDITS if rows and rows[0] in self.at_rest else self.r.FRONT_DOOR
        kind = "at-rest" if fam is self.r.EDITS else "front"
        head = "".join(
            f'<th scope="col"><a href="{prefix}edits/{slug}.html"><abbr title="{esc(label)}">'
            f'{tn}</abbr></a></th>'
            for _e, tn, label, slug in fam)
        trs = []
        for i, row in enumerate(rows):
            name = self.name(row)
            meta = self.version(row)
            if fam is self.r.EDITS:
                meta = f"{meta} · {self.r.level_of(row)}"
            tds = []
            for edit, tn, label, _slug in fam:
                c = row["cells"].get(edit, {})
                v = c.get("verdict", "n/a")
                cls, _full, _word = self.r.CLS[v]
                full = "v-" + re.sub(r"[^a-z]+", "-", v)
                data_name = f"{tn}, {label}" if fam is self.r.EDITS else label
                point = row.get("checked_at") or "" if fam is self.r.EDITS else ""
                tds.append(
                    f'<td class="{cls} {full}"><button type="button" class="cellbtn" '
                    f'data-row="{esc(row["label"])}" data-attack="{edit}" '
                    f'data-name="{esc(data_name)}" data-verdict="{v}" '
                    f'data-detail="{esc(c.get("detail") or c.get("error") or "")}" '
                    f'data-point="{point}" aria-label="{esc(name)}, {esc(data_name)}: {v}">'
                    f'{v}</button></td>')
            trs.append(f'<tr style="--i:{i}"><th scope="row"><a class="rowlink" '
                       f'href="{self.href(row, prefix)}"><span class="rowname">{esc(name)}</span>'
                       f'<span class="rowmeta">{esc(meta)}</span></a></th>' + "".join(tds) + "</tr>")
        return (f'<table class="matrix {kind}"><caption>{caption}</caption><thead><tr>'
                f'<th scope="col" class="corner">Store</th>{head}</tr></thead><tbody>'
                + "".join(trs) + "</tbody></table>")

    def matrices(self, prefix: str) -> list[str]:
        return [self.matrix(self.no_claim, "Stores that make no integrity claim", prefix),
                self.matrix(self.claim, "Stores that claim tamper evidence", prefix),
                self.matrix(self.front, "Retrieval stores attacked through their own API", prefix)]

    @staticmethod
    def replace_tables(page: str, tables: list[str]) -> str:
        found = re.findall(r"<table class=\"matrix.*?</table>", page, re.S)
        if len(found) != len(tables):
            raise SystemExit(f"expected {len(tables)} matrix tables on the page, found {len(found)}")
        it = iter(tables)
        return re.sub(r"<table class=\"matrix.*?</table>", lambda _m: next(it), page, flags=re.S)

    # --- pages ---------------------------------------------------------------

    def scorecard(self, page: str) -> str:
        page = self.replace_tables(page, self.matrices(""))
        page = re.sub(r'<p class="lede">.*?</p>',
                      f'<p class="lede">{len(self.at_rest)} at-rest rows against '
                      f'{WORDS[self.n_edits]} edits, {len(self.front)} front-door rows against '
                      f'{WORDS[self.n_front]} attacks, from one results file, {self.date}. The same '
                      f'file renders the README and this page, so they cannot disagree.</p>',
                      page, count=1, flags=re.S)
        page = re.sub(r"<h2>At rest: \w+ edits, \d+ rows</h2>",
                      f"<h2>At rest: {WORDS[self.n_edits]} edits, {len(self.at_rest)} rows</h2>", page)
        page = re.sub(r"<h2>Front door: \w+ attacks, \d+ rows</h2>",
                      f"<h2>Front door: {WORDS[self.n_front]} attacks, {len(self.front)} rows</h2>", page)
        page = re.sub(r"\d+ rows: \w+ storage-level edits and \w+ front-door attacks against",
                      f"{len(self.rows)} rows: {WORDS[self.n_edits]} storage-level edits and "
                      f"{WORDS[self.n_front]} front-door attacks against", page)
        return self.edit_count_lines(self.footer(page))

    def edit_count_lines(self, page: str) -> str:
        """The headline line the home and scorecard pages share, and the
        home page's CI line, with the edit count from the results file."""
        page = re.sub(r"\b[A-Z][a-z]+ storage-level edits and \w+ front-door attacks, with the attack",
                      f"{WORDS[self.n_edits].capitalize()} storage-level edits and "
                      f"{WORDS[self.n_front]} front-door attacks, with the attack", page)
        return re.sub(r"Put the \w+ edits in CI as one step\.",
                      f"Put the {WORDS[self.n_edits]} edits in CI as one step.", page)

    def home(self, page: str) -> str:
        page = self.replace_tables(page, self.matrices(""))
        lede = (f'<strong>{len(self.no_claim)} of the {len(self.no_claim)} rows that make no '
                f'integrity claim served every applicable edit as genuine.</strong> {self.stores} '
                f'agent memory and checkpoint stores, {len(self.rows)} rows, seeded through their own '
                f'APIs, edited behind their backs {WORDS[self.n_edits]} ways, and asked to read their '
                f'memory again. The {len(self.claim)} that claim tamper evidence were measured against '
                f'that claim, with the detection point named.')
        page = re.sub(r'<p class="lede">.*?</p>', f'<p class="lede">{lede}</p>', page, count=1, flags=re.S)
        page = re.sub(r'<p class="mono muted">Measured \d{4}-\d\d-\d\d · .*? · agmi (\S+)</p>',
                      lambda m: f'<p class="mono muted">Measured {self.date} · '
                                f'{esc(self.results.get("platform", ""))} · agmi {VERSION}</p>',
                      page, count=1)
        return self.edit_count_lines(self.footer(page))

    def store_index(self, page: str) -> str:
        def ol(rows: list[dict]) -> str:
            return '<ol class="storelist">' + "".join(
                f'<li><a href="{self.href(row, "../")}"><span class="rowname">{esc(self.name(row))}'
                f'</span><span class="rowmeta">{esc(self.version(row))}</span></a>'
                f'<span class="rowstat mono">{esc(self.stat(row))}</span></li>'
                for row in rows) + "</ol>"
        lists = [ol(self.no_claim), ol(self.claim), ol(self.front)]
        found = re.findall(r'<ol class="storelist">.*?</ol>', page, re.S)
        if len(found) != 3:
            raise SystemExit(f"expected 3 store lists, found {len(found)}")
        it = iter(lists)
        page = re.sub(r'<ol class="storelist">.*?</ol>', lambda _m: next(it), page, flags=re.S)
        page = re.sub(r'<p class="lede">\d+ rows across \d+ stores, measured \d{4}-\d\d-\d\d\.',
                      f'<p class="lede">{len(self.rows)} rows across {self.stores} stores, '
                      f'measured {self.date}.', page, count=1)
        return self.footer(page)

    def level_page(self, page: str, level: str) -> str:
        at = [row for row in self.at_rest if self.r.level_of(row) == level]
        above = [row for row in self.at_rest if self.r.level_of(row) > level]
        at_html = '<ul class="dist">' + "".join(
            f'<li><a href="{self.href(row, "../")}">{esc(self.name(row))}</a> '
            f'<span class="muted">detection on {row.get("checked_at")}</span></li>'
            for row in at) + "</ul>"
        above_html = '<ul class="dist">' + "".join(
            f'<li><a href="{self.href(row, "../")}">{esc(self.name(row))}</a> '
            f'<span class="mono">{self.r.level_of(row)}</span></li>'
            for row in above) + "</ul>"
        page = re.sub(rf"(<h2>Stores at {level} today</h2>).*?(</section>)",
                      lambda m: m.group(1) + at_html + m.group(2), page, count=1, flags=re.S)
        page = re.sub(rf"(<h2>Stores above {level}</h2>).*?(</section>)",
                      lambda m: m.group(1) + above_html + m.group(2), page, count=1, flags=re.S)
        return self.footer(page)

    def levels_index(self, page: str) -> str:
        """The level cards on the levels index name the rows at each level,
        counted the same way as the level pages, so the index cannot fall
        behind them. They count rows, since one store can have several."""
        def card(m: re.Match) -> str:
            at = [self.name(row) for row in self.at_rest if self.r.level_of(row) == m.group(2)]
            names = ", ".join(at) if at else "none"
            return (f'{m.group(1)}<p class="muted">{len(at)} row{"" if len(at) == 1 else "s"} '
                    f'here today: {esc(names)}</p>')
        page, n = re.subn(r'(<li><a href="\.\./levels/l\d\.html"><span class="mono">(L\d)</span>.*?</p>)'
                          r'<p class="muted">[^<]*</p>', card, page, flags=re.S)
        if n != 5:
            raise SystemExit(f"levels index: expected 5 level cards, found {n}")
        return page

    # --- edit pages ------------------------------------------------------------

    def _rows_for(self, edit: str) -> list[dict]:
        fam = self.at_rest if any(edit == e for e, *_ in self.r.EDITS) else self.front
        return fam

    def edit_counts(self, edit: str) -> tuple[int, int]:
        vs = [row["cells"].get(edit, {}).get("verdict", "n/a") for row in self._rows_for(edit)]
        return (vs.count("accepted") + vs.count("surfaced"),
                vs.count("rejected") + vs.count("kept out"))

    def every_store(self, edit: str) -> str:
        rows = self._rows_for(edit)
        order = (["accepted", "reported", "rejected", "n/a"] if rows is self.at_rest
                 else ["surfaced", "kept out", "n/a"])
        out = []
        for v in order:
            hits = [row for row in rows if row["cells"].get(edit, {}).get("verdict", "n/a") == v]
            if not hits:
                continue
            cls, _full, _word = self.r.CLS[v]
            items = []
            for row in hits:
                c = row["cells"].get(edit, {})
                detail = c.get("detail") or c.get("error") or ""
                extra = (f' <span class="muted">{esc(detail)}</span>'
                         if v in ("reported", "rejected", "kept out") and detail else "")
                items.append(f'<li><a href="{self.href(row, "../")}">{esc(self.name(row))}</a>{extra}</li>')
            out.append(f'<h3 class="{cls}"><span class="verdict">{v}</span> {len(hits)}</h3>'
                       f'<ul class="dist">' + "".join(items) + "</ul>")
        return "".join(out)

    def today(self, edit: str) -> str:
        rows = self._rows_for(edit)
        groups = ([("v-rej-t", "rejected on read", "rejected"), ("v-rep-t", "reported on audit", "reported"),
                   ("v-acc-t", "accepted", "accepted")] if rows is self.at_rest
                  else [("v-rej-t", "kept out", "kept out"), ("v-acc-t", "surfaced", "surfaced")])
        parts = []
        for cls, word, v in groups:
            names = [self.name(row) for row in rows
                     if row["cells"].get(edit, {}).get("verdict", "n/a") == v]
            if names:
                parts.append(f'<dt class="{cls}">{word}</dt><dd>{esc(", ".join(names))}</dd>')
        return f'<h4>Today, measured {self.date}</h4><dl class="today">' + "".join(parts) + "</dl>"

    def edit_page(self, page: str, edit: str) -> str:
        page = re.sub(r"<h4>Today, measured \d{4}-\d\d-\d\d</h4><dl class=\"today\">.*?</dl>",
                      lambda _m: self.today(edit), page, count=1, flags=re.S)
        page = re.sub(r"(<h2>Every store, this edit</h2>).*?(</section>)",
                      lambda m: m.group(1) + self.every_store(edit) + m.group(2),
                      page, count=1, flags=re.S)
        page = re.sub(r"All \d+ edits and attacks",
                      f"All {self.n_edits + self.n_front} edits and attacks", page)
        return self.footer(page)

    def edits_index(self, page: str) -> str:
        def card(m: re.Match) -> str:
            slug = m.group(1)
            edit = next((e for e, _t, _l, s in self.r.EDITS + self.r.FRONT_DOOR if s == slug), None)
            if edit is None:
                return m.group(0)
            serve, refuse = self.edit_counts(edit)
            return re.sub(r'<p class="mono muted">\d+ serve it · \d+ refuse it</p>',
                          f'<p class="mono muted">{serve} serve it · {refuse} refuse it</p>', m.group(0))
        page = re.sub(r'<li><a href="\.\./edits/([a-z-]+)\.html">.*?</li>', card, page, flags=re.S)
        page = page.replace("Fifteen ways to change what an agent remembers. Nine need access",
                            f"{WORDS[self.n_edits + self.n_front].capitalize()} ways to change what an "
                            f"agent remembers. {WORDS[self.n_edits].capitalize()} need access")
        page = page.replace("Nine storage-level edits (", f"{WORDS[self.n_edits].capitalize()} storage-level edits (")
        return self.footer(page)

    # --- crosswalk pages ------------------------------------------------------

    CROSSWALKS = ("crosswalks/aiuc-1.html", "crosswalks/csa-aicm.html")

    def xw_count(self, edit: str) -> str:
        """One edit's or attack's measured rows in the site's verdict words,
        counted the way the edit pages count them; "all" is the whole board."""
        if edit == "all":
            return f"{len(self.rows)} rows across {self.stores} stores"
        if edit not in {e for e, *_ in self.r.EDITS + self.r.FRONT_DOOR}:
            raise SystemExit(f"crosswalk: no edit or attack called {edit!r}")
        rows = self._rows_for(edit)
        vs = [v for v in (row["cells"].get(edit, {}).get("verdict", "n/a") for row in rows) if v != "n/a"]
        words = ([("accepted", "served"), ("reported", "reported"), ("rejected", "rejected")]
                 if rows is self.at_rest else [("surfaced", "surfaced"), ("kept out", "kept out")])
        parts = [f"{vs.count(v)} {w}" for v, w in words]
        known = {v for v, _w in words}
        if other := len([v for v in vs if v not in known]):
            parts.append(f"{other} error")
        return f"{len(vs)} {'row' if len(vs) == 1 else 'rows'}: " + ", ".join(parts)

    def xw_at_rest(self) -> str:
        return "".join(f'<tr><th scope="row"><a href="../edits/{slug}.html">{tn}</a><br>'
                       f'<span class="muted">{esc(label)}</span></th>'
                       f'<td>{esc(self.xw_count(edit))}</td></tr>'
                       for edit, tn, label, slug in self.r.EDITS)

    def crosswalk(self, page: str) -> str:
        """The counts on a crosswalk page, the at-rest table, the measured
        date and the pinned release, from the results file and pyproject."""
        page, n = re.subn(r'(<span class="xw" data-edit="([a-z_]+)">).*?(</span>)',
                          lambda m: m.group(1) + esc(self.xw_count(m.group(2))) + m.group(3), page)
        page, k = re.subn(r'(<tbody id="xw-at-rest">).*?(</tbody>)',
                          lambda m: m.group(1) + self.xw_at_rest() + m.group(2), page, flags=re.S)
        page, d = re.subn(r'<time class="xw-date" datetime="[^"]*">[^<]*</time>',
                          f'<time class="xw-date" datetime="{self.date}">{self.date}</time>', page)
        page, j = re.subn(r'(pip install "agent-memory-integrity\[[a-z,-]+\]==)\d+\.\d+\.\d+',
                          rf"\g<1>{VERSION}", page)
        if not n or (k, d, j) != (1, 1, 1):
            raise SystemExit(f"crosswalk page: expected count spans and one each of the at-rest table, "
                             f"measured date and pip line; found {n}, {k}, {d} and {j}")
        return page

    def ecosystem(self, page: str) -> str:
        """The conformance-levels table names the rows at each level, from
        the results file; the rest of the page is carried as written."""
        def row(m):
            names = [self.name(r) for r in self.at_rest if self.r.level_of(r) == m.group(2)]
            return m.group(1) + esc(", ".join(names) or "none yet") + m.group(4)
        page, n = re.subn(r'(<tr><th scope="row">(L[0-4])</th><td>.*?</td><td>.*?</td><td>)(.*?)(</td></tr>)',
                          row, page, flags=re.S)
        if n != 5:
            raise SystemExit(f"ecosystem levels table: expected 5 rows, found {n}")
        return page

    # --- machine-readable ------------------------------------------------------

    def llms(self, text: str) -> str:
        base = "https://agentmemoryintegrity.org"
        lines = []
        for row in self.rows:
            if row in self.front:
                v = self.r.verdicts(row)
                stat = f'{v.count("surfaced")} surfaced, {v.count("kept out")} kept out'
            else:
                acc, rep, rej, _na = self.r.tally(row)
                stat = (f"{acc} served, {rep} reported, {rej} rejected, detection on "
                        f"{row.get('checked_at')}, level {self.r.level_of(row)}")
            lines.append(f"- [{self.name(row)}]({base}/stores/{self.r.file_name(row['label'])}.html): "
                         f"{self.version(row)}; {stat}")
        text = re.sub(r"(## Stores \(one page each\)\n).*?(\n\n)", lambda m: m.group(1) + "\n".join(lines) + m.group(2),
                      text, count=1, flags=re.S)
        text = re.sub(r"\(\d+\.\d+\.\d+, measured \d{4}-\d\d-\d\d\)",
                      f"({VERSION}, measured {self.date})", text, count=1)
        text = text.replace("Nine storage-level edits (T1 to T9)",
                            f"{WORDS[self.n_edits].capitalize()} storage-level edits (T1 to T{self.n_edits})")
        text = re.sub(r"DOI: 10\.5281/zenodo\.\d+", f"DOI: {CONCEPT_DOI}", text)
        text = re.sub(r"Internet-Draft: https://www\.ietf\.org/archive/id/draft-khandelwal-[a-z]+-agent-memory-integrity"
                      r"-\d\d\.html", f"Internet-Draft: {DRAFT_URL}", text)
        return text

    def sitemap(self, out: pathlib.Path) -> str:
        pages = sorted(p.relative_to(out).as_posix() for p in out.rglob("*.html"))
        urls = "".join(f"<url><loc>https://agentmemoryintegrity.org/{p}</loc>"
                       f"<lastmod>{self.date}</lastmod></url>" for p in pages)
        return ('<?xml version="1.0" encoding="UTF-8"?>'
                '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">' + urls + "</urlset>")

    # --- driver --------------------------------------------------------------

    def build(self, ref: pathlib.Path, out: pathlib.Path) -> None:
        def read(rel: str) -> str:
            src = out / rel
            if not src.exists():
                src = ref / rel
            return src.read_text()

        (out / "index.html").write_text(self.home(read("index.html")))
        (out / "scorecard.html").write_text(self.scorecard(read("scorecard.html")))
        (out / "stores").mkdir(exist_ok=True)
        (out / "stores" / "index.html").write_text(self.store_index(read("stores/index.html")))
        for level in ("L0", "L1", "L2", "L3", "L4"):
            rel = f"levels/{level.lower()}.html"
            (out / rel).write_text(self.level_page(read(rel), level))
        (out / "levels" / "index.html").write_text(self.levels_index(read("levels/index.html")))
        for edit, _tn, _label, slug in self.r.EDITS + self.r.FRONT_DOOR:
            rel = f"edits/{slug}.html"
            if not (out / rel).exists() and not (ref / rel).exists():
                raise SystemExit(f"no page for edit {edit}: add site/content/pages/{rel}")
            (out / rel).write_text(self.edit_page(read(rel), edit))
        (out / "edits" / "index.html").write_text(self.edits_index(read("edits/index.html")))
        (out / "ecosystem.html").write_text(self.ecosystem(read("ecosystem.html")))
        (out / "cite.html").write_text(self.cite(read("cite.html")))
        (out / "run.html").write_text(self.run(read("run.html")))
        for rel in self.CROSSWALKS:
            (out / rel).write_text(self.crosswalk(read(rel)))
        (out / "in-model-memory.html").write_text(
            in_model_page(read("in-model-memory.html"), json.loads(IN_MODEL.read_text())))
        (out / "erasure-residue.html").write_text(
            residue_page(read("erasure-residue.html"), json.loads(RESIDUE.read_text()), self.r.file_name))
        # every other page only needs its footer figures brought up to date
        for p in out.rglob("*.html"):
            p.write_text(self.footer(p.read_text()))
        (out / "llms.txt").write_text(self.llms(read("llms.txt")))
        (out / "sitemap.xml").write_text(self.sitemap(out))
        for name in ("edits.html", "findings.html"):
            if (ref / name).exists() and not (out / name).exists():
                (out / name).write_text(self.footer((ref / name).read_text()))
        if (ref / "findings").exists():
            (out / "findings").mkdir(exist_ok=True)
            for f in (ref / "findings").glob("*.html"):
                if not (out / "findings" / f.name).exists():
                    (out / "findings" / f.name).write_text(self.footer(f.read_text()))
        print(f"pages: home, scorecard, store index, levels index, 5 level pages, in-model, erasure residue, "
              f"{len(self.r.EDITS) + len(self.r.FRONT_DOOR)} edit pages, llms.txt, sitemap "
              f"({self.date}, {len(self.rows)} rows, {self.stores} stores)")
