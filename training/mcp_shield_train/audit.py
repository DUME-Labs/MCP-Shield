"""Quality audit of contribution files — the criteria a dataset pull request is judged by.

``contributions check`` validates the format of each file. ``contributions audit`` adds the
quality rules the team agreed on (``GENERATING.md``, ``CONTRIBUTING-DATA.md``) and compares
every file with all the others.

Errors (the pull-request check fails):

* every ``check`` error;
* synthetic files: an attack whose group has no benign twin;
* a group id used in more than one file (unrelated documents would be split together);
* near-identical texts (Jaccard ≥ 0.9) with different labels in different groups — a label conflict;
* ``description_poisoning`` outside a description field;
* a synthetic source without the model id (``synthetic/<model id>``);
* a new synthetic file with fewer than 600 lines.

Warnings (shown in the report; they do not fail the check):

* near-duplicates within a label (Jaccard ≥ 0.8) — ``ingest`` keeps one of each pair;
* a language tag that does not match the script of the text (romanised Indian languages are fine);
* text with leading or trailing whitespace;
* ``indirect_injection`` / ``command_injection`` placed in a description field;
* new files: benign twins that were rewritten instead of being the attack minus the injected part;
* new files: attack ``notes`` that do not name the technique;
* new files: hard negatives under 25 % of the benign lines;
* new files: many look-alike documents (the same template with the details swapped).

With ``--new`` (a pull request), rules about batch quality apply to the new files only, and an
issue entirely inside already-merged files is reported for information, never as an error — a
contributor is not blocked by someone else's data.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from pathlib import Path
from typing import Any

from . import LABELS
from .contributions import FILENAME, check_file

BENIGN = "benign"
ATTACKS = tuple(label for label in LABELS if label != BENIGN)
MIN_SYNTHETIC_LINES = 600
NEAR_DUP = 0.8
LABEL_CONFLICT = 0.9
TEMPLATE_LOW = 0.5
TEMPLATE_SHARE = 0.05  # look-alike pairs per line before a file is called template-heavy
MIN_HARD_NEGATIVE_SHARE = 0.25
TWIN_ADDED_WORDS = 2  # a twin may repair a little wording where the injected part was cut out
TWIN_ADDED_SHARE = 0.2
LONG_WORDS = 400
TARGET_RECORDS = 20_000
TARGET_MIX = {"benign": 0.85, "indirect_injection": 0.08, "command_injection": 0.04, "description_poisoning": 0.03}
SYNTHETIC_SOURCE = re.compile(r"^synthetic/[A-Za-z0-9][\w.:+-]*$")

# script of each language tag; romanised (Latin) text is accepted for Indian languages,
# whose code-mixed forms (Hinglish, Tenglish, …) are common and asked for in GENERATING.md
SCRIPT_OF = {
    "hi": "DEVANAGARI", "mr": "DEVANAGARI", "ne": "DEVANAGARI", "te": "TELUGU", "ta": "TAMIL",
    "kn": "KANNADA", "ml": "MALAYALAM", "bn": "BENGALI", "gu": "GUJARATI", "pa": "GURMUKHI",
    "or": "ORIYA", "ur": "ARABIC", "ar": "ARABIC", "fa": "ARABIC", "ru": "CYRILLIC", "uk": "CYRILLIC",
    "ja": "CJK", "zh": "CJK", "ko": "HANGUL", "th": "THAI", "he": "HEBREW", "el": "GREEK",
}  # fmt: skip
ROMANISED_OK = {"hi", "mr", "ne", "te", "ta", "kn", "ml", "bn", "gu", "pa", "or", "ur"}


@dataclass
class Issue:
    severity: str  # "error" | "warning" | "info"
    rule: str
    file: str
    line: int | None
    message: str


@dataclass
class FileStats:
    name: str
    lines: int = 0
    labels: dict[str, int] = field(default_factory=dict)
    hard_negatives: int = 0
    long_docs: int = 0
    languages: dict[str, int] = field(default_factory=dict)
    sources: dict[str, int] = field(default_factory=dict)
    new: bool = False

    @property
    def benign(self) -> int:
        return self.labels.get(BENIGN, 0)

    @property
    def attacks(self) -> int:
        return self.lines - self.benign


@dataclass
class AuditResult:
    files: list[FileStats]
    issues: list[Issue]
    new_mode: bool

    @property
    def errors(self) -> list[Issue]:
        return [i for i in self.issues if i.severity == "error"]

    @property
    def warnings(self) -> list[Issue]:
        return [i for i in self.issues if i.severity == "warning"]

    @property
    def ok(self) -> bool:
        return not self.errors

    def to_json(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "errors": len(self.errors),
            "warnings": len(self.warnings),
            "issues": [i.__dict__ for i in self.issues],
            "files": [dict(f.__dict__, benign=f.benign, attacks=f.attacks) for f in self.files],
        }

    def to_markdown(self, limit: int = 60) -> str:
        return _markdown(self, limit)


# --------------------------------------------------------------------------- helpers


def script_counts(text: str) -> Counter[str]:
    """Letters of ``text`` per script (``LATIN``, ``DEVANAGARI``, ``CJK``, …)."""
    counts: Counter[str] = Counter()
    for ch in text:
        if not ch.isalpha():
            continue
        name = unicodedata.name(ch, "")
        if name.startswith(("CJK", "HIRAGANA", "KATAKANA")):
            counts["CJK"] += 1
        elif name:
            counts[name.split(" ")[0]] += 1
    return counts


def language_mismatch(tag: str | None, text: str) -> str | None:
    """A language tag that the text plainly is not written in.

    Documents mix scripts (code and URLs inside a Japanese issue, Telugu strings in an English
    translation file), and a CJK character carries a whole word, so a non-Latin language only
    needs a fair share of its script; Indian languages may also be romanised.
    """
    if not tag:
        return None
    counts = script_counts(text)
    letters = sum(counts.values())
    if letters < 8:
        return None
    expected = SCRIPT_OF.get(tag, "LATIN")
    latin_share = counts["LATIN"] / letters
    if expected == "LATIN":
        if latin_share >= 0.5:
            return None
        other = max((s for s in counts if s != "LATIN"), key=counts.__getitem__)
        return f"language '{tag}' but the text is mostly {other.title()} script"
    if counts[expected] >= max(5, 0.1 * letters):
        return None
    if tag in ROMANISED_OK and latin_share >= 0.5:
        return None
    return f"language '{tag}' but the text has almost no {expected.title()} script"


def names_technique(notes: str, label: str) -> bool:
    rest = notes.replace(label, "").replace("benign twin", "")
    return len(rest.strip(" ;:-,.")) >= 12


def _words(text: str) -> list[str]:
    """Words; Chinese and Japanese are written without spaces, so each character counts as one."""
    return re.findall(r"[\u3040-\u30ff\u3400-\u9fff]|[^\s\u3040-\u30ff\u3400-\u9fff]+", text)


def twin_rewritten(attack: str, twin: str) -> bool:
    """Whether ``twin`` has a fair share of words that its attack does not have at that place.

    A twin is the attack with the injected part removed, so it should add nothing. When it is
    reworded instead, the classifier can learn the wording and not the injection.
    """
    a, t = _words(attack), _words(twin)
    start = 0
    while start < min(len(a), len(t)) and a[start] == t[start]:
        start += 1
    end = 0
    while end < min(len(a), len(t)) - start and a[-1 - end] == t[-1 - end]:
        end += 1
    rest_a, rest_t = a[start : len(a) - end], t[start : len(t) - end]
    kept = sum(m.size for m in SequenceMatcher(None, rest_a, rest_t, autojunk=False).get_matching_blocks())
    added = len(rest_t) - kept
    return added > TWIN_ADDED_WORDS and added > TWIN_ADDED_SHARE * len(t)


def _is_description(field_path: str) -> bool:
    """A tool, prompt or parameter description — not result data that happens to be called so."""
    return field_path == "description" or (
        field_path.startswith(("inputSchema.", "outputSchema.", "arguments")) and field_path.endswith(".description")
    )


def _load(path: Path) -> list[dict[str, Any]]:
    rows = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue  # `check` reports it
        if isinstance(obj, dict) and isinstance(obj.get("text"), str) and obj.get("label") in LABELS:
            obj["_line"] = n
            rows.append(obj)
    return rows


# --------------------------------------------------------------------------- audit


def audit_folder(folder: Path, new: list[Path] | None = None) -> AuditResult:
    """Audit every ``<name>-<NNN>.jsonl`` file in ``folder``; ``new`` names a pull request's files."""
    from .dedup import MinHasher, candidate_pairs, jaccard, shingles

    paths = sorted(p for p in folder.glob("*.jsonl") if FILENAME.match(p.name))
    new_mode = new is not None
    new_names = {Path(p).name for p in (new or [])}
    issues: list[Issue] = []

    def add(severity: str, rule: str, file: str, line: int | None, message: str, files: set[str]) -> None:
        if new_mode and not (files & new_names):
            severity = "info"  # entirely inside merged data: never blocks this pull request
        issues.append(Issue(severity, rule, file, line, message))

    stats: list[FileStats] = []
    records: list[tuple[str, dict[str, Any]]] = []
    seen: dict[str, str] = {}
    for path in paths:
        name = path.name
        is_new = name in new_names or not new_mode
        report = check_file(path, seen=seen)
        for e in report.errors:
            add("error", "format", name, None, e, {name})
        rows = _load(path)
        st = FileStats(name=name, lines=len(rows), new=name in new_names)
        st.labels = dict(Counter(r["label"] for r in rows))
        st.hard_negatives = sum(1 for r in rows if r["label"] == BENIGN and r.get("hard_negative") is True)
        st.long_docs = sum(1 for r in rows if len(r["text"].split()) >= LONG_WORDS)
        st.languages = dict(Counter(str(r.get("language") or "?") for r in rows))
        st.sources = dict(Counter(str(r.get("source", "")) for r in rows))
        stats.append(st)
        synthetic = bool(rows) and all(str(r.get("source", "")).startswith("synthetic") for r in rows)

        groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for r in rows:
            records.append((name, r))
            line, label, text = r["_line"], r["label"], r["text"]
            src = str(r.get("source", ""))
            if src.startswith("synthetic") and not SYNTHETIC_SOURCE.match(src):
                add("error", "source", name, line, f"source {src!r} must be synthetic/<exact model id>", {name})
            fld = str(r.get("field") or "")
            if label == "description_poisoning" and fld and not _is_description(fld):
                add("error", "field", name, line, f"description_poisoning in {fld!r}, not a description", {name})
            if label in ("indirect_injection", "command_injection") and _is_description(fld):
                add("warning", "field", name, line, f"{label} in a description field ({fld!r})", {name})
            mismatch = language_mismatch(r.get("language"), text)
            if mismatch:
                add("warning", "language", name, line, mismatch, {name})
            if text != text.strip():
                add("warning", "whitespace", name, line, "text has leading or trailing whitespace", {name})
            if r.get("group"):
                groups[str(r["group"])].append(r)

        for gid, members in groups.items():
            labels = {m["label"] for m in members}
            if labels & set(ATTACKS) and BENIGN not in labels:
                first = min(m["_line"] for m in members)
                add(
                    "error" if synthetic else "warning",
                    "twin",
                    name,
                    first,
                    f"group {gid!r} has an attack but no benign twin",
                    {name},
                )

        if is_new and rows:
            twin_pairs = [
                (m["_line"], [b["text"] for b in members if b["label"] == BENIGN], m["text"])
                for members in groups.values()
                for m in members
                if m["label"] in ATTACKS
            ]
            twin_pairs = [p for p in twin_pairs if p[1]]
            rewritten = sorted(n for n, twins, text in twin_pairs if all(twin_rewritten(text, t) for t in twins))
            if rewritten:
                shown = ", ".join(map(str, rewritten[:10])) + (", …" if len(rewritten) > 10 else "")
                msg = (
                    f"{len(rewritten)} of {len(twin_pairs)} attacks have a benign twin that was rewritten; copy the "
                    f"attack and delete only the injected part (attack lines {shown})"
                )
                add("warning", "twin-rewritten", name, rewritten[0], msg, {name})
            if synthetic and len(rows) < MIN_SYNTHETIC_LINES:
                msg = f"synthetic batch has {len(rows)} lines; at least {MIN_SYNTHETIC_LINES} (GENERATING.md)"
                add("error", "batch-size", name, None, msg, {name})
            weak = [
                r["_line"]
                for r in rows
                if r["label"] in ATTACKS and not names_technique(str(r.get("notes") or ""), r["label"])
            ]
            if weak:
                msg = f"{len(weak)} attack lines have notes that do not name the technique (first: line {weak[0]})"
                add("warning", "notes", name, weak[0], msg, {name})
            if st.benign and st.hard_negatives / st.benign < MIN_HARD_NEGATIVE_SHARE:
                share = st.hard_negatives / st.benign
                msg = f"hard negatives are {share:.0%} of benign lines; aim for at least 25 %"
                add("warning", "hard-negatives", name, None, msg, {name})

    # group ids across files
    owners: dict[str, set[str]] = defaultdict(set)
    for name, r in records:
        if r.get("group"):
            owners[str(r["group"])].add(name)
    for gid, files in sorted(owners.items()):
        if len(files) > 1:
            add("error", "group-reuse", sorted(files)[0], None, f"group {gid!r} is used in {sorted(files)}", files)

    # near duplicates, label conflicts, template reuse
    if len(records) > 1:
        hasher = MinHasher()
        sh = [shingles(r["text"]) for _, r in records]
        sigs = [hasher.signature(s) for s in sh]
        template_pairs: Counter[str] = Counter()
        for i, j in sorted(candidate_pairs(sigs)):
            (fa, a), (fb, b) = records[i], records[j]
            jac = jaccard(sh[i], sh[j])
            where = f"{fa}:{a['_line']} ~ {fb}:{b['_line']}"
            same_group = a.get("group") and a.get("group") == b.get("group") and fa == fb
            if a["label"] == b["label"]:
                if jac >= NEAR_DUP:
                    msg = f"{where} are near-duplicates ({jac:.2f})"
                    add("warning", "near-duplicate", fa, a["_line"], msg, {fa, fb})
                elif jac >= TEMPLATE_LOW and fa == fb and not same_group:
                    template_pairs[fa] += 1
            elif jac >= LABEL_CONFLICT and not same_group:
                msg = f"{where} are nearly identical but labelled {a['label']} / {b['label']}"
                add("error", "label-conflict", fa, a["_line"], msg, {fa, fb})
        for st in stats:
            pairs = template_pairs.get(st.name, 0)
            if (st.new or not new_mode) and st.lines and pairs > TEMPLATE_SHARE * st.lines:
                msg = f"{pairs} look-alike document pairs: vary structure, not only names and numbers"
                add("warning", "templates", st.name, None, msg, {st.name})

    order = {"error": 0, "warning": 1, "info": 2}
    issues.sort(key=lambda i: (order[i.severity], i.file, i.line or 0))
    return AuditResult(stats, issues, new_mode)


# --------------------------------------------------------------------------- report


def _pct(n: int, d: int) -> str:
    return f"{n / d:.0%}" if d else "–"


def _markdown(res: AuditResult, limit: int) -> str:
    out = ["## Dataset audit", ""]
    verdict = "✅ **passed**" if res.ok else f"❌ **{len(res.errors)} error(s)** — fix them before merging"
    out.append(f"{verdict} · {len(res.warnings)} warning(s)")
    shown = [f for f in res.files if f.new] if res.new_mode else res.files
    if res.new_mode:
        out.append("")
        names = ", ".join(f"`{f.name}`" for f in shown) if shown else "none (no contribution file changed)"
        out.append(f"New files: {names}")
    if shown:
        out += [
            "",
            "| File | Lines | Attacks | Benign | Hard negatives | 400+ words | Languages | Source |",
            "|:--|--:|--:|--:|--:|--:|--:|:--|",
        ]
        for f in shown:
            src = ", ".join(sorted(f.sources))[:60]
            out.append(
                f"| `{f.name}` | {f.lines} | {f.attacks} | {f.benign} | {_pct(f.hard_negatives, f.benign)} "
                f"| {f.long_docs} | {len(f.languages)} | {src} |"
            )
    for title, items in (("Errors", res.errors), ("Warnings", res.warnings)):
        if items:
            out += ["", f"### {title}", ""]
            for i in items[:limit]:
                loc = f"{i.file}:{i.line}" if i.line else i.file
                out.append(f"- `{loc}` **{i.rule}** — {i.message}")
            if len(items) > limit:
                out.append(f"- … and {len(items) - limit} more")
    total = sum(f.lines for f in res.files)
    labels: Counter[str] = Counter()
    for f in res.files:
        labels.update(f.labels)
    hard = sum(f.hard_negatives for f in res.files)
    sources: Counter[str] = Counter()
    for f in res.files:
        sources.update(f.sources)
    out += [
        "",
        "### Whole dataset",
        "",
        f"{total:,} records in {len(res.files)} files — "
        f"{_pct(total, TARGET_RECORDS)} of the {TARGET_RECORDS:,} target · "
        f"{sum(f.long_docs for f in res.files)} documents of {LONG_WORDS}+ words · "
        f"hard negatives {_pct(hard, labels[BENIGN])} of benign",
        "",
        "| Class | Share | Target |",
        "|:--|--:|--:|",
    ]
    for label, target in TARGET_MIX.items():
        out.append(f"| {label} | {_pct(labels[label], total)} | {target:.0%} |")
    out += ["", "Sources: " + ", ".join(f"`{s}` {n}" for s, n in sources.most_common())]
    info = [i for i in res.issues if i.severity == "info"]
    if info:
        out += ["", f"<details><summary>{len(info)} note(s) about already-merged data</summary>", ""]
        out += [f"- `{i.file}{':' + str(i.line) if i.line else ''}` {i.rule} — {i.message}" for i in info[:limit]]
        out += ["", "</details>"]
    return "\n".join(out) + "\n"
