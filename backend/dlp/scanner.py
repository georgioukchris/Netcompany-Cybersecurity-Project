"""
NexGuard - local, deterministic sensitive-data scanner.

Design
------
1. The prompt is normalised before matching (zero-width characters removed,
   full-width digits/letters folded, accents stripped, Cyrillic/Armenian/Latin
   look-alike letters folded) so simple evasion tricks do not bypass detection.
   Every normalised character maps back to an index in the original text, so
   redaction is always applied to the ORIGINAL prompt.
2. Detectors produce spans. Overlapping spans are resolved by priority
   (more specific detector wins, e.g. IBAN beats AMKA on the same digits).
3. The scanner never returns matched values - only types, severities, counts
   and the positions (entities) of sensitive values, so the caller can replace
   them with reversible pseudonyms such as [PERSON_001].

These are heuristics: they raise the bar a lot, but they are not a guarantee.

Modules: normalise.py (step 1), detectors.py (the detector table) + validators.py (checksums),
encodings.py (base64 / hex / percent / HTML-entity blobs); this file runs them (views, spans, overlap
resolution, the result). Public entry point: scan_prompt().
"""
from __future__ import annotations

import bisect
import re
from collections.abc import Callable
from typing import Any

from dlp import injection
from dlp.detectors import (DETECTORS, LINE_TYPES, NAME_ANCHORS, NAME_RE, NAME_STOPWORDS,
                           SENSITIVE_TYPES, SOURCE_CODE_PATTERN, TOKEN_PREFIX, is_generic_question)
from dlp.encodings import ENCODED_BLOB_DECODERS, ENCODED_SECRET_TYPES, MAX_B64_BLOBS, MAX_B64_LEN
from dlp.normalise import count_obfuscation, latin_view, normalise, skel
from dlp.validators import afm_ok, amka_ok, luhn_ok


# --------------------------------------------------------------------------
# Scan
# --------------------------------------------------------------------------
_TOKEN_CHARS = r"A-Za-z0-9_\-"  # noqa: S105 - a regex character class, not a secret
# Pieces that split one secret over several lines / string literals:
#   sk-proj-abc\n   def      "sk-proj-abc" + "def"      sk-proj-abc\<newline>def
_JOIN_RE = re.compile(
    r"(?<=[" + _TOKEN_CHARS + r"./+=])(?:[ ]*\\?\n[ \n]*|[\"'][ ]*\+?[ \n]*\+?[ ]*[\"'])(?=[" + _TOKEN_CHARS + r"./+=])")


_PLACEHOLDER_RE = re.compile(r"\[(?:REMOVED_[A-Z_]{2,40}|[A-Z_]{2,40}_\d{3,4})\][.,;:!?)]*")


def _build_views(cased: str, index_map: list[int]) -> dict[str, tuple[str, list[int]]]:
    """Detection views. Each is (text, map) where map[i] is the ORIGINAL-text index of text[i]."""
    latin = latin_view(cased)
    drop = bytearray(len(latin))
    for m in _JOIN_RE.finditer(latin):
        for k in range(m.start(), m.end()):
            drop[k] = 1
    keep = [k for k in range(len(latin)) if not drop[k]]
    joined = "".join(latin[k] for k in keep)
    return {
        "cased": (cased, index_map),
        "latin": (latin, index_map),
        "joined": (joined, [index_map[k] for k in keep]),
        "reversed": (latin[::-1], index_map[::-1]),
    }


def _orig_span(view_map: list[int], start: int, end: int) -> tuple[int, int]:
    a, b = view_map[start], view_map[end - 1]
    return min(a, b), max(a, b) + 1


# ---- Numbers written with separators / one digit at a time ("4111/1111/1111/1111",
# "0 9 4 0 1 4 2 0 1", "4,1,1,1,..."). Validated with Luhn / ΑΦΜ checksum so that phone
# numbers, dates and amounts are not flagged.
_DIGIT_SEPS = set(" /\\.,-_|:;·•*+")
_CARD_GROUP_SEPS = set("/\\._|:·•*+")      # space/dash card groups are covered by the main regex


def _digit_runs(cased: str):
    n, i = len(cased), 0
    while i < n:
        if not cased[i].isdigit() or (i > 0 and cased[i - 1].isalpha()):
            i += 1
            continue
        pos, groups, cur, seps, j = [], [], 0, set(), i
        while j < n and len(pos) <= 40:
            c = cased[j]
            if c.isdigit():
                pos.append(j)
                cur += 1
                j += 1
                continue
            k = j
            while k < n and k - j < 2 and cased[k] in _DIGIT_SEPS:
                k += 1
            if k > j and k < n and cased[k].isdigit():
                groups.append(cur)
                cur = 0
                seps.update(cased[j:k])
                j = k
                continue
            break
        groups.append(cur)
        if j < n and cased[j].isalpha():           # part of a word / code such as AB1234X
            i = pos[-1] + 1
            continue
        yield "".join(cased[p] for p in pos), pos, groups, seps
        i = pos[-1] + 1


def _digit_run_candidates(cased: str, index_map: list[int]) -> list[dict[str, Any]]:
    out = []
    for digits, pos, groups, seps in _digit_runs(cased):
        if len(groups) < 2:          # contiguous numbers are handled by the regex detectors
            continue
        one_by_one = all(g == 1 for g in groups)
        card_style = all(g == 4 for g in groups[:-1]) and 1 <= groups[-1] <= 4 and seps and seps <= _CARD_GROUP_SEPS
        typ, sev, pr = None, "", 0
        if 13 <= len(digits) <= 19 and luhn_ok(digits) and (one_by_one or card_style):
            typ, sev, pr = "CREDIT_CARD", "critical", 88
        elif len(digits) == 9 and afm_ok(digits) and (one_by_one or groups == [3, 3, 3]):
            typ, sev, pr = "AFM", "high", 83
        elif len(digits) == 11 and amka_ok(digits) and one_by_one:
            typ, sev, pr = "AMKA", "high", 82
        if typ:
            out.append({"type": typ, "severity": sev, "priority": pr,
                        "start": index_map[pos[0]], "end": index_map[pos[-1]] + 1})
    return out


def _views_for(det: dict[str, Any], views: dict, skeleton: str, cased: str, index_map: list[int]):
    """(text to match, its index map, text the value is read from) for each view the detector runs on."""
    if det["target"] == "skeleton":
        return [(skeleton, index_map, cased)]
    return [(views[name][0], views[name][1], views[name][0]) for name in (det["target"], *det.get("extra_views", ()))]


def _match_span(det: dict[str, Any], m: re.Match, text: str, value_text: str, skeleton: str) -> tuple[int, int] | None:
    """The span a detector match stands for in its view, or None when the match is not a finding."""
    start, end = m.span(det["group"]) if det.get("group") else m.span()
    if start < 0 or end <= start:
        return None
    context_re = det.get("context_re")
    if context_re is not None and not context_re.search(skeleton[max(0, start - det.get("proximity", 300)): end + 80]):
        return None
    if det.get("whole_line"):
        # Linear-time "whole line" match: find the keyword, then expand to the line.
        ls = text.rfind("\n", 0, start) + 1
        le = text.find("\n", end)
        start, end = ls, (len(text) if le == -1 else le)
        if is_generic_question(skeleton[start:end]):
            return None
    value = value_text[start:end]
    if not value.strip() or _PLACEHOLDER_RE.fullmatch(value.strip()):
        return None                     # our own placeholders ([REMOVED_PASSWORD], [AFM_001]) are not values
    validator: Callable[[str], bool] | None = det.get("validator")
    if validator and not validator(value):
        return None
    if det.get("trim"):
        keep = det["trim"](value)
        if not keep:
            return None
        end = start + keep
    while start < end and value_text[start].isspace():          # tidy redaction: no surrounding spaces
        start += 1
    while end > start and value_text[end - 1].isspace():
        end -= 1
    return (start, end) if end > start else None


def _detector_candidates(cased: str, skeleton: str, index_map: list[int], only_types: set[str] | None) -> list[dict[str, Any]]:
    views = _build_views(cased, index_map)
    candidates = []
    for det in DETECTORS:
        if only_types is not None and det["type"] not in only_types:
            continue
        for text, vmap, value_text in _views_for(det, views, skeleton, cased, index_map):
            for m in det["compiled"].finditer(text):
                span = _match_span(det, m, text, value_text, skeleton)
                if span:
                    orig_start, orig_end = _orig_span(vmap, *span)
                    candidates.append({"type": det["type"], "severity": det["severity"],
                                       "priority": det["priority"], "start": orig_start, "end": orig_end})
    return candidates


def _name_candidates(cased: str, index_map: list[int], candidates: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Names on the same line as (or the line just before) an identifier / contact detail."""
    newlines = [i for i, ch in enumerate(cased) if ch == "\n"]
    orig_to_norm = {o: n for n, o in enumerate(index_map)}
    anchor_lines = set()
    for c in candidates:
        if c["type"] in NAME_ANCHORS:
            ln = bisect.bisect_left(newlines, orig_to_norm.get(c["start"], 0))
            anchor_lines.update({ln, ln - 1})
    names = []
    for m in NAME_RE.finditer(cased) if anchor_lines else ():
        if bisect.bisect_left(newlines, m.start()) not in anchor_lines:
            continue
        if any(skel(w) in NAME_STOPWORDS for w in re.split(r"[ \-]", m.group())):
            continue
        if cased[m.end():m.end() + 3].lstrip().startswith(":"):   # it is a label, not a name
            continue
        names.append({"type": "PERSON_NAME", "severity": "medium", "priority": 52,
                      "start": index_map[m.start()], "end": index_map[m.end() - 1] + 1})
    return names


def _resolve_overlaps(candidates: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Higher priority first, then longer spans; keep non-overlapping ones (O(n log n) interval check).
    A line-level category (health, confidential) overlapped by a stronger span is still counted ("shadow")."""
    candidates = sorted(candidates, key=lambda c: (-c["priority"], -(c["end"] - c["start"])))
    starts: list[int] = []
    ends: list[int] = []
    chosen: list[dict[str, Any]] = []
    seen: dict[str, list[tuple[int, int]]] = {}
    for c in candidates:
        s0, e0 = c["start"], c["end"]
        k = bisect.bisect_left(starts, e0)            # kept spans are disjoint, so ends grow with starts
        if k > 0 and ends[k - 1] > s0:
            if c["type"] in LINE_TYPES and not any(s0 < e and s < e0 for s, e in seen.get(c["type"], [])):
                seen.setdefault(c["type"], []).append((s0, e0))
                chosen.append({**c, "shadow": True})
            continue
        k = bisect.bisect_left(starts, s0)
        starts.insert(k, s0)
        ends.insert(k, e0)
        chosen.append(c)
        seen.setdefault(c["type"], []).append((s0, e0))
    return chosen


def _collect_spans(cased: str, skeleton: str, index_map: list[int],
                   only_types: set[str] | None = None) -> list[dict[str, Any]]:
    candidates = _detector_candidates(cased, skeleton, index_map, only_types)
    if only_types is None or only_types & {"CREDIT_CARD", "AFM", "AMKA"}:
        candidates += [c for c in _digit_run_candidates(cased, index_map)
                       if only_types is None or c["type"] in only_types]
    if only_types is None:
        candidates += _base64_candidates(cased, index_map)
        candidates += _name_candidates(cased, index_map, candidates)
    return _resolve_overlaps(candidates)


def _base64_candidates(cased: str, index_map: list[int]) -> list[dict[str, Any]]:
    """Encoded blobs (base64 and the other ENCODED_BLOB_DECODERS) that decode to a protected value."""
    out = []
    for _name, pattern, decode in ENCODED_BLOB_DECODERS:
        inspected = 0
        for m in pattern.finditer(cased):
            blob = m.group()
            if len(blob) < 20 or len(blob) > MAX_B64_LEN:
                continue
            decoded = decode(blob)
            if not decoded or decoded == blob:
                continue
            if sum(ch.isprintable() or ch in "\n\r\t" for ch in decoded) / len(decoded) < 0.9:
                continue
            # Only blobs that really decode to text count towards the bound, so ordinary long words
            # placed in front cannot push an encoded secret past it.
            inspected += 1
            if inspected > MAX_B64_BLOBS:
                break
            dc, ds, dmap = normalise(decoded)
            inner = [c for c in _collect_spans(dc, ds, dmap, only_types=ENCODED_SECRET_TYPES) if not c.get("shadow")]
            inner = [c for c in inner if not (c["type"] == "PASSWORD" and c["priority"] < 90)]
            if inner:
                best = max(inner, key=lambda c: (SEVERITY_RANK[c["severity"]], c["priority"]))
                out.append({"type": best["type"], "severity": best["severity"], "priority": 96,
                            "start": index_map[m.start()], "end": index_map[m.end() - 1] + 1})
    return out


SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


# Hard ceiling for one scan call (the API applies stricter per-endpoint limits).
MAX_SCAN_CHARS = 200_000


class ScanInputTooLarge(ValueError):
    pass


def scan_prompt(prompt: str) -> dict[str, Any]:
    """Scan locally; never return matched values or persist raw prompt text."""
    if len(prompt) > MAX_SCAN_CHARS:
        raise ScanInputTooLarge(f"input exceeds {MAX_SCAN_CHARS} characters")
    cased, skeleton, index_map = normalise(prompt)
    spans = _collect_spans(cased, skeleton, index_map)

    # Aggregate findings by type
    agg: dict[str, dict[str, Any]] = {}
    for s in spans:
        f = agg.setdefault(s["type"], {"type": s["type"], "severity": s["severity"], "count": 0})
        f["count"] += 1
        if SEVERITY_RANK[s["severity"]] > SEVERITY_RANK[f["severity"]]:
            f["severity"] = s["severity"]
    findings = sorted(agg.values(), key=lambda f: (-SEVERITY_RANK[f["severity"]], f["type"]))

    # Positions of every value to hide (skip "shadow" spans inside other spans).
    # Offsets are Unicode code points in the ORIGINAL prompt. Values are not returned:
    # the caller already holds the text and builds its own reversible mapping.
    entities = sorted(
        ({"type": s["type"], "token_type": TOKEN_PREFIX.get(s["type"], s["type"]),
          "start": s["start"], "end": s["end"]}
         for s in spans if not s.get("shadow")),
        key=lambda e: e["start"],
    )

    # Irreversible fallback (used for AI responses and legacy clients).
    redacted = prompt
    for e in reversed(entities):
        redacted = redacted[:e["start"]] + f"[REDACTED:{e['type']}]" + redacted[e["end"]:]

    # Weighted signals (injection.py); the finding counts the distinct signals, the result names them.
    injection_signals = injection.signals(cased, skeleton)
    if injection_signals:
        findings.append({"type": "PROMPT_INJECTION", "severity": "high", "count": len(injection_signals)})

    hidden = count_obfuscation(prompt)
    if hidden:
        # Invisible characters inside words/numbers: removed before detection, and reported,
        # because they are a typical way to sneak data past pattern-based DLP.
        findings.append({"type": "OBFUSCATED_TEXT", "severity": "high", "count": hidden})

    source_matches = list(SOURCE_CODE_PATTERN.finditer(cased))
    if source_matches:
        findings.append({"type": "SOURCE_CODE", "severity": "medium", "count": len(source_matches)})

    return {
        "has_sensitive_data": any(f["type"] in SENSITIVE_TYPES for f in findings),
        "findings": findings,
        "redacted_prompt": redacted,
        "entities": entities,
        "injection_signals": injection_signals,
    }
