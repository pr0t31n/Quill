"""Version ordering + CVSS v3 scoring for Quill SCA.

One comparator serves every ecosystem Quill matches (Maven, npm, Pub, SwiftURL, NVD/CPE):
  * numeric runs compare numerically            1.10 > 1.9
  * pre-release words sort below the release    1.0-rc1 < 1.0, 2.0.0-beta.2 < 2.0.0
  * other trailing letters are post-releases    OpenSSL 1.0.2k < 1.0.2zf, 1.1.1 < 1.1.1m
  * trailing zeros are insignificant            1.0 == 1.0.0, 1.0.0.Final == 1.0
Best effort by design: it is not every ecosystem's exact spec, so matches carry their evidence.
"""
from __future__ import annotations

import math
import re

_PRE = {"dev": -1, "alpha": 0, "a": 0, "beta": 1, "b": 1, "milestone": 2, "m": 2,
        "rc": 3, "cr": 3, "pre": 3, "preview": 3, "snapshot": 4}
_SINGLE_LETTER_PRE = {"a", "b", "m"}          # pre-release only when a number follows (1.0a1)
_RELEASE_WORDS = {"final", "ga", "release", "stable"}
_PRE_K, _END_K, _NUM_K, _POST_K = 0, 1, 2, 3
_TOKEN_RX = re.compile(r"\d+|[a-z]+")


def _tokens(v: str) -> list:
    s = str(v or "").strip().lower()
    s = re.sub(r"^(?:version|v)(?=\d)", "", s)
    s = s.split("+", 1)[0]
    raw = _TOKEN_RX.findall(s)
    out = []
    for i, t in enumerate(raw):
        if t.isdigit():
            out.append((_NUM_K, int(t), ""))
        elif t in _RELEASE_WORDS:
            continue
        elif t in _PRE and (t not in _SINGLE_LETTER_PRE
                            or (i + 1 < len(raw) and raw[i + 1].isdigit())):
            out.append((_PRE_K, _PRE[t], t))
        else:
            out.append((_POST_K, 0, t))
    # drop zeros that only pad before the end or a pre-release marker (1.0.0-rc1 == 1-rc1)
    changed = True
    while changed:
        changed = False
        for i in range(len(out) - 1, 0, -1):
            nxt = out[i + 1] if i + 1 < len(out) else None
            if out[i] == (_NUM_K, 0, "") and (nxt is None or nxt[0] == _PRE_K):
                del out[i]
                changed = True
                break
    return out


def vcompare(a: str, b: str) -> int:
    """-1 / 0 / 1 like cmp()."""
    ta, tb = _tokens(a), _tokens(b)
    pad = (_END_K, 0, "")
    for i in range(max(len(ta), len(tb))):
        x = ta[i] if i < len(ta) else pad
        y = tb[i] if i < len(tb) else pad
        if x != y:
            return -1 if x < y else 1
    return 0


def vmax(versions) -> str:
    best = ""
    for v in versions:
        if v and (not best or vcompare(v, best) > 0):
            best = v
    return best


# ── CVSS v3.x base score (FIRST spec, incl. the 3.1 Roundup) ──────────────────
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _roundup(x: float) -> float:
    i = int(round(x * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def cvss3_base_score(vector: str):
    """Base score for a CVSS:3.0/3.1 vector, or None if it is not a parseable v3 vector."""
    if not vector or not str(vector).startswith("CVSS:3"):
        return None
    try:
        m = dict(p.split(":", 1) for p in str(vector).split("/")[1:] if ":" in p)
        scope_changed = m["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if scope_changed else 0.62,
              "H": 0.5 if scope_changed else 0.27}[m["PR"]]
        iss = 1 - (1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]])
        impact = (7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15) if scope_changed else 6.42 * iss
        expl = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * pr * _UI[m["UI"]]
        if impact <= 0:
            return 0.0
        total = 1.08 * (impact + expl) if scope_changed else impact + expl
        return _roundup(min(total, 10.0))
    except (KeyError, ValueError):
        return None


def severity_from_score(score) -> str:
    if score is None:
        return ""
    s = float(score)
    if s >= 9.0:
        return "CRITICAL"
    if s >= 7.0:
        return "HIGH"
    if s >= 4.0:
        return "MEDIUM"
    if s > 0.0:
        return "LOW"
    return "INFO"


_LABELS = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MODERATE": "MEDIUM", "MEDIUM": "MEDIUM",
           "LOW": "LOW", "NONE": "INFO", "INFO": "INFO"}


def severity_from_label(label) -> str:
    return _LABELS.get(str(label or "").strip().upper(), "")


SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0, "": -1}
