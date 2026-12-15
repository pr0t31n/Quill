"""License discovery, classification and policy for Quill SCA.

Sources: CocoaPods / Settings.bundle acknowledgement plists, framework LICENSE files, Flutter
NOTICES(.Z), Google OSS-licenses plugin resources (Android), and in --source-dir mode the
license files / package.json of checked-out dependencies.

Classification is phrase-based (full-text) or name-based (declared ids such as "MIT"); the
category drives the default policy:
  network-copyleft (AGPL, SSPL)        MEDIUM
  strong-copyleft  (GPL, EUPL)         MEDIUM
  non-commercial   (CC *-NC)           MEDIUM
  weak-copyleft    (LGPL, MPL, EPL...) LOW
  permissive / unknown                 no finding
"""
from __future__ import annotations

import gzip
import json
import os
import plistlib
import re
import zlib
from pathlib import Path

CATEGORY = {
    "AGPL-3.0": "network-copyleft", "SSPL-1.0": "network-copyleft",
    "GPL-2.0": "strong-copyleft", "GPL-3.0": "strong-copyleft", "EUPL-1.2": "strong-copyleft",
    "LGPL-2.0": "weak-copyleft", "LGPL-2.1": "weak-copyleft", "LGPL-3.0": "weak-copyleft",
    "MPL-1.1": "weak-copyleft", "MPL-2.0": "weak-copyleft", "EPL-1.0": "weak-copyleft",
    "EPL-2.0": "weak-copyleft", "CDDL-1.0": "weak-copyleft",
    "CC-BY-NC-4.0": "non-commercial", "CC-BY-NC-SA-4.0": "non-commercial",
    "MIT": "permissive", "Apache-2.0": "permissive", "BSD-2-Clause": "permissive",
    "BSD-3-Clause": "permissive", "ISC": "permissive", "Zlib": "permissive",
    "Unlicense": "permissive", "BSL-1.0": "permissive", "CC0-1.0": "permissive",
    "OpenSSL": "permissive", "PSF-2.0": "permissive", "0BSD": "permissive", "MIT-0": "permissive",
    "CC-BY-4.0": "permissive", "WTFPL": "permissive",
}
DEFAULT_POLICY = {"network-copyleft": "MEDIUM", "strong-copyleft": "MEDIUM",
                  "non-commercial": "MEDIUM", "weak-copyleft": "LOW"}
_RANK = {"permissive": 0, "unknown": 1, "weak-copyleft": 2, "non-commercial": 3,
         "strong-copyleft": 3, "network-copyleft": 4}

# (spdx, all-of phrases, none-of phrases) — order matters: specific before general.
_TEXT_RULES = [
    ("SSPL-1.0", ["server side public license"], []),
    ("EUPL-1.2", ["european union public licen"], []),
    ("MPL-2.0", ["mozilla public license", "2.0"], []),
    ("MPL-1.1", ["mozilla public license", "1.1"], []),
    ("EPL-2.0", ["eclipse public license", "2.0"], []),
    ("EPL-1.0", ["eclipse public license"], []),
    ("CDDL-1.0", ["common development and distribution license"], []),
    ("CC-BY-NC-SA-4.0", ["creative commons", "noncommercial", "sharealike"], []),
    ("CC-BY-NC-4.0", ["creative commons", "noncommercial"], []),
    ("Apache-2.0", ["apache license", "version 2.0"], []),
    ("ISC", ["permission to use, copy, modify, and/or distribute this software for any purpose"], []),
    ("MIT", ["permission is hereby granted, free of charge, to any person obtaining a copy"], []),
    ("BSD-3-Clause", ["redistribution and use in source and binary forms", "neither the name"], []),
    ("BSD-2-Clause", ["redistribution and use in source and binary forms"], []),
    ("Zlib", ["altered source versions must be plainly marked"], []),
    ("Unlicense", ["free and unencumbered software released into the public domain"], []),
    ("BSL-1.0", ["boost software license"], []),
    ("CC0-1.0", ["cc0 1.0 universal"], []),
    ("OpenSSL", ["openssl license"], []),
    ("PSF-2.0", ["python software foundation license"], []),
]
_COPYLEFT_FAMILIES = ("AGPL", "SSPL", "GPL", "LGPL", "EUPL", "MPL", "EPL", "CDDL", "CC-BY-NC")
_PERMISSIVE_GRANTS = ("permission is hereby granted, free of charge",
                      "redistribution and use in source and binary forms",
                      "licensed under the apache license")

_NAME_MAP = {
    "mit": "MIT", "mit license": "MIT", "the mit license": "MIT", "expat": "MIT",
    "apache": "Apache-2.0", "apache 2": "Apache-2.0", "apache 2.0": "Apache-2.0",
    "apache-2.0": "Apache-2.0", "apache license 2.0": "Apache-2.0", "apache2": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0", "apache license version 2.0": "Apache-2.0",
    "bsd": "BSD-3-Clause", "bsd-3-clause": "BSD-3-Clause", "new bsd": "BSD-3-Clause",
    "bsd 3-clause": "BSD-3-Clause", "bsd-2-clause": "BSD-2-Clause", "simplified bsd": "BSD-2-Clause",
    "isc": "ISC", "zlib": "Zlib", "unlicense": "Unlicense", "cc0-1.0": "CC0-1.0", "0bsd": "0BSD",
    "gpl": "GPL-2.0", "gpl-2.0": "GPL-2.0", "gplv2": "GPL-2.0", "gpl v2": "GPL-2.0",
    "gpl-2.0-only": "GPL-2.0", "gpl-2.0-or-later": "GPL-2.0", "gpl-3.0": "GPL-3.0",
    "gplv3": "GPL-3.0", "gpl v3": "GPL-3.0", "gpl-3.0-only": "GPL-3.0", "gpl-3.0-or-later": "GPL-3.0",
    "lgpl": "LGPL-2.1", "lgpl-2.1": "LGPL-2.1", "lgplv2.1": "LGPL-2.1", "lgpl-2.1-only": "LGPL-2.1",
    "lgpl-2.1-or-later": "LGPL-2.1", "lgpl-3.0": "LGPL-3.0", "lgplv3": "LGPL-3.0",
    "lgpl-3.0-only": "LGPL-3.0", "lgpl-3.0-or-later": "LGPL-3.0", "agpl-3.0": "AGPL-3.0",
    "agpl-3.0-only": "AGPL-3.0", "agpl-3.0-or-later": "AGPL-3.0", "agplv3": "AGPL-3.0",
    "mpl-2.0": "MPL-2.0", "mpl 2.0": "MPL-2.0", "epl-2.0": "EPL-2.0", "epl-1.0": "EPL-1.0",
    "sspl-1.0": "SSPL-1.0", "bsl-1.0": "BSL-1.0", "boost": "BSL-1.0", "mit-0": "MIT-0",
    "cc-by-4.0": "CC-BY-4.0", "cc-by-nc-4.0": "CC-BY-NC-4.0", "wtfpl": "WTFPL",
    "python-2.0": "PSF-2.0", "psf-2.0": "PSF-2.0",
}


def _norm_text(t: str) -> str:
    return re.sub(r"\s+", " ", (t or "").lower())


# GNU licenses name each other in their own text (the GPL ends by suggesting the Lesser GPL), so
# the family is the title that appears FIRST and the version is read just after that title.
_GNU_TITLES = (("AGPL", "gnu affero general public licen"), ("LGPL", "gnu lesser general public licen"),
               ("LGPL-2.0", "gnu library general public licen"), ("GPL", "gnu general public licen"))
_GNU_VERSIONS = {"AGPL": {"3": "AGPL-3.0"}, "LGPL": {"3": "LGPL-3.0", "2.1": "LGPL-2.1"},
                 "LGPL-2.0": {"2": "LGPL-2.0"}, "GPL": {"3": "GPL-3.0", "2": "GPL-2.0"}}
_GNU_DEFAULT = {"AGPL": "AGPL-3.0", "LGPL": "LGPL-2.1", "LGPL-2.0": "LGPL-2.0", "GPL": "GPL-2.0"}


def _classify_gnu(t: str) -> str:
    hits = {fam: t.find(p) for fam, p in _GNU_TITLES if t.find(p) != -1}
    if not hits:
        return ""
    fam = min(hits, key=hits.get)
    window = t[hits[fam]:hits[fam] + 250]
    m = re.search(r"version (\d(?:\.\d)?)", window)
    ver = m.group(1) if m else ""
    return _GNU_VERSIONS[fam].get(ver) or _GNU_VERSIONS[fam].get(ver.split(".")[0]) or _GNU_DEFAULT[fam]


def classify_text(text: str) -> tuple[str, bool]:
    """Return (spdx_or_'', mixed) — mixed=True when copyleft terms sit beside a permissive grant."""
    t = _norm_text(text)
    if not t:
        return "", False
    gnu = _classify_gnu(t)
    if gnu:
        return gnu, any(g in t for g in _PERMISSIVE_GRANTS)
    for spdx, need, avoid in _TEXT_RULES:
        if all(p in t for p in need) and not any(p in t for p in avoid):
            fam = spdx.split("-")[0]
            mixed = fam in _COPYLEFT_FAMILIES and any(g in t for g in _PERMISSIVE_GRANTS)
            return spdx, mixed
    return "", False


def normalize_name(s: str) -> str:
    """Declared license id/name/expression -> best SPDX id (least restrictive option of an OR)."""
    raw = (s or "").strip().strip("()")
    if not raw:
        return ""
    if re.search(r"\s+or\s+", raw, re.I):
        opts = [normalize_name(x) for x in re.split(r"\s+or\s+", raw, flags=re.I)]
        opts = [o for o in opts if o]
        return min(opts, key=lambda o: _RANK.get(category(o), 1)) if opts else raw
    if re.search(r"\s+and\s+", raw, re.I):
        opts = [normalize_name(x) for x in re.split(r"\s+and\s+", raw, flags=re.I)]
        opts = [o for o in opts if o]
        return max(opts, key=lambda o: _RANK.get(category(o), 1)) if opts else raw
    key = raw.lower()
    if key in _NAME_MAP:
        return _NAME_MAP[key]
    if key.endswith("+") and key[:-1] in _NAME_MAP:     # deprecated SPDX "or later" form
        return _NAME_MAP[key[:-1]]
    for spdx in CATEGORY:
        if spdx.lower() == key:
            return spdx
    spdx, _ = classify_text(raw)
    return spdx or raw


def category(spdx: str) -> str:
    return CATEGORY.get(spdx, "unknown")


def _entry(component, license_raw, source, text=""):
    spdx, mixed = classify_text(text) if text else ("", False)
    if not spdx and license_raw:
        spdx = normalize_name(license_raw)
    return {"component": component, "license": spdx or (license_raw or "").strip(),
            "category": category(spdx), "declared": (license_raw or "").strip(),
            "source": source, "mixed": mixed}


def _rel(p: Path, root: Path) -> str:
    try:
        return str(p.relative_to(root))
    except ValueError:
        return str(p)


def _read(p: Path, limit=2_000_000) -> str:
    try:
        if p.stat().st_size > limit:
            return ""
        return p.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _from_ack_plist(p: Path, root: Path) -> list:
    try:
        with open(p, "rb") as fh:
            d = plistlib.load(fh)
    except Exception:
        return []
    out = []
    for spec in (d or {}).get("PreferenceSpecifiers", []) if isinstance(d, dict) else []:
        if not isinstance(spec, dict):
            continue
        title, text = str(spec.get("Title") or "").strip(), str(spec.get("FooterText") or "")
        if not title or title.lower() in ("acknowledgements", "acknowledgments") or not (
                text.strip() or spec.get("License")):
            continue
        out.append(_entry(title, str(spec.get("License") or ""), _rel(p, root), text))
    return out


def _decode_notices(p: Path) -> str:
    data = p.read_bytes()
    if p.suffix == ".Z":
        for fn in (zlib.decompress, gzip.decompress):
            try:
                return fn(data).decode("utf-8", "ignore")
            except Exception:
                continue
        return ""
    return data.decode("utf-8", "ignore")


def _from_flutter_notices(p: Path, root: Path) -> list:
    text = _decode_notices(p)
    out = []
    for block in re.split(r"\n-{60,}\n", text):
        lines = block.strip("\n").splitlines()
        if not lines:
            continue
        names = []
        for i, line in enumerate(lines):
            if not line.strip():
                body = "\n".join(lines[i + 1:])
                break
            names.append(line.strip())
        else:
            continue                    # no name/text separator: not a NOTICES package block
        for n in names[:20]:
            out.append(_entry(n, "", _rel(p, root), body))
    return out


def _from_oss_licenses(meta: Path, lic: Path, root: Path) -> list:
    try:
        blob = lic.read_bytes()
    except OSError:
        return []
    out = []
    for line in _read(meta).splitlines():
        m = re.match(r"^(\d+):(\d+)\s+(.+)$", line.strip())
        if not m:
            continue
        start, length, name = int(m.group(1)), int(m.group(2)), m.group(3).strip()
        text = blob[start:start + length].decode("utf-8", "ignore")
        out.append(_entry(name, text if len(text) < 120 and text.startswith("http") else "",
                          _rel(lic, root), text))
    return out


def licenses_ios(app_dir: Path) -> list:
    app_dir = Path(app_dir)
    out = []
    plists = set(app_dir.rglob("*cknowledgements.plist"))
    for sb in app_dir.rglob("Settings.bundle"):
        plists |= set(sb.rglob("*.plist"))
    for p in sorted(plists):
        out += _from_ack_plist(p, app_dir)
    for fw in sorted(app_dir.rglob("*.framework")):
        for lf in sorted(fw.glob("LICEN[CS]E*")) + sorted(fw.glob("*-LICEN[CS]E*")):
            out.append(_entry(fw.stem, "", _rel(lf, app_dir), _read(lf)))
    for n in sorted(app_dir.rglob("NOTICES.Z")) + sorted(app_dir.rglob("NOTICES")):
        if "flutter_assets" in n.parts:
            out += _from_flutter_notices(n, app_dir)
    return out


def licenses_android(app_dir: Path) -> list:
    app_dir = Path(app_dir)
    out = []
    for meta in sorted(app_dir.rglob("third_party_license_metadata")):
        lic = meta.with_name("third_party_licenses")
        if lic.exists():
            out += _from_oss_licenses(meta, lic, app_dir)
    for n in sorted(app_dir.rglob("NOTICES.Z")) + sorted(app_dir.rglob("NOTICES")):
        if "flutter_assets" in n.parts:
            out += _from_flutter_notices(n, app_dir)
    return out


_SKIP_WALK = {".git", "DerivedData", "build", ".gradle", ".dart_tool", ".symlinks"}


def _dependency_roots(root: Path):
    """Yield (kind, dir) for Pods / node_modules / Carthage Checkouts / SwiftPM checkouts at any depth."""
    for dirpath, dirnames, _ in os.walk(root):
        here = Path(dirpath)
        keep = []
        for d in dirnames:
            if d in ("Pods", "node_modules"):
                yield d, here / d                       # do not descend into dependency trees
            elif d == "Checkouts" and here.name == "Carthage":
                yield "Carthage", here / d
            elif d == "checkouts" and here.name in (".build", "SourcePackages"):
                yield "SwiftPM", here / d
            elif d not in _SKIP_WALK:
                keep.append(d)
        dirnames[:] = keep


def _node_package_licenses(nm: Path, root: Path) -> list:
    out = []
    for p in sorted(x for x in nm.iterdir() if x.is_dir() and not x.name.startswith(".")):
        targets = sorted(x for x in p.iterdir() if x.is_dir()) if p.name.startswith("@") else [p]
        for t in targets:
            pj = t / "package.json"
            try:
                d = json.loads(pj.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            lic = d.get("license")
            if isinstance(lic, dict):
                lic = lic.get("type", "")
            if isinstance(d.get("licenses"), list) and not lic:
                lic = " OR ".join(str(x.get("type", "")) for x in d["licenses"] if isinstance(x, dict))
            name = d.get("name") or (f"{p.name}/{t.name}" if p.name.startswith("@") else t.name)
            out.append(_entry(name, str(lic or ""), _rel(pj, root)))
    return out


def licenses_source(root: Path) -> list:
    root = Path(root)
    out = []
    for kind, d in _dependency_roots(root):
        if kind == "node_modules":
            out += _node_package_licenses(d, root)
            continue
        for dep in sorted(x for x in d.iterdir() if x.is_dir() and not x.name.startswith(".")):
            for lf in sorted(dep.glob("LICEN[CS]E*"))[:1]:
                out.append(_entry(dep.name, "", _rel(lf, root), _read(lf)))
    return out


def attach(components: list, entries: list) -> None:
    """Copy license ids onto components whose short name matches the license entry."""
    by_name = {}
    for e in entries:
        if e["license"]:
            by_name.setdefault(e["component"].lower(), set()).add(e["license"])
    for c in components:
        keys = {c["name"].lower(), c["package"].rsplit("/", 1)[-1].rsplit(":", 1)[-1].lower()}
        for k in keys:
            for lic in sorted(by_name.get(k, ())):
                if lic not in c["licenses"]:
                    c["licenses"].append(lic)


def load_policy(path: str) -> dict:
    """JSON: {"categories": {"strong-copyleft": "HIGH", ...}, "licenses": {"LGPL-2.1": "allow"},
    "allow_components": ["SomeLib"]}. Values: CRITICAL|HIGH|MEDIUM|LOW|INFO|allow."""
    if not path:
        return {}
    d = json.loads(Path(path).read_text(encoding="utf-8"))
    return d if isinstance(d, dict) else {}


def evaluate_policy(entries: list, components: list, policy: dict) -> dict:
    """Group license hits into {category: {"severity": X, "items": [...]}} honouring the policy."""
    cats = dict(DEFAULT_POLICY)
    cats.update({k: str(v).upper() if str(v).lower() != "allow" else "allow"
                 for k, v in (policy.get("categories") or {}).items()})
    lic_over = {normalize_name(k): (str(v).upper() if str(v).lower() != "allow" else "allow")
                for k, v in (policy.get("licenses") or {}).items()}
    allow_comp = {str(x).lower() for x in policy.get("allow_components") or []}
    rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
    items = {}
    seen = set()
    pool = list(entries) + [{"component": c["name"], "license": l, "category": category(normalize_name(l)),
                             "declared": l, "source": (c["locations"] or [""])[0], "mixed": False}
                            for c in components for l in c.get("licenses") or []]
    for e in pool:
        lic = normalize_name(e["license"]) if e["license"] else ""
        cat = category(lic)
        key = (e["component"].lower(), lic)
        if key in seen or e["component"].lower() in allow_comp:
            continue
        seen.add(key)
        sev = lic_over.get(lic, cats.get(cat))
        if not sev or sev == "allow":
            continue
        grp = items.setdefault(cat, {"severity": sev, "items": []})
        if rank.get(sev, 0) > rank.get(grp["severity"], 0):
            grp["severity"] = sev
        grp["items"].append(dict(e, license=lic, category=cat))
    return items
