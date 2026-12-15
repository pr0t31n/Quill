"""SBOM export for Quill SCA: CycloneDX 1.5 JSON (with embedded vulnerabilities, ingestible by
Bellwether's SBOM tab) and SPDX 2.3 JSON."""
from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .inventory import derive_supplier
from .licenses import CATEGORY

_SPDX_IDS = set(CATEGORY)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _ref(c: dict, i: int) -> str:
    return c.get("purl") or f"quill-component-{i}"


def _cdx_license(lic: str) -> dict:
    if lic in _SPDX_IDS:
        return {"license": {"id": lic}}
    return {"license": {"name": lic}}


def _cwe_ints(cwes) -> list:
    out = []
    for c in cwes or []:
        m = re.match(r"CWE-(\d+)$", str(c))
        if m:
            out.append(int(m.group(1)))
    return sorted(set(out))


def write_cyclonedx(path: Path, components: list, *, app_name: str, app_version: str,
                    tool_version: str) -> None:
    comps, vulns, refs = [], [], []
    for i, c in enumerate(components, 1):
        ref = _ref(c, i)
        refs.append(ref)
        entry = {"type": "library", "bom-ref": ref, "name": c["name"]}
        if c["ecosystem"] == "Maven" and ":" in c["package"]:
            g, a = c["name"].split(":", 1) if ":" in c["name"] else ("", c["name"])
            entry.update(group=g, name=a)
        if c.get("version"):
            entry["version"] = c["version"]
        sup = derive_supplier(c)
        if sup:
            entry["supplier"] = {"name": sup}
        if c.get("purl"):
            entry["purl"] = c["purl"]
        if c.get("nvd_products") and c.get("version"):
            v, p = c["nvd_products"][0].split(":", 1)
            entry["cpe"] = f"cpe:2.3:a:{v}:{p}:{c['version']}:*:*:*:*:*:*:*"
        if c.get("licenses"):
            entry["licenses"] = [_cdx_license(l) for l in c["licenses"]]
        entry["properties"] = [
            {"name": "quill:ecosystem", "value": c["ecosystem"]},
            {"name": "quill:identified-by", "value": c["method"]},
            {"name": "quill:confidence", "value": c["confidence"]},
            {"name": "quill:scope", "value": c.get("scope", "runtime")},
        ] + [{"name": "quill:location", "value": loc} for loc in c.get("locations", [])[:10]] \
          + [{"name": "quill:evidence", "value": ev[:300]} for ev in c.get("evidence", [])[:5]]
        comps.append(entry)
        for v in c.get("vulns") or []:
            rating = {"source": {"name": v.get("source", "")}}
            if v.get("cvss_score") is not None:
                rating["score"] = v["cvss_score"]
            if v.get("severity"):
                rating["severity"] = v["severity"].lower() if v["severity"] != "INFO" else "info"
            vec = v.get("cvss_vector") or ""
            if vec:
                rating["vector"] = vec
                rating["method"] = ("CVSSv31" if vec.startswith("CVSS:3.1") else "CVSSv3"
                                    if vec.startswith("CVSS:3") else "CVSSv4"
                                    if vec.startswith("CVSS:4") else "CVSSv2"
                                    if vec.startswith("AV:") else "other")
            vid = v.get("cve") or v["id"]
            item = {"bom-ref": f"{ref}#{vid}", "id": vid,
                    "source": {"name": v.get("source", "")},
                    "ratings": [rating], "cwes": _cwe_ints(v.get("cwe")),
                    "description": v.get("summary", ""),
                    "advisories": [{"url": u} for u in (v.get("refs") or [])[:8]],
                    "affects": [{"ref": ref}],
                    "properties": [
                        {"name": "quill:kev", "value": str(bool(v.get("kev"))).lower()},
                        {"name": "quill:epss", "value": "" if v.get("epss") is None else str(v["epss"])},
                        {"name": "quill:ids", "value": ", ".join(v.get("ids") or [v["id"]])},
                        {"name": "quill:malicious", "value": str(bool(v.get("malicious"))).lower()},
                    ]}
            if v.get("fixed"):
                item["recommendation"] = f"Upgrade {c['name']} to {v['fixed'][0]} or later."
            if not item["cwes"]:
                del item["cwes"]
            vulns.append(item)
    doc = {
        "bomFormat": "CycloneDX", "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {
            "timestamp": _now(),
            "tools": {"components": [{"type": "application", "name": "Quill",
                                      "version": tool_version, "publisher": "pr0t31n"}]},
            "component": {"type": "application", "bom-ref": "quill-app", "name": app_name,
                          **({"version": app_version} if app_version else {})},
        },
        "components": comps,
        "dependencies": [{"ref": "quill-app", "dependsOn": refs}] + [{"ref": r, "dependsOn": []} for r in refs],
    }
    if vulns:
        doc["vulnerabilities"] = vulns
    Path(path).write_text(json.dumps(doc, indent=2), encoding="utf-8")


def _spdx_id(i: int) -> str:
    return f"SPDXRef-Package-{i}"


def write_spdx(path: Path, components: list, *, app_name: str, app_version: str,
               tool_version: str) -> None:
    pkgs = [{"SPDXID": "SPDXRef-App", "name": app_name or "app", "versionInfo": app_version or "",
             "downloadLocation": "NOASSERTION", "filesAnalyzed": False,
             "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION",
             "copyrightText": "NOASSERTION", "primaryPackagePurpose": "APPLICATION"}]
    rels = [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
             "relatedSpdxElement": "SPDXRef-App"}]
    for i, c in enumerate(components, 1):
        lics = [l for l in c.get("licenses") or [] if l in _SPDX_IDS]
        declared = " AND ".join(lics) if lics else "NOASSERTION"
        p = {"SPDXID": _spdx_id(i), "name": c["name"], "versionInfo": c.get("version", ""),
             "downloadLocation": "NOASSERTION", "filesAnalyzed": False,
             "licenseConcluded": "NOASSERTION", "licenseDeclared": declared,
             "copyrightText": "NOASSERTION", "primaryPackagePurpose": "LIBRARY",
             "supplier": f"Organization: {derive_supplier(c)}" if derive_supplier(c) else "NOASSERTION",
             "comment": f"Identified by Quill via {c['method']} ({c['confidence']} confidence)."}
        refs = []
        if c.get("purl"):
            refs.append({"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                         "referenceLocator": c["purl"]})
        if c.get("nvd_products") and c.get("version"):
            v, pr = c["nvd_products"][0].split(":", 1)
            refs.append({"referenceCategory": "SECURITY", "referenceType": "cpe23Type",
                         "referenceLocator": f"cpe:2.3:a:{v}:{pr}:{c['version']}:*:*:*:*:*:*:*"})
        if refs:
            p["externalRefs"] = refs
        pkgs.append(p)
        rels.append({"spdxElementId": "SPDXRef-App", "relationshipType": "DEPENDS_ON",
                     "relatedSpdxElement": _spdx_id(i)})
    doc = {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
           "name": f"{app_name or 'app'} SBOM",
           "documentNamespace": f"https://spdx.org/spdxdocs/quill-{uuid.uuid4()}",
           "creationInfo": {"created": _now(), "creators": [f"Tool: Quill-{tool_version}"]},
           "packages": pkgs, "relationships": rels}
    Path(path).write_text(json.dumps(doc, indent=2), encoding="utf-8")
