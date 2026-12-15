"""Offline vulnerability database for Quill SCA.

Built by ``quill --sca-update`` from public feeds, then queried fully offline during scans:
  * OSV.dev ecosystem dumps   Maven, SwiftURL, Pub (default) + npm (opt-in, ~225 MB)
  * NVD CVE API 2.0           native libraries by CPE product (OpenSSL, SQLite, curl, ...)
  * CISA KEV                  known-exploited flag
  * EPSS                      exploit-probability score

Feeds are untrusted DATA: they are only ever parsed as JSON / CSV, zip members are read in
memory (never extracted to disk), and nothing from them is executed or imported.
"""
from __future__ import annotations

import csv
import gzip
import io
import json
import os
import shutil
import sqlite3
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timezone
from functools import cmp_to_key
from pathlib import Path

from .versions import (vcompare, cvss3_base_score, severity_from_score,
                       severity_from_label, SEV_RANK)

DB_FILENAME = "vulndb.sqlite"
SHARED_DB_DIR = Path("/opt/pr0t31n/shared/.vulndb")
HOME_DB_DIR = Path.home() / ".cache" / "pr0t31n" / "vulndb"
DEFAULT_ECOSYSTEMS = ("Maven", "SwiftURL", "Pub")
KNOWN_ECOSYSTEMS = ("Maven", "SwiftURL", "Pub", "npm")
OSV_URL = "https://osv-vulnerabilities.storage.googleapis.com/{eco}/all.zip"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URLS = ("https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
             "https://epss.cyentia.com/epss_scores-current.csv.gz")
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
UA = "pr0t31n-quill-sca/1.0"
STALE_DAYS = 7

# CPE vendor:product pairs fetched from NVD (each verified to exist in NVD, 2026-12-15).
NVD_PRODUCTS = (
    "openssl:openssl", "sqlite:sqlite", "haxx:curl", "haxx:libcurl", "zlib:zlib",
    "libpng:libpng", "libexpat_project:libexpat", "libjpeg-turbo:libjpeg-turbo",
    "ffmpeg:ffmpeg", "afnetworking_project:afnetworking", "zetetic:sqlcipher",
    "squareup:okhttp",
    # JavaScript libraries bundled into hybrid / WebView apps (identified by banner)
    "jquery:jquery", "getbootstrap:bootstrap", "angularjs:angularjs", "angularjs:angular.js",
    "momentjs:moment", "handlebarsjs:handlebars", "cure53:dompurify", "underscorejs:underscore",
    "lodash:lodash",
)

_SCHEMA = """
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE sources(name TEXT PRIMARY KEY, ok INTEGER, records INTEGER, fetched_at TEXT, detail TEXT);
CREATE TABLE vulns(id TEXT PRIMARY KEY, source TEXT, aliases TEXT, summary TEXT, details TEXT,
                   cvss_vector TEXT, cvss_score REAL, severity TEXT, cwe TEXT, published TEXT,
                   modified TEXT, refs TEXT, malicious INTEGER);
CREATE TABLE affected(vuln_id TEXT, ecosystem TEXT, package TEXT, versions TEXT, ranges TEXT);
CREATE INDEX idx_aff ON affected(ecosystem, package);
CREATE TABLE kev(cve TEXT PRIMARY KEY, name TEXT, date_added TEXT, ransomware TEXT);
CREATE TABLE epss(cve TEXT PRIMARY KEY, epss REAL, percentile REAL);
"""


# ── locations ────────────────────────────────────────────────────────────────
def _env_path():
    p = os.environ.get("PR0T31N_VULNDB", "").strip()
    return Path(p).expanduser() if p else None


def resolve_db_path(explicit: str = "", for_write: bool = False) -> Path:
    """Read: --sca-db, $PR0T31N_VULNDB, else the NEWER of the shared and ~/.cache DBs (a non-root
    --sca-update lands in ~/.cache when the shared dir is root-owned, and must win once newer).
    Write: --sca-db, $PR0T31N_VULNDB, shared dir if writable, else ~/.cache."""
    if explicit:
        return Path(explicit).expanduser()
    env = _env_path()
    if env:
        return env
    shared, home = SHARED_DB_DIR / DB_FILENAME, HOME_DB_DIR / DB_FILENAME
    if not for_write:
        existing = [p for p in (shared, home) if p.exists()]
        return max(existing, key=lambda p: p.stat().st_mtime) if existing else shared
    probe = SHARED_DB_DIR if SHARED_DB_DIR.exists() else SHARED_DB_DIR.parent
    return shared if os.access(probe, os.W_OK) else home


# ── normalisation ────────────────────────────────────────────────────────────
def normalize_package(ecosystem: str, name: str) -> str:
    n = (name or "").strip()
    if ecosystem == "SwiftURL":
        n = n.lower()
        for pre in ("https://", "http://", "git://", "ssh://", "git+https://"):
            if n.startswith(pre):
                n = n[len(pre):]
        if n.startswith("git@"):
            n = n[4:].replace(":", "/", 1)
        n = n.rstrip("/")
        if n.endswith(".git"):
            n = n[:-4]
        if n.startswith("www."):
            n = n[4:]
        return n
    return n.lower()


# ── download helpers ─────────────────────────────────────────────────────────
def _fetch(url: str, dest: Path, timeout: int = 120, headers: dict | None = None) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r, open(dest, "wb") as fh:
        shutil.copyfileobj(r, fh, 1024 * 1024)


def _fetch_json(url: str, timeout: int = 90, headers: dict | None = None, retries: int = 4,
                log=print):
    delay = 8
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA, **(headers or {})})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            if attempt == retries:
                raise
            log(f"[sca-update]   retry {attempt}/{retries - 1} after error: {exc}")
            time.sleep(delay)
            delay *= 2


# ── OSV parsing ──────────────────────────────────────────────────────────────
def _osv_record(rec: dict, eco: str):
    if not isinstance(rec, dict) or rec.get("withdrawn") or not rec.get("id"):
        return None, []
    vid = rec["id"]
    vec3 = ""
    for s in rec.get("severity") or []:
        if str(s.get("type", "")).startswith("CVSS_V3") and s.get("score"):
            vec3 = s["score"]
    ds = rec.get("database_specific") or {}
    score = cvss3_base_score(vec3) if vec3 else None
    sev = severity_from_score(score) if score is not None else severity_from_label(ds.get("severity"))
    rows = []
    for aff in rec.get("affected") or []:
        pkg = aff.get("package") or {}
        if str(pkg.get("ecosystem", "")).split(":")[0] != eco:
            continue
        ranges = [{"type": r.get("type"), "events": r.get("events") or []}
                  for r in aff.get("ranges") or [] if r.get("type") in ("SEMVER", "ECOSYSTEM")]
        versions = [str(v) for v in aff.get("versions") or []]
        if not ranges and not versions:
            continue
        rows.append((vid, eco, normalize_package(eco, pkg.get("name", "")),
                     json.dumps(versions), json.dumps(ranges)))
    if not rows:
        return None, []
    vrow = (vid, "OSV", json.dumps(rec.get("aliases") or []), (rec.get("summary") or "")[:400],
            (rec.get("details") or "")[:1200], vec3, score, sev,
            json.dumps(ds.get("cwe_ids") or []), rec.get("published", ""), rec.get("modified", ""),
            json.dumps([r.get("url") for r in (rec.get("references") or [])[:12] if r.get("url")]),
            1 if vid.startswith("MAL-") else 0)
    return vrow, rows


def _load_osv_ecosystem(conn, eco: str, workdir: Path, log) -> int:
    zpath = workdir / f"osv_{eco}.zip"
    log(f"[sca-update] OSV {eco}: downloading {OSV_URL.format(eco=eco)}")
    _fetch(OSV_URL.format(eco=eco), zpath, timeout=600)
    log(f"[sca-update] OSV {eco}: {zpath.stat().st_size / 1048576:.1f} MB — parsing")
    n = 0
    with zipfile.ZipFile(zpath) as z:
        for info in z.infolist():
            if not info.filename.endswith(".json") or info.file_size > 20_000_000:
                continue
            try:
                rec = json.loads(z.read(info).decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                continue
            vrow, arows = _osv_record(rec, eco)
            if not vrow:
                continue
            conn.execute("INSERT OR REPLACE INTO vulns VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", vrow)
            conn.executemany("INSERT INTO affected VALUES (?,?,?,?,?)", arows)
            n += 1
    zpath.unlink(missing_ok=True)
    return n


# ── NVD parsing ──────────────────────────────────────────────────────────────
def _nvd_metrics(cve: dict):
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        for m in metrics.get(key) or []:
            d = m.get("cvssData") or {}
            if d.get("baseScore") is not None:
                return d.get("vectorString", ""), float(d["baseScore"])
    return "", None


def _nvd_rows(item: dict, product: str):
    c = item.get("cve") or {}
    cid = c.get("id", "")
    if not cid:
        return None, None
    versions, ranges = [], []
    for conf in c.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                if not m.get("vulnerable", True):
                    continue
                parts = str(m.get("criteria", "")).split(":")
                if len(parts) < 7 or f"{parts[3]}:{parts[4]}".lower() != product:
                    continue
                ver, upd = parts[5], parts[6]
                if upd not in ("*", "-"):
                    continue                       # beta/rc-specific CPEs: skip, avoids release FPs
                bounds = {k: m[k] for k in ("versionStartIncluding", "versionStartExcluding",
                                            "versionEndIncluding", "versionEndExcluding") if m.get(k)}
                if bounds:
                    ranges.append({"type": "NVD", **bounds})
                elif ver not in ("*", "-", ""):
                    versions.append(ver)
                else:
                    ranges.append({"type": "NVD", "unbounded": True})
    if not versions and not ranges:
        return None, None
    vec, score = _nvd_metrics(c)
    desc = next((d.get("value", "") for d in c.get("descriptions") or [] if d.get("lang") == "en"), "")
    cwe = sorted({d.get("value") for w in c.get("weaknesses") or [] for d in w.get("description") or []
                  if str(d.get("value", "")).startswith("CWE-")})
    vrow = (cid, "NVD", json.dumps([cid]), desc[:400], desc[:1200], vec, score,
            severity_from_score(score), json.dumps(cwe), c.get("published", ""),
            c.get("lastModified", ""),
            json.dumps([r.get("url") for r in (c.get("references") or [])[:12] if r.get("url")]), 0)
    arow = (cid, "NVD", product, json.dumps(sorted(set(versions))), json.dumps(ranges))
    return vrow, arow


def _load_nvd_product(conn, product: str, log) -> int:
    key = os.environ.get("NVD_API_KEY", "").strip()
    headers = {"apiKey": key} if key else {}
    pause = 0.8 if key else 6.5                     # NVD public limit: 5 requests / 30 s
    start, total, n = 0, None, 0
    while total is None or start < total:
        url = (f"{NVD_URL}?virtualMatchString=cpe:2.3:a:{product}"
               f"&resultsPerPage=2000&startIndex={start}")
        data = _fetch_json(url, headers=headers, timeout=120, log=log)
        total = int(data.get("totalResults", 0))
        items = data.get("vulnerabilities") or []
        for item in items:
            vrow, arow = _nvd_rows(item, product)
            if vrow:
                conn.execute("INSERT OR IGNORE INTO vulns VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", vrow)
                conn.execute("INSERT INTO affected VALUES (?,?,?,?,?)", arow)
                n += 1
        start += len(items) or 2000
        time.sleep(pause)
    return n


# ── KEV / EPSS ───────────────────────────────────────────────────────────────
def _load_kev(conn, workdir: Path, log) -> int:
    p = workdir / "kev.json"
    _fetch(KEV_URL, p, timeout=120)
    data = json.loads(p.read_text(encoding="utf-8"))
    rows = [(v.get("cveID", ""), v.get("vulnerabilityName", ""), v.get("dateAdded", ""),
             v.get("knownRansomwareCampaignUse", "")) for v in data.get("vulnerabilities") or []
            if str(v.get("cveID", "")).startswith("CVE-")]
    conn.executemany("INSERT OR REPLACE INTO kev VALUES (?,?,?,?)", rows)
    p.unlink(missing_ok=True)
    return len(rows)


def _load_epss(conn, workdir: Path, log) -> int:
    p = workdir / "epss.csv.gz"
    last = None
    for url in EPSS_URLS:
        try:
            _fetch(url, p, timeout=180)
            break
        except Exception as exc:                    # try the next mirror
            last = exc
    else:
        raise last or RuntimeError("EPSS download failed")
    rows = []
    with gzip.open(p, "rt", encoding="utf-8") as fh:
        for row in csv.reader(line for line in fh if not line.startswith("#")):
            if len(row) >= 3 and row[0].startswith("CVE-"):
                try:
                    rows.append((row[0], float(row[1]), float(row[2])))
                except ValueError:
                    continue
    conn.executemany("INSERT OR REPLACE INTO epss VALUES (?,?,?)", rows)
    p.unlink(missing_ok=True)
    return len(rows)


# ── update orchestration ─────────────────────────────────────────────────────
def update_db(db_path: Path, ecosystems=DEFAULT_ECOSYSTEMS, nvd: bool = True,
              nvd_products=NVD_PRODUCTS, log=print) -> dict:
    """Rebuild the DB atomically. A source that fails keeps its rows from the previous DB."""
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = db_path.with_suffix(".sqlite.tmp")
    tmp.unlink(missing_ok=True)
    workdir = Path(tempfile.mkdtemp(prefix="quill_sca_", dir=str(db_path.parent)))
    conn = sqlite3.connect(tmp)
    conn.executescript(_SCHEMA)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    results = {}

    def _run(name: str, fn):
        try:
            n = fn()
            conn.execute("INSERT OR REPLACE INTO sources VALUES (?,?,?,?,?)", (name, 1, n, now, ""))
            results[name] = {"ok": True, "records": n}
            log(f"[sca-update] {name}: {n} record(s)")
        except Exception as exc:
            conn.rollback()
            results[name] = {"ok": False, "error": str(exc)}
            log(f"[sca-update] {name}: FAILED — {exc}")
        conn.commit()

    try:
        for eco in ecosystems:
            _run(f"osv:{eco}", lambda eco=eco: _load_osv_ecosystem(conn, eco, workdir, log))
        if nvd:
            for prod in nvd_products:
                log(f"[sca-update] NVD {prod}: querying")
                _run(f"nvd:{prod}", lambda prod=prod: _load_nvd_product(conn, prod, log))
        _run("kev", lambda: _load_kev(conn, workdir, log))
        _run("epss", lambda: _load_epss(conn, workdir, log))

        failed = [k for k, v in results.items() if not v["ok"]]
        if failed and db_path.exists():
            _carry_over(conn, db_path, failed, log)
        conn.execute("INSERT OR REPLACE INTO meta VALUES ('built_at', ?)", (now,))
        conn.execute("INSERT OR REPLACE INTO meta VALUES ('schema', '1')")
        conn.commit()
        ok_vuln_sources = [k for k, v in results.items() if v["ok"] and k.startswith(("osv:", "nvd:"))]
        have_rows = conn.execute("SELECT COUNT(*) FROM affected").fetchone()[0]
        conn.close()
        if not ok_vuln_sources and not have_rows:
            tmp.unlink(missing_ok=True)
            raise RuntimeError("no vulnerability source could be downloaded — existing DB left unchanged")
        os.replace(tmp, db_path)
        try:
            os.chmod(db_path, 0o644)
        except OSError:
            pass
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    return {"db": str(db_path), "built_at": now, "sources": results}


def _carry_over(conn, old_path: Path, failed: list, log) -> None:
    conn.execute("ATTACH DATABASE ? AS old", (str(old_path),))
    try:
        for name in failed:
            if name.startswith("osv:"):
                eco = name[4:]
                cond, arg = "ecosystem = ?", eco
            elif name.startswith("nvd:"):
                cond, arg = "ecosystem = 'NVD' AND package = ?", name[4:]
            elif name in ("kev", "epss"):
                conn.execute(f"INSERT OR REPLACE INTO {name} SELECT * FROM old.{name}")
                conn.execute("INSERT OR REPLACE INTO sources SELECT * FROM old.sources WHERE name = ?", (name,))
                log(f"[sca-update] {name}: kept previous data")
                continue
            else:
                continue
            conn.execute(f"INSERT INTO affected SELECT * FROM old.affected WHERE {cond}", (arg,))
            conn.execute(f"INSERT OR IGNORE INTO vulns SELECT * FROM old.vulns WHERE id IN "
                         f"(SELECT vuln_id FROM old.affected WHERE {cond})", (arg,))
            conn.execute("INSERT OR REPLACE INTO sources SELECT * FROM old.sources WHERE name = ?", (name,))
            log(f"[sca-update] {name}: kept previous data")
        conn.commit()
    except sqlite3.Error as exc:
        log(f"[sca-update] carry-over of previous data failed: {exc}")
    finally:
        conn.execute("DETACH DATABASE old")


# ── range evaluation ─────────────────────────────────────────────────────────
def _event_version(ev: dict) -> str:
    for k in ("introduced", "fixed", "last_affected", "limit"):
        if k in ev:
            return str(ev[k])
    return "0"


def _cmp_events(a: dict, b: dict) -> int:
    va, vb = _event_version(a), _event_version(b)
    if va == "0" and vb != "0":
        return -1
    if vb == "0" and va != "0":
        return 1
    return vcompare(va, vb)


def evaluate(version: str, versions: list, ranges: list):
    """Return (affected, fixed_version_or_'', unbounded) for one affected entry."""
    if not version:
        return False, "", False
    v = version.strip()
    vs = v[1:] if v[:1] in ("v", "V") else v
    hit = _evaluate_ranges(vs, ranges)
    if hit[0]:
        return hit
    if v in versions or vs in versions:
        # Listed explicitly but outside every range: take the nearest later fix the ranges publish.
        fixes = [str(ev["fixed"]) for rng in ranges if rng.get("type") != "NVD"
                 for ev in rng.get("events") or [] if "fixed" in ev and vcompare(vs, str(ev["fixed"])) < 0]
        fixes += [rng["versionEndExcluding"] for rng in ranges if rng.get("type") == "NVD"
                  and rng.get("versionEndExcluding") and vcompare(vs, rng["versionEndExcluding"]) < 0]
        return True, (min(fixes, key=cmp_to_key(vcompare)) if fixes else ""), False
    return False, "", False


def _evaluate_ranges(vs: str, ranges: list):
    for rng in ranges:
        t = rng.get("type")
        if t == "NVD":
            if rng.get("unbounded"):
                return True, "", True
            si, se = rng.get("versionStartIncluding"), rng.get("versionStartExcluding")
            ei, ee = rng.get("versionEndIncluding"), rng.get("versionEndExcluding")
            if si and vcompare(vs, si) < 0:
                continue
            if se and vcompare(vs, se) <= 0:
                continue
            if ei and vcompare(vs, ei) > 0:
                continue
            if ee and vcompare(vs, ee) >= 0:
                continue
            return True, ee or "", False
        events = sorted(rng.get("events") or [], key=cmp_to_key(_cmp_events))
        start = None
        for ev in events:
            if "introduced" in ev:
                start = str(ev["introduced"])
            elif ("fixed" in ev or "last_affected" in ev) and start is not None:
                inside = start == "0" or vcompare(vs, start) >= 0
                if "fixed" in ev:
                    if inside and vcompare(vs, str(ev["fixed"])) < 0:
                        return True, str(ev["fixed"]), False
                else:
                    if inside and vcompare(vs, str(ev["last_affected"])) <= 0:
                        return True, "", False
                start = None
        if start is not None and (start == "0" or vcompare(vs, start) >= 0):
            return True, "", False                  # introduced with no fix yet
    return False, "", False


# ── query side ───────────────────────────────────────────────────────────────
class VulnDB:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.conn = None
        self.meta, self.sources = {}, {}
        if self.path.exists():
            self.conn = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True)
            self.meta = dict(self.conn.execute("SELECT key, value FROM meta").fetchall())
            for name, ok, recs, at, detail in self.conn.execute("SELECT * FROM sources"):
                self.sources[name] = {"ok": bool(ok), "records": recs, "fetched_at": at}
        self._swift_names = None
        self._nvd_products = None

    @property
    def available(self) -> bool:
        return self.conn is not None

    def ecosystems(self) -> set:
        return {k[4:] for k, v in self.sources.items() if k.startswith("osv:") and v["ok"]}

    def age_days(self):
        try:
            built = datetime.strptime(self.meta.get("built_at", ""), "%Y-%m-%dT%H:%M:%SZ")
            return (datetime.now(timezone.utc).replace(tzinfo=None) - built).days
        except ValueError:
            return None

    def swift_packages_named(self, name: str) -> list:
        if self._swift_names is None:
            self._swift_names = {}
            for (pkg,) in self.conn.execute(
                    "SELECT DISTINCT package FROM affected WHERE ecosystem = 'SwiftURL'"):
                self._swift_names.setdefault(pkg.rsplit("/", 1)[-1], []).append(pkg)
        return list(self._swift_names.get((name or "").lower(), []))

    def nvd_products(self) -> set:
        if self._nvd_products is None:
            self._nvd_products = {p for (p,) in self.conn.execute(
                "SELECT DISTINCT package FROM affected WHERE ecosystem = 'NVD'")}
        return self._nvd_products

    def _kev(self, cve):
        r = self.conn.execute("SELECT name, date_added, ransomware FROM kev WHERE cve = ?", (cve,)).fetchone()
        return {"name": r[0], "date_added": r[1], "ransomware": r[2]} if r else None

    def _epss(self, cve):
        r = self.conn.execute("SELECT epss, percentile FROM epss WHERE cve = ?", (cve,)).fetchone()
        return (r[0], r[1]) if r else (None, None)

    def query(self, ecosystem: str, package: str, version: str) -> list:
        out = []
        rows = self.conn.execute(
            "SELECT a.versions, a.ranges, v.id, v.source, v.aliases, v.summary, v.cvss_vector, "
            "v.cvss_score, v.severity, v.cwe, v.refs, v.malicious FROM affected a "
            "JOIN vulns v ON v.id = a.vuln_id WHERE a.ecosystem = ? AND a.package = ?",
            (ecosystem, package)).fetchall()
        for versions, ranges, vid, src, aliases, summary, vec, score, sev, cwe, refs, mal in rows:
            hit, fixed, unbounded = evaluate(version, json.loads(versions), json.loads(ranges))
            if not hit:
                continue
            al = json.loads(aliases)
            cves = sorted({a for a in al + [vid] if str(a).startswith("CVE-")})
            out.append({"id": vid, "cve": cves[0] if cves else "", "aliases": al, "source": src,
                        "matched_as": f"{ecosystem}:{package}", "summary": summary,
                        "cvss_vector": vec or "", "cvss_score": score, "severity": sev or "",
                        "cwe": json.loads(cwe), "refs": json.loads(refs), "malicious": bool(mal),
                        "fixed": [fixed] if fixed else [], "unbounded": unbounded,
                        "match_keys": [[vid, ecosystem, package]]})
        return out

    def still_affected(self, hit: dict, version: str) -> bool:
        """Re-evaluate a (merged) hit against another version, e.g. a proposed upgrade target."""
        cache = self.__dict__.setdefault("_rows", {})
        for vid, eco, pkg in hit.get("match_keys") or []:
            key = (vid, eco, pkg)
            if key not in cache:
                cache[key] = [(json.loads(a), json.loads(b)) for a, b in self.conn.execute(
                    "SELECT versions, ranges FROM affected WHERE vuln_id = ? AND ecosystem = ? "
                    "AND package = ?", key).fetchall()]
            if any(evaluate(version, vs, rg)[0] for vs, rg in cache[key]):
                return True
        return False

    def enrich(self, v: dict) -> dict:
        cve = v.get("cve")
        k = self._kev(cve) if cve else None
        e, pct = self._epss(cve) if cve else (None, None)
        v.update(kev=bool(k), kev_name=(k or {}).get("name", ""),
                 kev_ransomware=(k or {}).get("ransomware", ""), epss=e, epss_percentile=pct)
        return v


def merge_hits(hits: list) -> list:
    """De-duplicate hits from several sources (OSV + NVD) by CVE, keeping the richest data."""
    merged = {}
    for h in hits:
        key = h["cve"] or h["id"]
        cur = merged.get(key)
        if cur is None:
            merged[key] = dict(h, ids=sorted({h["id"], *([h["cve"]] if h["cve"] else [])}))
            continue
        cur["ids"] = sorted(set(cur["ids"]) | {h["id"]})
        cur["fixed"] = sorted(set(cur["fixed"]) | set(h["fixed"]), key=cmp_to_key(vcompare))
        if cur.get("cvss_score") is None and h.get("cvss_score") is not None:
            for k in ("cvss_score", "cvss_vector", "severity"):
                cur[k] = h[k]
        if not cur.get("severity") and h.get("severity"):
            cur["severity"] = h["severity"]
        cur["cwe"] = sorted(set(cur["cwe"]) | set(h["cwe"]))
        cur["refs"] = (cur["refs"] + [r for r in h["refs"] if r not in cur["refs"]])[:12]
        cur["unbounded"] = cur["unbounded"] and h["unbounded"]
        cur["match_keys"] = cur.get("match_keys", []) + [k for k in h.get("match_keys", [])
                                                         if k not in cur.get("match_keys", [])]
        cur["malicious"] = cur["malicious"] or h["malicious"]
        cur["matched_as"] = cur["matched_as"] + ", " + h["matched_as"] \
            if h["matched_as"] not in cur["matched_as"] else cur["matched_as"]
    out = list(merged.values())
    out.sort(key=lambda v: (0 if v.get("kev") else 1, -(SEV_RANK.get(v.get("severity", ""), -1)),
                            -(v.get("cvss_score") or 0)))
    return out
