"""Component discovery for Quill SCA.

Every component carries how it was identified (``method``), a ``confidence`` and the evidence
(file + matched text), so nothing is reported without a trail back to the artefact.

Component dict keys:
  name, version, ecosystem (Maven|npm|Pub|SwiftURL|CocoaPods|iOS-framework|native|generic),
  package (normalised key for the vuln DB), purl, nvd_products [vendor:product],
  method, confidence (high|medium), evidence [str], locations [relpath], scope, direct (bool|None),
  licenses [str]
"""
from __future__ import annotations

import json
import mmap
import os
import plistlib
import re
from pathlib import Path
from urllib.parse import quote, unquote

from .vulndb import normalize_package

_VER_OK = re.compile(r"^v?\d+(?:[.\-+_][0-9A-Za-z]+)*$")
MAX_BINARY_BYTES = 300 * 1024 * 1024
DEP_DIRS = {"Pods", "Carthage", "node_modules", ".git", "build", "DerivedData", ".build",
            "vendor", "third_party", "ThirdParty", "SourcePackages", ".gradle", ".dart_tool",
            ".symlinks", "ios/Pods"}

# ── native-library version banners (bytes regex, group 1 = version) ──────────
NATIVE_BANNERS = [
    ("openssl", ["openssl:openssl"],
     re.compile(rb"OpenSSL (\d+\.\d+\.\d+[a-z]{0,2})(?:-fips)?\s+\d{1,2} [A-Z][a-z]{2} \d{4}"), None),
    ("curl", ["haxx:curl", "haxx:libcurl"], re.compile(rb"libcurl/(\d+\.\d+\.\d+)"), None),
    ("zlib", ["zlib:zlib"], re.compile(rb"(?:in|de)flate (\d+\.\d+(?:\.\d+){0,2}) Copyright"), None),
    ("libpng", ["libpng:libpng"], re.compile(rb"libpng version (\d+\.\d+\.\d+)"), None),
    ("libexpat", ["libexpat_project:libexpat"], re.compile(rb"expat_(\d+\.\d+\.\d+)"), None),
    ("libjpeg-turbo", ["libjpeg-turbo:libjpeg-turbo"],
     re.compile(rb"libjpeg-turbo version (\d+\.\d+\.\d+)"), None),
    ("ffmpeg", ["ffmpeg:ffmpeg"], re.compile(rb"(?i)ffmpeg version n?(\d+\.\d+(?:\.\d+)?)"), None),
    ("sqlcipher", ["zetetic:sqlcipher"], re.compile(rb"(\d+\.\d+\.\d+) community"), b"sqlcipher"),
]
_SQLITE_SOURCE_ID = re.compile(rb"20\d\d-\d\d-\d\d \d\d:\d\d:\d\d [0-9a-f]{40,64}")
_SQLITE_VERSION = re.compile(rb"\x00(3\.\d{1,2}\.\d{1,2})\x00")

# ── JavaScript library banners (bytes regex on the first 4 KB unless whole=True) ──
JS_BANNERS = [
    ("jquery", re.compile(rb"jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)"), False, None),
    ("bootstrap", re.compile(rb"Bootstrap v(\d+\.\d+\.\d+)"), False, None),
    ("angular", re.compile(rb"AngularJS v(\d+\.\d+\.\d+)"), False, None),
    ("moment", re.compile(rb"//! moment\.js\s*\n//! version : (\d+\.\d+\.\d+)"), False, None),
    ("handlebars", re.compile(rb"handlebars v(\d+\.\d+\.\d+)"), False, None),
    ("dompurify", re.compile(rb"DOMPurify (\d+\.\d+\.\d+)"), False, None),
    ("underscore", re.compile(rb"Underscore\.js (\d+\.\d+\.\d+)"), False, None),
    ("vue", re.compile(rb"Vue\.js v(\d+\.\d+\.\d+)"), False, None),
    ("lodash", re.compile(rb"VERSION = '(\d+\.\d+\.\d+)'"), True, b"lodash.com"),
]
# NVD CPE products for the bundled-JS banners: matched even when the npm OSV feed is not installed.
# (Vue CVEs carry no NVD CPE configurations, so Vue is matched through the npm OSV feed only.)
JS_NVD = {"jquery": ["jquery:jquery"], "bootstrap": ["getbootstrap:bootstrap"],
          "angular": ["angularjs:angularjs", "angularjs:angular.js"], "moment": ["momentjs:moment"],
          "handlebars": ["handlebarsjs:handlebars"], "dompurify": ["cure53:dompurify"],
          "underscore": ["underscorejs:underscore"], "lodash": ["lodash:lodash"]}
_OKHTTP = re.compile(rb"okhttp/(\d+\.\d+\.\d+)")


# ── purl / component builders ────────────────────────────────────────────────
def _purl(eco: str, package: str, version: str, name: str = "") -> str:
    v = f"@{quote(version, safe='')}" if version else ""
    if eco == "Maven" and ":" in package:
        g, a = package.split(":", 1)
        return f"pkg:maven/{g}/{a}{v}"
    if eco == "npm":
        if package.startswith("@") and "/" in package:
            scope, n = package.split("/", 1)
            return f"pkg:npm/{quote(scope, safe='')}/{n}{v}"
        return f"pkg:npm/{package}{v}"
    if eco == "Pub":
        return f"pkg:pub/{package}{v}"
    if eco == "SwiftURL":
        return f"pkg:swift/{package}{v}"
    if eco == "CocoaPods":
        return f"pkg:cocoapods/{name or package}{v}"
    return f"pkg:generic/{quote(name or package, safe='')}{v}"


def make_component(*, name, version, ecosystem, package="", method, confidence, evidence,
                   location="", nvd_products=None, scope="runtime", direct=None, licenses=None):
    version = (version or "").strip()
    if version and not _VER_OK.match(version):
        version = ""
    if version[:1] in ("v", "V") and version[1:2].isdigit():
        version = version[1:]
    pkg = normalize_package(ecosystem, package or name) if ecosystem in (
        "Maven", "npm", "Pub", "SwiftURL") else (package or name).lower()
    return {"name": name, "version": version, "ecosystem": ecosystem, "package": pkg,
            "purl": _purl(ecosystem, package or name, version, name),
            "nvd_products": list(nvd_products or []), "method": method, "confidence": confidence,
            "evidence": [evidence] if evidence else [], "locations": [location] if location else [],
            "scope": scope, "direct": direct, "licenses": list(licenses or [])}


def dedupe(components: list) -> list:
    out = {}
    for c in components:
        key = (c["ecosystem"], c["package"], c["version"])
        cur = out.get(key)
        if cur is None:
            out[key] = c
            continue
        for k in ("evidence", "locations", "licenses", "nvd_products"):
            cur[k] += [x for x in c[k] if x not in cur[k]]
        if c["confidence"] == "high":
            cur["confidence"] = "high"
        if cur["scope"] != "runtime" and c["scope"] == "runtime":
            cur["scope"] = "runtime"
        if c.get("direct"):
            cur["direct"] = True
    return sorted(out.values(), key=lambda c: (c["ecosystem"], c["package"], c["version"]))


def _rel(p: Path, root: Path) -> str:
    try:
        return str(p.relative_to(root))
    except ValueError:
        return str(p)


def _read_bytes(p: Path, limit: int = MAX_BINARY_BYTES):
    try:
        if p.stat().st_size > limit:
            return None
        return p.read_bytes()
    except OSError:
        return None


# ── binary scanners ──────────────────────────────────────────────────────────
def scan_native(path: Path, root: Path) -> list:
    """Banner scan over a read-only memory map: no size cap and no full copy in RAM."""
    try:
        with open(path, "rb") as fh:
            if os.fstat(fh.fileno()).st_size == 0:
                return []
            with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as data:
                return _scan_native_data(data, _rel(path, root))
    except (OSError, ValueError):
        return []


def _scan_native_data(data, rel: str) -> list:
    found = []
    for name, prods, rx, guard in NATIVE_BANNERS:
        if guard and not re.search(re.escape(guard), data, re.I):
            continue
        snippets = {}
        for m in rx.finditer(data):
            snippets.setdefault(m.group(1).decode("ascii", "ignore"), m.group(0).decode("ascii", "ignore"))
        for v in sorted(snippets)[:3]:
            snippet = snippets[v]
            found.append(make_component(
                name=name, version=v, ecosystem="native", method="binary version string",
                confidence="medium", evidence=f"{rel}: \"{snippet}\"", location=rel,
                nvd_products=prods))
    sid_m = _SQLITE_SOURCE_ID.search(data) if data.find(b"SQLite format 3") != -1 else None
    if sid_m:
        cands = sorted({m.group(1).decode() for m in _SQLITE_VERSION.finditer(data)})
        sid = sid_m.group(0).decode("ascii", "ignore")
        ver = cands[0] if len(cands) == 1 else ""
        note = (f"version string \"{ver}\"" if ver else
                f"version not determined ({len(cands)} candidate strings: {', '.join(cands[:5])})")
        found.append(make_component(
            name="sqlite", version=ver, ecosystem="native", method="binary version string",
            confidence="medium" if ver else "low",
            evidence=f"{rel}: SQLite source id \"{sid[:40]}...\"; {note}", location=rel,
            nvd_products=["sqlite:sqlite"]))
    return found


def scan_js(path: Path, root: Path) -> list:
    data = _read_bytes(path, 20 * 1024 * 1024)
    if not data:
        return []
    rel = _rel(path, root)
    head = data[:4096]
    out = []
    for name, rx, whole, guard in JS_BANNERS:
        if guard and guard not in data:
            continue
        m = rx.search(data if whole else head)
        if m:
            out.append(make_component(
                name=name, version=m.group(1).decode(), ecosystem="npm", package=name,
                method="JavaScript library banner", confidence="medium",
                evidence=f"{rel}: \"{m.group(0).decode('utf-8', 'ignore')[:80]}\"", location=rel,
                nvd_products=JS_NVD.get(name)))
    return out


def _plist(path: Path) -> dict:
    try:
        with open(path, "rb") as fh:
            d = plistlib.load(fh)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


# ── iOS bundle ───────────────────────────────────────────────────────────────
def inventory_ios(app_dir: Path) -> list:
    comps = []
    app_dir = Path(app_dir)
    for fw in sorted(app_dir.rglob("*.framework")):
        if not fw.is_dir():
            continue
        if fw.stem == "App" and (fw / "flutter_assets").is_dir():
            continue                                    # Flutter: the app's own compiled Dart code
        rel = _rel(fw, app_dir)
        info = _plist(fw / "Info.plist")
        ver = str(info.get("CFBundleShortVersionString") or "")
        bid = str(info.get("CFBundleIdentifier") or "")
        plist_ev = (f"{rel}/Info.plist: CFBundleShortVersionString=\"{ver}\""
                    + (f", CFBundleIdentifier=\"{bid}\"" if bid else ""))
        exe = fw / str(info.get("CFBundleExecutable") or fw.stem)
        native = scan_native(exe, app_dir) if exe.is_file() else []
        same = [n for n in native if n["name"].lower() == fw.stem.lower()]
        if same:
            # The library's own version banner beats the packaging version in the plist.
            for n in same:
                n["evidence"].append(plist_ev)
        else:
            comps.append(make_component(
                name=fw.stem, version=ver, ecosystem="iOS-framework", package=fw.stem,
                method="framework Info.plist", confidence="medium", evidence=plist_ev, location=rel))
        comps += native
    main_info = _plist(app_dir / "Info.plist")
    main_exe = app_dir / str(main_info.get("CFBundleExecutable") or app_dir.stem.replace(".app", ""))
    if main_exe.is_file():
        comps += scan_native(main_exe, app_dir)
    for dylib in sorted(app_dir.rglob("*.dylib")):
        if not dylib.name.startswith("libswift"):
            comps += scan_native(dylib, app_dir)
    for js in sorted(app_dir.rglob("*.js")):
        comps += scan_js(js, app_dir)
    return dedupe(comps)


# ── Android APK ──────────────────────────────────────────────────────────────
def _kv(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def inventory_android(app_dir: Path) -> list:
    app_dir = Path(app_dir)
    comps = []
    for f in sorted(app_dir.rglob("*.version")):
        if f.parent.name != "META-INF":
            continue
        rel = _rel(f, app_dir)
        try:
            ver = f.read_text(encoding="utf-8", errors="ignore").strip().splitlines()[0].strip()
        except (OSError, IndexError):
            continue
        stem = f.name[:-len(".version")]
        m = re.fullmatch(r"kotlinx_coroutines_(\w+)", stem)
        if m:
            g, a = "org.jetbrains.kotlinx", "kotlinx-coroutines-" + m.group(1).replace("_", "-")
        elif "_" in stem and "." in stem.split("_", 1)[0]:
            g, a = stem.split("_", 1)
        else:
            continue
        comps.append(make_component(
            name=f"{g}:{a}", version=ver, ecosystem="Maven", package=f"{g}:{a}",
            method="META-INF version file", confidence="high",
            evidence=f"{rel}: \"{ver}\"", location=rel))
    for f in sorted(app_dir.rglob("pom.properties")):
        kv = _kv(f.read_text(encoding="utf-8", errors="ignore"))
        g, a, v = kv.get("groupId"), kv.get("artifactId"), kv.get("version")
        if g and a and v:
            rel = _rel(f, app_dir)
            comps.append(make_component(
                name=f"{g}:{a}", version=v, ecosystem="Maven", package=f"{g}:{a}",
                method="Maven pom.properties", confidence="high",
                evidence=f"{rel}: groupId={g} artifactId={a} version={v}", location=rel))
    for f in sorted(app_dir.rglob("*.properties")):
        if f.name == "pom.properties":
            continue
        kv = _kv(f.read_text(encoding="utf-8", errors="ignore")[:4096])
        client, v = kv.get("client", ""), kv.get("version", "")
        group = ("com.google.android.gms" if client.startswith("play-services")
                 else "com.google.firebase" if client.startswith("firebase") else "")
        if group and v:
            rel = _rel(f, app_dir)
            comps.append(make_component(
                name=f"{group}:{client}", version=v, ecosystem="Maven", package=f"{group}:{client}",
                method="Google SDK .properties file", confidence="high",
                evidence=f"{rel}: client={client} version={v}", location=rel))
    for dex in sorted(app_dir.rglob("*.dex")):
        data = _read_bytes(dex)
        if not data:
            continue
        rel = _rel(dex, app_dir)
        for v in sorted({m.group(1).decode() for m in _OKHTTP.finditer(data)}):
            major = int(v.split(".")[0])
            pkg = "com.squareup.okhttp3:okhttp" if major >= 3 else "com.squareup.okhttp:okhttp"
            comps.append(make_component(
                name=pkg, version=v, ecosystem="Maven", package=pkg,
                method="DEX version string", confidence="medium",
                evidence=f"{rel}: \"okhttp/{v}\"", location=rel, nvd_products=["squareup:okhttp"]))
    for so in sorted(app_dir.rglob("*.so")):
        comps += scan_native(so, app_dir)
    for js in sorted(app_dir.rglob("*.js")):
        comps += scan_js(js, app_dir)
    return dedupe(comps)


# ── source tree (lockfiles / manifests) ──────────────────────────────────────
_LOCKFILE_NAMES = {"Podfile.lock", "Package.resolved", "Cartfile.resolved", "gradle.lockfile",
                   "libs.versions.toml", "pubspec.lock", "package-lock.json", "yarn.lock",
                   "gradle.properties"}


def _walk_manifests(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in DEP_DIRS]
        for fn in filenames:
            if fn in _LOCKFILE_NAMES or fn.endswith((".gradle", ".gradle.kts")):
                yield Path(dirpath) / fn


def _parse_podfile_lock(p: Path, root: Path) -> list:
    text = p.read_text(encoding="utf-8", errors="ignore")
    rel = _rel(p, root)
    direct = set()
    m = re.search(r"^DEPENDENCIES:\n((?:  - .*\n)+)", text, re.M)
    if m:
        for line in m.group(1).splitlines():
            n = re.match(r'\s*- "?([^\s"(/]+)', line)
            if n:
                direct.add(n.group(1))
    out = []
    sec = re.search(r"^PODS:\n((?:(?:  |    ).*\n)+)", text, re.M)
    for line in (sec.group(1).splitlines() if sec else []):
        mm = re.match(r'^  - "?([^\s"(]+) \(([^)]+)\)"?:?\s*$', line)
        if not mm:
            continue
        name = mm.group(1).split("/", 1)[0]
        out.append(make_component(
            name=name, version=mm.group(2), ecosystem="CocoaPods", package=name,
            method="Podfile.lock", confidence="high", evidence=f"{rel}: {line.strip()}",
            location=rel, direct=name in direct))
    return out


def _parse_package_resolved(p: Path, root: Path) -> list:
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
    except ValueError:
        return []
    pins = d.get("pins") or (d.get("object") or {}).get("pins") or []
    rel = _rel(p, root)
    out = []
    for pin in pins:
        url = pin.get("location") or pin.get("repositoryURL") or ""
        state = pin.get("state") or {}
        ver = state.get("version") or ""
        name = pin.get("identity") or pin.get("package") or url.rstrip("/").rsplit("/", 1)[-1]
        if not url:
            continue
        out.append(make_component(
            name=name, version=ver, ecosystem="SwiftURL", package=url, method="Package.resolved",
            confidence="high", location=rel,
            evidence=f"{rel}: {url} {ver or ('revision ' + str(state.get('revision', ''))[:12])}"))
    return out


def _parse_cartfile_resolved(p: Path, root: Path) -> list:
    rel = _rel(p, root)
    out = []
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        m = re.match(r'^(github|git)\s+"([^"]+)"\s+"([^"]+)"', line.strip())
        if not m:
            continue
        kind, src, ver = m.groups()
        url = f"github.com/{src}" if kind == "github" and "://" not in src else src
        out.append(make_component(
            name=url.rstrip("/").rsplit("/", 1)[-1].removesuffix(".git"), version=ver,
            ecosystem="SwiftURL", package=url, method="Cartfile.resolved", confidence="high",
            evidence=f"{rel}: {line.strip()}", location=rel))
    return out


_GRADLE_CONF_SCOPE = {"testImplementation": "test", "androidTestImplementation": "test",
                      "testRuntimeOnly": "test", "testCompileOnly": "test",
                      "debugImplementation": "debug", "compileOnly": "build", "kapt": "build",
                      "ksp": "build", "annotationProcessor": "build"}
_GRADLE_DEP = re.compile(
    r"""^\s*(\w+)\s*\(?\s*["']([\w.\-]+):([\w.\-]+):([^"'@\s]+)(?:@\w+)?["']""", re.M)
_GRADLE_VAR = re.compile(r"""^\s*(?:ext\.|extra\[")?(?:val\s+|def\s+|var\s+)?(\w+)"?\]?\s*=\s*["']([\w.\-+]+)["']""",
                         re.M)


def _gradle_vars(files: list) -> dict:
    vars_ = {}
    for f in files:
        text = f.read_text(encoding="utf-8", errors="ignore")
        if f.name == "gradle.properties":
            vars_.update({k: v for k, v in _kv(text).items() if re.match(r"^[\w.\-+]+$", v)})
        else:
            vars_.update(dict(_GRADLE_VAR.findall(text)))
    return vars_


def _parse_gradle(p: Path, root: Path, vars_: dict) -> list:
    rel = _rel(p, root)
    out = []
    for conf, g, a, ver in _GRADLE_DEP.findall(p.read_text(encoding="utf-8", errors="ignore")):
        if not re.match(r"^[a-z]\w*$", conf) or conf in ("id", "classpath", "plugin"):
            continue
        raw = ver
        mv = re.fullmatch(r"\$\{?([\w.]+)\}?", ver)
        if mv:
            ver = vars_.get(mv.group(1), vars_.get(mv.group(1).split(".")[-1], ""))
        scope = _GRADLE_CONF_SCOPE.get(conf, "test" if conf.startswith(("test", "androidTest"))
                                        else "runtime")
        out.append(make_component(
            name=f"{g}:{a}", version=ver, ecosystem="Maven", package=f"{g}:{a}",
            method="Gradle build script", confidence="high" if ver == raw else "medium",
            evidence=f"{rel}: {conf} '{g}:{a}:{raw}'" + (f" (resolved {ver})" if ver != raw else ""),
            location=rel, scope=scope, direct=True))
    return out


def _parse_gradle_lockfile(p: Path, root: Path) -> list:
    rel = _rel(p, root)
    out = []
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        m = re.match(r"^([\w.\-]+):([\w.\-]+):([^=\s]+)=(.*)$", line.strip())
        if not m:
            continue
        g, a, v, confs = m.groups()
        cl = [c.strip() for c in confs.split(",") if c.strip()]
        scope = "test" if cl and all("test" in c.lower() for c in cl) else "runtime"
        out.append(make_component(
            name=f"{g}:{a}", version=v, ecosystem="Maven", package=f"{g}:{a}",
            method="gradle.lockfile", confidence="high", evidence=f"{rel}: {line.strip()[:160]}",
            location=rel, scope=scope))
    return out


def _parse_versions_toml(p: Path, root: Path) -> list:
    try:
        import tomllib
    except ImportError:
        return []
    try:
        d = tomllib.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return []
    versions = d.get("versions") or {}
    rel = _rel(p, root)
    out = []
    for alias, lib in (d.get("libraries") or {}).items():
        g = a = v = ""
        if isinstance(lib, str) and lib.count(":") == 2:
            g, a, v = lib.split(":")
        elif isinstance(lib, dict):
            if lib.get("module") and ":" in lib["module"]:
                g, a = lib["module"].split(":", 1)
            else:
                g, a = lib.get("group", ""), lib.get("name", "")
            vv = lib.get("version")
            if isinstance(vv, str):
                v = vv
            elif isinstance(vv, dict):
                ref = vv.get("ref")
                v = versions.get(ref, "") if ref else (vv.get("strictly") or vv.get("require") or "")
                if isinstance(v, dict):
                    v = v.get("strictly") or v.get("require") or ""
        if g and a:
            out.append(make_component(
                name=f"{g}:{a}", version=str(v), ecosystem="Maven", package=f"{g}:{a}",
                method="Gradle version catalog", confidence="medium",
                evidence=f"{rel}: [libraries] {alias} = {g}:{a}:{v}", location=rel, direct=True))
    return out


def _parse_pubspec_lock(p: Path, root: Path) -> list:
    rel = _rel(p, root)
    out, cur = [], None
    in_packages = False

    def _flush():
        if cur and cur.get("version") and cur.get("source") != "sdk":
            dev = "dev" in cur.get("dependency", "")
            out.append(make_component(
                name=cur["name"], version=cur["version"], ecosystem="Pub", package=cur["name"],
                method="pubspec.lock", confidence="high",
                evidence=f"{rel}: {cur['name']} {cur['version']} ({cur.get('dependency', '')})",
                location=rel, scope="dev" if dev else "runtime",
                direct="direct" in cur.get("dependency", "")))

    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        if re.match(r"^\S", line):
            in_packages = line.startswith("packages:")
            continue
        if not in_packages:
            continue
        m = re.match(r"^  ([\w\-]+):\s*$", line)
        if m:
            _flush()
            cur = {"name": m.group(1)}
            continue
        m = re.match(r'^    (dependency|source|version):\s*"?([^"\n]*)"?\s*$', line)
        if m and cur is not None:
            cur[m.group(1)] = m.group(2).strip()
    _flush()
    return out


def _parse_package_lock(p: Path, root: Path) -> list:
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
    except ValueError:
        return []
    rel = _rel(p, root)
    out = []
    pk = d.get("packages")
    if isinstance(pk, dict):
        for key, info in pk.items():
            if not key or "node_modules/" not in key or not isinstance(info, dict):
                continue
            name = key.rsplit("node_modules/", 1)[-1]
            if info.get("version") and not info.get("link"):
                out.append(make_component(
                    name=name, version=info["version"], ecosystem="npm", package=name,
                    method="package-lock.json", confidence="high",
                    evidence=f"{rel}: \"{key}\" {info['version']}", location=rel,
                    scope="dev" if info.get("dev") else "runtime"))
    else:
        def _walk(deps):
            for name, info in (deps or {}).items():
                if isinstance(info, dict) and info.get("version"):
                    out.append(make_component(
                        name=name, version=info["version"], ecosystem="npm", package=name,
                        method="package-lock.json", confidence="high",
                        evidence=f"{rel}: {name} {info['version']}", location=rel,
                        scope="dev" if info.get("dev") else "runtime"))
                    _walk(info.get("dependencies"))
        _walk(d.get("dependencies"))
    return out


def _parse_yarn_lock(p: Path, root: Path) -> list:
    rel = _rel(p, root)
    out, names = [], []
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        if line and not line.startswith((" ", "#")) and line.rstrip().endswith(":"):
            specs = [s.strip().strip('"') for s in line.rstrip()[:-1].split(",")]
            names = sorted({s.rsplit("@", 1)[0] if s.count("@") > (1 if s.startswith("@") else 0)
                            else s for s in specs if s})
            continue
        m = re.match(r'^\s+version:?\s+"?([^"\s]+)"?\s*$', line)
        if m and names:
            for n in names:
                n = n.split("@npm:", 1)[0]
                if n and not n.startswith("__metadata"):
                    out.append(make_component(
                        name=n, version=m.group(1), ecosystem="npm", package=n,
                        method="yarn.lock", confidence="high", evidence=f"{rel}: {n}@{m.group(1)}",
                        location=rel))
            names = []
    return out


def inventory_source(root: Path) -> list:
    root = Path(root)
    files = list(_walk_manifests(root))
    gradle_files = [f for f in files if f.name.endswith((".gradle", ".gradle.kts"))
                    or f.name == "gradle.properties"]
    gvars = _gradle_vars(gradle_files)
    comps = []
    for f in files:
        n = f.name
        try:
            if n == "Podfile.lock":
                comps += _parse_podfile_lock(f, root)
            elif n == "Package.resolved":
                comps += _parse_package_resolved(f, root)
            elif n == "Cartfile.resolved":
                comps += _parse_cartfile_resolved(f, root)
            elif n == "gradle.lockfile":
                comps += _parse_gradle_lockfile(f, root)
            elif n == "libs.versions.toml":
                comps += _parse_versions_toml(f, root)
            elif n == "pubspec.lock":
                comps += _parse_pubspec_lock(f, root)
            elif n == "package-lock.json":
                comps += _parse_package_lock(f, root)
            elif n == "yarn.lock":
                comps += _parse_yarn_lock(f, root)
            elif n.endswith((".gradle", ".gradle.kts")):
                comps += _parse_gradle(f, root, gvars)
        except (OSError, UnicodeDecodeError):
            continue
    return dedupe(comps)


# ── SBOM input (CycloneDX / SPDX JSON) ───────────────────────────────────────
def derive_supplier(c: dict) -> str:
    """Supplier from identifiers already in the evidence only (never guessed): a supplied SBOM's
    own value, the Maven groupId, the source-host owner, the npm scope, or the NVD vendor."""
    if c.get("supplier"):
        return c["supplier"]
    eco, pkg = c.get("ecosystem"), c.get("package", "")
    if eco == "Maven" and ":" in pkg:
        return pkg.split(":", 1)[0]
    if eco == "SwiftURL" and pkg.count("/") >= 2:
        return pkg.split("/")[1]
    if eco == "npm" and pkg.startswith("@") and "/" in pkg:
        return pkg.split("/", 1)[0]
    if c.get("nvd_products"):
        return c["nvd_products"][0].split(":", 1)[0]
    return ""


def parse_purl(purl: str) -> dict:
    """pkg:type/namespace/name@version?qualifiers#subpath -> parts (best effort)."""
    if not purl or not purl.startswith("pkg:"):
        return {}
    body = purl[4:].split("#", 1)[0].split("?", 1)[0]
    version = ""
    if "@" in body.rsplit("/", 1)[-1]:
        body, version = body.rsplit("@", 1)
    parts = [unquote(x) for x in body.split("/")]
    return {"type": parts[0].lower(), "namespace": "/".join(parts[1:-1]), "name": parts[-1],
            "version": unquote(version)}


def _component_from_ids(name, version, purl, cpe, licenses, rel):
    pp = parse_purl(purl)
    t = pp.get("type", "")
    ns, pn = pp.get("namespace", ""), pp.get("name", "") or name
    version = version or pp.get("version", "")
    eco, pkg = "generic", name
    if t == "maven" and ns:
        eco, pkg = "Maven", f"{ns}:{pn}"
    elif t == "npm":
        eco, pkg = "npm", (f"{ns}/{pn}" if ns else pn)
    elif t == "pub":
        eco, pkg = "Pub", pn
    elif t == "swift" and ns:
        eco, pkg = "SwiftURL", f"{ns}/{pn}"
    elif t == "github" and ns:
        eco, pkg = "SwiftURL", f"github.com/{ns}/{pn}"
    elif t == "cocoapods":
        eco, pkg = "CocoaPods", pn
    nvd = []
    if cpe and cpe.startswith("cpe:2.3:"):
        parts = cpe.split(":")
        if len(parts) > 5:
            nvd = [f"{parts[3]}:{parts[4]}".lower()]
            if not version and parts[5] not in ("*", "-"):
                version = parts[5]
    if eco == "Maven":
        name = pkg                       # group:artifact, the same display name as other modes
    c = make_component(name=name or pn, version=version, ecosystem=eco, package=pkg,
                       method="supplied SBOM", confidence="high",
                       evidence=f"{rel}: {purl or cpe or name} {version}".strip(), location=rel,
                       nvd_products=nvd, licenses=licenses)
    if purl:
        c["purl"] = purl
    return c


def inventory_sbom(path: Path) -> tuple[list, dict]:
    """Return (components, document_info). Raises ValueError for a non-SBOM document."""
    path = Path(path)
    obj = json.loads(path.read_text(encoding="utf-8-sig"))
    rel = path.name
    comps = []
    if isinstance(obj, dict) and (obj.get("bomFormat") == "CycloneDX" or "specVersion" in obj):
        def _walk(nodes):
            for c in nodes or []:
                lics = []
                for l in c.get("licenses") or []:
                    if l.get("expression"):
                        lics.append(l["expression"])
                    elif isinstance(l.get("license"), dict):
                        lics.append(l["license"].get("id") or l["license"].get("name") or "")
                if c.get("type", "library") not in ("application", "operating-system", "device",
                                                    "firmware", "file") or c.get("purl"):
                    comps.append(_component_from_ids(c.get("name", ""), c.get("version", ""),
                                                     c.get("purl", ""), c.get("cpe", ""),
                                                     [x for x in lics if x], rel))
                    sup = c.get("supplier")
                    sup = (sup.get("name", "") if isinstance(sup, dict) else "") \
                        or c.get("publisher", "") or c.get("author", "")
                    if sup:
                        comps[-1]["supplier"] = str(sup)
                _walk(c.get("components"))
        _walk(obj.get("components"))
        md = (obj.get("metadata") or {}).get("component") or {}
        info = {"format": "CycloneDX", "spec": obj.get("specVersion", ""),
                "name": md.get("name", ""), "version": md.get("version", "")}
    elif isinstance(obj, dict) and (str(obj.get("spdxVersion", "")).startswith("SPDX-") or "packages" in obj):
        described = {r.get("relatedSpdxElement") for r in obj.get("relationships") or []
                     if r.get("relationshipType") == "DESCRIBES"}
        prim = {}
        for p in obj.get("packages") or []:
            if p.get("SPDXID") in described and not prim:
                prim = p
                continue
            purl = cpe = ""
            for ref in p.get("externalRefs") or []:
                rt = str(ref.get("referenceType", "")).lower()
                if rt == "purl":
                    purl = ref.get("referenceLocator", "")
                elif rt.startswith("cpe"):
                    cpe = ref.get("referenceLocator", "")
            lics = [x for x in (p.get("licenseConcluded"), p.get("licenseDeclared"))
                    if x and x not in ("NOASSERTION", "NONE")]
            comps.append(_component_from_ids(p.get("name", ""), p.get("versionInfo", ""),
                                             purl, cpe, lics, rel))
            sup = str(p.get("supplier") or "")
            if sup and sup.upper() != "NOASSERTION":
                comps[-1]["supplier"] = re.sub(r"^(Organization|Person):\s*", "", sup)
        info = {"format": "SPDX", "spec": obj.get("spdxVersion", ""),
                "name": prim.get("name", obj.get("name", "")), "version": prim.get("versionInfo", "")}
    else:
        raise ValueError("not a CycloneDX or SPDX JSON document")
    return dedupe(comps), info
