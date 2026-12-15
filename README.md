<details>
<summary><strong>FULL DISCLOSURE</strong> — AI Development & Legal Notice</summary>

---

### AI Development Disclosure

This tool is part of the **pr0t31n toolkit**, a collection of security testing and penetration testing automation tools. The toolkit was created through AI-assisted development, guided by the professional experience and domain expertise of a cybersecurity consultant and penetration tester. Ya, I named it after myself - but to be fair, AI is horrible at naming things.

**The pr0t31n toolkit exists to serve two purposes:**

1. **Automate repetitive penetration testing workflow steps.** Security assessments involve significant amounts of repetitive, procedural work — running sequential tool chains, parsing outputs, correlating findings across tools, and managing engagement data. Automating these steps frees testers to focus on the work that requires human judgment: manual testing, creative attack paths, analysis, and reporting.

2. **Demonstrate the benefits and failures of AI-assisted development.** This toolkit is a real-world case study in building production security tooling with AI assistance. It demonstrates both what AI-assisted development can accomplish and where it falls short. The quality of AI-generated code varies significantly — between context refreshes, the output can range from senior/principal-level software engineering to the work of a still-in-school intern. This inconsistency is itself part of the demonstration.

In the interest of transparency, every tool in the pr0t31n toolkit carries this disclosure. The creator believes that AI-assisted development should be acknowledged openly, not concealed. Users, reviewers, and anyone examining this code should know how it was built so they can evaluate it accordingly.

---

### Legal & Authorization Notice

> **⚠ WARNING: AUTHORIZED USE ONLY**

This tool is designed and intended **exclusively** for use in **authorized security testing engagements**. "Authorized" means **all** of the following conditions are met:

- **Explicit Written Permission.** You possess explicit, documented, written authorization from the owner or authorized representative of the target system(s), network(s), or application(s) to conduct security testing. Verbal agreements are not sufficient.
- **Defined Scope.** The authorization clearly defines the scope of testing, including which systems, networks, IP ranges, applications, and/or endpoints are included. You must not exceed the boundaries of this defined scope under any circumstances.
- **Defined Timeframe.** The authorization specifies the dates and times during which testing is permitted. Testing outside the authorized window is unauthorized testing.
- **Rules of Engagement.** You are operating under a set of rules of engagement (RoE) or equivalent governing document that establishes acceptable testing methods, escalation procedures, emergency contacts, and any restrictions or exclusions.
- **Legal Compliance.** Your testing complies with all applicable local, state, national, and international laws and regulations, including but not limited to the Computer Fraud and Abuse Act (CFAA), the General Data Protection Regulation (GDPR), and equivalent legislation in your jurisdiction.

**Prohibited uses** include but are not limited to: unauthorized access to or testing of any system; testing against systems without explicit written authorization; any activity that violates applicable laws; use for malicious purposes including data theft, extortion, sabotage, or disruption of services; distribution intended to facilitate unauthorized access; and use without a clear legal basis.

**THIS TOOL IS PROVIDED "AS IS," WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, AND NONINFRINGEMENT.**

The creator(s) and contributor(s) accept no responsibility or liability for any damage, loss, legal consequence, or other harm resulting from the use or misuse of this tool — including damage to systems or data, legal penalties or prosecution, loss of data or revenue, and any direct, indirect, incidental, special, consequential, or punitive damages.

**By using this tool, you acknowledge that you are solely responsible for ensuring that your use is authorized, lawful, and within the defined scope of your engagement. You assume all risk associated with the use of this tool.**

Security testing is a professional discipline with significant ethical and legal obligations. Users operating in a professional capacity are expected to adhere to the standards and codes of conduct established by recognized industry bodies, including PTES, OWASP, NIST, and any certifying body under which they hold credentials.

---

</details>

# Quill v1.29.0 -- Mobile Application Security Analysis Tool

Quill is a dual-platform mobile application security analyser supporting iOS (IPA) and Android (APK) targets, plus source-code directories (`--source-dir`). It combines static binary analysis, Frida-based dynamic instrumentation, and MITM traffic capture into a single tool with three selectable analysis modes.

Quill integrates with Crucible v2 for managed execution, real-time log streaming, and cross-tool action-item pipelines that automatically queue Fracture and Siphon scans against discovered web and API targets.

---


> **[View full documentation on the Codex Wiki](https://wiki.pr0t31n.com/tools/quill)** — detailed features, CLI reference, findings catalogue, and integration guides.

## Features

### Dual Platform Support
- **iOS**: IPA extraction, Info.plist parsing, entitlements analysis, binary hardening checks (PIE, NX, stack canary, ARC, RPATH, FairPlay encryption, symbol stripping), framework analysis, permissions enumeration, runtime protection detection (jailbreak detection, certificate pinning)
- **Android**: APK extraction (apktool), AndroidManifest.xml analysis (debuggable, backup, cleartext, exported components, deep links), dangerous permissions enumeration, DEX-level SAST, native `.so` library scanning, network security configuration audit, Firebase detection, APK signing scheme analysis (v1/v2/v3 with Janus risk), APKiD packer/obfuscation detection, tracker SDK identification, behaviour pattern analysis

### Three Analysis Modes
| Mode | What runs | Device required |
|------|-----------|-----------------|
| `static` | Binary unpacking, manifest/plist parsing, SAST, entitlements, permissions, hardening checks, secrets scanning, tracker detection, signing analysis | No |
| `dynamic` | Frida instrumentation, runtime hooking, memory analysis | Yes |
| `full` (default) | Static + dynamic combined in a single pass | Yes (for dynamic phases) |

MITM traffic capture (`--mitm`) is independent of mode and can be combined with any of the three.

`--source-dir DIR` is a fourth, static-only entry point: it scans a source tree instead of an app binary (no device, phases or MITM).

### Static Analysis
- **Manifest / Info.plist parsing** -- exported components, debuggable flags, backup configuration, ATS exceptions, URL schemes, background modes
- **Entitlements extraction** -- get-task-allow, wildcard application-identifier, keychain access groups
- **Binary hardening** -- PIE, NX stack, stack canary, ARC (iOS), RELRO (Android), symbol stripping, debug symbols, FairPlay encryption
- **SAST / secrets scanning** -- AWS keys, Google API keys, Slack tokens, GitHub tokens, Stripe/OpenAI keys, private keys, Firebase endpoints, hardcoded passwords/tokens
- **Permissions analysis** -- dangerous/runtime permission enumeration with protection level classification
- **Network security configuration** -- cleartext traffic, domain pin-sets, NSPinnedDomains (iOS), trust anchors
- **Code-level checks** -- insecure C API imports (gets, sprintf, strcpy), NSLog usage, MODE_WORLD_READABLE/WRITABLE, SQL injection patterns, weak crypto (DES, ECB, MD5, SHA1), WebView JavaScript bridges, insecure random, hardcoded IVs
- **Source code in the bundle (iOS)** -- flags `.m`/`.mm`/`.swift`/`.c`/`.cpp`/`.java`/`.kt` files shipped inside the IPA (QUILL-SRC-001) and runs the source rules below on any source found there
- **Source code rules (QUILL-SRC-002..021)** -- line-level Objective-C / Swift / C checks with file:line evidence: TLS validation disabled, unchecked `credentialForTrust`, cleartext `http://` URLs, weak ciphers/hashes and ECB, hard-coded keys and IVs, insecure `rand()`, secrets in UserDefaults, `kSecAttrAccessibleAlways`, `NSFileProtectionNone`, sensitive values in logs, NSLog, unsafe C string functions, variable format strings, UIWebView, WebView file-URL access, JavaScript bridges, SQL built by string formatting, general pasteboard, and hard-coded secrets. Comments are skipped.
- **Tracker / SDK detection** -- identifies analytics, advertising, and crash-reporting SDKs (Google Analytics, Firebase, Facebook, Adjust, AppsFlyer, Branch, Mixpanel, Amplitude, Braze, Sentry, New Relic, Datadog, and others)
- **APK signing analysis** -- v1 (JAR), v2 (APK Signature Scheme), v3 scheme detection; Janus vulnerability risk assessment; certificate details and validity
- **Browsable activity / deep link analysis** -- URL scheme enumeration, intent filter extraction, deep link attack surface mapping
- **Behaviour pattern analysis** -- API usage vs declared permissions correlation, undeclared permission detection
- **Firebase configuration detection** -- exposed database URLs, API keys, project configuration
- **Domain and URL extraction** -- embedded URLs, email addresses, phone numbers (with false-positive filtering)
- **File hash computation** -- SHA-256, SHA-1, MD5 of the original application binary

### Software Composition Analysis (SCA)
Runs offline in every static mode (IPA, APK, `--source-dir`, `--sbom-in`); `--no-sca` turns it off.
- **Component inventory** -- iOS: framework Info.plist, version banners in the main executable, frameworks and dylibs (OpenSSL, SQLite, SQLCipher, curl, zlib, libpng, expat, libjpeg-turbo, FFmpeg), bundled JS libraries. Android: `META-INF/*.version`, Maven `pom.properties`, Google SDK `.properties`, DEX `okhttp/x.y.z`, `.so` banners, bundled JS. Source trees: Podfile.lock, Package.resolved, Cartfile.resolved, gradle.lockfile, build.gradle(.kts) with `$var` resolution, libs.versions.toml, pubspec.lock, package-lock.json, yarn.lock. Each component records how it was identified, a confidence and the evidence string.
- **Vulnerability matching (QUILL-SCA-001)** -- against an offline DB built from OSV (Maven, SwiftURL, Pub; npm optional), NVD CPE data for native and JS libraries, CISA KEV and EPSS. One finding per vulnerable component: severity = highest CVSS, KEV CVEs named in the description, EPSS per CVE, and the upgrade target -- the lowest published fix that clears the most advisories when each is re-evaluated against it. Dev/test/build-only dependencies are inventoried but not reported.
- **Malicious packages (QUILL-SCA-002, CRITICAL)** -- OSV `MAL-*` reports.
- **License compliance (QUILL-LIC-001..005)** -- from CocoaPods / Settings.bundle acknowledgement plists, framework LICENSE files, Flutter NOTICES, Google OSS-licenses resources, and in source mode Pods / Carthage / SwiftPM checkouts and `node_modules`. Default policy: network copyleft (AGPL/SSPL), strong copyleft (GPL/EUPL) and non-commercial = MEDIUM, weak copyleft (LGPL/MPL/EPL/CDDL) = LOW; override with `--license-policy`. License text that also contains permissive terms is flagged as possible dual licensing, not hidden.
- **SBOM export** -- `sbom.cdx.json` (CycloneDX 1.5, with embedded vulnerabilities, KEV and EPSS properties; ingestible by Bellwether's SBOM tab) and `sbom.spdx.json` (SPDX 2.3). Both validate against the official schemas.
- **SBOM re-test** -- `--sbom-in` re-matches any CycloneDX/SPDX JSON SBOM (an earlier Quill run, the client's, another tool's) against the current DB.

### Dynamic Analysis (Frida)
Frida-based runtime instrumentation on a connected device or emulator. Pre-built scripts and the modular phase system provide:

- **SSL pinning bypass** -- TrustManager bypass (Android), NSURLSession override (iOS)
- **Root/jailbreak detection bypass** -- File.exists hook for su paths (Android), jailbreak path checks (iOS)
- **Data storage monitoring** -- SharedPreferences writes, SQLite queries, keychain/keystore operations
- **Cryptographic operations interception** -- Cipher transforms, MessageDigest algorithms, key generation
- **WebView security monitoring** -- JavaScript bridge exposure, debugging enabled, URL loads, eval calls
- **Biometric authentication monitoring** -- biometric prompt interception, bypass attempts
- **Clipboard monitoring** -- read/write operations for data leakage detection
- **Screenshot protection check** -- verifies FLAG_SECURE and screenshot prevention implementation
- **Authentication flow monitoring** -- credential operations, keychain access, token handling

### MITM Traffic Capture
Independent proxy-based traffic capture via mitmdump. Works with any analysis mode and does not require Frida (though Frida SSL bypass is auto-injected when available).

**Capture features:**
- Persistent mitmproxy CA stored in `/opt/pr0t31n/Quill/.mitmproxy/`
- Auto-import into Burp Java truststore when chaining
- Upstream proxy support (`--mitm-upstream-proxy`) for Burp chain workflows: Device -> Quill MITM -> Burp -> Internet
- Transparent proxy mode (`--mitm-transparent`) for iptables/pf setups
- Auto-passthrough for cert-pinned hosts that reject the MITM CA
- Configurable host ignore patterns (`--mitm-ignore-hosts`)
- Memory threshold monitoring with automatic capture pause
- Combined capture: phases and Frida dynamic checks run inside the MITM proxy window in a single navigation session

**Traffic analysis checks (10):**
| Check | Detects |
|-------|---------|
| Cleartext HTTP | Unencrypted HTTP traffic |
| Sensitive URLs | Credentials, tokens, PII in URL paths/query strings |
| Sensitive bodies | Secrets in request/response bodies |
| Security headers | Missing HSTS, CSP, X-Frame-Options, X-Content-Type-Options |
| API keys | Exposed API keys and tokens in headers/bodies |
| Cookie security | Missing Secure, HttpOnly, SameSite flags |
| Certificate issues | Weak signature algorithms, short validity, self-signed certs |
| Tracker communications | Third-party analytics/advertising SDK traffic |
| Authentication weaknesses | Basic auth, token exposure, credential transmission patterns |
| TLS versions | Deprecated TLS 1.0 / 1.1 connections |

**Output from MITM analysis:**
- HAR export (HTTP Archive format)
- API inventory (discovered endpoints, methods, response codes)
- Traffic analysis report (per-host statistics, protocol breakdown)

### Modular Phase System
Seven self-contained analysis phases that run via an orchestrator. Each phase:
- Declares whether it needs user interaction (manual gates, auto-detect gates)
- Emits findings, log entries, and action items via Crucible tokens
- Receives a DeviceConnector and shared context dict

| Phase | Order | Description | Device required |
|-------|-------|-------------|-----------------|
| `recon` | 100 | Static analysis of extracted binary (metadata, components, secrets, SDKs, binary protections) | No |
| `storage` | 200 | Inspect app data directories for insecure storage (SharedPreferences, SQLite, plist, keychain residue, world-readable files) | Yes |
| `ipc` | 300 | Test inter-process communication attack surface (content providers, deep links, intent injection, SQL injection via content URIs) | Yes |
| `logs` | 400 | Scan device logs (logcat/syslog) for leaked secrets, PII, tokens, internal URLs | Yes |
| `memory` | 500 | Inspect process memory for JWTs, bearer tokens, API keys, passwords, private keys, credit cards, SSNs, PINs | Yes |
| `resilience` | 600 | Test tamper resistance (root/jailbreak detection, SSL pinning, debugger protection, emulator detection, screenshot prevention, clipboard security) | Yes |
| `instrumentation` | 700 | Manage Frida hooks for runtime analysis (9 hook scripts) | Yes |

Select individual phases with `--phases recon,storage,ipc` or skip the system entirely with `--no-phases`.

### Frida Hook Scripts
Nine pre-built Frida scripts in `frida_scripts/`:

| Script | Purpose | Platforms |
|--------|---------|-----------|
| `ssl_bypass.js` | SSL pinning bypass | Android, iOS |
| `root_detect_bypass.js` | Root/jailbreak detection bypass | Android, iOS |
| `crypto_hooks.js` | Cryptographic operations monitor | Android, iOS |
| `auth_hooks.js` | Authentication flow monitor | Android, iOS |
| `clipboard_monitor.js` | Clipboard read/write monitor | Android, iOS |
| `screenshot_check.js` | Screenshot protection check | Android, iOS |
| `keychain_hooks.js` | Keychain/keystore monitor | Android, iOS |
| `webview_hooks.js` | WebView URL loads, JS bridges, eval calls | Android, iOS |
| `biometric_hooks.js` | Biometric authentication monitor | Android, iOS |

### Finding Categories
Every finding carries a category. Newer findings use `Category: Text` titles and take the category from that prefix (e.g. Network Security, Cryptography, Vulnerable Component, Malicious Component, License Compliance); older findings use one of these eight:

- **Transport Security** -- cleartext traffic, missing TLS, weak ciphers, certificate issues, ATS exceptions, missing pinning
- **Application Hardening** -- missing PIE/NX/canary, debug symbols, no obfuscation, root/jailbreak detection absence, no anti-tamper
- **Build Configuration** -- debuggable flag, backup allowed, test-only flags
- **Code Signing** -- unsigned APK, v1-only signing (Janus vulnerable), weak hash algorithm, expired certificates
- **Information Disclosure** -- hardcoded secrets, Firebase exposure, embedded credentials, debug endpoints
- **Privacy** -- tracker SDKs, analytics collection, advertising identifiers
- **Sensitive Data Exposure** -- secrets in memory, tokens in logs, PII in URLs, credentials in request bodies
- **Android Permissions** -- dangerous runtime permissions, over-privileged permission requests

### Third-Party Domain Filtering
MITM analysis automatically filters out noise from known third-party domains (analytics, CDNs, advertising networks) to focus findings on first-party application traffic. The built-in list covers 40+ domain suffixes including Google, Facebook, Cloudflare, Akamai, Fastly, Sentry, Datadog, Segment, Mixpanel, and others. Third-party traffic is still recorded but findings against these domains are suppressed.

### Auto-Queue Pipeline (Crucible Integration)
When running under Crucible (`CRUCIBLE_MANAGED=1`), Quill automatically queues follow-on scans:

**Real-time MITM auto-queue:**
- Monitors captured traffic for API endpoints and web applications
- Captures authentication tokens (headers, cookies, JSON fields) per host
- Queues **Siphon** (API security testing) for discovered API endpoints
- Queues **Fracture** (web application testing) for discovered web targets
- Auth-gated: waits for authentication capture before emitting action items; items without auth go to manual approval
- Deduplicates by (tool, target) pair

**Post-analysis cross-tool action items:**
- Analyses completed findings for cross-tool opportunities
- Queues **Forge** for cloud service audit when AWS/Azure/Google credentials found
- Queues **Siphon** for API testing when API keys or endpoints discovered
- Queues **Fracture** for web testing when WebView URLs discovered

### Role Tagging
Each finding is tagged with the analysis role that produced it:
- `STATIC` -- from static binary analysis
- `FRIDA` -- from dynamic Frida instrumentation
- `MITM` -- from traffic capture analysis

### Findings Catalogue
139 catalogue entries covering all possible findings Quill can emit, with full OWASP, CWE, CVSS, NIST, PCI DSS, and MITRE ATT&CK mappings. Located at `findings_catalogue.json`.

### Device Connectors
Platform-specific device communication:
- **Android**: ADB-based connector with logcat streaming, process management, file pull/push, root detection
- **iOS**: SSH/idevice-based connector with syslog streaming, process management, file operations, jailbreak detection

---

## Requirements

- Python 3.10+
- `androguard` >= 4.1.2 (Android binary XML decoding)
- `mitmproxy` >= 10.0 (MITM traffic capture -- optional, required for `--mitm`)

### System Dependencies

| Tool | Purpose | Platform |
|------|---------|----------|
| `strings` (binutils) | Binary string extraction | Linux (auto-installed) |
| `codesign` | Entitlements extraction | macOS only (Xcode CLI tools) |
| `otool` | Binary hardening analysis | macOS only (Xcode CLI tools) |
| `nm` | Symbol table analysis | macOS / Linux |
| `apktool` | APK decompilation | All (for Android targets) |
| `androguard` (pip) | Binary-XML / DEX parsing (preferred; apktool is the fallback) | All (for Android targets) |
| `jarsigner` | APK signature verification | All (JDK required) |
| `frida` / `frida-tools` | Dynamic instrumentation | All (optional, for dynamic/full mode) |
| `adb` | Android device communication | All (for Android dynamic analysis) |
| `apkid` | Packer/obfuscation detection | All (optional) |
| `apksigner` | APK signature scheme detection | All (Android SDK, optional) |

iOS dynamic analysis additionally requires SSH access to a jailbroken device.

---

## Installation

```bash
cd /opt/pr0t31n/Quill
python3 install.py
```

The installer:
1. Checks Python >= 3.10
2. Installs `binutils` (for `strings`) on Linux if missing
3. Installs Python dependencies from `requirements.txt`

For dynamic analysis, install Frida separately:
```bash
pip3 install --break-system-packages frida-tools
```

---

## Usage

### Static-Only Analysis (no device required)

```bash
# Android APK
python3 quill.py --app com.example.apk --mode static --client-short acme

# iOS IPA
python3 quill.py --app MyApp.ipa --mode static --client-short acme

# Auto-detect platform from file extension
python3 quill.py --app target.apk --mode static
```

### Source Code Directory (white-box)

```bash
# Objective-C / Swift / C project (platform auto-detected from the file mix)
python3 quill.py --source-dir ~/src/MyApp --client-short acme

# Include dependency/build folders (Pods, Carthage, node_modules, build, DerivedData, vendor, ...)
python3 quill.py --source-dir ~/src/MyApp --source-include-deps
```

Runs the source rules (QUILL-SRC-002..021), the Android SAST patterns when `.java`/`.kt` files are present, and URL/domain/email extraction. Evidence: `source_analysis.json` (every hit with file and line). Static-only: cannot be combined with `--app`, `--mitm` or dynamic mode.

### Software Composition: vulnerability DB, SBOM re-test, CI gate

```bash
# Build / refresh the offline vulnerability DB (OSV + NVD + CISA KEV + EPSS); weekly is enough
python3 quill.py --sca-update
python3 quill.py --sca-update --sca-ecosystems Maven,SwiftURL,Pub,npm   # add npm (~225 MB) for RN/Cordova/Capacitor
NVD_API_KEY=... python3 quill.py --sca-update                           # faster NVD fetch with a key

# Re-test an SBOM (no app needed)
python3 quill.py --sbom-in vendor-sbom.cdx.json --client-short acme

# CI: SARIF for code-scanning dashboards (always written) + fail the build on HIGH or worse
python3 quill.py --source-dir . --fail-on high      # exit code 3 when the gate trips

# License policy override
python3 quill.py --app app.ipa --mode static --license-policy policy.json
#   {"categories": {"strong-copyleft": "HIGH", "unknown": "INFO"},
#    "licenses": {"LGPL-2.1": "allow"}, "allow_components": ["SomeLib"]}
```

The DB lives at `/opt/pr0t31n/shared/.vulndb/vulndb.sqlite` (override with `--sca-db` or `$PR0T31N_VULNDB`; falls back to `~/.cache/pr0t31n/vulndb/`). When `/opt/pr0t31n/shared` is root-owned, `sudo pr0t31n-run quill.py --sca-update` refreshes the shared DB; without sudo the update lands in `~/.cache/pr0t31n/vulndb/` and reads use whichever DB is newer. A run without any DB still inventories components and writes the SBOM, and logs that nothing was matched. A DB older than 7 days triggers a warning. `--sca-update` builds into a temp file and swaps it in atomically; a feed that fails keeps its previous data and the command exits 2.

### Full Analysis (static + dynamic)

```bash
# Android -- device connected via ADB
python3 quill.py --app com.example.apk --client-short acme

# iOS -- jailbroken device accessible via SSH
python3 quill.py --app MyApp.ipa --client-short acme --device usb

# Specify target process name
python3 quill.py --app com.example.apk --target-process com.example.app
```

### Dynamic-Only Analysis (Frida instrumentation)

```bash
python3 quill.py --mode dynamic --platform android --target-process com.example.app
```

### MITM Traffic Capture

```bash
# MITM alongside full analysis
python3 quill.py --app com.example.apk --mitm --client-short acme

# MITM-only (no static or dynamic)
python3 quill.py --mitm --platform android --client-short acme

# MITM with Burp upstream proxy chain
python3 quill.py --app com.example.apk --mitm \
    --mitm-upstream-proxy http://127.0.0.1:8080 \
    --mitm-burp-ca /path/to/burp-ca.pem

# Custom port and host ignore
python3 quill.py --app com.example.apk --mitm --mitm-port 9090 \
    --mitm-ignore-hosts '.*\.sentry\.io|.*\.mixpanel\.com'

# Transparent proxy mode
python3 quill.py --app com.example.apk --mitm --mitm-transparent
```

### Phase Selection

```bash
# Run only specific phases
python3 quill.py --app com.example.apk --phases recon,storage,ipc

# Skip the phase system entirely (legacy mode)
python3 quill.py --app com.example.apk --no-phases
```

### Crucible Managed Mode

When launched by Crucible v2, set the environment variable:
```bash
CRUCIBLE_MANAGED=1 python3 quill.py --app com.example.apk --client-short acme --mitm
```

This enables:
- `__CRUCIBLE_LOG__`, `__CRUCIBLE_ERR__`, `__CRUCIBLE_STATUS__` token streaming
- `__CRUCIBLE_FINDING__` real-time finding emission
- `__CRUCIBLE_ACTION_ITEM__` auto-queue pipeline for Fracture/Siphon
- `__CRUCIBLE_PROMPT__` interactive gate prompts

---

## CLI Reference

```
usage: quill [-h] [--app APP] [--ipa IPA] [--platform {ios,android,auto}]
             [--mode {static,dynamic,full}] [--dynamic]
             [--device DEVICE] [--target-process TARGET_PROCESS]
             [--client-short CLIENT_SHORT] [--client-name CLIENT_NAME]
             [--engagement-name ENGAGEMENT_NAME]
             [--mitm] [--mitm-duration SECONDS] [--mitm-port PORT]
             [--mitm-transparent] [--mitm-upstream-proxy URL]
             [--mitm-burp-ca PATH] [--mitm-ignore-hosts REGEX]
             [--project PROJECT] [--phases PHASES] [--no-phases]
             [--source-dir DIR] [--source-include-deps] [--sbom-in SBOM]
             [--sca-update] [--sca-db PATH] [--sca-ecosystems LIST]
             [--sca-no-nvd] [--no-sca] [--license-policy JSON]
             [--fail-on {low,medium,high,critical}] [--version]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--app` | -- | Path to .ipa or .apk file |
| `--ipa` | -- | Legacy alias for `--app` |
| `--platform` | `auto` | Target platform: `ios`, `android`, or `auto` (detect from extension) |
| `--mode` | `full` | Analysis mode: `static`, `dynamic`, or `full` |
| `--dynamic` | -- | Legacy flag, same as `--mode full` |
| `--device` | -- | Frida device ID for dynamic/full mode |
| `--target-process` | -- | Target process name for dynamic analysis |
| `--client-short` | `default` | Client short name for output directory |
| `--client-name` | -- | Full client name (defaults to `--client-short`) |
| `--engagement-name` | `quill run` | Engagement name written to meta.json |
| `--mitm` | -- | Enable MITM traffic capture (works with any mode) |
| `--mitm-port` | `8080` | mitmproxy listen port |
| `--mitm-transparent` | -- | Transparent proxy mode (requires iptables/pf) |
| `--mitm-upstream-proxy` | -- | Upstream proxy URL for chain workflows |
| `--mitm-burp-ca` | -- | Path to upstream proxy CA (cert+key PEM) for single-CA trust |
| `--mitm-ignore-hosts` | -- | Regex of hosts to pass through unintercepted |
| `--mitm-duration` | -- | Deprecated (capture runs until stopped) |
| `--project` | -- | Override output directory path |
| `--phases` | `all` | Comma-separated phase names, or `none` to skip |
| `--no-phases` | -- | Skip the modular phase system entirely |
| `--source-dir` | -- | Scan a source tree instead of an app (static only) |
| `--source-include-deps` | -- | With `--source-dir`: also scan dependency/build folders |
| `--sbom-in` | -- | Re-test a CycloneDX/SPDX JSON SBOM against the vulnerability DB (static only) |
| `--sca-update` | -- | Build/refresh the offline vulnerability DB and exit |
| `--sca-db` | shared path | Vulnerability DB path |
| `--sca-ecosystems` | `Maven,SwiftURL,Pub` | OSV ecosystems for `--sca-update` (`npm` optional) |
| `--sca-no-nvd` | -- | With `--sca-update`: skip the NVD native/JS library feeds |
| `--no-sca` | -- | Skip software composition analysis |
| `--license-policy` | -- | JSON license policy (category/license severities, allow-lists) |
| `--fail-on` | -- | Exit 3 if any finding is at or above `low`/`medium`/`high`/`critical` |
| `--version` | -- | Print version and exit |

---

## Output

Run directories follow the pr0t31n universal output structure:

```
<clients_base>/<client_short>/<year>/quill/<client_short>_<YYYYMMDD_HHMMSS>/
├── meta.json                      # Tool identity, client, engagement
├── findings.json                  # Universal findings (schema v1.1)
├── findings.csv                   # CSV mirror
├── summary.json                   # Risk counts + timing
├── scan.log / scan.log.json       # Timestamped event log
├── errors.log / errors.log.json   # ERROR + TOOL_ERROR entries
├── checkpoint.json                # Resumable checkpoint (findings count + timestamp)
│
├── extract/                       # Extracted application bundle
│   └── Payload/*.app              #   (iOS) or AndroidManifest.xml + classes.dex (Android)
│
├── info_plist.json                # Parsed Info.plist (iOS)
├── info_plist.json.log            # Analysis transcript
├── entitlements.xml               # Extracted entitlements (iOS)
├── entitlements.xml.log           # codesign tool .log
├── strings_raw.txt                # Raw strings output
├── strings_raw.txt.log            # strings tool .log
├── string_findings.txt            # Matched secret patterns
│
├── manifest_analysis.json         # AndroidManifest analysis (Android)
├── permission_analysis.json       # Permission audit results
├── network_security_config.json   # NSC analysis (Android)
├── signing_analysis.json          # APK signing scheme analysis
├── tracker_report.json            # Detected tracker SDKs
├── firebase_report.json           # Firebase configuration findings
├── apkid_report.json              # APKiD packer/obfuscation results
├── browsable_activities.json      # Deep link / URL scheme analysis
├── behaviour_patterns.json        # API usage vs permissions correlation
├── binary_mitigations.json        # Binary hardening check results (iOS)
├── code_analysis.json             # SAST results
├── domains_urls.json              # Extracted domains and URLs
├── emails.json                    # Extracted email addresses
├── file_hashes.json               # SHA-256, SHA-1, MD5 of the binary
├── source_analysis.json           # Source-rule hits with file:line (--source-dir)
├── sca_components.json            # SCA: components, evidence, matched CVEs, licenses, DB state
├── sbom.cdx.json                  # CycloneDX 1.5 SBOM with vulnerabilities
├── sbom.spdx.json                 # SPDX 2.3 SBOM
├── findings.sarif                 # SARIF 2.1.0 for CI / code scanning
│
├── components.json                # Crucible intelligence: app components
├── permissions.json               # Crucible intelligence: permission inventory
├── network_config.json            # Crucible intelligence: network security config
├── secrets.json                   # Crucible intelligence: discovered secrets
├── trackers.json                  # Crucible intelligence: tracker inventory
│
├── mitm/                          # MITM capture artifacts
│   ├── flows.mitm                 # Raw mitmproxy flow dump
│   ├── traffic.har                # HAR export
│   ├── api_inventory.json         # Discovered API endpoints
│   ├── traffic_analysis.json      # Per-host traffic statistics
│   └── evidence/                  # Per-check evidence files
│
├── frida/                         # Frida dynamic analysis output
│   ├── ssl_bypass.json            # SSL pinning bypass results
│   ├── root_detect.json           # Root/jailbreak detection results
│   ├── data_storage.json          # SharedPreferences/SQLite monitoring
│   ├── crypto.json                # Cryptographic operations log
│   └── webview.json               # WebView security observations
│
└── action_items.json              # Cross-tool action items for Crucible
```

---

## Token Protocol

When `CRUCIBLE_MANAGED=1` is set, Quill emits structured tokens on stdout for real-time integration with Crucible v2:

| Token | Purpose |
|-------|---------|
| `__CRUCIBLE_LOG__` | Log message streaming |
| `__CRUCIBLE_ERR__` | Error message streaming |
| `__CRUCIBLE_STATUS__` | Phase/progress status updates (JSON) |
| `__CRUCIBLE_FINDING__` | Real-time finding emission (JSON) |
| `__CRUCIBLE_PROMPT__` | Interactive gate prompts for user action |
| `__CRUCIBLE_ACTION_ITEM__` | Cross-tool auto-queue items (JSON) |

---

## Integration Points

| Tool | Integration |
|------|-------------|
| **Crucible v2** | Managed execution, log streaming, findings display, phase status, MITM controls, action item pipeline |
| **Fracture** | Auto-queued via MITM action items when web targets are discovered |
| **Siphon** | Auto-queued via MITM action items when API endpoints are discovered |
| **Forge** | Auto-queued when cloud service credentials (AWS/Azure/Google) are found |
| **Prometheus** | Findings ingested via universal parser (`meta.json` routing) |
| **FindingsDB** | Dual-write to SQLite alongside JSON when `PR0T31N_FINDINGS_DB` is set |
| **Arbiter** | Catalogue enrichment via `findings_catalogue.json` (139 entries, QUILL-prefixed IDs) |

---

## Directory Structure

```
/opt/pr0t31n/Quill/
├── quill.py                    # Main entry point
├── VERSION                     # 1.29.0
├── requirements.txt            # androguard, mitmproxy
├── install.py                  # Multi-platform installer
├── findings_catalogue.json     # Finding definitions (QUILL-*)
├── sca/                        # Software composition analysis (stdlib only)
│   ├── versions.py             #   Version comparison + CVSS v3 calculator
│   ├── vulndb.py               #   Offline OSV/NVD/KEV/EPSS DB: build + query
│   ├── inventory.py            #   Component identification (IPA/APK/source/SBOM)
│   ├── licenses.py             #   License discovery, SPDX classification, policy
│   └── sbom.py                 #   CycloneDX 1.5 + SPDX 2.3 writers
├── LICENSE                     # GPLv3
├── README.md                   # This file
├── device/                     # Platform device connectors
│   ├── base.py                 #   Abstract DeviceConnector interface
│   ├── android.py              #   ADB-based Android connector
│   └── ios.py                  #   SSH/idevice iOS connector
├── phases/                     # Modular analysis phase system
│   ├── base.py                 #   Phase interface, orchestrator, gates
│   ├── recon.py                #   Phase 1: static binary analysis
│   ├── storage.py              #   Phase 2: data storage inspection
│   ├── ipc.py                  #   Phase 3: IPC attack surface testing
│   ├── logs.py                 #   Phase 4: device log analysis
│   ├── memory.py               #   Phase 5: process memory inspection
│   ├── resilience.py           #   Phase 6: tamper resistance testing
│   └── instrumentation.py      #   Phase 7: Frida hook management
└── frida_scripts/              # Pre-built Frida instrumentation scripts
    ├── ssl_bypass.js
    ├── root_detect_bypass.js
    ├── crypto_hooks.js
    ├── auth_hooks.js
    ├── clipboard_monitor.js
    ├── screenshot_check.js
    ├── keychain_hooks.js
    ├── webview_hooks.js
    └── biometric_hooks.js
```

---

## License

GPLv3
