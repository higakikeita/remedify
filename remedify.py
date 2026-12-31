#!/usr/bin/env python3
"""
remedify - Turn vulnerability scan results into concrete, OS-specific remediation commands.

"copa patches container images. remedify tells you how to patch everything else."

v0.2:
  * Consolidated remediation steps (source-package grouping)
  * "No fix available" section (uses Trivy's Status field)
  * EOL / ESM awareness
  * Input : Trivy JSON (`trivy image|fs|rootfs ... --format json`)
  * Output: Markdown report / shell script / JSON

Usage:
  python3 remedify.py scan.json                    # markdown report (default)
  python3 remedify.py scan.json --format shell     # executable remediation script
  python3 remedify.py scan.json --format json      # machine-readable
  python3 remedify.py scan.json --min-severity HIGH

Stdlib only. No dependencies.
"""

import argparse
import csv
import hashlib
import io
import json
import os
import re
import sys
from collections import defaultdict

__version__ = "0.14.0"

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}

# ---------------------------------------------------------------------------
# Distro handling
# ---------------------------------------------------------------------------

APT_FAMILIES = {"debian", "ubuntu"}
DNF_FAMILIES = {"redhat", "rhel", "centos", "rocky", "almalinux", "alma",
                "oracle", "fedora", "amazon"}
APK_FAMILIES = {"alpine", "wolfi", "chainguard"}
ZYPPER_FAMILIES = {"suse", "opensuse", "sles", "opensuse-leap",
                   "opensuse.leap", "opensuse-tumbleweed"}

# Vendor backport markers embedded in package versions
BACKPORT_PATTERNS = [
    (re.compile(r"ubuntu", re.I), "Ubuntu"),
    (re.compile(r"\+esm", re.I), "Ubuntu ESM"),
    (re.compile(r"\+deb\d+|~deb\d+", re.I), "Debian"),
    (re.compile(r"\.el\d+", re.I), "RHEL"),
    (re.compile(r"\.amzn\d+", re.I), "Amazon Linux"),
]

# Advisory URL patterns worth surfacing (vendor sources first)
ADVISORY_PATTERNS = [
    ("Ubuntu USN", re.compile(r"ubuntu\.com/security/notices|ubuntu\.com/usn")),
    ("Debian DSA", re.compile(r"security-tracker\.debian\.org|debian\.org/security")),
    ("RHEL Errata", re.compile(r"access\.redhat\.com/errata")),
    ("Red Hat CVE", re.compile(r"access\.redhat\.com/security/cve")),
    ("Amazon ALAS", re.compile(r"alas\.aws\.amazon\.com")),
    ("SUSE", re.compile(r"suse\.com/security")),
    ("Alpine", re.compile(r"security\.alpinelinux\.org")),
    ("NVD", re.compile(r"nvd\.nist\.gov")),
]

# Packages whose update implies reboot / service restarts
REBOOT_PACKAGES = re.compile(r"^(linux-image|linux-headers|linux-generic|linux|kernel)(-|$)")
LIBC_PACKAGES = {"libc6", "glibc", "libc-bin", "musl"}
RESTART_HINT_PACKAGES = {
    "openssl": "Restart services that link against OpenSSL (nginx, sshd, etc.).",
    "libssl3": "Restart services that link against OpenSSL (nginx, sshd, etc.).",
    "libssl1.1": "Restart services that link against OpenSSL (nginx, sshd, etc.).",
    "systemd": "Run `systemctl daemon-reexec` or reboot.",
    "dbus": "A reboot is recommended after updating dbus.",
}

# End-of-life distro versions (standard repos no longer receive security fixes).
# Deliberately conservative; roadmap: pull from endoflife.date API.
EOL_VERSIONS = {
    "ubuntu": {
        "versions": {"14.04", "16.04", "18.04", "20.04"},
        "note": ("Ubuntu {v} standard repositories no longer receive security "
                 "updates. Fixes for many CVEs require Ubuntu Pro (ESM). "
                 "Commands below may fail to find the fixed version without "
                 "ESM enrollment."),
    },
    "debian": {
        "versions": {"8", "9", "10"},
        "note": ("Debian {v} is end-of-life. Security fixes may only exist in "
                 "Debian LTS/ELTS. Consider upgrading the base OS."),
    },
    "centos": {
        "versions": {"6", "7", "8"},
        "note": ("CentOS {v} is end-of-life. No further security updates are "
                 "published. Migrate to a supported distribution "
                 "(Rocky/Alma/RHEL/CentOS Stream)."),
    },
    "amazon": {
        "versions": {"1", "2", "2018.03"},
        "note": ("Amazon Linux {v} is end-of-life (AL2 since 2026-06-30). "
                 "Migrate to AL2023."),
    },
}

# Language-package ecosystems: Trivy Result.Type / Sysdig package type -> ecosystem
LANG_ECOSYSTEMS = {
    # Trivy types
    "jar": "java", "pom": "java", "gradle-lockfile": "java", "sbt-lockfile": "java",
    "npm": "npm", "yarn": "npm", "pnpm": "npm", "node-pkg": "npm",
    "pip": "python", "poetry": "python", "pipenv": "python", "python-pkg": "python",
    "gomod": "go", "gobinary": "go",
    "gemspec": "ruby", "bundler": "ruby",
    "composer": "php",
    "cargo": "rust",
    "nuget": "dotnet", "dotnet-core": "dotnet",
    # Sysdig package types
    "java": "java", "javascript": "npm", "python": "python", "golang": "go",
    "ruby": "ruby", "php": "php", "rust": "rust", "c#": "dotnet",
}


def app_fix_action(ecosystem: str, package: str, version: str):
    """Human-actionable fix for an application dependency. Always implies rebuild."""
    if ecosystem == "java":
        return (f"Update `{package}` to `{version}` in pom.xml / build.gradle "
                f"(check the dependency tree: it may be transitive — pin via "
                f"dependencyManagement / constraints).")
    if ecosystem == "npm":
        return f"`npm install {package}@{version}` (update package.json / lockfile)."
    if ecosystem == "python":
        return f"`pip install --upgrade {package}=={version}` and update requirements.txt / lockfile."
    if ecosystem == "go":
        return f"`go get {package}@v{version.lstrip('v')} && go mod tidy`."
    if ecosystem == "ruby":
        return f"Update `{package}` to `{version}` in Gemfile, then `bundle update {package}`."
    if ecosystem == "php":
        return f"`composer require {package}:{version}`."
    if ecosystem == "rust":
        return f"Update `{package}` to `{version}` in Cargo.toml, then `cargo update -p {package}`."
    if ecosystem == "dotnet":
        return f"`dotnet add package {package} --version {version}`."
    return f"Update `{package}` to `{version}` in your dependency manifest."


# Third-party / vendor image detection: you don't build these, so the
# highest-leverage fix is upgrading to the newest vendor tag, not patching
# in place. Patterns are heuristics — extend as needed.
THIRD_PARTY_REGISTRY_PATTERNS = [
    (re.compile(r"^registry\.k8s\.io/"), "Kubernetes"),
    (re.compile(r"^k8s\.gcr\.io/"), "Kubernetes"),
    (re.compile(r"gke-release/"), "Google GKE"),
    (re.compile(r"^gcr\.io/(google-containers|distroless|gke-release)"), "Google"),
    (re.compile(r"^mcr\.microsoft\.com/"), "Microsoft"),
    (re.compile(r"^public\.ecr\.aws/"), "AWS"),
    (re.compile(r"amazonaws\.com/"), "AWS"),
    (re.compile(r"^registry\.(access\.)?redhat\.(com|io)/"), "Red Hat"),
    (re.compile(r"^nvcr\.io/"), "NVIDIA"),
    (re.compile(r"^quay\.io/"), "the vendor"),
    (re.compile(r"^(docker\.io/)?(library/)?(bitnami|grafana|prom|curlimages|"
                r"weaveworksdemos|istio|envoyproxy|fluent|calico)/"), "the vendor"),
]
# Bare official Docker Hub images ("debian:12", "redis:7.0.4", ...)
DOCKER_OFFICIAL_IMAGES = {
    "debian", "ubuntu", "alpine", "centos", "fedora", "rockylinux", "almalinux",
    "amazonlinux", "busybox", "redis", "nginx", "tomcat", "postgres", "mysql",
    "mariadb", "node", "python", "golang", "php", "ruby", "openjdk", "httpd",
    "traefik", "memcached", "mongo", "rabbitmq", "haproxy", "registry", "caddy",
}


def looks_like_image(target: str):
    """Heuristic: does the scan target look like a container image reference
    (registry/repo:tag or @sha256:) rather than a host?"""
    t = _s(target).strip()
    if not t or " " in t:  # "prod-web-host (Ubuntu 22.04)" has a space
        return False
    if "@sha256:" in t or "/" in t:
        return True
    # bare "name:tag" with a plausible tag
    if ":" in t:
        _, _, tag = t.partition(":")
        return bool(tag) and "/" not in tag
    return False


def detect_third_party(target: str):
    """Return a vendor label if the image looks vendor-built, else None."""
    t = _s(target).strip()
    if not t:
        return None
    for pattern, vendor in THIRD_PARTY_REGISTRY_PATTERNS:
        if pattern.search(t):
            return vendor
    # bare official image: no registry, no namespace ("redis:7.0.4")
    name = t.split("@")[0].split(":")[0]
    if "/" not in name and name.lower() in DOCKER_OFFICIAL_IMAGES:
        return "Docker Official Images"
    if name.startswith("docker.io/library/") and \
            name.split("/")[-1] in DOCKER_OFFICIAL_IMAGES:
        return "Docker Official Images"
    return None


# Trivy Status values that mean "no command to give you"
UNFIXED_STATUS_LABELS = {
    "affected": "No vendor fix released yet",
    "fix_deferred": "Fix deferred by vendor",
    "will_not_fix": "Vendor will not fix — assess exposure and mitigate",
    "end_of_life": "Distro version is EOL — no fix will be published",
    "": "No fixed version reported",
}



def _d(x):
    """Coerce to dict."""
    return x if isinstance(x, dict) else {}


def _l(x):
    """Coerce to list."""
    return x if isinstance(x, list) else []


def _s(x):
    """Coerce to string ('' for None/invalid)."""
    if isinstance(x, str):
        return x
    if x is None or isinstance(x, (dict, list)):
        return ""
    return str(x)


# ---------------------------------------------------------------------------
# Input safety (trust boundary)
# ---------------------------------------------------------------------------
# Package names and versions come from scan results, which are derived from a
# scanned image's package DB — a field a malicious base-image author controls.
# remedify emits shell commands from these values, so an unvalidated name like
# "libfoo$(cmd)" would become command injection when the script is run as root.
# We whitelist against distro naming rules and REJECT anything that doesn't
# match, rather than trying to quote-escape hostile input. Rejected findings
# are surfaced separately (never silently dropped).

# OS package identifiers: superset of dpkg/rpm/apk naming rules. Names start
# with alnum; names/versions allow only [A-Za-z0-9 . + - _ : ~]. No shell
# metacharacters ($ ` ; | & < > ( ) space newline quotes …) can pass.
_PKG_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_-]*$")
_PKG_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+~:_-]*$")
# App/lang ecosystems (Go module paths, npm scopes, Maven coords) legitimately
# use "/", "@", "()" — but these never reach a shell (rendered as text/fix
# instructions, or passed to Ansible's argument list), so we validate only that
# they contain no characters that could break our own output framing.
_APP_NAME_RE = re.compile(r"^[^\x00-\x1f`$;&|<>\\\n\r]+$")


def is_safe_os_package(name, version):
    return bool(_PKG_NAME_RE.match(_s(name))) and \
        bool(_PKG_VERSION_RE.match(_s(version)))


# Opaque identifiers from API responses (scan result IDs) go into URL paths.
# A server-controlled "../" or absolute-URL-like value must not redirect our
# request. Whitelist, don't trust the server.
_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def is_safe_identifier(value):
    return bool(_IDENTIFIER_RE.match(_s(value)))


def detect_pkg_manager(family: str, os_name: str):
    f = (family or "").lower()
    if f in APT_FAMILIES:
        return "apt"
    if f in DNF_FAMILIES:
        # Amazon Linux 2 ("2", "2.0", "2 (Karoo)") uses yum; AL2023 and
        # later use dnf. A plain startswith("2") would misclassify "2023".
        if f == "amazon" and re.match(
                r"2(?:\.0+(?:\.\d+)*)?(?:\s|\(|$)", _s(os_name).strip()):
            return "yum"
        return "dnf"
    if f in APK_FAMILIES:
        return "apk"
    if f in ZYPPER_FAMILIES:
        return "zypper"
    return None


def fix_command(pkg_manager: str, packages, version: str, assume_yes: bool = False):
    """Consolidated command for one or more packages sharing a fixed version.

    All package managers pin the target version (deterministic execution,
    not just deterministic text). assume_yes is for scripts (shell/CI);
    interactive report forms stay confirmable."""
    if isinstance(packages, str):
        packages = [packages]
    y = "-y " if assume_yes else ""
    if pkg_manager == "apt":
        specs = " ".join(f"{p}={version}" for p in packages)
        return f"apt-get install {y}--only-upgrade {specs}"
    if pkg_manager in ("dnf", "yum"):
        specs = " ".join(f"{p}-{version}" for p in packages)
        return f"{pkg_manager} update {y}{specs}".replace("  ", " ")
    if pkg_manager == "apk":
        specs = " ".join(f"{p}={version}" for p in packages)
        return f"apk add {specs}"
    if pkg_manager == "zypper":
        ni = "--non-interactive " if assume_yes else ""
        specs = " ".join(f"{p}={version}" for p in packages)
        return f"zypper {ni}install {specs}"
    return None


def preamble(pkg_manager: str):
    return {
        "apt": "apt-get update",
        "dnf": "dnf makecache",
        "yum": "yum makecache",
        "apk": "apk update",
        "zypper": "zypper refresh",
    }.get(pkg_manager)


def detect_backport(version: str):
    for pattern, vendor in BACKPORT_PATTERNS:
        if pattern.search(version or ""):
            return vendor
    return None


# EOL detection reads a vendored endoflife.date snapshot (eol_data.json,
# shipped next to this file). This stays OFFLINE and zero-dependency — the
# crown jewel "scp one file to an air-gapped host" is preserved — while the
# data is kept fresh by a weekly CI job that regenerates the snapshot via PR
# (scripts/update_eol.py). The hardcoded EOL_VERSIONS above is the ultimate
# fallback if the snapshot is missing. --check-eol adds a live network lookup.

# Scanner family spelling -> endoflife.date product slug. Every slug here
# must be vendored in eol_data.json (scripts/update_eol.py PRODUCTS) or the
# offline path silently has no data for that family. wolfi/chainguard have
# no endoflife.date product (rolling releases) — deliberately absent, so
# they report "unknown" rather than a guessed EOL.
ENDOFLIFE_PRODUCTS = {
    "ubuntu": "ubuntu", "debian": "debian", "alpine": "alpine",
    "centos": "centos", "redhat": "rhel", "rhel": "rhel",
    "amazon": "amazon-linux", "rocky": "rocky-linux",
    "rockylinux": "rocky-linux", "almalinux": "almalinux",
    "alma": "almalinux", "oracle": "oracle-linux",
    "oraclelinux": "oracle-linux", "fedora": "fedora",
    "opensuse": "opensuse", "opensuse-leap": "opensuse",
    "opensuse.leap": "opensuse", "suse": "sles", "sles": "sles",
    "photon": "photon",
}

_VENDORED_EOL = None


def _vendored_eol_products():
    global _VENDORED_EOL
    if _VENDORED_EOL is None:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "eol_data.json")
        try:
            with open(path, encoding="utf-8") as f:
                _VENDORED_EOL = _d(json.load(f).get("products"))
        except (OSError, ValueError):
            _VENDORED_EOL = {}
    return _VENDORED_EOL


def _eol_note_from_cycles(family, os_name, cycles, today):
    """Pure matcher. Returns (matched, note): matched=False → caller should fall
    back; matched=True, note=None → supported (trust this over any fallback)."""
    import datetime
    version = _s(os_name).strip().split()[0] if _s(os_name).strip() else ""
    if not version:
        return (False, None)
    for cycle in cycles or []:
        if not isinstance(cycle, dict):
            continue
        cyc = _s(cycle.get("cycle"))
        if not cyc:
            continue
        if version == cyc or version.startswith(cyc + ".") or \
                cyc == version.split(".")[0]:
            eol = cycle.get("eol")
            past = False
            if eol is True:
                past = True
            elif isinstance(eol, str):
                try:
                    past = datetime.date.fromisoformat(eol) <= today
                except ValueError:
                    past = False
            if past:
                when = eol if isinstance(eol, str) else "already"
                return (True, f"{family} {os_name} is end-of-life "
                        f"({when}). Standard repositories no longer receive "
                        f"security updates — plan an OS upgrade.")
            return (True, None)  # explicitly supported
    return (False, None)


def _detect_eol_static(family: str, os_name: str):
    entry = EOL_VERSIONS.get((family or "").lower())
    if entry and str(os_name).strip() in entry["versions"]:
        return entry["note"].format(v=os_name)
    return None


def detect_eol(family: str, os_name: str, today=None):
    """Offline EOL check: vendored endoflife.date snapshot first, hardcoded
    table as fallback. No network."""
    import datetime
    today = today or datetime.date.today()
    product = ENDOFLIFE_PRODUCTS.get(_s(family).lower())
    if product:
        cycles = _vendored_eol_products().get(product)
        matched, note = _eol_note_from_cycles(family, os_name, cycles, today)
        if matched:
            return note
    return _detect_eol_static(family, os_name)


# CISA KEV (Known Exploited Vulnerabilities) membership likewise reads a
# vendored snapshot (kev_data.json, shipped next to this file) so EVERY input
# format gets the same vendor-neutral priority signal offline — not only the
# scanners that happen to flag KEV themselves. Refreshed by
# scripts/update_kev.py via the weekly CI job, same pattern as the EOL
# snapshot. A missing/corrupt snapshot degrades to "no KEV knowledge" and
# never raises; a kev flag already present in the input is always respected
# (the snapshot can only add, never remove).

_VENDORED_KEV = None


def _vendored_kev_cves(path=None):
    global _VENDORED_KEV
    if path is not None:  # explicit path (tests): load fresh, don't cache
        try:
            with open(path, encoding="utf-8") as f:
                cves = json.load(f).get("cves")
            return frozenset(_s(c).strip().upper() for c in cves
                             if _s(c).strip()) \
                if isinstance(cves, list) else frozenset()
        except (OSError, ValueError):
            return frozenset()
    if _VENDORED_KEV is None:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "kev_data.json")
        try:
            with open(path, encoding="utf-8") as f:
                cves = json.load(f).get("cves")
            _VENDORED_KEV = frozenset(
                _s(c).strip().upper() for c in cves if _s(c).strip()) \
                if isinstance(cves, list) else frozenset()
        except (OSError, ValueError):
            _VENDORED_KEV = frozenset()
    return _VENDORED_KEV


def is_kev(vuln_id):
    """Offline CISA KEV membership check against the vendored snapshot."""
    vid = _s(vuln_id).strip().upper()
    return vid.startswith("CVE-") and vid in _vendored_kev_cves()


def _http_get_json(url, timeout=10):
    """Small GET helper; factored out so tests can monkeypatch it."""
    import urllib.request
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode())


def _eol_cache_path(product):
    import tempfile
    d = os.path.join(os.environ.get("REMEDIFY_CACHE_DIR",
                                    os.path.join(tempfile.gettempdir(), "remedify-cache")))
    try:
        os.makedirs(d, exist_ok=True)
    except OSError:
        return None
    return os.path.join(d, f"eol-{product}.json")


def _load_eol_cycles(product, ttl_hours=24):
    """Return endoflife.date cycles for a product, cached to disk with a TTL.
    Returns [] on any error."""
    import time
    path = _eol_cache_path(product)
    if path and os.path.exists(path):
        try:
            if time.time() - os.path.getmtime(path) < ttl_hours * 3600:
                with open(path, encoding="utf-8") as f:
                    return json.load(f)
        except (OSError, ValueError):
            pass
    try:
        data = _http_get_json(f"https://endoflife.date/api/{product}.json")
    except Exception:
        return []
    if not isinstance(data, list):
        return []
    if path:
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(data, f)
        except OSError:
            pass
    return data


def detect_eol_live(family, os_name, today=None):
    """--check-eol path: query endoflife.date over the network (cached ~24h),
    else fall back to the offline detect_eol (vendored snapshot + static
    table). Never raises."""
    import datetime
    today = today or datetime.date.today()
    product = ENDOFLIFE_PRODUCTS.get(_s(family).lower())
    if product:
        matched, note = _eol_note_from_cycles(
            family, os_name, _load_eol_cycles(product), today)
        if matched:
            return note
    return detect_eol(family, os_name, today)


# Base-image tag recommendation (#19). In image context, when the OS is EOL
# or findings have no fix in the current release, patching in place is the
# wrong decision: the durable fix is moving the FROM line to a supported
# release. The recommendation is computed from the same vendored
# endoflife.date snapshot as detect_eol — offline, deterministic, and
# explicit when the snapshot cannot answer (never guessed).
BASE_IMAGE_NAMES = {
    "ubuntu": "ubuntu", "debian": "debian", "alpine": "alpine",
    "amazon": "amazonlinux", "centos": "centos", "fedora": "fedora",
    "rocky": "rockylinux", "rockylinux": "rockylinux",
    "almalinux": "almalinux", "alma": "almalinux",
    "oracle": "oraclelinux", "oraclelinux": "oraclelinux",
    "opensuse": "opensuse/leap", "opensuse-leap": "opensuse/leap",
    "opensuse.leap": "opensuse/leap", "photon": "photon",
    # RHEL/SLES have no plain Docker Hub base image (UBI / registry.suse.com
    # with different tagging) — recommend the cycle only, not a guessed tag.
}


def _cycle_key(cycle):
    """Numeric sort key for a release cycle ('22.04' > '9', '2023' > '2')."""
    parts = []
    for part in _s(cycle).split("."):
        digits = "".join(ch for ch in part if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts)


def _cycle_eol_past(cycle, today):
    import datetime
    eol = cycle.get("eol")
    if eol is True:
        return True
    if isinstance(eol, str):
        try:
            return datetime.date.fromisoformat(eol) <= today
        except ValueError:
            return False
    return False


def base_image_recommendation(family, os_name, today=None, cycles=None):
    """Recommend the next supported base-image tag, or say why not (#19).

    Picks the smallest cycle newer than the current one that is still
    supported (for Ubuntu, LTS cycles only — a base image should not land
    on a 9-month interim release). Returns a dict with status one of
    'recommended', 'none_supported' (snapshot known, nothing newer is
    supported — migrate distro), or 'unknown' (no snapshot data for this
    OS/release, so no recommendation is computed rather than guessed).
    """
    import datetime
    today = today or datetime.date.today()
    fam = _s(family).lower()
    version = _s(os_name).strip().split()[0] if _s(os_name).strip() else ""
    image = BASE_IMAGE_NAMES.get(fam)
    current = f"{image}:{version}" if image and version else None
    base = {"current": current, "current_cycle": version or None,
            "recommended": None, "recommended_cycle": None,
            "recommended_eol": None}
    product = ENDOFLIFE_PRODUCTS.get(fam)
    if cycles is None:
        cycles = _vendored_eol_products().get(product) if product else None
    if not product or not cycles or not version:
        return dict(base, status="unknown",
                    reason=(f"no EOL snapshot data for '{fam or 'unknown'}' — "
                            f"base-image recommendation not computed"))
    known = [c for c in cycles if isinstance(c, dict) and _s(c.get("cycle"))]
    current_known = any(
        version == _s(c["cycle"]) or version.startswith(_s(c["cycle"]) + ".")
        or _s(c["cycle"]) == version.split(".")[0] for c in known)
    if not current_known:
        return dict(base, status="unknown",
                    reason=(f"{fam} {version} is not in the EOL snapshot — "
                            f"base-image recommendation not computed"))
    candidates = []
    for cycle in known:
        cyc = _s(cycle["cycle"])
        if _cycle_key(cyc) <= _cycle_key(version):
            continue
        if _cycle_eol_past(cycle, today):
            continue
        if fam == "ubuntu" and not (cyc.endswith(".04")
                                    and _cycle_key(cyc)[0] % 2 == 0):
            continue  # LTS only for a base image
        candidates.append(cycle)
    if not candidates:
        current_cycle = next(
            (c for c in known
             if version == _s(c["cycle"])
             or version.startswith(_s(c["cycle"]) + ".")
             or _s(c["cycle"]) == version.split(".")[0]), None)
        if current_cycle is not None and not _cycle_eol_past(current_cycle,
                                                             today):
            reason = (f"{fam} {version} is already the newest supported "
                      f"release in the EOL snapshot — no newer base image "
                      f"to recommend")
        else:
            reason = (f"no newer supported {fam} release in the EOL "
                      f"snapshot — migrate to a supported distribution")
        return dict(base, status="none_supported", reason=reason)
    best = min(candidates, key=lambda c: _cycle_key(c["cycle"]))
    cycle = _s(best["cycle"])
    return dict(base, status="recommended",
                recommended=f"{image}:{cycle}" if image else None,
                recommended_cycle=cycle,
                recommended_eol=best.get("eol")
                if isinstance(best.get("eol"), str) else None,
                reason=(f"smallest still-supported {fam} release newer "
                        f"than {version} in the EOL snapshot"
                        + (" (LTS only)" if fam == "ubuntu" else "")))


def classify_references(refs):
    """Return list of (label, url), vendor advisories first, deduped, max 3.

    Near-duplicate advisories from the same family (USN-4142-1 / USN-4142-2)
    are collapsed to the first seen.
    """
    scored = []
    for url in refs or []:
        for i, (label, pattern) in enumerate(ADVISORY_PATTERNS):
            if pattern.search(url):
                scored.append((i, label, url))
                break
    scored.sort(key=lambda t: t[0])
    seen_urls, seen_families, out = set(), set(), []
    for _, label, url in scored:
        if url in seen_urls:
            continue
        family = re.sub(r"-\d+/?$", "", url.rstrip("/"))
        if family in seen_families:
            continue
        seen_urls.add(url)
        seen_families.add(family)
        out.append((label, url))
        if len(out) >= 3:
            break
    return out


def post_update_hints(package: str):
    hints = []
    if REBOOT_PACKAGES.match(package):
        hints.append("Kernel update: reboot required.")
    if package in LIBC_PACKAGES:
        hints.append("libc update: reboot strongly recommended (all processes link against it).")
    if package in RESTART_HINT_PACKAGES:
        hints.append(RESTART_HINT_PACKAGES[package])
    return hints


# ---------------------------------------------------------------------------
# Version comparison (loose; PoC-grade)
# ---------------------------------------------------------------------------

_EPOCH_RE = re.compile(r"^(\d+):(.*)$")


def _split_epoch(v: str):
    """'1:2.3.4' -> (1, '2.3.4'); no epoch -> (0, v). dpkg compares epoch first."""
    m = _EPOCH_RE.match(_s(v))
    if m:
        return int(m.group(1)), m.group(2)
    return 0, _s(v)


def _dpkg_order(c: str):
    """dpkg character order: '~' before everything (even end-of-string),
    then letters, then non-letters by codepoint."""
    if c == "~":
        return -1
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _verrevcmp(a: str, b: str):
    """Faithful port of dpkg's verrevcmp(): alternate comparing non-digit
    runs (via _dpkg_order) and digit runs (numerically)."""
    ia = ib = 0
    la, lb = len(a), len(b)
    while ia < la or ib < lb:
        while ((ia < la and not a[ia].isdigit()) or
               (ib < lb and not b[ib].isdigit())):
            ca = _dpkg_order(a[ia]) if ia < la and not a[ia].isdigit() else 0
            cb = _dpkg_order(b[ib]) if ib < lb and not b[ib].isdigit() else 0
            if ca != cb:
                return -1 if ca < cb else 1
            ia += 1
            ib += 1
        na = 0
        while ia < la and a[ia].isdigit():
            na = na * 10 + int(a[ia])
            ia += 1
        nb = 0
        while ib < lb and b[ib].isdigit():
            nb = nb * 10 + int(b[ib])
            ib += 1
        if na != nb:
            return -1 if na < nb else 1
    return 0


def _split_revision(v: str):
    """dpkg splits upstream/revision at the LAST '-'; missing revision = '0'."""
    if "-" in v:
        upstream, _, revision = v.rpartition("-")
        return upstream, revision
    return v, "0"


def compare_versions(a: str, b: str):
    """-1 / 0 / 1 with dpkg semantics: epoch, then upstream (verrevcmp),
    then Debian revision (verrevcmp). Tilde sorts before release; digit
    runs compare numerically."""
    ea, ra = _split_epoch(a)
    eb, rb = _split_epoch(b)
    if ea != eb:
        return -1 if ea < eb else 1
    ua, va = _split_revision(ra)
    ub, vb = _split_revision(rb)
    c = _verrevcmp(ua, ub)
    if c != 0:
        return c
    return _verrevcmp(va, vb)


# apk (Alpine) suffix order. Unlike dpkg — where '_' is an ordinary character
# sorting AFTER the base version — apk treats these as release-phase markers:
# _alpha < _beta < _pre < _rc < (bare release) < _cvs < _svn < _git < _hg < _p.
# Applying dpkg semantics to apk ranks a release candidate ABOVE its final
# release, so highest_version() would pin e.g. 1.5.0_rc1 as the "fix" (#3).
_APK_SUFFIX_ORDER = {
    "alpha": 0, "beta": 1, "pre": 2, "rc": 3,
    "": 4,  # bare release
    "cvs": 5, "svn": 6, "git": 7, "hg": 8, "p": 9,
}
_APK_SUFFIX_RE = re.compile(r"_(alpha|beta|pre|rc|cvs|svn|git|hg|p)(\d*)$")


def _apk_parse(v):
    """Parse an apk version into comparison keys: (numeric_parts, letter,
    suffix_rank, suffix_num, revision). Faithful to apk_version_compare for
    real Alpine strings: dotted numeric release, optional trailing letter,
    _suffix[N], and the -rN package revision."""
    v = _s(v)
    revision = 0
    m = re.search(r"-r(\d+)$", v)
    if m:
        revision = int(m.group(1))
        v = v[:m.start()]
    suffix_rank, suffix_num = _APK_SUFFIX_ORDER[""], 0
    ms = _APK_SUFFIX_RE.search(v)
    if ms:
        suffix_rank = _APK_SUFFIX_ORDER[ms.group(1)]
        suffix_num = int(ms.group(2)) if ms.group(2) else 0
        v = v[:ms.start()]
    letter = ""
    ml = re.search(r"([a-z])$", v)
    if ml:
        letter, v = ml.group(1), v[:ml.start()]
    parts = [int(p) if p.isdigit() else 0 for p in v.split(".")]
    return parts, letter, suffix_rank, suffix_num, revision


def compare_versions_apk(a, b):
    """-1 / 0 / 1 with apk semantics (see _APK_SUFFIX_ORDER). Used for Alpine /
    Wolfi / Chainguard packages instead of the dpkg comparator."""
    pa, pb = _apk_parse(a), _apk_parse(b)
    parts_a, parts_b = pa[0], pb[0]
    for i in range(max(len(parts_a), len(parts_b))):
        # a longer numeric release outranks a shorter one (1.5.0 > 1.5)
        if i >= len(parts_a):
            return -1
        if i >= len(parts_b):
            return 1
        if parts_a[i] != parts_b[i]:
            return -1 if parts_a[i] < parts_b[i] else 1
    for x, y in zip(pa[1:], pb[1:]):  # letter, suffix_rank, suffix_num, revision
        if x != y:
            return -1 if x < y else 1
    return 0


def highest_version(versions, scheme="dpkg"):
    import functools
    cmp = compare_versions_apk if scheme == "apk" else compare_versions
    return max(versions, key=functools.cmp_to_key(cmp))


# ---------------------------------------------------------------------------
# Major-bump warning (#17)
# ---------------------------------------------------------------------------
# A fix that crosses a major version boundary can break the workload even
# when it closes the CVE. remedify decides the fix; it must also say when
# that fix is not a drop-in patch. The check is deliberately conservative
# (false positives erode trust in every other warning):
#   * epoch and distro revision/suffixes are packaging, not upstream
#     majors -- stripped before comparing (same split as compare_versions);
#   * both versions must start with a plain numeric major (optional "v"
#     prefix for Go); anything else ("r2", "a1", dates) is not warned on;
#   * year-like majors (>= 1000, CalVer) are not semver majors;
#   * only an increase warns -- a downgrade is a different problem;
#   * 0.x -> 0.y (y > x) warns too: semver treats pre-1.0 minor bumps as
#     breaking, which is exactly the risk this warning exists for.

def _major_minor(version):
    """(major, minor|None) of the upstream part, or None if not plainly
    numeric. '1:2.3.4-5ubuntu1' -> (2, 3); 'v1.2.3' -> (1, 2)."""
    _, rest = _split_epoch(_s(version).strip())
    upstream, _ = _split_revision(rest)
    upstream = upstream.lstrip("vV")
    # drop distro/build suffixes: 1.2.3+dfsg, 1.2.3~rc1, 1.2.3.el9 handled
    # by the numeric-prefix match below; a trailing letter (1.1.1k) too.
    m = re.match(r"^(\d+)(?:\.(\d+))?(?:\.\d+)*[a-zA-Z]?(?:[+~_].*)?$",
                 upstream)
    if not m:
        return None
    major = int(m.group(1))
    if major >= 1000:  # CalVer year, not a semver major
        return None
    minor = int(m.group(2)) if m.group(2) is not None else None
    return major, minor


def major_bump_warning(installed, fix_version):
    """Warning string when installed -> fix crosses a major boundary
    (or a pre-1.0 minor boundary), else None."""
    if not installed or not fix_version:
        return None
    a = _major_minor(installed)
    b = _major_minor(fix_version)
    if a is None or b is None:
        return None
    if b[0] > a[0]:
        return (f"Major version bump: {installed} -> {fix_version} crosses "
                f"a major release boundary — expect breaking changes; "
                f"review the upstream changelog and test before applying.")
    if a[0] == 0 and b[0] == 0 and a[1] is not None and b[1] is not None \
            and b[1] > a[1]:
        return (f"Pre-1.0 minor bump: {installed} -> {fix_version} — semver "
                f"treats 0.x minor bumps as breaking; review the upstream "
                f"changelog and test before applying.")
    return None


# ---------------------------------------------------------------------------
# Fix-reachability preflight (#16)
# ---------------------------------------------------------------------------
# A pinned fix version is only a decision if the target's repositories can
# actually serve it. Repos move on (the pinned version is superseded and
# dropped), mirrors lag, and EOL releases stop publishing -- so generated
# scripts verify reachability for every pinned package BEFORE applying
# anything, and abort listing what is unreachable instead of half-applying
# the plan and failing mid-way. --no-preflight opts out (e.g. the fix is
# staged in a local repo the check cannot see).

def preflight_check_command(pkg_manager, package, version):
    """Shell command that exits 0 iff `package` at exactly `version` is
    available from the configured repositories. Package/version have
    already passed is_safe_os_package validation."""
    if pkg_manager == "apt":
        # madison lists every version the repos serve; match exactly.
        return (f"apt-cache madison {package} | "
                f"awk '{{print $3}}' | grep -xF '{version}' >/dev/null")
    if pkg_manager in ("dnf", "yum"):
        return (f"{pkg_manager} list --available '{package}-{version}' "
                f">/dev/null 2>&1")
    if pkg_manager == "apk":
        return (f"apk policy {package} | "
                f"awk -v v='{version}:' '$1 == v {{f=1}} "
                f"END {{exit !f}}'")
    if pkg_manager == "zypper":
        return (f"zypper --non-interactive search -s --match-exact "
                f"{package} | awk -F'|' -v v='{version}' "
                f"'{{gsub(/ /, "", $4); if ($4 == v) f=1}} "
                f"END {{exit !f}}'")
    return None


def preflight_checks(plan):
    """[(package, version, check_command)] for every pinned OS fix."""
    pm = plan.get("pkg_manager")
    checks = []
    if not pm:
        return checks
    for step in plan.get("steps", []):
        if not step.get("command"):
            continue
        for pkg in step["packages"]:
            cmd = preflight_check_command(pm, pkg, step["fix_version"])
            if cmd:
                checks.append((pkg, step["fix_version"], cmd))
    return checks


# ---------------------------------------------------------------------------
# Trivy parser
# ---------------------------------------------------------------------------

def parse_trivy(data: dict):
    meta = _d(data.get("Metadata"))
    os_info = _d(meta.get("OS"))
    family = _s(os_info.get("Family"))
    os_name = _s(os_info.get("Name"))
    target = _s(data.get("ArtifactName")) or "unknown"

    parsed = _empty_parsed(target, family, os_name)

    for result in _l(data.get("Results")):
        if not isinstance(result, dict):
            continue
        klass = result.get("Class")
        is_os = klass in (None, "os-pkgs")
        raw_type = _s(result.get("Type")).lower()
        ecosystem = LANG_ECOSYSTEMS.get(raw_type)
        unknown_eco = None
        if not is_os:
            if klass != "lang-pkgs":
                continue  # secret/config/license results carry no Vulnerabilities
            if not ecosystem:
                unknown_eco = raw_type or "unknown"
        for v in _l(result.get("Vulnerabilities")):
            if not isinstance(v, dict):
                continue
            refs = [r for r in _l(v.get("References")) if isinstance(r, str)]
            if _s(v.get("PrimaryURL")):
                refs = [_s(v.get("PrimaryURL"))] + refs
            _add_finding(
                parsed,
                pkg=_s(v.get("PkgName")),
                installed=_s(v.get("InstalledVersion")) or None,
                fixed=_s(v.get("FixedVersion")).strip(),
                severity=(_s(v.get("Severity")) or "UNKNOWN").upper(),
                vuln_id=_s(v.get("VulnerabilityID")),
                status=_s(v.get("Status")).lower(),
                title=_s(v.get("Title")),
                references=refs,
                ecosystem=None if (is_os or unknown_eco) else ecosystem,
                location=_s(result.get("Target")) if not is_os else None,
                unknown_ecosystem=unknown_eco,
            )
    return parsed


def _empty_parsed(target="unknown", family="", os_name=""):
    return {
        "target": target, "family": family, "os_name": os_name,
        "findings": defaultdict(lambda: {
            "vulns": [], "fixed_versions": set(), "installed": None,
            "max_severity": "UNKNOWN", "references": [],
            "in_use": False, "exploitable": False, "kev": False,
            "severity_raw": set(),
        }),
        "unfixed": defaultdict(lambda: {
            "vulns": [], "installed": None, "max_severity": "UNKNOWN",
            "ecosystem": None,
            "in_use": False, "exploitable": False, "kev": False,
            "severity_raw": set(),
        }),
        "app": defaultdict(lambda: {
            "vulns": [], "fixed_versions": set(), "installed": None,
            "max_severity": "UNKNOWN", "locations": set(),
            "in_use": False, "exploitable": False, "kev": False,
            "severity_raw": set(),
        }),
        # Findings whose ecosystem/package-type we recognise as "not OS" but
        # cannot map to a package manager. We can't generate a command, but we
        # must never silently drop them (see _add_finding).
        "unclassified": defaultdict(lambda: {
            "vulns": [], "fixed_versions": set(), "installed": None,
            "max_severity": "UNKNOWN", "ecosystem": None, "locations": set(),
            "in_use": False, "exploitable": False, "kev": False,
            "severity_raw": set(),
        }),
        "rejected": [],
    }


def _add_finding(parsed, pkg, installed, fixed, severity, vuln_id,
                 status="", title="", references=None, ecosystem=None,
                 location=None, in_use=False, exploitable=False, kev=False,
                 unknown_ecosystem=None, severity_raw=None):
    """Route one vulnerability record into findings / app / unfixed.

    `unknown_ecosystem` is the raw type/ecosystem label of a finding we could
    not map to a package manager: it goes into the `unclassified` bucket so it
    is surfaced (never silently dropped), even though we can't emit a command.
    """
    if not pkg:
        return
    # Vendor-neutral KEV signal: respect the scanner's own flag, and add
    # membership from the vendored CISA KEV snapshot for inputs that don't
    # carry one (Trivy/Grype/OSV/generic). Never removes a flag.
    kev = kev or is_kev(vuln_id)
    sev = severity if severity in SEVERITY_ORDER else \
        {"NEGLIGIBLE": "LOW"}.get(severity, "UNKNOWN")
    vuln = {"id": vuln_id, "severity": sev, "title": title, "status": status}
    if severity_raw is not None:
        # Original (uninterpreted) severity from the scanner, kept so an
        # UNKNOWN derived from it stays auditable instead of silent (#20).
        vuln["severity_raw"] = severity_raw

    def _merge_flags(bucket):
        if severity_raw is not None:
            bucket.setdefault("severity_raw", set()).add(severity_raw)
        bucket["in_use"] = bucket["in_use"] or in_use
        bucket["exploitable"] = bucket["exploitable"] or exploitable
        bucket["kev"] = bucket["kev"] or kev

    if unknown_ecosystem:
        uc = parsed["unclassified"][(unknown_ecosystem, pkg)]
        uc["installed"] = installed or uc["installed"]
        _merge_flags(uc)
        uc["ecosystem"] = unknown_ecosystem
        if location:
            uc["locations"].add(location)
        for candidate in re.split(r"[,\s]+", _s(fixed)):
            if candidate:
                uc["fixed_versions"].add(candidate)
        if SEVERITY_ORDER.get(sev, 0) > SEVERITY_ORDER.get(uc["max_severity"], 0):
            uc["max_severity"] = sev
        uc["vulns"].append(vuln)
        return

    if not fixed or fixed.lower() in ("none", "n/a", "-"):
        u = parsed["unfixed"][pkg]
        u["installed"] = installed or u["installed"]
        _merge_flags(u)
        u["ecosystem"] = ecosystem
        u["vulns"].append(vuln)
        if SEVERITY_ORDER.get(sev, 0) > SEVERITY_ORDER.get(u["max_severity"], 0):
            u["max_severity"] = sev
        return

    if ecosystem:
        # lang-pkg names/versions never reach a shell, but must not break our
        # own output framing (Ansible YAML, markdown).
        if not _APP_NAME_RE.match(pkg) or "\n" in _s(fixed) or "\r" in _s(fixed):
            parsed["rejected"].append({"package": pkg, "reason": "unsafe characters"})
            return
        a = parsed["app"][(ecosystem, pkg)]
        a["installed"] = installed or a["installed"]
        _merge_flags(a)
        if location:
            a["locations"].add(location)
        for candidate in re.split(r"[,\s]+", fixed):
            if candidate:
                a["fixed_versions"].add(candidate)
        if SEVERITY_ORDER.get(sev, 0) > SEVERITY_ORDER.get(a["max_severity"], 0):
            a["max_severity"] = sev
        a["vulns"].append(vuln)
        return

    # OS package -> emitted into shell commands. Whitelist name AND every
    # candidate fixed version; reject (don't escape) anything hostile.
    safe_versions = [c for c in re.split(r"[,\s]+", fixed) if c]
    if not _PKG_NAME_RE.match(pkg) or \
            not all(_PKG_VERSION_RE.match(c) for c in safe_versions):
        parsed["rejected"].append({
            "package": pkg, "cves": [vuln_id] if vuln_id else [],
            "reason": "package name or version failed distro naming validation "
                      "(possible malicious scan input) — not turned into a command"})
        return

    f = parsed["findings"][pkg]
    f["installed"] = installed or f["installed"]
    _merge_flags(f)
    for candidate in re.split(r"[,\s]+", fixed):
        if candidate:
            f["fixed_versions"].add(candidate)
    if SEVERITY_ORDER.get(sev, 0) > SEVERITY_ORDER.get(f["max_severity"], 0):
        f["max_severity"] = sev
    f["vulns"].append(vuln)
    f["references"].extend(references or [])


# ---------------------------------------------------------------------------
# Sysdig CSV parser (vulnerability report exports)
# ---------------------------------------------------------------------------
# Column names vary across Sysdig report templates and versions, so we match
# headers against aliases, case-insensitively. To adapt to a new export
# variant, extend these alias lists — nothing else should need to change.

SYSDIG_COLUMN_ALIASES = {
    "vuln_id": ["vulnerability id", "cve id", "vuln id", "cve", "vulnerability"],
    "severity": ["severity", "vulnerability severity"],
    "package": ["package name", "package", "package path", "resource name"],
    "installed": ["package version", "installed version", "version",
                  "current version"],
    "fixed": ["fix version", "fixed in", "fixed version", "fix",
              "solved in version"],
    "pkg_type": ["package type", "type"],
    "os": ["image os", "os", "operating system", "os name", "distro"],
    "target": ["image", "image name", "hostname", "host", "asset",
               "workload", "image tag"],
}

# Only OS packages get commands; language packages are on the roadmap
SYSDIG_OS_PKG_TYPES = {"os", "deb", "rpm", "apk", "dpkg", ""}


def _sysdig_header_map(fieldnames):
    mapping = {}
    lowered = {(f or "").lstrip("﻿").strip().lower(): f
               for f in fieldnames or []}
    for key, aliases in SYSDIG_COLUMN_ALIASES.items():
        for alias in aliases:
            if alias in lowered:
                mapping[key] = lowered[alias]
                break
    return mapping


def parse_os_string(os_string: str):
    """'Ubuntu 22.04' / 'ubuntu:22.04' / 'rhel 9.3' -> (family, name)."""
    s = _s(os_string).strip().replace(":", " ")
    if not s:
        return "", ""
    parts = s.split()
    family = parts[0].lower()
    if family in ("red", "redhat") and len(parts) > 1 and parts[1].lower() == "hat":
        family, parts = "redhat", [p for p in parts if p.lower() != "hat"]
    if family in ("oracle", "rocky", "alma", "amazon") and len(parts) > 1 \
            and parts[1].lower() == "linux":
        parts = [parts[0]] + parts[2:]  # "Oracle Linux 7.9" -> oracle 7.9
    name = " ".join(parts[1:])
    # normalize common vendor spellings
    family = {"rhel": "redhat", "amazonlinux": "amazon", "amzn": "amazon",
              "rockylinux": "rocky", "rocky-linux": "rocky",
              "oraclelinux": "oracle", "oracle-linux": "oracle",
              "alma": "almalinux",
              "opensuse/leap": "opensuse-leap"}.get(family, family)
    return family, name


def parse_sysdig_csv(text: str, os_override: str = None):
    try:  # tolerate semicolon/tab-delimited exports (Excel locale variants)
        dialect = csv.Sniffer().sniff(text[:4096], delimiters=",;\t")
    except csv.Error:
        dialect = csv.excel
    reader = csv.DictReader(io.StringIO(text), dialect=dialect)
    cols = _sysdig_header_map(reader.fieldnames)
    required = {"vuln_id", "package", "fixed"}
    missing = required - set(cols)
    if missing:
        expected = {k: SYSDIG_COLUMN_ALIASES[k] for k in sorted(missing)}
        sys.exit("error: could not find required column(s) in Sysdig CSV: "
                 f"{sorted(missing)}. Accepted header names: {expected}. "
                 "If your export uses different headers, please open an issue "
                 "with the header row.")

    parsed = _empty_parsed("sysdig-report")
    os_string = ""
    for row in reader:
        def col(key, default=""):
            return (row.get(cols[key], default) or default).strip() if key in cols else default

        pkg = col("package")
        if not pkg:
            continue
        if col("target"):
            parsed["target"] = col("target")
        if col("os"):
            os_string = col("os")

        pkg_type = col("pkg_type").lower()
        ecosystem = None
        unknown_eco = None
        if pkg_type not in SYSDIG_OS_PKG_TYPES:
            ecosystem = LANG_ECOSYSTEMS.get(pkg_type)
            if not ecosystem:
                unknown_eco = pkg_type or "unknown"
        _add_finding(parsed, pkg=pkg, installed=col("installed"),
                     fixed=col("fixed"), severity=(col("severity") or "UNKNOWN").upper(),
                     vuln_id=col("vuln_id"), ecosystem=ecosystem,
                     unknown_ecosystem=unknown_eco)

    parsed["family"], parsed["os_name"] = parse_os_string(os_override or os_string)
    return parsed


# ---------------------------------------------------------------------------
# Grype JSON parser (`grype <target> -o json`)
# ---------------------------------------------------------------------------

GRYPE_OS_TYPES = {"deb", "rpm", "apk"}
GRYPE_LANG_TYPES = {
    "npm": "npm", "python": "python", "java-archive": "java",
    "go-module": "go", "gem": "ruby", "rust-crate": "rust",
    "dotnet": "dotnet", "php-composer": "php",
}


def parse_grype(data: dict):
    distro = _d(data.get("distro"))
    family = _s(distro.get("name")).lower()
    os_name = _s(distro.get("version"))
    source = _d(data.get("source"))
    target = _s(_d(source.get("target")).get("userInput")) or \
        _s(source.get("target")) or "grype-scan"

    parsed = _empty_parsed(target, family, os_name)
    for m in _l(data.get("matches")):
        if not isinstance(m, dict):
            continue
        v = _d(m.get("vulnerability"))
        a = _d(m.get("artifact"))
        a_type = _s(a.get("type")).lower()
        ecosystem = None
        unknown_eco = None
        if a_type not in GRYPE_OS_TYPES:
            ecosystem = GRYPE_LANG_TYPES.get(a_type)
            if not ecosystem:
                unknown_eco = a_type or "unknown"
        fix = _d(v.get("fix"))
        fixed = ""
        if _s(fix.get("state")) == "fixed":
            versions = [x for x in _l(fix.get("versions")) if isinstance(x, str) and x]
            g_scheme = "apk" if a_type == "apk" else "dpkg"
            fixed = versions[0] if len(versions) == 1 else \
                (highest_version(versions, scheme=g_scheme) if versions else "")
        locations = [_s(_d(loc).get("path")) for loc in _l(a.get("locations"))]
        location = next((p for p in locations if p), None)
        _add_finding(
            parsed,
            pkg=_s(a.get("name")),
            installed=_s(a.get("version")) or None,
            fixed=fixed,
            severity=(_s(v.get("severity")) or "UNKNOWN").upper(),
            vuln_id=_s(v.get("id")),
            status="" if fixed else _s(fix.get("state")).replace("-", "_"),
            references=[u for u in _l(v.get("urls")) if isinstance(u, str)],
            ecosystem=ecosystem,
            location=location if (ecosystem or unknown_eco) else None,
            unknown_ecosystem=unknown_eco,
        )
    return parsed


# ---------------------------------------------------------------------------
# OSV-Scanner parser (`osv-scanner --format json`)
# ---------------------------------------------------------------------------
# Shape: {"results": [{"source": {...}, "packages": [
#   {"package": {"name","version","ecosystem"},
#    "vulnerabilities": [{"id", "affected":[{"ranges":[{"events":[{"fixed":..}]}]}],
#                         "database_specific": {"severity": "HIGH"}, ...}]}]}]}
# OSV ecosystems: "Debian:12", "Ubuntu:22.04", "Alpine:v3.19" (OS) and
# "npm", "PyPI", "Go", "Maven", "RubyGems", "crates.io", "Packagist", "NuGet".

OSV_OS_ECOSYSTEMS = {"debian": "debian", "ubuntu": "ubuntu", "alpine": "alpine",
                     "red hat": "redhat", "rocky linux": "rocky",
                     "almalinux": "almalinux", "suse": "suse", "opensuse": "opensuse"}
OSV_LANG_ECOSYSTEMS = {
    "npm": "npm", "pypi": "python", "go": "go", "maven": "java",
    "rubygems": "ruby", "crates.io": "rust", "packagist": "php", "nuget": "dotnet",
}


def _osv_severity(vuln):
    ds = _d(vuln.get("database_specific"))
    sev = _s(ds.get("severity")).upper()
    if sev in SEVERITY_ORDER:
        return sev
    # CVSS score fallback
    for s in _l(vuln.get("severity")):
        score = _s(_d(s).get("score"))
        m = re.search(r"/([0-9.]+)$", score) or re.match(r"^([0-9.]+)$", score)
        if m:
            try:
                v = float(m.group(1))
            except ValueError:
                continue
            return ("CRITICAL" if v >= 9 else "HIGH" if v >= 7 else
                    "MEDIUM" if v >= 4 else "LOW")
    return "UNKNOWN"


def _osv_fixed_version(vuln, scheme="dpkg"):
    """Highest 'fixed' event across affected ranges."""
    fixes = []
    for aff in _l(vuln.get("affected")):
        for rng in _l(_d(aff).get("ranges")):
            for ev in _l(_d(rng).get("events")):
                f = _s(_d(ev).get("fixed"))
                if f:
                    fixes.append(f)
    return highest_version(fixes, scheme=scheme) if fixes else ""


def parse_osv(data: dict, os_override: str = None):
    parsed = _empty_parsed("osv-scan")
    os_string = ""
    for result in _l(data.get("results")):
        if not isinstance(result, dict):
            continue
        src = _d(result.get("source"))
        if _s(src.get("path")):
            parsed["target"] = _s(src.get("path"))
        for p in _l(result.get("packages")):
            if not isinstance(p, dict):
                continue
            pkg = _d(p.get("package"))
            eco_raw = _s(pkg.get("ecosystem"))
            eco_base = eco_raw.split(":")[0].strip().lower()
            ecosystem = None
            unknown_eco = None
            if eco_base in OSV_OS_ECOSYSTEMS:
                if not os_string:
                    os_string = eco_raw.replace(":", " ")
            else:
                ecosystem = OSV_LANG_ECOSYSTEMS.get(eco_base)
                if not ecosystem:
                    unknown_eco = eco_raw or "unknown"
            fix_scheme = "apk" if eco_base == "alpine" else "dpkg"
            for v in _l(p.get("vulnerabilities")):
                if not isinstance(v, dict):
                    continue
                refs = [_s(_d(r).get("url")) for r in _l(v.get("references"))]
                _add_finding(
                    parsed, pkg=_s(pkg.get("name")),
                    installed=_s(pkg.get("version")) or None,
                    fixed=_osv_fixed_version(v, scheme=fix_scheme),
                    severity=_osv_severity(v),
                    vuln_id=_s(v.get("id")),
                    references=[r for r in refs if r],
                    ecosystem=ecosystem,
                    location=_s(src.get("path")) if (ecosystem or unknown_eco) else None,
                    unknown_ecosystem=unknown_eco)
    parsed["family"], parsed["os_name"] = parse_os_string(os_override or os_string)
    return parsed


# ---------------------------------------------------------------------------
# Sysdig scan-result JSON parser (sysdig-cli-scanner / Vulnerability Management API)
# ---------------------------------------------------------------------------
# Shape: {"result": {"metadata": {...}, "packages": [
#   {"type": "os"|"java"|..., "name", "version", "path", "suggestedFix",
#    "vulns": [{"name": "CVE-...", "severity": {"value": "Critical"},
#               "fixedInVersion": "..."}]}]}}
# NOTE: field names validated against sysdig-cli-scanner output; treat as beta
# until confirmed against your tenant's API version.

def _sysdig_severity(sev):
    """Normalize a Sysdig severity to CRITICAL..UNKNOWN.

    String severities ("Critical", {"value": "High"}) are trusted as-is.
    A *numeric-only* severity is NOT mapped: the numeric scale has never
    been verified against a real tenant response, and guessing it could
    silently drop a true Critical under --min-severity/--fail-on (#20).
    Numeric values therefore become UNKNOWN, with the original number
    preserved via _sysdig_severity_raw so the finding stays visible and
    auditable until the scale is verified against real data.
    """
    if isinstance(sev, dict):
        # Prefer a string label if the object carries one.
        for key in ("value", "label", "name", "severity"):
            if isinstance(sev.get(key), str) and sev[key].strip():
                return sev[key].strip().upper()
        sev = sev.get("value", "UNKNOWN")
    if isinstance(sev, bool) or isinstance(sev, (int, float)):
        return "UNKNOWN"
    return (_s(sev) or "UNKNOWN").upper() or "UNKNOWN"


def _sysdig_severity_raw(sev):
    """The original numeric severity, if that is all Sysdig gave us.

    Returns None when a string severity was available (nothing was lost
    in normalization) or when there was no severity at all.
    """
    if isinstance(sev, dict):
        for key in ("value", "label", "name", "severity"):
            if isinstance(sev.get(key), str) and sev[key].strip():
                return None
        sev = sev.get("value")
    if isinstance(sev, bool):
        return None
    if isinstance(sev, (int, float)):
        return int(sev) if float(sev).is_integer() else sev
    return None


def parse_sysdig_json(data: dict, os_override: str = None):
    result = data.get("result", data) if isinstance(data, dict) else {}
    result = _d(result)
    meta = _d(result.get("metadata"))
    target = (_s(meta.get("pullString")) or _s(meta.get("imageId"))
              or _s(result.get("mainAssetName")) or "sysdig-scan")
    os_string = _s(meta.get("baseOs")) or _s(meta.get("os"))

    # packages: list (cli-scanner) or dict keyed by id (VM API v1)
    packages = result.get("packages")
    if isinstance(packages, dict):
        pkg_iter = packages.values()
    else:
        pkg_iter = _l(packages)

    # VM API v1 keeps vulnerabilities in a separate table referenced by id
    vuln_table = result.get("vulnerabilities")
    if isinstance(vuln_table, list):
        vuln_table = {(_s(v.get("id")) or _s(v.get("name"))): v
                      for v in vuln_table if isinstance(v, dict)}
    else:
        vuln_table = _d(vuln_table)

    parsed = _empty_parsed(target)
    for pkg in pkg_iter:
        if not isinstance(pkg, dict):
            continue
        pkg_type = _s(pkg.get("type")).lower()
        ecosystem = None
        unknown_eco = None
        if pkg_type not in SYSDIG_OS_PKG_TYPES:
            ecosystem = LANG_ECOSYSTEMS.get(pkg_type)
            if not ecosystem:
                unknown_eco = pkg_type or "unknown"

        vulns = pkg.get("vulns")
        if not isinstance(vulns, list):
            refs = (_l(pkg.get("vulnsRefs")) or _l(pkg.get("vulnerabilitiesRefs"))
                    or _l(pkg.get("vulnRefs")))
            vulns = [vuln_table[r] for r in refs
                     if isinstance(r, str) and isinstance(vuln_table.get(r), dict)]

        for v in vulns or []:
            if not isinstance(v, dict):
                v = vuln_table.get(v) if isinstance(v, str) else None
                if not isinstance(v, dict):
                    continue
            fixed = (_s(v.get("fixedInVersion")) or _s(v.get("fixVersion"))
                     or _s(pkg.get("suggestedFix")))
            _add_finding(parsed, pkg=_s(pkg.get("name")),
                         installed=_s(pkg.get("version")) or None, fixed=fixed,
                         severity=_sysdig_severity(v.get("severity")),
                         severity_raw=_sysdig_severity_raw(v.get("severity")),
                         vuln_id=_s(v.get("name")) or _s(v.get("vulnName")) or _s(v.get("cve")),
                         ecosystem=ecosystem,
                         unknown_ecosystem=unknown_eco,
                         location=_s(pkg.get("path")) or None,
                         in_use=bool(pkg.get("isRunning")),
                         exploitable=bool(v.get("exploitable")),
                         kev=bool(v.get("cisaKev")))

    if os_override or os_string:
        parsed["family"], parsed["os_name"] = parse_os_string(os_override or os_string)
    return parsed


def fetch_sysdig(api_url: str, token: str, result_id: str = None, filter_expr: str = None,
                 insecure: bool = False, ca_bundle: str = None, limit: int = 1):
    """Fetch a scan result from the Sysdig Vulnerability Management API.

    Without --result-id, lists runtime results and picks the first match.
    Beta: endpoint paths follow the public VM API (v1); report issues with
    your region/API version if they differ.
    """
    import ssl
    import urllib.request

    if insecure:
        ctx = ssl._create_unverified_context()
        print("warning: TLS certificate verification disabled (--insecure). "
              "Use --ca-bundle with your corporate CA for regular use.",
              file=sys.stderr)
    elif ca_bundle:
        ctx = ssl.create_default_context(cafile=ca_bundle)
    else:
        ctx = ssl.create_default_context()

    # strip regular and full-width whitespace that sneaks in via copy-paste
    token = (token or "").strip(" \t\r\n　 ")

    import urllib.error
    import urllib.parse

    base = urllib.parse.urlsplit(api_url.rstrip("/"))
    if base.scheme not in ("http", "https") or not base.netloc:
        sys.exit(f"error: invalid --api-url '{api_url}'.")

    class _NoAuthCrossOrigin(urllib.request.HTTPRedirectHandler):
        """Follow redirects, but strip the bearer token if a redirect leaves
        the original origin — urllib otherwise resends Authorization to the new
        host (no token-stripping like requests has)."""
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            new = super().redirect_request(req, fp, code, msg, headers, newurl)
            if new is not None:
                dest = urllib.parse.urlsplit(newurl)
                if (dest.scheme, dest.netloc) != (base.scheme, base.netloc):
                    try:
                        new.remove_header("Authorization")
                    except Exception:
                        pass
            return new

    opener = urllib.request.build_opener(
        _NoAuthCrossOrigin(),
        urllib.request.HTTPSHandler(context=ctx))

    def get(path):
        req = urllib.request.Request(
            base.geturl() + path,
            headers={"Authorization": f"Bearer {token}",
                     "Accept": "application/json"})
        try:
            with opener.open(req, timeout=30) as resp:
                return json.loads(resp.read().decode())
        except ssl.SSLCertVerificationError as e:
            sys.exit(f"error: TLS verification failed ({e.reason}). If you are "
                     "behind a corporate TLS-inspecting proxy, pass "
                     "--ca-bundle /path/to/corp-ca.pem, or --insecure to test.")

    # API path prefixes vary by tenant generation; probe in order.
    prefixes = ["/secure/vulnerability/v1", "/secure/vulnerability/v1beta1"]
    last_err = None

    if not result_id:
        suffix = f"/runtime-results?limit={max(1, int(limit))}"
        if filter_expr:
            import urllib.parse
            suffix += "&filter=" + urllib.parse.quote(filter_expr)
        listing = prefix = None
        for p in prefixes:
            try:
                listing = get(p + suffix)
                prefix = p
                break
            except urllib.error.HTTPError as e:
                last_err = f"{p}{suffix} -> HTTP {e.code}"
                if e.code == 401:
                    sys.exit("error: 401 Unauthorized. Check SYSDIG_API_TOKEN "
                             "(Settings > Sysdig Secure API token) and that "
                             "--api-url matches your tenant region.")
                if e.code != 404:
                    raise
        if listing is None:
            sys.exit("error: no known runtime-results endpoint responded "
                     f"(last: {last_err}). Your tenant may use a different "
                     "API version — run with a Sysdig scan-result JSON file "
                     "instead, and open an issue with your region.")
        rows = [r for r in _l(listing.get("data")) if isinstance(r, dict)]
        if not rows:
            sys.exit("error: no runtime scan results matched. "
                     "Try --result-id or adjust --filter.")
        results = []
        for row in rows:
            rid = _s(row.get("resultId")) or _s(row.get("id"))
            if not is_safe_identifier(rid):
                print(f"warning: skipping result with unexpected id {rid!r}",
                      file=sys.stderr)
                continue
            name = _s(row.get("mainAssetName")) or _s(row.get("resourceName"))
            print(f"info: fetching {rid} ({name})", file=sys.stderr)
            results.append(get(f"{prefix}/results/{rid}"))
        return results

    if not is_safe_identifier(result_id):
        sys.exit(f"error: --result-id must match [A-Za-z0-9._-]+ (got {result_id!r}).")
    for p in prefixes:
        try:
            return [get(f"{p}/results/{result_id}")]
        except urllib.error.HTTPError as e:
            last_err = f"{p}/results/{result_id} -> HTTP {e.code}"
            if e.code != 404:
                raise
    sys.exit(f"error: result not found on any known endpoint (last: {last_err}).")


# ---------------------------------------------------------------------------
# Generic input parser (public, vendor-neutral schema)
# ---------------------------------------------------------------------------
# Any scanner (or spreadsheet, or in-house tool) can feed remedify by
# converting its output to this documented JSON shape — no parser code
# needed. See docs/generic-input.md for the schema. Findings go through
# the same _add_finding routing and identifier validation as every other
# parser: the trust boundary does not move just because the input is
# "generic".

GENERIC_SCHEMA = "remedify/generic-input"
# ecosystem label -> internal ecosystem. "os" (or absent) = OS package.
GENERIC_ECOSYSTEMS = dict(LANG_ECOSYSTEMS)
GENERIC_ECOSYSTEMS.update({
    "pypi": "python", "maven": "java", "rubygems": "ruby",
    "crates.io": "rust", "packagist": "php", "nuget": "dotnet",
    "go": "go", "npm": "npm", "pip": "python",
})


def parse_generic(data: dict, os_override: str = None):
    """Parse the public generic-input schema (docs/generic-input.md).

    Raises ValueError with a human-readable message on schema violations
    (missing required fields, wrong types) so callers can fail cleanly
    instead of tracebacking. Individual findings with unsafe identifiers
    are rejected by _add_finding and surfaced, never dropped.
    """
    if not isinstance(data, dict):
        raise ValueError("generic input must be a JSON object")
    findings = data.get("findings")
    if not isinstance(findings, list):
        raise ValueError(
            "generic input requires a 'findings' list "
            "(see docs/generic-input.md)")
    os_info = _d(data.get("os"))
    parsed = _empty_parsed(
        target=_s(data.get("target")) or "unknown",
        family=_s(os_info.get("family")).lower(),
        os_name=_s(os_info.get("version")),
    )
    for i, record in enumerate(findings):
        if not isinstance(record, dict):
            raise ValueError(f"findings[{i}] must be an object")
        pkg = _s(record.get("package")).strip()
        if not pkg:
            raise ValueError(f"findings[{i}] is missing required 'package'")
        eco_raw = _s(record.get("ecosystem")).strip().lower()
        ecosystem = None
        unknown_eco = None
        if eco_raw and eco_raw != "os":
            ecosystem = GENERIC_ECOSYSTEMS.get(eco_raw)
            if not ecosystem:
                # Unmappable type: surface in unclassified, never drop.
                unknown_eco = eco_raw
        refs = [r for r in _l(record.get("advisories")) if isinstance(r, str)]
        refs += [r for r in _l(record.get("references")) if isinstance(r, str)]
        _add_finding(
            parsed,
            pkg=pkg,
            installed=_s(record.get("installed_version")) or None,
            fixed=_s(record.get("fixed_version")).strip(),
            severity=(_s(record.get("severity")) or "UNKNOWN").upper(),
            vuln_id=(_s(record.get("cve")) or _s(record.get("vuln_id"))
                     or _s(record.get("id"))),
            status=_s(record.get("status")),
            title=_s(record.get("title")),
            references=refs,
            ecosystem=ecosystem,
            location=_s(record.get("location")) or None,
            in_use=bool(record.get("in_use")),
            exploitable=bool(record.get("exploitable")),
            kev=bool(record.get("kev")),
            unknown_ecosystem=unknown_eco,
        )
    if os_override:
        parsed["family"], parsed["os_name"] = parse_os_string(os_override)
    return parsed


def detect_input_format(raw: str):
    stripped = raw.lstrip()
    if stripped[:1] in ("{", "["):
        try:
            data = json.loads(raw)
        except ValueError:
            return "trivy"
        if not isinstance(data, dict):
            # JSON array/scalar top level: no known scan shape. Fall back
            # to "trivy" so callers fail cleanly (missing 'Results')
            # instead of feeding JSON to the CSV parser.
            return "trivy"
        if _s(data.get("schema")).startswith(GENERIC_SCHEMA):
            return "generic"
        if isinstance(data.get("findings"), list) and data["findings"] and \
                all(isinstance(f, dict) and "package" in f
                    for f in data["findings"]):
            return "generic"
        if "Results" in data:
            return "trivy"
        if "matches" in data:
            return "grype"
        if isinstance(data.get("results"), list) and \
                any(isinstance(r, dict) and "packages" in r
                    for r in data["results"]):
            return "osv"
        # "result" may be any JSON value in malformed/foreign input;
        # only a dict can carry Sysdig's "packages" key. (`in` on an
        # int/None raises TypeError, on a str it substring-matches.)
        result = data.get("result", data)
        if isinstance(result, dict) and "packages" in result:
            return "sysdig-json"
        return "trivy"
    return "sysdig-csv"


# ---------------------------------------------------------------------------
# Plan builder
# ---------------------------------------------------------------------------

def parse_scan_file(path, input_fmt="auto", os_override=None):
    """Read and parse one scan file (or '-' for stdin) into a parsed dict.
    Shared by the plan path and verify. Exits cleanly on bad input."""
    try:
        raw = sys.stdin.read() if path == "-" else \
            open(path, encoding="utf-8-sig").read()
    except OSError as e:
        sys.exit(f"error: cannot read '{path}': {e.strerror or e}")
    if not raw.strip():
        sys.exit(f"error: '{path}' is empty.")
    fmt = input_fmt if input_fmt != "auto" else detect_input_format(raw)

    if fmt in ("trivy", "grype", "osv", "sysdig-json", "generic"):
        try:
            data = json.loads(raw)
        except ValueError as e:
            sys.exit(f"error: '{path}' is not valid JSON ({e}).")
    if fmt == "trivy":
        if "Results" not in data:
            sys.exit(f"error: '{path}' does not look like Trivy JSON (missing 'Results').")
        parsed = parse_trivy(data)
        if os_override:
            parsed["family"], parsed["os_name"] = parse_os_string(os_override)
    elif fmt == "grype":
        parsed = parse_grype(data)
        if os_override:
            parsed["family"], parsed["os_name"] = parse_os_string(os_override)
    elif fmt == "osv":
        parsed = parse_osv(data, os_override=os_override)
    elif fmt == "sysdig-json":
        parsed = parse_sysdig_json(data, os_override=os_override)
    elif fmt == "generic":
        try:
            parsed = parse_generic(data, os_override=os_override)
        except ValueError as e:
            sys.exit(f"error: '{path}': {e}")
    else:
        parsed = parse_sysdig_csv(raw, os_override=os_override)
    # Provenance for the decision record (#26): hash of the exact input
    # bytes we were given, so a decision can be tied back to its scan.
    parsed["input_format"] = fmt
    parsed["input_sha256"] = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    return parsed


# ---------------------------------------------------------------------------
# Suppression — VEX / ignore-list (ADR-0009 "A")
# ---------------------------------------------------------------------------
# A planner that re-surfaces findings a team has already judged (not-affected,
# risk-accepted, false-positive) gets abandoned as noise. Suppression is
# decided MECHANICALLY from operator-supplied inputs (OpenVEX, .remedifyignore)
# — never by an LLM. Suppressed findings are NOT dropped: they move to a
# 'suppressed' bucket with a reason (same principle as never-silently-drop, #2).

_VULN_ID_RE = re.compile(
    r"^(CVE|GHSA|ALAS[0-9]*|RHSA|RHBA|DSA|USN|ELSA|RUSTSEC|PYSEC|GO|OSV)-", re.I)


def _looks_like_vuln_id(tok):
    return bool(_VULN_ID_RE.match(tok))


def _purl_name(purl):
    """'pkg:deb/ubuntu/openssl@1.1.1?arch=amd64' -> 'openssl'; None if not a purl."""
    if isinstance(purl, dict):
        purl = purl.get("@id") or purl.get("purl") or ""
    if not isinstance(purl, str) or not purl.startswith("pkg:"):
        return None
    body = purl[len("pkg:"):].split("@", 1)[0].split("?", 1)[0]
    seg = [s for s in body.split("/") if s]
    return seg[-1] if seg else None


class Suppressor:
    """Deterministic finding suppression. Match precedence: (cve,pkg) > pkg > cve."""

    def __init__(self):
        self._cve_pkg = {}   # (CVE_UPPER, pkg) -> (reason, source)
        self._pkg = {}       # pkg -> (reason, source)
        self._cve = {}       # CVE_UPPER -> (reason, source)

    def __bool__(self):
        return bool(self._cve_pkg or self._pkg or self._cve)

    def add_cve(self, cve, reason, source):
        if cve:
            self._cve.setdefault(cve.upper(), (reason, source))

    def add_pkg(self, pkg, reason, source):
        if pkg:
            self._pkg.setdefault(pkg, (reason, source))

    def add_cve_pkg(self, cve, pkg, reason, source):
        if cve and pkg:
            self._cve_pkg.setdefault((cve.upper(), pkg), (reason, source))

    def match(self, pkg, cve):
        """Return (reason, source) for a (pkg, cve) finding, or None."""
        c = (cve or "").upper()
        if c and pkg and (c, pkg) in self._cve_pkg:
            return self._cve_pkg[(c, pkg)]
        if pkg and pkg in self._pkg:
            return self._pkg[pkg]
        if c and c in self._cve:
            return self._cve[c]
        return None


def load_vex(path, sup):
    """OpenVEX: statements with status not_affected/fixed suppress the matching
    (vulnerability, product) findings. affected/under_investigation are left in
    the plan — they are still actionable."""
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    for st in _l(doc.get("statements")):
        if not isinstance(st, dict):
            continue
        status = _s(st.get("status")).lower()
        if status not in ("not_affected", "fixed"):
            continue
        v = st.get("vulnerability")
        cve = _s(v.get("name") or v.get("@id")) if isinstance(v, dict) else _s(v)
        if not cve:
            continue
        why = (_s(st.get("justification")) or _s(st.get("impact_statement"))
               or _s(st.get("statement")) or status)
        reason = f"VEX {status}: {why}"
        names = [n for n in (_purl_name(p) for p in _l(st.get("products"))) if n]
        if names:
            for n in names:
                sup.add_cve_pkg(cve, n, reason, "vex")
        else:
            # no parseable product scope: trust the operator assertion by CVE
            sup.add_cve(cve, reason, "vex")


def load_ignore(path, sup):
    """.remedifyignore, one rule per line (`#` starts an optional reason):
        CVE-2024-1234                 # any package
        CVE-2024-5678 openssl         # scoped to a package
        pkg:vim   (or a bare name)    # the whole package
    """
    with open(path, encoding="utf-8") as f:
        for raw in f:
            code, _, comment = raw.partition("#")
            toks = code.split()
            if not toks:
                continue
            reason = comment.strip() or "ignore-list"
            first = toks[0]
            if first.startswith("pkg:"):
                sup.add_pkg(first[len("pkg:"):], f"ignored: {reason}", "ignore")
            elif _looks_like_vuln_id(first):
                if len(toks) >= 2 and ":" not in toks[1]:
                    sup.add_cve_pkg(first, toks[1], f"ignored: {reason}", "ignore")
                else:
                    sup.add_cve(first, f"ignored: {reason}", "ignore")
            else:
                sup.add_pkg(first, f"ignored: {reason}", "ignore")


def build_suppressor(vex_paths=None, ignore_paths=None):
    sup = Suppressor()
    for p in vex_paths or []:
        load_vex(p, sup)
    for p in ignore_paths or []:
        load_ignore(p, sup)
    return sup


def _max_severity(vulns):
    best = "UNKNOWN"
    for v in vulns:
        if SEVERITY_ORDER.get(v.get("severity", "UNKNOWN"), 0) > SEVERITY_ORDER.get(best, 0):
            best = v.get("severity", "UNKNOWN")
    return best


def apply_suppressions(parsed, sup):
    """Move suppressed vulns out of the actionable buckets into
    parsed['suppressed'] (with reason). A package whose vulns are ALL suppressed
    is removed entirely (no command is generated); partial suppression keeps the
    remaining vulns and recomputes the package's max severity."""
    parsed.setdefault("suppressed", [])
    if not sup:
        return parsed

    buckets = [("findings", parsed.get("findings", {}), False),
               ("unfixed", parsed.get("unfixed", {}), False),
               ("app", parsed.get("app", {}), True),
               ("unclassified", parsed.get("unclassified", {}), True)]
    for _name, bucket, eco_keyed in buckets:
        for key in list(bucket.keys()):
            entry = bucket[key]
            if eco_keyed:
                eco, pkg = key
            else:
                pkg, eco = key, entry.get("ecosystem")
            kept = []
            for v in entry["vulns"]:
                hit = sup.match(pkg, v.get("id"))
                if hit:
                    reason, source = hit
                    parsed["suppressed"].append({
                        "package": pkg, "ecosystem": eco, "cve": v.get("id"),
                        "severity": v.get("severity", "UNKNOWN"),
                        "reason": reason, "source": source,
                    })
                else:
                    kept.append(v)
            if not kept:
                del bucket[key]
            elif len(kept) != len(entry["vulns"]):
                entry["vulns"] = kept
                entry["max_severity"] = _max_severity(kept)
    parsed["suppressed"].sort(
        key=lambda r: (-SEVERITY_ORDER.get(r["severity"], 0), r["package"], _s(r["cve"])))
    return parsed


def build_plan(parsed, min_severity="UNKNOWN", context="auto", eol_fn=detect_eol,
               preflight=True):
    pkg_manager = detect_pkg_manager(parsed["family"], parsed["os_name"])
    threshold = SEVERITY_ORDER.get(min_severity.upper(), 0)
    # apk (Alpine/Wolfi/Chainguard) orders pre-release suffixes differently
    # from dpkg — pick the OS-package fix with the matching scheme (#3).
    os_scheme = "apk" if pkg_manager == "apk" else "dpkg"

    # Per-package items (kept for JSON consumers / tests)
    items = []
    for pkg, f in sorted(parsed["findings"].items()):
        # UNKNOWN is never filtered out by --min-severity: we don't know it
        # is below the threshold, and silently dropping it is exactly the
        # failure #20 guards against (same principle as unfixed below).
        if f["max_severity"] != "UNKNOWN" and \
                SEVERITY_ORDER.get(f["max_severity"], 0) < threshold:
            continue
        target_version = highest_version(f["fixed_versions"], scheme=os_scheme)
        items.append({
            "package": pkg,
            "installed": f["installed"],
            "fix_version": target_version,
            "severity": f["max_severity"],
            "cves": sorted({v["id"] for v in f["vulns"] if v["id"]}),
            "command": fix_command(pkg_manager, pkg, target_version) if pkg_manager else None,
            "warning": major_bump_warning(f["installed"], target_version),
            "backport": detect_backport(target_version),
            "advisories": classify_references(f["references"]),
            "hints": post_update_hints(pkg),
            "in_use": f["in_use"], "exploitable": f["exploitable"], "kev": f["kev"],
            "severity_raw": sorted(f.get("severity_raw", ())),
        })
    items.sort(key=lambda i: -SEVERITY_ORDER.get(i["severity"], 0))

    # Consolidated steps: same installed+fixed version pair => almost always
    # binary packages built from one source package => one remediation action.
    groups = defaultdict(list)
    for item in items:
        groups[(item["installed"], item["fix_version"])].append(item)

    steps = []
    for (installed, fix_version), members in groups.items():
        packages = [m["package"] for m in members]
        cves = sorted({c for m in members for c in m["cves"]})
        severity = max((m["severity"] for m in members),
                       key=lambda s: SEVERITY_ORDER.get(s, 0))
        advisories, seen = [], set()
        for m in members:
            for a in m["advisories"]:
                if a[1] not in seen:
                    seen.add(a[1])
                    advisories.append(a)
        hints = sorted({h for m in members for h in m["hints"]})
        steps.append({
            "packages": packages,
            "installed": installed,
            "fix_version": fix_version,
            "severity": severity,
            "cves": cves,
            "command": fix_command(pkg_manager, packages, fix_version) if pkg_manager else None,
            "warning": major_bump_warning(installed, fix_version),
            "backport": detect_backport(fix_version),
            "advisories": advisories[:3],
            "hints": hints,
            "in_use": any(m["in_use"] for m in members),
            "exploitable": any(m["exploitable"] for m in members),
            "kev": any(m["kev"] for m in members),
            "severity_raw": sorted({r for m in members
                                    for r in m.get("severity_raw", ())}),
        })
    steps.sort(key=lambda s: (-SEVERITY_ORDER.get(s["severity"], 0),
                              -(s["kev"] * 4 + s["exploitable"] * 2 + s["in_use"])))

    # Application dependencies (lang-pkgs): fix = upgrade + rebuild
    app_steps = []
    for (ecosystem, pkg), a in sorted(parsed.get("app", {}).items()):
        if a["max_severity"] != "UNKNOWN" and \
                SEVERITY_ORDER.get(a["max_severity"], 0) < threshold:
            continue
        fix_version = highest_version(a["fixed_versions"])
        app_steps.append({
            "ecosystem": ecosystem,
            "package": pkg,
            "installed": a["installed"],
            "fix_version": fix_version,
            "severity": a["max_severity"],
            "cves": sorted({v["id"] for v in a["vulns"] if v["id"]}),
            "locations": sorted(a["locations"]),
            "action": app_fix_action(ecosystem, pkg, fix_version),
            "warning": major_bump_warning(a["installed"], fix_version),
            "in_use": a["in_use"], "exploitable": a["exploitable"], "kev": a["kev"],
            "severity_raw": sorted(a.get("severity_raw", ())),
        })
    app_steps.sort(key=lambda s: (-SEVERITY_ORDER.get(s["severity"], 0),
                                  -(s["kev"] * 4 + s["exploitable"] * 2 + s["in_use"])))

    # Unfixed findings (never filtered by min-severity: silent omission erodes trust)
    unfixed = []
    for pkg, u in sorted(parsed["unfixed"].items()):
        statuses = {v["status"] for v in u["vulns"]}
        status = next(iter(statuses)) if len(statuses) == 1 else "mixed"
        unfixed.append({
            "package": pkg,
            "installed": u["installed"],
            "severity": u["max_severity"],
            "cves": sorted({v["id"] for v in u["vulns"] if v["id"]}),
            "status": status,
            "status_label": UNFIXED_STATUS_LABELS.get(status, f"Status: {status}"),
            "in_use": u["in_use"], "exploitable": u["exploitable"], "kev": u["kev"],
            "severity_raw": sorted(u.get("severity_raw", ())),
        })
    unfixed.sort(key=lambda i: -SEVERITY_ORDER.get(i["severity"], 0))

    # Unclassified findings (unknown ecosystem): surfaced, never command-ified.
    # Like unfixed, never filtered by min-severity — omitting them silently is
    # exactly the failure this bucket exists to prevent.
    unclassified = []
    for (eco, pkg), u in sorted(parsed.get("unclassified", {}).items()):
        unclassified.append({
            "ecosystem": eco,
            "package": pkg,
            "installed": u["installed"],
            "fix_version": highest_version(u["fixed_versions"]) or None,
            "warning": major_bump_warning(
                u["installed"], highest_version(u["fixed_versions"])),
            "severity": u["max_severity"],
            "cves": sorted({v["id"] for v in u["vulns"] if v["id"]}),
            "locations": sorted(u["locations"]),
            "in_use": u["in_use"], "exploitable": u["exploitable"], "kev": u["kev"],
            "severity_raw": sorted(u.get("severity_raw", ())),
        })
    unclassified.sort(key=lambda i: -SEVERITY_ORDER.get(i["severity"], 0))

    third_party = detect_third_party(parsed["target"])
    if context == "auto":
        effective_context = "image" if (third_party or
                                        looks_like_image(parsed["target"])) else "host"
    else:
        effective_context = context

    eol_warning = eol_fn(parsed["family"], parsed["os_name"])
    # #19: in image context, an EOL OS or findings with no fix in the
    # current release mean the decision is "move the base image", not
    # "patch harder". Surface the computed tag (or why none is computed).
    base_image = None
    if effective_context == "image" and (eol_warning or unfixed):
        base_image = base_image_recommendation(parsed["family"],
                                               parsed["os_name"])
        base_image["trigger"] = ("os_eol" if eol_warning
                                 else "no_fix_in_current_release")

    return {
        "target": parsed["target"],
        "os": f'{parsed["family"]} {parsed["os_name"]}'.strip(),
        "pkg_manager": pkg_manager,
        "preflight": bool(preflight),
        "preamble": preamble(pkg_manager) if pkg_manager else None,
        "eol_warning": eol_warning,
        "base_image": base_image,
        "third_party": third_party,
        "context": effective_context,
        "items": items,
        "steps": steps,
        "app_steps": app_steps,
        "unfixed": unfixed,
        "unclassified": unclassified,
        "suppressed": parsed.get("suppressed", []),
        "rejected": parsed.get("rejected", []),
        "input_format": parsed.get("input_format"),
        "input_sha256": parsed.get("input_sha256"),
    }


# ---------------------------------------------------------------------------
# Fleet summary (multi-workload aggregation)
# ---------------------------------------------------------------------------

def build_fleet_summary(plans, top=15):
    """Aggregate identical fixes across workloads: one fix -> N targets."""
    agg = {}

    def add(key, kind, label, command, severity, cves, flags, target):
        e = agg.setdefault(key, {
            "kind": kind, "label": label, "command": command,
            "severity": severity, "cves": set(), "targets": set(),
            "kev": False, "exploitable": False, "in_use": False,
        })
        if SEVERITY_ORDER.get(severity, 0) > SEVERITY_ORDER.get(e["severity"], 0):
            e["severity"] = severity
        e["cves"].update(cves)
        e["targets"].add(target)
        for f in ("kev", "exploitable", "in_use"):
            e[f] = e[f] or flags.get(f, False)

    for plan in plans:
        target = plan["target"]
        for s in plan["steps"]:
            key = ("os", s["command"] or f"{s['packages']}={s['fix_version']}")
            add(key, "os", ", ".join(s["packages"]), s["command"],
                s["severity"], s["cves"], s, target)
        for s in plan["app_steps"]:
            key = ("app", s["ecosystem"], s["package"], s["fix_version"])
            add(key, "app", f"{s['package']} -> {s['fix_version']} ({s['ecosystem']})",
                None, s["severity"], s["cves"], s, target)

    entries = list(agg.values())
    entries.sort(key=lambda e: (-len(e["targets"]),
                                -SEVERITY_ORDER.get(e["severity"], 0),
                                -(e["kev"] * 4 + e["exploitable"] * 2 + e["in_use"])))
    for e in entries:
        e["cves"] = sorted(e["cves"])
        e["targets"] = sorted(e["targets"])
    return {"workloads": len(plans), "unique_fixes": len(entries),
            "top_fixes": entries[:top]}


def render_fleet_markdown(summary):
    lines = ["# Fleet summary", ""]
    lines.append(f"- **Workloads**: {summary['workloads']}")
    lines.append(f"- **Unique fixes across fleet**: {summary['unique_fixes']}")
    lines.append("")
    lines.append("## Top fixes (one action, most coverage)")
    lines.append("")
    for e in summary["top_fixes"]:
        n = len(e["targets"])
        badges = _priority_badges(e)
        badge = f" — 🚨 {', '.join(badges)}" if badges else ""
        lines.append(f"- **{e['label']}** `{e['severity']}` — fixes "
                     f"**{n} workload{'s' if n > 1 else ''}**, "
                     f"{len(e['cves'])} CVEs{badge}")
        if e["command"]:
            lines.append(f"  - `{e['command']}`")
        lines.append(f"  - Targets: {', '.join(f'`{t}`' for t in e['targets'])}")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Renderers
# ---------------------------------------------------------------------------

def _priority_badges(x):
    badges = []
    if x.get("kev"):
        badges.append("CISA KEV (known exploited)")
    if x.get("exploitable"):
        badges.append("public exploit available")
    if x.get("in_use"):
        badges.append("package in use at runtime")
    return badges


def _severity_label(x):
    """Severity for display; UNKNOWN derived from an unverified numeric
    Sysdig severity keeps the original number visible (#20)."""
    raw = x.get("severity_raw") or []
    if x.get("severity") == "UNKNOWN" and raw:
        nums = ", ".join(str(r) for r in raw)
        return f"UNKNOWN (numeric severity {nums}, unverified mapping)"
    return x.get("severity", "UNKNOWN")


def _step_title(step):
    pkgs = step["packages"]
    if len(pkgs) == 1:
        return pkgs[0]
    return f"{pkgs[0]} (+{len(pkgs) - 1} related packages)"


def _base_image_note(plan):
    """One-line base-image recommendation (#19), or None."""
    rec = plan.get("base_image")
    if not rec:
        return None
    why = ("the OS is end-of-life" if rec.get("trigger") == "os_eol"
           else "some findings have no fix in the current release")
    if rec["status"] == "recommended":
        target = rec["recommended"] or f"release {rec['recommended_cycle']}"
        until = (f" (supported until {rec['recommended_eol']})"
                 if rec.get("recommended_eol") else "")
        return (f"**Base image**: because {why}, move the `FROM` line to "
                f"`{target}`{until} and rebuild — {rec['reason']}.")
    return (f"**Base image**: because {why}, a base-image move is the "
            f"durable fix, but {rec['reason']}.")


def render_markdown(plan):
    lines = []
    lines.append(f"# Remediation plan: `{plan['target']}`")
    lines.append("")
    lines.append(f"- **OS**: {plan['os']}")
    lines.append(f"- **Package manager**: {plan['pkg_manager'] or 'unsupported (see notes)'}")
    if plan.get("steps"):
        lines.append("- **Fix reachability preflight**: " + (
            "enabled — generated shell/Ansible verifies every pinned fix "
            "version is reachable from the configured repositories before "
            "applying anything (disable with `--no-preflight`)"
            if plan.get("preflight", True) else
            "disabled (`--no-preflight`) — pinned fix versions are NOT "
            "verified reachable before applying"))
    lines.append(f"- **Remediation steps**: {len(plan['steps'])} "
                 f"(covering {len(plan['items'])} packages)")
    if plan["app_steps"]:
        lines.append(f"- **Application dependencies (rebuild required)**: "
                     f"{len(plan['app_steps'])}")
    if plan["unfixed"]:
        lines.append(f"- **No fix available**: {len(plan['unfixed'])} packages")
    if plan.get("unclassified"):
        lines.append(f"- **Unclassified (manual review)**: "
                     f"{len(plan['unclassified'])} packages")
    if plan.get("suppressed"):
        lines.append(f"- **Suppressed (already triaged)**: "
                     f"{len(plan['suppressed'])} findings")
    lines.append("")
    if plan["eol_warning"]:
        lines.append(f"> ⚠️ **EOL**: {plan['eol_warning']}")
        lines.append("")
    base_note = _base_image_note(plan)
    if base_note:
        lines.append(f"> 🐳 {base_note}")
        lines.append("")
    if plan["third_party"]:
        lines.append(f"> ℹ️ **Third-party image** (built by {plan['third_party']}): "
                     f"you likely don't build this image, so the highest-leverage "
                     f"fix is upgrading to the newest vendor tag/release. The "
                     f"commands below are reference for the image maintainer — "
                     f"check for a newer tag first.")
        lines.append("")
    elif plan.get("context") == "image" and plan["steps"]:
        lines.append("> 🏗️ **Container image** (immutable infra): the durable fix "
                     "is to update the base image / package versions in your "
                     "Dockerfile and **rebuild**, not to patch a running "
                     "container in place. Use the commands below in the build "
                     "(e.g. a `RUN` layer), then redeploy — running them in a "
                     "live container is lost on the next restart.")
        lines.append("")
    if not plan["pkg_manager"]:
        lines.append("> Unsupported OS family for command generation. "
                     "Findings are listed without commands.")
        lines.append("")

    for step in plan["steps"]:
        lines.append(f"## {_step_title(step)}  `{_severity_label(step)}`")
        lines.append("")
        if len(step["packages"]) > 1:
            lines.append(f"- Packages: {', '.join(f'`{p}`' for p in step['packages'])} "
                         f"(same installed/fixed versions — updated together)")
        lines.append(f"- Installed: `{step['installed']}` -> Fix: `{step['fix_version']}`")
        lines.append(f"- CVEs: {', '.join(step['cves'])}")
        badges = _priority_badges(step)
        if badges:
            lines.append(f"- 🚨 **Priority**: {', '.join(badges)}")
        if step.get("warning"):
            lines.append(f"- ⚠️ **{step['warning']}**")
        if step["backport"]:
            lines.append(f"- **Vendor backport ({step['backport']})**: the fixed version is a "
                         f"distro backport — it will not match the upstream version number. "
                         f"Scanners comparing against upstream may still flag it; trust the "
                         f"vendor advisory below.")
        if step["command"]:
            lines.append("")
            lines.append("```bash")
            lines.append(step["command"])
            lines.append("```")
        for hint in step["hints"]:
            lines.append(f"- ⚠️ {hint}")
        if step["advisories"]:
            lines.append("- Advisories: " + " / ".join(
                f"[{label}]({url})" for label, url in step["advisories"]))
        lines.append("")

    if plan["app_steps"]:
        lines.append("## Application dependencies (rebuild required)")
        lines.append("")
        lines.append("These are language packages inside your application or image. "
                     "OS package managers cannot fix them — and neither can copa. "
                     "Update the dependency, rebuild, and redeploy.")
        lines.append("")
        for step in plan["app_steps"]:
            lines.append(f"### {step['package']}  `{_severity_label(step)}` ({step['ecosystem']})")
            lines.append("")
            lines.append(f"- Installed: `{step['installed']}` -> Fix: `{step['fix_version']}`")
            lines.append(f"- CVEs: {', '.join(step['cves'])}")
            if step["locations"]:
                lines.append(f"- Found in: {', '.join(f'`{l}`' for l in step['locations'])}")
            badges = _priority_badges(step)
            if badges:
                lines.append(f"- 🚨 **Priority**: {', '.join(badges)}")
            if step.get("warning"):
                lines.append(f"- ⚠️ **{step['warning']}**")
            lines.append(f"- Fix: {step['action']}")
            lines.append("")

    if plan["unfixed"]:
        lines.append("## No fix available")
        lines.append("")
        lines.append("These findings have no fixed version yet. Options: mitigate, "
                     "accept the risk with justification, or track the vendor advisory.")
        lines.append("")
        for u in plan["unfixed"]:
            line = (f"- **{u['package']}** `{_severity_label(u)}` "
                    f"({', '.join(u['cves'])}) — {u['status_label']}")
            badges = _priority_badges(u)
            if badges:
                line += f" — 🚨 {', '.join(badges)}"
            lines.append(line)
        lines.append("")

    if plan.get("unclassified"):
        lines.append("## ❓ Unclassified findings (manual review)")
        lines.append("")
        lines.append("These findings are in an ecosystem/package type remedify does "
                     "not yet map to a package manager, so no command was generated. "
                     "They are **real findings** — review and remediate them manually "
                     "(upgrade the dependency in its native tooling).")
        lines.append("")
        for u in plan["unclassified"]:
            line = (f"- **{u['package']}** `{_severity_label(u)}` ({u['ecosystem']}) "
                    f"({', '.join(u['cves'])})")
            if u["fix_version"]:
                line += f" — fix: `{u['fix_version']}`"
            badges = _priority_badges(u)
            if badges:
                line += f" — 🚨 {', '.join(badges)}"
            lines.append(line)
        lines.append("")

    if plan.get("suppressed"):
        lines.append("## 🔕 Suppressed (already triaged)")
        lines.append("")
        lines.append("These findings matched a VEX statement (`--vex`) or an "
                     "ignore rule (`--ignore`) you supplied, so they were **kept "
                     "out of the actionable plan above**. They are listed here — "
                     "not silently dropped — with the reason, so the suppression "
                     "stays auditable.")
        lines.append("")
        for s in plan["suppressed"]:
            eco = f" ({s['ecosystem']})" if s.get("ecosystem") else ""
            lines.append(f"- **{s['package']}**{eco} `{s['cve']}` {s['severity']} "
                         f"— {s['reason']} _[{s['source']}]_")
        lines.append("")

    if plan.get("rejected"):
        lines.append("## ⛔ Rejected findings (unsafe scan input)")
        lines.append("")
        lines.append("These package identifiers failed distro naming validation "
                     "and were **not** turned into commands. Package names "
                     "containing shell metacharacters are not legitimate — this "
                     "usually means malformed or malicious scan input. Investigate "
                     "the source image before trusting the scan.")
        lines.append("")
        for r in plan["rejected"]:
            lines.append(f"- `{r['package']}` — {r['reason']}")
        lines.append("")

    return "\n".join(lines)

PR_COMMENT_MARKER = "<!-- remedify:pr-comment -->"
PR_COMMENT_MAX_STEPS = 20
PR_COMMENT_MAX_LISTED = 10


def _md_cell(text):
    """Escape untrusted scan-derived text for a Markdown table cell."""
    return (str(text).replace("\\", "\\\\").replace("|", "\\|")
            .replace("`", "'").replace("\r", " ").replace("\n", " "))


def _restart_note(step):
    hints = " ".join(step.get("hints", [])).lower()
    if "reboot" in hints:
        return "🔁 reboot"
    if "restart" in hints:
        return "↻ restart service"
    return "—"


def render_pr_comment(plan):
    """Compact Markdown for a GitHub PR comment / Job Summary.

    Same decision as render_markdown, sized for a comment thread: summary
    first, a capped step table, commands folded into <details>, and the
    no-fix / suppressed / unclassified buckets kept with their reasons —
    never silently dropped. The leading marker lets the GitHub Action
    upsert this comment instead of posting a new one on every push.
    """
    steps = plan["steps"]
    app_steps = plan["app_steps"]
    unfixed = plan["unfixed"]
    suppressed = plan.get("suppressed") or []
    unclassified = plan.get("unclassified") or []
    rejected = plan.get("rejected") or []
    severities = [s["severity"] for s in
                  steps + app_steps + unfixed + unclassified]
    worst = max(severities, key=lambda s: SEVERITY_ORDER.get(s, 0),
                default=None)

    lines = [PR_COMMENT_MARKER, "## 🛠️ remedify: remediation plan", ""]
    summary = [f"**Target**: `{_md_cell(plan['target'])}`",
               f"**OS**: {_md_cell(plan['os'])}",
               f"**Fix steps**: {len(steps)} "
               f"({len(plan['items'])} OS packages)"]
    if app_steps:
        summary.append(f"**App dependencies (rebuild)**: {len(app_steps)}")
    summary.append(f"**No fix available**: {len(unfixed)}")
    if suppressed:
        summary.append(f"**Suppressed (triaged)**: {len(suppressed)}")
    if worst:
        summary.append(f"**Highest severity**: `{worst}`")
    lines.append(" · ".join(summary))
    lines.append("")
    if steps:
        lines.append("> Fix reachability preflight: " + (
            "enabled in generated shell/Ansible (pinned versions verified "
            "reachable before applying; `--no-preflight` to disable)."
            if plan.get("preflight", True) else
            "**disabled** (`--no-preflight`) — pinned versions are not "
            "verified reachable before applying."))
        lines.append("")
    if plan["eol_warning"]:
        lines.append(f"> ⚠️ **EOL**: {plan['eol_warning']}")
        lines.append("")
    base_note = _base_image_note(plan)
    if base_note:
        lines.append("> 🐳 " + base_note.replace("|", "\\|")
                     .replace("\r", " ").replace("\n", " "))
        lines.append("")
    if plan["third_party"]:
        lines.append(f"> ℹ️ Third-party image (built by "
                     f"{plan['third_party']}): prefer upgrading to the "
                     f"newest vendor tag; commands below are reference.")
        lines.append("")
    elif plan.get("context") == "image" and steps:
        lines.append("> 🏗️ Container image: update the Dockerfile/base "
                     "image and rebuild — don't patch a running container.")
        lines.append("")

    if steps:
        lines.append("| Package | Installed → Fix | Severity | Restart |")
        lines.append("|---|---|---|---|")
        for step in steps[:PR_COMMENT_MAX_STEPS]:
            pkgs = ", ".join(f"`{_md_cell(p)}`" for p in step["packages"])
            badges = _priority_badges(step)
            sev = f"`{step['severity']}`"
            if badges:
                sev += " 🚨 " + _md_cell(", ".join(badges))
            bump = " ⚠️ major bump" if step.get("warning") else ""
            lines.append(
                f"| {pkgs} | `{_md_cell(step['installed'])}` → "
                f"`{_md_cell(step['fix_version'])}`{bump} | {sev} | "
                f"{_restart_note(step)} |")
        if len(steps) > PR_COMMENT_MAX_STEPS:
            lines.append("")
            lines.append(f"_…and {len(steps) - PR_COMMENT_MAX_STEPS} more "
                         f"step(s) not shown (highest severity first). Run "
                         f"`remedify.py <scan> --format markdown` for the "
                         f"full plan._")
        lines.append("")
        commands = [s["command"] for s in steps[:PR_COMMENT_MAX_STEPS]
                    if s["command"]]
        if commands:
            lines.append("<details><summary>Fix commands</summary>")
            lines.append("")
            lines.append("```bash")
            if plan["preamble"]:
                lines.append(plan["preamble"])
            lines.extend(commands)
            lines.append("```")
            lines.append("")
            lines.append("</details>")
            lines.append("")
    elif not app_steps:
        lines.append("✅ No remediation steps — nothing to fix at the "
                     "selected severity.")
        lines.append("")

    if app_steps:
        lines.append("**Application dependencies (update + rebuild):**")
        lines.append("")
        for step in app_steps[:PR_COMMENT_MAX_LISTED]:
            lines.append(
                f"- `{_md_cell(step['package'])}` ({step['ecosystem']}) "
                f"`{_md_cell(step['installed'])}` → "
                f"`{_md_cell(step['fix_version'])}` "
                f"`{step['severity']}`"
                + (" ⚠️ major bump" if step.get("warning") else "")
                + f" — {_md_cell(step['action'])}")
        if len(app_steps) > PR_COMMENT_MAX_LISTED:
            lines.append(f"- _…and {len(app_steps) - PR_COMMENT_MAX_LISTED} "
                         f"more_")
        lines.append("")

    def _bucket(title, entries, fmt):
        if not entries:
            return
        lines.append(f"**{title} ({len(entries)}):**")
        lines.append("")
        for e in entries[:PR_COMMENT_MAX_LISTED]:
            lines.append(fmt(e))
        if len(entries) > PR_COMMENT_MAX_LISTED:
            lines.append(f"- _…and {len(entries) - PR_COMMENT_MAX_LISTED} "
                         f"more (see full markdown report)_")
        lines.append("")

    _bucket("No fix available — mitigate or accept with justification",
            unfixed,
            lambda u: (f"- `{_md_cell(u['package'])}` `{u['severity']}` "
                       f"({', '.join(u['cves'])}) — "
                       f"{_md_cell(u['status_label'])}"))
    _bucket("Unclassified — manual review, no command generated",
            unclassified,
            lambda u: (f"- `{_md_cell(u['package'])}` ({u['ecosystem']}) "
                       f"`{u['severity']}` ({', '.join(u['cves'])})"
                       + (f" — fix: `{_md_cell(u['fix_version'])}`"
                          if u["fix_version"] else "")))
    _bucket("Suppressed — already triaged, kept for audit", suppressed,
            lambda s: (f"- `{_md_cell(s['package'])}` `{s['cve']}` "
                       f"{s['severity']} — {_md_cell(s['reason'])} "
                       f"_[{_md_cell(s['source'])}]_"))
    _bucket("Rejected — unsafe scan input, not turned into commands",
            rejected,
            lambda r: f"- `{_md_cell(r['package'])}` — {_md_cell(r['reason'])}")

    lines.append("**Verify the fix landed:** re-scan after applying, then "
                 "`python3 remedify.py --baseline before.json after.json` "
                 "diffs the two scans and reports what closed, what "
                 "remains, and what is new.")
    lines.append("")
    lines.append(f"<sub>Generated by remedify v{__version__} — deterministic "
                 f"plan, same input → same output. remedify decides the "
                 f"fix; it does not apply it.</sub>")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Manifest diff output (#18) — the declarative-target decision as a diff
# ---------------------------------------------------------------------------
# Language-package fixes belong in a manifest, not in a shell script run
# against a live box. This renders the decision as unified-diff text a
# human (or a future PR-generating tool) can apply: with --manifest FILE
# the diff is computed against the real file content; without it, each
# change is a minimal fragment derived from package + from/to, clearly
# labelled as such (line numbers/context must be adjusted to the real
# file). OS packages, unclassified and no-fix findings are listed as
# not-covered with reasons — never silently dropped.

MANIFEST_FILES = {
    "npm": "package.json", "python": "requirements.txt", "go": "go.mod",
    "java": "pom.xml", "ruby": "Gemfile", "php": "composer.json",
    "rust": "Cargo.toml", "dotnet": "packages.csproj",
}
# Lockfiles seen in scan locations -> the manifest a human edits.
LOCKFILE_TO_MANIFEST = {
    "package-lock.json": "package.json", "yarn.lock": "package.json",
    "pnpm-lock.yaml": "package.json", "poetry.lock": "pyproject.toml",
    "Pipfile.lock": "Pipfile", "Gemfile.lock": "Gemfile",
    "composer.lock": "composer.json", "Cargo.lock": "Cargo.toml",
    "go.sum": "go.mod",
}


def _manifest_path_for(step):
    """Manifest path for an app step, from scan locations when known."""
    for loc in step.get("locations") or []:
        loc = _s(loc).strip()
        if not loc:
            continue
        directory, _, base = loc.rpartition("/")
        manifest = LOCKFILE_TO_MANIFEST.get(base, base)
        return f"{directory}/{manifest}" if directory else manifest
    return MANIFEST_FILES.get(step.get("ecosystem"), "manifest")


def _manifest_lines(step):
    """(old_line, new_line) fragment for one app step, per ecosystem."""
    pkg, old, new = step["package"], step["installed"], step["fix_version"]
    eco = step.get("ecosystem")
    if eco == "npm":
        return (f'    "{pkg}": "^{old}",', f'    "{pkg}": "^{new}",')
    if eco == "python":
        return (f"{pkg}=={old}", f"{pkg}=={new}")
    if eco == "go":
        return (f"\t{pkg} v{old.lstrip('v')}", f"\t{pkg} v{new.lstrip('v')}")
    if eco == "java":
        return (f"        <version>{old}</version>  <!-- {pkg} -->",
                f"        <version>{new}</version>  <!-- {pkg} -->")
    if eco == "ruby":
        return (f'gem "{pkg}", "{old}"', f'gem "{pkg}", "{new}"')
    if eco == "php":
        return (f'    "{pkg}": "^{old}",', f'    "{pkg}": "^{new}",')
    if eco == "rust":
        return (f'{pkg} = "{old}"', f'{pkg} = "{new}"')
    if eco == "dotnet":
        return (f'    <PackageReference Include="{pkg}" Version="{old}" />',
                f'    <PackageReference Include="{pkg}" Version="{new}" />')
    return (f"{pkg} {old}", f"{pkg} {new}")


def _apply_manifest_content(content, steps):
    """Rewrite installed->fix versions in real manifest text.

    Only lines that mention the package AND its installed version are
    touched, and only the version token is replaced (range prefixes like
    ^, ==, v are preserved). Returns (new_content, applied, missed).
    """
    lines = content.splitlines()
    applied, missed = [], []
    for step in steps:
        pkg, old, new = step["package"], step["installed"], step["fix_version"]
        hit = False
        for i, line in enumerate(lines):
            if pkg in line and old in line:
                lines[i] = line.replace(old, new, 1)
                hit = True
                break
        (applied if hit else missed).append(step)
    return "\n".join(lines) + ("\n" if content.endswith("\n") else ""), \
        applied, missed


def render_manifest_diff(plan, manifests=None):
    """Unified-diff text for the language-package part of the plan (#18).

    `manifests` maps path -> real file content (from --manifest); steps
    whose manifest content is available get a real, applyable diff via
    difflib, the rest get labelled minimal fragments.
    """
    import difflib
    manifests = manifests or {}
    by_path = defaultdict(list)
    for step in plan.get("app_steps", []):
        by_path[_manifest_path_for(step)].append(step)

    out = [f"# remedify manifest diff for {plan['target']} ({plan['os']})",
           "# Language-package fixes as unified diff — apply, regenerate "
           "the lockfile,",
           "# rebuild, redeploy. remedify decides the fix; it does not "
           "apply it."]
    base_note = _base_image_note(plan)
    if base_note:
        out.append("# " + base_note.replace("`", ""))
    if not by_path:
        out.append("# No language-package fixes in this plan.")
    for path in sorted(by_path):
        steps = by_path[path]
        content = manifests.get(path)
        if content is None:
            # --manifest may be given as any path; match by basename too
            base = path.rpartition("/")[2]
            for given, text in manifests.items():
                if given.rpartition("/")[2] == base:
                    content = text
                    break
        out.append("")
        if content is not None:
            new_content, applied, missed = _apply_manifest_content(
                content, steps)
            diff = difflib.unified_diff(
                content.splitlines(), new_content.splitlines(),
                fromfile=f"a/{path}", tofile=f"b/{path}", lineterm="")
            out.append(f"diff --git a/{path} b/{path}")
            out.extend(diff)
            for step in missed:
                out.append(f"# NOT FOUND in {path}: {step['package']} "
                           f"{step['installed']} -> {step['fix_version']} "
                           f"({', '.join(step['cves'])}) — it may be a "
                           f"transitive dependency; pin it via the "
                           f"ecosystem's override mechanism.")
        else:
            out.append(f"# FRAGMENT for {path}: manifest content was not "
                       f"provided (--manifest {path}), so these hunks are "
                       f"minimal from/to fragments — adjust line numbers "
                       f"and context to the real file before applying.")
            out.append(f"diff --git a/{path} b/{path}")
            out.append(f"--- a/{path}")
            out.append(f"+++ b/{path}")
            for step in steps:
                old_line, new_line = _manifest_lines(step)
                note = f"# {step['package']} ({', '.join(step['cves'])}) " \
                       f"{step['severity']}"
                if step.get("warning"):
                    note += f" — {step['warning']}"
                out.append(note)
                out.append("@@ -1,1 +1,1 @@")
                out.append(f"-{old_line}")
                out.append(f"+{new_line}")

    not_covered = []
    for step in plan.get("steps", []):
        not_covered.append(
            f"#   {', '.join(step['packages'])} {step['installed']} -> "
            f"{step['fix_version']} — OS package: use --format shell/"
            f"ansible, or update the base image and rebuild")
    for u in plan.get("unfixed", []):
        not_covered.append(
            f"#   {u['package']} {u['installed']} — no fix available: "
            f"{u['status_label']}")
    for u in plan.get("unclassified", []):
        not_covered.append(
            f"#   {u['package']} ({u['ecosystem']}) — unclassified "
            f"ecosystem, no manifest mapping; review manually")
    for s in plan.get("suppressed", []):
        not_covered.append(
            f"#   {s['package']} {s['cve']} — suppressed (triaged): "
            f"{s['reason']}")
    if not_covered:
        out.append("")
        out.append("# Not covered by this manifest diff (listed, not "
                   "dropped):")
        out.extend(not_covered)
    return "\n".join(out) + "\n"


def render_shell(plan):
    lines = [
        "#!/usr/bin/env bash",
        f"# Remediation script generated by remedify v{__version__} "
        f"for {plan['target']} ({plan['os']})",
        "# Review before running. Run as root or with sudo.",
        "# These commands are derived from scan input; package identifiers are",
        "# validated against distro naming rules before being emitted here.",
        # Issue #6 LOW L4: document the fail-fast trade-off in the artifact
        # itself, where the operator running it will actually see it.
        "# Fail-fast: 'set -e' stops this script at the first failing command,",
        "# so later steps are NOT attempted after a failure. That is deliberate",
        "# -- a half-applied plan should not silently continue past an error.",
        "# Fix or remove the failing step, then re-run; steps that already",
        "# succeeded are safe to run again (pinned installs are no-ops).",
        "set -euo pipefail",
        "",
    ]
    for r in plan.get("rejected", []):
        lines.append(f"# REJECTED (unsafe scan input, not run): "
                     f"{r['package']} — {r['reason']}")
    if plan.get("rejected"):
        lines.append("")
    if plan["eol_warning"]:
        lines.append(f"# EOL WARNING: {plan['eol_warning']}")
        lines.append("")
    if plan["third_party"]:
        lines.append(f"# THIRD-PARTY IMAGE (built by {plan['third_party']}): prefer "
                     f"upgrading to the newest vendor tag over patching in place.")
        lines.append("")
    if plan["pkg_manager"] == "apt":
        lines.append("export DEBIAN_FRONTEND=noninteractive")
    if plan["preamble"]:
        lines.append(plan["preamble"])
        lines.append("")
    checks = preflight_checks(plan) if plan.get("preflight", True) else []
    if checks:
        lines.append("# Preflight (#16): verify every pinned fix version is")
        lines.append("# reachable from the configured repositories BEFORE")
        lines.append("# applying anything. All unreachable pins are listed,")
        lines.append("# then the script aborts without changing the system.")
        lines.append("preflight_failures=0")
        for pkg, version, cmd in checks:
            lines.append(f"if ! {cmd}; then")
            lines.append(f'  echo "PREFLIGHT FAILED: {pkg}={version} is not '
                         f'available from the configured repositories" >&2')
            lines.append("  preflight_failures=1")
            lines.append("fi")
        lines.append('if [ "$preflight_failures" -ne 0 ]; then')
        lines.append('  echo "Preflight failed: aborting before applying '
                     'any fix. Re-scan for current fix versions, fix the '
                     'repository configuration, or re-run remedify with '
                     '--no-preflight to skip this check." >&2')
        lines.append("  exit 1")
        lines.append("fi")
        lines.append("")
    elif plan.get("steps") and plan.get("pkg_manager"):
        lines.append("# Preflight disabled (--no-preflight): pinned fix")
        lines.append("# versions are NOT verified reachable before applying.")
        lines.append("")
    needs_reboot = False
    for step in plan["steps"]:
        if not step["command"]:
            continue
        step = dict(step, command=fix_command(
            plan["pkg_manager"], step["packages"], step["fix_version"],
            assume_yes=True))
        lines.append(f"# {', '.join(step['packages'])} {step['installed']} -> "
                     f"{step['fix_version']} [{step['severity']}] {', '.join(step['cves'])}")
        badges = _priority_badges(step)
        if badges:
            lines.append(f"#   PRIORITY: {', '.join(badges)}")
        if step.get("warning"):
            lines.append(f"#   WARNING: {step['warning']}")
        if step["backport"]:
            lines.append(f"#   NOTE: {step['backport']} vendor backport — version differs from upstream")
        for hint in step["hints"]:
            lines.append(f"#   WARNING: {hint}")
            if "reboot" in hint.lower():
                needs_reboot = True
        lines.append(step["command"])
        lines.append("")
    if plan["app_steps"]:
        lines.append("# --- Application dependencies: fix in source + rebuild image ---")
        for step in plan["app_steps"]:
            lines.append(f"# {step['package']} ({step['ecosystem']}) "
                         f"{step['installed']} -> {step['fix_version']} "
                         f"[{step['severity']}] {', '.join(step['cves'])}")
            if step.get("warning"):
                lines.append(f"#   WARNING: {step['warning']}")
        lines.append("")
    if plan["unfixed"]:
        lines.append("# --- No fix available (informational) ---")
        for u in plan["unfixed"]:
            lines.append(f"# {u['package']} [{u['severity']}] "
                         f"{', '.join(u['cves'])}: {u['status_label']}")
        lines.append("")
    if plan.get("unclassified"):
        lines.append("# --- Unclassified: unknown ecosystem, no command generated, "
                     "review manually ---")
        for u in plan["unclassified"]:
            lines.append(f"# {u['package']} ({u['ecosystem']}) [{u['severity']}] "
                         f"{', '.join(u['cves'])}"
                         f"{': fix ' + u['fix_version'] if u['fix_version'] else ''}")
        lines.append("")
    if plan.get("suppressed"):
        lines.append("# --- Suppressed (VEX/ignore, kept out of the plan) ---")
        for s in plan["suppressed"]:
            lines.append(f"# {s['package']} [{s['severity']}] {s['cve']}: "
                         f"{s['reason']} [{s['source']}]")
        lines.append("")
    if needs_reboot:
        lines.append('echo "One or more updates require a reboot. Schedule one."')
    return "\n".join(lines)


DECISION_RECORD_SCHEMA_VERSION = 1

_SCANNER_BY_INPUT_FORMAT = {
    "trivy": "Trivy", "grype": "Grype", "osv": "OSV-Scanner",
    "sysdig-json": "Sysdig", "sysdig-csv": "Sysdig", "sysdig-api": "Sysdig",
}


def _canonical_json(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"))


def decision_record(plan):
    """The decision remedify made, as a referenceable record (#26).

    Deterministic: decision_id is derived from the record content only
    (no timestamps, no randomness), so the same scan in the same context
    always yields the same ID. Approval / execution / verify outcomes are
    deliberately NOT filled in by remedify — they are null slots that a
    change ticket, CI job, or a future ledger tool can attach by ID
    without changing the decision itself.
    """
    def side_effects(step):
        hints = " ".join(step.get("hints", [])).lower()
        return {
            "reboot": "reboot" in hints,
            "service_restart": "restart" in hints,
            "eol_warning": plan.get("eol_warning"),
        }

    def rationale(step):
        return {
            "severity": step.get("severity"),
            "kev": bool(step.get("kev")),
            "exploitable": bool(step.get("exploitable")),
            "in_use": bool(step.get("in_use")),
            "ordering": "severity, then KEV > exploitable > in-use",
        }

    steps = []
    for step in plan.get("steps", []):
        steps.append({
            "kind": "os",
            "packages": step.get("packages", []),
            "installed": step.get("installed"),
            "fix_version": step.get("fix_version"),
            "command": step.get("command"),
            "warning": step.get("warning"),
            "cves": step.get("cves", []),
            "side_effects": side_effects(step),
            "rationale": rationale(step),
        })
    for step in plan.get("app_steps", []):
        steps.append({
            "kind": "app",
            "ecosystem": step.get("ecosystem"),
            "packages": [step.get("package")],
            "installed": step.get("installed"),
            "fix_version": step.get("fix_version"),
            "command": step.get("action"),
            "warning": step.get("warning"),
            "cves": step.get("cves", []),
            "side_effects": {"reboot": False, "service_restart": False,
                             "rebuild_required": True,
                             "eol_warning": plan.get("eol_warning")},
            "rationale": rationale(step),
        })

    left_alone = []
    for u in plan.get("unfixed", []):
        left_alone.append({
            "package": u.get("package"), "cves": u.get("cves", []),
            "severity": u.get("severity"), "reason": "no_fix_available",
            "detail": u.get("status_label"),
        })
    for entry in plan.get("suppressed", []):
        left_alone.append({
            "package": entry.get("package"),
            "cves": [entry.get("cve")] if entry.get("cve") else [],
            "severity": entry.get("severity"), "reason": "suppressed",
            "detail": entry.get("reason"), "source": entry.get("source"),
        })
    for u in plan.get("unclassified", []):
        left_alone.append({
            "package": u.get("package"), "cves": u.get("cves", []),
            "severity": u.get("severity"), "reason": "unclassified_ecosystem",
            "detail": u.get("ecosystem"),
        })
    for r in plan.get("rejected", []):
        left_alone.append({
            "package": r.get("package"), "cves": r.get("cves", []),
            "severity": None, "reason": "rejected_unsafe_input",
            "detail": r.get("reason"),
        })

    input_format = plan.get("input_format")
    input_sha256 = plan.get("input_sha256")
    record = {
        "schema_version": DECISION_RECORD_SCHEMA_VERSION,
        "provenance": {
            "input_format": input_format,
            "scanner": _SCANNER_BY_INPUT_FORMAT.get(input_format),
            "target": plan.get("target"),
            "os": plan.get("os"),
            "context": plan.get("context"),
            "pkg_manager": plan.get("pkg_manager"),
            "input_sha256": input_sha256,
            "input_hash_basis": (
                "sha256 of the raw input bytes"
                if input_sha256 else
                "unavailable (plan built without input bytes); "
                "decision_id falls back to plan content"),
        },
        "decision": dict(
            {"steps": steps,
             "preflight": bool(plan.get("preflight", True))},
            **({"base_image": plan["base_image"]}
               if plan.get("base_image") else {})),
        "left_alone": left_alone,
        "references": {"approval": None, "execution": None, "verify": None},
    }
    digest = hashlib.sha256(_canonical_json(record).encode("utf-8")).hexdigest()
    record["decision_id"] = f"sha256:{digest}"
    return record


def render_json(plan):
    # Additive only: existing keys are untouched; plans gain a
    # decision_record (#26). Verify results are not plans and pass through.
    if isinstance(plan, dict) and "steps" in plan and "target" in plan:
        plan = dict(plan)
        plan["decision_record"] = decision_record(plan)
    return json.dumps(plan, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------------------
# SARIF 2.1.0 output — the vendor-neutral interchange format
# ---------------------------------------------------------------------------
# GitHub Code Scanning is the best-known consumer, but SARIF is an OASIS
# standard also read by GitLab, Azure DevOps, and generic tooling. remedify
# emits it so the decision can travel to whichever platform a team already
# uses, instead of tying the plan to one vendor's comment/summary surface.

SARIF_LEVELS = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning",
                "LOW": "note", "UNKNOWN": "note"}


def _sarif_result(rule_id, level, message, target, properties,
                  suppressions=None):
    result = {
        "ruleId": rule_id,
        "level": level,
        "message": {"text": message},
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": target or "scan-target"},
                "region": {"startLine": 1},
            },
        }],
        "properties": properties,
    }
    if suppressions:
        result["suppressions"] = suppressions
    return result


def render_sarif(plans):
    """Render one or more plans as a SARIF 2.1.0 log (JSON string).

    One result per (step, CVE); rules are per-CVE (falling back to the
    package when a finding carries no CVE id). No-fix, unclassified, and
    suppressed findings are kept as results — suppressed ones carry a
    SARIF `suppressions` entry with the triage reason — so nothing is
    silently dropped on the way into another platform.
    """
    if isinstance(plans, dict):
        plans = [plans]
    rules = {}
    results = []

    def rule_for(rule_id, severity):
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": rule_id.replace("-", ""),
                "shortDescription": {
                    "text": f"Vulnerability {rule_id} with a remediation decision"},
                "fullDescription": {
                    "text": "remedify decided the fix for this finding; "
                            "see the result properties for the command, "
                            "versions, and restart guidance."},
                "defaultConfiguration": {
                    "level": SARIF_LEVELS.get(severity, "note")},
                "properties": {"tags": ["security", "remediation"]},
            }
        return rule_id

    for plan in plans:
        target = _s(plan.get("target")) or "scan-target"
        base_props = {"target": target, "os": plan.get("os"),
                      "context": plan.get("context")}
        for step in plan.get("steps", []):
            pkgs = ", ".join(step["packages"])
            for cve in (step["cves"] or [pkgs]):
                results.append(_sarif_result(
                    rule_for(cve, step["severity"]),
                    SARIF_LEVELS.get(step["severity"], "note"),
                    f"{pkgs} {step['installed']} -> {step['fix_version']} "
                    f"fixes {cve} ({step['severity']}).",
                    target,
                    dict(base_props, kind="fix-step",
                         packages=step["packages"],
                         installed=step["installed"],
                         fixVersion=step["fix_version"],
                         severity=step["severity"],
                         command=step.get("command"),
                         warning=step.get("warning"),
                         rebootOrRestart=step.get("hints") or [],
                         backport=step.get("backport"),
                         kev=step.get("kev", False),
                         exploitable=step.get("exploitable", False),
                         inUse=step.get("in_use", False))))
        for step in plan.get("app_steps", []):
            for cve in (step["cves"] or [step["package"]]):
                results.append(_sarif_result(
                    rule_for(cve, step["severity"]),
                    SARIF_LEVELS.get(step["severity"], "note"),
                    f"{step['package']} ({step['ecosystem']}) "
                    f"{step['installed']} -> {step['fix_version']} fixes "
                    f"{cve} ({step['severity']}); rebuild required.",
                    target,
                    dict(base_props, kind="app-step",
                         package=step["package"],
                         ecosystem=step["ecosystem"],
                         installed=step["installed"],
                         fixVersion=step["fix_version"],
                         severity=step["severity"],
                         action=step.get("action"),
                         warning=step.get("warning"),
                         locations=step.get("locations") or [])))
        for item in plan.get("unfixed", []):
            for cve in (item["cves"] or [item["package"]]):
                results.append(_sarif_result(
                    rule_for(cve, item["severity"]),
                    SARIF_LEVELS.get(item["severity"], "note"),
                    f"{item['package']} {item['installed']}: {cve} "
                    f"({item['severity']}) has no fixed version — "
                    f"{item.get('status_label') or item.get('status')}.",
                    target,
                    dict(base_props, kind="no-fix",
                         package=item["package"],
                         installed=item["installed"],
                         severity=item["severity"],
                         noFixReason=item.get("status_label")
                         or item.get("status"),
                         status=item.get("status"))))
        for item in plan.get("unclassified", []):
            for cve in (item["cves"] or [item["package"]]):
                results.append(_sarif_result(
                    rule_for(cve, item["severity"]),
                    SARIF_LEVELS.get(item["severity"], "note"),
                    f"{item['package']} ({item['ecosystem']}) "
                    f"{item['installed']}: {cve} ({item['severity']}) — "
                    f"unknown ecosystem, no command decided.",
                    target,
                    dict(base_props, kind="unclassified",
                         package=item["package"],
                         ecosystem=item["ecosystem"],
                         installed=item["installed"],
                         fixVersion=item.get("fix_version"),
                         warning=item.get("warning"),
                         severity=item["severity"])))
        for item in plan.get("suppressed", []) or []:
            cve = item.get("cve") or item.get("package") or "suppressed"
            results.append(_sarif_result(
                rule_for(cve, item.get("severity", "UNKNOWN")),
                SARIF_LEVELS.get(item.get("severity", "UNKNOWN"), "note"),
                f"{item.get('package')}: {cve} suppressed — "
                f"{item.get('reason')} [{item.get('source')}].",
                target,
                dict(base_props, kind="suppressed",
                     package=item.get("package"),
                     ecosystem=item.get("ecosystem"),
                     severity=item.get("severity", "UNKNOWN"),
                     suppressionReason=item.get("reason"),
                     suppressionSource=item.get("source")),
                suppressions=[{
                    "kind": "external",
                    "status": "accepted",
                    "justification": _s(item.get("reason")),
                }]))

    log = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "remedify",
                "version": __version__,
                "informationUri": "https://github.com/higakikeita/remedify",
                "rules": [rules[k] for k in sorted(rules)],
            }},
            "results": results,
        }],
    }
    return json.dumps(log, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------------------
# CycloneDX VEX output — the decision as exploitability statements
# ---------------------------------------------------------------------------
# SARIF speaks to code-scanning platforms; CycloneDX VEX speaks to the SBOM
# world (Dependency-Track, Trivy, GUAC, ...). remedify emits the same plan
# as VEX analysis statements so downstream consumers can act on it without
# re-deriving the triage.
#
# State mapping follows the CycloneDX definitions literally, because VEX
# consumers suppress findings on some states:
#   * fix decided, not yet applied -> "exploitable" + response ["update"].
#     "resolved" means the vulnerability *has been remediated*; emitting it
#     before the fix lands (and verify confirms) would tell consumers to
#     ignore a still-present vulnerability. "in_triage" would understate:
#     the investigation is done and the decision is in `recommendation`.
#   * no fixed version / unknown ecosystem -> "in_triage" (kept open, with
#     the reason in `detail`); nothing is silently dropped.
#   * suppressed by operator VEX/ignore-list -> "not_affected" (or
#     "resolved" when the operator's own VEX asserted `fixed`), with the
#     full triage reason in `detail` so the assertion stays auditable.
#
# The document is deterministic: no wall-clock timestamp, and the
# serialNumber is derived from the content hash, so identical plans produce
# byte-identical VEX (diffable in review, stable in CI artifacts).

CYCLONEDX_SEVERITIES = {"CRITICAL": "critical", "HIGH": "high",
                        "MEDIUM": "medium", "LOW": "low",
                        "UNKNOWN": "unknown"}

# OpenVEX justification names -> CycloneDX analysis.justification enum.
_VEX_JUSTIFICATIONS = {
    "component_not_present": "code_not_present",
    "vulnerable_code_not_present": "code_not_present",
    "vulnerable_code_not_in_execute_path": "code_not_reachable",
    "vulnerable_code_cannot_be_controlled_by_adversary":
        "protected_by_mitigating_control",
    "inline_mitigations_already_exist": "protected_by_mitigating_control",
}
_CYCLONEDX_JUSTIFICATIONS = {
    "code_not_present", "code_not_reachable", "requires_configuration",
    "requires_dependency", "requires_environment", "protected_by_compiler",
    "protected_at_runtime", "protected_at_perimeter",
    "protected_by_mitigating_control",
}


def _vex_justification(reason):
    """Extract a CycloneDX justification enum from a suppression reason
    like 'VEX not_affected: vulnerable_code_not_in_execute_path', or None."""
    text = _s(reason).lower()
    for name in sorted(_CYCLONEDX_JUSTIFICATIONS):
        if name in text:
            return name
    for name, mapped in sorted(_VEX_JUSTIFICATIONS.items()):
        if name in text:
            return mapped
    return None


def render_cyclonedx_vex(plans):
    """Render one or more plans as a CycloneDX 1.5 VEX document (JSON).

    One vulnerability entry per (CVE, package); `affects[].ref` points at a
    component emitted in `components[]`, so every reference resolves inside
    the document. Fix steps, no-fix, unclassified, and suppressed findings
    are all present — see the state-mapping note above.
    """
    if isinstance(plans, dict):
        plans = [plans]
    components = {}
    vulnerabilities = []

    def component_ref(target, ecosystem, package, installed):
        ref = (f"component:{ecosystem or 'os'}/{package}"
               f"@{installed or 'unknown'}")
        if len(plans) > 1:
            ref = f"{target}|{ref}"
        if ref not in components:
            comp = {"type": "library", "bom-ref": ref, "name": package}
            if installed:
                comp["version"] = installed
            if ecosystem:
                comp["group"] = ecosystem
            components[ref] = comp
        return ref

    def add(target, ecosystem, package, installed, cve, severity, analysis,
            recommendation=None, advisories=None, props=None):
        ref = component_ref(target, ecosystem, package, installed)
        vuln = {"bom-ref": f"vuln:{target}|{cve or package}|{ref}"}
        if cve:
            vuln["id"] = cve
            if cve.upper().startswith("CVE-"):
                vuln["source"] = {
                    "name": "NVD",
                    "url": f"https://nvd.nist.gov/vuln/detail/{cve}",
                }
        vuln["ratings"] = [{
            "severity": CYCLONEDX_SEVERITIES.get(severity, "unknown"),
            "method": "other",
        }]
        if advisories:
            vuln["advisories"] = [
                {"title": name, "url": url}
                for name, url in advisories if url]
        if recommendation:
            vuln["recommendation"] = recommendation
        vuln["analysis"] = analysis
        vuln["affects"] = [{
            "ref": ref,
            "versions": [{"version": installed or "unknown",
                          "status": "affected"}],
        }]
        merged = {"remedify:target": target}
        merged.update(props or {})
        vuln["properties"] = [
            {"name": k,
             "value": str(v).lower() if isinstance(v, bool) else _s(v)}
            for k, v in sorted(merged.items()) if v not in (None, "")]
        vulnerabilities.append(vuln)

    for plan in plans:
        target = _s(plan.get("target")) or "scan-target"
        for step in plan.get("steps", []):
            for package in step["packages"]:
                for cve in (step["cves"] or [None]):
                    add(target, None, package, step["installed"], cve,
                        step["severity"],
                        {"state": "exploitable", "response": ["update"],
                         "detail": "Fix decided by remedify, not yet "
                                   "applied; state becomes resolved only "
                                   "after the fix lands (see verify mode)."
                                   + (f" WARNING: {step['warning']}"
                                      if step.get("warning") else "")},
                        recommendation=step.get("command"),
                        advisories=step.get("advisories"),
                        props={"remedify:kind": "fix-step",
                               "remedify:fixVersion": step["fix_version"],
                               "remedify:warning": step.get("warning"),
                               "remedify:kev": step.get("kev", False)})
        for step in plan.get("app_steps", []):
            for cve in (step["cves"] or [None]):
                add(target, step["ecosystem"], step["package"],
                    step["installed"], cve, step["severity"],
                    {"state": "exploitable", "response": ["update"],
                     "detail": "Fix decided by remedify, not yet applied; "
                               "rebuild required after updating."
                               + (f" WARNING: {step['warning']}"
                                  if step.get("warning") else "")},
                    recommendation=step.get("action"),
                    props={"remedify:kind": "app-step",
                           "remedify:fixVersion": step["fix_version"],
                           "remedify:warning": step.get("warning"),
                           "remedify:kev": step.get("kev", False)})
        for item in plan.get("unfixed", []):
            reason = item.get("status_label") or item.get("status") \
                or "No fixed version reported"
            for cve in (item["cves"] or [None]):
                add(target, None, item["package"], item["installed"], cve,
                    item["severity"],
                    {"state": "in_triage", "response": ["can_not_fix"],
                     "detail": f"No fix available: {reason}."},
                    recommendation="No fixed version is available yet; "
                                   "monitor the vendor advisory and "
                                   "re-scan.",
                    props={"remedify:kind": "no-fix",
                           "remedify:kev": item.get("kev", False)})
        for item in plan.get("unclassified", []):
            for cve in (item["cves"] or [None]):
                add(target, item.get("ecosystem"), item["package"],
                    item["installed"], cve, item["severity"],
                    {"state": "in_triage",
                     "detail": "Unknown ecosystem "
                               f"({item.get('ecosystem')}); no remediation "
                               "command could be decided."},
                    props={"remedify:kind": "unclassified",
                           "remedify:fixVersion": item.get("fix_version")})
        for item in plan.get("suppressed", []) or []:
            reason = _s(item.get("reason"))
            fixed = reason.lower().startswith("vex fixed")
            analysis = {
                "state": "resolved" if fixed else "not_affected",
                "detail": f"Suppressed by operator triage "
                          f"[{item.get('source')}]: {reason}",
            }
            justification = _vex_justification(reason)
            if justification and not fixed:
                analysis["justification"] = justification
            add(target, item.get("ecosystem"), item.get("package"),
                item.get("installed"), item.get("cve"),
                item.get("severity", "UNKNOWN"), analysis,
                props={"remedify:kind": "suppressed",
                       "remedify:suppressionSource": item.get("source")})

    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "tools": [{"vendor": "remedify", "name": "remedify",
                       "version": __version__}],
            "component": {
                "type": "application",
                "bom-ref": "remedify-target",
                "name": _s(plans[0].get("target")) if len(plans) == 1
                        else f"{len(plans)} targets",
            },
        },
        "components": [components[k] for k in sorted(components)],
        "vulnerabilities": vulnerabilities,
    }
    # Deterministic serialNumber: UUID-shaped digest of the content, so the
    # same plan always yields the same document (no timestamp either).
    digest = hashlib.sha256(_canonical_json(doc).encode("utf-8")).hexdigest()
    doc["serialNumber"] = (
        f"urn:uuid:{digest[:8]}-{digest[8:12]}-5{digest[13:16]}-"
        f"a{digest[17:20]}-{digest[20:32]}")
    # Keep a stable, spec-conventional key order in the output.
    ordered = {k: doc[k] for k in
               ("bomFormat", "specVersion", "serialNumber", "version",
                "metadata", "components", "vulnerabilities")}
    return json.dumps(ordered, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------------------
# verify — closed loop: did the fix actually land?
# ---------------------------------------------------------------------------
# Diffs a before/after scan pair. Version comparison reuses the plan's
# comparators — dpkg (property-tested vs real dpkg) for most packages, apk for
# Alpine/Wolfi/Chainguard — selected per finding via its scheme, so verify
# can't pin an apk release candidate as the fix either (#3). "remaining" is
# sub-typed so an operator knows *why* a finding survived.

def _flatten_findings(parsed):
    """(pkg, cve) -> {installed, severity, required, ecosystem, scheme}. required
    is the highest fixed version, or None when no fix exists (unfixed bucket).
    `scheme` selects the version comparator: apk for Alpine/Wolfi/Chainguard OS
    packages, else dpkg — so verify honours apk pre-release ordering the same
    way the plan does (#3)."""
    out = {}
    os_scheme = "apk" if detect_pkg_manager(parsed.get("family", ""),
                                            parsed.get("os_name", "")) == "apk" else "dpkg"

    def put(pkg, ecosystem, installed, required, vulns, scheme="dpkg"):
        for v in vulns:
            cve = v.get("id")
            if not cve:
                continue
            out[(pkg, cve)] = {
                "installed": _s(installed) or None,
                "severity": v.get("severity", "UNKNOWN"),
                "required": required,
                "ecosystem": ecosystem,
                "scheme": scheme,
            }

    for pkg, f in parsed["findings"].items():  # OS packages
        req = highest_version(f["fixed_versions"], scheme=os_scheme) if f["fixed_versions"] else None
        put(pkg, None, f["installed"], req, f["vulns"], scheme=os_scheme)
    for (eco, pkg), a in parsed.get("app", {}).items():
        req = highest_version(a["fixed_versions"]) if a["fixed_versions"] else None
        put(pkg, eco, a["installed"], req, a["vulns"])
    for pkg, u in parsed["unfixed"].items():
        # unfixed holds both OS (ecosystem None) and lang findings
        s = os_scheme if u.get("ecosystem") is None else "dpkg"
        put(pkg, u.get("ecosystem"), u["installed"], None, u["vulns"], scheme=s)
    for (eco, pkg), u in parsed.get("unclassified", {}).items():
        req = highest_version(u["fixed_versions"]) if u["fixed_versions"] else None
        put(pkg, eco, u["installed"], req, u["vulns"])
    return out


def _classify(before, after):
    """Return (category, reason, detail) for a (pkg,cve) present in both."""
    bi, ai = before["installed"], after["installed"]
    required = after["required"] or before["required"]
    # both entries are the same package, so they share a scheme; prefer after's
    scheme = after.get("scheme") or before.get("scheme") or "dpkg"
    cmp = compare_versions_apk if scheme == "apk" else compare_versions

    # fix version exists and we're at/above it, yet still flagged
    if required and ai and cmp(ai, required) >= 0:
        return ("anomaly", "installed_at_or_above_fix",
                f"installed {ai} ≥ fix {required}, still reported "
                f"(scanner cache / version-string mismatch?)")
    if required is None:
        return ("remaining", "no_fix", "no fixed version available")
    # a fix appeared since baseline (was unfixable) — more informative than
    # "untouched", so check before the unchanged-version branch
    if before["required"] is None and after["required"] is not None:
        return ("remaining", "now_fixable",
                f"fix newly published — was unfixable at baseline; upgrade to {required}")
    if ai and bi and cmp(ai, bi) < 0:
        return ("remaining", "regressed", f"version went backwards: {ai}")
    if ai and bi and cmp(ai, bi) == 0:
        return ("remaining", "untouched", f"still {ai} (fix {required})")
    return ("remaining", "upgraded_but_short",
            f"upgraded to {ai} but need {required}")


def verify(before_parsed, after_parsed):
    b = _flatten_findings(before_parsed)
    a = _flatten_findings(after_parsed)
    b_pkgs = {p for (p, _) in b}
    a_pkgs = {p for (p, _) in a}

    # An after-scan that collapses to zero findings against a non-empty baseline
    # is almost always a broken/truncated scan (scan failed, wrong image,
    # stricter --min-severity) — not a genuine 100% fix. Even a fully-patched
    # image still reports no-fix/unfixed findings. Flag it so a bogus 100% rate
    # can't silently pass a CI gate (fails open) (#4).
    before_total, after_total = len(b), len(a)
    suspicious_after = before_total > 0 and after_total == 0

    resolved, remaining, new, anomalies = [], [], [], []

    for key, bf in b.items():
        pkg, cve = key
        if key not in a:
            reason = "package_removed" if pkg not in a_pkgs else "not_reported"
            resolved.append({"package": pkg, "cve": cve,
                             "severity": bf["severity"], "reason": reason})
            continue
        af = a[key]
        cat, reason, detail = _classify(bf, af)
        row = {"package": pkg, "cve": cve, "severity": af["severity"],
               "reason": reason, "detail": detail,
               "installed": af["installed"], "required": af["required"] or bf["required"],
               "backport": detect_backport(af["required"] or bf["required"] or "")}
        (anomalies if cat == "anomaly" else remaining).append(row)

    for key, af in a.items():
        if key not in b:
            new.append({"package": key[0], "cve": key[1],
                        "severity": af["severity"], "installed": af["installed"],
                        "required": af["required"]})

    # scoring: "fixable" = things we could have fixed (resolved + remaining that
    # had a fix). no_fix remaining is expected, not counted against the rate.
    actionable_remaining = [r for r in remaining if r["reason"] != "no_fix"]
    unfixable_remaining = [r for r in remaining if r["reason"] == "no_fix"]
    fixable = len(resolved) + len(actionable_remaining)
    rate = (len(resolved) / fixable) if fixable else 1.0

    return {
        "before": before_parsed["target"], "after": after_parsed["target"],
        "os": f'{after_parsed["family"]} {after_parsed["os_name"]}'.strip(),
        "different_target": before_parsed["target"] != after_parsed["target"],
        "before_total": before_total, "after_total": after_total,
        "suspicious_after": suspicious_after,
        "score": {
            "fixable": fixable, "resolved": len(resolved),
            "rate": round(rate, 3),
            "remaining_actionable": len(actionable_remaining),
            "new": len(new), "unfixable_remaining": len(unfixable_remaining),
            "anomalies": len(anomalies),
        },
        # Role split (2026-12-29): remedify decides the fix and verifies
        # whether it landed; explaining *why* residual findings remain is
        # WhyQ's job. Hand the residuals over explicitly instead of
        # growing explanation prose here.
        "explanation_handoff": {
            "tool": "whyq",
            "url": "https://github.com/higakikeita/whyq",
            "residual": {
                "remaining": len(actionable_remaining) + len(unfixable_remaining),
                "new": len(new),
                "anomalies": len(anomalies),
            },
            "note": ("remedify verified what closed and what remains; "
                     "whyq explains why the residual findings matter "
                     "and why they survived."),
        },
        "resolved": sorted(resolved, key=lambda r: r["package"]),
        "remaining": sorted(actionable_remaining + unfixable_remaining,
                            key=lambda r: -SEVERITY_ORDER.get(r["severity"], 0)),
        "new": sorted(new, key=lambda r: -SEVERITY_ORDER.get(r["severity"], 0)),
        "anomalies": anomalies,
    }


_REASON_LABEL = {
    "untouched": "untouched",
    "upgraded_but_short": "upgraded but short of the fix",
    "regressed": "version regressed",
    "no_fix": "no fix available (expected)",
    "now_fixable": "🟢 fix newly published — was unfixable at baseline",
}


def render_verify_markdown(v):
    L = ["# Remediation verification", ""]
    L.append(f"**{v['before']} → {v['after']}** ({v['os']})")
    s = v["score"]
    L.append("")
    L.append(f"Fixed **{s['resolved']} / {s['fixable']}** fixable findings — "
             f"**{int(s['rate'] * 100)}%**. {s['remaining_actionable']} remaining, "
             f"{s['new']} new, {s['unfixable_remaining']} unfixable (expected)"
             + (f", {s['anomalies']} anomalies" if s['anomalies'] else "") + ".")
    L.append("")
    if v.get("suspicious_after"):
        L.append(f"> ⛔ **Suspicious after-scan**: the baseline had "
                 f"{v['before_total']} findings but the after-scan reported "
                 f"**0**. This looks like a failed, truncated, or wrong-target "
                 f"scan rather than a real 100% fix — do **not** trust the rate "
                 f"below, and re-run the after-scan. (With `--fail-on` this "
                 f"fails the gate.)")
        L.append("")
    if v["different_target"]:
        L.append("> ⚠️ Comparing different targets — treat cross-target results "
                 "as advisory.")
        L.append("")

    actionable = [r for r in v["remaining"] if r["reason"] != "no_fix"]
    if actionable:
        L.append(f"## ⛔ Still vulnerable ({len(actionable)}) — action needed")
        L.append("")
        for r in actionable:
            line = (f"- **{r['package']}** `{r['cve']}` {r['severity']} — "
                    f"{_REASON_LABEL.get(r['reason'], r['reason'])}: {r['detail']}")
            L.append(line)
            if r["reason"] == "upgraded_but_short" and r["backport"]:
                L.append(f"  - Vendor backport ({r['backport']}): the fix version "
                         f"won't match the upstream number.")
        L.append("")
    if v["new"]:
        L.append(f"## 🆕 New since baseline ({len(v['new'])})")
        L.append("")
        for r in v["new"]:
            L.append(f"- **{r['package']}** `{r['cve']}` {r['severity']}")
        L.append("")
    if v["anomalies"]:
        L.append(f"## 🔎 Anomalies ({len(v['anomalies'])})")
        L.append("")
        for r in v["anomalies"]:
            L.append(f"- **{r['package']}** `{r['cve']}` — {r['detail']}")
        L.append("")
    if v["resolved"]:
        L.append(f"## ✅ Resolved ({len(v['resolved'])})")
        L.append("")
        L.append(", ".join(sorted({r["cve"] for r in v["resolved"]})))
        L.append("")
    residual = (len(v["remaining"]) + len(v["new"]) + len(v["anomalies"]))
    if residual:
        L.append(f"> Why do these {residual} residual finding(s) remain, and "
                 f"why do they matter? Hand this report (or `--format json`) "
                 f"to [WhyQ](https://github.com/higakikeita/whyq) — remedify "
                 f"decides and verifies the fix, WhyQ explains the reason.")
        L.append("")
    nofix = [r for r in v["remaining"] if r["reason"] == "no_fix"]
    if nofix:
        L.append(f"## 🟡 No fix available — still present, expected ({len(nofix)})")
        L.append("")
        for r in nofix:
            L.append(f"- **{r['package']}** `{r['cve']}` {r['severity']}")
        L.append("")
    return "\n".join(L)


def verify_exit_code(v, fail_on):
    """exit 2 if any actionable-remaining or new finding at/above fail_on, or if
    the after-scan collapsed (a broken scan must never pass the gate)."""
    if not fail_on:
        return 0
    if v.get("suspicious_after"):
        return 2
    threshold = SEVERITY_ORDER.get(fail_on.upper(), 0)
    pool = [r for r in v["remaining"] if r["reason"] != "no_fix"] + v["new"]
    if any(SEVERITY_ORDER.get(r["severity"], 0) >= threshold for r in pool):
        return 2
    return 0


def _yaml_str(s):
    """Quote a string for our generated YAML (conservative: always quote)."""
    return json.dumps(_s(s), ensure_ascii=False)


def render_ansible(plan):
    """Emit an Ansible playbook play for one plan. String-built YAML —
    structure is fixed, so no YAML library is needed (zero dependencies)."""
    pm = plan["pkg_manager"]
    module = {
        "apt": ("ansible.builtin.apt", "name", lambda s: [f"{p}={s['fix_version']}" for p in s["packages"]]),
        "dnf": ("ansible.builtin.dnf", "name", lambda s: [f"{p}-{s['fix_version']}" for p in s["packages"]]),
        "yum": ("ansible.builtin.yum", "name", lambda s: [f"{p}-{s['fix_version']}" for p in s["packages"]]),
        "apk": ("community.general.apk", "name", lambda s: list(s["packages"])),
        "zypper": ("community.general.zypper", "name", lambda s: list(s["packages"])),
    }.get(pm)

    L = []
    L.append(f"# Remediation playbook generated by remedify v{__version__}")
    L.append(f"# Target: {plan['target']} ({plan['os']})")
    if plan["eol_warning"]:
        L.append(f"# EOL WARNING: {plan['eol_warning']}")
    if plan["third_party"]:
        L.append(f"# THIRD-PARTY IMAGE: prefer upgrading to the newest vendor tag.")
    for u in plan["unfixed"]:
        L.append(f"# NO FIX AVAILABLE: {u['package']} "
                 f"[{u['severity']}] {', '.join(u['cves'])} — {u['status_label']}")
    for u in plan.get("unclassified", []):
        L.append(f"# UNCLASSIFIED (unknown ecosystem, review manually): "
                 f"{u['package']} ({u['ecosystem']}) [{u['severity']}] "
                 f"{', '.join(u['cves'])}")
    for s in plan.get("suppressed", []):
        L.append(f"# SUPPRESSED ({s['source']}, kept out of the plan): "
                 f"{s['package']} [{s['severity']}] {s['cve']} — {s['reason']}")
    for s in plan["app_steps"]:
        L.append(f"# APP DEPENDENCY (fix in source + rebuild): {s['package']} "
                 f"-> {s['fix_version']} ({s['ecosystem']})")
        if s.get("warning"):
            L.append(f"#   WARNING: {s['warning']}")
    if plan.get("steps") and plan.get("pkg_manager"):
        L.append("# Preflight (#16): " + (
            "enabled — each pinned fix version is verified reachable "
            "before any fix task runs; a failed check stops the play."
            if plan.get("preflight", True) else
            "DISABLED (--no-preflight) — pinned versions are not "
            "verified reachable."))
    L.append(f"- name: {_yaml_str('Remediate ' + plan['target'])}")
    L.append("  hosts: \"{{ target_hosts | default('all') }}\"")
    L.append("  become: true")
    L.append("  vars:")
    L.append("    allow_reboot: false")
    L.append("  tasks:")

    if not module:
        L.append("    - name: \"Unsupported OS family — no package tasks generated\"")
        L.append("      ansible.builtin.debug:")
        L.append(f"        msg: {_yaml_str('remedify could not map OS ' + plan['os'])}")
        return "\n".join(L) + "\n"

    mod_name, key, specs = module
    needs_reboot = False
    if pm == "apt":
        L.append("    - name: \"Refresh package cache\"")
        L.append(f"      {mod_name}:")
        L.append("        update_cache: true")
    elif plan.get("preflight", True) and plan.get("steps") \
            and plan.get("preamble"):
        L.append(f"    - name: \"Refresh package metadata (preflight)\"")
        L.append("      ansible.builtin.command:")
        L.append(f"        cmd: {_yaml_str(plan['preamble'])}")
        L.append("      changed_when: false")
    if plan.get("preflight", True):
        for pkg, version, cmd in preflight_checks(plan):
            L.append(f"    - name: {_yaml_str(f'Preflight: {pkg}={version} reachable from configured repositories')}")
            L.append("      ansible.builtin.command:")
            L.append(f"        cmd: {_yaml_str(cmd)}")
            L.append("      changed_when: false")
    for s in plan["steps"]:
        if s.get("warning"):
            L.append(f"    # WARNING: {s['warning']}")
        title = (f"Fix {', '.join(s['packages'])} [{s['severity']}] "
                 f"({', '.join(s['cves'][:4])}"
                 f"{' …' if len(s['cves']) > 4 else ''})")
        L.append(f"    - name: {_yaml_str(title)}")
        L.append(f"      {mod_name}:")
        L.append(f"        {key}:")
        for item in specs(s):
            L.append(f"          - {_yaml_str(item)}")
        if pm in ("apt", "dnf", "yum"):
            L.append("        state: present")
        else:
            L.append("        state: latest")
        if any("reboot" in h.lower() for h in s["hints"]):
            needs_reboot = True
    if needs_reboot:
        L.append("    - name: \"Reboot (kernel/libc updated) — enable with -e allow_reboot=true\"")
        L.append("      ansible.builtin.reboot:")
        L.append("        reboot_timeout: 600")
        L.append("      when: allow_reboot | bool")
    return "\n".join(L) + "\n"


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(
        prog="remedify",
        description="Turn vulnerability scan results into OS-specific remediation commands.")
    ap.add_argument("scan", nargs="?", default=None,
                    help="Path to Trivy JSON, Sysdig scan-result JSON, or Sysdig CSV "
                         "export ('-' for stdin). Omit when using --from-sysdig.")
    ap.add_argument("--format", choices=["markdown", "shell", "json", "ansible", "pr-comment", "sarif", "cyclonedx-vex", "manifest-diff"],
                    default="markdown")
    ap.add_argument("--manifest", action="append", default=None, metavar="FILE",
                    help="With --format manifest-diff: real manifest file "
                         "(package.json, requirements.txt, go.mod, ...) to "
                         "diff against, producing an applyable unified "
                         "diff. Repeatable. Without it, minimal labelled "
                         "fragments are emitted (#18).")
    ap.add_argument("--min-severity", default="UNKNOWN",
                    choices=["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"])
    ap.add_argument("--context", default="auto", choices=["auto", "host", "image"],
                    help="Remediation context. 'image' recommends rebuilding "
                         "from an updated Dockerfile (immutable infra); 'host' "
                         "patches in place. Default: auto-detect from the target.")
    ap.add_argument("--input",
                    choices=["auto", "trivy", "grype", "osv", "sysdig-csv",
                             "sysdig-json", "generic"],
                    default="auto", help="Input format (default: auto-detect)")
    ap.add_argument("--os", dest="os_override", default=None, metavar="FAMILY:VERSION",
                    help="OS override for inputs lacking OS metadata, "
                         "e.g. 'ubuntu:22.04' or 'redhat:9.3'")
    ap.add_argument("--from-sysdig", action="store_true",
                    help="Fetch scan results from the Sysdig VM API "
                         "(requires --api-url and SYSDIG_API_TOKEN env var). Beta.")
    ap.add_argument("--api-url", default=None,
                    help="Sysdig API base URL, e.g. https://app.us2.sysdig.com")
    ap.add_argument("--result-id", default=None,
                    help="Specific scan result ID (default: latest runtime result)")
    ap.add_argument("--limit", type=int, default=1, metavar="N",
                    help="With --from-sysdig: process the N most recent runtime "
                         "results in one report (default: 1)")
    ap.add_argument("--filter", dest="filter_expr", default=None,
                    help="Sysdig runtime-results filter expression")
    ap.add_argument("--insecure", action="store_true",
                    help="Skip TLS certificate verification (testing only)")
    ap.add_argument("--ca-bundle", default=None,
                    help="Path to CA bundle (e.g. corporate proxy CA)")
    ap.add_argument("--dump", default=None, metavar="FILE",
                    help="Save the raw API response JSON to FILE (debugging)")
    ap.add_argument("--fail-on", default=None,
                    choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                    help="Exit with code 2 if any finding at or above this "
                         "severity exists (CI gate)")
    ap.add_argument("--vex", action="append", default=None, metavar="FILE",
                    help="OpenVEX document. Findings marked not_affected/fixed "
                         "are kept out of the plan and listed as Suppressed "
                         "(with reason). Repeatable.")
    ap.add_argument("--ignore", action="append", default=None, metavar="FILE",
                    help="Ignore-list file (.remedifyignore): CVE- or package-"
                         "scoped suppression rules. Suppressed findings are "
                         "surfaced with their reason, never silently dropped. "
                         "Repeatable.")
    ap.add_argument("--baseline", default=None, metavar="BEFORE_SCAN",
                    help="Verify mode: diff this before-scan against the after-"
                         "scan given as the positional argument, and report "
                         "whether the fixes landed.")
    ap.add_argument("--no-preflight", action="store_true",
                    help="Disable the fix-reachability preflight in "
                         "generated shell/Ansible output. By default the "
                         "script verifies every pinned fix version is "
                         "available from the configured repositories "
                         "before applying anything, and aborts listing "
                         "unreachable pins (#16).")
    ap.add_argument("--check-eol", action="store_true",
                    help="Check live EOL data from endoflife.date (network; "
                         "cached ~24h). Default off — the static table is used "
                         "so remedify stays offline/zero-dependency by default.")
    ap.add_argument("--version", action="version", version=f"remedify {__version__}")
    args = ap.parse_args()

    if args.baseline:
        if not args.scan:
            sys.exit("error: verify needs two scans: "
                     "remedify --baseline before.json after.json")
        before = parse_scan_file(args.baseline, args.input, args.os_override)
        after = parse_scan_file(args.scan, args.input, args.os_override)
        v = verify(before, after)
        print(render_json(v) if args.format == "json"
              else render_verify_markdown(v))
        sys.exit(verify_exit_code(v, args.fail_on))

    if args.from_sysdig:
        import os as _os
        token = _os.environ.get("SYSDIG_API_TOKEN")
        if not args.api_url or not token:
            sys.exit("error: --from-sysdig requires --api-url and the "
                     "SYSDIG_API_TOKEN environment variable.")
        data_list = fetch_sysdig(args.api_url, token, args.result_id, args.filter_expr,
                                 insecure=args.insecure, ca_bundle=args.ca_bundle,
                                 limit=args.limit)
        if args.dump:
            with open(args.dump, "w", encoding="utf-8") as f:
                json.dump(data_list[0] if len(data_list) == 1 else data_list, f, indent=2)
            print(f"info: raw API response saved to {args.dump}", file=sys.stderr)
        parsed_list = []
        for d in data_list:
            parsed = parse_sysdig_json(d, os_override=args.os_override)
            parsed["input_format"] = "sysdig-api"
            parsed["input_sha256"] = hashlib.sha256(
                json.dumps(d, sort_keys=True, ensure_ascii=False)
                .encode("utf-8")).hexdigest()
            parsed_list.append(parsed)
    else:
        if not args.scan:
            sys.exit("error: provide a scan file (or '-' for stdin), "
                     "or use --from-sysdig.")
        parsed_list = [parse_scan_file(args.scan, args.input, args.os_override)]

    for parsed in parsed_list:
        if not parsed["family"] and (parsed["findings"] or parsed["unfixed"]):
            print(f"warning: no OS information for '{parsed['target']}'; pass --os "
                  "(e.g. --os ubuntu:22.04) to generate OS package commands.",
                  file=sys.stderr)

    if args.vex or args.ignore:
        suppressor = build_suppressor(args.vex, args.ignore)
        for parsed in parsed_list:
            apply_suppressions(parsed, suppressor)

    eol_fn = detect_eol_live if args.check_eol else detect_eol
    plans = [build_plan(p, args.min_severity, args.context, eol_fn=eol_fn,
                        preflight=not args.no_preflight)
             for p in parsed_list]

    fleet = build_fleet_summary(plans) if len(plans) > 1 else None

    if args.format == "json":
        if len(plans) == 1:
            print(render_json(plans[0]))
        else:
            print(json.dumps(
                {"fleet_summary": fleet,
                 "plans": [dict(plan, decision_record=decision_record(plan))
                           for plan in plans]},
                indent=2, ensure_ascii=False))
    elif args.format == "shell":
        parts = []
        if fleet:
            head = ["# ==== FLEET SUMMARY: top fixes across "
                    f"{fleet['workloads']} workloads ===="]
            for e in fleet["top_fixes"][:5]:
                head.append(f"#   {e['label']} [{e['severity']}] -> "
                            f"{len(e['targets'])} workloads")
            parts.append("\n".join(head))
        parts.append(render_shell(plans[0]))
        for plan in plans[1:]:
            body = render_shell(plan)
            body = "\n".join(l for l in body.splitlines()
                             if not l.startswith("#!") and l != "set -euo pipefail")
            parts.append(f"# {'=' * 60}\n{body}")
        print("\n\n".join(parts))
    elif args.format == "sarif":
        print(render_sarif(plans))
    elif args.format == "cyclonedx-vex":
        print(render_cyclonedx_vex(plans))
    elif args.format == "manifest-diff":
        manifests = {}
        for path in args.manifest or []:
            try:
                with open(path, encoding="utf-8") as f:
                    manifests[path] = f.read()
            except OSError as e:
                sys.exit(f"error: cannot read --manifest {path}: {e}")
        print("\n".join(render_manifest_diff(plan, manifests)
                        for plan in plans), end="")
    elif args.format == "pr-comment":
        print("\n\n---\n\n".join(render_pr_comment(plan) for plan in plans))
    elif args.format == "ansible":
        print("---\n" + "\n".join(render_ansible(plan) for plan in plans), end="")
    else:
        parts = [render_fleet_markdown(fleet)] if fleet else []
        parts.extend(render_markdown(plan) for plan in plans)
        print("\n\n---\n\n".join(parts))

    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on]
        worst = 0
        unknown = 0
        for plan in plans:
            for coll in (plan["steps"], plan["app_steps"], plan["unfixed"],
                         plan["unclassified"]):
                for item in coll:
                    worst = max(worst, SEVERITY_ORDER.get(item["severity"], 0))
                    if item["severity"] == "UNKNOWN":
                        unknown += 1
        if unknown:
            # UNKNOWN does not trip the gate (we cannot claim it is at/above
            # the threshold), but it must never pass silently either (#20).
            print(f"warning: {unknown} finding(s) have UNKNOWN severity and "
                  f"were not counted toward --fail-on {args.fail_on}; "
                  f"review them manually.", file=sys.stderr)
        if worst >= threshold:
            sys.exit(2)


if __name__ == "__main__":
    main()
