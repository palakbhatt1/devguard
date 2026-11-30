"""Dependency vulnerability scanning using the free OSV.dev database (https://osv.dev).

Reads lock files / pinned manifests, sends ONLY package names and versions to OSV, and reports known
vulnerabilities with severity and the version that fixes them. No API key is needed.

Supported: requirements*.txt (== pins), poetry.lock, Pipfile.lock, package-lock.json (v1-v3),
yarn.lock (v1), go.mod, Cargo.lock, Gemfile.lock, composer.lock.
"""
from __future__ import annotations

import json
import os
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

import httpx

OSV_API = "https://api.osv.dev/v1"
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", "dist", "build", "site-packages", "vendor"}
SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MODERATE": 2, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    ecosystem: str
    source: str  # manifest file it came from


@dataclass
class Vulnerability:
    package: Package
    id: str
    summary: str = ""
    severity: str = "UNKNOWN"
    fixed: List[str] = field(default_factory=list)
    aliases: List[str] = field(default_factory=list)

    @property
    def url(self) -> str:
        return f"https://osv.dev/vulnerability/{self.id}"

    def to_dict(self) -> dict:
        return {
            "package": self.package.name, "version": self.package.version, "ecosystem": self.package.ecosystem,
            "manifest": self.package.source, "id": self.id, "aliases": self.aliases, "severity": self.severity,
            "summary": self.summary, "fixed_in": self.fixed, "url": self.url,
        }


# ------------------------------------------------------------------------------ parsers
def _pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_requirements(text: str, source: str) -> List[Package]:
    out = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9.+!_-]+)", line)
        if m:
            out.append(Package(_pep503(m.group(1)), m.group(2), "PyPI", source))
    return out


def parse_poetry_lock(text: str, source: str) -> List[Package]:
    import tomllib

    data = tomllib.loads(text)
    return [Package(_pep503(p["name"]), str(p["version"]), "PyPI", source) for p in data.get("package", []) if "name" in p and "version" in p]


def parse_pipfile_lock(text: str, source: str) -> List[Package]:
    data = json.loads(text)
    out = []
    for section in ("default", "develop"):
        for name, info in (data.get(section) or {}).items():
            ver = str(info.get("version", "")).lstrip("=")
            if ver:
                out.append(Package(_pep503(name), ver, "PyPI", source))
    return out


def parse_package_lock(text: str, source: str) -> List[Package]:
    data = json.loads(text)
    out = []
    if isinstance(data.get("packages"), dict):  # lockfile v2/v3
        for path, info in data["packages"].items():
            if not path or "version" not in info or info.get("link"):
                continue
            name = info.get("name") or path.split("node_modules/")[-1]
            out.append(Package(name, info["version"], "npm", source))
    else:  # v1
        def walk(deps: dict):
            for name, info in (deps or {}).items():
                if "version" in info:
                    out.append(Package(name, info["version"], "npm", source))
                walk(info.get("dependencies"))
        walk(data.get("dependencies"))
    return out


def parse_yarn_lock(text: str, source: str) -> List[Package]:
    out, current = [], None
    for line in text.splitlines():
        if line and not line.startswith((" ", "#")) and line.rstrip().endswith(":"):
            spec = line.rstrip(":").split(",")[0].strip().strip('"')
            current = spec[: spec.rfind("@")] if spec.rfind("@") > 0 else spec
        elif current and line.strip().startswith("version "):
            out.append(Package(current, line.split(None, 1)[1].strip().strip('"'), "npm", source))
            current = None
    return out


def parse_go_mod(text: str, source: str) -> List[Package]:
    out = []
    for m in re.finditer(r"^\s*(?:require\s+)?([a-zA-Z0-9.\-_/]+\.[a-z]{2,}[^\s]*)\s+(v[0-9][^\s]*)", text, re.M):
        out.append(Package(m.group(1), m.group(2).split("+")[0], "Go", source))
    return out


def parse_cargo_lock(text: str, source: str) -> List[Package]:
    import tomllib

    return [Package(p["name"], p["version"], "crates.io", source) for p in tomllib.loads(text).get("package", [])]


def parse_gemfile_lock(text: str, source: str) -> List[Package]:
    return [Package(m.group(1), m.group(2), "RubyGems", source)
            for m in re.finditer(r"^    ([A-Za-z0-9_.-]+) \(([0-9][^)\s]*)\)$", text, re.M)]


def parse_composer_lock(text: str, source: str) -> List[Package]:
    data = json.loads(text)
    return [Package(p["name"], str(p["version"]).lstrip("v"), "Packagist", source)
            for key in ("packages", "packages-dev") for p in data.get(key, []) if "name" in p and "version" in p]


PARSERS = {
    "poetry.lock": parse_poetry_lock,
    "Pipfile.lock": parse_pipfile_lock,
    "package-lock.json": parse_package_lock,
    "yarn.lock": parse_yarn_lock,
    "go.mod": parse_go_mod,
    "Cargo.lock": parse_cargo_lock,
    "Gemfile.lock": parse_gemfile_lock,
    "composer.lock": parse_composer_lock,
}


def _parser_for(name: str):
    if name in PARSERS:
        return PARSERS[name]
    if re.match(r"^requirements.*\.txt$", name) or name.endswith(".requirements.txt"):
        return parse_requirements
    return None


def find_packages(root: str) -> List[Package]:
    """Collect pinned dependencies from all supported manifests under ``root``."""
    files: List[Tuple[str, str]] = []
    if os.path.isfile(root):
        files.append((root, os.path.basename(root)))
    else:
        for cur, dirs, names in os.walk(root):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith(".")]
            for n in names:
                if _parser_for(n):
                    full = os.path.join(cur, n)
                    files.append((full, os.path.relpath(full, root).replace(os.sep, "/")))
    seen, out = set(), []
    for full, rel in files:
        parser = _parser_for(os.path.basename(full))
        try:
            pkgs = parser(Path(full).read_text(encoding="utf-8", errors="ignore"), rel)
        except Exception:
            continue  # malformed manifest: skip rather than fail the whole scan
        for p in pkgs:
            key = (p.ecosystem, p.name, p.version)
            if key not in seen:
                seen.add(key)
                out.append(p)
    return out


# ------------------------------------------------------------------------------ OSV client
def _severity(vuln: dict) -> str:
    sev = str((vuln.get("database_specific") or {}).get("severity", "")).upper()
    if sev in SEVERITY_ORDER:
        return "MEDIUM" if sev == "MODERATE" else sev
    return "UNKNOWN"  # OSV entries without a GHSA-style rating (CVSS vector only)


def _fixed_versions(vuln: dict, pkg: Package) -> List[str]:
    fixed = []
    for aff in vuln.get("affected", []):
        if (aff.get("package") or {}).get("name", "").lower() not in (pkg.name.lower(), _pep503(pkg.name)):
            continue
        for rng in aff.get("ranges", []):
            for ev in rng.get("events", []):
                if "fixed" in ev and ev["fixed"] not in fixed:
                    fixed.append(ev["fixed"])
    return fixed


class OSVClient:
    def __init__(self, api_url: str = OSV_API, timeout: float = 30.0, transport: Optional[httpx.BaseTransport] = None):
        self._client = httpx.Client(base_url=api_url, timeout=timeout, transport=transport,
                                    headers={"User-Agent": "devguard-cli"})

    def close(self) -> None:
        self._client.close()

    def query(self, packages: List[Package]) -> List[Vulnerability]:
        """Batch-query OSV for all packages, then fetch details for each vulnerability found."""
        hits: List[Tuple[Package, str]] = []
        for i in range(0, len(packages), 500):
            batch = packages[i:i + 500]
            body = {"queries": [{"package": {"name": p.name, "ecosystem": p.ecosystem}, "version": p.version} for p in batch]}
            resp = self._client.post("/querybatch", json=body)
            resp.raise_for_status()
            for pkg, res in zip(batch, resp.json().get("results", [])):
                for v in res.get("vulns") or []:
                    hits.append((pkg, v["id"]))

        # GHSA entries carry a severity rating, so look them up first and use them as the canonical record
        ids = sorted({vid for _, vid in hits}, key=lambda i: (not i.startswith("GHSA"), i))

        def fetch(vid: str) -> Tuple[str, dict]:
            try:
                r = self._client.get(f"/vulns/{vid}")
                return vid, r.json() if r.status_code == 200 else {}
            except httpx.HTTPError:
                return vid, {}

        with ThreadPoolExecutor(max_workers=8) as pool:
            details: Dict[str, dict] = dict(pool.map(fetch, ids))

        out = []
        seen: Dict[Package, set] = {}
        for pkg, vid in sorted(hits, key=lambda h: (not h[1].startswith("GHSA"), h[1])):
            d = details.get(vid, {})
            names = {vid, *d.get("aliases", [])}
            known = seen.setdefault(pkg, set())
            if names & known:  # same advisory published under another id (GHSA / PYSEC / CVE)
                continue
            known.update(names)
            out.append(Vulnerability(
                package=pkg, id=vid, summary=(d.get("summary") or d.get("details", "")[:160]).strip(),
                severity=_severity(d), fixed=_fixed_versions(d, pkg), aliases=d.get("aliases", [])[:3],
            ))
        out.sort(key=lambda v: (-SEVERITY_ORDER.get(v.severity, 0), v.package.name))
        return out


def scan_dependencies(root: str, client: Optional[OSVClient] = None) -> Tuple[List[Package], List[Vulnerability]]:
    packages = find_packages(root)
    if not packages:
        return [], []
    own = client is None
    client = client or OSVClient()
    try:
        return packages, client.query(packages)
    finally:
        if own:
            client.close()


def meets_threshold(vulns: Iterable[Vulnerability], fail_on: str) -> bool:
    """True when any vulnerability is at or above ``fail_on`` (any|low|medium|high|critical|none)."""
    fail_on = fail_on.upper()
    if fail_on == "NONE":
        return False
    if fail_on == "ANY":
        return any(True for _ in vulns)
    limit = SEVERITY_ORDER.get(fail_on, 0)
    return any(SEVERITY_ORDER.get(v.severity, 0) >= limit for v in vulns)


def upgrade_targets(vulns: Iterable[Vulnerability]) -> Dict[Package, str]:
    """Smallest version per package that fixes every listed advisory (the highest 'fixed' version)."""
    try:
        from packaging.version import Version

        def key(v: str):
            try:
                return (1, Version(v))
            except Exception:
                return (0, v)
    except ImportError:  # pragma: no cover
        def key(v: str):
            return (0, v)
    out: Dict[Package, str] = {}
    for v in vulns:
        for f in v.fixed:
            if v.package not in out or key(f) > key(out[v.package]):
                out[v.package] = f
    return out
