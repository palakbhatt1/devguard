"""Organisation-wide monitoring: scan every repository of a GitHub org/user for secrets and vulnerable
dependencies, score the risk, keep the latest report, and send a Slack alert.

Reports contain masked values only, never raw secrets.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, List, Optional

import httpx

from devguard import userconfig
from devguard.engines.deps import OSVClient, SEVERITY_ORDER, scan_dependencies
from devguard.engines.secrets import SecretScanner
from devguard.github.api import GitHubClient, GitHubError, RepoRef, make_tempdir


@dataclass
class RepoResult:
    name: str
    url: str = ""
    private: bool = False
    secrets: List[dict] = field(default_factory=list)
    vulns: List[dict] = field(default_factory=list)
    error: str = ""

    @property
    def risk(self) -> int:
        """10 per secret, 5 per critical, 3 per high, 1 per medium vulnerability."""
        weights = {"CRITICAL": 5, "HIGH": 3, "MEDIUM": 1}
        return 10 * len(self.secrets) + sum(weights.get(v.get("severity", ""), 0) for v in self.vulns)

    @property
    def level(self) -> str:
        r = self.risk
        return "critical" if r >= 30 else "high" if r >= 10 else "medium" if r > 0 else "clean"

    def to_dict(self) -> dict:
        return {"name": self.name, "url": self.url, "private": self.private, "risk": self.risk, "level": self.level,
                "secrets": self.secrets, "vulns": self.vulns, "error": self.error}


@dataclass
class OrgReport:
    owner: str
    generated_at: str
    repos: List[RepoResult]

    @property
    def totals(self) -> dict:
        return {
            "repos": len(self.repos),
            "repos_at_risk": sum(1 for r in self.repos if r.risk > 0),
            "secrets": sum(len(r.secrets) for r in self.repos),
            "vulns": sum(len(r.vulns) for r in self.repos),
            "critical_or_high": sum(1 for r in self.repos for v in r.vulns if v.get("severity") in ("CRITICAL", "HIGH")),
            "errors": sum(1 for r in self.repos if r.error),
        }

    def to_dict(self) -> dict:
        return {"owner": self.owner, "generated_at": self.generated_at, "totals": self.totals,
                "repos": [r.to_dict() for r in sorted(self.repos, key=lambda r: -r.risk)]}


def monitor_owner(
    gh: GitHubClient,
    owner: str,
    max_repos: int = 30,
    include_forks: bool = False,
    check_deps: bool = True,
    osv: Optional[OSVClient] = None,
    progress: Optional[Callable[[str], None]] = None,
) -> OrgReport:
    repos = gh.list_repos(owner, max_repos=max_repos, include_forks=include_forks)
    scanner = SecretScanner()
    results: List[RepoResult] = []
    own_osv = osv is None and check_deps
    osv = osv or (OSVClient() if check_deps else None)
    try:
        for r in repos:
            full = r.get("full_name", "")
            if progress:
                progress(full)
            res = RepoResult(name=full, url=r.get("html_url", ""), private=bool(r.get("private")))
            try:
                o, n = full.split("/", 1)
                with make_tempdir() as tmp:
                    root = gh.download_repo(RepoRef(o, n), tmp, r.get("default_branch"))
                    res.secrets = [f.to_dict() for f in scanner.scan_paths(str(root)) if f.is_real_secret]
                    if check_deps:
                        try:
                            _, vulns = scan_dependencies(str(root), client=osv)
                            res.vulns = [v.to_dict() for v in vulns]
                        except httpx.HTTPError as e:
                            res.error = f"OSV lookup failed: {type(e).__name__}"
            except GitHubError as e:
                res.error = str(e)
            results.append(res)
    finally:
        if own_osv and osv:
            osv.close()
    return OrgReport(owner=owner, generated_at=time.strftime("%Y-%m-%d %H:%M:%S"), repos=results)


# ------------------------------------------------------------------------- persistence
def reports_dir() -> Path:
    return userconfig.config_dir() / "reports"


def save_report(report: OrgReport) -> Path:
    d = reports_dir()
    d.mkdir(parents=True, exist_ok=True)
    path = d / f"{report.owner.lower()}-latest.json"
    path.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    return path


def load_reports() -> List[dict]:
    d = reports_dir()
    if not d.is_dir():
        return []
    out = []
    for p in sorted(d.glob("*-latest.json")):
        try:
            out.append(json.loads(p.read_text(encoding="utf-8")))
        except Exception:
            continue
    return sorted(out, key=lambda r: r.get("generated_at", ""), reverse=True)


# ------------------------------------------------------------------------------- alerts
def format_slack_message(report: OrgReport, top: int = 8) -> str:
    t = report.totals
    if not t["repos_at_risk"]:
        return f":white_check_mark: *DevGuard* - `{report.owner}`: {t['repos']} repositories scanned, no secrets or known vulnerabilities."
    lines = [
        f":rotating_light: *DevGuard* - `{report.owner}`: {t['repos_at_risk']} of {t['repos']} repositories need attention",
        f"> {t['secrets']} exposed secret(s), {t['vulns']} vulnerable dependency finding(s) ({t['critical_or_high']} critical/high)",
    ]
    for r in sorted(report.repos, key=lambda r: -r.risk)[:top]:
        if r.risk == 0:
            break
        worst = max((v.get("severity", "UNKNOWN") for v in r.vulns), key=lambda s: SEVERITY_ORDER.get(s, 0), default="-")
        lines.append(f"- <{r.url}|{r.name}> - risk {r.risk} ({r.level}): {len(r.secrets)} secret(s), "
                     f"{len(r.vulns)} vuln(s), worst {worst}")
    lines.append("_Values are masked. Rotate leaked credentials first, then run `devguard history` to purge them._")
    return "\n".join(lines)


def send_slack(webhook_url: str, text: str, transport: Optional[httpx.BaseTransport] = None) -> None:
    if not webhook_url.startswith("https://hooks.slack.com/"):
        raise ValueError("Slack webhook URL must start with https://hooks.slack.com/")
    with httpx.Client(timeout=15, transport=transport) as c:
        resp = c.post(webhook_url, json={"text": text})
        if resp.status_code >= 400:
            raise ValueError(f"Slack rejected the message ({resp.status_code}).")
