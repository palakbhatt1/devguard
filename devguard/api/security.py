"""Security Center: git history scan, dependency vulnerabilities and org-wide monitoring."""
from __future__ import annotations

import os

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse

from devguard import userconfig
from devguard.api.dashboard import templates
from devguard.api.integrations import _write_allowed
from devguard.config import get_settings
from devguard.engines.deps import meets_threshold, scan_dependencies, upgrade_targets
from devguard.engines.history import remediation_plan, scan_git_history
from devguard.engines.monitor import format_slack_message, load_reports, monitor_owner, save_report, send_slack
from devguard.github.api import GitHubClient, GitHubError

router = APIRouter(tags=["Security Center"])


def _notice(request: Request, message: str, ok: bool = False) -> HTMLResponse:
    color = "#4ade80" if ok else "#fca5a5"
    return HTMLResponse(f'<div class="dg-notice" style="color:{color};">{_esc(message)}</div>')


def _esc(text: str) -> str:
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


@router.get("/security", response_class=HTMLResponse)
@router.get("/dashboard/security", response_class=HTMLResponse)
def security_page(request: Request):
    s = get_settings()
    return templates.TemplateResponse(request, "security.html", {
        "current_path": request.url.path,
        "reports": load_reports(),
        "has_slack": bool(s.SLACK_WEBHOOK_URL),
        "slack_masked": userconfig.mask(s.SLACK_WEBHOOK_URL) if s.SLACK_WEBHOOK_URL else "",
        "has_github": bool(s.GITHUB_TOKEN.strip()),
        "cwd": os.getcwd(),
    })


@router.post("/security/history", response_class=HTMLResponse)
def history_scan(request: Request, path: str = Form("."), max_commits: str = Form("")):
    try:
        limit = int(max_commits) if max_commits.strip() else None
        found = scan_git_history(path.strip() or ".", max_commits=limit)
    except (RuntimeError, OSError, ValueError) as e:
        return _notice(request, f"Could not read git history: {e}")
    return templates.TemplateResponse(request, "partials/history_result.html", {
        "findings": found, "plan": remediation_plan(found),
    })


@router.post("/security/deps", response_class=HTMLResponse)
def deps_scan(request: Request, path: str = Form(".")):
    path = path.strip() or "."
    if not os.path.exists(path):
        return _notice(request, f"Path not found: {path}")
    try:
        packages, vulns = scan_dependencies(path)
    except Exception as e:
        return _notice(request, f"OSV.dev lookup failed ({type(e).__name__}). Check the internet connection.")
    return templates.TemplateResponse(request, "partials/deps_result.html", {
        "packages": packages, "vulns": vulns, "upgrades": upgrade_targets(vulns),
        "blocking": meets_threshold(vulns, "high"),
    })


@router.post("/security/monitor", response_class=HTMLResponse)
def monitor_scan(request: Request, owner: str = Form(...), max_repos: str = Form("20"),
                 deps: str = Form(""), slack: str = Form("")):
    s = get_settings()
    if not s.GITHUB_TOKEN.strip():
        return _notice(request, "Add a GitHub token on the Settings page first.")
    try:
        n = max(1, min(int(max_repos or 20), 200))
    except ValueError:
        n = 20
    try:
        with GitHubClient(s.GITHUB_TOKEN) as gh:
            report = monitor_owner(gh, owner.strip(), max_repos=n, check_deps=bool(deps))
    except GitHubError as e:
        return _notice(request, str(e))
    save_report(report)
    slack_status = ""
    if slack:
        if not s.SLACK_WEBHOOK_URL:
            slack_status = "No Slack webhook saved - add one below."
        else:
            try:
                send_slack(s.SLACK_WEBHOOK_URL, format_slack_message(report))
                slack_status = "Slack alert sent."
            except Exception as e:
                slack_status = f"Slack alert failed: {e}"
    return templates.TemplateResponse(request, "partials/monitor_result.html", {
        "report": report.to_dict(), "slack_status": slack_status,
    })


@router.post("/security/slack", response_class=HTMLResponse)
def save_slack(request: Request, webhook: str = Form(""), action: str = Form("save")):
    blocked = _write_allowed(request)
    if blocked:
        return HTMLResponse(f'<div class="dg-notice">{_esc(blocked)}</div>', status_code=403)
    if action == "remove":
        userconfig.unset_value("slack_webhook")
        get_settings.cache_clear()
        return _notice(request, "Slack webhook removed.", ok=True)
    url = webhook.strip()
    try:
        send_slack(url, ":white_check_mark: DevGuard is connected to this channel.")
    except Exception as e:
        return _notice(request, f"Not saved: {e}")
    userconfig.set_value("slack_webhook", url)
    get_settings.cache_clear()
    return _notice(request, f"Saved {userconfig.mask(url)} - a test message was posted to the channel.", ok=True)
