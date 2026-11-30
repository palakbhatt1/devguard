"""Dashboard pages for credentials (Settings) and the GitHub integration.

Security notes
- Writing credentials is only accepted from the local machine (loopback clients) and from same-origin
  requests, so a website open in the browser cannot silently change the stored keys. Set
  DEVGUARD_ALLOW_REMOTE_SETTINGS=1 to allow it from other hosts (for example inside Docker).
- Secret values are never rendered back: pages show masked values only.
"""
from __future__ import annotations

import asyncio
import os
from typing import Optional

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse

from devguard import userconfig
from devguard.api.dashboard import templates
from devguard.config import get_settings
from devguard.engines.ci import CIFailureAnalyzer
from devguard.engines.secrets import SecretScanner
from devguard.github.api import (
    COMMENT_MARKER_CI,
    COMMENT_MARKER_SCAN,
    GitHubClient,
    GitHubError,
    detect_repo_from_git,
    format_ci_comment,
    format_scan_comment,
    make_tempdir,
    parse_repo,
)
from devguard.llm import LLMUnavailableError, get_llm_client, is_offline_client

router = APIRouter(tags=["Settings & GitHub"])

PROVIDER_DEFAULT_MODELS = {"gemini": "gemini-3.5-flash-lite", "openai": "gpt-4o-mini", "ollama": "llama3"}
LOOPBACK = {"127.0.0.1", "::1", "localhost", "testclient"}


# ------------------------------------------------------------------------------ helpers
def _write_allowed(request: Request) -> Optional[str]:
    """Return an error message if this request may not change stored credentials."""
    if os.environ.get("DEVGUARD_ALLOW_REMOTE_SETTINGS") != "1":
        client = request.client.host if request.client else ""
        if client not in LOOPBACK:
            return "Credentials can only be changed from this computer (or set DEVGUARD_ALLOW_REMOTE_SETTINGS=1)."
    origin = request.headers.get("origin")
    if origin:
        host = request.headers.get("host", "")
        if origin.split("://", 1)[-1].rstrip("/") != host:
            return "Blocked a cross-site request to change credentials."
    return None


def credential_status() -> dict:
    """Describe each credential: masked value and where it comes from (never the value itself)."""
    s = get_settings()
    cfg = userconfig.load_user_config()

    def source(env_name: str, cfg_key: str, value: str) -> str:
        if os.environ.get(env_name):
            return "environment variable"
        if cfg_key in cfg and cfg[cfg_key] == value:
            return "DevGuard settings file"
        if value:
            return "project .env file"
        return ""

    provider = (s.LLM_PROVIDER or "").lower()
    has_llm_key = bool(s.LLM_API_KEY.strip())
    if provider == "mock":
        mode = "mock"
    elif provider == "ollama" or (provider in ("gemini", "openai") and has_llm_key):
        mode = "ai"
    else:
        mode = "rules"
    return {
        "provider": provider,
        "model": s.LLM_MODEL,
        "mode": mode,
        "llm_key_masked": userconfig.mask(s.LLM_API_KEY),
        "llm_key_source": source("LLM_API_KEY", "llm_api_key", s.LLM_API_KEY),
        "has_llm_key": has_llm_key,
        "github_masked": userconfig.mask(s.GITHUB_TOKEN),
        "github_source": source("GITHUB_TOKEN", "github_token", s.GITHUB_TOKEN),
        "has_github": bool(s.GITHUB_TOKEN.strip()),
        "config_path": str(userconfig.config_path()),
        "env_overrides": [n for n in ("LLM_PROVIDER", "LLM_MODEL", "LLM_API_KEY", "GITHUB_TOKEN") if os.environ.get(n)],
    }


templates.env.globals["credentials"] = credential_status


def _notice(kind: str, text: str) -> str:
    colors = {"ok": "#22c55e", "warn": "#f59e0b", "error": "#ef4444"}
    c = colors.get(kind, "#94a5bd")
    from html import escape

    return (f'<div class="dg-notice" style="border-color:{c}66;background:{c}1f;color:{c};">'
            f"{escape(text)}</div>")


async def _test_llm(provider: str, model: str, key: str) -> Optional[str]:
    """Make one tiny structured call. Returns an error message or None on success."""
    from devguard.llm.provider import GeminiLLMClient, OllamaLLMClient, OpenAILLMClient
    from devguard.llm.schemas import SecretTriageResult

    client = {"gemini": lambda: GeminiLLMClient(key, model), "openai": lambda: OpenAILLMClient(key, model),
              "ollama": lambda: OllamaLLMClient(model)}[provider]()
    try:
        await client.generate_structured(
            "Classify the candidate secret.", "Rule: demo\nMasked: abcd****wxyz\nContext: token = 'abcd****wxyz'",
            SecretTriageResult)
        return None
    except LLMUnavailableError as e:
        return str(e)


# ------------------------------------------------------------------------------- pages
@router.get("/settings", response_class=HTMLResponse)
@router.get("/dashboard/settings", response_class=HTMLResponse)
async def settings_page(request: Request):
    return templates.TemplateResponse(request, "settings.html", {
        "request": request, "creds": credential_status(), "defaults": PROVIDER_DEFAULT_MODELS,
    })


@router.get("/github", response_class=HTMLResponse)
@router.get("/dashboard/github", response_class=HTMLResponse)
async def github_page(request: Request):
    detected = detect_repo_from_git()
    return templates.TemplateResponse(request, "github.html", {
        "request": request, "creds": credential_status(), "detected_repo": str(detected) if detected else "",
    })


# ---------------------------------------------------------------------- settings actions
@router.post("/settings/llm", response_class=HTMLResponse)
async def save_llm(
    request: Request,
    provider: str = Form("gemini"),
    model: str = Form(""),
    api_key: str = Form(""),
    action: str = Form("save"),
):
    blocked = _write_allowed(request)
    if blocked:
        return HTMLResponse(_notice("error", blocked), status_code=403)
    provider = provider.lower().strip()
    if provider not in PROVIDER_DEFAULT_MODELS:
        return HTMLResponse(_notice("error", "Choose gemini, openai or ollama."))
    model = model.strip() or PROVIDER_DEFAULT_MODELS[provider]
    key = api_key.strip()

    if action == "remove":
        for k in ("llm_api_key", "llm_provider", "llm_model"):
            userconfig.unset_value(k)
        get_settings.cache_clear()
        return HTMLResponse(_notice("ok", "LLM settings removed. DevGuard now runs in rule-based mode."),
                            headers={"HX-Refresh": "true"})

    existing = get_settings().LLM_API_KEY if not key else key
    if provider != "ollama" and not existing.strip():
        return HTMLResponse(_notice("error", "Enter an API key."))

    if action == "test":
        msg = await _test_llm(provider, model, existing)
        return HTMLResponse(_notice("error", f"Test failed: {msg}") if msg else _notice("ok", "Connection works."))

    userconfig.set_value("llm_provider", provider)
    userconfig.set_value("llm_model", model)
    if key:
        userconfig.set_value("llm_api_key", key)
    get_settings.cache_clear()
    msg = await _test_llm(provider, model, existing)
    if msg:
        return HTMLResponse(_notice("warn", f"Saved, but the test call failed: {msg}"), headers={"HX-Refresh": "true"})
    return HTMLResponse(_notice("ok", f"Saved and verified ({provider}, {model})."), headers={"HX-Refresh": "true"})


@router.post("/settings/github", response_class=HTMLResponse)
async def save_github(request: Request, token: str = Form(""), action: str = Form("save")):
    blocked = _write_allowed(request)
    if blocked:
        return HTMLResponse(_notice("error", blocked), status_code=403)
    if action == "remove":
        userconfig.unset_value("github_token")
        get_settings.cache_clear()
        return HTMLResponse(_notice("ok", "GitHub token removed."), headers={"HX-Refresh": "true"})
    tok = token.strip()
    if not tok:
        return HTMLResponse(_notice("error", "Paste a GitHub token."))
    try:
        login, scopes = await asyncio.to_thread(lambda: GitHubClient(tok).whoami())
    except GitHubError as e:
        return HTMLResponse(_notice("error", f"{e} Token not saved."))
    userconfig.set_value("github_token", tok)
    get_settings.cache_clear()
    extra = f" (scopes: {scopes})" if scopes else ""
    return HTMLResponse(_notice("ok", f"Saved. Authenticated as {login}{extra}."), headers={"HX-Refresh": "true"})


# ------------------------------------------------------------------------ github actions
def _gh() -> GitHubClient:
    return GitHubClient(get_settings().GITHUB_TOKEN)


def _resolve_repo(repo: str):
    repo = repo.strip()
    if repo:
        return parse_repo(repo)
    detected = detect_repo_from_git()
    if not detected:
        raise GitHubError("Enter a repository as owner/name.")
    return detected


@router.post("/github/check", response_class=HTMLResponse)
async def github_check():
    try:
        login, scopes = await asyncio.to_thread(lambda: _gh().whoami())
    except GitHubError as e:
        return HTMLResponse(_notice("error", str(e)))
    return HTMLResponse(_notice("ok", f"Connected as {login}" + (f" (scopes: {scopes})" if scopes else "")))


def _findings_html(request: Request, findings: list, title: str, comment_status: str = "") -> HTMLResponse:
    real = [f for f in findings if f.is_real_secret]
    return templates.TemplateResponse(request, "partials/github_scan_result.html", {
        "request": request, "title": title, "findings": real, "comment_status": comment_status,
    })


@router.post("/github/scan-repo", response_class=HTMLResponse)
async def github_scan_repo(request: Request, repo: str = Form(""), ref: str = Form("")):
    try:
        rref = _resolve_repo(repo)

        def work():
            with _gh() as gh, make_tempdir() as tmp:
                root = gh.download_repo(rref, tmp, ref.strip() or None)
                return SecretScanner().scan_paths(str(root))

        findings = await asyncio.to_thread(work)
    except GitHubError as e:
        return HTMLResponse(_notice("error", str(e)))
    return _findings_html(request, findings, f"Repository {rref}" + (f" @ {ref.strip()}" if ref.strip() else ""))


@router.post("/github/scan-pr", response_class=HTMLResponse)
async def github_scan_pr(request: Request, repo: str = Form(""), number: int = Form(...), comment: str = Form("")):
    try:
        rref = _resolve_repo(repo)
        llm = get_llm_client()
        scanner = SecretScanner(llm_client=None if is_offline_client(llm) else llm)
        diff = await asyncio.to_thread(lambda: _gh().get_pr_diff(rref, number))
        findings = scanner.scan_diff(diff)
        if scanner.llm_client and findings:
            findings = await scanner.triage_all(findings)
        status = ""
        if comment:
            action = await asyncio.to_thread(
                lambda: _gh().upsert_comment(rref, number, format_scan_comment(findings), COMMENT_MARKER_SCAN))
            status = f"PR comment {action}."
    except GitHubError as e:
        return HTMLResponse(_notice("error", str(e)))
    return _findings_html(request, findings, f"Pull request {rref}#{number} (added lines only)", status)


@router.post("/github/ci", response_class=HTMLResponse)
async def github_ci(request: Request, repo: str = Form(""), run_id: str = Form(""), comment_pr: str = Form("")):
    try:
        rref = _resolve_repo(repo)

        def fetch():
            with _gh() as gh:
                if run_id.strip():
                    run = gh.get_run(rref, int(run_id))
                else:
                    run = gh.latest_failed_run(rref)
                    if not run:
                        return None, ""
                return run, gh.run_logs(rref, run["id"])

        run, raw_log = await asyncio.to_thread(fetch)
        if run is None:
            return HTMLResponse(_notice("ok", "No failed workflow runs found."))
        analyzer = CIFailureAnalyzer(llm_client=get_llm_client())
        result = await analyzer.analyze_log(raw_log=raw_log, workflow_name=run.get("name", "CI"))
        status = ""
        if comment_pr.strip():
            body = format_ci_comment(result, run.get("html_url", ""), analyzer.last_redaction_count)
            action = await asyncio.to_thread(
                lambda: _gh().upsert_comment(rref, int(comment_pr), body, COMMENT_MARKER_CI))
            status = f"PR comment {action}."
    except (GitHubError, ValueError) as e:
        return HTMLResponse(_notice("error", str(e)))
    return templates.TemplateResponse(request, "partials/github_ci_result.html", {
        "request": request, "run": run, "result": result, "redactions": analyzer.last_redaction_count,
        "comment_status": status, "repo": str(rref),
    })
