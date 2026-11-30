"""Synchronous GitHub REST client used by the ``devguard github`` CLI commands.

Only the endpoints DevGuard needs are wrapped. The token is sent exclusively in the
``Authorization`` header and is never logged or included in exception messages.
"""
from __future__ import annotations

import io
import re
import subprocess
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple

import httpx

API_URL = "https://api.github.com"
COMMENT_MARKER_SCAN = "<!-- devguard:secret-scan -->"
COMMENT_MARKER_CI = "<!-- devguard:ci-analysis -->"
MAX_ZIP_BYTES = 150 * 1024 * 1024


class GitHubError(RuntimeError):
    """A GitHub API call failed. The message is safe to show to users."""


@dataclass
class RepoRef:
    owner: str
    name: str

    def __str__(self) -> str:
        return f"{self.owner}/{self.name}"


def parse_repo(value: str) -> RepoRef:
    """Accept ``owner/repo``, ``https://github.com/owner/repo(.git)`` or ``git@github.com:owner/repo.git``."""
    value = value.strip()
    m = re.search(r"github\.com[:/]+([^/\s]+)/([^/\s]+?)(?:\.git)?/?$", value)
    if m:
        return RepoRef(m.group(1), m.group(2))
    m = re.fullmatch(r"([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)", value)
    if m:
        return RepoRef(m.group(1), m.group(2))
    raise GitHubError(f"Cannot parse repository '{value}'. Use owner/repo or a GitHub URL.")


def detect_repo_from_git(cwd: str = ".") -> Optional[RepoRef]:
    """Return the repository referred to by the ``origin`` remote of the git repo in ``cwd``."""
    try:
        out = subprocess.run(
            ["git", "remote", "get-url", "origin"], cwd=cwd, capture_output=True, text=True, check=True
        ).stdout.strip()
        return parse_repo(out)
    except Exception:
        return None


class GitHubClient:
    def __init__(self, token: str, api_url: str = API_URL, timeout: float = 30.0,
                 transport: Optional[httpx.BaseTransport] = None):
        if not token or not token.strip():
            raise GitHubError("No GitHub token configured. Run 'devguard auth github' or set GITHUB_TOKEN.")
        self._client = httpx.Client(
            base_url=api_url.rstrip("/"),
            timeout=timeout,
            follow_redirects=True,
            transport=transport,
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {token.strip()}",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "devguard-cli",
            },
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "GitHubClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # ---------------------------------------------------------------- internals
    def _request(self, method: str, path: str, **kw) -> httpx.Response:
        try:
            resp = self._client.request(method, path, **kw)
        except httpx.HTTPError as e:
            raise GitHubError(f"Network error talking to GitHub: {type(e).__name__}") from e
        if resp.status_code == 401:
            raise GitHubError("GitHub rejected the token (401). Re-run 'devguard auth github' with a valid token.")
        if resp.status_code == 403:
            hint = " (rate limit reached)" if resp.headers.get("x-ratelimit-remaining") == "0" else ""
            raise GitHubError(f"GitHub denied access (403){hint}. The token may lack the required scope.")
        if resp.status_code == 404:
            raise GitHubError("Not found (404). Check the repository name and that the token can access it.")
        if resp.status_code >= 400:
            raise GitHubError(f"GitHub API error {resp.status_code} for {method} {path}")
        return resp

    # ---------------------------------------------------------------- public API
    def whoami(self) -> Tuple[str, str]:
        """Validate the token. Returns ``(login, scopes)`` (scopes empty for fine-grained tokens)."""
        resp = self._request("GET", "/user")
        return resp.json().get("login", "?"), resp.headers.get("x-oauth-scopes", "")

    def get_pr_diff(self, repo: RepoRef, number: int) -> str:
        resp = self._request(
            "GET", f"/repos/{repo}/pulls/{number}", headers={"Accept": "application/vnd.github.diff"}
        )
        return resp.text

    def latest_failed_run(self, repo: RepoRef, branch: Optional[str] = None) -> Optional[dict]:
        params = {"status": "failure", "per_page": 1}
        if branch:
            params["branch"] = branch
        runs = self._request("GET", f"/repos/{repo}/actions/runs", params=params).json().get("workflow_runs", [])
        return runs[0] if runs else None

    def get_run(self, repo: RepoRef, run_id: int) -> dict:
        return self._request("GET", f"/repos/{repo}/actions/runs/{run_id}").json()

    def run_logs(self, repo: RepoRef, run_id: int) -> str:
        """Download and concatenate the text logs of a workflow run."""
        resp = self._request("GET", f"/repos/{repo}/actions/runs/{run_id}/logs")
        if resp.content[:2] != b"PK":
            return resp.text
        parts: List[str] = []
        with zipfile.ZipFile(io.BytesIO(resp.content)) as z:
            for name in sorted(z.namelist()):
                if name.endswith(".txt"):
                    parts.append(z.read(name).decode("utf-8", errors="ignore"))
        return "\n".join(parts)

    def upsert_comment(self, repo: RepoRef, number: int, body: str, marker: str) -> str:
        """Create a PR/issue comment, or update DevGuard's previous one (identified by ``marker``).

        Returns ``"created"`` or ``"updated"``.
        """
        full_body = f"{marker}\n{body}"
        page = 1
        while True:
            comments = self._request(
                "GET", f"/repos/{repo}/issues/{number}/comments", params={"per_page": 100, "page": page}
            ).json()
            for c in comments:
                if marker in (c.get("body") or ""):
                    self._request("PATCH", f"/repos/{repo}/issues/comments/{c['id']}", json={"body": full_body})
                    return "updated"
            if len(comments) < 100:
                break
            page += 1
        self._request("POST", f"/repos/{repo}/issues/{number}/comments", json={"body": full_body})
        return "created"

    def list_repos(self, owner: str, max_repos: int = 50, include_forks: bool = False,
                   include_archived: bool = False) -> List[dict]:
        """Repositories of an organisation or user (private ones too when the token can see them)."""
        owner = owner.strip().strip("/")
        me = self._request("GET", "/user").json().get("login", "")
        if owner.lower() == me.lower():
            path, params = "/user/repos", {"affiliation": "owner", "sort": "pushed"}
        else:
            try:
                self._request("GET", f"/orgs/{owner}")
                path, params = f"/orgs/{owner}/repos", {"type": "all", "sort": "pushed"}
            except GitHubError:
                path, params = f"/users/{owner}/repos", {"type": "owner", "sort": "pushed"}
        repos: List[dict] = []
        page = 1
        while len(repos) < max_repos:
            batch = self._request("GET", path, params={**params, "per_page": 100, "page": page}).json()
            if not batch:
                break
            for r in batch:
                if (r.get("fork") and not include_forks) or (r.get("archived") and not include_archived):
                    continue
                repos.append(r)
            if len(batch) < 100:
                break
            page += 1
        return repos[:max_repos]

    def download_repo(self, repo: RepoRef, dest: str, ref: Optional[str] = None) -> Path:
        """Download a repository snapshot (zipball) and extract it safely into ``dest``."""
        path = f"/repos/{repo}/zipball" + (f"/{ref}" if ref else "")
        resp = self._request("GET", path)
        if len(resp.content) > MAX_ZIP_BYTES:
            raise GitHubError("Repository archive is larger than 150 MB; scan a local clone instead.")
        root = Path(dest).resolve()
        with zipfile.ZipFile(io.BytesIO(resp.content)) as z:
            for member in z.infolist():
                target = (root / member.filename).resolve()
                if not str(target).startswith(str(root)):  # zip-slip guard
                    continue
                z.extract(member, root)
        children = [p for p in root.iterdir() if p.is_dir()]
        return children[0] if len(children) == 1 else root


def make_tempdir() -> tempfile.TemporaryDirectory:
    return tempfile.TemporaryDirectory(prefix="devguard-")


# ------------------------------------------------------------------ comment bodies
def format_scan_comment(findings: list, pr_files_scanned: Optional[int] = None) -> str:
    """Markdown body for a secret-scan PR comment. Only masked values are included."""
    real = [f for f in findings if f.is_real_secret]
    lines = ["### DevGuard secret scan"]
    if not real:
        lines.append("No leaked secrets detected in the changes of this pull request.")
        return "\n".join(lines) + "\n"
    lines.append(f"**{len(real)} potential secret(s) found.** Rotate any real credential, then remove it from history.\n")
    lines.append("| Rule | Location | Masked value |")
    lines.append("|---|---|---|")
    for f in real[:50]:
        lines.append(f"| {f.rule_name} | `{f.file_path}:{f.line_number}` | `{f.masked_value}` |")
    if len(real) > 50:
        lines.append(f"\n...and {len(real) - 50} more.")
    lines.append("\nFalse positive? Add `devguard:ignore` to the line or a pattern to `.devguardignore`.")
    return "\n".join(lines) + "\n"


def format_ci_comment(analysis, run_url: str = "", redactions: int = 0) -> str:
    lines = [
        "### DevGuard CI failure analysis",
        f"**Category:** `{analysis.failure_category}` &nbsp; **Confidence:** `{analysis.confidence * 100:.0f}%`",
        "",
        "**Root cause**",
        analysis.root_cause,
        "",
        "**Suggested fix**",
        analysis.suggested_fix,
    ]
    if run_url:
        lines += ["", f"Run: {run_url}"]
    if redactions:
        lines += ["", f"_{redactions} secret value(s) were redacted from the log before analysis._"]
    return "\n".join(lines) + "\n"
