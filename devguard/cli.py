"""DevGuard command line interface.

Exit codes: 0 = clean, 1 = real secrets found / analysis failed, 2 = usage or runtime error.
"""
from __future__ import annotations

import asyncio
import csv
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
from typing import List, Optional

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # pragma: no cover
        pass

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from devguard import __version__
from devguard import userconfig
from devguard.config import get_settings
from devguard.engines.errors import ErrorExplainer
from devguard.engines.secrets import SecretScanner
from devguard.engines.secrets.scanner import apply_baseline, load_baseline, load_ignore_patterns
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
from devguard.llm import LLMUnavailableError, NullLLMClient, get_llm_client, is_offline_client
from devguard.reporting import to_github_annotations, to_json, to_sarif

app = typer.Typer(
    name="devguard",
    help="DevGuard - secret scanner, error explainer and CI failure analyzer for your project.",
    add_completion=False,
    no_args_is_help=True,
)
auth_app = typer.Typer(help="Store API keys (kept in ~/.devguard/config.toml).", no_args_is_help=True)
github_app = typer.Typer(help="GitHub integration: scan PRs/repos, analyze failed CI runs.", no_args_is_help=True)
app.add_typer(auth_app, name="auth")
app.add_typer(github_app, name="github")

console = Console()
err = Console(stderr=True)

BASELINE_FILE = ".devguard-baseline.json"

HOOK_TEMPLATE = """#!/bin/sh
# DevGuard pre-commit hook (installed by 'devguard init'). Remove with 'devguard init --uninstall-hook'.
# Uses the Python that installed the hook, so it works even when the virtualenv is not activated.
PY="__PYTHON__"
if [ -x "$PY" ] || [ -x "$PY.exe" ]; then
  exec "$PY" -m devguard scan --staged --no-llm
fi
if command -v devguard >/dev/null 2>&1; then
  exec devguard scan --staged --no-llm
fi
echo "DevGuard: cannot find devguard (looked for $PY and on PATH) - commit BLOCKED." >&2
echo "Reinstall the hook with 'devguard init --force', or bypass once with 'git commit --no-verify'." >&2
exit 1
"""


def _hook_script() -> str:
    return HOOK_TEMPLATE.replace("__PYTHON__", sys.executable.replace(chr(92), "/"))


# Where the generated GitHub Action installs DevGuard from. Override with 'devguard init --action --source ...'.
DEFAULT_INSTALL_SOURCE = "git+https://github.com/palakbhatt1/devguard@main"

ACTION_WORKFLOW = """name: DevGuard
on:
  pull_request:
  push:
    branches: [main, master]

jobs:
  secret-scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Install DevGuard
        run: pip install "__SOURCE__"
      - name: Scan for secrets (annotations appear inline on the PR)
        run: devguard scan . --no-llm --format github
      - name: Check dependencies for known vulnerabilities (OSV.dev)
        if: always()
        run: devguard deps . --fail-on high --format github
      - name: Comment on the PR
        if: github.event_name == 'pull_request' && failure()
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: devguard github scan-pr ${{ github.repository }} ${{ github.event.pull_request.number }} --comment --no-llm
"""

MONITOR_WORKFLOW = """name: DevGuard monitor
on:
  schedule:
    - cron: "0 6 * * *"   # every day at 06:00 UTC
  workflow_dispatch:

jobs:
  monitor:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Install DevGuard
        run: pip install "__SOURCE__"
      - name: Scan every repository of __OWNER__
        env:
          # A token that can read the org's repositories (classic PAT with 'repo', or fine-grained read-only)
          GITHUB_TOKEN: ${{ secrets.DEVGUARD_GH_TOKEN }}
          SLACK_WEBHOOK_URL: ${{ secrets.SLACK_WEBHOOK_URL }}
        run: devguard github monitor __OWNER__ --max-repos 100 --slack --json-out devguard-monitor.json
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: devguard-monitor-report
          path: devguard-monitor.json
"""

DEFAULT_IGNORE = """# DevGuard ignore file: one glob per line (paths relative to this file)
# Examples:
#   tests/fixtures/*
#   docs/
#   *.min.js
"""


# ----------------------------------------------------------------------------- helpers
def _resolve_llm(use_llm: bool, quiet: bool = False):
    """Return a real LLM client, or None / NullLLMClient when no model is configured."""
    if not use_llm:
        return None
    client = get_llm_client()
    if is_offline_client(client):
        if not quiet:
            err.print("[dim]No LLM configured - using rule-based analysis only. Enable AI with 'devguard auth llm'.[/dim]")
        return None
    return client


def _llm_or_null(quiet: bool = False):
    client = _resolve_llm(True, quiet=quiet)
    return client if client is not None else NullLLMClient()


def _git_root() -> Optional[str]:
    try:
        out = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=True)
        return out.stdout.strip() or None
    except (OSError, subprocess.CalledProcessError):
        return None


def _load_baseline(path: Optional[str], root: str = ".") -> set:
    p = pathlib.Path(path) if path else pathlib.Path(root) / BASELINE_FILE
    if not p.is_file():
        if path:
            err.print(f"[red]Baseline file not found: {path}[/red]")
            raise typer.Exit(2)
        return set()
    try:
        return set(json.loads(p.read_text(encoding="utf-8")).get("fingerprints", []))
    except Exception:
        err.print(f"[red]Could not read baseline {p}[/red]")
        raise typer.Exit(2)


def _read_text_file(path: str) -> str:
    """Read a text file in UTF-8, UTF-8-BOM or UTF-16 (what PowerShell 5.1 '>' / '2>' writes)."""
    data = pathlib.Path(path).read_bytes()
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="ignore")
    if len(data) > 3 and data[1:4:2] == b"\x00\x00" and data[0] != 0:
        return data.decode("utf-16-le", errors="ignore")
    return data.decode("utf-8-sig", errors="ignore")


_PS_NOISE = re.compile(r"^\s*(At line:\d+|\+ |\+$|\+ CategoryInfo|\+ FullyQualifiedErrorId)")


def _clean_powershell_stderr(text: str) -> str:
    """Remove the NativeCommandError wrapper PowerShell adds around redirected stderr."""
    if "NativeCommandError" not in text and "CategoryInfo" not in text:
        return text
    lines = []
    for line in text.splitlines():
        if _PS_NOISE.match(line):
            continue
        m = re.match(r"^\S+ : (Traceback \(most recent call last\):.*)$", line)
        lines.append(m.group(1) if m else line)
    return "\n".join(lines)


def _staged_diff() -> str:
    proc = subprocess.run(
        ["git", "diff", "--cached", "-U0", "--no-color", "--diff-filter=ACMR"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", check=True,
    )
    return proc.stdout


def _emit(findings: list, fmt: str, output: Optional[str], strict: bool, include_placeholders: bool) -> None:
    shown = findings if include_placeholders else [f for f in findings if f.is_real_secret]
    real = [f for f in findings if f.is_real_secret]

    if fmt in ("json", "sarif", "github"):
        text = {"json": to_json, "sarif": to_sarif, "github": to_github_annotations}[fmt](shown)
        if output:
            pathlib.Path(output).write_text(text + "\n", encoding="utf-8")
            typer.echo(f"[DevGuard] Wrote {len(shown)} finding(s) as {fmt.upper()} to {output}", err=True)
        else:
            typer.echo(text)
    else:
        if not findings:
            console.print("[bold green][OK] Clean! No secret leaks detected.[/bold green]")
        else:
            table = Table(title="DevGuard Secret Findings Summary", show_header=True, header_style="bold magenta")
            table.add_column("Rule", style="cyan")
            table.add_column("Location", style="yellow")
            table.add_column("Masked Secret", style="bold white")
            table.add_column("Entropy", justify="right")
            table.add_column("Status", justify="center")
            for f in shown:
                status = "[bold red]REAL SECRET[/bold red]" if f.is_real_secret else "[dim green]Placeholder[/dim green]"
                table.add_row(f.rule_name, f"{f.file_path}:{f.line_number}", f.masked_value, f"{f.entropy_score:.2f}", status)
            if shown:
                console.print(table)
            if real:
                console.print(f"\n[bold red][ALERT] {len(real)} real secret(s) found.[/bold red] "
                              "Rotate the credential, then remove it. Silence false positives with "
                              "'devguard:ignore' or .devguardignore.")
            else:
                console.print("\n[bold yellow][WARN] Candidates found, all classified as placeholders.[/bold yellow]")
    if real and strict:
        raise typer.Exit(1)


# ------------------------------------------------------------------------------- scan
@app.command(name="scan")
def scan_command(
    path: str = typer.Argument(".", help="File or directory to scan"),
    use_llm: bool = typer.Option(True, "--llm/--no-llm", help="LLM triage of findings (only if a key is configured)"),
    strict: bool = typer.Option(True, "--strict/--no-strict", help="Exit 1 when real secrets are found"),
    staged: bool = typer.Option(False, "--staged", help="Scan only the added lines of staged git changes"),
    fmt: str = typer.Option("text", "--format", "-f", help="text | json | sarif | github"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Write report to a file instead of stdout"),
    baseline: Optional[str] = typer.Option(None, "--baseline", help=f"Ignore findings listed in this baseline (default: {BASELINE_FILE} if present)"),
    include_placeholders: bool = typer.Option(False, "--include-placeholders", help="Also list findings classified as placeholders"),
):
    """Scan files, a directory or staged changes for hard-coded secrets."""
    if fmt not in ("text", "json", "sarif", "github"):
        err.print(f"[red]Unknown format '{fmt}'.[/red]")
        raise typer.Exit(2)
    quiet = fmt != "text"
    llm_client = _resolve_llm(use_llm, quiet=quiet)
    scanner = SecretScanner(llm_client=llm_client)

    try:
        if staged:
            if fmt == "text":
                console.print("[bold blue][DevGuard][/bold blue] Scanning [bold yellow]git staged changes[/bold yellow]...")
            diff = _staged_diff()
            if not diff.strip():
                if fmt == "text":
                    console.print("[bold green][OK] No staged changes to scan.[/bold green]")
                else:
                    _emit([], fmt, output, strict, include_placeholders)
                raise typer.Exit(0)
            git_root = _git_root() or "."
            findings = scanner.scan_diff(diff, ignore_patterns=load_ignore_patterns(git_root))
            baseline_root = git_root
        else:
            if not os.path.exists(path):
                err.print(f"[red]Path not found: {path}[/red]")
                raise typer.Exit(2)
            if fmt == "text":
                console.print(f"[bold blue][DevGuard][/bold blue] Scanning [bold yellow]{path}[/bold yellow]...")
            findings = scanner.scan_paths(path, use_baseline=False)
            baseline_root = path if os.path.isdir(path) else (os.path.dirname(path) or ".")
    except subprocess.CalledProcessError:
        err.print("[red]'git diff --cached' failed - is this a git repository?[/red]")
        raise typer.Exit(2)

    if llm_client is not None and findings:
        findings = asyncio.run(scanner.triage_all(findings))

    known = _load_baseline(baseline, baseline_root)
    if known:
        findings = [f for f in findings if f.fingerprint not in known]

    _emit(findings, fmt, output, strict, include_placeholders)


@app.command(name="baseline")
def baseline_command(
    path: str = typer.Argument(".", help="Directory to snapshot"),
    output: str = typer.Option(BASELINE_FILE, "--output", "-o"),
):
    """Record current findings as accepted so only NEW secrets fail future scans."""
    findings = [f for f in SecretScanner().scan_paths(path, use_baseline=False) if f.is_real_secret]
    pathlib.Path(output).write_text(
        json.dumps({"fingerprints": sorted({f.fingerprint for f in findings})}, indent=2) + "\n", encoding="utf-8"
    )
    console.print(f"[green]Baseline written to {output} ({len(findings)} finding(s) accepted).[/green]")
    console.print("[dim]Only SHA-256 fingerprints are stored, not the secrets. Rotate them anyway.[/dim]")


# ---------------------------------------------------------------------------- history
@app.command(name="history")
def history_command(
    path: str = typer.Argument(".", help="Path inside the git repository"),
    max_commits: Optional[int] = typer.Option(None, "--max-commits", help="Only the newest N commits"),
    all_refs: bool = typer.Option(True, "--all/--current-branch", help="Scan all branches and tags"),
    fmt: str = typer.Option("text", "--format", "-f", help="text | json"),
    write_replacements: Optional[str] = typer.Option(
        None, "--write-replacements", help="Write a git-filter-repo --replace-text file (contains RAW secrets)"),
    strict: bool = typer.Option(True, "--strict/--no-strict", help="Exit 1 when secrets are found"),
):
    """Find secrets anywhere in git history (even deleted ones) and print a remediation plan."""
    from devguard.engines.history import remediation_plan, scan_git_history, write_replacements as write_repl

    try:
        found = scan_git_history(path, max_commits=max_commits, all_refs=all_refs)
    except (RuntimeError, OSError) as e:
        err.print(f"[red]Could not read git history: {e}[/red]")
        raise typer.Exit(2)

    if fmt == "json":
        typer.echo(json.dumps({"findings": [h.to_dict() for h in found], "plan": remediation_plan(found)}, indent=2))
    elif not found:
        console.print("[bold green][OK] No secrets found in git history.[/bold green]")
    else:
        t = Table(title="Secrets in git history", header_style="bold magenta")
        for col in ("Rule", "File:line", "Masked", "Introduced", "Author", "Still in HEAD"):
            t.add_column(col)
        for h in found:
            t.add_row(h.finding.rule_name, f"{h.finding.file_path}:{h.finding.line_number}", h.finding.masked_value,
                      f"{h.commit[:8]} {h.date}", h.author, "[red]yes[/red]" if h.in_head else "[yellow]no - history only[/yellow]")
        console.print(t)
        console.print(Panel("\n".join(remediation_plan(found)), title="Remediation plan", border_style="red"))

    if write_replacements and found:
        n = write_repl(found, write_replacements)
        err.print(f"[yellow]Wrote {n} replacement rule(s) to {write_replacements}. It contains RAW secrets - "
                  "do not commit it, delete it after running git filter-repo.[/yellow]")
    if found and strict:
        raise typer.Exit(1)


# ------------------------------------------------------------------------------- deps
@app.command(name="deps")
def deps_command(
    path: str = typer.Argument(".", help="Project directory or a single lock file"),
    fmt: str = typer.Option("text", "--format", "-f", help="text | json | github"),
    fail_on: str = typer.Option("high", "--fail-on", help="any | low | medium | high | critical | none"),
):
    """Check dependencies against the OSV.dev vulnerability database (no API key needed)."""
    from devguard.engines.deps import meets_threshold, scan_dependencies, upgrade_targets

    if not os.path.exists(path):
        err.print(f"[red]Path not found: {path}[/red]")
        raise typer.Exit(2)
    try:
        packages, vulns = scan_dependencies(path)
    except Exception as e:
        err.print(f"[red]OSV.dev lookup failed: {type(e).__name__}. Check your internet connection.[/red]")
        raise typer.Exit(2)

    if fmt == "json":
        typer.echo(json.dumps({"packages": len(packages), "vulnerabilities": [v.to_dict() for v in vulns]}, indent=2))
    elif fmt == "github":
        for v in vulns:
            level = "error" if v.severity in ("CRITICAL", "HIGH") else "warning"
            fix = f" - upgrade to {v.fixed[0]}" if v.fixed else ""
            typer.echo(f"::{level} file={v.package.source},title=DevGuard {v.id}::{v.package.name} {v.package.version} "
                       f"({v.severity}) {v.summary}{fix}")
    else:
        if not packages:
            console.print("[yellow]No pinned dependencies found (supported: requirements*.txt with ==, poetry.lock, "
                          "Pipfile.lock, package-lock.json, yarn.lock, go.mod, Cargo.lock, Gemfile.lock, composer.lock).[/yellow]")
            return
        console.print(f"Checked [bold]{len(packages)}[/bold] packages against OSV.dev "
                      "[dim](only names and versions were sent)[/dim]")
        if not vulns:
            console.print("[bold green][OK] No known vulnerabilities.[/bold green]")
        else:
            colors = {"CRITICAL": "bold red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "cyan"}
            t = Table(title="Vulnerable dependencies", header_style="bold magenta")
            for col in ("Package", "Severity", "Advisory", "Summary"):
                t.add_column(col, overflow="ellipsis", no_wrap=col != "Summary")
            for v in vulns:
                c = colors.get(v.severity, "white")
                t.add_row(f"{v.package.name} {v.package.version}", f"[{c}]{v.severity}[/{c}]", v.id, v.summary[:90])
            console.print(t)
            console.print(f"[bold]{len(vulns)}[/bold] advisories in {len({v.package for v in vulns})} package(s). Upgrades that fix them:")
            for pkg, ver in upgrade_targets(vulns).items():
                console.print(f"  {pkg.name} {pkg.version} -> [bold green]{ver}[/bold green]  [dim]({pkg.source})[/dim]")
    if meets_threshold(vulns, fail_on):
        raise typer.Exit(1)


# ---------------------------------------------------------------------------- explain
@app.command(name="explain")
def explain_command(
    target: str = typer.Argument(..., help="Path to a traceback file OR the raw traceback text"),
):
    """Explain a Python traceback (parsed frames + source context + optional LLM)."""
    console.print("[bold blue][DevGuard] Error Explainer[/bold blue]")
    text = target
    if os.path.isfile(target):
        text = _read_text_file(target)
    text = _clean_powershell_stderr(text)
    explainer = ErrorExplainer(llm_client=_llm_or_null())
    try:
        res = asyncio.run(explainer.explain_error(traceback_text=text))
    except Exception as e:
        err.print(f"[red]Failed to explain exception: {e}[/red]")
        raise typer.Exit(2)
    if explainer.last_error:
        err.print(f"[yellow]AI call failed ({explainer.last_error}) - showing the rule-based diagnosis.[/yellow]")
    body = (
        f"[bold red]Exception:[/bold red] {res.exception_type}\n"
        f"[bold yellow]Summary:[/bold yellow] {res.summary}\n\n"
        f"[bold cyan]Root Cause:[/bold cyan]\n{res.root_cause}\n\n"
        f"[bold green]Suggested Fix:[/bold green]\n{res.suggested_fix}"
    )
    if res.fixed_code_snippet:
        body += f"\n\n[bold white]Fixed Code Snippet:[/bold white]\n{res.fixed_code_snippet}"
    console.print(Panel(body, title="[bold]DevGuard Error Diagnosis[/bold]", border_style="purple"))


# ------------------------------------------------------------------------- ci-analyze
def _analyze_ci_log(raw_log: str):
    from devguard.engines.ci import CIFailureAnalyzer, classify_ci_failure_rules, clean_ci_log

    analyzer = CIFailureAnalyzer(llm_client=_llm_or_null())
    cleaned = clean_ci_log(raw_log)
    category = classify_ci_failure_rules(cleaned)
    result = asyncio.run(analyzer.analyze_log(raw_log=raw_log))
    return analyzer, cleaned, category, result


@app.command(name="ci-analyze")
def ci_analyze(logfile: str = typer.Argument(..., help="CI log file, or '-' for stdin")):
    """Analyze a CI failure log (secrets are redacted before any LLM call)."""
    raw_log = sys.stdin.read() if logfile == "-" else _read_text_file(logfile)
    analyzer, cleaned, category, result = _analyze_ci_log(raw_log)
    console.print(
        f"[bold]Log size:[/bold] {len(raw_log)} -> {len(cleaned)} chars "
        f"({round(100 * (1 - len(cleaned) / max(len(raw_log), 1)))}% reduced)"
    )
    console.print(f"[bold]Rule category:[/bold] [yellow]{category}[/yellow]")
    if analyzer.last_redaction_count:
        console.print(f"[bold]Secrets redacted before analysis:[/bold] {analyzer.last_redaction_count}")
    console.print(Panel(
        f"[bold]Category:[/bold] {result.failure_category}\n[bold]Root Cause:[/bold] {result.root_cause}\n[bold]Fix:[/bold] {result.suggested_fix}",
        title="CI Analysis", border_style="yellow",
    ))


# ------------------------------------------------------------------------------ ask
@app.command()
def ask(question: str = typer.Argument(..., help="Question about your codebase")):
    """Ask a question about the current codebase (keyword retrieval + optional LLM)."""
    from devguard.engines.rag.engine import DevGuardRAG

    rag = DevGuardRAG(workspace_root=".", llm_client=_resolve_llm(True))
    with console.status("Indexing and retrieving..."):
        result = asyncio.run(rag.query_codebase(question))
    console.print(Panel(result.answer, title="Answer", border_style="cyan"))
    t = Table("File", "Score", title="Retrieved Sources", show_header=True)
    for s in result.sources:
        t.add_row(s.relative_path, f"{s.score:.1f}")
    console.print(t)


# --------------------------------------------------------------------- status/doctor
@app.command()
def status():
    """Show the active configuration."""
    s = get_settings()
    has_key = bool(s.LLM_API_KEY.strip())
    console.print(Panel(
        f"[bold]Version:[/bold] {__version__}\n"
        f"[bold]Provider:[/bold] {s.LLM_PROVIDER}\n"
        f"[bold]Model:[/bold] {s.LLM_MODEL}\n"
        f"[bold]RAG Backend:[/bold] keyword\n"
        f"[bold]LLM API Key:[/bold] {'configured (' + userconfig.mask(s.LLM_API_KEY) + ')' if has_key else 'missing - rule-based mode'}\n"
        f"[bold]GitHub Token:[/bold] {'configured (' + userconfig.mask(s.GITHUB_TOKEN) + ')' if s.GITHUB_TOKEN else 'missing'}\n"
        f"[bold]Config file:[/bold] {userconfig.config_path()}",
        title="DevGuard Status",
    ))


@app.command()
def doctor():
    """Check that DevGuard is set up correctly in this project."""
    s = get_settings()
    checks = []
    checks.append(("Python >= 3.11", sys.version_info >= (3, 11), sys.version.split()[0]))
    in_git = subprocess.run(["git", "rev-parse", "--git-dir"], capture_output=True).returncode == 0
    checks.append(("Inside a git repository", in_git, ""))
    hook = pathlib.Path(".git/hooks/pre-commit")
    checks.append(("Pre-commit hook installed", hook.is_file() and "DevGuard" in hook.read_text(errors="ignore"), "run 'devguard init'"))
    checks.append(("LLM key configured", bool(s.LLM_API_KEY.strip()), "optional: 'devguard auth llm'"))
    checks.append(("GitHub token configured", bool(s.GITHUB_TOKEN.strip()), "optional: 'devguard auth github'"))
    checks.append((".devguardignore present", pathlib.Path(".devguardignore").is_file(), "optional"))
    t = Table("Check", "Result", "Note")
    for name, ok, note in checks:
        t.add_row(name, "[green]ok[/green]" if ok else "[yellow]no[/yellow]", "" if ok and name != "Python >= 3.11" else note)
    console.print(t)


# ----------------------------------------------------------------------------- init
@app.command()
def init(
    hook: bool = typer.Option(True, "--hook/--no-hook", help="Install a git pre-commit hook"),
    action: bool = typer.Option(False, "--action", help="Write .github/workflows/devguard.yml"),
    uninstall_hook: bool = typer.Option(False, "--uninstall-hook", help="Remove DevGuard's pre-commit hook"),
    force: bool = typer.Option(False, "--force", help="Overwrite an existing hook/workflow"),
    monitor: Optional[str] = typer.Option(None, "--monitor", help="Write a daily org-monitoring workflow for this GitHub org/user"),
    source: str = typer.Option(DEFAULT_INSTALL_SOURCE, "--source", help="pip install spec the GitHub Action uses (e.g. devguard==0.3.0 once on PyPI)"),
):
    """Set DevGuard up in the current project (pre-commit hook, ignore file, optional GitHub Action)."""
    git_dir = pathlib.Path(".git")
    hook_path = git_dir / "hooks" / "pre-commit"

    if uninstall_hook:
        if hook_path.is_file() and "DevGuard" in hook_path.read_text(errors="ignore"):
            hook_path.unlink()
            console.print("[green]Removed DevGuard pre-commit hook.[/green]")
        else:
            console.print("[yellow]No DevGuard hook found.[/yellow]")
        return

    ignore = pathlib.Path(".devguardignore")
    if not ignore.exists():
        ignore.write_text(DEFAULT_IGNORE, encoding="utf-8")
        console.print("[green]Created .devguardignore[/green]")

    if hook:
        if not git_dir.is_dir():
            console.print("[yellow]Not a git repository - skipped hook installation.[/yellow]")
        elif hook_path.exists() and "DevGuard" not in hook_path.read_text(errors="ignore") and not force:
            console.print("[yellow]A different pre-commit hook already exists. Re-run with --force to replace it, "
                          "or add 'devguard scan --staged --no-llm' to it manually.[/yellow]")
        else:
            hook_path.parent.mkdir(parents=True, exist_ok=True)
            hook_path.write_text(_hook_script(), encoding="utf-8", newline="\n")
            try:
                hook_path.chmod(hook_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            except OSError:  # pragma: no cover
                pass
            console.print("[green]Installed .git/hooks/pre-commit - commits with real secrets are now blocked.[/green]")

    if action:
        wf = pathlib.Path(".github/workflows/devguard.yml")
        if wf.exists() and not force:
            console.print("[yellow].github/workflows/devguard.yml exists (use --force to overwrite).[/yellow]")
        else:
            wf.parent.mkdir(parents=True, exist_ok=True)
            wf.write_text(ACTION_WORKFLOW.replace("__SOURCE__", source), encoding="utf-8")
            console.print("[green]Wrote .github/workflows/devguard.yml[/green]")

    if monitor:
        wf = pathlib.Path(".github/workflows/devguard-monitor.yml")
        if wf.exists() and not force:
            console.print("[yellow].github/workflows/devguard-monitor.yml exists (use --force to overwrite).[/yellow]")
        else:
            wf.parent.mkdir(parents=True, exist_ok=True)
            wf.write_text(MONITOR_WORKFLOW.replace("__SOURCE__", source).replace("__OWNER__", monitor), encoding="utf-8")
            console.print("[green]Wrote .github/workflows/devguard-monitor.yml[/green] - add repository secrets "
                          "DEVGUARD_GH_TOKEN and SLACK_WEBHOOK_URL.")

    console.print("\nNext: [bold]devguard scan .[/bold]   |   enable AI: [bold]devguard auth llm[/bold]   |   GitHub: [bold]devguard auth github[/bold]")


# ----------------------------------------------------------------------------- auth
def _read_secret(prompt: str, value: Optional[str], from_stdin: bool) -> str:
    if from_stdin:
        return sys.stdin.readline().strip()
    if value:
        err.print("[yellow]Passing a key on the command line stores it in your shell history; prefer the prompt.[/yellow]")
        return value.strip()
    return typer.prompt(prompt, hide_input=True).strip()


@auth_app.command("github")
def auth_github(
    token: Optional[str] = typer.Option(None, "--token", help="Token (prefer the hidden prompt)"),
    stdin: bool = typer.Option(False, "--stdin", help="Read the token from standard input"),
    no_verify: bool = typer.Option(False, "--no-verify", help="Save without calling GitHub"),
):
    """Save a GitHub personal access token (needs 'repo' or fine-grained read + PR/issue write access)."""
    tok = _read_secret("GitHub token", token, stdin)
    if not tok:
        err.print("[red]Empty token.[/red]")
        raise typer.Exit(2)
    if not no_verify:
        try:
            with GitHubClient(tok) as gh:
                login, scopes = gh.whoami()
            console.print(f"[green]Authenticated as {login}[/green]" + (f" (scopes: {scopes})" if scopes else ""))
        except GitHubError as e:
            err.print(f"[red]{e}[/red] Token not saved.")
            raise typer.Exit(1)
    path = userconfig.set_value("github_token", tok)
    get_settings.cache_clear()
    console.print(f"[green]Saved to {path}[/green]")


@auth_app.command("llm")
def auth_llm(
    provider: str = typer.Option("gemini", "--provider", "-p", prompt="Provider (gemini/openai/ollama)", help="gemini | openai | ollama"),
    model: Optional[str] = typer.Option(None, "--model", "-m", help="Model name (provider default if omitted)"),
    key: Optional[str] = typer.Option(None, "--key", help="API key (prefer the hidden prompt)"),
    stdin: bool = typer.Option(False, "--stdin", help="Read the key from standard input"),
    no_verify: bool = typer.Option(False, "--no-verify", help="Save without a test call"),
):
    """Save the LLM provider and API key used for AI triage and explanations."""
    provider = provider.lower().strip()
    if provider not in ("gemini", "openai", "ollama"):
        err.print("[red]Provider must be gemini, openai or ollama.[/red]")
        raise typer.Exit(2)
    api_key = "" if provider == "ollama" else _read_secret(f"{provider} API key", key, stdin)
    defaults = {"gemini": "gemini-3.5-flash-lite", "openai": "gpt-4o-mini", "ollama": "llama3"}
    model = model or defaults[provider]

    if not no_verify:
        from devguard.llm.provider import GeminiLLMClient, OllamaLLMClient, OpenAILLMClient
        from devguard.llm.schemas import SecretTriageResult

        client = {"gemini": lambda: GeminiLLMClient(api_key, model), "openai": lambda: OpenAILLMClient(api_key, model),
                  "ollama": lambda: OllamaLLMClient(model)}[provider]()
        try:
            asyncio.run(client.generate_structured(
                "Classify the candidate secret.", "Rule: demo\nMasked: abcd****wxyz\nContext: token = 'abcd****wxyz'",
                SecretTriageResult))
            console.print("[green]Test call succeeded.[/green]")
        except LLMUnavailableError as e:
            err.print(f"[red]Test call failed: {e}[/red]")
            if not typer.confirm("Save the settings anyway?", default=False):
                raise typer.Exit(1)

    userconfig.set_value("llm_provider", provider)
    userconfig.set_value("llm_model", model)
    if api_key:
        userconfig.set_value("llm_api_key", api_key)
    get_settings.cache_clear()
    console.print(f"[green]Saved: provider={provider}, model={model} -> {userconfig.config_path()}[/green]")


@auth_app.command("slack")
def auth_slack(
    webhook: Optional[str] = typer.Option(None, "--webhook", help="Slack incoming-webhook URL (prompted if omitted)"),
    test: bool = typer.Option(True, "--test/--no-test", help="Send a test message"),
):
    """Store a Slack incoming-webhook URL for monitoring alerts."""
    from devguard.engines.monitor import send_slack

    url = (webhook or typer.prompt("Slack webhook URL", hide_input=True)).strip()
    if test:
        try:
            send_slack(url, ":white_check_mark: DevGuard is connected to this channel.")
        except Exception as e:
            err.print(f"[red]{e}[/red]")
            raise typer.Exit(1)
    path = userconfig.set_value("slack_webhook", url)
    get_settings.cache_clear()
    console.print(f"[green]Slack webhook saved ({userconfig.mask(url)}) -> {path}[/green]")


@auth_app.command("status")
def auth_status():
    """Show which credentials are configured (values are masked)."""
    cfg = userconfig.load_user_config()
    s = get_settings()
    t = Table("Credential", "Value", "Source")
    t.add_row("LLM provider", s.LLM_PROVIDER, "")
    t.add_row("LLM model", s.LLM_MODEL, "")
    t.add_row("LLM API key", userconfig.mask(s.LLM_API_KEY), "user config" if "llm_api_key" in cfg else "env/.env")
    t.add_row("GitHub token", userconfig.mask(s.GITHUB_TOKEN), "user config" if "github_token" in cfg else "env/.env")
    t.add_row("Slack webhook", userconfig.mask(s.SLACK_WEBHOOK_URL), "user config" if "slack_webhook" in cfg else "env/.env")
    console.print(t)


@auth_app.command("logout")
def auth_logout(
    which: str = typer.Argument("all", help="github | llm | slack | all"),
):
    """Remove stored credentials."""
    keys = {"github": ["github_token"], "llm": ["llm_api_key", "llm_provider", "llm_model"], "slack": ["slack_webhook"],
            "all": ["github_token", "llm_api_key", "llm_provider", "llm_model", "slack_webhook"]}.get(which)
    if keys is None:
        err.print("[red]Use github, llm, slack or all.[/red]")
        raise typer.Exit(2)
    for k in keys:
        userconfig.unset_value(k)
    get_settings.cache_clear()
    console.print(f"[green]Removed stored {which} credentials.[/green]")


# --------------------------------------------------------------------------- github
def _gh_client() -> GitHubClient:
    try:
        return GitHubClient(get_settings().GITHUB_TOKEN)
    except GitHubError as e:
        err.print(f"[red]{e}[/red]")
        raise typer.Exit(2)


def _repo_or_detect(repo: Optional[str]):
    try:
        if repo:
            return parse_repo(repo)
    except GitHubError as e:
        err.print(f"[red]{e}[/red]")
        raise typer.Exit(2)
    detected = detect_repo_from_git()
    if not detected:
        err.print("[red]Could not detect the repository. Pass owner/repo explicitly.[/red]")
        raise typer.Exit(2)
    return detected


@github_app.command("check")
def github_check():
    """Verify the stored GitHub token."""
    try:
        with _gh_client() as gh:
            login, scopes = gh.whoami()
    except GitHubError as e:
        err.print(f"[red]{e}[/red]")
        raise typer.Exit(1)
    console.print(f"[green]Token valid - authenticated as {login}[/green]" + (f" (scopes: {scopes})" if scopes else ""))


@github_app.command("scan-pr")
def github_scan_pr(
    repo: str = typer.Argument(..., help="owner/repo or URL"),
    number: int = typer.Argument(..., help="Pull request number"),
    comment: bool = typer.Option(False, "--comment", help="Post/update a comment on the PR with the results"),
    use_llm: bool = typer.Option(True, "--llm/--no-llm"),
    strict: bool = typer.Option(True, "--strict/--no-strict"),
):
    """Scan only the lines a pull request adds, and optionally comment on it."""
    ref = _repo_or_detect(repo)
    llm_client = _resolve_llm(use_llm)
    scanner = SecretScanner(llm_client=llm_client)
    try:
        with _gh_client() as gh:
            diff = gh.get_pr_diff(ref, number)
            findings = scanner.scan_diff(diff)
            if llm_client is not None and findings:
                findings = asyncio.run(scanner.triage_all(findings))
            if comment:
                action = gh.upsert_comment(ref, number, format_scan_comment(findings), COMMENT_MARKER_SCAN)
                console.print(f"[green]PR comment {action}.[/green]")
    except GitHubError as e:
        err.print(f"[red]{e}[/red]")
        raise typer.Exit(2)
    console.print(f"[bold]{ref}#{number}[/bold]: scanned added lines.")
    _emit(findings, "text", None, strict, False)


@github_app.command("scan-repo")
def github_scan_repo(
    repo: str = typer.Argument(..., help="owner/repo or URL"),
    ref: Optional[str] = typer.Option(None, "--ref", help="Branch, tag or SHA (default: default branch)"),
    fmt: str = typer.Option("text", "--format", "-f", help="text | json | sarif"),
    strict: bool = typer.Option(True, "--strict/--no-strict"),
):
    """Download a repository snapshot from GitHub and scan it."""
    rref = _repo_or_detect(repo)
    try:
        with _gh_client() as gh, make_tempdir() as tmp:
            root = gh.download_repo(rref, tmp, ref)
            findings = SecretScanner().scan_paths(str(root))
    except GitHubError as e:
        err.print(f"[red]{e}[/red]")
        raise typer.Exit(2)
    _emit(findings, fmt if fmt in ("text", "json", "sarif") else "text", None, strict, False)


@github_app.command("ci")
def github_ci(
    repo: Optional[str] = typer.Argument(None, help="owner/repo (default: detected from 'origin')"),
    run_id: Optional[int] = typer.Option(None, "--run-id", help="Workflow run id (default: latest failed run)"),
    branch: Optional[str] = typer.Option(None, "--branch"),
    comment_pr: Optional[int] = typer.Option(None, "--comment-pr", help="Post the analysis as a comment on this PR"),
):
    """Fetch a failed GitHub Actions run, analyze its log and (optionally) comment on a PR."""
    ref = _repo_or_detect(repo)
    try:
        with _gh_client() as gh:
            if run_id is None:
                run = gh.latest_failed_run(ref, branch)
                if not run:
                    console.print("[green]No failed workflow runs found.[/green]")
                    return
                run_id = run["id"]
                console.print(f"Latest failed run: [bold]{run.get('name')}[/bold] #{run_id} on {run.get('head_branch')}")
            else:
                run = gh.get_run(ref, run_id)
            raw_log = gh.run_logs(ref, run_id)
            analyzer, cleaned, category, result = _analyze_ci_log(raw_log)
            console.print(Panel(
                f"[bold]Category:[/bold] {result.failure_category}\n[bold]Root Cause:[/bold] {result.root_cause}\n[bold]Fix:[/bold] {result.suggested_fix}",
                title="CI Analysis", border_style="yellow"))
            if analyzer.last_redaction_count:
                console.print(f"[dim]{analyzer.last_redaction_count} secret(s) redacted before analysis.[/dim]")
            if comment_pr:
                body = format_ci_comment(result, run.get("html_url", ""), analyzer.last_redaction_count)
                action = gh.upsert_comment(ref, comment_pr, body, COMMENT_MARKER_CI)
                console.print(f"[green]PR comment {action}.[/green]")
    except GitHubError as e:
        err.print(f"[red]{e}[/red]")
        raise typer.Exit(2)


@github_app.command("monitor")
def github_monitor(
    owner: str = typer.Argument(..., help="GitHub organisation or user"),
    max_repos: int = typer.Option(30, "--max-repos"),
    include_forks: bool = typer.Option(False, "--include-forks"),
    deps: bool = typer.Option(True, "--deps/--no-deps", help="Also check dependencies via OSV.dev"),
    slack: bool = typer.Option(False, "--slack", help="Send a summary to the configured Slack webhook"),
    json_out: Optional[str] = typer.Option(None, "--json-out", help="Also write the report to this file"),
    strict: bool = typer.Option(False, "--strict", help="Exit 1 when any repository has findings"),
):
    """Scan every repository of an org/user for secrets and vulnerable dependencies."""
    from devguard.engines.monitor import format_slack_message, monitor_owner, save_report, send_slack

    try:
        with _gh_client() as gh:
            report = monitor_owner(gh, owner, max_repos=max_repos, include_forks=include_forks, check_deps=deps,
                                   progress=lambda name: console.print(f"[dim]scanning {name}...[/dim]"))
    except GitHubError as e:
        err.print(f"[red]{e}[/red]")
        raise typer.Exit(2)

    saved = save_report(report)
    if json_out:
        pathlib.Path(json_out).write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    t = Table(title=f"DevGuard monitor - {owner}", header_style="bold magenta")
    for col in ("Repository", "Risk", "Secrets", "Vulns", "Note"):
        t.add_column(col)
    colors = {"critical": "bold red", "high": "red", "medium": "yellow", "clean": "green"}
    for r in sorted(report.repos, key=lambda r: -r.risk):
        c = colors[r.level]
        t.add_row(r.name, f"[{c}]{r.risk} {r.level}[/{c}]", str(len(r.secrets)), str(len(r.vulns)), r.error[:50])
    console.print(t)
    tot = report.totals
    console.print(f"{tot['repos_at_risk']} of {tot['repos']} repositories need attention. Report: {saved}")

    if slack:
        url = get_settings().SLACK_WEBHOOK_URL
        if not url:
            err.print("[yellow]No Slack webhook configured - run 'devguard auth slack' or set SLACK_WEBHOOK_URL.[/yellow]")
        else:
            try:
                send_slack(url, format_slack_message(report))
                console.print("[green]Slack alert sent.[/green]")
            except Exception as e:
                err.print(f"[red]Slack alert failed: {e}[/red]")
    if strict and tot["repos_at_risk"]:
        raise typer.Exit(1)


# ------------------------------------------------------------------- serve / eval
@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", "--host"),
    port: int = typer.Option(8000, "--port"),
    reload: bool = typer.Option(False, "--reload"),
):
    """Run the web dashboard and webhook server."""
    import uvicorn

    uvicorn.run("devguard.main:app", host=host, port=port, reload=reload)


@app.command()
def version():
    """Print the DevGuard version."""
    typer.echo(__version__)


@app.command(name="eval")
def run_eval():
    """Print benchmark results from the CSV files in ./eval (repository checkout only)."""
    for name, label in [("eval/results_secrets.csv", "Secrets"), ("eval/results_ci.csv", "CI"), ("eval/results_errors.csv", "Errors")]:
        p = pathlib.Path(name)
        if not p.exists():
            console.print(f"[red]Missing: {name}[/red]")
            continue
        with open(p, "r", encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
        if not rows:
            continue
        t = Table(*rows[0].keys(), title=label)
        for row in rows:
            t.add_row(*row.values())
        console.print(t)


if __name__ == "__main__":
    app()
