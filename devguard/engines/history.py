"""Git history scanning and secret-leak remediation guidance.

A secret deleted in the latest commit is still readable in every clone of the repository, because
git keeps the old commits. This module walks the history, finds the commit that first introduced each
secret, tells whether it is still present in HEAD, and builds a remediation plan:
rotate -> remove from HEAD -> purge history -> force-push and tell collaborators.
"""
from __future__ import annotations

import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from devguard.engines.secrets.scanner import (
    RawFinding,
    SecretScanner,
    load_baseline,
    load_ignore_patterns,
)

COMMIT_MARK = "\x1edevguard-commit\x1f"

# Where to revoke / rotate each kind of credential.
ROTATION_GUIDE: Dict[str, str] = {
    "AWS Access Key ID": "AWS console -> IAM -> Users -> Security credentials -> deactivate and delete the key, create a new one. Check CloudTrail for use.",
    "AWS Secret Access Key": "AWS console -> IAM -> Users -> Security credentials -> delete the access key pair and create a new one. Check CloudTrail for use.",
    "GitHub Token": "https://github.com/settings/tokens -> delete the token and create a new one with the smallest scopes needed.",
    "Slack Webhook URL": "Slack app settings -> Incoming Webhooks -> remove the webhook URL and create a new one.",
    "Slack Token": "https://api.slack.com/apps -> your app -> OAuth & Permissions -> revoke and reinstall to get a new token.",
    "JSON Web Token (JWT)": "Rotate the signing key that issued the token and shorten token lifetimes; the JWT itself expires.",
    "Private Key Header": "Treat the key pair as compromised: generate a new key pair, replace it everywhere, revoke the old certificate / deploy key.",
    "Anthropic API Key": "https://console.anthropic.com/settings/keys -> delete the key and create a new one.",
    "OpenAI API Key": "https://platform.openai.com/api-keys -> revoke the key and create a new one.",
    "Google API Key": "Google Cloud console -> APIs & Services -> Credentials -> regenerate or delete the key, add API restrictions.",
    "Stripe Live Key": "Stripe dashboard -> Developers -> API keys -> roll the key. Review recent charges and events.",
    "SendGrid API Key": "SendGrid -> Settings -> API Keys -> delete the key and create a new one.",
    "npm Access Token": "https://www.npmjs.com/settings/~/tokens -> revoke the token. Check recently published package versions.",
    "Database URL with Password": "Change the database user's password (ALTER USER ... PASSWORD ...), update the app's secret store, and restrict network access.",
}
DEFAULT_ROTATION = "Revoke or change this credential at the service that issued it, then store the new one in an environment variable or secret manager."


def rotation_advice(rule_name: str) -> str:
    return ROTATION_GUIDE.get(rule_name, DEFAULT_ROTATION)


@dataclass
class HistoryFinding:
    finding: RawFinding
    commit: str
    author: str
    date: str
    subject: str
    in_head: bool = False
    occurrences: int = 1
    rotation: str = field(default="")

    def to_dict(self) -> dict:
        d = self.finding.to_dict()
        d.update({
            "commit": self.commit, "author": self.author, "date": self.date, "subject": self.subject,
            "still_in_head": self.in_head, "occurrences": self.occurrences, "rotation": self.rotation,
        })
        return d


def _git(repo: str, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", repo, *args], capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"git {' '.join(args)} failed")
    return proc.stdout


def scan_git_history(
    repo: str = ".",
    max_commits: Optional[int] = None,
    all_refs: bool = True,
    scanner: Optional[SecretScanner] = None,
) -> List[HistoryFinding]:
    """Scan every commit's added lines. Each secret is reported once, at the commit that introduced it."""
    scanner = scanner or SecretScanner()
    root = _git(repo, "rev-parse", "--show-toplevel").strip()
    args = ["log", "-p", "-U0", "--no-color", "--no-ext-diff", "--reverse", "--diff-filter=ACMR",
            f"--format={COMMIT_MARK}%H%x1f%an%x1f%aI%x1f%s"]
    if all_refs:
        args.append("--all")
    if max_commits:
        args.insert(1, f"--max-count={int(max_commits)}")
    log = _git(root, *args)

    patterns = load_ignore_patterns(root)
    accepted = load_baseline(root)
    by_fp: Dict[str, HistoryFinding] = {}
    for chunk in log.split(COMMIT_MARK)[1:]:
        header, _, diff = chunk.partition("\n")
        sha, author, date, subject = (header.split("\x1f") + ["", "", "", ""])[:4]
        for f in scanner.scan_diff(diff, ignore_patterns=patterns):
            if not f.is_real_secret or f.fingerprint in accepted:
                continue
            if f.fingerprint in by_fp:
                by_fp[f.fingerprint].occurrences += 1
                continue
            by_fp[f.fingerprint] = HistoryFinding(
                finding=f, commit=sha, author=author, date=date[:10], subject=subject[:80],
                rotation=rotation_advice(f.rule_name),
            )

    if by_fp:
        head = {f.fingerprint for f in scanner.scan_paths(root, use_baseline=False)}
        for hf in by_fp.values():
            hf.in_head = hf.finding.fingerprint in head
    return sorted(by_fp.values(), key=lambda h: h.date)


def remediation_plan(findings: List[HistoryFinding], replacements_file: str = "devguard-replacements.txt") -> List[str]:
    """Ordered, copy-pasteable steps to clean up leaked secrets."""
    if not findings:
        return []
    steps = ["1. ROTATE FIRST. Assume every listed secret is compromised; deleting it from git does not un-leak it."]
    for rule in sorted({h.finding.rule_name for h in findings}):
        steps.append(f"   - {rule}: {rotation_advice(rule)}")
    in_head = sorted({h.finding.file_path for h in findings if h.in_head})
    if in_head:
        steps.append("2. Remove the secrets from the current code and load them from environment variables instead:")
        steps.extend(f"   - {p}" for p in in_head)
    else:
        steps.append("2. The secrets are no longer in the latest code (only in history).")
    steps += [
        "3. Purge them from history (rewrites commits - coordinate with your team first):",
        "   pip install git-filter-repo",
        f"   devguard history --write-replacements {replacements_file}",
        f"   git filter-repo --replace-text {replacements_file} --force",
        f"   Delete {replacements_file} afterwards - it contains the raw secrets.",
        "4. Force-push every branch and tag (git push --force --all; git push --force --tags), ask collaborators to",
        "   re-clone, and ask GitHub Support to purge cached views if the repository is public.",
    ]
    return steps


def write_replacements(findings: List[HistoryFinding], path: str) -> int:
    """Write a git-filter-repo --replace-text file. Contains RAW secrets: local use only, delete after."""
    lines = sorted({f"{h.finding.raw_value}==>***REMOVED-BY-DEVGUARD***" for h in findings})
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return len(lines)
