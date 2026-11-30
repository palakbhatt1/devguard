from __future__ import annotations

import asyncio
import fnmatch
import hashlib
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List, Optional, Sequence

from devguard.engines.secrets.allowlist import is_known_placeholder, is_path_ignored
from devguard.engines.secrets.entropy import shannon_entropy
from devguard.engines.secrets.masking import mask_secret
from devguard.engines.secrets.rules import SECRET_RULES
from devguard.llm.base import BaseLLMClient
from devguard.llm.prompts import SECRET_TRIAGE_SYSTEM_PROMPT, SECRET_TRIAGE_USER_PROMPT
from devguard.llm.schemas import SecretTriageResult

IGNORE_MARKER = "devguard:ignore"
IGNORE_FILE = ".devguardignore"
MAX_FILE_BYTES = 1_000_000
BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz", ".tar", ".whl",
    ".exe", ".dll", ".so", ".pyc", ".woff", ".woff2", ".ttf", ".mp3", ".mp4", ".db",
}


@dataclass
class RawFinding:
    file_path: str
    line_number: int
    rule_name: str
    raw_value: str
    masked_value: str
    entropy_score: float
    context_snippet: str
    is_real_secret: bool = True
    reasoning: Optional[str] = None

    @property
    def fingerprint(self) -> str:
        """Stable identifier used by baselines (hash of rule, file and secret value)."""
        digest = hashlib.sha256(f"{self.rule_name}|{self.file_path.replace(chr(92), '/')}|{self.raw_value}".encode()).hexdigest()
        return digest[:16]

    def to_dict(self) -> dict:
        """Serialisable view. The raw secret value is never included."""
        return {
            "rule": self.rule_name,
            "file": self.file_path,
            "line": self.line_number,
            "masked_value": self.masked_value,
            "entropy": round(self.entropy_score, 2),
            "is_real_secret": self.is_real_secret,
            "reasoning": self.reasoning,
            "fingerprint": self.fingerprint,
        }


def load_ignore_patterns(root: str) -> List[str]:
    """Read glob patterns from ``<root>/.devguardignore`` (gitignore-like, no negation)."""
    path = Path(root) / IGNORE_FILE
    if not path.is_file():
        return []
    patterns = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            patterns.append(line)
    return patterns


def matches_ignore(rel_path: str, patterns: Sequence[str]) -> bool:
    rel = rel_path.replace("\\", "/")
    for pat in patterns:
        pat = pat.replace("\\", "/").rstrip("/")
        if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(rel, pat + "/*") or fnmatch.fnmatch(os.path.basename(rel), pat):
            return True
        if rel.startswith(pat + "/"):
            return True
    return False


_STRUCTURED_RULES = {r.name for r in SECRET_RULES if r.structured}


def _is_structured(rule_name: str) -> bool:
    return rule_name in _STRUCTURED_RULES


class SecretScanner:
    """Secret scanner: regex rules, Shannon entropy, masking, ignore handling and optional LLM triage."""

    def __init__(self, llm_client: Optional[BaseLLMClient] = None, concurrency: int = 4):
        self.llm_client = llm_client
        self.concurrency = max(1, concurrency)

    # ------------------------------------------------------------------ scanning
    def scan_text(self, text: str, file_path: str = "inline_code", honor_ignores: bool = True) -> List[RawFinding]:
        """Scan a text string line by line. Lines containing ``devguard:ignore`` are skipped."""
        findings: List[RawFinding] = []
        lines = text.splitlines()

        for idx, line in enumerate(lines, start=1):
            if honor_ignores and IGNORE_MARKER in line:
                continue
            seen_spans: List[tuple] = []
            for rule in SECRET_RULES:
                for match in rule.pattern.finditer(line):
                    grp = 1 if match.groups() else 0
                    span = match.span(grp)
                    # Earlier (more specific) rules win over later overlapping ones
                    if any(span[0] < e and s < span[1] for s, e in seen_spans):
                        continue
                    raw_val = match.group(grp)

                    entropy = shannon_entropy(raw_val)
                    if rule.min_entropy > 0 and entropy < rule.min_entropy:
                        continue

                    seen_spans.append(span)
                    masked = mask_secret(raw_val)
                    is_placeholder = is_known_placeholder(raw_val)

                    start_ctx = max(0, idx - 2)
                    end_ctx = min(len(lines), idx + 1)
                    context_snippet = "\n".join(lines[start_ctx:end_ctx]).replace(raw_val, masked)

                    findings.append(
                        RawFinding(
                            file_path=file_path,
                            line_number=idx,
                            rule_name=rule.name,
                            raw_value=raw_val,
                            masked_value=masked,
                            entropy_score=entropy,
                            context_snippet=context_snippet,
                            is_real_secret=not is_placeholder,
                            reasoning="Known placeholder keyword match"
                            if is_placeholder
                            else "Regex rule matched high entropy string",
                        )
                    )
        return findings

    def scan_diff(self, diff_text: str, ignore_patterns: Optional[Sequence[str]] = None) -> List[RawFinding]:
        """Scan only the *added* lines of a unified diff, reporting real file paths and line numbers.

        ``ignore_patterns`` are ``.devguardignore`` globs relative to the repository root.
        """
        patterns = list(ignore_patterns or [])
        findings: List[RawFinding] = []
        current_file: Optional[str] = None
        new_line = 0
        hunk_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
        for line in diff_text.splitlines():
            if line.startswith("+++ "):
                target = line[4:].strip()
                current_file = None if target == "/dev/null" else (target[2:] if target.startswith("b/") else target)
                if current_file and (is_path_ignored(current_file) or matches_ignore(current_file, patterns)):
                    current_file = None
                continue
            m = hunk_re.match(line)
            if m:
                new_line = int(m.group(1))
                continue
            if current_file is None:
                continue
            if line.startswith("+") and not line.startswith("+++"):
                for f in self.scan_text(line[1:], file_path=current_file):
                    f.line_number = new_line
                    findings.append(f)
                new_line += 1
            elif not line.startswith("-"):
                new_line += 1
        return findings

    def scan_file(self, path: str, display_path: Optional[str] = None) -> List[RawFinding]:
        """Scan one file, skipping binaries and oversized files."""
        p = Path(path)
        if p.suffix.lower() in BINARY_EXTENSIONS:
            return []
        try:
            if p.stat().st_size > MAX_FILE_BYTES:
                return []
            data = p.read_bytes()
        except OSError:
            return []
        if b"\x00" in data[:4096]:
            return []
        return self.scan_text(data.decode("utf-8", errors="ignore"), file_path=display_path or str(path))

    def scan_paths(self, root: str, extra_ignores: Optional[Iterable[str]] = None, use_baseline: bool = True) -> List[RawFinding]:
        """Recursively scan ``root`` (rules only; no LLM).

        Honors built-in ignores, ``.devguardignore`` and (unless ``use_baseline`` is False)
        ``<root>/.devguard-baseline.json``.
        """
        if use_baseline and os.path.isdir(root):
            return apply_baseline(self._scan_paths(root, extra_ignores), load_baseline(root))
        return self._scan_paths(root, extra_ignores)

    def _scan_paths(self, root: str, extra_ignores: Optional[Iterable[str]] = None) -> List[RawFinding]:
        base = root if os.path.isdir(root) else os.path.dirname(root) or "."
        patterns = load_ignore_patterns(base) + list(extra_ignores or [])
        if os.path.isfile(root):
            return self.scan_file(root, display_path=root)

        findings: List[RawFinding] = []
        for cur, dirs, files in os.walk(root):
            dirs[:] = [
                d for d in dirs
                if not is_path_ignored(d)
                and not matches_ignore(os.path.relpath(os.path.join(cur, d), root), patterns)
            ]
            for name in files:
                full = os.path.join(cur, name)
                rel = os.path.relpath(full, root).replace(os.sep, "/")
                if is_path_ignored(rel) or matches_ignore(rel, patterns):
                    continue
                findings.extend(self.scan_file(full, display_path=rel))
        return findings

    # ----------------------------------------------------------------- LLM triage
    async def triage_finding_with_llm(self, finding: RawFinding) -> RawFinding:
        """Ask the LLM whether a finding is a real secret.

        SECURITY GUARANTEE: only the masked value and a context snippet in which the raw value has
        been replaced by its masked form are ever sent to the model.
        """
        if not self.llm_client:
            return finding

        safe_snippet = finding.context_snippet.replace(finding.raw_value, finding.masked_value)
        finding.context_snippet = safe_snippet

        user_prompt = (
            SECRET_TRIAGE_USER_PROMPT
            .replace("{rule_name}", str(finding.rule_name))
            .replace("{masked_value}", str(finding.masked_value))
            .replace("{entropy_score}", f"{finding.entropy_score:.2f}")
            .replace("{context_snippet}", str(safe_snippet))
        )
        try:
            res: SecretTriageResult = await self.llm_client.generate_structured(
                system_prompt=SECRET_TRIAGE_SYSTEM_PROMPT,
                user_prompt=user_prompt,
                response_model=SecretTriageResult,
            )
            if not res.is_real_secret and _is_structured(finding.rule_name) and not is_known_placeholder(finding.raw_value):
                # The model only sees a masked value and nearby comments, which can mislead it
                # ("# fake key"). A provider-format token is kept as real: rotate rather than guess.
                finding.is_real_secret = True
                finding.reasoning = f"Provider-format token kept as real (LLM suggested placeholder: {res.reasoning})"
            else:
                finding.is_real_secret = res.is_real_secret
                finding.reasoning = res.reasoning
        except Exception as e:  # keep the rule-based verdict if the model is unreachable
            finding.reasoning = f"LLM triage unavailable ({type(e).__name__}); rule-based verdict kept"
        return finding

    async def triage_all(self, findings: List[RawFinding]) -> List[RawFinding]:
        """Triage findings concurrently with a bounded number of in-flight requests."""
        if not self.llm_client or not findings:
            return findings
        sem = asyncio.Semaphore(self.concurrency)

        async def _one(f: RawFinding) -> RawFinding:
            async with sem:
                return await self.triage_finding_with_llm(f)

        return list(await asyncio.gather(*[_one(f) for f in findings]))

    async def scan_directory(self, directory_path: str, use_llm_triage: bool = True) -> List[RawFinding]:
        """Recursively scan a directory and optionally triage findings with the LLM."""
        findings = self.scan_paths(directory_path)
        if use_llm_triage and self.llm_client:
            return await self.triage_all(findings)
        return findings


BASELINE_FILE = ".devguard-baseline.json"


def load_baseline(root: str = ".", path: Optional[str] = None) -> set:
    """Return accepted fingerprints from ``path`` or ``<root>/.devguard-baseline.json`` (empty if absent)."""
    import json

    p = Path(path) if path else Path(root if os.path.isdir(root) else os.path.dirname(root) or ".") / BASELINE_FILE
    if not p.is_file():
        return set()
    try:
        return set(json.loads(p.read_text(encoding="utf-8")).get("fingerprints", []))
    except Exception:
        return set()


def apply_baseline(findings: List[RawFinding], fingerprints: set) -> List[RawFinding]:
    """Drop findings whose fingerprint was accepted in a baseline."""
    return [f for f in findings if f.fingerprint not in fingerprints] if fingerprints else findings
