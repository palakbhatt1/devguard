import re
from typing import Literal, Optional

FailureCategory = Literal[
    "dependency_install",
    "failing_test",
    "lint_error",
    "docker_build",
    "missing_secret",
    "timeout",
    "unknown",
]


def _classify_text(log_text: str) -> FailureCategory:
    """Keyword rules applied to a block of text (priority-ordered)."""
    log_lower = log_text.lower()

    # 1. Dependency Install Failures
    if any(
        kw in log_lower
        for kw in [
            "could not find a version that satisfies the requirement",
            "no matching distribution found",
            "pip install",
            "npm err!",
            "yarn install",
            "poetry install",
            "modulenotfounderror",
        ]
    ):
        return "dependency_install"

    # 2. Failing Tests
    if any(
        kw in log_lower
        for kw in [
            "pytest",
            "assertionerror",
            "failed test_",
            "=== short test summary info ===",
            "test session starts",
            "fail:",
            "failures!",
        ]
    ) or re.search(r"FAILED\s+tests/", log_text):
        return "failing_test"

    # 3. Lint Errors
    if any(
        kw in log_lower
        for kw in [
            "ruff check",
            "flake8",
            "black --check",
            "eslint",
            "pylint",
            "mypy",
            "syntaxerror",
        ]
    ) or re.search(r"\b[EFW]\d{3}\b", log_text):
        return "lint_error"

    # 4. Docker Build Failures
    if any(
        kw in log_lower
        for kw in [
            "docker build",
            "the command '/bin/sh -c",
            "returned a non-zero code:",
            "dockerfile",
            "failed to solve with frontend dockerfile.v0",
        ]
    ):
        return "docker_build"

    # 5. Missing Secrets / Environment Variables
    if any(
        kw in log_lower
        for kw in [
            "secret not found",
            "missing required environment variable",
            "unauthorized",
            "401 unauthorized",
            "invalid api key",
            "token is required",
        ]
    ):
        return "missing_secret"

    # 6. Timeout
    if any(
        kw in log_lower
        for kw in [
            "the operation was canceled",
            "job timed out",
            "execution timed out",
            "command timed out after",
        ]
    ):
        return "timeout"

    return "unknown"


TAIL_WINDOW_LINES = 60


def extract_failing_segment(log_text: str) -> Optional[str]:
    """Return the step that failed, using GitHub Actions markers.

    GitHub Actions logs open each step with ``##[group]Run <command>`` and report the failure with
    ``##[error]...``. The segment from the group header preceding the *last* error marker through
    that marker (plus two trailing lines) is the failing step; earlier successful steps are excluded.
    Returns ``None`` if the log carries no such markers.
    """
    lines = log_text.splitlines()
    err_idx = None
    for i in range(len(lines) - 1, -1, -1):
        if "##[error]" in lines[i]:
            err_idx = i
            break
    if err_idx is None:
        return None
    start = 0
    for j in range(err_idx, -1, -1):
        if "##[group]" in lines[j]:
            start = j
            break
    return "\n".join(lines[start : err_idx + 3])


def classify_ci_failure_rules(log_text: str, segment_aware: bool = True) -> FailureCategory:
    """Classify a CI failure with deterministic rules.

    With ``segment_aware`` (default) the rules see only the failing step (GitHub markers) or, for
    unmarked logs, the last ``TAIL_WINDOW_LINES`` lines, so successful earlier steps such as
    ``pip install`` cannot mask the real failure. ``segment_aware=False`` reproduces the original
    whole-log behaviour (used as an ablation baseline).
    """
    if not segment_aware:
        return _classify_text(log_text)
    segment = extract_failing_segment(log_text)
    if segment is None:
        segment = "\n".join(log_text.splitlines()[-TAIL_WINDOW_LINES:])
    return _classify_text(segment)
