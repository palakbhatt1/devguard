"""Redaction of secrets from free text before it leaves the machine (e.g. to an LLM)."""
from __future__ import annotations

from typing import Tuple

from devguard.engines.secrets.allowlist import is_known_placeholder
from devguard.engines.secrets.entropy import shannon_entropy
from devguard.engines.secrets.masking import mask_secret
from devguard.engines.secrets.rules import SECRET_RULES


def redact_secrets(text: str) -> Tuple[str, int]:
    """Replace every detected secret in ``text`` with its masked form.

    Returns the redacted text and the number of replacements. Placeholders are left
    untouched. This is the guard used before CI logs and tracebacks are sent to a
    third-party model, so it is deliberately more eager than the scanner: a match
    is redacted whenever a rule fires and its entropy clears the rule threshold.
    """
    count = 0
    for rule in SECRET_RULES:
        def _sub(match):
            nonlocal count
            raw = match.group(1) if match.groups() else match.group(0)
            if rule.min_entropy > 0 and shannon_entropy(raw) < rule.min_entropy:
                return match.group(0)
            if is_known_placeholder(raw):
                return match.group(0)
            count += 1
            return match.group(0).replace(raw, mask_secret(raw))

        text = rule.pattern.sub(_sub, text)
    return text, count
