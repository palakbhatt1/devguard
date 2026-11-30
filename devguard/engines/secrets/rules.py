import re
from dataclasses import dataclass
from typing import List, Optional


@dataclass
class SecretRule:
    name: str
    pattern: re.Pattern
    min_entropy: float = 3.0
    description: str = ""
    # Provider-specific formats (fixed prefix + length) are trusted over the LLM's opinion.
    structured: bool = True


SECRET_RULES: List[SecretRule] = [
    SecretRule(
        name="AWS Access Key ID",
        pattern=re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
        min_entropy=2.8,
        description="Matched standard AWS Access Key ID format",
    ),
    SecretRule(
        name="AWS Secret Access Key",
        pattern=re.compile(r"(?i)\baws_secret_access_key\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?\b"),
        min_entropy=4.2,
        description="Matched AWS Secret Access Key assignment",
    ),
    SecretRule(
        name="GitHub Token",
        pattern=re.compile(r"\b(gh[pousr]_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59})\b"),
        min_entropy=3.5,
        description="Matched GitHub Personal Access Token pattern",
    ),
    SecretRule(
        name="Slack Webhook URL",
        pattern=re.compile(r"(https://hooks\.slack[^/]+/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+)"),
        min_entropy=3.0,
        description="Matched Slack Incoming Webhook URL",
    ),
    SecretRule(
        name="JSON Web Token (JWT)",
        pattern=re.compile(r"\b(eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+)\b"),
        min_entropy=4.0,
        description="Matched JWT bearer token pattern",
    ),
    SecretRule(
        name="Private Key Header",
        pattern=re.compile(r"(-----BEGIN\s+(?:RSA|OPENSSH|DSA|EC|PGP)?\s*PRIVATE KEY-----)"),
        min_entropy=0.0,  # Header itself has low entropy, but key structure is definite
        description="Matched Private Key PEM header",
    ),
    SecretRule(
        name="Anthropic API Key",
        pattern=re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{20,})\b"),
        min_entropy=3.5,
        description="Matched Anthropic API key format",
    ),
    SecretRule(
        name="OpenAI API Key",
        pattern=re.compile(r"\b(sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,})\b"),
        min_entropy=3.5,
        description="Matched OpenAI API key format",
    ),
    SecretRule(
        name="Google API Key",
        pattern=re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"),
        min_entropy=3.5,
        description="Matched Google API key format",
    ),
    SecretRule(
        name="Stripe Live Key",
        pattern=re.compile(r"\b((?:sk|rk)_live_[0-9a-zA-Z]{24,})\b"),
        min_entropy=3.5,
        description="Matched Stripe live secret/restricted key",
    ),
    SecretRule(
        name="Slack Token",
        pattern=re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,100})\b"),
        min_entropy=3.0,
        description="Matched Slack API token",
    ),
    SecretRule(
        name="SendGrid API Key",
        pattern=re.compile(r"\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b"),
        min_entropy=3.5,
        description="Matched SendGrid API key",
    ),
    SecretRule(
        name="npm Access Token",
        pattern=re.compile(r"\b(npm_[A-Za-z0-9]{36})\b"),
        min_entropy=3.5,
        description="Matched npm automation/publish token",
    ),
    SecretRule(
        name="Database URL with Password",
        pattern=re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s:/@'\"]+:([^\s:/@'\"]{6,})@[^\s/'\"]+"),
        min_entropy=3.0,
        description="Matched connection string with embedded password",
    ),
    SecretRule(
        name="Password Assignment",
        pattern=re.compile(
            r"(?i)\b(?:password|passwd|pwd|db_pass(?:word)?)\s*[:=]\s*['\"]([^'\"\s]{8,})['\"]"
        ),
        min_entropy=2.5,
        description="Matched hard-coded password assignment",
        structured=False,
    ),
    SecretRule(
        name="Generic Secret Assignment",
        pattern=re.compile(
            r"(?i)\b(?:api_key|secret|password|token|auth_key|access_token)\s*[:=]\s*['\"]([^'\"]{8,})['\"]"
        ),
        min_entropy=3.5,
        description="Matched generic credential string assignment",
        structured=False,
    ),
]
