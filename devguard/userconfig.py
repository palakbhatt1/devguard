"""Per-user configuration store for API keys and defaults.

Keys entered with ``devguard auth ...`` are saved to ``~/.devguard/config.toml``
(override the directory with the ``DEVGUARD_HOME`` environment variable). The file
is created with owner-only permissions where the OS supports it. Precedence when
resolving a setting: process environment > project ``.env`` > this file > defaults.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Dict

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover
    tomllib = None

# Map of user-config key -> Settings field name
KEYMAP: Dict[str, str] = {
    "llm_provider": "LLM_PROVIDER",
    "llm_model": "LLM_MODEL",
    "llm_api_key": "LLM_API_KEY",
    "llm_base_url": "LLM_BASE_URL",
    "github_token": "GITHUB_TOKEN",
    "slack_webhook": "SLACK_WEBHOOK_URL",
}
SECRET_KEYS = {"llm_api_key", "github_token", "slack_webhook"}


def config_dir() -> Path:
    return Path(os.environ.get("DEVGUARD_HOME") or Path.home() / ".devguard")


def config_path() -> Path:
    return config_dir() / "config.toml"


def load_user_config() -> Dict[str, str]:
    path = config_path()
    if not path.exists() or tomllib is None:
        return {}
    try:
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
    except Exception:
        return {}
    return {k: str(v) for k, v in data.items() if k in KEYMAP}


def save_user_config(values: Dict[str, str]) -> Path:
    path = config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = ["# DevGuard user configuration (contains secrets - do not commit)"]
    for key in KEYMAP:
        if key in values and values[key] != "":
            escaped = values[key].replace("\\", "\\\\").replace('"', '\\"')
            lines.append(f'{key} = "{escaped}"')
    tmp = path.with_suffix(".tmp")
    tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:  # pragma: no cover - not supported on some filesystems
        pass
    os.replace(tmp, path)
    return path


def set_value(key: str, value: str) -> Path:
    if key not in KEYMAP:
        raise KeyError(f"Unknown config key '{key}'. Valid keys: {', '.join(KEYMAP)}")
    values = load_user_config()
    values[key] = value
    return save_user_config(values)


def unset_value(key: str) -> Path:
    values = load_user_config()
    values.pop(key, None)
    return save_user_config(values)


def mask(value: str) -> str:
    if not value:
        return "(not set)"
    if len(value) <= 8:
        return "****"
    return f"{value[:4]}****{value[-4:]}"
