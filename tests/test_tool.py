"""Tests for the installable-tool features: diff scanning, ignores, redaction, config, GitHub, CLI."""
import json
import os
import subprocess

import httpx
import pytest
from typer.testing import CliRunner

from devguard import userconfig
from devguard.cli import app as cli_app
from devguard.engines.secrets import SecretScanner
from devguard.engines.secrets.redact import redact_secrets
from devguard.github.api import (
    COMMENT_MARKER_SCAN,
    GitHubClient,
    GitHubError,
    format_scan_comment,
    parse_repo,
)
from devguard.reporting import to_sarif

# Built at runtime so this test file itself never contains a scannable secret literal.
AWS_KEY = "AKIA" + "QWERTYUIOPASDFGH"
AWS_KEY_2 = "AKIA" + "ZXCVBNMLKJHGFDSA"
GH_TOKEN = "ghp_" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ0bC2dE4fG6"[:36]
runner = CliRunner()


def test_scan_text_ignore_marker():
    s = SecretScanner()
    assert len(s.scan_text(f'key = "{AWS_KEY}"')) == 1
    assert s.scan_text(f'key = "{AWS_KEY}"  # devguard:ignore') == []


def test_overlapping_rules_deduplicated():
    findings = SecretScanner().scan_text(f'token = "{GH_TOKEN}"')
    assert len(findings) == 1
    assert findings[0].rule_name == "GitHub Token"


def test_scan_diff_reports_added_lines_only():
    diff = (
        "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -1,2 +10,3 @@\n"
        f'-old = "{AWS_KEY}"\n context line\n+x = 1\n+y = "{AWS_KEY}"\n'
    )
    findings = SecretScanner().scan_diff(diff)
    assert len(findings) == 1
    assert findings[0].file_path == "app.py"
    assert findings[0].line_number == 12  # hunk starts at 10: context=10, x=11, y=12


def test_devguardignore_and_directory_scan(tmp_path):
    (tmp_path / "a.py").write_text(f'k = "{AWS_KEY}"\n')
    (tmp_path / "fixtures").mkdir()
    (tmp_path / "fixtures" / "b.py").write_text(f'k = "{AWS_KEY}"\n')
    (tmp_path / "img.png").write_bytes(b"\x89PNG\x00" + AWS_KEY.encode())
    assert {f.file_path for f in SecretScanner().scan_paths(str(tmp_path))} == {"a.py", "fixtures/b.py"}
    (tmp_path / ".devguardignore").write_text("fixtures/\n")
    assert {f.file_path for f in SecretScanner().scan_paths(str(tmp_path))} == {"a.py"}


def test_finding_dict_never_contains_raw_secret():
    f = SecretScanner().scan_text(f'k = "{AWS_KEY}"')[0]
    assert AWS_KEY not in json.dumps(f.to_dict())
    assert AWS_KEY not in to_sarif([f])


def test_redact_secrets_masks_and_counts():
    text = f"export AWS={AWS_KEY}\nrun tests\nTOKEN={GH_TOKEN}"
    out, n = redact_secrets(text)
    assert n == 2 and AWS_KEY not in out and GH_TOKEN not in out and "run tests" in out


@pytest.mark.anyio
async def test_ci_analyzer_redacts_before_llm():
    from devguard.engines.ci import CIFailureAnalyzer

    seen = {}

    class Spy:
        async def generate_structured(self, system_prompt, user_prompt, response_model):
            seen["prompt"] = user_prompt
            raise RuntimeError("stop")

    analyzer = CIFailureAnalyzer(llm_client=Spy())
    await analyzer.analyze_log(f"pytest failed\nAWS_ACCESS_KEY_ID={AWS_KEY}\n")
    assert AWS_KEY not in seen["prompt"] and analyzer.last_redaction_count == 1


def test_userconfig_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setenv("DEVGUARD_HOME", str(tmp_path))
    userconfig.set_value("github_token", 'tok"en\\1')
    userconfig.set_value("llm_provider", "openai")
    assert userconfig.load_user_config() == {"github_token": 'tok"en\\1', "llm_provider": "openai"}
    userconfig.unset_value("github_token")
    assert "github_token" not in userconfig.load_user_config()
    with pytest.raises(KeyError):
        userconfig.set_value("bogus", "x")
    assert userconfig.mask("abcdefghijkl") == "abcd****ijkl"


def test_parse_repo_variants():
    for v in ["o/r", "https://github.com/o/r", "https://github.com/o/r.git", "git@github.com:o/r.git"]:
        r = parse_repo(v)
        assert (r.owner, r.name) == ("o", "r")
    with pytest.raises(GitHubError):
        parse_repo("not a repo")


def _client(handler):
    return GitHubClient("tkn", transport=httpx.MockTransport(handler))


def test_github_whoami_and_auth_header():
    def handler(req):
        assert req.headers["authorization"] == "Bearer tkn"
        return httpx.Response(200, json={"login": "octo"}, headers={"x-oauth-scopes": "repo"})

    assert _client(handler).whoami() == ("octo", "repo")


def test_github_401_message_hides_token():
    c = _client(lambda req: httpx.Response(401))
    with pytest.raises(GitHubError) as e:
        c.whoami()
    assert "tkn" not in str(e.value)


def test_upsert_comment_creates_then_updates():
    calls = []
    existing = []

    def handler(req):
        calls.append((req.method, req.url.path))
        if req.method == "GET":
            return httpx.Response(200, json=existing)
        if req.method == "POST":
            existing.append({"id": 7, "body": json.loads(req.content)["body"]})
            return httpx.Response(201, json={})
        return httpx.Response(200, json={})

    c = _client(handler)
    repo = parse_repo("o/r")
    assert c.upsert_comment(repo, 3, "hello", COMMENT_MARKER_SCAN) == "created"
    assert c.upsert_comment(repo, 3, "hello again", COMMENT_MARKER_SCAN) == "updated"
    assert ("PATCH", "/repos/o/r/issues/comments/7") in calls


def test_scan_comment_has_masked_values_only():
    f = SecretScanner().scan_text(f'k = "{AWS_KEY}"', file_path="x.py")
    body = format_scan_comment(f)
    assert "x.py:1" in body and AWS_KEY not in body


def test_cli_scan_exit_codes_and_formats(tmp_path):
    (tmp_path / "ok.py").write_text("x = 1\n")
    assert runner.invoke(cli_app, ["scan", str(tmp_path), "--no-llm"]).exit_code == 0
    (tmp_path / "bad.py").write_text(f'k = "{AWS_KEY}"\n')
    assert runner.invoke(cli_app, ["scan", str(tmp_path), "--no-llm"]).exit_code == 1
    assert runner.invoke(cli_app, ["scan", str(tmp_path), "--no-llm", "--no-strict"]).exit_code == 0
    res = runner.invoke(cli_app, ["scan", str(tmp_path), "--no-llm", "-f", "json"])
    data = json.loads(res.output)
    assert data["count"] == 1 and AWS_KEY not in res.output
    sarif = json.loads(runner.invoke(cli_app, ["scan", str(tmp_path), "--no-llm", "-f", "sarif"]).output)
    assert sarif["version"] == "2.1.0"
    assert runner.invoke(cli_app, ["scan", str(tmp_path / "missing")]).exit_code == 2


def test_cli_baseline_suppresses_known(tmp_path):
    (tmp_path / "bad.py").write_text(f'k = "{AWS_KEY}"\n')
    base = tmp_path / "base.json"
    assert runner.invoke(cli_app, ["baseline", str(tmp_path), "-o", str(base)]).exit_code == 0
    assert runner.invoke(cli_app, ["scan", str(tmp_path), "--no-llm", "--baseline", str(base)]).exit_code == 0
    (tmp_path / "new.py").write_text(f'k = "{AWS_KEY_2}"\n')
    assert runner.invoke(cli_app, ["scan", str(tmp_path), "--no-llm", "--baseline", str(base)]).exit_code == 1


def _git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)


def test_init_installs_hook_that_blocks_commit(tmp_path, monkeypatch):
    import shutil
    import sys

    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "user.email", "t@t")
    _git(tmp_path, "config", "user.name", "t")
    monkeypatch.chdir(tmp_path)
    assert runner.invoke(cli_app, ["init", "--action"]).exit_code == 0
    assert (tmp_path / ".git" / "hooks" / "pre-commit").is_file()
    assert (tmp_path / ".github" / "workflows" / "devguard.yml").is_file()

    exe = shutil.which("devguard") or os.path.join(os.path.dirname(sys.executable), "devguard")
    env = {**os.environ, "PATH": os.path.dirname(exe) + os.pathsep + os.environ["PATH"], "LLM_PROVIDER": "mock"}
    (tmp_path / "leak.py").write_text(f'k = "{AWS_KEY}"\n')
    _git(tmp_path, "add", "leak.py")
    blocked = subprocess.run(["git", "commit", "-m", "x"], cwd=tmp_path, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env)
    assert blocked.returncode != 0
    assert "real secret" in (blocked.stdout + blocked.stderr).lower()
    (tmp_path / "leak.py").write_text("k = 1\n")
    _git(tmp_path, "add", "leak.py")
    ok = subprocess.run(["git", "commit", "-m", "x"], cwd=tmp_path, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env)
    assert ok.returncode == 0, ok.stderr
    assert runner.invoke(cli_app, ["init", "--uninstall-hook"]).exit_code == 0
    assert not (tmp_path / ".git" / "hooks" / "pre-commit").exists()


def test_slack_bot_token_fully_masked_and_redacted():
    tail = "aB3dE5gH7jK9mN1pQ3sT5vW7"
    token = "xoxb-" + "9081726354" + "1-" + "908172635412" + "-" + tail  # realistic 50+ char bot token
    f = SecretScanner().scan_text(f'SLACK = "{token}"')
    assert len(f) == 1 and f[0].raw_value == token
    out, n = redact_secrets(f"SLACK_TOKEN={token}")
    assert n == 1 and tail not in out
