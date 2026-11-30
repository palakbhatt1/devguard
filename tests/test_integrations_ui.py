"""Tests for the Settings and GitHub dashboard pages."""
import pytest

from devguard import userconfig
from devguard.config import get_settings


@pytest.fixture(autouse=True)
def isolated_config(tmp_path, monkeypatch):
    monkeypatch.setenv("DEVGUARD_HOME", str(tmp_path))
    for var in ("LLM_API_KEY", "GITHUB_TOKEN", "LLM_PROVIDER", "LLM_MODEL"):
        monkeypatch.delenv(var, raising=False)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def test_header_is_honest_without_keys(client):
    html = client.get("/dashboard").text
    assert "Rules only" in html
    assert "GitHub: not connected" in html


def test_settings_page_renders(client):
    r = client.get("/settings")
    assert r.status_code == 200
    assert "Settings &amp; API keys" in r.text or "Settings & API keys" in r.text


def test_github_page_prompts_for_token(client):
    r = client.get("/github")
    assert r.status_code == 200 and "Add GitHub token" in r.text


def test_save_github_token_verifies_and_masks(client, monkeypatch):
    from devguard.api import integrations

    class FakeClient:
        def __init__(self, token):
            assert token == "ghp_testtoken_value_1234"

        def whoami(self):
            return "octocat", "repo"

    monkeypatch.setattr(integrations, "GitHubClient", FakeClient)
    r = client.post("/settings/github", data={"token": "ghp_testtoken_value_1234", "action": "save"})
    assert "Authenticated as octocat" in r.text
    assert userconfig.load_user_config()["github_token"] == "ghp_testtoken_value_1234"
    page = client.get("/settings").text
    assert "ghp_testtoken_value_1234" not in page and "ghp_****1234" in page
    assert "GitHub: connected" in page


def test_invalid_github_token_not_saved(client, monkeypatch):
    from devguard.api import integrations
    from devguard.github.api import GitHubError

    class BadClient:
        def __init__(self, token):
            pass

        def whoami(self):
            raise GitHubError("GitHub rejected the token (401).")

    monkeypatch.setattr(integrations, "GitHubClient", BadClient)
    r = client.post("/settings/github", data={"token": "bad", "action": "save"})
    assert "rejected" in r.text and "github_token" not in userconfig.load_user_config()


def test_cross_site_request_is_blocked(client):
    r = client.post("/settings/github", data={"token": "x", "action": "save"},
                    headers={"Origin": "https://evil.example"})
    assert r.status_code == 403 and "github_token" not in userconfig.load_user_config()


def test_save_llm_with_failed_test_call_warns(client, monkeypatch):
    from devguard.api import integrations

    async def fake_test(provider, model, key):
        return "Gemini call failed: HTTPStatusError"

    monkeypatch.setattr(integrations, "_test_llm", fake_test)
    r = client.post("/settings/llm", data={"provider": "gemini", "model": "", "api_key": "AIza-fake-key-123456", "action": "save"})
    assert "Saved, but the test call failed" in r.text
    cfg = userconfig.load_user_config()
    assert cfg["llm_provider"] == "gemini" and cfg["llm_model"] == "gemini-3.5-flash-lite"
    assert "AI: gemini" in client.get("/dashboard").text
    r = client.post("/settings/llm", data={"provider": "gemini", "action": "remove"})
    assert "removed" in r.text and "llm_api_key" not in userconfig.load_user_config()


def test_github_scan_pr_route(client, monkeypatch):
    from devguard.api import integrations

    aws = "AKIA" + "QWERTYUIOPASDFGH"
    calls = []

    class FakeGH:
        def __init__(self, *a, **k):
            pass

        def get_pr_diff(self, repo, number):
            return f"+++ b/app.py\n@@ -0,0 +1,1 @@\n+key = \"{aws}\"\n"

        def upsert_comment(self, repo, number, body, marker):
            calls.append(body)
            return "created"

    monkeypatch.setattr(integrations, "GitHubClient", FakeGH)
    userconfig.set_value("github_token", "tok")
    get_settings.cache_clear()
    r = client.post("/github/scan-pr", data={"repo": "o/r", "number": "3", "comment": "1"})
    assert "AKIA****DFGH" in r.text and aws not in r.text
    assert "PR comment created" in r.text and calls and aws not in calls[0]
