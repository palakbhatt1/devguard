"""Tests for git-history scanning, OSV dependency checks, org monitoring and the E2E-report fixes."""
import json
import subprocess

import httpx
import pytest
from typer.testing import CliRunner

from devguard import userconfig
from devguard.cli import _clean_powershell_stderr, _read_text_file, app as cli_app
from devguard.config import get_settings
from devguard.engines import deps as deps_mod
from devguard.engines.history import remediation_plan, scan_git_history, write_replacements
from devguard.engines.monitor import OrgReport, RepoResult, format_slack_message, send_slack
from devguard.engines.secrets import SecretScanner
from devguard.github.api import GitHubClient

AWS = "AKIA" + "QWERTYUIOPASDFGH"
GH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
runner = CliRunner()


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    monkeypatch.setenv("DEVGUARD_HOME", str(tmp_path / "home"))
    for var in ("GITHUB_TOKEN", "SLACK_WEBHOOK_URL", "LLM_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


@pytest.fixture
def leaky_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "t@example.com")
    _git(repo, "config", "user.name", "Tester")
    (repo / "settings.py").write_text(f'AWS = "{AWS}"\n')
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "add settings")
    (repo / "settings.py").write_text('import os\nAWS = os.environ["AWS"]\n')
    (repo / "live.py").write_text(f'token = "{GH}"\n')
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "move key to env")
    return repo


# ------------------------------------------------------------------------- history
def test_history_finds_deleted_and_live_secrets(leaky_repo):
    found = {h.finding.rule_name: h for h in scan_git_history(str(leaky_repo))}
    assert found["AWS Access Key ID"].in_head is False and found["AWS Access Key ID"].subject == "add settings"
    assert found["GitHub Token"].in_head is True
    plan = "\n".join(remediation_plan(list(found.values())))
    assert "ROTATE FIRST" in plan and "git filter-repo" in plan and "live.py" in plan
    assert AWS not in plan and GH not in plan


def test_history_cli_json_is_masked_and_replacements_written(leaky_repo, tmp_path):
    out = runner.invoke(cli_app, ["history", str(leaky_repo), "-f", "json"])
    assert out.exit_code == 1 and AWS not in out.output
    assert len(json.loads(out.output)["findings"]) == 2
    repl = tmp_path / "r.txt"
    n = write_replacements(scan_git_history(str(leaky_repo)), str(repl))
    assert n == 2 and f"{AWS}==>" in repl.read_text()


def test_history_honors_baseline(leaky_repo):
    fps = [h.finding.fingerprint for h in scan_git_history(str(leaky_repo))]
    (leaky_repo / ".devguard-baseline.json").write_text(json.dumps({"fingerprints": fps}))
    assert scan_git_history(str(leaky_repo)) == []


# ---------------------------------------------------------------------------- deps
def test_manifest_parsers(tmp_path):
    (tmp_path / "requirements.txt").write_text("Flask==2.0.0  # web\nrequests>=2\nuvicorn[standard]==0.20.0\n")
    (tmp_path / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "app"}, "node_modules/lodash": {"version": "4.17.20"}}}))
    (tmp_path / "go.mod").write_text("module x\nrequire (\n\tgithub.com/gin-gonic/gin v1.6.0\n)\n")
    pkgs = {(p.ecosystem, p.name, p.version) for p in deps_mod.find_packages(str(tmp_path))}
    assert ("PyPI", "flask", "2.0.0") in pkgs and ("PyPI", "uvicorn", "0.20.0") in pkgs
    assert ("npm", "lodash", "4.17.20") in pkgs and ("Go", "github.com/gin-gonic/gin", "v1.6.0") in pkgs
    assert not any(p[1] == "requests" for p in pkgs)  # unpinned


def _osv_transport():
    def handler(request: httpx.Request):
        if request.url.path.endswith("/querybatch"):
            n = len(json.loads(request.content)["queries"])
            return httpx.Response(200, json={"results": [{"vulns": [{"id": "GHSA-aaaa"}, {"id": "PYSEC-1"}]}] * n})
        vid = request.url.path.rsplit("/", 1)[-1]
        body = {"id": vid, "summary": "Bad bug", "aliases": ["PYSEC-1"] if vid == "GHSA-aaaa" else ["GHSA-aaaa"],
                "affected": [{"package": {"name": "flask"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.2.5"}]}]}]}
        if vid.startswith("GHSA"):
            body["database_specific"] = {"severity": "HIGH"}
        return httpx.Response(200, json=body)
    return httpx.MockTransport(handler)


def test_osv_dedupes_aliases_and_finds_fix(tmp_path):
    (tmp_path / "requirements.txt").write_text("flask==2.0.0\n")
    client = deps_mod.OSVClient(transport=_osv_transport())
    pkgs, vulns = deps_mod.scan_dependencies(str(tmp_path), client=client)
    assert len(vulns) == 1 and vulns[0].id == "GHSA-aaaa" and vulns[0].severity == "HIGH"
    assert list(deps_mod.upgrade_targets(vulns).values()) == ["2.2.5"]
    assert deps_mod.meets_threshold(vulns, "high") and not deps_mod.meets_threshold(vulns, "critical")


def test_deps_cli_exit_code(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("flask==2.0.0\n")
    real = deps_mod.OSVClient
    monkeypatch.setattr(deps_mod, "OSVClient", lambda: real(transport=_osv_transport()))
    assert runner.invoke(cli_app, ["deps", str(tmp_path)]).exit_code == 1
    assert runner.invoke(cli_app, ["deps", str(tmp_path), "--fail-on", "critical"]).exit_code == 0


# ------------------------------------------------------------------------- monitor
def test_list_repos_and_monitor_report(monkeypatch):
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("o-r1-abc/app.py", f'k = "{AWS}"\n')
    zipped = buf.getvalue()

    def handler(request: httpx.Request):
        p = request.url.path
        if p == "/user":
            return httpx.Response(200, json={"login": "me"})
        if p == "/orgs/acme":
            return httpx.Response(200, json={"login": "acme"})
        if p == "/orgs/acme/repos":
            return httpx.Response(200, json=[
                {"full_name": "acme/r1", "html_url": "https://github.com/acme/r1", "default_branch": "main"},
                {"full_name": "acme/fork", "fork": True}])
        if "/zipball" in p:
            return httpx.Response(200, content=zipped)
        return httpx.Response(404)

    from devguard.engines.monitor import monitor_owner, save_report, load_reports
    gh = GitHubClient("tok", transport=httpx.MockTransport(handler))
    report = monitor_owner(gh, "acme", check_deps=False)
    assert [r.name for r in report.repos] == ["acme/r1"]
    assert report.repos[0].risk == 10 and report.totals["secrets"] == 1
    assert AWS not in json.dumps(report.to_dict())
    save_report(report)
    assert load_reports()[0]["owner"] == "acme"


def test_slack_message_and_validation():
    rep = OrgReport("acme", "now", [RepoResult("acme/a", url="u", secrets=[{"x": 1}]), RepoResult("acme/b")])
    msg = format_slack_message(rep)
    assert "1 of 2" in msg and "acme/a" in msg and "acme/b" not in msg
    with pytest.raises(ValueError):
        send_slack("https://evil.example/hook", "x")
    sent = []
    send_slack("https://hooks.slack.com/services/T/B/X", "hi",
               transport=httpx.MockTransport(lambda r: sent.append(r) or httpx.Response(200)))
    assert json.loads(sent[0].content) == {"text": "hi"}


def test_security_page_and_history_route(client, leaky_repo):
    assert client.get("/security").status_code == 200
    r = client.post("/security/history", data={"path": str(leaky_repo)})
    assert "AWS Access Key ID" in r.text and AWS not in r.text and "history only" in r.text


def test_slack_save_blocked_cross_site(client):
    r = client.post("/security/slack", data={"webhook": "https://hooks.slack.com/x", "action": "save"},
                    headers={"Origin": "https://evil.example"})
    assert r.status_code == 403 and "slack_webhook" not in userconfig.load_user_config()


# ------------------------------------------------------------- E2E report regressions
def test_staged_scan_honors_ignore_file_and_baseline(leaky_repo, monkeypatch):
    monkeypatch.chdir(leaky_repo)
    (leaky_repo / ".devguardignore").write_text("fixtures/\n")
    (leaky_repo / "fixtures").mkdir()
    (leaky_repo / "fixtures" / "t.py").write_text(f'k = "{AWS}"\n')
    (leaky_repo / "old.py").write_text(f'k = "{GH}"\n')
    old_fp = SecretScanner().scan_text(f'k = "{GH}"\n', file_path="old.py")[0].fingerprint
    (leaky_repo / ".devguard-baseline.json").write_text(json.dumps({"fingerprints": [old_fp]}))
    _git(leaky_repo, "add", "fixtures", "old.py", ".devguardignore")
    out = runner.invoke(cli_app, ["scan", "--staged", "--no-llm"])
    assert out.exit_code == 0, out.output


def test_directory_scan_applies_baseline_with_any_slashes(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "old.py").write_text(f'k = "{GH}"\n')
    f = SecretScanner().scan_text(f'k = "{GH}"\n', file_path="app\\old.py")[0]
    (tmp_path / ".devguard-baseline.json").write_text(json.dumps({"fingerprints": [f.fingerprint]}))
    assert SecretScanner().scan_paths(str(tmp_path)) == []


def test_powershell_utf16_traceback_is_parsed(tmp_path):
    text = ("python.exe : Traceback (most recent call last):\r\nAt line:1 char:1\r\n+ python -c x\r\n+ ~~~\r\n"
            "    + CategoryInfo          : NotSpecified: (Traceback...:String) [], RemoteException\r\n"
            "    + FullyQualifiedErrorId : NativeCommandError\r\n \r\n"
            '  File "app/pricing.py", line 10, in avg\r\n    return a / b\r\nZeroDivisionError: division by zero\r\n')
    f = tmp_path / "tb.txt"
    f.write_bytes(b"\xff\xfe" + text.encode("utf-16-le"))
    cleaned = _clean_powershell_stderr(_read_text_file(str(f)))
    assert cleaned.splitlines()[0] == "Traceback (most recent call last):"
    assert "NativeCommandError" not in cleaned and "ZeroDivisionError" in cleaned


def test_hook_uses_installing_python_and_workflow_source(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _git(tmp_path, "init", "-q")
    out = runner.invoke(cli_app, ["init", "--action", "--monitor", "acme", "--source", "devguard==9.9"])
    assert out.exit_code == 0, out.output
    hook = (tmp_path / ".git" / "hooks" / "pre-commit").read_text()
    assert "-m devguard scan --staged" in hook and "exit 1" in hook
    wf = (tmp_path / ".github" / "workflows" / "devguard.yml").read_text()
    assert 'pip install "devguard==9.9"' in wf and "devguard deps ." in wf
    mon = (tmp_path / ".github" / "workflows" / "devguard-monitor.yml").read_text()
    assert "devguard github monitor acme" in mon and "cron" in mon


def test_github_annotations_use_forward_slashes():
    from devguard.reporting import to_github_annotations
    f = SecretScanner().scan_text(f'k = "{AWS}"\n', file_path="app\\x.py")[0]
    assert "file=app/x.py" in to_github_annotations([f])


def test_password_assignment_detected_and_placeholders_ignored():
    from devguard.engines.secrets.scanner import SecretScanner

    s = SecretScanner()
    real = s.scan_text('password = "B2NZN!!J#t#$YY"')
    assert [f.rule_name for f in real] == ["Password Assignment"] and real[0].is_real_secret
    for decoy in ['password = "your-password-here"', 'api_key = "your-api-key-here"', 'pwd = "changeme123"']:
        assert not any(f.is_real_secret for f in s.scan_text(decoy))


def test_llm_cannot_downgrade_provider_format_token():
    import asyncio
    from devguard.engines.secrets.scanner import SecretScanner
    from devguard.llm.schemas import SecretTriageResult

    class SaysFake:
        async def generate_structured(self, system_prompt, user_prompt, response_model):
            return SecretTriageResult(is_real_secret=False, confidence=0.9, reasoning="comment says fake")

    s = SecretScanner(llm_client=SaysFake())
    text = "# fake secrets\nTOKEN = \"ghp_SAwCAChXsnh2lvzte6wdpAiUzFKjykq9EPuO\"\nsecret = \"Qm9vT2xkZXJLZXlWYWx1ZQ\""
    out = asyncio.run(s.triage_all(s.scan_text(text)))
    verdict = {f.rule_name: f.is_real_secret for f in out}
    assert verdict["GitHub Token"] is True
    assert verdict["Generic Secret Assignment"] is False
