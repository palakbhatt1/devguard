# End-to-end test prompt for DevGuard

Copy everything inside the box below into Claude Code (or another coding agent) opened in an **empty
folder**, for example `C:\Users\Shivin\Desktop\projects\devguard-e2e`. It builds a realistic dummy
project, plants fake secrets and failures, and tests every DevGuard feature including GitHub.
You can also follow it by hand as a checklist.

Before you start you need:
- DevGuard checked out at `C:\Users\Shivin\Desktop\projects\devguard` (branch `feature/installable-cli-github`)
- Python 3.11+ and git
- The GitHub CLI (`gh`), logged in with `gh auth login`, for creating the throwaway test repository
- A GitHub fine-grained token for that test repository (Contents: Read and write, Pull requests: Read and write,
  Issues: Read and write, Actions: Read, Workflows: Read and write). You will type it into DevGuard's hidden prompt yourself.
- Optional: a Gemini or OpenAI API key to test the AI features

---

```text
You are testing a developer security tool called DevGuard end to end. Work in the current (empty) folder.
Use Windows PowerShell syntax. Never use real credentials: every "secret" you create must be a randomly
generated string in a real key FORMAT (for example "AKIA" + 16 random uppercase letters/digits). Never print,
log or commit my real GitHub token or LLM key; when a step needs them, stop and ask me to type them into
DevGuard's hidden prompt myself. Record every command, its exit code and the key output lines in a file
E2E_REPORT.md as you go, with a PASS/FAIL verdict per check and the reason for every FAIL.

PART A - Build the dummy project "shopflow-demo"
1. Create a small Python Flask API called shopflow-demo with this layout:
   - app/__init__.py, app/routes.py (GET /health, GET /orders/<id>, POST /orders), app/pricing.py
     (function apply_discount(total, percent) and average_order_value(totals) that divides by len(totals))
   - app/config.py that reads settings from environment variables with os.environ.get
   - tests/test_routes.py and tests/test_pricing.py (pytest), all passing at first
   - requirements.txt (flask, pytest), Dockerfile (python:3.12-slim, pip install, run app), README.md
   - .gitignore (venv, __pycache__, .env)
   - .github/workflows/ci.yml: on push and pull_request, set up Python 3.12, pip install -r requirements.txt,
     run "ruff check ." then "pytest -q"
2. Create a virtual environment, install requirements, run pytest and confirm everything passes.
3. git init, make an initial commit.

PART B - Install and set up DevGuard
4. pip install C:\Users\Shivin\Desktop\projects\devguard into the project's venv. Run "devguard version".
5. Run "devguard init --action" and "devguard doctor". Expect: hook installed, .devguardignore created,
   .github/workflows/devguard.yml created, doctor shows ok for Python, git, hook and ignore file.
6. Run "devguard scan ." on the clean project. Expect exit code 0.

PART C - Secret detection (local)
7. Create app/legacy_settings.py containing, each on its own line, FAKE values in these formats:
   an AWS access key id (AKIA + 16 chars), a GitHub token (ghp_ + 36 alphanumerics), a Stripe live key
   (sk_live_ + 24 alphanumerics), a Slack bot token (xoxb-<10 digits>-<12 digits>-<24 alphanumerics>),
   a database URL postgres://app:<14 random chars>@db.internal:5432/prod, and a quoted
   password = "<20 random mixed characters>".
   Also add three decoys that must NOT be reported: api_key = "your_api_key_here", a 40-hex git commit SHA
   assigned to commit = "...", and a UUID assigned to request_id = "...".
   Avoid the digit run 12345678 and the words example/xxxx in fake secrets (they are treated as placeholders).
8. Run "devguard scan ." Expect exit 1, one finding per fake secret, every value masked (like AKIA****WXYZ),
   and no decoy reported. Verify no full fake secret appears anywhere in the output.
9. Run "devguard scan . -f json", "-f sarif -o results.sarif" and "-f github". Validate the JSON and SARIF
   parse, that SARIF version is 2.1.0, and that none of them contains a full secret value.
10. Try to commit app/legacy_settings.py. Expect the pre-commit hook to BLOCK the commit (non-zero exit,
    "[ALERT]" in output). Then replace the values with os.environ lookups and commit successfully.
11. Inline ignore: add a fixture line with a fake AWS key followed by "# devguard:ignore"; scan must be clean.
12. Ignore file: put a fake token in tests/fixtures/tokens.py, add "tests/fixtures/" to .devguardignore; scan clean.
13. Baseline: put a fake GitHub token in app/old.py, confirm scan exits 1, run "devguard baseline .",
    confirm scan exits 0 and that .devguard-baseline.json contains only hashes. Then add a NEW fake key in
    another file and confirm scan exits 1 again.

PART D - CI log analysis, error explanation and code questions (local)
14. Make tests/test_pricing.py fail (call average_order_value([]) expecting 0). Run pytest and save the
    output, then write a GitHub-Actions-style log ci_failure.log containing: a "##[group]Run env" step that
    echoes a FAKE AWS key, a successful "##[group]Run pip install -r requirements.txt" step, a successful
    "##[group]Run ruff check ." step, and a failing "##[group]Run pytest -q" step ending with
    "##[error]Process completed with exit code 1.".
    Run "devguard ci-analyze ci_failure.log". Expect category failing_test (NOT dependency_install) and
    "Secrets redacted before analysis: 1". Also pipe it: Get-Content ci_failure.log | devguard ci-analyze -
15. Run a script that triggers the ZeroDivisionError, save stderr to traceback.txt, run
    "devguard explain traceback.txt". Expect ZeroDivisionError and the file/line of average_order_value.
16. Run devguard ask "where is the discount calculated?" and check that app/pricing.py is among the sources.

PART E - API keys
17. Ask me to run "devguard auth llm --provider gemini" (or openai) and type my key into the hidden prompt.
    If I have no key, run it with DEVGUARD_HOME set to a temp folder, --stdin and --no-verify using a fake
    value, and check "devguard auth status" shows it masked, then "devguard auth logout llm".
18. With a real LLM key configured, repeat steps 14 and 15 and record whether the explanation text is now
    AI-generated; confirm the output still never contains the fake secret.

PART F - GitHub integration (use a throwaway PRIVATE repository)
19. Create a private repo with: gh repo create shopflow-demo-devguard-test --private --source . --push
    (if push protection blocks a commit, report it and remove that commit; do not bypass it for real keys).
20. Ask me to run "devguard auth github" and paste my token into the hidden prompt. Then run
    "devguard github check" and expect "Token valid".
21. Run "devguard github scan-repo <owner>/shopflow-demo-devguard-test". Expect it to download a snapshot
    and report the same results as a local scan (baseline/ignore rules from the repo apply).
22. Pull-request scan: create branch leak-test, add app/leak.py with a FAKE Stripe live key, commit with
    --no-verify (to bypass our own hook on purpose), push, and open a PR with gh pr create.
    Run "devguard github scan-pr <owner>/<repo> <PR#> --comment". Expect exit 1, a PR comment titled
    "DevGuard secret scan" with the masked value. Run the same command again and confirm the SAME comment
    was updated (comment count on the PR stays 1 for DevGuard).
23. CI analysis: on branch ci-fail, push the failing test from step 14 so the ci.yml workflow fails, open a PR,
    wait for the run to finish (gh run watch). Run "devguard github ci <owner>/<repo> --comment-pr <PR#>".
    Expect category failing_test, a root cause mentioning the failing test, and a "DevGuard CI failure
    analysis" comment on the PR. Run again and confirm the comment is updated, not duplicated.
24. GitHub Action: confirm .github/workflows/devguard.yml ran on the PRs. On the leak-test PR it should fail
    and show an inline annotation on app/leak.py; on a clean PR it should pass.
25. Error handling: temporarily set GITHUB_TOKEN to an invalid value in the shell and run
    "devguard github check"; expect a clear 401 message that does not echo the token. Unset it afterwards.

PART G - Web dashboard
26. Run "devguard serve --port 8000" in the background. Check with HTTP requests (and, if you can, a browser)
    that /, /dashboard, /ci, /errors, /rag, /settings and /github return 200.
27. On /dashboard scan the project folder and confirm findings show masked values only; export findings
    (/dashboard/export/findings) and confirm no full secret appears in the JSON.
28. On /ci click each sample log and analyse it; confirm categories docker_build, failing_test, lint_error and
    dependency_install. On /errors paste the traceback from step 15.
29. On /settings confirm the LLM and GitHub status match "devguard auth status" and that keys are masked.
    On /github check the token and analyse the latest failed run of the test repository.
30. Stop the server.

PART H - Clean up and report
31. Uninstall the hook (devguard init --uninstall-hook), then remove the test repo with
    gh repo delete <owner>/shopflow-demo-devguard-test --yes (ask me first), and remind me to revoke the
    GitHub token and any LLM key used only for testing.
32. Finish E2E_REPORT.md with a summary table: check number, feature, expected, actual, PASS/FAIL, and a
    list of every bug or confusing message found, with the exact command to reproduce it.
```

---

## What a good run looks like
- Steps 6, 10 (after fix), 11, 12 and 13 (after baseline) exit 0; steps 8, 10 (before fix) and 13 (new key) exit 1.
- No output, report, SARIF/JSON file, PR comment or dashboard page ever shows a full fake secret.
- Step 14 says `failing_test`, not `dependency_install`, and reports one redacted secret.
- Steps 22 and 23 leave exactly one DevGuard comment per PR even after re-running.
