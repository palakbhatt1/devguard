# DevGuard: step-by-step setup and test tutorial

This walks you through adding DevGuard to **any** project and checking that every feature works.
Commands are for **Windows PowerShell**; macOS/Linux equivalents are noted where they differ.
Every step below was run on a fresh project during development.

> The fake keys used in this tutorial (`AKIAQWERTYUIOPASDFGH`, etc.) are random strings in a real
> key *format*. They are not real credentials. Never paste real keys into test files.

---

## 0. Prerequisites
- Python **3.11 or newer** (`py -0` lists installed versions on Windows)
- Git
- Optional: a GitHub account (for the GitHub features) and a Gemini/OpenAI key (for AI explanations)

## 1. Install DevGuard into your project

Open a terminal in the project you want to protect (any language, it only needs to be a folder; git is needed for the hook).

```powershell
cd C:\path\to\your-project
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1          # macOS/Linux: source .venv/bin/activate
```

Install DevGuard (pick one):

```powershell
# from the local checkout (works today)
pip install C:\Users\Shivin\Desktop\projects\devguard

# from GitHub, once the branch is pushed/merged
pip install git+https://github.com/palakbhatt1/devguard
```

Check it:

```powershell
devguard version        # -> 0.2.0
devguard --help
```

> If PowerShell blocks `Activate.ps1`, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once,
> or call the tool directly as `.\.venv\Scripts\devguard`.

## 2. Set it up in the project

```powershell
git init                # skip if the project is already a git repo
devguard init --action
```

This creates:
- `.git/hooks/pre-commit` - blocks commits that add real secrets
- `.devguardignore` - glob patterns of files to skip
- `.github/workflows/devguard.yml` - GitHub Action (only with `--action`)

Check the setup:

```powershell
devguard doctor
```

All rows should say `ok`, except the two optional key rows.

## 3. First scan

```powershell
devguard scan .
```

- `[OK] Clean!` and exit code `0` means no secrets were found.
- A table and exit code `1` means real secrets were found (the CI build/commit fails).
- Exit code `2` means a usage error (for example a wrong path).

Check the exit code in PowerShell with `$LASTEXITCODE`.

## 4. Test that a leaked key is caught and the commit is blocked

```powershell
Set-Content settings.py 'AWS_KEY = "AKIAQWERTYUIOPASDFGH"'
devguard scan .                         # finds "AWS Access Key ID  settings.py:1  AKIA****DFGH"
git add settings.py
git commit -m "test leak"               # BLOCKED by the hook: "[ALERT] 1 real secret(s) found"
```

Note that the output shows only `AKIA****DFGH`; the full value is never printed.

Now fix it the right way and commit again:

```powershell
Set-Content settings.py 'import os; AWS_KEY = os.environ["AWS_KEY"]'
git add settings.py
git commit -m "read key from env"       # succeeds: "[OK] Clean!"
```

The hook only checks lines you **add**, so old code does not block new commits.

## 5. Handle false positives and old leaks

| Situation | What to do |
|---|---|
| One line is a test fixture | Add `# devguard:ignore` at the end of the line |
| A whole folder is fixtures/docs | Add a line like `tests/fixtures/` to `.devguardignore` |
| Old leaks you can't fix today | `devguard baseline .` - only **new** secrets fail from now on |

Try it:

```powershell
Set-Content fixture.py 'TEST_KEY = "AKIAZXCVBNMLKJHGFDSA"  # devguard:ignore'
devguard scan .                         # clean

Set-Content legacy.py 'TOKEN = "ghp_aB3dE5gH7jK9mN1pQ3sT5vW7yZ0bC2dE4fG6"'
devguard scan .                         # exit 1
devguard baseline .                     # writes .devguard-baseline.json (hashes only, no secrets)
devguard scan .                         # clean
```

Remember: a baseline hides a leak, it does not fix it. Rotate any real key.

## 6. Machine-readable reports

```powershell
devguard scan . -f json                  # JSON on stdout
devguard scan . -f sarif -o results.sarif   # for GitHub code scanning
devguard scan . -f github                # ::error annotations for GitHub Actions
devguard scan . --include-placeholders   # also list values judged to be placeholders
```

## 7. Enter your API keys (optional)

Keys are typed into a **hidden prompt**, checked with a test call, and saved in
`%USERPROFILE%\.devguard\config.toml` (owner-only). They are never stored in your project.

### LLM key (AI explanations)
Get a Gemini key from Google AI Studio, or use an OpenAI key, or a local Ollama.

```powershell
devguard auth llm --provider gemini          # asks for the key
devguard auth llm --provider openai --model gpt-4o-mini
devguard auth llm --provider ollama --model llama3   # local, no key
```

### GitHub token
Create a fine-grained token (GitHub -> Settings -> Developer settings -> Personal access tokens) for
the repositories you want, with **Contents: Read**, **Pull requests: Read and write**,
**Issues: Read and write** (for comments) and **Actions: Read**. A classic token with `repo` also works.

```powershell
devguard auth github                          # validates the token against GitHub
devguard auth status                          # shows masked values and where they come from
devguard auth logout github                   # remove it again (github | llm | all)
```

Precedence: environment variables (`GITHUB_TOKEN`, `LLM_API_KEY`, `LLM_PROVIDER`, `LLM_MODEL`) >
project `.env` > the saved file. With no LLM key, everything still works using rules only, and
DevGuard says so instead of inventing an "AI" answer.

## 8. Test the GitHub integration

Use a **test repository you own**.

```powershell
devguard github check                                    # "Token valid - authenticated as <you>"

# Scan a whole repository snapshot from GitHub
devguard github scan-repo YOUR_USER/YOUR_REPO

# Pull-request scan: on a branch, commit a FAKE key (use --no-verify to skip your own hook),
# push it, open a PR, then:
devguard github scan-pr YOUR_USER/YOUR_REPO 1 --comment
#   -> a "DevGuard secret scan" comment appears on PR #1. Run it again: the same comment is updated.

# CI analysis: make a workflow fail (e.g. a failing test), then:
devguard github ci YOUR_USER/YOUR_REPO                   # analyses the latest failed run
devguard github ci YOUR_USER/YOUR_REPO --run-id 123456 --comment-pr 1
```

Inside the repo folder you can leave out `YOUR_USER/YOUR_REPO`; it is read from `git remote origin`.

## 9. Turn on the GitHub Action

`devguard init --action` already wrote `.github/workflows/devguard.yml`; it installs DevGuard from
GitHub (`pip install git+https://github.com/palakbhatt1/devguard`), so make sure your DevGuard changes are pushed there.

Commit and push. On every pull request the Action scans the repository, shows inline annotations
on the diff, and on failure posts a comment (it uses the built-in `GITHUB_TOKEN`; no setup needed).

## 10. CI logs, tracebacks and code questions

```powershell
# Analyse a CI log (download one from a run, or use a sample)
devguard ci-analyze build.log
Get-Content build.log | devguard ci-analyze -

# Explain a Python traceback
python my_script.py 2> traceback.txt
devguard explain traceback.txt

# Ask about the codebase
devguard ask "where is the database connection configured?"
```

`ci-analyze` prints how many secrets were redacted from the log before analysis.

## 11. Web dashboard

```powershell
devguard serve                 # http://127.0.0.1:8000  (use --port 8080 to change)
```

Open:
- `http://127.0.0.1:8000/dashboard` - secret scanner (enter a folder path, click **Scan Path**)
- `/ci` - CI analyzer (click a sample log button, then analyse)
- `/errors` - error explainer
- `/rag` - ask about the code
- `/evaluation` - benchmark results (only meaningful inside the DevGuard repository)

Stop it with `Ctrl+C`.

## 12. Run DevGuard's own tests (inside the DevGuard repository)

```powershell
cd C:\Users\Shivin\Desktop\projects\devguard
py -3.12 -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
pytest -q                                     # 47 tests, offline, no keys needed

pip install detect-secrets matplotlib
python eval\paper_experiments.py              # regenerates eval\paper_results.json
python paper\make_figures.py                  # redraws all paper figures
python paper\check_paper.py                   # citations, labels, word counts
```

## 13. Remove DevGuard from a project

```powershell
devguard init --uninstall-hook
pip uninstall devguard
Remove-Item .devguardignore, .devguard-baseline.json, .github\workflows\devguard.yml -ErrorAction SilentlyContinue
```

## Troubleshooting

| Problem | Fix |
|---|---|
| `devguard` not found | Activate the venv, or run `.\.venv\Scripts\devguard` |
| Commit not blocked | `devguard doctor`; re-run `devguard init` (use `--force` if another hook exists) |
| Hook says "devguard not found on PATH - skipping" | Commit from a terminal where the venv is active |
| `GitHub rejected the token (401)` | Token expired or mistyped: `devguard auth github` again |
| `403 ... lack the required scope` | Add the permissions listed in step 7 |
| Real secret reported as "Placeholder" | Its value contains a placeholder word (e.g. `12345678`, `xxxx`, `your_token`) |
| "No LLM configured" | Normal without a key; run `devguard auth llm` to enable AI text |
