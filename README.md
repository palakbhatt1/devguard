# DevGuard

Drop-in **application-security and CI assistant** for any project: secret scanning (working tree, staged changes
*and git history*), dependency vulnerability checks, organisation-wide monitoring with Slack alerts, CI failure
analysis and error explanation, with a **GitHub integration**. It works offline with deterministic rules; add an LLM
API key only if you want AI explanations.

- Blocks commits that contain hard-coded secrets (git pre-commit hook, installed with one command)
- Scans pull requests and whole GitHub repositories, and comments on the PR (one comment, updated in place)
- Analyzes failed GitHub Actions runs and explains why they failed
- **Finds secrets buried in git history** (even deleted ones) and prints a rotate -> remove -> purge plan
- **Checks dependencies against OSV.dev** (PyPI, npm, Go, crates.io, RubyGems, Packagist) - no API key needed
- **Monitors a whole GitHub organisation**: risk-ranked report of every repository, daily schedule, Slack alerts
- **Never sends raw secrets to an LLM or a PR comment**: everything is masked first (`AKIA****CDEF`)
- Machine-readable output: JSON, SARIF (GitHub code scanning) and workflow annotations

## Install

```bash
pip install ai-devguard            # the command is still: devguard
# latest from GitHub: pip install git+https://github.com/palakbhatt1/devguard@main
cd your-project
devguard init            # pre-commit hook + .devguardignore   (add --action for a GitHub Action)
devguard scan .          # scan the working tree
```

Requires Python 3.11+.

## Enter your API keys (stored once, hidden prompt)

```bash
devguard auth github     # GitHub personal access token (validated against the API)
devguard auth llm        # provider (gemini | openai | ollama), model, API key (test call, optional)
devguard auth status     # shows masked values; devguard auth logout removes them
```

Keys are saved to `~/.devguard/config.toml` (owner-only permissions). Precedence: environment variables
(`GITHUB_TOKEN`, `LLM_API_KEY`, `LLM_PROVIDER`, `LLM_MODEL`) > project `.env` > the user file.
Without an LLM key everything still works in rule-based mode.

GitHub token scopes: classic `repo` (or fine-grained: Contents read, Pull requests write, Actions read).

## Everyday commands

| Command | What it does |
|---|---|
| `devguard scan [PATH]` | Scan files/dirs. `--staged` scans only added lines of staged changes. `-f json\|sarif\|github`, `-o FILE` |
| `devguard baseline` | Accept today's findings so only **new** secrets fail (`.devguard-baseline.json`) |
| `devguard init [--action] [--uninstall-hook]` | Set up hook, ignore file and optional GitHub Action |
| `devguard github scan-pr OWNER/REPO 42 --comment` | Scan the lines a PR adds and post/update a comment |
| `devguard github scan-repo OWNER/REPO` | Download a snapshot from GitHub and scan it |
| `devguard github ci [OWNER/REPO] --comment-pr 42` | Fetch the latest failed run, analyze it, comment on the PR |
| `devguard history [PATH]` | Secrets in **any commit** of git history + remediation plan. `--write-replacements FILE` for git-filter-repo |
| `devguard deps [PATH]` | Known vulnerabilities in dependencies (OSV.dev). `--fail-on any\|high\|critical\|none`, `-f json\|github` |
| `devguard github monitor ORG [--slack]` | Scan every repo of an org/user for secrets + vulnerable deps, rank by risk |
| `devguard auth slack` | Store a Slack incoming-webhook URL for alerts |
| `devguard init --monitor ORG` | Write a daily scheduled monitoring workflow |
| `devguard ci-analyze LOG` | Analyze a CI log file (or `-` for stdin) |
| `devguard explain TRACEBACK` | Explain a Python traceback |
| `devguard ask "question"` | Ask about the current codebase |
| `devguard doctor` / `status` / `serve` | Check setup / show config / run the web dashboard |

Exit codes: `0` clean, `1` real secrets found, `2` usage/runtime error.

### Silencing false positives
- Inline: add `devguard:ignore` to the line
- Files: add globs to `.devguardignore`
- Existing leaks you cannot fix today: `devguard baseline`

### pre-commit framework
```yaml
repos:
  - repo: https://github.com/palakbhatt1/devguard
    rev: main
    hooks:
      - id: devguard
```

### GitHub Action
`devguard init --action` writes `.github/workflows/devguard.yml`, which annotates the PR diff inline, checks
dependencies (fails on high/critical) and comments on failure. `--source` chooses what the workflow installs
(default: this repository's `main` branch; use `devguard==X` once on PyPI).

### Dashboard
`devguard serve` opens http://127.0.0.1:8000 with tabs for scanning, CI analysis, error explanation, code Q&A,
GitHub, **Security Center** (history, dependencies, org monitor, Slack) and Settings & Keys.

## How it protects your secrets
1. Detection output (text, JSON, SARIF, comments, baseline) contains **masked values only**.
2. CI logs, tracebacks, source excerpts and RAG chunks go through a **redaction guard** before any LLM call.
3. If the LLM is missing or fails, DevGuard says so and uses the rule-based result; it never invents an answer.
4. API keys are sent only in headers (never in URLs) and never appear in error messages.

## Project layout
```
devguard/            installable package (cli.py, engines/, github/, llm/, api/, web/)
tests/               pytest suite (46 tests, offline)
eval/                benchmarks; paper_experiments.py reproduces the paper's numbers
paper/               LaTeX paper, references.bib, figure generator
```

## Development
```bash
pip install -e ".[dev]"
pytest
python eval/paper_experiments.py     # needs: pip install detect-secrets matplotlib
python paper/make_figures.py
```

## Known limitations
- The generic secret rule does not match JSON-style `"token": "..."` lines, and human-chosen low-entropy passwords are not detected (see the paper's error analysis).
- Failing-step CI classification relies on GitHub Actions markers; plain logs fall back to a 60-line tail window.
- DevGuard does not verify whether a key is live and does not rewrite git history.
- The older `eval/run_experiments.py` benchmark only measures an LLM when a real key is configured (otherwise rule fallbacks, or canned heuristics with `LLM_PROVIDER=mock`); do not read its committed CSVs as LLM results.
