"""Reproducible experiments for the DevGuard paper (no network, no LLM, no API key needed).

Usage:  python eval/paper_experiments.py            -> writes eval/paper_results.json

Everything is generated from integer seeds, so results are exactly reproducible.
Requires the optional baseline dependency:  pip install detect-secrets
"""
from __future__ import annotations

import json
import os
import platform
import random
import re
import statistics
import string
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from devguard.engines.ci import classify_ci_failure_rules, clean_ci_log  # noqa: E402
from devguard.engines.ci.log_cleaner import strip_noise  # noqa: E402
from devguard.engines.secrets import SecretScanner  # noqa: E402
from devguard.engines.secrets.allowlist import is_known_placeholder  # noqa: E402
from devguard.engines.secrets.entropy import shannon_entropy  # noqa: E402
from devguard.engines.secrets.redact import redact_secrets  # noqa: E402
from devguard.engines.secrets.rules import SECRET_RULES  # noqa: E402

SEEDS = [1, 2, 3, 4, 5]
N_FILES, LINES_PER_FILE = 60, 35
POS_RATE, HARDNEG_RATE = 0.04, 0.12
OUT = Path(__file__).resolve().parent / "paper_results.json"

ALNUM = string.ascii_letters + string.digits
B64 = ALNUM + "+/"
URLSAFE = ALNUM + "_-"
HEX = "0123456789abcdef"


def rs(rng, alphabet, n):
    return "".join(rng.choice(alphabet) for _ in range(n))


# --------------------------------------------------------------------------------------
# E1: secret-detection corpus
# --------------------------------------------------------------------------------------
def make_secret(rng, kind):
    """Return the secret-bearing source line for ``kind`` (always a true positive)."""
    if kind == "aws_key":
        v = "AKIA" + rs(rng, string.ascii_uppercase + string.digits, 16)
        return rng.choice([f'aws_key = "{v}"', f"AWS_ACCESS_KEY_ID={v}", f"  access_key_id: {v}"])
    if kind == "aws_secret":
        return f'aws_secret_access_key = "{rs(rng, B64, 40)}"'
    if kind == "github":
        v = "ghp_" + rs(rng, ALNUM, 36)
        return rng.choice([f'GITHUB_TOKEN = "{v}"', f"export GH_TOKEN={v}", f'  - run: git clone https://x:{v}@github.com/o/r'])
    if kind == "google":
        return f'const apiUrl = "https://maps.example.com/?key=AIza{rs(rng, URLSAFE, 35)}";'
    if kind == "stripe":
        return f'stripe.api_key = "sk_live_{rs(rng, ALNUM, 24)}"'
    if kind == "slack":
        return f'SLACK_BOT = "xoxb-{rs(rng, string.digits, 11)}-{rs(rng, string.digits, 12)}-{rs(rng, ALNUM, 24)}"'
    if kind == "jwt":
        h = "eyJ" + rs(rng, URLSAFE, 20)
        return f'Authorization = "Bearer {h}.eyJ{rs(rng, URLSAFE, 40)}.{rs(rng, URLSAFE, 43)}"'
    if kind == "openai":
        return f'client = OpenAI(api_key="sk-{rs(rng, ALNUM, 48)}")'
    if kind == "sendgrid":
        return f'SENDGRID = "SG.{rs(rng, URLSAFE, 22)}.{rs(rng, URLSAFE, 43)}"'
    if kind == "npm":
        return f"//registry.npmjs.org/:_authToken=npm_{rs(rng, ALNUM, 36)}"
    if kind == "dburl":
        return f'DATABASE_URL = "postgres://app:{rs(rng, ALNUM, 14)}@db.internal:5432/prod"'
    if kind == "privkey":
        return "-----BEGIN RSA PRIVATE KEY-----"
    if kind == "generic_hex":
        return rng.choice(
            [f'api_key = "{rs(rng, HEX, 32)}"', f"secret: '{rs(rng, ALNUM, 28)}'", f'"token": "{rs(rng, URLSAFE, 36)}"']
        )
    if kind == "weak_password":  # human-chosen, low entropy: a deliberately hard positive
        word = rng.choice(["Summer", "Welcome", "Dragon", "Monkey", "Winter", "Passw0rd", "Sunshine"])
        return f'password = "{word}{rng.randint(1990, 2025)}!"'
    raise ValueError(kind)


SECRET_KINDS = ["aws_key", "aws_secret", "github", "google", "stripe", "slack", "jwt", "openai",
                "sendgrid", "npm", "dburl", "privkey", "generic_hex", "weak_password"]


def make_hard_negative(rng):
    """Lines that look credential-like but are not secrets."""
    uuid = "-".join(rs(rng, HEX, n) for n in (8, 4, 4, 4, 12))
    choices = [
        f'request_id = "{uuid}"',
        f'commit = "{rs(rng, HEX, 40)}"',
        f"checksum: sha256:{rs(rng, HEX, 64)}",
        f'icon = "data:image/png;base64,{rs(rng, B64, 90)}"',
        'api_key = "your_api_key_here"',
        'password = "changeme"',
        'token = "xxxxxxxxxxxxxxxx"',
        'secret = "<INSERT_SECRET_HERE>"',
        'api_key = "your_token_goes_here_12345678"',
        'password = os.environ["DB_PASSWORD"]',
        "token = get_token_from_vault()",
        'secret = "prod/db/credentials"',
        f'integrity = "sha512-{rs(rng, B64, 60)}"',
        f'cache_key = "build-{rs(rng, HEX, 24)}"',
        'password_field = "password"',
    ]
    return rng.choice(choices)


NEUTRAL = [
    "def {a}(x, y):", "    return x + y * {n}", "import os, sys", "for i in range({n}):", "    print(i)",
    "class {A}Service:", "    def __init__(self):", "        self.{a} = None", "# TODO: refactor {a}",
    "const {a} = require('{a}');", "function {a}() {{ return {n}; }}", "if (x > {n}) {{ x -= 1; }}",
    "total = sum(item.price for item in cart)", "logger.info('started %s', name)", "return jsonify(result)",
    "SELECT * FROM users WHERE id = {n};", "version: '{n}.0'", "name: build-{a}", "  - run: make test",
    "timeout = {n}", "retries = {n}", "host = 'localhost'", "port = {n}", "enabled = True",
]
WORDS = ["alpha", "bravo", "cache", "delta", "engine", "filter", "gamma", "handler", "index", "loader"]


def neutral_line(rng):
    a = rng.choice(WORDS)
    return rng.choice(NEUTRAL).format(a=a, A=a.capitalize(), n=rng.randint(1, 500))


def make_corpus(seed):
    """Return a list of files; each file is a list of (text, label, category)."""
    rng = random.Random(seed)
    files = []
    for _ in range(N_FILES):
        lines = []
        for _ in range(LINES_PER_FILE):
            r = rng.random()
            if r < POS_RATE:
                kind = rng.choice(SECRET_KINDS)
                lines.append((make_secret(rng, kind), 1, kind))
            elif r < POS_RATE + HARDNEG_RATE:
                lines.append((make_hard_negative(rng), 0, "hard_negative"))
            else:
                lines.append((neutral_line(rng), 0, "neutral"))
        files.append(lines)
    return files


# --------------------------------------------------------------------------------------
# Detectors: each takes the file text and returns the set of 1-based flagged line numbers
# --------------------------------------------------------------------------------------
def det_regex_only(text):
    flagged = set()
    for i, line in enumerate(text.splitlines(), 1):
        if any(rule.pattern.search(line) for rule in SECRET_RULES):
            flagged.add(i)
    return flagged


TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_\-]{20,}")


def det_entropy_only(text):
    """Classic high-entropy-string detector (thresholds as in early truffleHog: 4.5 base64, 3.0 hex)."""
    flagged = set()
    for i, line in enumerate(text.splitlines(), 1):
        for tok in TOKEN_RE.findall(line):
            ent = shannon_entropy(tok)
            if (all(c in HEX for c in tok.lower()) and ent > 3.0) or ent > 4.5:
                flagged.add(i)
                break
    return flagged


def det_devguard(text):
    return {f.line_number for f in SecretScanner().scan_text(text) if f.is_real_secret}


def det_variant(text, use_entropy=True, use_allowlist=True, rules=None):
    """Re-implementation of the scanner with individual components switched off (ablation)."""
    rules = SECRET_RULES if rules is None else rules
    flagged = set()
    for i, line in enumerate(text.splitlines(), 1):
        spans = []
        for rule in rules:
            for m in rule.pattern.finditer(line):
                g = 1 if m.groups() else 0
                span = m.span(g)
                if any(span[0] < e and s < span[1] for s, e in spans):
                    continue
                raw = m.group(g)
                if use_entropy and rule.min_entropy > 0 and shannon_entropy(raw) < rule.min_entropy:
                    continue
                spans.append(span)
                if use_allowlist and is_known_placeholder(raw):
                    continue
                flagged.add(i)
    return flagged


def make_detect_secrets():
    from detect_secrets import SecretsCollection
    from detect_secrets.settings import default_settings

    def det(path):
        sc = SecretsCollection()
        with default_settings():
            sc.scan_file(path)
        return {s.line_number for secrets in sc.data.values() for s in secrets}

    return det


def prf(tp, fp, fn, tn):
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * p * r / (p + r) if p + r else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return {"precision": p * 100, "recall": r * 100, "f1": f1 * 100, "fpr": fpr * 100}


def mean_std(xs):
    return {"mean": statistics.mean(xs), "std": statistics.stdev(xs) if len(xs) > 1 else 0.0}


def evaluate_detector(files, detector, file_based=False, tmpdir=None):
    tp = fp = fn = tn = 0
    per_cat = {}
    for fi, lines in enumerate(files):
        text = "\n".join(t for t, _, _ in lines) + "\n"
        if file_based:
            path = os.path.join(tmpdir, f"f{fi}.txt")
            Path(path).write_text(text, encoding="utf-8")
            flagged = detector(path)
        else:
            flagged = detector(text)
        for idx, (_, label, cat) in enumerate(lines, 1):
            hit = idx in flagged
            if label and hit:
                tp += 1
            elif label and not hit:
                fn += 1
            elif not label and hit:
                fp += 1
            else:
                tn += 1
            if label:
                d = per_cat.setdefault(cat, [0, 0])
                d[0] += int(hit)
                d[1] += 1
    return {**prf(tp, fp, fn, tn), "tp": tp, "fp": fp, "fn": fn, "tn": tn}, per_cat


def run_e1():
    ds = make_detect_secrets()
    systems = {
        "Regex only": ("fn", det_regex_only),
        "Entropy only": ("fn", det_entropy_only),
        "detect-secrets": ("file", ds),
        "DevGuard": ("fn", det_devguard),
    }
    ablations = {
        "DevGuard (full)": lambda t: det_variant(t),
        "- entropy filter": lambda t: det_variant(t, use_entropy=False),
        "- placeholder allowlist": lambda t: det_variant(t, use_allowlist=False),
        "- provider rules (generic only)": lambda t: det_variant(
            t, rules=[r for r in SECRET_RULES if r.name == "Generic Secret Assignment"]),
        "- generic rule (provider only)": lambda t: det_variant(
            t, rules=[r for r in SECRET_RULES if r.name != "Generic Secret Assignment"]),
    }
    res = {s: {"precision": [], "recall": [], "f1": [], "fpr": []} for s in systems}
    abl = {s: {"precision": [], "recall": [], "f1": [], "fpr": []} for s in ablations}
    cat_hits = {}
    counts = {"lines": 0, "positives": 0, "hard_negatives": 0}
    with tempfile.TemporaryDirectory() as tmp:
        for seed in SEEDS:
            files = make_corpus(seed)
            counts["lines"] += sum(len(f) for f in files)
            counts["positives"] += sum(l for f in files for _, l, _ in f)
            counts["hard_negatives"] += sum(1 for f in files for _, _, c in f if c == "hard_negative")
            for name, (mode, det) in systems.items():
                m, per_cat = evaluate_detector(files, det, file_based=(mode == "file"), tmpdir=tmp)
                for k in res[name]:
                    res[name][k].append(m[k])
                if name == "DevGuard":
                    for c, (h, n) in per_cat.items():
                        d = cat_hits.setdefault(c, [0, 0])
                        d[0] += h
                        d[1] += n
            for name, det in ablations.items():
                m, _ = evaluate_detector(files, det)
                for k in abl[name]:
                    abl[name][k].append(m[k])
            # fidelity check: ablation "full" replica must equal the shipped scanner
            for lines in files[:5]:
                text = "\n".join(t for t, _, _ in lines) + "\n"
                assert det_variant(text) == det_devguard(text), "ablation replica diverged from SecretScanner"
    return {
        "systems": {s: {k: mean_std(v) for k, v in d.items()} for s, d in res.items()},
        "ablation": {s: {k: mean_std(v) for k, v in d.items()} for s, d in abl.items()},
        "per_seed": res,
        "recall_by_type": {c: 100.0 * h / n for c, (h, n) in sorted(cat_hits.items())},
        "corpus": counts,
    }


# --------------------------------------------------------------------------------------
# E1b: scalability
# --------------------------------------------------------------------------------------
def run_scalability():
    ds = make_detect_secrets()
    base = []
    seed = 100
    while sum(len(f) for f in base) < 50_000:
        base.extend(make_corpus(seed))
        seed += 1
    all_lines = [t for f in base for t, _, _ in f]
    sizes = [1_000, 5_000, 20_000, 50_000]
    out = {"sizes": sizes, "DevGuard": [], "Regex only": [], "detect-secrets": []}
    with tempfile.TemporaryDirectory() as tmp:
        for n in sizes:
            text = "\n".join(all_lines[:n]) + "\n"
            path = os.path.join(tmp, f"s{n}.txt")
            Path(path).write_text(text, encoding="utf-8")
            for name, fn in (("DevGuard", lambda: det_devguard(text)), ("Regex only", lambda: det_regex_only(text)),
                             ("detect-secrets", lambda: ds(path))):
                times = []
                for _ in range(3):
                    t0 = time.perf_counter()
                    fn()
                    times.append(time.perf_counter() - t0)
                out[name].append(mean_std(times))
    return out


# --------------------------------------------------------------------------------------
# E2: CI log analysis
# --------------------------------------------------------------------------------------
CATS = ["dependency_install", "failing_test", "lint_error", "docker_build", "missing_secret", "timeout", "unknown"]
PKGS = ["requests", "numpy", "pandas", "flask", "django", "pytest", "click", "pydantic", "httpx", "rich"]


def ts(rng, t):
    return f"2025-03-04T10:{(t // 60) % 60:02d}:{t % 60:02d}.{rng.randint(1000000, 9999999)}Z "


def step_install_ok(rng):
    n = rng.randint(30, 160)
    lines = ["##[group]Run pip install -r requirements.txt"]
    for _ in range(n):
        p = rng.choice(PKGS)
        lines.append(rng.choice([
            f"Collecting {p}=={rng.randint(1, 4)}.{rng.randint(0, 20)}.{rng.randint(0, 9)}",
            f"  Downloading {p}-1.{rng.randint(0, 9)}-py3-none-any.whl ({rng.randint(20, 900)} kB)",
            f"\x1b[32m   ━━━━━━━━━━━━━━━━━━━━ {rng.randint(1, 9)}.{rng.randint(0, 9)}/9.9 MB\x1b[0m",
            f"Requirement already satisfied: {p} in /opt/hostedtoolcache/Python/3.12.1/x64/lib/python3.12/site-packages",
        ]))
    lines += ["Successfully installed " + " ".join(rng.sample(PKGS, 4)), "##[endgroup]"]
    return lines


def step_lint_ok(rng):
    return ["##[group]Run ruff check .", "All checks passed!", "##[endgroup]"]


def step_test_ok(rng):
    n = rng.randint(20, 300)
    lines = ["##[group]Run pytest -q"]
    lines += [f"tests/test_{rng.choice(WORDS)}.py " + "." * rng.randint(5, 40) + f" [{rng.randint(1, 100)}%]" for _ in range(n)]
    lines += [f"=== {rng.randint(50, 900)} passed in {rng.randint(3, 90)}.{rng.randint(0, 9)}s ===", "##[endgroup]"]
    return lines


def step_docker_ok(rng):
    return ["##[group]Run docker build -t app:ci .", "Step 1/6 : FROM python:3.12-slim",
            f"Successfully built {rs(rng, HEX, 12)}", "##[endgroup]"]


def failing_step(rng, cat):
    """Return (step lines without error marker, error text)."""
    if cat == "dependency_install":
        p = rng.choice(PKGS)
        body = ["##[group]Run pip install -r requirements.txt", f"Collecting {p}==9.{rng.randint(0, 9)}.{rng.randint(0, 9)}",
                f"ERROR: Could not find a version that satisfies the requirement {p}==9.9.9 (from versions: none)",
                "ERROR: No matching distribution found for " + p]
    elif cat == "failing_test":
        body = ["##[group]Run pytest -q"] + [f"tests/test_{rng.choice(WORDS)}.py " + "." * rng.randint(5, 30)
                                              for _ in range(rng.randint(10, 250))]
        body += ["=================================== FAILURES ===================================",
                 f"_____ test_{rng.choice(WORDS)} _____", "E   AssertionError: assert 500 == 200",
                 f"FAILED tests/test_{rng.choice(WORDS)}.py::test_status - AssertionError: assert 500 == 200"]
    elif cat == "lint_error":
        body = ["##[group]Run ruff check ."] + [f"app/{rng.choice(WORDS)}.py:{rng.randint(1, 300)}:1: F401 'os' imported but unused"
                                               for _ in range(rng.randint(1, 8))] + ["Found errors."]
    elif cat == "docker_build":
        body = ["##[group]Run docker build -t app:ci .", "Step 3/6 : RUN apt-get update && apt-get install -y gcc",
                "The command '/bin/sh -c apt-get update && apt-get install -y gcc' returned a non-zero code: 100"]
    elif cat == "missing_secret":
        body = ["##[group]Run ./deploy.sh", "Deploying to production...",
                rng.choice(["Error: secret not found: DEPLOY_KEY", "curl: (22) The requested URL returned error: 401 Unauthorized",
                            "Error: missing required environment variable API_TOKEN"])]
    elif cat == "timeout":
        body = ["##[group]Run ./integration.sh", "Waiting for service to become healthy..."] + ["Waiting..."] * rng.randint(5, 60)
        body.append("The job running on runner GitHub Actions 12 has exceeded the maximum execution time of 360 minutes.")
        return body, "The operation was canceled."
    else:  # unknown: out-of-memory kill, no category keyword
        body = ["##[group]Run ./build.sh", "Compiling module " + rng.choice(WORDS), "Killed"]
        return body, "Process completed with exit code 137."
    return body, "Process completed with exit code 1."


LEAK_KINDS = ["aws_key", "github", "jwt", "dburl", "stripe", "slack"]


def make_ci_log(rng, cat, marked, leak):
    pre = [step_install_ok, step_lint_ok, step_test_ok, step_docker_ok]
    order = {"dependency_install": 0, "lint_error": 1, "failing_test": 2, "docker_build": 3}
    k = order.get(cat, 4)
    lines = ["##[group]Run actions/checkout@v4", "Syncing repository: org/app", "##[endgroup]",
             "##[group]Run actions/setup-python@v5", "Successfully set up CPython (3.12.1)", "##[endgroup]"]
    secret = None
    if leak:
        kind = rng.choice(LEAK_KINDS)
        line = make_secret(rng, kind)
        secret = line.split("=", 1)[-1].strip(" \"'") if kind in ("aws_key", "github") else line
        # reduce to just the secret value by re-extracting with its own rule
        for rule in SECRET_RULES:
            m = rule.pattern.search(line)
            if m:
                secret = m.group(1) if m.groups() else m.group(0)
                break
        lines += ["##[group]Run env", f"DEBUG_ENV: {line}", "##[endgroup]"]
    for i in range(min(k, 4)):
        lines += pre[i](rng)
    body, err = failing_step(rng, cat)
    lines += body + [f"##[error]{err}", "##[endgroup]"]
    if not marked:
        lines = [re.sub(r"^##\[(group|error)\]", "$ ", l) for l in lines if "##[endgroup]" not in l]
    out = []
    for t, l in enumerate(lines):
        out.append(ts(rng, t) + l if rng.random() < 0.95 else l)
    return "\n".join(out) + "\n", secret


def tokens(text):
    return len(text) / 4.0  # chars/4 approximation of LLM tokens


def run_e2():
    arms = {
        "A. Whole raw log, whole-log rules": lambda raw: classify_ci_failure_rules(raw, segment_aware=False),
        "B. Truncated log, whole-log rules (original)": lambda raw: classify_ci_failure_rules(clean_ci_log(raw), segment_aware=False),
        "C. Truncated log, failing-step rules": lambda raw: classify_ci_failure_rules(clean_ci_log(raw), segment_aware=True),
        "D. Stripped full log, whole-log rules": lambda raw: classify_ci_failure_rules(strip_noise(raw), segment_aware=False),
        "E. Stripped full log, failing-step rules (DevGuard)": lambda raw: classify_ci_failure_rules(strip_noise(raw), segment_aware=True),
    }
    acc = {a: [] for a in arms}
    acc_marked = {a: [] for a in arms}
    acc_unmarked = {a: [] for a in arms}
    tok = {"raw": [], "cleaned": [], "cleaned_redacted": []}
    leak = {"raw log sent as-is": [], "truncated log (original)": [], "truncated + redacted (DevGuard)": []}
    redaction_recall, false_redactions = [], []
    by_len = []  # (raw tokens, reduction %) points across all seeds
    n_logs = 0
    for seed in SEEDS:
        rng = random.Random(1000 + seed)
        correct = {a: 0 for a in arms}
        cm = {a: [0, 0] for a in arms}
        cu = {a: [0, 0] for a in arms}
        total = 0
        sent = {"raw": 0.0, "cleaned": 0.0, "red": 0.0}
        leaked = {"raw": 0, "trunc": 0, "red": 0}
        n_secrets = 0
        redacted_ok = 0
        clean_logs = false_red = 0
        for cat in CATS:
            for j in range(8):
                marked = j < 6  # 75 % GitHub-style logs with ##[group] markers, 25 % plain logs
                has_leak = (j % 5 == 0)
                raw, secret = make_ci_log(rng, cat, marked, has_leak)
                total += 1
                for a, fn in arms.items():
                    ok = fn(raw) == cat
                    correct[a] += ok
                    tgt = cm if marked else cu
                    tgt[a][0] += ok
                    tgt[a][1] += 1
                cleaned = clean_ci_log(raw)
                red, n_red = redact_secrets(cleaned)
                sent["raw"] += tokens(raw)
                sent["cleaned"] += tokens(cleaned)
                sent["red"] += tokens(red)
                by_len.append((tokens(raw), 100 * (1 - tokens(red) / tokens(raw))))
                if secret:
                    n_secrets += 1
                    leaked["raw"] += secret in raw
                    leaked["trunc"] += secret in cleaned
                    leaked["red"] += secret in red
                    redacted_ok += secret not in red
                else:
                    clean_logs += 1
                    false_red += n_red > 0
        n_logs += total
        for a in arms:
            acc[a].append(100.0 * correct[a] / total)
            acc_marked[a].append(100.0 * cm[a][0] / max(cm[a][1], 1))
            acc_unmarked[a].append(100.0 * cu[a][0] / max(cu[a][1], 1))
        tok["raw"].append(sent["raw"] / total)
        tok["cleaned"].append(sent["cleaned"] / total)
        tok["cleaned_redacted"].append(sent["red"] / total)
        leak["raw log sent as-is"].append(100.0 * leaked["raw"] / n_secrets)
        leak["truncated log (original)"].append(100.0 * leaked["trunc"] / n_secrets)
        leak["truncated + redacted (DevGuard)"].append(100.0 * leaked["red"] / n_secrets)
        redaction_recall.append(100.0 * redacted_ok / n_secrets)
        false_redactions.append(100.0 * false_red / clean_logs)
    # sanity check on the small labelled snippet set that ships with the repository
    import csv
    snippets = list(csv.DictReader(open(Path(__file__).parent / "datasets" / "ci_logs" / "labels.csv", encoding="utf-8")))
    ok_old = ok_new = 0
    for r in snippets:
        raw = r["sample_log_snippet"].replace("\\n", "\n")
        ok_old += classify_ci_failure_rules(raw, segment_aware=False) == r["expected_category"]
        ok_new += classify_ci_failure_rules(raw, segment_aware=True) == r["expected_category"]
    return {
        "accuracy": {a: mean_std(v) for a, v in acc.items()},
        "accuracy_marked": {a: mean_std(v) for a, v in acc_marked.items()},
        "accuracy_unmarked": {a: mean_std(v) for a, v in acc_unmarked.items()},
        "tokens_per_log": {k: mean_std(v) for k, v in tok.items()},
        "token_reduction_pct": mean_std([100 * (1 - c / r) for r, c in zip(tok["raw"], tok["cleaned_redacted"])]),
        "leak_rate_pct": {k: mean_std(v) for k, v in leak.items()},
        "redaction_recall_pct": mean_std(redaction_recall),
        "false_redaction_rate_pct": mean_std(false_redactions),
        "reduction_vs_length": by_len,
        "n_logs": n_logs,
        "snippet_sanity": {"n": len(snippets), "original_rules": ok_old, "failing_step_rules": ok_new},
    }


def main():
    print("E1: secret detection ...", flush=True)
    e1 = run_e1()
    print("E1b: scalability ...", flush=True)
    sc = run_scalability()
    print("E2: CI log analysis ...", flush=True)
    e2 = run_e2()
    import detect_secrets
    meta = {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "processor": platform.processor(),
        "detect_secrets": getattr(detect_secrets, "__version__", "1.5.0"),
        "seeds": SEEDS,
        "files_per_corpus": N_FILES,
        "lines_per_file": LINES_PER_FILE,
        "positive_rate": POS_RATE,
        "hard_negative_rate": HARDNEG_RATE,
    }
    OUT.write_text(json.dumps({"meta": meta, "e1": e1, "scalability": sc, "e2": e2}, indent=2), encoding="utf-8")
    print(f"Wrote {OUT}")
    for s, d in e1["systems"].items():
        print(f"{s:16s} P={d['precision']['mean']:.1f}±{d['precision']['std']:.1f} R={d['recall']['mean']:.1f}±{d['recall']['std']:.1f} "
              f"F1={d['f1']['mean']:.1f}±{d['f1']['std']:.1f} FPR={d['fpr']['mean']:.1f}±{d['fpr']['std']:.1f}")
    for a, d in e2["accuracy"].items():
        print(f"{a:55s} {d['mean']:.1f}±{d['std']:.1f}")


if __name__ == "__main__":
    main()
