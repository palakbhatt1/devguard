"""Draw all paper figures from eval/paper_results.json (vector PDF + 300-dpi PNG).

Usage: python paper/make_figures.py [output_dir]
Default output_dir: C:\\Users\\Shivin\\Pictures\\idt  (also mirrored to paper/figures)
"""
import json
import shutil
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
RES = json.loads((ROOT / "eval" / "paper_results.json").read_text(encoding="utf-8"))
OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(r"C:\Users\Shivin\Pictures\idt")
OUT.mkdir(parents=True, exist_ok=True)
MIRROR = ROOT / "paper" / "figures"
MIRROR.mkdir(parents=True, exist_ok=True)

# Okabe-Ito colour-blind-safe palette
BLUE, ORANGE, GREEN, VERMIL, PURPLE, GREY, SKY, YELLOW = (
    "#0072B2", "#E69F00", "#009E73", "#D55E00", "#CC79A7", "#7A7A7A", "#56B4E9", "#F0E442")

plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["Times New Roman", "Liberation Serif", "DejaVu Serif"],
    "font.size": 9,
    "axes.titlesize": 9,
    "axes.labelsize": 9,
    "legend.fontsize": 8,
    "xtick.labelsize": 8,
    "ytick.labelsize": 8,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "pdf.fonttype": 42,
})


def save(fig, name):
    for ext in ("pdf", "png"):
        fig.savefig(OUT / f"{name}.{ext}", dpi=300, bbox_inches="tight")
        shutil.copy(OUT / f"{name}.{ext}", MIRROR / f"{name}.{ext}")
    plt.close(fig)
    print("saved", name)


def box(ax, x, y, w, h, text, fc="#FFFFFF", ec="#333333", fs=7.5, bold=False, lw=1.0):
    p = FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.06", fc=fc, ec=ec, lw=lw)
    ax.add_patch(p)
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs,
            fontweight="bold" if bold else "normal", linespacing=1.15)
    return (x, y, w, h)


def arrow(ax, p0, p1, text=None, color="#333333", rad=0.0, fs=6.5, toff=(0, 0.08), ls="-"):
    a = FancyArrowPatch(p0, p1, arrowstyle="-|>", mutation_scale=9, lw=1.0, color=color,
                        connectionstyle=f"arc3,rad={rad}", linestyle=ls, shrinkA=1, shrinkB=1)
    ax.add_patch(a)
    if text:
        ax.text((p0[0] + p1[0]) / 2 + toff[0], (p0[1] + p1[1]) / 2 + toff[1], text, ha="center", va="bottom",
                fontsize=fs, color=color, style="italic")


# ------------------------------------------------------------------ Fig 1: architecture
def fig_architecture():
    fig, ax = plt.subplots(figsize=(6.6, 4.4))
    ax.set_xlim(-0.9, 12)
    ax.set_ylim(-0.45, 8.1)
    ax.axis("off")
    LB, GR, OR, PK = "#E8F1FA", "#EAF6EE", "#FDEBD0", "#F2F2F2"

    def layer(ymid, num, name):
        ax.text(-0.55, ymid, f"{num}  {name}", rotation=90, fontsize=7.5, fontweight="bold",
                ha="center", va="center", color="#222222")

    xs = [0.1, 3.1, 6.1, 9.1]
    # 1 entry points
    layer(7.0, 1, "Entry points")
    for x, t in zip(xs, ["CLI\nscan, explain, ci,\nauth, github", "Git pre-commit\nhook (staged diff)", "GitHub Action\n(pull-request check)", "Web dashboard and\nwebhook server"]):
        box(ax, x, 6.4, 2.8, 1.3, t, fc=LB, fs=7)
    # 2 engines
    layer(5.0, 2, "Engines")
    for x, t in zip([0.1, 4.1, 8.1], ["Secret scanner\n15 rules, Shannon entropy,\nallowlist, ignore, baseline",
                                      "CI analyzer\nnoise stripping and\nfailing-step classifier",
                                      "Error explainer\ntraceback parser and\nAST code context"]):
        box(ax, x, 4.35, 3.8, 1.3, t, fc="#FFFFFF", fs=7)
    # 3 privacy boundary
    layer(3.5, 3, "Privacy")
    box(ax, 0.1, 3.05, 11.8, 0.9, "Redaction guard: secrets found in logs, tracebacks and code chunks are masked (e.g. AKIA****CDEF)\n"
                                  "before anything is sent to a model or posted to GitHub", fc=OR, fs=7)
    # 4 services
    layer(2.0, 4, "Services")
    box(ax, 0.1, 1.35, 2.8, 1.2, "LLM gateway (optional)\nGemini, OpenAI, Ollama\ntemperature 0, JSON schema", fc=LB, fs=6.6)
    box(ax, 3.1, 1.35, 2.8, 1.2, "Rule-based fallback\nno key, or LLM call fails\n(output is never fabricated)", fc=PK, fs=6.6)
    box(ax, 6.1, 1.35, 2.8, 1.2, "GitHub REST API\nPR diff, run logs,\nrepo archive, comments", fc=OR, fs=6.6)
    box(ax, 9.1, 1.35, 2.8, 1.2, "~/.devguard/config.toml\nAPI keys, owner-only\n(mode 0600)", fc=GR, fs=6.6)
    # 5 outputs
    layer(0.35, 5, "Outputs")
    for x, t in zip([0.1, 4.1, 8.1], ["Text, JSON, SARIF,\nworkflow annotations", "PR comment\n(updated in place)", "Exit code\n(blocks commit or CI)"]):
        box(ax, x, 0.0, 3.8, 0.7, t, fc=GR, fs=7)

    arrow(ax, (6.0, 6.4), (6.0, 5.65))
    for x in (2.0, 6.0, 10.0):
        arrow(ax, (x, 4.35), (x, 3.95))
    arrow(ax, (1.5, 3.05), (1.5, 2.55), color=VERMIL)
    ax.text(1.65, 2.8, "masked text only", fontsize=6.3, color=VERMIL, style="italic", va="center")
    arrow(ax, (4.5, 3.05), (4.5, 2.55), ls="--", color=GREY)
    arrow(ax, (7.5, 3.05), (7.5, 2.55))
    ax.text(7.65, 2.8, "token", fontsize=6.3, style="italic", va="center")
    arrow(ax, (6.0, 1.35), (6.0, 0.7))
    save(fig, "fig01_architecture")


# ------------------------------------------------------------------ Fig 2: workflow
def fig_workflow():
    fig, ax = plt.subplots(figsize=(6.6, 3.5))
    ax.set_xlim(0, 12)
    ax.set_ylim(0, 6.6)
    ax.axis("off")
    LB, OR = "#E8F1FA", "#FDEBD0"
    w, gap = 1.36, 0.15

    def row(y, title, steps, hi, note):
        ax.text(0.05, y + 2.0, title, fontsize=9, fontweight="bold", va="center")
        prev = None
        for i, t in enumerate(steps):
            x = 0.02 + i * (w + gap)
            fc = LB if i in hi[0] else (OR if i in hi[1] else "#FFFFFF")
            b = box(ax, x, y, w, 1.5, t, fc=fc, fs=6.0)
            if prev is not None:
                arrow(ax, (prev[0] + prev[2] + 0.01, y + 0.75), (x - 0.01, y + 0.75))
            prev = b
        ax.text(0.05, y - 0.35, note, fontsize=6.8, style="italic", color="#444444", va="center")

    row(3.9, "(a) Secret scanning",
        ["1. Input\nfile, dir or\nstaged diff", "2. Skip rules\nignore file,\nmarker, binary", "3. Rule match\n15 regexes", "4. Entropy\n" r"$H \geq \tau_r$",
         "5. Allowlist\n(placeholders)", "6. Baseline\nfilter", "7. LLM triage\n(optional,\nmasked only)", "8. Report,\nexit code"],
        ([0, 7], [6]),
        "A finding is dropped as soon as one step rejects it; only the masked value leaves the scanner.")
    row(0.9, "(b) CI failure analysis",
        ["1. Fetch log\n(GitHub API)", "2. Strip ANSI,\ntimestamps", "3. Extract\nfailing step", "4. Rule\nclassifier", "5. Redact\nsecrets",
         "6. Truncate\nhead + tail", "7. LLM root\ncause (opt.)", "8. PR comment\n(update)"],
        ([0, 7], [4, 6]),
        "Steps 2-4 run on the untruncated log; truncation (step 6) only bounds the prompt size.")
    save(fig, "fig02_workflow")


# ------------------------------------------------------------------ Fig 3: detector comparison
def fig_detector_comparison():
    s = RES["e1"]["systems"]
    names = list(s.keys())
    metrics = [("precision", "Precision", BLUE), ("recall", "Recall", ORANGE), ("f1", "F1", GREEN), ("fpr", "False-positive rate", VERMIL)]
    fig, ax = plt.subplots(figsize=(6.4, 3.0))
    n = len(metrics)
    bw = 0.2
    for j, (k, lab, col) in enumerate(metrics):
        xs = [i + (j - (n - 1) / 2) * bw for i in range(len(names))]
        ax.bar(xs, [s[nm][k]["mean"] for nm in names], bw, yerr=[s[nm][k]["std"] for nm in names],
               label=lab, color=col, capsize=2, error_kw={"lw": 0.8})
    ax.set_xticks(range(len(names)))
    ax.set_xticklabels(names)
    ax.set_ylabel("Score (%), mean ± s.d. over 5 seeds")
    ax.set_ylim(0, 112)
    ax.legend(ncol=4, loc="upper center", frameon=False, bbox_to_anchor=(0.5, 1.12))
    ax.yaxis.grid(True, lw=0.3, alpha=0.6)
    ax.set_axisbelow(True)
    save(fig, "fig03_secret_detection_comparison")


# ------------------------------------------------------------------ Fig 4: ablation
def fig_ablation():
    a = RES["e1"]["ablation"]
    names = list(a.keys())[::-1]
    fig, ax = plt.subplots(figsize=(6.4, 2.9))
    h = 0.26
    for j, (k, lab, col) in enumerate([("precision", "Precision", BLUE), ("recall", "Recall", ORANGE), ("f1", "F1", GREEN)]):
        ys = [i + (j - 1) * h for i in range(len(names))]
        ax.barh(ys, [a[nm][k]["mean"] for nm in names], h, xerr=[a[nm][k]["std"] for nm in names], label=lab,
                color=col, capsize=2, error_kw={"lw": 0.8})
    ax.set_yticks(range(len(names)))
    ax.set_yticklabels(names)
    ax.set_xlabel("Score (%), mean ± s.d. over 5 seeds")
    ax.set_xlim(0, 112)
    ax.legend(ncol=3, loc="upper center", frameon=False, bbox_to_anchor=(0.45, 1.14))
    ax.xaxis.grid(True, lw=0.3, alpha=0.6)
    ax.set_axisbelow(True)
    save(fig, "fig04_scanner_ablation")


# ------------------------------------------------------------------ Fig 5: CI accuracy
def fig_ci_accuracy():
    acc = RES["e2"]["accuracy"]
    marked = RES["e2"]["accuracy_marked"]
    unm = RES["e2"]["accuracy_unmarked"]
    labels = {"A": "A", "B": "B", "C": "C", "D": "D", "E": "E"}
    keys = list(acc.keys())
    fig, ax = plt.subplots(figsize=(6.4, 2.9))
    bw = 0.26
    for j, (d, lab, col) in enumerate([(acc, "All logs", BLUE), (marked, "GitHub-style logs (##[group])", GREEN), (unm, "Plain logs", ORANGE)]):
        xs = [i + (j - 1) * bw for i in range(len(keys))]
        ax.bar(xs, [d[k]["mean"] for k in keys], bw, yerr=[d[k]["std"] for k in keys], label=lab, color=col,
               capsize=2, error_kw={"lw": 0.8})
    ax.set_xticks(range(len(keys)))
    ax.set_xticklabels([k.split(".")[0] for k in keys])
    ax.set_xlabel("Pipeline variant (A-E as defined in the text)")
    ax.set_ylabel("Category accuracy (%)")
    ax.set_ylim(0, 118)
    ax.legend(ncol=3, loc="upper center", frameon=False, bbox_to_anchor=(0.5, 1.13))
    ax.yaxis.grid(True, lw=0.3, alpha=0.6)
    ax.set_axisbelow(True)
    save(fig, "fig06_ci_classifier_accuracy")


# ------------------------------------------------------------------ Fig 6: token reduction
def fig_token_reduction():
    pts = RES["e2"]["reduction_vs_length"]
    fig, ax = plt.subplots(figsize=(6.0, 2.9))
    ax.scatter([p[0] for p in pts], [p[1] for p in pts], s=9, color=BLUE, alpha=0.55, edgecolors="none")
    ax.axhline(0, color=GREY, lw=0.6)
    ax.set_xlabel("Raw log size (approx. tokens = characters / 4)")
    ax.set_ylabel("Tokens saved before LLM call (%)")
    ax.set_ylim(-5, 100)
    ax.yaxis.grid(True, lw=0.3, alpha=0.6)
    ax.set_axisbelow(True)
    save(fig, "fig07_token_reduction_vs_log_size")


# ------------------------------------------------------------------ Fig 7: scalability
def fig_scalability():
    sc = RES["scalability"]
    fig, ax = plt.subplots(figsize=(6.0, 2.9))
    for name, col, mk in (("DevGuard", BLUE, "o"), ("Regex only", GREEN, "s"), ("detect-secrets", VERMIL, "^")):
        ax.errorbar(sc["sizes"], [m["mean"] for m in sc[name]], yerr=[m["std"] for m in sc[name]], label=name,
                    color=col, marker=mk, ms=4, lw=1.2, capsize=2)
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlabel("Lines scanned")
    ax.set_ylabel("Wall-clock time (s), mean ± s.d. of 3 runs")
    ax.legend(frameon=False)
    ax.grid(True, which="major", lw=0.3, alpha=0.6)
    save(fig, "fig05_scan_scalability")


if __name__ == "__main__":
    fig_architecture()
    fig_workflow()
    fig_detector_comparison()
    fig_ablation()
    fig_ci_accuracy()
    fig_token_reduction()
    fig_scalability()
