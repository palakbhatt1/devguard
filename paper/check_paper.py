"""Static checks for main.tex: citations vs bib, labels vs refs, environments, figure files, word counts.

Usage: python paper/check_paper.py
(There is no LaTeX toolchain required; this does not replace compiling on Overleaf.)
"""
import pathlib
import re

d = pathlib.Path(__file__).parent
tex = (d / "main.tex").read_text(encoding="utf-8")
bib = (d / "references.bib").read_text(encoding="utf-8")
BS = chr(92)


def rx(s):
    return s.replace("BS", "\\\\")


keys = set(re.findall(r"@\w+\{([^,]+),", bib))
cited = set()
for m in re.findall(rx(r"BScite\{([^}]*)\}"), tex):
    cited |= {k.strip() for k in m.split(",")}
print("bib entries:", len(keys), "| cited keys:", len(cited))
print("cited but missing in bib:", sorted(cited - keys))
print("in bib but never cited:", sorted(keys - cited))

labels = set(re.findall(rx(r"BSlabel\{([^}]*)\}"), tex))
refs = set(re.findall(rx(r"BSref\{([^}]*)\}"), tex))
print("refs without label:", sorted(refs - labels), "| labels never referenced:", sorted(labels - refs))

for env in sorted(set(re.findall(rx(r"BSbegin\{(\w+\*?)\}"), tex))):
    b = len(re.findall(rx(r"BSbegin\{") + re.escape(env) + r"\}", tex))
    e = len(re.findall(rx(r"BSend\{") + re.escape(env) + r"\}", tex))
    if b != e:
        print("UNBALANCED environment", env, b, e)

for f in re.findall(rx(r"BSincludegraphics\[[^\]]*\]\{([^}]*)\}"), tex):
    print("figure file", f, "exists:", (d / "figures" / f).exists())


def first_seen(kind):
    seen = []
    for m in re.findall(rx(r"BSref\{(") + kind + r":[^}]*)\}", tex):
        if m not in seen:
            seen.append(m)
    return seen


def placed(kind):
    return re.findall(rx(r"BSlabel\{(") + kind + r":[^}]*)\}", tex)


print("figures: first-mention order == placement order:", first_seen("fig") == placed("fig"))
print("tables : first-mention order == placement order:", first_seen("tab") == placed("tab"))
print("  fig mention:", first_seen("fig"), "\n  fig placed :", placed("fig"))
print("  tab mention:", first_seen("tab"), "\n  tab placed :", placed("tab"))


def words(t):
    t = re.sub(r"(?<!\\)%.*", "", t)
    for env in ("table", "algorithm", "figure"):
        t = re.sub(rx(r"BSbegin\{") + env + r"\*?\}.*?" + rx(r"BSend\{") + env + r"\*?\}", " ", t, flags=re.S)
    t = re.sub(rx(r"BSbegin\{equation\}.*?BSend\{equation\}"), " ", t, flags=re.S)
    t = re.sub(r"\$[^$]*\$", " M ", t)
    t = re.sub(rx(r"BScite\{[^}]*\}"), "", t)
    t = re.sub(rx(r"BS(?:ref|label)\{[^}]*\}"), "X", t)
    t = re.sub(rx(r"BS(?:textbf|emph|texttt|url|section\*?|subsection)\{([^}]*)\}"), r"\1", t)
    t = re.sub(rx(r"BS[a-zA-Z]+\*?(\[[^\]]*\])?"), " ", t)
    t = re.sub(r"[{}\\~]", " ", t)
    return len(re.findall(r"[A-Za-z0-9][A-Za-z0-9'\-\.%/]*", t))


body = tex.split(BS + "bibliographystyle")[0]
abstract = re.search(rx(r"BSbegin\{abstract\}(.*?)BSend\{abstract\}"), body, re.S).group(1)
print("\nabstract words:", words(abstract), "(target 200-250)")
total = words(abstract)
for part in re.split(rx(r"BSsection\*?\{"), body)[1:]:
    name, rest = part.split("}", 1)
    n = words(rest)
    total += n
    print(f"  {name[:46]:46s} {n}")
print("TOTAL words (abstract + sections; excludes references, tables, algorithms, figures):", total, "(target 4500-5500)")
