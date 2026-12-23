"""Compares the (project, dependency) pairs flagged by a corpus run and by OSV-Scanner's JSON output."""
import json
import re
import sys
from collections import Counter

norm = lambda n: re.sub(r"[-_.]+", "-", n.lower())  # noqa: E731
corpus, osv_json = sys.argv[1], sys.argv[2]
mine = {}
for f in json.load(open(corpus))["findings"]:
    if f["ecosystem"] == "PyPI" and f["vulnerable"]:
        project = re.sub(r"[^A-Za-z0-9._-]", "_", f["file"].split(":", 1)[1])
        mine.setdefault((project, norm(f["name"])), []).append(f)
osv = set()
for r in json.load(open(osv_json)).get("results", []):
    project = r["source"]["path"].replace("\\", "/").split("/")[-2]
    for p in r.get("packages", []):
        if p.get("vulnerabilities"):
            osv.add((project, norm(p["package"]["name"])))
print("pairs flagged here:", len(mine), "(declarations:", sum(len(v) for v in mine.values()), ")")
print("pairs flagged by OSV-Scanner:", len(osv), "of which also here:", len(osv & set(mine)))
kinds = Counter()
for k in set(mine) - osv:
    for f in mine[k]:
        r = f["range"]
        kinds["no specifier" if r == "" else "with <, ',', != or *" if re.search(r"[<,*]|!=", r) else "== pin" if r.startswith("==") else ">= or ~= only"] += 1
print("declarations of pairs flagged only here:", dict(kinds))
