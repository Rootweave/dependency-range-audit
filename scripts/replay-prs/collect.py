"""Collects merged pull requests that raised a dependency's lower bound because of a CVE (Python or npm).

For each PR (GitHub search, titles with "minimum"/"lower bound" and "CVE"), the changed lines of requirements files and
pyproject.toml are paired by package name: a removed requirement and an added one with a different specifier.
Writes JSON lines: repo, number, merged_at, file, name, before, after.

Usage: python -I collect.py OUT.jsonl [npm]   (needs the GitHub CLI, gh, logged in)
"""
import json
import re
import subprocess
import sys

QUERIES = [
    '"minimum version" CVE in:title is:pr is:merged',
    '"lower bound" CVE in:title is:pr is:merged',
    'minimum CVE- in:title is:pr is:merged',
    '"raise minimum" in:title is:pr is:merged',
    '"bump minimum" CVE in:title is:pr is:merged',
]
REQ = re.compile(r'^\s*["\']?([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*([<>=!~][^;"\'#]*)?')


def gh(*args):
    return json.loads(subprocess.run(["gh", "api", *args], check=True, capture_output=True, text=True).stdout)


def norm(name):
    return re.sub(r"[-_.]+", "-", name.lower())


NPM = sys.argv[2:3] == ["npm"]
NPM_FIELDS = {"name", "version", "description", "main", "module", "types", "typings", "type", "license", "author",
              "node", "npm", "yarn", "pnpm", "homepage", "packageManager", "private", "url", "bin"}
NPM_LINE = re.compile(r'^\s*"((?:@[^"/\s]+/)?[^"\s]+)"\s*:\s*"([^"]+)"\s*,?\s*$')


def requirement(line):
    if NPM:
        m = NPM_LINE.match(line)
        # Only dependency entries: top-level fields and engines have other keys.
        if m is None or m.group(1) in NPM_FIELDS:
            return None
        return m.group(1), m.group(2)
    m = REQ.match(line)
    if not m or not m.group(3):
        return None
    return norm(m.group(1)), m.group(3).strip().rstrip(",").strip()


out = open(sys.argv[1], "w")
seen = set()
for q in QUERIES:
    for page in (1, 2, 3):
        res = gh("-X", "GET", "search/issues", "-f", f"q={q}", "-f", "per_page=100", "-f", f"page={page}")
        items = res.get("items", [])
        for it in items:
            repo = it["repository_url"].split("/repos/")[1]
            key = (repo, it["number"])
            if key in seen:
                continue
            seen.add(key)
            try:
                pr = gh(f"repos/{repo}/pulls/{it['number']}")
                files = gh(f"repos/{repo}/pulls/{it['number']}/files", "-f", "per_page=100", "-X", "GET")
            except subprocess.CalledProcessError:
                continue
            if not pr.get("merged_at"):
                continue
            for f in files:
                path = f["filename"]
                base = path.rsplit("/", 1)[-1]
                if NPM:
                    if base != "package.json":
                        continue
                elif not (base == "pyproject.toml" or re.search(r"requirements.*\.(txt|in)$", base) or base == "setup.py" or base == "setup.cfg"):
                    continue
                removed, added = {}, {}
                for line in (f.get("patch") or "").splitlines():
                    if line.startswith("-") and not line.startswith("---"):
                        r = requirement(line[1:])
                        if r:
                            removed[r[0]] = r[1]
                    elif line.startswith("+") and not line.startswith("+++"):
                        r = requirement(line[1:])
                        if r:
                            added[r[0]] = r[1]
                for name, before in removed.items():
                    after = added.get(name)
                    if after is not None and after != before:
                        out.write(json.dumps({"repo": repo, "number": it["number"], "title": it["title"], "merged_at": pr["merged_at"], "file": path, "name": name, "before": before, "after": after}) + "\n")
        if len(items) < 100:
            break
out.close()
