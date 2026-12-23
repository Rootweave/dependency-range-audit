"""Writes each project's declarations from a corpus run as PROJ_DIR/<project>/requirements.txt."""
import json
import os
import re
import sys

corpus, out = sys.argv[1], sys.argv[2]
by = {}
for f in json.load(open(corpus))["findings"]:
    if f["ecosystem"] == "PyPI":
        by.setdefault(f["file"], []).append(f["text"])
for project, texts in by.items():
    d = os.path.join(out, re.sub(r"[^A-Za-z0-9._-]", "_", project.split(":", 1)[1]))
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "requirements.txt"), "w") as fh:
        fh.write("\n".join(texts) + "\n")
print(len(by), "projects")
