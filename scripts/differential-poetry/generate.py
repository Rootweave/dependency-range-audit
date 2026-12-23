"""Random Poetry constraints and versions with poetry-core's answers (constraint validity, allows()).

Usage: uv run --no-project --with poetry-core==2.5.0 python -I generate.py OUT.json COUNT SEED
"""
import json
import random
import sys

from poetry.core.constraints.version import Version, parse_constraint

out, count, seed = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
rng = random.Random(seed)


def num():
    return rng.choice(["0", "1", "2", "3", "10", "01"])


def ver(final_bias=0.7):
    v = ".".join(num() for _ in range(rng.randint(1, 4)))
    if rng.random() > final_bias:
        v += rng.choice(["a1", "b2", "rc1", ".post1", ".dev0", "a1.dev0"])
    return v


def single():
    kind = rng.random()
    if kind < 0.2:
        return "^" + ver(0.85)
    if kind < 0.35:
        return "~" + ver(0.85)
    if kind < 0.42:
        return "~=" + ver(0.85)
    if kind < 0.52:
        return rng.choice(["", "==", "!="]) + ".".join(num() for _ in range(rng.randint(1, 3))) + ".*"
    if kind < 0.56:
        return rng.choice(["*", "x", "1.x"])
    return rng.choice(["", ">=", ">", "<", "<=", "==", "!=", "="]) + rng.choice(["", " "]) + ver(0.85)


cases = []
for _ in range(count):
    alts = [rng.choice([",", ", ", " "]).join(single() for _ in range(rng.randint(1, 2))) for _ in range(rng.randint(1, 2))]
    c = rng.choice([" || ", "||", " | "]).join(alts)
    versions = [ver() for _ in range(8)]
    try:
        pc = parse_constraint(c)
        valid = True
        allows = [pc.allows(Version.parse(v)) for v in versions]
    except Exception:
        valid, allows = False, None
    cases.append({"constraint": c, "valid": valid, "versions": versions, "allows": allows})
json.dump(cases, open(out, "w"))
