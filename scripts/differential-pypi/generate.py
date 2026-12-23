"""Random PEP 440 versions and specifier sets with packaging's answers (validity, order, SpecifierSet.filter).

Usage: uv run --no-project --with packaging==26.4 python -I generate.py OUT.json COUNT SEED
"""
import json
import random
import sys

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

out, count, seed = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
rng = random.Random(seed)
SEPS = ["", ".", "-", "_"]


def num():
    return rng.choice(["0", "1", "2", "3", "10", "01", "00", "9" * rng.randint(1, 25)])


def version(valid_bias=0.9):
    s = ""
    if rng.random() < 0.05:
        s += "v"
    if rng.random() < 0.08:
        s += num() + "!"
    s += ".".join(num() for _ in range(rng.randint(1, 4)))
    if rng.random() < 0.35:
        s += rng.choice(SEPS) + rng.choice(["a", "b", "rc", "c", "alpha", "beta", "pre", "preview", "RC"]) + rng.choice(SEPS) + rng.choice(["", num()])
    if rng.random() < 0.25:
        s += rng.choice(["-" + num(), rng.choice(SEPS) + rng.choice(["post", "rev", "r"]) + rng.choice(SEPS) + rng.choice(["", num()])])
    if rng.random() < 0.25:
        s += rng.choice(SEPS) + "dev" + rng.choice(SEPS) + rng.choice(["", num()])
    if rng.random() < 0.12:
        s += "+" + rng.choice(["ubuntu", "1", "abc.5", "x-y_z", "07"])
    if rng.random() > valid_bias:
        s = rng.choice([s + ".", s + "-", "x" + s, s + "*", s.upper(), " " + s + "\t", s + ".*", s.replace(".", ".."), s + "+"])
    return s


def near(v):
    try:
        p = Version(v)
    except InvalidVersion:
        return version()
    rel = list(p.release)
    if rng.random() < 0.3:
        rel = rel + [0] * rng.randint(1, 2)
    elif rng.random() < 0.3 and len(rel) > 1:
        rel = rel[:-1]
    s = (f"{p.epoch}!" if p.epoch or rng.random() < 0.1 else "") + ".".join(map(str, rel))
    pre = p.pre if rng.random() < 0.6 else rng.choice([None, ("a", 0), ("b", 1), ("rc", 2)])
    if pre:
        s += pre[0] + str(pre[1] + rng.choice([0, 0, 1]))
    post = p.post if rng.random() < 0.5 else rng.choice([None, 0, 1, 2])
    if post is not None:
        s += f".post{post}"
    dev = p.dev if rng.random() < 0.5 else rng.choice([None, 0, 1])
    if dev is not None:
        s += f".dev{dev}"
    if rng.random() < 0.25:
        s += "+" + rng.choice(["local", "1", "a.2"])
    return s


OPS = ["~=", "==", "!=", "<=", ">=", "<", ">", "==="]


def clause():
    op = rng.choice(OPS)
    v = version(0.95)
    if op in ("==", "!=") and rng.random() < 0.3:
        v = ".".join(num() for _ in range(rng.randint(1, 3))) + ".*"
    return op + rng.choice(["", " "]) + v


cases = []
for _ in range(count):
    spec = ",".join(clause() for _ in range(rng.randint(0, 3)))
    versions = [version() for _ in range(rng.randint(1, 12))]
    # Versions next to the bounds: the clause's version with pre, post, dev and local segments changed.
    for c in spec.split(","):
        if c and rng.random() < 0.8:
            base = c.lstrip("~=!<>").strip().removesuffix(".*")
            for _ in range(rng.randint(1, 6)):
                versions.append(near(base))
    try:
        ss = SpecifierSet(spec)
        result = list(ss.filter(versions))
        valid_spec = True
    except InvalidSpecifier:
        result, valid_spec = None, False
    vs = []
    for v in versions:
        try:
            p = Version(v)
            vs.append(str(p))
        except InvalidVersion:
            vs.append(None)
    order = []
    parsed = [Version(v) for v in versions if vs[versions.index(v)] is not None]
    for i in range(len(parsed) - 1):
        a, b = parsed[i], parsed[i + 1]
        order.append([str(a), str(b), (a > b) - (a < b)])
    cases.append({"spec": spec, "valid": valid_spec, "versions": versions, "normalized": vs, "filter": result, "order": order})
json.dump(cases, open(out, "w"))
