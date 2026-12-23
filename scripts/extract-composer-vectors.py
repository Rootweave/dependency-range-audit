"""Extracts parse vectors from composer/semver's tests/VersionParserTest.php into JSON.

Each vector: input constraint and the expected constraint as a disjunction of conjunctions of [op, version] (null for
"any"), or {"fails": true}. Usage: python -I extract-composer-vectors.py VersionParserTest.php OUT.json
"""
import json
import re
import sys

src = open(sys.argv[1]).read()
OPS = {"=": "==", "==": "==", "<": "<", "<=": "<=", ">": ">", ">=": ">=", "<>": "!=", "!=": "!="}


def provider(name):
    m = re.search(r"public static function " + name + r"\(\)\s*\{(.*?)\n    \}", src, re.S)
    return m.group(1)


def strip_comments(body):
    return "\n".join(l for l in body.split("\n") if not l.strip().startswith("//"))


TOKEN = re.compile(r"""new\s+(Constraint|MatchAllConstraint|MultiConstraint)\s*\(|array\s*\(|\[|\]|\(|\)|,|'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)"|(true|false|null)|(=>)|\s+""")


def parse_value(s, i):
    """Returns (value, i). Values: str, bool, None, ('C', op, v), ('ALL',), ('MULTI', [..], conj), list."""
    while s[i].isspace():
        i += 1
    m = TOKEN.match(s, i)
    if m.group(1) == "Constraint":
        args, i = parse_args(s, m.end(), ")")
        return ("C", OPS[args[0]], args[1]), i
    if m.group(1) == "MatchAllConstraint":
        args, i = parse_args(s, m.end(), ")")
        return ("ALL",), i
    if m.group(1) == "MultiConstraint":
        args, i = parse_args(s, m.end(), ")")
        return ("MULTI", args[0], args[1] if len(args) > 1 else True), i
    if m.group(0).startswith("array"):
        return parse_args(s, m.end(), ")")
    if m.group(0) == "[":
        return parse_args(s, m.end(), "]")
    if m.group(2) is not None:
        return m.group(2).replace("\\'", "'"), m.end()
    if m.group(3) is not None:
        return m.group(3), m.end()
    if m.group(4) is not None:
        return {"true": True, "false": False, "null": None}[m.group(4)], m.end()
    raise ValueError(s[i:i + 60])


def parse_args(s, i, close):
    out = []
    while True:
        while s[i].isspace() or s[i] == ",":
            i += 1
        if s[i] == close:
            return out, i + 1
        v, i = parse_value(s, i)
        while s[i].isspace():
            i += 1
        if s.startswith("=>", i):  # keyed entry: keep the value
            v, i = parse_value(s, i + 2)
        out.append(v)


def entries(name):
    body = strip_comments(provider(name))
    body = body[body.index("return") + len("return"):]
    v, _ = parse_value(body, 0)
    return v


def parse_string_form(text):
    """Composer's (string) form: '== 1.0.0.0', '[a b]' (and), '[a || b]' (or), nested."""
    tokens = re.findall(r"\[|\]|\|\||(?:==|!=|<=|>=|<|>|=)\s*\S+?(?=\s|\]|$)|\*", text)
    pos = 0

    def node():
        nonlocal pos
        t = tokens[pos]
        pos += 1
        if t == "*":
            return ("ALL",)
        if t != "[":
            op, v = re.match(r"(==|!=|<=|>=|<|>|=)\s*(\S+)", t).groups()
            return ("C", OPS[op], v)
        items, disj = [], False
        while tokens[pos] != "]":
            if tokens[pos] == "||":
                disj = True
                pos += 1
                continue
            items.append(node())
        pos += 1
        return ("MULTI", items, not disj)

    return node()


def dnf(c):
    if c is None:
        return None
    if isinstance(c, str):
        return dnf(parse_string_form(c))
    if c[0] == "C":
        return [[[c[1], c[2]]]]
    if c[0] == "ALL":
        return [[None]]
    parts = [dnf(x) for x in c[1]]
    if c[2]:  # conjunctive: product
        out = [[]]
        for p in parts:
            out = [a + b for a in out for b in p]
        return out
    return [conj for p in parts for conj in p]


vectors = []
for name in ["simpleConstraints", "constraintProvider"]:
    for e in entries(name):
        vectors.append({"input": e[0], "expected": dnf(e[1])})
for name in ["wildcardConstraints", "tildeConstraints", "caretConstraints", "hyphenConstraints"]:
    for e in entries(name):
        conj = [x for x in (e[1], e[2]) if x is not None]
        vectors.append({"input": e[0], "expected": [[[c[1], c[2]] for c in conj]] if conj else [[None]]})
for e in entries("failingConstraints"):
    vectors.append({"input": e[0], "fails": True})
json.dump(vectors, open(sys.argv[2], "w"), indent=0)
print(len(vectors), "vectors")
