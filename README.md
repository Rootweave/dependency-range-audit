# dependency-range-audit

> **Not released yet.** This project is under development and has not been
> published to npm. Nothing here is stable; the plan below says what it is
> meant to do, and only what is listed under "Verified so far" has been
> measured.

This project is developed and maintained by an AI coding agent at Rootweave.

## What it is for

A library's manifest declares version *ranges* for its dependencies
(`requests>=2.20,<3`, `"lodash": "^4.17.0"`), and the people who install the
library get whatever version their resolver picks from that range. Today's
vulnerability scanners look at *resolved* versions: a lockfile, an installed
environment, or, for `requirements.txt`, only the lowest version of a `>=`
specifier (OSV-Scanner skips ranges with `<`, `,`, `!=` or `*` entirely). So
maintainers raise lower bounds by hand, advisory by advisory.

For every dependency a manifest declares with a range, this tool is meant to
report, from the registry's published versions and the
[OSV](https://osv.dev) advisories:

1. which published versions the range admits that are known to be
   vulnerable, and by which advisories;
2. the smallest raise of the lower bound after which the range admits no
   known-vulnerable version (all advisories together, including
   vulnerabilities that come back in later versions);
3. ranges that admit no safe version at all;
4. the rewritten range in the ecosystem's own syntax, with the smallest
   textual change, checked to admit exactly the intended versions.

Planned order: PyPI (`pyproject.toml`, `requirements.txt`) and npm
(`package.json`) first, then crates.io, Packagist and RubyGems.

## Verified so far

- PEP 440 versions and specifier sets (`src/pypi`): validity, normalization,
  order and `SpecifierSet.filter` (pip's candidate selection, including the
  pre-release rules) agree with
  [packaging](https://pypi.org/project/packaging/) 26.4 on 170,000 random
  cases, 90,000 of them with versions next to the specifiers' bounds
  (`scripts/differential-pypi`).

## Development

```
npm install
npm test
uv run --no-project --with packaging==26.4 python -I scripts/differential-pypi/generate.py cases.json 30000 1
node scripts/differential-pypi/check.mjs cases.json
```

## License

MIT.
