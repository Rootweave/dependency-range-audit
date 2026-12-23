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
vulnerability scanners look at *resolved* versions: a lockfile or an
installed environment. Given a `requirements.txt` with ranges, OSV-Scanner
2.8.1 checks the lower bound of a `>=X` requirement as if it were the version
and reports nothing for requirements with `<`, `,`, `!=` or `*`, or without a
specifier (measured below). So maintainers raise lower bounds by hand,
advisory by advisory.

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

Supported so far: PyPI (`pyproject.toml`, pip requirements files), npm
(`package.json`) and crates.io (`Cargo.toml`). Planned: Packagist and
RubyGems.

## Verified so far

- PEP 440 versions and specifier sets (`src/pypi`): validity, normalization,
  order and `SpecifierSet.filter` (pip's candidate selection, including the
  pre-release rules) agree with
  [packaging](https://pypi.org/project/packaging/) 26.4 on 170,000 random
  cases, 90,000 of them with versions next to the specifiers' bounds
  (`scripts/differential-pypi`). npm ranges are evaluated with
  [node-semver](https://www.npmjs.com/package/semver), npm's own library.
- Cargo version requirements (`src/cargo`, a port of the Rust
  [semver](https://crates.io/crates/semver) crate that Cargo uses): parsing
  and matching agree with semver 1.0.28 on 15,000 random requirements and
  122,640 version checks (`scripts/differential-cargo`).
- OSV evaluation: for every published version of 11 packages (Django,
  requests, Jinja2, PyYAML, urllib3, Pillow, lodash, minimist, axios,
  express, ws; 1,697 versions) and 8 crates (tokio, hyper, openssl, time,
  regex, smallvec, chrono, nix; 1,211 versions), the advisories found here
  and the ones osv.dev's API returns for the version are the same: 45,005
  of 45,005 and 6,441 of 6,441 (version, advisory) pairs
  (`scripts/compare-osv-api`, 2026-12-23).
- A first run on real declarations (`scripts/corpus`, 2026-12-23): the
  `Requires-Dist` of the 300 most downloaded PyPI projects (2,436 ranges) and
  the dependencies of 300 widely installed npm packages (1,252 ranges):

  | | Ranges | Admit known-vulnerable versions | Fixed by a higher lower bound | No safe version in range |
  |---|---:|---:|---:|---:|
  | PyPI | 2,436 | 666 | 624 | 42 |
  | npm | 1,252 | 124 | 110 | 14 |

  Every suggested rewrite was verified to admit exactly the intended
  versions; the run raised no errors. These numbers count advisories that
  OSV lists today, including ones for versions far below the declared
  bound's intent.
- The same PyPI declarations, written unchanged as one `requirements.txt`
  per project and scanned with OSV-Scanner 2.8.1
  (`scripts/compare-osv-scanner`): OSV-Scanner flags 133 (project,
  dependency) pairs, this tool 466 (in 666 declarations), including all 133.
  The declarations of the other 333 pairs: 270 without a specifier, 122 with
  `<`, `,`, `!=` or `*`, and 67 with only `>=` or `~=` whose lower bound is
  not vulnerable but later admitted versions are.

- Replayed maintainers' own fixes (`scripts/replay-prs`, 2026-12-23): 92
  merged pull requests whose titles mention a minimum version or lower bound
  and a CVE changed 255 distinct Python requirements. For each, the range
  before the PR was audited with the versions uploaded before the merge and
  the OSV advisories published before it (with today's affected ranges).
  In 128 the old range admitted no such known-vulnerable version (the PRs
  bump other packages too), and 12 were not PEP 440 specifiers. Of the
  other 115:

  | Outcome | Count |
  |---|---:|
  | The maintainers chose exactly the safe lower bound computed here | 61 |
  | They chose the safe lower bound of an older release series computed here | 1 |
  | They chose a higher lower bound | 14 |
  | The old range had no safe version; they widened it | 11 |
  | Their new range still admits known-vulnerable versions, its lowest one included | 27 |
  | Their new range still admits known-vulnerable versions above its lowest one | 1 |

  The last two rows count advisories published before the merge, with
  today's affected ranges, which may have been corrected since.

## Current behaviour (subject to change)

```
$ dependency-range-audit requirements.txt
requirements.txt:3 [requirements] requests>=2.20
  admits 26 published versions; 21 known-vulnerable: 2.20.0, 2.20.1, 2.21.0, ... 2.32.4, 2.32.5
  4 vulnerabilities: GHSA-9hjg-9r4m-mvj7, GHSA-9wx4-h78v-vm56, GHSA-gc5v-m9x4-r6x2, GHSA-j8r2-6x86-q33q
  smallest safe lower bound: 2.33.0 (Requires-Python >=3.10)
  suggested: requests>=2.33.0
```

- A version is *admitted* if the ecosystem's installer could pick it for the
  range: pip's rules for PyPI (pre-releases only if a clause names one or
  nothing else matches; yanked releases only if nothing else matches),
  node-semver's `satisfies` for npm, the semver crate's `matches` for
  Cargo (yanked crates are not admitted, as Cargo does not pick them for a
  new resolution).
- The *smallest safe lower bound* is the smallest admitted version above
  every known-vulnerable admitted version, for all advisories together. If
  the newest admitted version is vulnerable, no lower bound helps; the
  report names the next safe version outside the range, if there is one.
- With several release series (Django 5.2 and 6.x), that floor can force
  the newest series although an older one has safe releases. The report
  then also gives, per older series, the smallest admitted version above
  the series' newest vulnerable one (a series: the first two release
  numbers, such as 5.2 or 1.38), the Requires-Python it needs,
  and the vulnerable newer versions such a bound still admits:

  ```
  django>=5.2
    smallest safe lower bound: 6.1.4 (Requires-Python >=3.12)
    suggested: django>=6.1.4
    or, for the 5.2 series: django>=5.2.20 (Requires-Python >=3.10; still admits 15 known-vulnerable newer versions: 6.0, 6.0.1, 6.0.2, ... 6.1.2, 6.1.3)
  ```
- A rewrite is suggested only if it admits exactly the admitted versions at
  or above the floor (checked on all published versions; for npm also with
  node-semver's `subset` in both directions; for Cargo also on generated
  versions around every bound, pre-releases included). `--fix` writes it into the
  manifest only where the declaration occurs exactly once.
- Advisories whose ranges cannot be evaluated (a bound that is not a valid
  version, such as PyTorch's `2.6.0-cu124`) are reported, not ignored.
- Markers (`; python_version < "3.8"`) are kept but not evaluated: every
  declaration is audited.

## Development

```
npm install
npm test
node dist/cli.js path/to/requirements.txt
uv run --no-project --with packaging==26.4 python -I scripts/differential-pypi/generate.py cases.json 30000 1
node scripts/differential-pypi/check.mjs cases.json
```

## License

MIT.
