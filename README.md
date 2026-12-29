# dependency-range-audit

Find the known-vulnerable versions that the dependency ranges in your
manifests still admit, and the smallest lower bounds that exclude them.
Version 0.7 supports PyPI, npm, crates.io, Packagist, RubyGems, NuGet, Go
modules and Hex;
the JSON output and the rewrite rules may still change in 0.x.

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

For every dependency a manifest declares with a range, this tool reports,
from the registry's published versions and the
[OSV](https://osv.dev) advisories:

1. which published versions the range admits that are known to be
   vulnerable, and by which advisories;
2. the smallest raise of the lower bound after which the range admits no
   known-vulnerable version (all advisories together, including
   vulnerabilities that come back in later versions);
3. ranges that admit no safe version at all;
4. the rewritten range in the ecosystem's own syntax, with the smallest
   textual change, checked to admit exactly the intended versions.

Supported: PyPI (`pyproject.toml` including Poetry's
`[tool.poetry]` dependencies, pip requirements files, `Pipfile`), npm
(`package.json`), crates.io (`Cargo.toml`), Packagist
(`composer.json`), RubyGems (`Gemfile`, `*.gemspec`), NuGet (`*.csproj`,
`*.fsproj`, `*.vbproj`, `Directory.Packages.props`), Go modules (`go.mod`)
and Hex (`mix.exs`).

## What is verified

- PEP 440 versions and specifier sets (`src/pypi`): validity, normalization,
  order and `SpecifierSet.filter` (pip's candidate selection, including the
  pre-release rules) agree with
  [packaging](https://pypi.org/project/packaging/) 26.4 on 170,000 random
  cases, 90,000 of them with versions next to the specifiers' bounds
  (`scripts/differential-pypi`). Poetry constraints (`^1.2`, `~1.2`,
  `1.2.*`, `||`) are translated into PEP 440 specifier sets; on 45,000
  random constraints and 349,160 version checks they admit the same
  versions as poetry-core 2.5.0's `allows`, except 3 checks of one known
  kind: poetry-core excludes the post-releases of V for `!=V` when it is
  combined with another constraint, PEP 440 does not
  (`scripts/differential-poetry`). npm ranges are evaluated with
  [node-semver](https://www.npmjs.com/package/semver), npm's own library.
- Cargo version requirements (`src/cargo`, a port of the Rust
  [semver](https://crates.io/crates/semver) crate that Cargo uses): parsing
  and matching agree with semver 1.0.28 on 15,000 random requirements and
  122,640 version checks (`scripts/differential-cargo`).
- Composer constraints (`src/composer`, a port of composer/semver's
  `VersionParser::parseConstraints`): composer/semver's own 167 parser test
  cases (128 compared by meaning on versions around their bounds, 18 of
  them naming dev branches, which match no release; 39 expected failures;
  `test/composer`). Versions are compared with a port of
  PHP's `version_compare` tested in
  [@rootweave/vers-ranges](https://github.com/Rootweave/vers-ranges-js).
- RubyGems requirements and versions (`src/rubygems`): requirement parsing,
  `satisfied_by?`, `prerelease?` and version order agree with RubyGems 3.6.9
  (Ruby 3.4.13) on 15,000 random cases (`scripts/differential-gem`).
- NuGet versions and ranges (`src/nuget`, floating versions included): range
  parsing, `Satisfies`, version order and `FindBestMatch` (the version
  NuGet picks) agree with NuGet.Versioning 7.0.1 (.NET 9) on 25,000 random
  ranges (`scripts/differential-nuget`).
- Go module versions (`src/golang`, a port of golang.org/x/mod/semver):
  validity and order agree with golang.org/x/mod v0.22.0 on 30,000 random
  pairs (`scripts/differential-go`). A go.mod requirement is a minimum
  (minimum version selection gives a build the highest required version),
  so its admitted versions are the required one and the releases above it.
- Hex (Elixir) requirements (`src/hex`, ported from Elixir's `Version`):
  requirement parsing, `Version.match?` and version order agree with
  Elixir 1.18.6 on 20,000 random requirements (`scripts/differential-hex`).
  Hex's resolver (hex_solver) checks requirements as plain ranges and only
  prefers stable releases, so pre-releases count as admitted.
- OSV evaluation: for every published version of 11 packages (Django,
  requests, Jinja2, PyYAML, urllib3, Pillow, lodash, minimist, axios,
  express, ws; 1,697 versions) and 8 crates (tokio, hyper, openssl, time,
  regex, smallvec, chrono, nix; 1,211 versions), the advisories found here
  and the ones osv.dev's API returns for the version are the same: 45,005
  of 45,005 and 6,441 of 6,441 (version, advisory) pairs; for 7 Packagist
  packages (Guzzle, symfony/http-foundation, Twig, laravel/framework,
  league/commonmark, PHPUnit, Monolog; 3,743 versions), 53,919 of 53,919;
  for 7 gems (nokogiri, rack, devise, puma, actionpack, activerecord,
  rails-html-sanitizer; 1,820 versions), 28,635 of 28,635; for 7 NuGet
  packages (486 versions), 675 of 675; for 9 Go modules (golang.org/x/net,
  golang.org/x/crypto, Docker, runc, Vault, Kubernetes, ...), 86,955 of
  86,955, and for argo-cd/v2 and mindoc, whose records write versions like
  `2.1-beta.5`, the same as osv.dev too (OSV's Go records sometimes write
  release numbers with leading zeros, `19.03.9`, or no patch number before
  a pre-release; both are read as osv.dev reads them, and versions that are
  still not Go versions, such as `1.0.25.1`, make the advisory unevaluated);
  for 8 Hex packages (plug, phoenix, ecto, earmark, ...), 3,741 of 3,741
  (`scripts/compare-osv-api`, 2026-12-23).
- A first run on real declarations (`scripts/corpus`, 2026-12-23): the
  `Requires-Dist` of the 300 most downloaded PyPI projects (2,436 ranges),
  the dependencies of 300 widely installed npm packages (1,276 ranges; a
  breadth-first crawl from 30 well-known packages, so the set varies between
  runs) and
  of the 200 most downloaded crates (1,295 ranges):

  | | Ranges | Admit known-vulnerable versions | Fixed by a higher lower bound | No safe version in range |
  |---|---:|---:|---:|---:|
  | PyPI | 2,436 | 666 | 624 | 42 |
  | npm | 1,276 | 80 | 66 | 14 |
  | crates.io | 1,295 | 166 | 137 | 29 |
  | Packagist (`require` of 200 popular packages) | 354 | 25 | 25 | 0 |
  | RubyGems (runtime dependencies of 200 gems crawled from widely used ones) | 266 | 59 | 59 | 0 |

  Every suggested rewrite was verified to admit exactly the intended
  versions; the run raised no errors. A larger rerun with 0.3.0 (2026-12-24) on the
  declarations of the 1,000 most downloaded PyPI projects, 500 crates, 500
  Packagist packages and the crawled gems (15,133 ranges) raised no errors either;
  2,856 ranges admit known-vulnerable versions that a higher lower bound
  excludes, and every one got a verified rewrite. These numbers count advisories that
  OSV lists today, including ones for versions far below the declared
  bound's intent.
- The root `go.mod` of 9 large Go projects (Kubernetes, Hugo, Terraform,
  Prometheus, Grafana, etcd, MinIO, Caddy, Traefik; 2026-12-24): 2,432
  requirements, 99 skipped (replace directives), no errors; 26 admit
  known-vulnerable versions that a higher requirement excludes (every one
  with a verified rewrite), 5 have no safe version.
- Poetry projects (`scripts/corpus/poetry-files.sh`, 2026-12-23): 133
  `pyproject.toml` files with `[tool.poetry.dependencies]` from GitHub code
  search, read as one directory: 1,869 declarations, 19 skipped (15 git,
  path or URL dependencies, 2 with one constraint per environment, 1 from
  another package source, 1 invalid: `torch = "numpy"`), no errors; 195
  admit known-vulnerable versions that a higher lower bound excludes (every
  one with a verified rewrite), 277 have no safe version in their range.
- Withdrawn versions, in a rerun of the PyPI, npm, crates.io and Packagist
  declarations above (5,266 ranges, 2026-12-25): 340 declarations
  admitted known-vulnerable versions that the registries have since removed
  or yanked; for 261 of them the suggested lower bound excludes those too.
  21 admitted removed compromised releases (`MAL-` records): `debug` 4.4.2,
  `wrap-ansi` 9.0.1, `strip-ansi` 7.1.1, `axios` 1.14.1, `cacheable-request`
  13.0.20 (declared by express, eslint, mocha, socket.io, gatsby, ...) and
  `num2words` 0.5.15 and 0.5.16. Yanked vulnerable releases include tokio
  1.54.0, tracing 0.1.38 and 0.1.39, and slab 0.4.10. For 34 declarations
  the withdrawn versions were the only vulnerable ones they admitted. A
  lockfile created while they were available may hold them.
- The same PyPI declarations, written unchanged as one `requirements.txt`
  per project and scanned with OSV-Scanner 2.8.1
  (`scripts/compare-osv-scanner`): OSV-Scanner flags 133 (project,
  dependency) pairs, this tool 466 (in 666 declarations), including all 133.
  The 459 declarations of the other 333 pairs: 270 without a specifier, 122 with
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

  The same replay for npm (`package.json`; 23 pull requests, 83 distinct
  changes, 2026-12-23) is small: of the 23 changes whose old range admitted
  a version with an advisory published before the merge (57 did not; 3
  were not npm ranges), the maintainers chose the computed lower bound in 8,
  a computed series bound in 1, each alternative raised on its own in 1
  (`^7.0.0 || ^8.0.0` to `^7.3.8 || ^8.3.7`), a higher bound in 4; in 7 the
  old range had no safe version; in 2 the new range still admits
  known-vulnerable versions.

## Use

```
npx @rootweave/dependency-range-audit                 # manifests in the current directory
npx @rootweave/dependency-range-audit path/to/pyproject.toml requirements-dev.txt
npx @rootweave/dependency-range-audit --json Cargo.toml > report.json
npx @rootweave/dependency-range-audit --fix package.json
npx @rootweave/dependency-range-audit .                                # the whole repository
npx @rootweave/dependency-range-audit pkg:pypi/django@5.0               # what a published release declares
npx @rootweave/dependency-range-audit --skip-dev --ignore CVE-2024-3651 .
```

A package URL (`pkg:pypi/NAME`, `pkg:npm/NAME`, `pkg:cargo/NAME`,
`pkg:composer/VENDOR/NAME`, `pkg:gem/NAME`, `pkg:nuget/NAME`,
`pkg:golang/MODULE/PATH`, `pkg:hex/NAME`, with `@VERSION` or for the
newest release) audits the dependencies that release declares in its
registry metadata: whether a library you depend on lets known-vulnerable
versions of its own dependencies in.

`--skip-dev` leaves out development sections (devDependencies, require-dev,
dev-packages, Cargo dev-dependencies, development dependencies of gemspecs,
and groups or extras named dev, development, test, testing, docs, lint,
typing and the like, Gemfile groups included), which the users of a library
do not install. A section is recognized by its name only.
`--ignore` leaves out an advisory you have assessed, by its id or any of its
aliases (repeatable, or comma-separated).
`--cve-records` also uses the advisories of
[`@rootweave/cve-package-advisories`](https://github.com/Rootweave/cve-package-advisories):
CVE records whose CNA (or the linked GitHub repository advisory) names the
affected package, and maintainers' GitHub repository advisories without a CVE
(from cve-package-advisories 0.2.0), for vulnerabilities that OSV has no
package entry for (OSV usually lists such CVEs with Git commit ranges only,
which a lookup by package and version does not match; 65 to 91% of the CVEs
naming a registry package that were published from September to December
2026, measured on 2026-12-25). It
is an optional package (from dependency-range-audit 0.7.0 on); install it next
to this one, or with npx:
`npx -p @rootweave/dependency-range-audit@0.7.0 -p @rootweave/cve-package-advisories dependency-range-audit --cve-records`
(the package must be installed next to this one; a global install of one and
not the other does not work). It uses that package's default records (from CVE
records, not its opt-in NVD source). The report says when the records were built.
To leave one out with `--ignore`, use its CVE id: a `CVEPKG-` id disappears
once OSV has the CVE.
For a package.json with `"n8n": "^1.0.0"` (2026-12-26 data), OSV alone gives
153 vulnerabilities, with `--cve-records` 242.
`--cache DIR` keeps the registry version lists and OSV advisories it fetched
in DIR (two files per package), and uses them for `--cache-ttl` minutes
(default 60), so that repeated runs (CI jobs of a monorepo, a pre-commit
hook) ask the registries again only for what is older. Package URL lookups
of a release's metadata are not cached. A cached answer can miss an
advisory published since it was fetched; a short time to live limits that.
The report is only as trustworthy as the directory: do not use one that
others can write to.

A raised lower bound can require a newer platform than the project
supports. The report gives each suggested release's requirement and the
platform versions it would drop, compared with the project's own:
Requires-Python against `requires-python` (or Poetry's `python`
dependency; for requirements files and Pipfiles, give it with
`--python ">=3.8"`), `engines.node` against the package's `engines.node`
(even, LTS-line majors only),
`rust-version` against the crate's (or workspace's) `rust-version`, and the
PHP requirement against `require.php`:

```
pyproject.toml:4 [project.dependencies] requests>=2.20
  smallest safe lower bound: 2.33.0 (Requires-Python >=3.10; drops Python 3.8, 3.9, which the project supports)
Cargo.toml:6 [dependencies] tokio = "1.0"
  smallest safe lower bound: 1.53.3 (rust-version 1.71; drops Rust 1.65 to 1.70, which the project supports)
```

Manifests: `package.json` (dependencies, devDependencies,
optionalDependencies, peerDependencies; `npm:` aliases), `pyproject.toml`
(`[project]` dependencies and optional-dependencies, `[dependency-groups]`,
`[build-system]` requires, `[tool.poetry]` dependencies, dev-dependencies
and groups), pip requirements files (`*.txt`, `*.in`), `Pipfile` (every
package category),
`go.mod` (require lines and blocks, indirect ones included; replaced modules
are skipped), `mix.exs` (dependency tuples, also over several lines; `only:` groups go into
the section; path, git, umbrella and private-repository dependencies are
skipped), `Cargo.toml` (dependencies, dev- and build-dependencies, `[target.*]`
sections, `[workspace.dependencies]`, renamed packages), `composer.json`
(require, require-dev; platform packages such as `php` and `ext-*` are
skipped), `Gemfile` and `*.gemspec`, and MSBuild project files and
`Directory.Packages.props` (PackageReference, PackageVersion,
GlobalPackageReference). A directory argument stands for the manifests in
its tree (without `node_modules`, `bower_components`, virtual environments,
`site-packages`, `vendor`, `target`, `build`, `dist`, `bin`, `obj`,
`testdata`, hidden directories, and `deps` and `_build` next to a
`mix.exs`); without arguments, the manifests in the current directory (not
its subdirectories) are used. Declarations
without a registry range (paths, URLs, git, tags, workspace inheritance) are
counted as skipped, with the reason in `--json`; a Cargo path or git
dependency that also has a `version` is audited by that version (what the
published crate depends on), with a note.

The `--json` output is described in [docs/json-output.md](https://github.com/Rootweave/dependency-range-audit/blob/main/docs/json-output.md).

Exit status:

- 1 if a declared range admits a known-vulnerable version, a dependency is a
  known-malicious package, or a declaration admits nothing but withdrawn
  (removed or yanked) vulnerable versions, such as a pin on one; the summary
  line counts each of these;
- 2 for an unreadable manifest, an invalid package URL, or a registry or OSV
  error (the other manifests are still audited);
- 0 otherwise. Ranges that admit withdrawn vulnerable versions besides other
  versions only get a note.

In a CI job, pin the version you have reviewed, and decide whether a finding
should fail the job (exit status 1) or only be reported:

```yaml
- run: npx --yes @rootweave/dependency-range-audit@0.7.0 --json > range-audit.json || [ $? -eq 1 ]
```

With `--sarif` the result is SARIF 2.1.0, which GitHub code scanning shows
as annotations on the manifest lines:

```yaml
- run: npx --yes @rootweave/dependency-range-audit@0.7.0 --sarif > range-audit.sarif || [ $? -eq 1 ]
- uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: range-audit.sarif
```

One run fetches each package once. A job that runs the tool several times,
such as once per package of a monorepo with a separate result for each,
can share answers between the runs with `--cache`:

```yaml
- run: |
    for p in packages/*; do
      npx --yes @rootweave/dependency-range-audit@0.7.0 --cache .range-audit-cache --sarif "$p" > "$(basename "$p").sarif" || [ $? -eq 1 ]
    done
```

The SARIF rules are `admits-vulnerable-versions` (warning),
`no-safe-version-in-range` (error), `malicious-package` (error) and
`admitted-withdrawn-versions` (warning when the declaration admits nothing
else, otherwise a note, also on a line that has another result).

The tool sends package names (not file contents; versions only for a
package URL that names one) to the
registries (pypi.org, registry.npmjs.org, index.crates.io,
repo.packagist.org, rubygems.org, api.nuget.org, proxy.golang.org, hex.pm) and to the OSV API
(api.osv.dev); it needs network access.

## As a library

```js
import { readManifest, auditDeclared, onlineSources, auditRange, pypi } from '@rootweave/dependency-range-audit'

// A manifest's declarations, audited with the registries and OSV:
const { declared, skipped } = readManifest('requests>=2.20\n', 'requirements.txt')
const report = await auditDeclared(declared, skipped, onlineSources(), { ignore: [] })
for (const f of report.findings) console.log(f.declared.text, f.audit.status, f.audit.safeFloor, f.suggestion)
// requests>=2.20 raise-floor 2.33.0 requests>=2.33.0   (on 2026-12-24)

// One range with your own versions and OSV records (no network):
const audit = auditRange(pypi, 'pkg', '>=1.0,<3', [{ version: '1.0' }, { version: '1.2' }, { version: '2.0' }],
  [{ id: 'X', affected: [{ package: { ecosystem: 'PyPI', name: 'pkg' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1.2' }] }] }] }])
console.log(audit.status, audit.safeFloor, audit.rewritten) // raise-floor 1.2 >=1.2,<3
```

The ecosystems are `pypi`, `poetry`, `npm`, `cargo`, `packagist`, `rubygems`,
`nuget`, `golang` and `hex` (each with `admitted`, `raiseFloor`, `compare`, ...); readers for
each manifest type (`readPyproject`, `readPackageJson`, ...), `applyFixes`,
`toSarif`, `runCli` and `cachedSources(sources, dir, ttlMs)` (an on-disk cache
around any sources) are exported too. Types are included.

## Behaviour

```
$ dependency-range-audit requirements.txt
requirements.txt:3 [requirements] requests>=2.20
  admits 26 published versions; 21 known-vulnerable: 2.20.0, 2.20.1, 2.21.0, ... 2.32.4, 2.32.5
  4 vulnerabilities: GHSA-9hjg-9r4m-mvj7, GHSA-9wx4-h78v-vm56, GHSA-gc5v-m9x4-r6x2, GHSA-j8r2-6x86-q33q
  smallest safe lower bound: 2.33.0 (Requires-Python >=3.10)
  suggested: requests>=2.33.0
  the suggested range also excludes 2 known-vulnerable versions the registry has since withdrawn (yanked 2.32.0, 2.32.1), which a lockfile from that time may hold

1 range audited, 1 admits known-vulnerable versions, 0 declarations skipped, 0 errors.
```

- A version is *admitted* if the ecosystem's installer could pick it for the
  range: pip's rules for PyPI (pre-releases only if a clause names one or
  nothing else matches; yanked releases only if nothing else matches),
  node-semver's `satisfies` for npm, the semver crate's `matches` for
  Cargo (yanked crates are not admitted, as Cargo does not pick them for a
  new resolution), composer/semver's matching of normalized versions for
  Packagist (with the stabilities Composer accepts for the root package:
  composer.json's `minimum-stability`, `@beta`-style flags and the stability
  of a version a requirement names; stable releases otherwise), `Gem::Requirement#satisfied_by?` for
  RubyGems (pre-releases only if a requirement names one, as Bundler does),
  Poetry's selection for `[tool.poetry]` dependencies (pre-releases only
  with `allow-prereleases` or if no stable version matches, yanked releases
  only for an exact version), pip's `--pre` for a Pipfile with
  `allow_prereleases`,
  NuGet.Versioning's `Satisfies` for NuGet (pre-releases only if a bound
  names one; a floating range such as `1.*` admits the versions it can
  restore to, the ones that match the float). NuGet installs the lowest admitted version, so for NuGet a
  vulnerable lower bound is what gets installed; the report says so.
  For Go, a `go.mod` requirement is a minimum: the required version and every
  newer one are admitted (minimal version selection installs the required
  one unless another module requires more; retracted and excluded versions
  are not admitted). For Hex, Elixir's `Version.match?` with pre-releases
  allowed, as Hex's resolver (hex_solver) matches them.
  Gemfile and gemspec declarations are read when their arguments are string
  literals on one line; others are listed as skipped.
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
- For ranges with alternatives (npm, Composer, Poetry: `^7.0.0 || ^8.0.0`),
  the report also raises each alternative to its own safe lower bound
  (`^7.3.8 || ^8.3.7`), dropping alternatives without a safe version, when
  that keeps more than one alternative. `--fix` writes only the first
  suggestion.
- A rewrite is suggested only if it admits exactly the admitted versions at
  or above the floor (checked on all published versions; for npm also with
  node-semver's `subset` in both directions; for Cargo also on generated
  versions around every bound, pre-releases included). `--fix` writes it into the
  manifest only if the manifest, read again, differs in that one
  declaration and in nothing else (comments and other tables that contain
  the same text are not touched).
- Withdrawn versions are checked too: versions that advisories list but the
  registry no longer has (*removed*, often compromised releases such as
  event-stream 3.3.6; for npm from any advisory, elsewhere from malicious-
  package records only, as other version lists hold git tags) and *yanked*
  releases (still downloadable, but skipped by new resolutions). The report
  says when a range admitted one while it was available, since a lockfile
  from that time may hold it (in one line when the suggested lower bound
  excludes it anyway, and with the ones it still admits otherwise); a
  declaration that admits nothing else (a pin on one) sets exit status 1. A dependency that
  OSV lists as a malicious package (a `MAL-` record covering every version)
  is reported and sets exit status 1, even when the registry has removed it.
- Advisories whose ranges cannot be evaluated (a bound that is not a valid
  version, such as PyTorch's `2.6.0-cu124`) are reported, not ignored.
- Markers (`; python_version < "3.8"`) are kept but not evaluated: every
  declaration is audited.

## Limitations

- Only advisories in OSV are known; the result is as complete as OSV's data
  for the ecosystem.
- Environment markers are not evaluated, so a declaration for Windows only is
  audited like any other. `-r` and `-c` includes are not followed (pass the
  included files as arguments), and PDM- or Hatch-specific tables are not
  read.
- npm: deprecated versions count as admitted (npm still installs them);
  `overrides` and workspaces are not read. Cargo: only crates.io; workspace
  inheritance is listed as skipped.
- Packagist: requirements that admit pre-releases get no rewrite (the checks
  cover stable releases); composer/semver's merging of OR alternatives
  (which can make `>=3.0 <2.0 || ^2.0` admit nothing) is not reproduced;
  versions tagged with an uppercase `V` are compared as osv.dev compares them.
- RubyGems: `Gemfile` and gemspec calls are read line by line when their
  arguments are string literals; other forms (variables, calls across
  lines, gems inside `source`/`git`/`path` blocks) are listed as skipped.
- NuGet: versions come from the flat container index, which lists unlisted
  versions too (restore can pick them, but a suggested floor may be
  unlisted); spaces inside version numbers (`1. 0`), which NuGet accepts,
  are rejected here; floating ranges (`1.*`) get no rewrite; MSBuild properties
  (`$(Version)`) are skipped.
- Go: the `go` and `toolchain` directives are not checked against OSV's
  stdlib and toolchain advisories; retracted versions (from the newest
  version's go.mod) and excluded versions are never suggested; private
  modules (GONOPROXY or GOPRIVATE) are skipped. After `--fix`, run
  `go mod tidy`, which updates go.sum and may raise the go directive.
- Hex: only hex.pm; dependencies from organizations or other repositories,
  path, git and umbrella dependencies are skipped; `mix.lock` is not read.
  Requirements are read from dependency tuples whose name and requirement
  are literals (module attributes and function calls are skipped).
- Release series are the first two version numbers; projects whose
  maintained lines are organized differently get less useful series floors.
- A rewritten Cargo requirement is checked on the published versions and on
  generated versions around every bound, not proven equivalent.

## Development

```
npm install
npm test
node dist/cli.js path/to/requirements.txt
node scripts/differential-cargo/check.mjs 5000 1
node scripts/differential-gem/check.mjs path/to/ruby 5000 1          # Ruby with RubyGems 3.6
dotnet build -c Release scripts/differential-nuget/oracle            # .NET 9 SDK
node scripts/differential-nuget/check.mjs path/to/dotnet 5000 1
node scripts/compare-osv-api/compare.mjs PyPI:django npm:lodash      # against osv.dev's API
uv run --no-project --with packaging==26.4 python -I scripts/differential-pypi/generate.py cases.json 30000 1
node scripts/differential-pypi/check.mjs cases.json
```

## License

MIT.
