# Changelog

## 0.7.1 (2026-12-30)

- Wording only: `--help`, the text report and the README describe what
  `@rootweave/cve-package-advisories` 0.2.0 contains (CVE records and GitHub
  repository advisories that name the package, where OSV has no package
  entry). No change in behavior.

## 0.7.0 (2026-12-26)

- `--cve-records`: advisories from the optional package
  `@rootweave/cve-package-advisories` added to OSV's, per package (also
  `withExtraAdvisories` in the API). Its records give way to OSV's when OSV has
  the CVE (by id or alias); a broken or missing package is an error (exit 2);
  the report says when its data was built.
- A pin on a withdrawn vulnerable version names the next safe published
  version (`nextSafeOutside`, with the platform versions it drops; also in
  SARIF).

## 0.6.0 (2026-12-25)

- Hex (Elixir): `mix.exs` dependency tuples (multi-line ones too; `only:
  :dev`/`:test` as development sections), Elixir's requirement syntax as
  Hex's resolver uses it (pre-releases included), hex.pm versions (waiting
  for its rate limit), rewrites (`~> 1.6.0 and >= 1.6.19`) and `--fix` (also
  for aligned and multi-line tuples). `deps/` and `_build/` are skipped next
  to a mix.exs only.
- Package URLs for NuGet, Go modules and Hex (`pkg:nuget/...`,
  `pkg:golang/...` with a version, a version without "v" or a commit,
  `pkg:hex/...`); NuGet SemVer 2.0.0 releases.
- Withdrawn versions (changes results): known-vulnerable versions that a
  range admitted while they were available and that the registry has since
  removed (event-stream 3.3.6, debug 4.4.2) or yanked (tokio 1.54.0) are
  reported, each marked removed or yanked.
  - A declaration that admits nothing but withdrawn vulnerable versions, such
    as a pin on one, now sets exit status 1 (0.5.0 exited 0).
  - Ranges that also admit other versions get a note (exit status unchanged);
    when the suggested range excludes them anyway the note is one line.
    Series suggestions name the withdrawn versions they still admit;
    per-alternative suggestions that would admit one are not offered.
- Known-malicious packages (an OSV `MAL-` record that covers every version)
  are reported and set exit status 1, also when the registry has removed them.
- JSON: new `audit` fields `withdrawnVulnerable` (`version`, `advisories`,
  `withdrawn`: `removed` or `yanked`), `withdrawnExcluded`, `stillWithdrawn`,
  `malicious`, and `stillWithdrawn` in each of `seriesFloors`.
  `platformsDropped` for Rust is now a list of versions (`["1.65", ...,
  "1.70"]`, was `["1.65 to 1.70"]`).
- SARIF: new rules `malicious-package` (error) and
  `admitted-withdrawn-versions` (warning when the declaration admits nothing
  else, note otherwise). Code scanning shows these as new alerts.
- Text: the summary line counts known-malicious packages, declarations that
  admit only withdrawn vulnerable versions, declarations that also admitted
  some, and development declarations left out by `--skip-dev`; singular forms
  ("1 range audited"). Errors are printed once (on stderr too only with
  `--json` or `--sarif`). The help text lists one option per line.
- `--cache DIR` and `--cache-ttl MINUTES`: registry and OSV answers kept on
  disk between runs (also `cachedSources` in the API). Entries of another
  release or shape are fetched again; answers a transient failure left
  incomplete are not cached; an unusable directory gives one warning.
- `--version`. `--json` together with `--sarif` is a usage error (it used to
  print SARIF).
- Without arguments, the tool reads the manifests a directory argument finds,
  in the current directory only (`requirements-dev.txt`, `requirements.in`
  and `gems.rb` were missed).
- Results: Packagist versions that Composer normalizes alike ("1.0",
  "1.0.0") are the same release; the Go module proxy's 403 (a blocked,
  usually malicious module) means no versions instead of an error; registry
  reads are retried, honouring Retry-After.
- Library: `WithdrawnVersion`, `SeriesFloor`, `CacheOptions` and
  `OnlineOptions` types are exported.

## 0.5.0 (2026-12-24)

- Go modules: `go.mod` requirements (minimums), module proxy versions,
  retracted and excluded versions, GONOPROXY/GOPRIVATE, rewrites and `--fix`.
- The CLI ends quietly when its output pipe closes.

## 0.4.0 (2026-12-24)

- Package URLs (`pkg:pypi/django@5.0`, npm, cargo, composer, gem) audit the
  dependencies a published release declares.
- The report says when the registry has no versions of a package.

## 0.3.0 (2026-12-24)

- The platform versions a suggested lower bound would drop: Python
  (requires-python, Poetry's python, or `--python`), Node.js (engines.node),
  Rust (rust-version) and PHP (require.php).
- JSON output: `requiresPython` is now `platformRequirement`, with
  `platformsDropped`.
- A raised lower bound counts as dropping a platform version only if no
  release it admits supports that version; Node.js is compared by its even
  (LTS-line) majors.

## 0.2.0 (2026-12-24)

- Ranges with alternatives (npm, Composer, Poetry): each alternative raised
  to its own safe lower bound, as an additional suggestion.
- `--ignore ID` (advisory ids or aliases) and `--skip-dev`.
- Poetry: `[tool.poetry]` dependencies, dev-dependencies and groups in
  `pyproject.toml`, with Poetry's constraint syntax (checked against
  poetry-core) and Poetry's selection rules (allow-prereleases, yanked);
  `Pipfile` (allow_prereleases, bare versions as `==`).
- An unreadable manifest no longer stops the others from being audited.
- A directory argument stands for the manifests in its tree.
- `--sarif`: SARIF 2.1.0 output for code scanning (validated against the
  OASIS schema).
- Packagist: `composer.json` (require, require-dev), Composer constraints
  ported from composer/semver, Packagist metadata, rewrites and `--fix`;
  root-package stability (minimum-stability, @flags, named pre-releases).
- NuGet: MSBuild project files and `Directory.Packages.props`, NuGet version
  ranges (floating included) as NuGet.Versioning reads them, api.nuget.org
  versions, rewrites and `--fix`.
- RubyGems: `Gemfile` and `*.gemspec` (literal arguments), `Gem::Requirement`
  semantics, rubygems.org versions, rewrites (`"~> 2.0", ">= 2.2.26"`) and `--fix`.

## 0.1.0 (2026-12-23)

First release: audits the version ranges declared in `package.json`,
`pyproject.toml`, pip requirements files and `Cargo.toml` against OSV
advisories, with safe lower bounds, per-series lower bounds, verified
rewrites and `--fix`.
