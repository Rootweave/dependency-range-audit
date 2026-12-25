# Changelog

## Unreleased

- `--cache DIR` and `--cache-ttl MINUTES`: registry and OSV answers kept on
  disk between runs (also `cachedSources` in the API). Entries of another
  release or shape are fetched again; answers a transient failure left
  incomplete are not cached; an unusable directory gives one warning.
- Removed versions: known-vulnerable versions a range admitted while they
  were published (event-stream 3.3.6) are reported; known-malicious packages
  (OSV `MAL-` records) are reported and set exit status 1. Withdrawn versions
  the suggested range excludes anyway get a one-line note (`removedExcluded`);
  series suggestions list the withdrawn versions they still admit
  (`stillWithdrawn`), and per-alternative suggestions that admit one are not
  offered.
- Package URLs for NuGet, Go modules and Hex (`pkg:nuget/...`,
  `pkg:golang/...` with a version, a version without "v" or a commit,
  `pkg:hex/...`); NuGet SemVer 2.0.0 releases; retries for registry reads.
- mix.exs: `--fix` for aligned and multi-line tuples; `deps/` and `_build/`
  are skipped only next to a mix.exs.
- Hex (Elixir): `mix.exs` dependency tuples (multi-line ones too), Elixir's
  requirement syntax as Hex's resolver uses it (pre-releases included), hex.pm
  versions (waiting for its rate limit), rewrites (`~> 1.6.0 and >= 1.6.19`)
  and `--fix`; Mix's deps/ and _build/ are not searched.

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
