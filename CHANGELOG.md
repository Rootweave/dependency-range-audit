# Changelog

## Unreleased

- Packagist: `composer.json` (require, require-dev), Composer constraints
  ported from composer/semver, Packagist metadata, rewrites and `--fix`.

## 0.1.0 (2026-12-23)

First release: audits the version ranges declared in `package.json`,
`pyproject.toml`, pip requirements files and `Cargo.toml` against OSV
advisories, with safe lower bounds, per-series lower bounds, verified
rewrites and `--fix`.
