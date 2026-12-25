# JSON output (`--json`)

The format of 0.x; it may still change before 1.0 (changes are listed in the
CHANGELOG). The TypeScript types `Report`, `Finding`, `RangeAudit`, `Declared`
and `Skipped` (exported by the package) are the precise definition.

```
{
  "findings": [Finding, ...],     // one per audited declaration
  "skipped":  [Skipped, ...],     // declarations not audited, with the reason
  "errors":   [{ "declared": Declared, "error": "..." }],   // registry or OSV failures
  "unreadable": [{ "file": "...", "error": "..." }]          // manifests that could not be read (if any)
}
```

## Finding

- `declared`: the declaration.
  - `ecosystem`: `PyPI`, `npm`, `crates.io`, `Packagist`, `RubyGems` or `NuGet` (OSV's names).
  - `name`, `range` (in the ecosystem's syntax, `""` for any version), `file`, `section`, `line` (0 if unknown),
    `text` (the declaration as shown), `marker` (PEP 508 marker), `flavor` (`"poetry"` for Poetry constraints),
    `note`, `context` (`projectPlatform`, `allowPrereleases`, `minimumStability`).
- `audit`:
  - `status`: `ok` (no admitted version is known to be vulnerable), `raise-floor` (a higher lower bound excludes
    them all), `no-safe-version` (the newest admitted version is vulnerable), `no-versions` (nothing admitted).
  - `admitted`: the published versions the range admits, ascending; `published`: how many the registry lists.
  - `vulnerable`: `[{ "version", "advisories": [OSV ids] }]`; `distinct`: one id per vulnerability (aliases merged).
  - `safeFloor`, `rewritten`: the smallest safe lower bound and the range rewritten to it (null if no rewrite was
    verified).
  - `platformRequirement`, `platformsDropped`: what the suggested release needs of Python, Node.js, Rust or PHP, and
    the versions the project supports that no admitted release from there on supports.
  - `nextSafeOutside`: for `no-safe-version`, the next safe release outside the range.
  - `seriesFloors`: `[{ "series", "floor", "rewritten", "platformRequirement", "platformsDropped",
    "stillVulnerable", "stillWithdrawn" }]`, lower bounds that make an older release series safe.
  - `perAlternative`: for ranges with alternatives, each alternative raised to its own safe lower bound.
  - `unevaluated`: advisories whose ranges could not be evaluated.
  - `withdrawnVulnerable`: `[{ "version", "advisories" }]`, known-vulnerable versions the range admits that the registry
    has removed or yanked (admitted while they were available).
  - `withdrawnExcluded`: true when `rewritten` admits none of the `withdrawnVulnerable` versions (checked as if they
    were published). Each of `seriesFloors` has `stillWithdrawn`, the ones its `rewritten` still admits;
    `perAlternative` is never one that admits them.
  - `malicious`: malicious-package advisories (OSV `MAL-` ids) for the package itself.
  - `published`: how many versions the registry lists (0: not published there).
- `suggestion`, `seriesSuggestions`, `perAlternativeSuggestion`: the declarations rewritten with `rewritten`,
  `seriesFloors[i].rewritten` and `perAlternative`.

## Example

```json
{
  "findings": [
    {
      "declared": {
        "ecosystem": "PyPI",
        "name": "pkg",
        "range": ">=1.0",
        "file": "pyproject.toml",
        "section": "project.dependencies",
        "line": 3,
        "text": "pkg>=1.0",
        "marker": null,
        "context": {
          "projectPlatform": ">=3.8"
        }
      },
      "audit": {
        "status": "raise-floor",
        "admitted": [
          "1.0.0",
          "1.5.0",
          "2.0.0"
        ],
        "published": 3,
        "vulnerable": [
          {
            "version": "1.0.0",
            "advisories": [
              "GHSA-xxxx-xxxx-xxxx"
            ]
          },
          {
            "version": "1.5.0",
            "advisories": [
              "GHSA-xxxx-xxxx-xxxx"
            ]
          }
        ],
        "safeFloor": "2.0.0",
        "rewritten": ">=2.0.0",
        "platformRequirement": ">=3.9",
        "platformsDropped": [
          "3.8"
        ],
        "nextSafeOutside": null,
        "unevaluated": [],
        "seriesFloors": [],
        "perAlternative": null,
        "distinct": [
          "GHSA-xxxx-xxxx-xxxx"
        ]
      },
      "suggestion": "pkg>=2.0.0",
      "seriesSuggestions": [],
      "perAlternativeSuggestion": null
    }
  ],
  "skipped": [],
  "errors": []
}
```
