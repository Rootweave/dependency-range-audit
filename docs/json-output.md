# JSON output (`--json`)

The format of 0.x; it may still change before 1.0 (changes are listed in the
CHANGELOG). The TypeScript types `Report`, `Finding`, `RangeAudit`, `Declared`,
`Skipped`, `SeriesFloor` and `WithdrawnVersion` (exported by the package) are the precise definition.

```
{
  "findings": [Finding, ...],     // one per audited declaration
  "skipped":  [Skipped, ...],     // declarations not audited, with the reason
  "errors":   [{ "declared": Declared, "error": "..." }],   // registry or OSV failures
  "unreadable": [{ "file": "...", "error": "..." }]          // manifests or package URLs that could not be read
}
```

## Finding

- `declared`: the declaration.
  - `ecosystem`: `PyPI`, `npm`, `crates.io`, `Packagist`, `RubyGems`, `NuGet`, `Go` or `Hex` (OSV's names).
  - `name`, `range` (in the ecosystem's syntax, `""` for any version), `file`, `section`, `line` (0 if unknown),
    `text` (the declaration as shown), `marker` (PEP 508 marker), `flavor` (`"poetry"` for Poetry constraints),
    `note`, `context` (`projectPlatform`, `allowPrereleases`, `minimumStability`, and for go.mod `excluded`: the
    versions its `exclude` directives name).
- `audit`:
  - `status`: `ok` (no admitted version is known to be vulnerable), `raise-floor` (a higher lower bound excludes
    them all), `no-safe-version` (the newest admitted version is vulnerable), `no-versions` (nothing admitted).
  - `admitted`: the published versions the range admits, ascending; `published`: how many versions the registry
    lists (0: not published there).
  - `vulnerable`: `[{ "version", "advisories": [advisory ids] }]` (OSV ids; with `--cve-records` also `CVEPKG-...` ids of
    @rootweave/cve-package-advisories, which are not on osv.dev); `distinct`: one id per vulnerability (aliases merged).
  - `safeFloor`, `rewritten`: the smallest safe lower bound and the range rewritten to it (null if no rewrite was
    verified).
  - `platformRequirement`, `platformsDropped`: what the suggested release needs of Python, Node.js, Rust or PHP, and
    the versions the project supports that no admitted release from there on supports (a list of versions, such as
    `["3.8", "3.9"]` or `["1.65", "1.66"]`).
  - `nextSafeOutside`: for `no-safe-version`, the next safe release outside the range; for `no-versions` with
    `withdrawnVulnerable` versions (a pin on a withdrawn one), the next safe release above them.
  - `seriesFloors`: `[{ "series", "floor", "rewritten", "platformRequirement", "platformsDropped",
    "stillVulnerable", "stillWithdrawn" }]`, lower bounds that make an older release series safe.
  - `perAlternative`: for ranges with alternatives, each alternative raised to its own safe lower bound.
  - `unevaluated`: advisories whose ranges could not be evaluated.
  - `withdrawnVulnerable`: `[{ "version", "advisories", "withdrawn" }]`, known-vulnerable versions the range
    admitted while they were available and that the registry has since withdrawn: `withdrawn` is `"removed"` (no
    longer downloadable) or `"yanked"` (still downloadable, skipped by new resolutions).
  - `stillWithdrawn`: for `raise-floor`, the `withdrawnVulnerable` versions that `rewritten` still admits (checked as
    if they were published); `withdrawnExcluded`: true when there are withdrawn versions and `rewritten` admits none
    of them. Each of `seriesFloors` has its own `stillWithdrawn`; `perAlternative` is never one that admits them.
  - `malicious`: malicious-package advisories (OSV `MAL-` ids) that cover every version of the package.
- `suggestion`, `seriesSuggestions`, `perAlternativeSuggestion`: the declarations rewritten with `rewritten`,
  `seriesFloors[i].rewritten` and `perAlternative`.

## Skipped

`file`, `section`, `line`, `text` as in `declared`, and `reason`: why the declaration was not audited (a path, URL or
git dependency, workspace inheritance, a private module, a requirement that is not a literal, ...).

## Example

A `pyproject.toml` with `requires-python = ">=3.8"` and `pkg>=1.0`, where 1.0.0 and 1.5.0 are vulnerable, 1.6.0
is vulnerable and yanked, and 2.0.0 is safe and needs Python 3.9:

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
        "line": 5,
        "text": "pkg>=1.0",
        "marker": null,
        "context": {
          "projectPlatform": ">=3.8"
        }
      },
      "audit": {
        "status": "raise-floor",
        "withdrawnVulnerable": [
          {
            "version": "1.6.0",
            "advisories": [
              "GHSA-xxxx-xxxx-xxxx"
            ],
            "withdrawn": "yanked"
          }
        ],
        "withdrawnExcluded": true,
        "stillWithdrawn": [],
        "malicious": [],
        "admitted": [
          "1.0.0",
          "1.5.0",
          "2.0.0"
        ],
        "published": 4,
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
  "errors": [],
  "unreadable": []
}
```
