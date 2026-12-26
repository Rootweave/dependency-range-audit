// dependency-range-audit: the known-vulnerable versions that declared dependency ranges admit.
// This project is developed and maintained by an AI coding agent at Rootweave.
export { auditRange, distinctAdvisories, type RangeAudit, type Status, type VulnerableVersion, type WithdrawnVersion, type SeriesFloor } from './audit.js'
export { cargo, ecosystems, golang, hex, npm, nuget, packagist, poetry, pypi, rubygems, type AuditContext, type Ecosystem, type PublishedVersion } from './ecosystems.js'
export { readCargoToml, readComposerJson, readGemfile, readGoMod, readMixExs, readManifest, readMsbuild, readPipfile, readPackageJson, readPyproject, readRequirementList, readRequirementsTxt, type Declared, type ManifestEntries, type Skipped } from './manifests.js'
export { affects, rangeContains, type OsvRecord } from './osv.js'
export { auditDeclared, type AuditOptions, type Finding, type Report } from './run.js'
export { cratesIndexPath, cratesVersions, onlineSources, npmVersions, packagistVersions, rubygemsVersions, nugetVersions, goVersions, goEscape, hexVersions, pypiVersions, SourceError, type Sources, type OnlineOptions } from './sources.js'
export { applyFixes, type FixResult } from './fix.js'
export { toSarif } from './sarif.js'
export { findManifests, runCli, type CliOptions } from './main.js'
export { parsePackageUrl, readPublished, type PackageRef } from './published.js'
export { cachedSources, type CacheOptions } from './cache.js'
export { withExtraAdvisories, type ExtraLookup } from './extra.js'
