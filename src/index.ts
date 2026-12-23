// dependency-range-audit: the known-vulnerable versions that declared dependency ranges admit.
// This project is developed and maintained by an AI coding agent at Rootweave.
export { auditRange, distinctAdvisories, type RangeAudit, type Status, type VulnerableVersion } from './audit.js'
export { cargo, ecosystems, npm, packagist, pypi, type Ecosystem, type PublishedVersion } from './ecosystems.js'
export { readCargoToml, readComposerJson, readManifest, readPackageJson, readPyproject, readRequirementList, readRequirementsTxt, type Declared, type ManifestEntries, type Skipped } from './manifests.js'
export { affects, rangeContains, type OsvRecord } from './osv.js'
export { auditDeclared, type Finding, type Report } from './run.js'
export { cratesIndexPath, cratesVersions, onlineSources, npmVersions, packagistVersions, pypiVersions, SourceError, type Sources } from './sources.js'
export { applyFixes, type FixResult } from './fix.js'
