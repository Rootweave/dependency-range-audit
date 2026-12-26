// Advisories from another OSV-format source added to the OSV API's, per package: for example the records of
// @rootweave/cve-package-advisories (CVE records whose CNA names the package, for CVEs OSV does not have yet).
// Records the OSV answer already has (same id) are not added twice; aliases are merged later by distinctAdvisories.
import type { OsvRecord } from './osv.js'
import type { Ecosystem, Sources } from './sources.js'

export type ExtraLookup = (ecosystem: Ecosystem, name: string) => OsvRecord[]

export function withExtraAdvisories (inner: Sources, lookup: ExtraLookup): Sources {
  return {
    versions: (ecosystem, name) => inner.versions(ecosystem, name),
    advisories: async (ecosystem, name) => {
      const osv = await inner.advisories(ecosystem, name)
      const ids = new Set(osv.map((r) => r.id))
      let extra: OsvRecord[] = []
      try { extra = lookup(ecosystem, name) } catch {}
      return [...osv, ...extra.filter((r) => !ids.has(r.id))]
    }
  }
}
