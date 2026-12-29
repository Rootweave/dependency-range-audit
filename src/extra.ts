// Advisories from another OSV-format source added to the OSV API's, per package: for example the records of
// @rootweave/cve-package-advisories (CVE records and GitHub repository advisories naming the package, where OSV has no
// package entry).
// An extra record whose id or any alias is the id or an alias of a record OSV returned is left out: OSV has the
// vulnerability (a stale copy of the extra source must not widen OSV's ranges).
import type { OsvRecord } from './osv.js'
import type { Ecosystem, Sources } from './sources.js'

export type ExtraLookup = (ecosystem: Ecosystem, name: string) => OsvRecord[]

export function withExtraAdvisories (inner: Sources, lookup: ExtraLookup): Sources {
  return {
    versions: (ecosystem, name) => inner.versions(ecosystem, name),
    advisories: async (ecosystem, name) => {
      const osv = await inner.advisories(ecosystem, name)
      const known = new Set(osv.flatMap((r) => [r.id, ...(Array.isArray(r.aliases) ? r.aliases : [])]))
      const extra = lookup(ecosystem, name)
      return [...osv, ...extra.filter((r) => !known.has(r.id) && !(Array.isArray(r.aliases) ? r.aliases : []).some((a) => known.has(a)))]
    }
  }
}
