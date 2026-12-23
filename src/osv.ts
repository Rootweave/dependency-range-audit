// OSV records (https://ossf.github.io/osv-schema/): which versions of a package an advisory affects, by the
// schema's evaluation algorithm (the `versions` list, and the ECOSYSTEM and SEMVER ranges; GIT ranges are ignored
// because a version number cannot be placed on a commit graph).

export interface OsvEvent { introduced?: string, fixed?: string, last_affected?: string, limit?: string }
export interface OsvRange { type: string, events: OsvEvent[] }
export interface OsvAffected {
  package?: { ecosystem?: string, name?: string }
  ranges?: OsvRange[]
  versions?: string[]
}
export interface OsvRecord {
  id: string
  aliases?: string[]
  summary?: string
  withdrawn?: string
  modified?: string
  affected?: OsvAffected[]
}

/** Order of an ecosystem's versions; throws (or returns NaN) for a version it cannot order. */
export type Compare = (a: string, b: string) => number

function safeCompare (compare: Compare, a: string, b: string): number | null {
  try {
    const c = compare(a, b)
    return Number.isNaN(c) ? null : c
  } catch {
    return null
  }
}

type Point = { kind: 'introduced' | 'fixed' | 'last_affected', at: string }
const sortCache = new WeakMap<OsvRange, Map<Compare, Point[] | null>>()

function sortedPoints (range: OsvRange, points: Point[], compare: Compare): Point[] | null {
  let byCompare = sortCache.get(range)
  if (byCompare === undefined) { byCompare = new Map(); sortCache.set(range, byCompare) }
  const cached = byCompare.get(compare)
  if (cached !== undefined) return cached
  let failed = false
  const sorted = [...points].sort((x, y) => {
    if (x.at === y.at) return 0
    if (x.kind === 'introduced' && x.at === '0') return -1
    if (y.kind === 'introduced' && y.at === '0') return 1
    const c = safeCompare(compare, x.at, y.at)
    if (c === null) { failed = true; return 0 }
    return c
  })
  const result = failed ? null : sorted
  byCompare.set(compare, result)
  return result
}

/** Whether one range of an OSV `affected` entry contains the version; null if its events cannot be ordered. */
export function rangeContains (range: OsvRange, version: string, compare: Compare): boolean | null {
  if (typeof range !== 'object' || range === null) return null
  if (range.type !== 'ECOSYSTEM' && range.type !== 'SEMVER') return false
  const events = Array.isArray(range.events) ? range.events : []
  const limits: string[] = []
  const points: Point[] = []
  for (const e of events) {
    if (typeof e !== 'object' || e === null) return null
    if (typeof e.introduced === 'string') points.push({ kind: 'introduced', at: e.introduced })
    else if (typeof e.fixed === 'string') points.push({ kind: 'fixed', at: e.fixed })
    else if (typeof e.last_affected === 'string') points.push({ kind: 'last_affected', at: e.last_affected })
    else if (typeof e.limit === 'string') limits.push(e.limit)
    else return null
  }
  // The schema's algorithm: walk the events in version order; "0" as introduced is below every version.
  const sorted = sortedPoints(range, points, compare)
  if (sorted === null) return null
  let affected = false
  for (const p of sorted) {
    if (p.kind === 'introduced') {
      if (p.at === '0') { affected = true; continue }
      const c = safeCompare(compare, version, p.at)
      if (c === null) return null
      if (c >= 0) affected = true
    } else if (p.kind === 'fixed') {
      const c = safeCompare(compare, version, p.at)
      if (c === null) return null
      if (c >= 0) affected = false
    } else {
      const c = safeCompare(compare, version, p.at)
      if (c === null) return null
      if (c > 0) affected = false
    }
  }
  if (affected && limits.length > 0) {
    // A version at or above every limit is outside the range.
    let below = false
    for (const l of limits) {
      if (l === '*') { below = true; break }
      const c = safeCompare(compare, version, l)
      if (c === null) return null
      if (c < 0) below = true
    }
    if (!below) affected = false
  }
  return affected
}

export interface AffectsOptions {
  ecosystem: string
  name: string
  normalizeName: (name: string) => string
  compare: Compare
  /** Whether two version strings denote the same version (for the `versions` list). */
  same: (a: string, b: string) => boolean
}

/**
 * Whether the record affects the version of the package. `null` means the record's ranges for the package cannot
 * be evaluated (versions the ecosystem's order does not accept); such a record should be reported, not ignored.
 */
export function affects (record: OsvRecord, version: string, options: AffectsOptions): boolean | null {
  if (typeof record.withdrawn === 'string' && record.withdrawn !== '') return false
  const target = options.normalizeName(options.name)
  let unknown = false
  for (const a of Array.isArray(record.affected) ? record.affected : []) {
    if (a?.package?.ecosystem !== options.ecosystem || typeof a.package.name !== 'string') continue
    if (options.normalizeName(a.package.name) !== target) continue
    if (Array.isArray(a.versions) && a.versions.some((v) => typeof v === 'string' && options.same(v, version))) return true
    for (const r of Array.isArray(a.ranges) ? a.ranges : []) {
      const inside = rangeContains(r, version, options.compare)
      if (inside === true) return true
      if (inside === null) unknown = true
    }
  }
  return unknown ? null : false
}
