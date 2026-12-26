// The audit of one declared range: which admitted versions are known to be vulnerable, and the smallest lower bound
// that leaves none of them admitted.
import type { AuditContext, Ecosystem, PublishedVersion } from './ecosystems.js'
import { affects, type OsvRecord } from './osv.js'

export interface VulnerableVersion {
  version: string
  /** Advisory ids (OSV ids, e.g. GHSA-..., PYSEC-...); records that are aliases of each other are all listed. */
  advisories: string[]
}

export interface WithdrawnVersion extends VulnerableVersion {
  /**
   * 'removed': the registry no longer has it (it cannot be downloaded again); 'yanked': still downloadable, but
   * resolvers skip it unless a lockfile or an exact pin names it.
   */
  withdrawn: 'removed' | 'yanked'
}

/**
 * Groups advisory ids that denote the same vulnerability (OSV `aliases`, e.g. a GHSA and a PYSEC record of one
 * CVE): one id per group, a GHSA id if the group has one.
 */
export function distinctAdvisories (ids: string[], records: OsvRecord[]): string[] {
  const parent = new Map<string, string>()
  const find = (x: string): string => {
    let r = x
    while (parent.has(r) && parent.get(r) !== r) r = parent.get(r) as string
    parent.set(x, r)
    return r
  }
  const union = (a: string, b: string): void => {
    if (!parent.has(a)) parent.set(a, a)
    if (!parent.has(b)) parent.set(b, b)
    const ra = find(a)
    const rb = find(b)
    if (ra !== rb) parent.set(ra, rb)
  }
  const wanted = new Set(ids)
  for (const r of records) {
    if (!wanted.has(r.id)) continue
    union(r.id, r.id)
    for (const a of Array.isArray(r.aliases) ? r.aliases : []) if (typeof a === 'string') union(r.id, a)
  }
  const groups = new Map<string, string[]>()
  for (const id of wanted) {
    const root = find(id)
    groups.set(root, [...(groups.get(root) ?? []), id])
  }
  const rank = (id: string): string => (id.startsWith('GHSA-') ? '0' : '1') + id
  return [...groups.values()].map((g) => g.sort((a, b) => (rank(a) < rank(b) ? -1 : 1))[0] as string).sort()
}

export type Status =
  /** No admitted version is known to be vulnerable. */
  | 'ok'
  /** Raising the lower bound to `safeFloor` excludes every known-vulnerable admitted version. */
  | 'raise-floor'
  /** The newest admitted version is vulnerable: no lower bound helps. */
  | 'no-safe-version'
  /** The range admits no published version. */
  | 'no-versions'

export interface RangeAudit {
  status: Status
  /** Admitted published versions, ascending. */
  admitted: string[]
  /** How many versions the registry lists (0: the package is not published there). */
  published: number
  /** The admitted versions that are known to be vulnerable, ascending. */
  vulnerable: VulnerableVersion[]
  /** For 'raise-floor': the smallest admitted version above every vulnerable admitted version. */
  safeFloor: string | null
  /** For 'raise-floor': the range with its lower bound raised to safeFloor, verified; null if none was found. */
  rewritten: string | null
  /**
   * What the safe floor (or nextSafeOutside) needs of the platform: its Requires-Python (PyPI), engines.node (npm),
   * rust-version (crates.io) or PHP requirement (Packagist); null if it states none.
   */
  platformRequirement: string | null
  /** The platform versions the project supports (context.projectPlatform) that platformRequirement excludes. */
  platformsDropped: string[]
  /**
   * For 'no-safe-version': the smallest published, non-vulnerable, non-pre-release version above the newest
   * vulnerable admitted one (outside the range), or null if there is none. For 'no-versions' with withdrawn
   * vulnerable versions (a pin on one): the same above the newest withdrawn one.
   */
  nextSafeOutside: string | null
  /** Advisories whose ranges could not be evaluated for some admitted version (their versions do not parse). */
  unevaluated: string[]
  /** The advisories that affect admitted versions, one id per vulnerability (see distinctAdvisories). */
  distinct: string[]
  /**
   * Known-vulnerable versions the range admits that the registry has withdrawn: removed (often malicious ones such as
   * event-stream 3.3.6) or yanked. Admitted while they were available, so a lockfile from that time may hold one.
   */
  withdrawnVulnerable: WithdrawnVersion[]
  /**
   * For 'raise-floor' with a rewrite: `rewritten` admits none of the withdrawnVulnerable versions (checked against
   * them, as if they were published).
   */
  withdrawnExcluded: boolean
  /** For 'raise-floor': the withdrawnVulnerable versions that `rewritten` still admits (all of them if not checked). */
  stillWithdrawn: string[]
  /** Malicious-package advisories (OSV MAL- records) that cover every version of the package. */
  malicious: string[]
  /**
   * Lower bounds below safeFloor that make an older release series safe (e.g. Django 5.2.19 when some 6.0 versions
   * are vulnerable): each excludes every vulnerable version up to its series, but newer series keep the listed
   * vulnerable versions.
   */
  seriesFloors: SeriesFloor[]
  /**
   * For ranges with alternatives ("^7.0.0 || ^8.0.0"): each alternative raised to its own safe lower bound
   * ("^7.3.8 || ^8.3.7"), alternatives without a safe version dropped; null if that is not possible or not
   * different from `rewritten`.
   */
  perAlternative: string | null
}

export interface SeriesFloor {
  series: string
  floor: string
  rewritten: string | null
  platformRequirement: string | null
  platformsDropped: string[]
  /** Admitted versions at or above `floor` that are known to be vulnerable. */
  stillVulnerable: string[]
  /** Withdrawn known-vulnerable versions (see RangeAudit.withdrawnVulnerable) that `rewritten` still admits. */
  stillWithdrawn: string[]
}

export function auditRange (eco: Ecosystem, name: string, range: string, published: PublishedVersion[], records: OsvRecord[], context?: AuditContext): RangeAudit {
  const admitted = eco.admitted(range, published, context)
  const options = { ecosystem: eco.osv, name, normalizeName: eco.normalizeName, compare: eco.compare, same: eco.same }
  const unevaluated = new Set<string>()
  const advisoriesOf = (version: string): string[] => {
    const ids: string[] = []
    for (const r of records) {
      const hit = affects(r, version, options)
      if (hit === true) ids.push(r.id)
      else if (hit === null) unevaluated.add(r.id)
    }
    return ids
  }
  const platformOf = (version: string | undefined): string | null =>
    version === undefined ? null : published.find((p) => p.version === version)?.platform ?? null
  // The platform versions the project supports that none of the given releases supports.
  const droppedBy = (releases: string[]): string[] =>
    eco.platform === undefined || context?.projectPlatform === undefined || releases.length === 0 ? [] : eco.platform.dropped(context.projectPlatform, releases.map((v) => platformOf(v)))
  const admittedFrom = (bound: string): string[] => admitted.filter((v) => eco.compare(v, bound) >= 0)
  const vulnerable: VulnerableVersion[] = []
  for (const v of admitted) {
    const ids = advisoriesOf(v)
    if (ids.length > 0) vulnerable.push({ version: v, advisories: ids })
  }
  const target = eco.normalizeName(name)
  // Withdrawn versions: those advisories list but the registry no longer has, and yanked ones it still lists.
  // npm advisories list versions from the registry; elsewhere the lists also hold git tags and versions never
  // uploaded, so only malicious-package records (whose uploads are deleted) count there.
  const publishedStrings = new Set(published.map((p) => p.version))
  const isPublished = (v: string): boolean => publishedStrings.has(v) || published.some((p) => eco.same(p.version, v))
  const removed = new Set<string>()
  const addRemoved = (raw: string): void => {
    // OSV writes Go versions without the "v" the module proxy uses.
    const v = eco.osv === 'Go' && /^[0-9]/.test(raw) ? `v${raw}` : raw
    if (!eco.isValid(v) || isPublished(v) || removed.has(v) || [...removed].some((r) => eco.same(r, v))) return
    removed.add(v)
  }
  for (const r of records) {
    if (typeof r.withdrawn === 'string' && r.withdrawn !== '') continue
    if (eco.osv !== 'npm' && !/^MAL-/.test(r.id)) continue
    for (const a of Array.isArray(r.affected) ? r.affected : []) {
      if (a?.package?.ecosystem !== eco.osv || typeof a.package.name !== 'string' || eco.normalizeName(a.package.name) !== target) continue
      for (const v of Array.isArray(a.versions) ? a.versions : []) if (typeof v === 'string') addRemoved(v)
    }
  }
  const yanked = published.filter((p) => p.yanked === true).map((p) => p.version)
  const withdrawnVulnerable: WithdrawnVersion[] = []
  // As if the withdrawn versions were (still, or no longer yanked) published.
  const withdrawn = new Set([...removed, ...yanked])
  const all = [...published.map((p) => (p.yanked === true ? { ...p, yanked: false } : p)), ...[...removed].map((version) => ({ version }))]
  if (withdrawn.size > 0) {
    try {
      for (const v of eco.admitted(range, all, context)) {
        if (!withdrawn.has(v) || admitted.includes(v)) continue
        const ids = advisoriesOf(v)
        if (ids.length > 0) withdrawnVulnerable.push({ version: v, advisories: ids, withdrawn: removed.has(v) ? 'removed' : 'yanked' })
      }
    } catch {}
  }
  // The withdrawn vulnerable versions a suggested range still admits (null: it could not be evaluated).
  const withdrawnAdmittedBy = (candidate: string): string[] | null => {
    if (withdrawnVulnerable.length === 0) return []
    try {
      const got = new Set(eco.admitted(candidate, all, context))
      return withdrawnVulnerable.map((v) => v.version).filter((v) => got.has(v))
    } catch {
      return null
    }
  }
  // A malicious package: a MAL- record that covers every version: its ranges start at zero (and fix nothing), or its
  // version list holds every version the registry has (npm's 0.0.1-security placeholders aside). MAL- records for
  // some versions only (a compromised release of a real package) are advisories like any other.
  const ZERO = new Set(['0', '0.0.0', '0.0.0-0'])
  const real = published.map((p) => p.version).filter((v) => !/-security$/.test(v))
  const malicious = records.filter((r) => {
    if (!/^MAL-/.test(r.id) || (typeof r.withdrawn === 'string' && r.withdrawn !== '')) return false
    return (Array.isArray(r.affected) ? r.affected : []).some((a) => {
      if (a?.package?.ecosystem !== eco.osv || typeof a.package.name !== 'string' || eco.normalizeName(a.package.name) !== target) return false
      const ranges = (Array.isArray(a.ranges) ? a.ranges : []).filter((range) => range?.type !== 'GIT')
      if (ranges.length > 0 && ranges.every((range) => Array.isArray(range.events) && range.events.length > 0 && range.events.every((e) => typeof e.introduced === 'string' && ZERO.has(e.introduced)))) return true
      const listed = Array.isArray(a.versions) ? a.versions.filter((v): v is string => typeof v === 'string') : []
      return listed.length > 0 && real.every((v) => listed.some((l) => l === v || eco.same(l, v)))
    })
  }).map((r) => r.id).sort()
  const result: RangeAudit = {
    status: 'ok',
    withdrawnVulnerable,
    withdrawnExcluded: false,
    stillWithdrawn: [],
    malicious,
    admitted,
    published: published.length,
    vulnerable,
    safeFloor: null,
    rewritten: null,
    platformRequirement: null,
    platformsDropped: [],
    nextSafeOutside: null,
    unevaluated: [...unevaluated].sort(),
    seriesFloors: [],
    perAlternative: null,
    distinct: distinctAdvisories([...new Set(vulnerable.flatMap((v) => v.advisories))], records)
  }
  if (admitted.length === 0) {
    // A pin on a withdrawn vulnerable version (debug 4.4.2): the next safe published version above it.
    const newestWithdrawn = withdrawnVulnerable.map((v) => v.version).sort(eco.compare).at(-1)
    const next = newestWithdrawn === undefined
      ? undefined
      : published
        .filter((p) => p.yanked !== true && eco.isValid(p.version) && !eco.isPrerelease(p.version) && eco.compare(p.version, newestWithdrawn) > 0)
        .map((p) => p.version)
        .sort(eco.compare)
        .find((v) => advisoriesOf(v).length === 0)
    return { ...result, status: 'no-versions', nextSafeOutside: next ?? null, platformRequirement: platformOf(next), platformsDropped: next === undefined ? [] : droppedBy(published.filter((p) => p.yanked !== true && eco.isValid(p.version) && !eco.isPrerelease(p.version) && eco.compare(p.version, next) >= 0).map((p) => p.version)) }
  }
  if (vulnerable.length === 0) return result
  // Each alternative raised to its own floor (for range syntaxes with alternatives).
  const perAlternativeOf = (rewritten: string | null): string | null => {
    const alts = eco.alternatives?.(range) ?? []
    if (alts.length < 2) return null
    const kept: string[] = []
    for (const alt of alts) {
      let altAdmitted: string[]
      try { altAdmitted = eco.admitted(alt, published, context) } catch { return null }
      const bad = altAdmitted.filter((v) => advisoriesOf(v).length > 0)
      // Alternatives without a vulnerable (or without any published) version are kept as written.
      if (bad.length === 0) { kept.push(alt); continue }
      const newestBad = bad[bad.length - 1] as string
      const altFloor = altAdmitted.find((v) => eco.compare(v, newestBad) > 0)
      if (altFloor === undefined) continue
      const r = eco.raiseFloor(alt, altFloor, published, context)
      if (r === null) return null
      kept.push(r)
    }
    if (kept.length < 2) return null
    const candidate = kept.join(eco.alternativeSeparator ?? ' || ')
    if (candidate === range || candidate === rewritten) return null
    try {
      // Safe, and within the original range.
      const got = eco.admitted(candidate, published, context)
      const original = new Set(admitted)
      if (got.length === 0 || !got.every((v) => original.has(v) && advisoriesOf(v).length === 0)) return null
    } catch {
      return null
    }
    // Nor a withdrawn vulnerable version (a lockfile may hold one).
    if (withdrawnAdmittedBy(candidate)?.length !== 0) return null
    return candidate
  }
  const newest = (vulnerable[vulnerable.length - 1] as VulnerableVersion).version
  const above = admitted.filter((v) => eco.compare(v, newest) > 0)
  if (above.length === 0) {
    const outside = published
      .filter((p) => p.yanked !== true && eco.isValid(p.version) && !eco.isPrerelease(p.version) && eco.compare(p.version, newest) > 0)
      .map((p) => p.version)
      .sort(eco.compare)
      .find((v) => advisoriesOf(v).length === 0)
    return { ...result, status: 'no-safe-version', perAlternative: perAlternativeOf(null), nextSafeOutside: outside ?? null, platformRequirement: platformOf(outside), platformsDropped: outside === undefined ? [] : droppedBy(published.filter((p) => p.yanked !== true && eco.isValid(p.version) && !eco.isPrerelease(p.version) && eco.compare(p.version, outside) >= 0).map((p) => p.version)), unevaluated: [...unevaluated].sort() }
  }
  const floor = above[0] as string
  // Per release series below the floor's: the smallest admitted version above the series' newest vulnerable one.
  const seriesFloors: SeriesFloor[] = []
  const isVulnerable = new Set(vulnerable.map((v) => v.version))
  const bySeries = new Map<string, string[]>()
  for (const v of admitted) {
    const key = eco.series(v)
    const list = bySeries.get(key)
    if (list === undefined) bySeries.set(key, [v])
    else list.push(v)
  }
  for (const [series, versions] of bySeries) {
    const lastBad = versions.map((v) => isVulnerable.has(v)).lastIndexOf(true)
    const candidate = lastBad < 0 ? versions[0] : versions[lastBad + 1]
    if (candidate === undefined || eco.compare(candidate, floor) >= 0) continue
    // Only series whose own vulnerable versions it excludes, and that are not entirely safe below the floor.
    if (lastBad < 0 && !admitted.some((v) => isVulnerable.has(v) && eco.compare(v, candidate) < 0)) continue
    const stillVulnerable = vulnerable.map((v) => v.version).filter((v) => eco.compare(v, candidate) > 0)
    // A higher floor that leaves the same vulnerable versions as the previous one adds nothing.
    const previous = seriesFloors[seriesFloors.length - 1]
    if (previous !== undefined && previous.stillVulnerable.join('\0') === stillVulnerable.join('\0')) continue
    const seriesRewritten = eco.raiseFloor(range, candidate, published, context)
    seriesFloors.push({
      series,
      floor: candidate,
      rewritten: seriesRewritten,
      stillWithdrawn: seriesRewritten === null ? [] : withdrawnAdmittedBy(seriesRewritten) ?? withdrawnVulnerable.map((v) => v.version),
      platformRequirement: platformOf(candidate),
      platformsDropped: droppedBy(admittedFrom(candidate)),
      stillVulnerable
    })
  }
  const rewritten = eco.raiseFloor(range, floor, published, context)
  const stillWithdrawn = rewritten === null ? withdrawnVulnerable.map((v) => v.version) : withdrawnAdmittedBy(rewritten) ?? withdrawnVulnerable.map((v) => v.version)
  return {
    ...result,
    perAlternative: perAlternativeOf(rewritten),
    seriesFloors,
    status: 'raise-floor',
    safeFloor: floor,
    rewritten,
    withdrawnExcluded: rewritten !== null && withdrawnVulnerable.length > 0 && stillWithdrawn.length === 0,
    stillWithdrawn,
    platformRequirement: platformOf(floor),
    platformsDropped: droppedBy(admittedFrom(floor)),
    unevaluated: [...unevaluated].sort()
  }
}
