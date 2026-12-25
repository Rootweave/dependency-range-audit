// What a range admits in each ecosystem, and how to raise its lower bound in the ecosystem's own syntax.
import semver from 'semver'
import { filterVersions, isPinned, matchesClause, namesPrerelease, parseSpecifiers, type Clause } from './pypi/specifier.js'
import { poetryToPep440 } from './pypi/poetry.js'
import { node, php, python, rust, type Platform } from './platforms.js'
import { compareGoVersions, isValidGoVersion, parseGoVersion } from './golang/semver.js'
import { compareHexVersions, hexMatches, isValidHexVersion, parseHexRequirement, parseHexVersion } from './hex/version.js'
import { compareParsed, compareVersions as comparePep440, isPrerelease, parseVersion, type Pep440Version } from './pypi/version.js'
import { normalizeName as normalizePypiName } from './pypi/requirement.js'
import { compareNuGet, isNuGetPrerelease, matchesFloat, nugetAdmits, parseNuGetRange, parseNuGetVersion, type NuGetRange } from './nuget/version.js'
import { gemRequirementPrerelease, gemSatisfiedBy, parseGemRequirement, type GemComparator } from './rubygems/requirement.js'
import { compareGemVersions, gemSegments, isGemPrerelease, isValidGemVersion } from './rubygems/version.js'
import { parseConstraints as parseComposer, parseStability, satisfiesNormalized, type ConstraintSet } from './composer/constraint.js'
import { normalizeComposer, phpTrim, phpVersionCompare, stripV } from './composer/version.js'
import { compareVersions as compareCargo, isValidVersion as isValidCargo, matches as cargoMatches, parseReq as parseCargoReq, parseVersion as parseCargoVersion, type Comparator as CargoComparator } from './cargo/semver.js'

/** A published version as the registry lists it. */
export interface PublishedVersion {
  version: string
  /** PyPI: every file of the release is yanked (PEP 592). Installers skip yanked releases if they can. */
  yanked?: boolean
  /** npm: the version is deprecated (still installable). */
  deprecated?: boolean
  /**
   * What the release needs of the platform, if it says: Requires-Python (PyPI), engines.node (npm), rust-version
   * (crates.io), the PHP requirement (Packagist).
   */
  platform?: string
}

/** What a manifest says beyond the range itself. */
export interface AuditContext {
  /** composer.json's minimum-stability (Composer's default: stable). */
  minimumStability?: string
  /** Pre-releases are candidates too (Poetry's allow-prereleases, pipenv's allow_prereleases, pip's --pre). */
  allowPrereleases?: boolean
  /** The project's own platform requirement (requires-python, engines.node, rust-version, require.php). */
  projectPlatform?: string
  /** Go: versions the go.mod excludes. */
  excluded?: string[]
}

export interface Ecosystem {
  /** The OSV ecosystem name. */
  osv: 'PyPI' | 'npm' | 'crates.io' | 'Packagist' | 'RubyGems' | 'NuGet' | 'Go' | 'Hex'
  normalizeName: (name: string) => string
  isValid: (version: string) => boolean
  compare: (a: string, b: string) => number
  same: (a: string, b: string) => boolean
  isPrerelease: (version: string) => boolean
  /** Whether the range text is valid in this ecosystem. */
  isValidRange: (range: string) => boolean
  /** The release series of a version: its first two release numbers (major.minor). */
  series: (version: string) => string
  /** The published versions the range admits, ascending. */
  admitted: (range: string, published: PublishedVersion[], context?: AuditContext) => string[]
  /**
   * The range rewritten so that it admits exactly the versions it admits now that are >= floor (on the published
   * versions, and for npm also on all versions, by node-semver's subset check). null if no rewrite is verified.
   */
  raiseFloor: (range: string, floor: string, published: PublishedVersion[], context?: AuditContext) => string | null
  /** The platform whose versions a release can require (Python, Node.js, Rust, PHP). */
  platform?: Platform
  /** For range syntaxes with alternatives ("||"): split a range into them. */
  alternatives?: (range: string) => string[]
  /** How alternatives are joined (" || " unless given). */
  alternativeSeparator?: string
}

const splitBars = (range: string): string[] => range.split(/\|\|?/).map((a) => a.trim())

const sortAscending = (eco: Pick<Ecosystem, 'compare'>, versions: string[]): string[] => [...versions].sort(eco.compare)

const sameList = (a: string[], b: string[]): boolean => a.length === b.length && a.every((x, i) => x === b[i])

// --- PyPI ---

function pypiAdmitted (range: string, published: PublishedVersion[], context?: AuditContext): string[] {
  const clauses = parseSpecifiers(range)
  // pip drops versions that are not PEP 440, filters the rest with the specifier set (yanked ones included), and
  // then skips yanked releases unless every match is yanked and the set pins a version (PEP 592).
  const valid = published.filter((p) => parseVersion(p.version) !== null)
  const yanked = new Set(valid.filter((p) => p.yanked === true).map((p) => p.version))
  let result = context?.allowPrereleases === true
    ? valid.map((p) => p.version).filter((v) => clauses.every((c) => matchesClause(c, v, parseVersion(v) as Pep440Version)))
    : filterVersions(clauses, valid.map((p) => p.version))
  if (!(result.length > 0 && result.every((v) => yanked.has(v)) && isPinned(clauses))) result = result.filter((v) => !yanked.has(v))
  return sortAscending(pypi, result)
}

function joinClauses (range: string, clauses: Clause[], replace: Map<Clause, string>): string {
  let out = ''
  let at = 0
  for (const c of clauses) {
    const r = replace.get(c)
    if (r === undefined) continue
    out += range.slice(at, c.start) + r
    at = c.end
  }
  return out + range.slice(at)
}

function pypiRaiseFloor (range: string, floor: string, published: PublishedVersion[], context?: AuditContext): string | null {
  const clauses = parseSpecifiers(range)
  const f = parseVersion(floor)
  if (f === null) return null
  const expected = pypiAdmitted(range, published, context).filter((v) => comparePep440(v, floor) >= 0)
  // A clause naming a pre-release admits pre-releases for the whole set: a rewrite must not add or remove one, or
  // it would behave differently on versions published later. So a pre-release floor is only added, never
  // substituted, and only if the range already names a pre-release.
  const pre = namesPrerelease(clauses)
  if (isPrerelease(f) && !pre) return null
  const candidates: string[] = []
  // 1. Raise an existing lower bound in place.
  for (const c of clauses) {
    if (c.operator === '>=' || c.operator === '>') candidates.push(joinClauses(range, clauses, new Map([[c, `>=${floor}`]])))
  }
  // 2. ~=X.Y keeps its upper bound if the floor has the same release prefix and no more components.
  for (const c of clauses) {
    if (c.operator !== '~=') continue
    const x = parseVersion(c.version)
    if (x === null) continue
    const n = x.release.length
    const fr = f.release
    if (isPrerelease(f) || f.post !== null || f.local !== null || fr.length > n) continue
    const padded = [...fr, ...Array<string>(n - fr.length).fill('0')]
    candidates.push(joinClauses(range, clauses, new Map([[c, `~=${padded.join('.')}`]])))
  }
  // 3. Add a lower bound (after a trailing comma, if there is one).
  let body = range.trimEnd()
  if (body.endsWith(',')) body = body.slice(0, -1).trimEnd()
  candidates.push(clauses.length === 0 ? `>=${floor}` : `${body},>=${floor}`)
  for (const candidate of candidates) {
    let got: string[]
    try {
      if (namesPrerelease(parseSpecifiers(candidate)) !== pre) continue
      got = pypiAdmitted(candidate, published, context)
    } catch { continue }
    if (sameList(got, expected)) return candidate
  }
  return null
}

export const pypi: Ecosystem = {
  osv: 'PyPI',
  normalizeName: normalizePypiName,
  isValid: (v) => parseVersion(v) !== null,
  compare: comparePep440,
  same: (a, b) => {
    const x = parseVersion(a)
    const y = parseVersion(b)
    return x !== null && y !== null && compareParsed(x, y) === 0
  },
  isPrerelease: (v) => {
    const p = parseVersion(v)
    return p !== null && isPrerelease(p)
  },
  isValidRange: (range) => {
    try { parseSpecifiers(range); return true } catch { return false }
  },
  series: (v) => {
    const p = parseVersion(v)
    if (p === null) return v
    return (p.epoch !== '0' ? `${p.epoch}!` : '') + [...p.release, '0'].slice(0, 2).join('.')
  },
  platform: python,
  admitted: pypiAdmitted,
  raiseFloor: pypiRaiseFloor
}

// --- Poetry ([tool.poetry] constraints on PyPI) ---

/**
 * Poetry 2's selection (Repository.find_packages): the versions any alternative allows; yanked releases only if the
 * constraint is one exact version; pre-releases only if allow-prereleases is set or no stable version matches.
 */
function poetryAdmitted (range: string, published: PublishedVersion[], context?: AuditContext): string[] {
  const alts = poetryToPep440(range)
  const exact = alts.length === 1 && /^==[^*,]+$/.test(alts[0] as string)
  const allowed = published.filter((p) => (exact || p.yanked !== true) && poetryMatches(range, p.version)).map((p) => p.version)
  const stable = allowed.filter((v) => !isPrerelease(parseVersion(v) as Pep440Version))
  return sortAscending(pypi, context?.allowPrereleases === true || stable.length === 0 ? allowed : stable)
}

function poetryMatches (range: string, version: string): boolean {
  const v = parseVersion(version)
  if (v === null) return false
  return poetryToPep440(range).some((alt) => parseSpecifiers(alt).every((c) => matchesClause(c, version, v)))
}

function poetryRaiseFloor (range: string, floor: string, published: PublishedVersion[], context?: AuditContext): string | null {
  const f = parseVersion(floor)
  if (f === null || isPrerelease(f)) return null
  // Versions to check a candidate on: the published ones, the floor, and some around every number in the original
  // and in the candidate (so that a candidate's own bounds are probed too).
  const base = new Set(published.map((p) => p.version).filter((v) => parseVersion(v) !== null))
  base.add(floor)
  const around = (text: string): Set<string> => {
    const out = new Set(base)
    for (const m of text.matchAll(/\d+(?:\.\d+)*/g)) {
      const parts = m[0].split('.').map((x) => BigInt(x))
      for (let i = 0; i < parts.length + 1; i++) {
        for (const d of [-1n, 0n, 1n]) {
          const q = [...parts, 0n].slice(0, Math.max(parts.length, i + 1))
          q[i] = (q[i] as bigint) + d
          if ((q[i] as bigint) < 0n) continue
          const b = q.slice(0, i + 1).join('.')
          for (const suffix of ['', '.1', '.0.1', 'a1', '.post1', '.dev0']) out.add(b + suffix)
        }
      }
    }
    return out
  }
  for (const pv of poetryToPep440(range)) for (const m of pv.matchAll(/\d+(?:\.\d+)*/g)) base.add(m[0])
  const kept: string[] = []
  for (const part of range.split(/\|\|?/)) {
    const alt = part.trim()
    const probe = around(alt)
    if (![...probe].some((v) => pypi.compare(v, floor) >= 0 && poetryMatches(alt, v))) continue
    const candidates = [alt]
    if (alt.startsWith('^')) candidates.push(`^${floor}`)
    if (/^~(?!=)/.test(alt)) candidates.push(`~${floor}`)
    const lower = /^>=?\s*[^\s,]+/.exec(alt)
    if (lower !== null) candidates.push(`>=${floor}` + alt.slice(lower[0].length))
    candidates.push(alt === '*' ? `>=${floor}` : `${alt},>=${floor}`)
    const found = candidates.find((c) => {
      try {
        // The candidate's own bounds, written as PEP 440, are probed as well.
        const both = around(`${alt} ${c} ${poetryToPep440(c).join(' ')}`)
        return [...both].every((v) => poetryMatches(c, v) === (poetryMatches(alt, v) && pypi.compare(v, floor) >= 0))
      } catch {
        return false
      }
    })
    if (found === undefined) return null
    kept.push(found)
  }
  if (kept.length === 0) return null
  const candidate = kept.join(' || ')
  try {
    const expected = poetryAdmitted(range, published, context).filter((v) => pypi.compare(v, floor) >= 0)
    if (!sameList(poetryAdmitted(candidate, published, context), expected)) return null
  } catch {
    return null
  }
  return candidate
}

// --- npm ---

function npmAdmitted (range: string, published: PublishedVersion[]): string[] {
  const r = new semver.Range(range)
  return sortAscending(npm, published.map((p) => p.version).filter((v) => semver.valid(v) !== null && r.test(v)))
}

// One comparator set of a range: rewrite its lower bound, keeping the operator style where the meaning allows.
function alternativeCandidates (alt: string, floor: string): string[] {
  const text = alt.trim()
  const out: string[] = []
  const caret = /^\^\s*v?([0-9xX*]+(?:\.[0-9xX*]+){0,2}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$/.exec(text)
  const tilde = /^~>?\s*v?([0-9xX*]+(?:\.[0-9xX*]+){0,2}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$/.exec(text)
  if (caret !== null) out.push(`^${floor}`)
  if (tilde !== null) out.push(`~${floor}`)
  // A partial or x-range (1, 1.x, 1.2.*) is a caret or tilde range in disguise.
  if (/^v?\d+(?:\.(?:x|X|\*))?(?:\.(?:x|X|\*))?$/.test(text)) out.push(`^${floor}`)
  if (/^v?\d+\.\d+(?:\.(?:x|X|\*))?$/.test(text)) out.push(`~${floor}`)
  // A hyphen range keeps its upper end.
  const hyphen = /^(\S+)\s+-\s+(\S+)$/.exec(text)
  if (hyphen !== null) out.push(`${floor} - ${hyphen[2] as string}`)
  // Replace a >= or > comparator.
  const parts = text.split(/\s+/)
  const lower = parts.findIndex((p) => /^>=?/.test(p))
  if (lower >= 0) {
    const next = [...parts]
    next[lower] = `>=${floor}`
    out.push(next.join(' '))
  }
  if (text === '' || text === '*' || text === 'x' || text === 'X') out.push(`>=${floor}`)
  // Otherwise intersect: node-semver's comparators of the alternative and the bound. (A hyphen range cannot be
  // combined with other comparators as written.)
  out.push(hyphen !== null ? `${new semver.Range(text).range} >=${floor}` : `${text} >=${floor}`)
  return out
}

function npmRaiseFloor (range: string, floor: string, published: PublishedVersion[]): string | null {
  // A pre-release floor would allow other pre-releases of its version in every alternative it is added to.
  if (semver.valid(floor) === null || semver.prerelease(floor) !== null) return null
  let whole: semver.Range
  try { whole = new semver.Range(range) } catch { return null }
  const expected = npmAdmitted(range, published).filter((v) => semver.gte(v, floor))
  const bound = `>=${floor}`
  const kept: string[] = []
  for (const alt of range.split('||')) {
    const text = alt.trim()
    let r: semver.Range
    try { r = new semver.Range(text === '' ? '*' : text) } catch { return null }
    // Alternatives entirely below the floor are dropped; those entirely above it are kept as written. Both
    // decisions include pre-releases, which node-semver's defaults would leave out of the comparison.
    if (!semver.intersects(r, bound, { includePrerelease: true })) continue
    if (semver.subset(r, bound, { includePrerelease: true })) { kept.push(text); continue }
    const target = `${r.range === '' ? '*' : r.range} ${bound}`
    const found = alternativeCandidates(text, floor).find((c) => {
      try {
        return semver.subset(c, target) && semver.subset(target, c)
      } catch {
        return false
      }
    })
    if (found === undefined) return null
    kept.push(found)
  }
  if (kept.length === 0) return null
  const candidate = kept.join(' || ')
  try {
    // The whole range as node-semver reads it must equal the candidate: an alternative that admits everything
    // makes the whole range '*', which drops the other alternatives' pre-release allowances.
    // node-semver's subset is conservative with pre-releases, so this runs only where the collapse happened.
    if (whole.set.length < range.split('||').length) {
      const target = whole.set.map((set) => `${set.map((c) => c.value).join(' ') || '*'} ${bound}`).join(' || ')
      if (!semver.subset(candidate, target) || !semver.subset(target, candidate)) return null
    }
    if (!sameList(npmAdmitted(candidate, published), expected)) return null
  } catch {
    return null
  }
  return candidate
}

export const npm: Ecosystem = {
  osv: 'npm',
  normalizeName: (name) => name,
  isValid: (v) => semver.valid(v) !== null,
  compare: (a, b) => semver.compare(a, b),
  same: (a, b) => semver.valid(a) !== null && semver.valid(b) !== null && semver.eq(a, b),
  isPrerelease: (v) => semver.prerelease(v) !== null,
  isValidRange: (range) => semver.validRange(range) !== null,
  series: (v) => {
    const p = semver.parse(v)
    return p === null ? v : `${p.major}.${p.minor}`
  },
  platform: node,
  admitted: npmAdmitted,
  raiseFloor: npmRaiseFloor,
  alternatives: (range) => range.split('||').map((a) => a.trim())
}

// --- crates.io ---

function cargoAdmitted (range: string, published: PublishedVersion[]): string[] {
  const req = parseCargoReq(range)
  // Cargo does not pick yanked versions for a new resolution.
  return sortAscending(cargo, published
    .filter((p) => p.yanked !== true && isValidCargo(p.version))
    .map((p) => p.version)
    .filter((v) => cargoMatches(req, parseCargoVersion(v))))
}

/** Versions around every number in the requirements and the floor, with pre-releases: where two ranges can differ. */
const MAX_U64 = (1n << 64n) - 1n

function cargoProbe (reqs: CargoComparator[][], floor: string, published: PublishedVersion[]): string[] {
  const out = new Set<string>(published.map((p) => p.version).filter(isValidCargo))
  const f = parseCargoVersion(floor)
  const points: Array<[bigint, bigint, bigint]> = [[f.major, f.minor, f.patch]]
  for (const req of reqs) for (const c of req) points.push([c.major, c.minor ?? 0n, c.patch ?? 0n])
  for (const [M, m, p] of points) {
    for (const dM of [-1n, 0n, 1n]) {
      for (const dm of [-1n, 0n, 1n]) {
        for (const dp of [-1n, 0n, 1n]) {
          const v = [M + dM, dM === 0n ? m + dm : 0n, dM === 0n && dm === 0n ? p + dp : 0n]
          if (v.some((x) => x < 0n || x >= MAX_U64)) continue
          const base = v.join('.')
          out.add(base)
          out.add(`${base}-alpha`)
          out.add(`${base}-0`)
          if (m + dm < MAX_U64) out.add(`${M + dM}.${m + dm < 0n ? 0n : m + dm}.999`)
        }
      }
    }
  }
  for (const req of reqs) for (const c of req) if (c.pre !== '' && c.patch !== null && c.minor !== null) out.add(`${c.major}.${c.minor}.${c.patch}-${c.pre}`)
  return [...out]
}

function cargoRaiseFloor (range: string, versionFloor: string, published: PublishedVersion[]): string | null {
  // Cargo ignores build metadata in requirements; the floor is written without it.
  const floor = versionFloor.replace(/\+.*$/, '')
  let original: CargoComparator[]
  try { original = parseCargoReq(range) } catch { return null }
  const f = parseCargoVersion(floor)
  if (f.pre !== '') return null
  const candidates: string[] = []
  const replace = (c: CargoComparator, text: string): string => range.slice(0, c.start) + text + range.slice(c.end)
  for (const c of original) {
    if (c.op === '^') candidates.push(replace(c, range.slice(c.start, c.end).trimStart().startsWith('^') ? `^${floor}` : floor))
    if (c.op === '~') candidates.push(replace(c, `~${floor}`))
    if (c.op === '>=' || c.op === '>') candidates.push(replace(c, `>=${floor}`))
    if (c.op === '*') candidates.push(replace(c, `^${floor}`))
  }
  candidates.push(original.length === 0 ? `>=${floor}` : `${range.trimEnd()}, >=${floor}`)
  for (const candidate of candidates) {
    let req: CargoComparator[]
    try { req = parseCargoReq(candidate) } catch { continue }
    const probe = cargoProbe([original, req], floor, published)
    const ok = probe.every((v) => {
      const pv = parseCargoVersion(v)
      const want = (original.length === 0 ? pv.pre === '' : cargoMatches(original, pv)) && compareCargo(v, floor) >= 0
      return cargoMatches(req, pv) === want
    })
    if (ok) return candidate
  }
  return null
}

export const cargo: Ecosystem = {
  osv: 'crates.io',
  normalizeName: (name) => name.toLowerCase().replace(/_/g, '-'),
  isValid: isValidCargo,
  compare: compareCargo,
  same: (a, b) => isValidCargo(a) && isValidCargo(b) && compareCargo(a, b) === 0,
  isPrerelease: (v) => isValidCargo(v) && parseCargoVersion(v).pre !== '',
  isValidRange: (range) => {
    try { parseCargoReq(range); return true } catch { return false }
  },
  series: (v) => {
    if (!isValidCargo(v)) return v
    const p = parseCargoVersion(v)
    return `${p.major}.${p.minor}`
  },
  platform: rust,
  admitted: cargoAdmitted,
  raiseFloor: cargoRaiseFloor
}

// --- Packagist ---

const normalizedCache = new Map<string, string | null>()
function composerNormalized (version: string): string | null {
  let n = normalizedCache.get(version)
  if (n === undefined) {
    try { n = normalizeComposer(version) } catch { n = null }
    if (normalizedCache.size > 100_000) normalizedCache.clear()
    normalizedCache.set(version, n)
  }
  return n
}

const STABILITY: Record<string, number> = { stable: 0, rc: 5, beta: 10, alpha: 15, dev: 20 }

/**
 * The least stable stability Composer accepts for a root requirement (RootPackageLoader): composer.json's
 * minimum-stability, an explicit @flag, or the stability of the version a simple requirement names ("1.0.0-RC1").
 */
export function composerStability (range: string, context?: AuditContext): number {
  let level = STABILITY[(context?.minimumStability ?? 'stable').toLowerCase()] ?? 0
  for (const or of range.trim().split(/\|\|?/)) {
    const part = or.trim()
    const flag = /@(stable|RC|beta|alpha|dev)$/i.exec(part)
    if (flag !== null) level = Math.max(level, STABILITY[(flag[1] as string).toLowerCase()] as number)
    else if (/^[^,\s@]+$/.test(part)) level = Math.max(level, STABILITY[parseStability(part).toLowerCase()] as number)
  }
  return level
}

/** osv.dev's Packagist order: PHP's version_compare on the versions as written, without a leading "v". */
const composerCompare = (a: string, b: string): number => phpVersionCompare(stripV(phpTrim(a)), stripV(phpTrim(b)))

function composerAdmitted (range: string, published: PublishedVersion[], context?: AuditContext): string[] {
  const constraints = parseComposer(range)
  // The stabilities Composer accepts for this requirement of the root package (stable by default).
  const level = composerStability(range, context)
  return sortAscending(packagist, published.map((p) => p.version).filter((v) => {
    const n = composerNormalized(v)
    return n !== null && (STABILITY[parseStability(v).toLowerCase()] as number) <= level && satisfiesNormalized(constraints, n)
  }))
}

/** Stable normalized versions around every bound of the constraints and the floor, and the published ones. */
function composerProbe (sets: ConstraintSet[], floor: string, published: PublishedVersion[]): string[] {
  const out = new Set<string>()
  for (const p of published) {
    const n = composerNormalized(p.version)
    if (n !== null && parseStability(p.version) === 'stable') out.add(n)
  }
  const bases = [floor.replace(/-.*$/, '')]
  for (const s of sets) for (const and of s) for (const c of and) if (c !== null) bases.push(c.version.replace(/-.*$/, ''))
  for (const base of bases) {
    const parts = base.split('.').map((x) => BigInt(/^\d+$/.test(x) ? x : '0'))
    out.add(parts.join('.'))
    for (let i = 0; i < parts.length; i++) {
      for (const d of [-1n, 1n]) {
        const q = [...parts]
        q[i] = (q[i] as bigint) + d
        if ((q[i] as bigint) < 0n) continue
        for (let j = i + 1; j < q.length; j++) q[j] = 0n
        out.add(q.join('.'))
        out.add(q.join('.') + '-patch1')
      }
    }
  }
  return [...out]
}

function composerRaiseFloor (range: string, floor: string, published: PublishedVersion[], context?: AuditContext): string | null {
  const floorNormalized = composerNormalized(floor)
  if (floorNormalized === null || parseStability(floor) !== 'stable') return null
  // Requirements that admit pre-releases (flags, minimum-stability) are not rewritten: the checks cover stable releases.
  if (range.includes('@') || composerStability(range, context) > 0) return null
  let original: ConstraintSet
  try { original = parseComposer(range) } catch { return null }
  const f = stripV(floor)
  const atLeast = (n: string): boolean => phpVersionCompare(n, floorNormalized) >= 0
  const parts = range.split(/(\s*\|\|?\s*)/)
  const kept: string[] = []
  for (let i = 0; i < parts.length; i += 2) {
    const alt = (parts[i] as string).trim()
    let altSet: ConstraintSet
    try { altSet = parseComposer(alt) } catch { return null }
    const probe = composerProbe([altSet], floorNormalized, published)
    if (!probe.some((n) => atLeast(n) && satisfiesNormalized(altSet, n))) continue
    const candidates = [alt]
    if (alt.startsWith('^')) candidates.push(`^${f}`)
    if (alt.startsWith('~')) candidates.push(`~${f}`, `^${f}`)
    if (/^v?\d+(\.\d+)?(\.[xX*])+$/.test(alt) || /^v?\d+(\.\d+)?$/.test(alt)) candidates.push(`^${f}`, `~${f}`)
    const hyphen = /^(\S+) +- +(\S+)$/.exec(alt)
    if (hyphen !== null) candidates.push(`${f} - ${hyphen[2] as string}`)
    const lower = /^(>=?)\s*v?[0-9][^\s,]*/.exec(alt)
    if (lower !== null) candidates.push(`>=${f}` + alt.slice(lower[0].length))
    candidates.push(`${alt} >=${f}`)
    const found = candidates.find((c) => {
      let cs: ConstraintSet
      try { cs = parseComposer(c) } catch { return false }
      return composerProbe([altSet, cs], floorNormalized, published).every((n) => satisfiesNormalized(cs, n) === (satisfiesNormalized(altSet, n) && atLeast(n)))
    })
    if (found === undefined) return null
    kept.push(found)
  }
  if (kept.length === 0) return null
  const candidate = kept.join(' || ')
  try {
    const expected = composerAdmitted(range, published).filter((v) => atLeast(composerNormalized(v) as string))
    if (!sameList(composerAdmitted(candidate, published), expected)) return null
  } catch {
    return null
  }
  return candidate
}

export const packagist: Ecosystem = {
  osv: 'Packagist',
  normalizeName: (name) => name.toLowerCase(),
  isValid: (v) => composerNormalized(v) !== null,
  compare: composerCompare,
  // One release, as Composer sees it: "1.0" and "1.0.0" both normalize to 1.0.0.0 (version_compare orders them).
  same: (a, b) => {
    const na = composerNormalized(a)
    const nb = composerNormalized(b)
    return na !== null && nb !== null ? na === nb : composerCompare(a, b) === 0
  },
  isPrerelease: (v) => parseStability(v) !== 'stable',
  isValidRange: (range) => {
    try { parseComposer(range); return true } catch { return false }
  },
  series: (v) => {
    const n = composerNormalized(v)
    return n === null ? v : n.split('.').slice(0, 2).map((x) => (/^\d+$/.test(x) ? BigInt(x).toString() : x)).join('.')
  },
  platform: php,
  admitted: composerAdmitted,
  raiseFloor: composerRaiseFloor,
  alternatives: splitBars
}

// --- RubyGems ---

/** A RubyGems range is the list of requirement strings, joined with ", " (as Gem::Requirement#to_s writes it). */
export const splitGemRange = (range: string): string[] => range.split(',').map((r) => r.trim()).filter((r) => r !== '')

function gemAdmits (req: GemComparator[], version: string): boolean {
  // Bundler leaves pre-releases out unless the requirement names one.
  return gemSatisfiedBy(req, version) && (!isGemPrerelease(version) || gemRequirementPrerelease(req))
}

function gemAdmitted (range: string, published: PublishedVersion[]): string[] {
  const req = parseGemRequirement(splitGemRange(range))
  const unique = [...new Set(published.map((p) => p.version))].filter(isValidGemVersion)
  const admitted = unique.filter((v) => gemAdmits(req, v))
  // Bundler (and RubyGems) fall back to pre-releases when no release satisfies the requirement.
  const result = admitted.length > 0 ? admitted : unique.filter((v) => gemSatisfiedBy(req, v))
  return sortAscending(rubygems, result)
}

function gemProbe (reqs: GemComparator[][], floor: string, published: PublishedVersion[]): string[] {
  const out = new Set<string>(published.map((p) => p.version).filter(isValidGemVersion))
  const bases = [floor, ...reqs.flat().map((c) => c.version)]
  for (const b of bases) out.add(b)
  for (const base of bases) {
    const nums = gemSegments(base).filter((x): x is bigint => typeof x === 'bigint')
    out.add(nums.join('.'))
    for (let i = 0; i < nums.length + 1; i++) {
      for (const d of [-1n, 1n]) {
        const q = [...nums, 0n].slice(0, Math.max(nums.length, i + 1))
        q[i] = (q[i] as bigint) + d
        if ((q[i] as bigint) < 0n) continue
        const v = q.slice(0, i + 1).join('.')
        out.add(v)
        out.add(`${v}.0.1`)
        out.add(`${v}.a`)
      }
    }
  }
  return [...out]
}

function gemRaiseFloor (range: string, floor: string, published: PublishedVersion[]): string | null {
  if (!isValidGemVersion(floor) || isGemPrerelease(floor)) return null
  const parts = splitGemRange(range)
  // The probe set grows with the length of the versions; long crafted versions get no rewrite.
  if (parts.some((p) => p.length > 100) || floor.length > 100) return null
  let original: GemComparator[]
  try { original = parseGemRequirement(parts) } catch { return null }
  const candidates: string[][] = []
  parts.forEach((p, i) => {
    const op = /^\s*(>=|>)/.exec(p)
    if (op !== null) candidates.push(parts.map((q, j) => (j === i ? `>= ${floor}` : q)))
  })
  candidates.push(parts.length === 0 ? [`>= ${floor}`] : [...parts, `>= ${floor}`])
  for (const c of candidates) {
    let req: GemComparator[]
    try { req = parseGemRequirement(c) } catch { continue }
    if (gemRequirementPrerelease(req) !== gemRequirementPrerelease(original)) continue
    const ok = gemProbe([original, req], floor, published).every((v) => gemAdmits(req, v) === (gemAdmits(original, v) && compareGemVersions(v, floor) >= 0))
    if (!ok) continue
    const candidate = c.join(', ')
    const expected = gemAdmitted(range, published).filter((v) => compareGemVersions(v, floor) >= 0)
    if (sameList(gemAdmitted(candidate, published), expected)) return candidate
  }
  return null
}

export const rubygems: Ecosystem = {
  osv: 'RubyGems',
  normalizeName: (name) => name,
  isValid: isValidGemVersion,
  compare: compareGemVersions,
  same: (a, b) => isValidGemVersion(a) && isValidGemVersion(b) && compareGemVersions(a, b) === 0,
  isPrerelease: isGemPrerelease,
  isValidRange: (range) => {
    try { parseGemRequirement(splitGemRange(range)); return true } catch { return false }
  },
  series: (v) => {
    if (!isValidGemVersion(v)) return v
    const nums = gemSegments(v).filter((x) => typeof x === 'bigint')
    return [...nums, 0n].slice(0, 2).join('.')
  },
  admitted: gemAdmitted,
  raiseFloor: gemRaiseFloor
}

// --- NuGet ---

const nugetCompare = (a: string, b: string): number => {
  const x = parseNuGetVersion(a)
  const y = parseNuGetVersion(b)
  if (x === null || y === null) throw new Error(`invalid NuGet version: ${JSON.stringify(x === null ? a : b)}`)
  return compareNuGet(x, y)
}

function nugetAdmitted (range: string, published: PublishedVersion[]): string[] {
  const r = parseNuGetRange(range)
  if (r === null) throw new Error(`invalid NuGet version range ${JSON.stringify(range)}`)
  const candidates = sortAscending(nuget, published.map((p) => p.version).filter((v) => {
    const pv = parseNuGetVersion(v)
    return pv !== null && nugetAdmits(r, pv)
  }))
  if (r.float === null) return candidates
  // A floating range restores to the newest version that matches the float (1.* -> the newest 1.x), or, if none
  // does, to the lowest candidate: those are the versions it can resolve to.
  const floating = candidates.filter((v) => matchesFloat(r.float as NonNullable<NuGetRange['float']>, parseNuGetVersion(v) as NonNullable<ReturnType<typeof parseNuGetVersion>>))
  return floating.length > 0 ? floating : candidates.slice(0, 1)
}

/** Versions around the bounds of the ranges and the floor (pre-releases included), and the published ones. */
function nugetProbe (ranges: NuGetRange[], floor: string, published: PublishedVersion[]): string[] {
  const out = new Set<string>(published.map((p) => p.version).filter((v) => parseNuGetVersion(v) !== null))
  const bounds: string[] = [floor]
  for (const r of ranges) for (const b of [r.min, r.max]) if (b !== null) bounds.push(b.parts.join('.') + (b.release.length > 0 ? '-' + b.release.join('.') : ''))
  for (const b of bounds) {
    out.add(b)
    const parts = (parseNuGetVersion(b) as { parts: bigint[] }).parts
    for (let i = 0; i < 4; i++) {
      for (const d of [-1n, 1n]) {
        const q = [...parts, 0n, 0n, 0n].slice(0, 4)
        q[i] = (q[i] as bigint) + d
        if ((q[i] as bigint) < 0n || (q[i] as bigint) > 2147483647n) continue
        for (let j = i + 1; j < 4; j++) q[j] = 0n
        out.add(q.join('.'))
        out.add(q.join('.') + '-beta')
      }
    }
  }
  return [...out]
}

function nugetRaiseFloor (range: string, floor: string, published: PublishedVersion[]): string | null {
  const original = parseNuGetRange(range)
  const f = parseNuGetVersion(floor)
  // Floating ranges resolve to the newest match, and pre-release floors would change which pre-releases count.
  if (original === null || f === null || original.float !== null || isNuGetPrerelease(f)) return null
  const text = range.trim()
  const candidates: string[] = []
  if (!text.startsWith('[') && !text.startsWith('(')) candidates.push(floor)
  else {
    const comma = text.indexOf(',')
    if (comma > 0) candidates.push(`[${floor},${text.slice(comma + 1)}`)
  }
  for (const c of candidates) {
    const r = parseNuGetRange(c)
    if (r === null) continue
    const ok = nugetProbe([original, r], floor, published).every((v) => {
      const pv = parseNuGetVersion(v)
      return pv === null || nugetAdmits(r, pv) === (nugetAdmits(original, pv) && compareNuGet(pv, f) >= 0)
    })
    if (!ok) continue
    const expected = nugetAdmitted(range, published).filter((v) => nugetCompare(v, floor) >= 0)
    if (sameList(nugetAdmitted(c, published), expected)) return c
  }
  return null
}

export const nuget: Ecosystem = {
  osv: 'NuGet',
  normalizeName: (name) => name.toLowerCase(),
  isValid: (v) => parseNuGetVersion(v) !== null,
  compare: nugetCompare,
  same: (a, b) => parseNuGetVersion(a) !== null && parseNuGetVersion(b) !== null && nugetCompare(a, b) === 0,
  isPrerelease: (v) => {
    const p = parseNuGetVersion(v)
    return p !== null && isNuGetPrerelease(p)
  },
  isValidRange: (range) => parseNuGetRange(range) !== null,
  series: (v) => {
    const p = parseNuGetVersion(v)
    return p === null ? v : p.parts.slice(0, 2).join('.')
  },
  admitted: nugetAdmitted,
  raiseFloor: nugetRaiseFloor
}

export const poetry: Ecosystem = {
  ...pypi,
  isValidRange: (range) => {
    try { poetryToPep440(range); return true } catch { return false }
  },
  admitted: poetryAdmitted,
  raiseFloor: poetryRaiseFloor,
  alternatives: splitBars
}

// --- Go modules ---

/**
 * OSV writes Go versions without the "v" that go.mod and the module proxy use, and some records have release numbers
 * with leading zeros ("19.03.9", Docker's calendar versions), which osv.dev reads as numbers (19.3.9).
 */
const withV = (v: string): string => {
  if (!/^[0-9]/.test(v)) return v
  const m = /^([0-9]+(?:\.[0-9]+){0,2})(.*)$/.exec(v) as RegExpExecArray
  const numbers = (m[1] as string).split('.').map((n) => n.replace(/^0+(?=[0-9])/, ''))
  // "2.1-beta.5" (no patch number before a pre-release) is read as 2.1.0-beta.5.
  while ((m[2] as string) !== '' && numbers.length < 3) numbers.push('0')
  return 'v' + numbers.join('.') + (m[2] as string)
}
/** Go's order; a version that is not a Go version (after withV) cannot be placed, so OSV ranges with one are unevaluated. */
const goCompare = (a: string, b: string): number => {
  const x = withV(a)
  const y = withV(b)
  if (!isValidGoVersion(x) || !isValidGoVersion(y)) throw new Error(`not a Go module version: ${JSON.stringify(isValidGoVersion(x) ? b : a)}`)
  return compareGoVersions(x, y)
}
const goPre = (v: string): boolean => (parseGoVersion(withV(v))?.pre.length ?? 0) > 0

/**
 * A go.mod requirement is a minimum: minimum version selection gives a build the highest version that any module in
 * it requires. Admitted: the required version itself and the released (non-pre-release) versions above it.
 */
function goAdmitted (range: string, published: PublishedVersion[], context?: AuditContext): string[] {
  const required = range.trim()
  if (!isValidGoVersion(required)) throw new Error(`invalid Go module version ${JSON.stringify(range)}`)
  // Retracted (yanked) and excluded versions are not selected, the required version itself aside.
  const excluded = new Set(context?.excluded ?? [])
  const out = new Set(published.filter((p) => p.yanked !== true && isValidGoVersion(p.version) && !goPre(p.version) && !excluded.has(p.version) && goCompare(p.version, required) >= 0).map((p) => p.version))
  out.add(required)
  return sortAscending(golang, [...out])
}

export const golang: Ecosystem = {
  osv: 'Go',
  normalizeName: (name) => name,
  isValid: (v) => isValidGoVersion(withV(v)),
  compare: goCompare,
  same: (a, b) => isValidGoVersion(withV(a)) && isValidGoVersion(withV(b)) && goCompare(a, b) === 0,
  isPrerelease: goPre,
  isValidRange: (range) => isValidGoVersion(range.trim()),
  series: (v) => {
    const p = parseGoVersion(withV(v))
    return p === null ? v : `v${p.major}.${p.minor}`
  },
  admitted: goAdmitted,
  // The raised requirement is the floor itself (a published release, so admitted after the raise exactly as before).
  raiseFloor: (range, floor, published, context) => {
    if (!isValidGoVersion(floor) || goPre(floor) || (context?.excluded ?? []).includes(floor)) return null
    if (published.some((p) => p.version === floor && p.yanked === true)) return null
    const expected = goAdmitted(range, published, context).filter((v) => goCompare(v, floor) >= 0)
    return sameList(goAdmitted(floor, published, context), expected) ? floor : null
  }
}

// --- Hex (Elixir) ---

function hexRequirement (range: string): NonNullable<ReturnType<typeof parseHexRequirement>> {
  const r = parseHexRequirement(range)
  if (r === null) throw new Error(`invalid Hex requirement ${JSON.stringify(range)}`)
  return r
}

function hexAdmitted (range: string, published: PublishedVersion[]): string[] {
  const req = hexRequirement(range)
  return sortAscending(hex, published.map((p) => p.version).filter((v) => isValidHexVersion(v) && hexMatches(req, v)))
}

function hexRaiseFloor (range: string, floor: string, published: PublishedVersion[]): string | null {
  const f = parseHexVersion(floor)
  if (f === null) return null
  const original = hexRequirement(range)
  // Versions to check on: the published ones and some around every number in the requirement and the floor.
  const probe = new Set(published.map((p) => p.version).filter(isValidHexVersion))
  // The requirement's own versions as written (pre-releases included), and their -0 neighbours.
  for (const m of `${range} ${floor}`.matchAll(/\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?/g)) {
    probe.add(m[0])
    probe.add(`${m[0].replace(/-.*$/, '')}-0`)
    if (m[0].includes('-')) probe.add(`${m[0]}.0`)
  }
  for (const m of `${range} ${floor}`.matchAll(/(\d+)\.(\d+)(?:\.(\d+))?/g)) {
    const [M, mi, p] = [BigInt(m[1] as string), BigInt(m[2] as string), BigInt(m[3] ?? '0')]
    for (const [a, b, c] of [[M, mi, p], [M, mi, p + 1n], [M, mi + 1n, 0n], [M + 1n, 0n, 0n], [M, mi, p > 0n ? p - 1n : 0n], [M, mi > 0n ? mi - 1n : 0n, 9n]]) {
      probe.add(`${a}.${b}.${c}`)
      probe.add(`${a}.${b}.${c}-rc.1`)
    }
  }
  const ok = (candidate: string): boolean => {
    const req = parseHexRequirement(candidate)
    if (req === null) return false
    return [...probe].every((v) => hexMatches(req, v) === (hexMatches(original, v) && compareHexVersions(v, floor) >= 0))
  }
  const kept: string[] = []
  for (const alt of range.split(/\s+or\s+/).map((a) => a.trim())) {
    const altReq = parseHexRequirement(alt)
    if (altReq === null) return null
    if (![...probe].some((v) => compareHexVersions(v, floor) >= 0 && hexMatches(altReq, v))) continue
    const candidates = [alt]
    const tilde = /^~>\s*(\d+)\.(\d+)$/.exec(alt)
    if (tilde !== null && f.patch === 0n && BigInt(tilde[1] as string) === f.major) candidates.push(`~> ${f.major}.${f.minor}`)
    const lower = /^>=?\s*\S+/.exec(alt)
    if (lower !== null) candidates.push(`>= ${floor}` + alt.slice(lower[0].length))
    candidates.push(`${alt} and >= ${floor}`)
    const altOriginal = altReq
    const found = candidates.find((c) => {
      const req = parseHexRequirement(c)
      return req !== null && [...probe].every((v) => hexMatches(req, v) === (hexMatches(altOriginal, v) && compareHexVersions(v, floor) >= 0))
    })
    if (found === undefined) return null
    kept.push(found)
  }
  if (kept.length === 0) return null
  const candidate = kept.join(' or ')
  if (!ok(candidate)) return null
  const expected = hexAdmitted(range, published).filter((v) => compareHexVersions(v, floor) >= 0)
  return sameList(hexAdmitted(candidate, published), expected) ? candidate : null
}

export const hex: Ecosystem = {
  osv: 'Hex',
  normalizeName: (name) => name,
  isValid: isValidHexVersion,
  compare: compareHexVersions,
  same: (a, b) => isValidHexVersion(a) && isValidHexVersion(b) && compareHexVersions(a, b) === 0,
  isPrerelease: (v) => (parseHexVersion(v)?.pre.length ?? 0) > 0,
  isValidRange: (range) => parseHexRequirement(range) !== null,
  series: (v) => {
    const p = parseHexVersion(v)
    return p === null ? v : `${p.major}.${p.minor}`
  },
  admitted: hexAdmitted,
  raiseFloor: hexRaiseFloor,
  alternatives: (range) => range.split(/\s+or\s+/).map((a) => a.trim()),
  alternativeSeparator: ' or '
}

export const ecosystems = { PyPI: pypi, npm, 'crates.io': cargo, Packagist: packagist, RubyGems: rubygems, NuGet: nuget, Go: golang, Hex: hex } as const
