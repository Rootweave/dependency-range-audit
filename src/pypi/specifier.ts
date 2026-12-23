// PEP 440 version specifiers (">=1.2,<2", "~=1.4", "==1.*"), matched as packaging's SpecifierSet.filter() does,
// which is what pip uses to pick candidates: a pre-release is admitted if a clause names a pre-release, or if no
// final release matches.
import { compareNumbers, compareParsed, isPrerelease, parseVersion, pyStrip, type Pep440Version } from './version.js'

export type Operator = '~=' | '==' | '!=' | '<=' | '>=' | '<' | '>' | '==='

export interface Clause {
  operator: Operator
  /** The version as written, without surrounding spaces (with ".*" for prefix matches). */
  version: string
  /** Offsets of the clause in the specifier string, for rewriting. */
  start: number
  end: number
}

export class SpecifierError extends Error {
  override name = 'SpecifierError'
}

// Each alternative follows packaging's Specifier regex.
const PRE = '(?:[-_.]?(?:alpha|beta|preview|pre|a|b|c|rc)[-_.]?\\d*)?'
const POST = '(?:-\\d+|[-_.]?(?:post|rev|r)[-_.]?\\d*)?'
const DEV = '(?:[-_.]?dev[-_.]?\\d*)?'
const LOCAL = '(?:\\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?'
const EQ_VERSION = new RegExp(`^v?(?:\\d+!)?\\d+(?:\\.\\d+)*(?:\\.\\*|${PRE}${POST}${DEV}${LOCAL})$`, 'i')
const COMPAT_VERSION = new RegExp(`^v?(?:\\d+!)?\\d+(?:\\.\\d+)+${PRE}${POST}${DEV}$`, 'i')
const ORDER_VERSION = new RegExp(`^v?(?:\\d+!)?\\d+(?:\\.\\d+)*${PRE}${POST}${DEV}$`, 'i')
const ARBITRARY = /^[^\s;)]+$/

const OPERATORS: Operator[] = ['===', '~=', '==', '!=', '<=', '>=', '<', '>']

/** Parses a comma-separated specifier set; "" is the empty set (any version). */
export function parseSpecifiers (text: string): Clause[] {
  const clauses: Clause[] = []
  let offset = 0
  for (const part of text.split(',')) {
    const partStart = offset
    offset += part.length + 1
    const stripped = pyStrip(part)
    // packaging's SpecifierSet ignores empty clauses (">=1,").
    if (stripped === '') continue
    const operator = OPERATORS.find((op) => stripped.startsWith(op))
    if (operator === undefined) throw new SpecifierError(`no operator in ${JSON.stringify(stripped)}`)
    const version = pyStrip(stripped.slice(operator.length))
    const ok = operator === '==='
      ? ARBITRARY.test(version)
      : operator === '==' || operator === '!='
        ? EQ_VERSION.test(version)
        : operator === '~='
          ? COMPAT_VERSION.test(version)
          : ORDER_VERSION.test(version)
    if (!ok) throw new SpecifierError(`invalid specifier ${JSON.stringify(stripped)}`)
    const start = partStart + part.indexOf(stripped)
    clauses.push({ operator, version, start, end: start + stripped.length })
  }
  return clauses
}

const base = (v: Pep440Version): Pep440Version => ({ ...v, pre: null, post: null, dev: null, local: null })
const publicOf = (v: Pep440Version): Pep440Version => ({ ...v, local: null })

// packaging's _version_split + _pad_version for prefix matching, on the canonical public form without trailing-zero
// stripping: [epoch, release..., pre ("a1"), "postN", "devN"].
function splitForPrefix (v: Pep440Version): string[] {
  const parts = [v.epoch, ...v.release]
  if (v.pre !== null) parts.push(v.pre[0] + v.pre[1])
  if (v.post !== null) parts.push(`post${v.post}`)
  if (v.dev !== null) parts.push(`dev${v.dev}`)
  return parts
}

function prefixMatch (candidate: Pep440Version, spec: Pep440Version): boolean {
  const s = splitForPrefix(spec)
  const c = splitForPrefix(publicOf(candidate))
  // Pad the release segments (after the epoch) of the candidate with zeros to the length of the spec's.
  const specRelease = spec.release.length
  const candRelease = candidate.release.length
  if (candRelease < specRelease) c.splice(1 + candRelease, 0, ...Array<string>(specRelease - candRelease).fill('0'))
  if (c.length < s.length) return false
  for (let i = 0; i < s.length; i++) {
    const x = c[i] as string
    const y = s[i] as string
    if (/^\d+$/.test(x) && /^\d+$/.test(y) ? compareNumbers(x, y) !== 0 : x !== y) return false
  }
  return true
}

function versionOf (text: string): Pep440Version {
  const v = parseVersion(text.endsWith('.*') ? text.slice(0, -2) : text)
  if (v === null) throw new SpecifierError(`invalid version ${JSON.stringify(text)}`)
  return v
}

/** Whether a version matches one clause, ignoring the pre-release policy. */
export function matchesClause (clause: Clause, candidateText: string, candidate: Pep440Version): boolean {
  const { operator } = clause
  if (operator === '===') return candidateText.toLowerCase() === clause.version.toLowerCase()
  const spec = versionOf(clause.version)
  const prefix = clause.version.endsWith('.*')
  switch (operator) {
    case '==':
    case '!=': {
      let equal: boolean
      if (prefix) equal = prefixMatch(candidate, spec)
      else equal = compareParsed(spec.local === null ? publicOf(candidate) : candidate, spec) === 0
      return operator === '==' ? equal : !equal
    }
    case '~=': {
      const release = spec.release.slice(0, -1)
      const prefixSpec: Pep440Version = { epoch: spec.epoch, release, pre: null, post: null, dev: null, local: null }
      return compareParsed(publicOf(candidate), spec) >= 0 && prefixMatch(candidate, prefixSpec)
    }
    case '<=':
      return compareParsed(publicOf(candidate), spec) <= 0
    case '>=':
      return compareParsed(publicOf(candidate), spec) >= 0
    case '<': {
      // <V is < V.dev0 unless V is a pre-release: it excludes V's pre-releases (packaging 26's bounds).
      const bound = isPrerelease(spec) ? publicOf(spec) : { ...publicOf(spec), dev: '0' }
      return compareParsed(candidate, bound) < 0
    }
    case '>': {
      // >V.devN is >= V.dev(N+1); >V.postN is >= V.post(N+1).dev0; otherwise >V excludes V, its local versions
      // and its post-releases (everything with V's release and pre-release segment).
      if (compareParsed(candidate, spec) <= 0) return false
      if (spec.dev !== null || spec.post !== null) return compareParsed(publicOf(candidate), spec) > 0
      return !(compareParsed(base(candidate), base(spec)) === 0 && samePre(candidate, spec))
    }
  }
}

function samePre (a: Pep440Version, b: Pep440Version): boolean {
  if (a.pre === null || b.pre === null) return a.pre === b.pre
  return a.pre[0] === b.pre[0] && compareNumbers(a.pre[1], b.pre[1]) === 0
}

/** Whether a clause names a pre-release, which admits pre-releases for the whole set (packaging's prereleases). */
function clauseAllowsPrereleases (clause: Clause): boolean {
  if (clause.operator === '!=' || clause.operator === '===') return false
  if (clause.version.endsWith('.*')) return false
  return isPrerelease(versionOf(clause.version))
}

/** Whether the set admits pre-releases because a clause names one (packaging's SpecifierSet.prereleases). */
export const namesPrerelease = (clauses: Clause[]): boolean => clauses.some(clauseAllowsPrereleases)

/** pip's is_pinned: an == clause without a wildcard, or an === clause. */
export const isPinned = (clauses: Clause[]): boolean =>
  clauses.some((c) => c.operator === '===' || (c.operator === '==' && !c.version.endsWith('.*')))

/**
 * The versions a specifier set admits, in the given order: SpecifierSet(text).filter(versions) of packaging 26.
 * Invalid versions are dropped (unless an === clause names them).
 */
export function filterVersions (clauses: Clause[], versions: string[]): string[] {
  const parsed: Array<{ text: string, version: Pep440Version | null }> = versions.map((text) => ({ text, version: parseVersion(text) }))
  const isFinal = (m: { version: Pep440Version | null }): boolean => m.version !== null && !isPrerelease(m.version)
  let matches: typeof parsed
  if (clauses.length === 0) {
    // An empty set keeps strings that are not versions too (they count as non-final).
    matches = parsed
  } else {
    const hasArbitrary = clauses.some((c) => c.operator === '===')
    matches = parsed.filter(({ text, version }) => {
      if (version === null) return hasArbitrary && clauses.every((c) => c.operator === '===' && matchesClause(c, text, null as unknown as Pep440Version))
      return clauses.every((c) => matchesClause(c, text, version))
    })
    if (clauses.some(clauseAllowsPrereleases)) return matches.map((m) => m.text)
  }
  // PEP 440's default: pre-releases (and strings that are not versions) only if no final release matches; once
  // one does, strings that are not versions are kept.
  if (!matches.some(isFinal)) return matches.map((m) => m.text)
  return matches.filter((m) => m.version === null || !isPrerelease(m.version)).map((m) => m.text)
}
