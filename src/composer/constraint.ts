// Composer version constraints: a port of composer/semver's VersionParser::parseConstraints (3.x) and of
// Constraint::matchSpecific for matching one version, as Semver::satisfies does.
import { ComposerVersionError, normalizeComposer, phpTrim, phpVersionCompare } from './version.js'

export type Op = '==' | '!=' | '<' | '<=' | '>' | '>='

/** One comparator on a normalized version, or `null` for "any version" (MatchAllConstraint). */
export type Simple = { op: Op, version: string } | null

/** A disjunction of conjunctions. */
export type ConstraintSet = Simple[][]

export class ComposerConstraintError extends Error {
  override name = 'ComposerConstraintError'
}

// composer/semver's modifierRegex, with `((?:[.-]?\d+)*+)?` written without a nested quantifier (same matches).
const MOD = '[._-]?(?:(stable|beta|b|RC|alpha|a|patch|pl|p)((?:[.-]?\\d+(?:[.-]\\d+)*)?)?)?([.-]?dev)?'
const VERSION = `v?(\\d+)(?:\\.(\\d+))?(?:\\.(\\d+))?(?:\\.(\\d+))?(?:${MOD}|\\.([xX*][.-]?dev))(?:\\+[^\\s]+)?`
const TILDE = new RegExp(`^~>?${VERSION}$`, 'i')
const CARET = new RegExp(`^\\^${VERSION}$`, 'i')
const XRANGE = /^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.[xX*])+$/
const HYPHEN = new RegExp(`^(${VERSION}) +- +(${VERSION})$`, 'i')
const BASIC = /^(<>|!=|>=?|<=?|==?)?[ \t\n\v\f\r]*([\s\S]*)$/
const MOD_SUFFIX = new RegExp(`-${MOD}$`, 'i')
const STABILITY_SUFFIX = new RegExp(`${MOD}$`, 'i')

const OPS: Record<string, Op> = { '=': '==', '==': '==', '<': '<', '<=': '<=', '>': '>', '>=': '>=', '<>': '!=', '!=': '!=' }

/** PHP's empty() for regex groups: undefined, '' and '0' are empty. */
const empty = (x: string | undefined): boolean => x === undefined || x === '' || x === '0'
const set = (x: string | undefined): boolean => x !== undefined && x !== ''

/** VersionParser::parseStability. */
export function parseStability (version: string): 'stable' | 'RC' | 'beta' | 'alpha' | 'dev' {
  const v = version.replace(/[+#][\s\S]+$/, '')
  if (v.toLowerCase().startsWith('dev-') || v.endsWith('-dev')) return 'dev'
  const m = STABILITY_SUFFIX.exec(v.toLowerCase())
  if (m !== null && !empty(m[3])) return 'dev'
  if (m !== null && !empty(m[1])) {
    if (m[1] === 'beta' || m[1] === 'b') return 'beta'
    if (m[1] === 'alpha' || m[1] === 'a') return 'alpha'
    if (m[1] === 'rc') return 'RC'
  }
  return 'stable'
}

/** VersionParser::manipulateVersionString (increments only). */
function manipulate (matches: Array<string | undefined>, position: number, increment = 0): string {
  const m = matches.map((x) => x ?? '')
  for (let i = 4; i > 0; i--) {
    if (i > position) m[i] = '0'
    else if (i === position && increment !== 0) m[i] = (BigInt(m[i] === '' ? '0' : m[i] as string) + BigInt(increment)).toString()
  }
  return `${m[1] as string}.${m[2] as string}.${m[3] as string}.${m[4] as string}`
}

const normalize = (input: string): string => {
  // VersionParser::normalize first drops an alias ("1.0 as 2.0") and a stability flag ("2.0@dev").
  let version = input
  const alias = /^([^,\s]+) +as +([^,\s]+)$/.exec(version)
  if (alias !== null) version = alias[1] as string
  const flag = /@(?:stable|RC|beta|alpha|dev)$/i.exec(version)
  if (flag !== null) version = version.slice(0, version.length - flag[0].length)
  try {
    return normalizeComposer(version)
  } catch (error) {
    throw new ComposerConstraintError((error as Error).message)
  }
}

function parseOne (input: string): Simple[] {
  let constraint = input
  let stabilityModifier: string | undefined
  const alias = /^([^,\s]+) +as +([^,\s]+)$/.exec(constraint)
  if (alias !== null) constraint = alias[1] as string
  const flag = /^([^,\s]*?)@(stable|RC|beta|alpha|dev)$/i.exec(constraint)
  if (flag !== null) {
    constraint = flag[1] !== '' ? flag[1] as string : '*'
    if (flag[2] !== 'stable') stabilityModifier = flag[2]
  }
  const ref = /^(dev-[^,\s@]+?|[^,\s@]+?\.x-dev)#[\s\S]+$/i.exec(constraint)
  if (ref !== null) constraint = ref[1] as string
  const any = /^(v)?[xX*](\.[xX*])*$/i.exec(constraint)
  if (any !== null) return set(any[1]) || set(any[2]) ? [{ op: '>=', version: '0.0.0.0-dev' }] : [null]

  let m = TILDE.exec(constraint)
  if (m !== null) {
    if (constraint.startsWith('~>')) throw new ComposerConstraintError(`invalid operator "~>" in ${JSON.stringify(input)}`)
    let position = set(m[4]) ? 4 : set(m[3]) ? 3 : set(m[2]) ? 2 : 1
    if (!empty(m[8])) position++
    const suffix = empty(m[5]) && empty(m[7]) && empty(m[8]) ? '-dev' : ''
    const low = normalize((constraint + suffix).slice(1))
    const high = manipulate(Array.from(m), Math.max(1, position - 1), 1) + '-dev'
    return [{ op: '>=', version: low }, { op: '<', version: high }]
  }
  m = CARET.exec(constraint)
  if (m !== null) {
    const position = m[1] !== '0' || !set(m[2]) ? 1 : m[2] !== '0' || !set(m[3]) ? 2 : 3
    const suffix = empty(m[5]) && empty(m[7]) && empty(m[8]) ? '-dev' : ''
    const low = normalize((constraint + suffix).slice(1))
    const high = manipulate(Array.from(m), position, 1) + '-dev'
    return [{ op: '>=', version: low }, { op: '<', version: high }]
  }
  m = XRANGE.exec(constraint)
  if (m !== null) {
    const position = set(m[3]) ? 3 : set(m[2]) ? 2 : 1
    const low = manipulate(Array.from(m), position) + '-dev'
    const high = manipulate(Array.from(m), position, 1) + '-dev'
    if (low === '0.0.0.0-dev') return [{ op: '<', version: high }]
    return [{ op: '>=', version: low }, { op: '<', version: high }]
  }
  m = HYPHEN.exec(constraint)
  if (m !== null) {
    // Groups: 1 from (2-5 numbers, 6 stability, 7 its number, 8 dev, 9 x-dev), 10 to (11-14, 15, 16, 17, 18).
    const lowSuffix = empty(m[6]) && empty(m[8]) && empty(m[9]) ? '-dev' : ''
    const low = normalize(m[1] as string) + lowSuffix
    const notEmpty = (x: string | undefined): boolean => x === '0' || !empty(x)
    if ((notEmpty(m[12]) && notEmpty(m[13])) || !empty(m[15]) || !empty(m[17]) || !empty(m[18])) {
      return [{ op: '>=', version: low }, { op: '<=', version: normalize(m[10] as string) }]
    }
    normalize(m[10] as string)
    const high = manipulate(['', m[11], m[12], m[13], m[14]], notEmpty(m[12]) ? 2 : 1, 1) + '-dev'
    return [{ op: '>=', version: low }, { op: '<', version: high }]
  }
  const basic = BASIC.exec(constraint) as RegExpExecArray
  const text = basic[2] as string
  let version: string
  // A named branch (dev-main, or foobar-dev, which composer/semver reads as dev-foobar) matches no release.
  if (/^dev-/i.test(text)) return [{ op: OPS[basic[1] || '='] as Op, version: text.toLowerCase().startsWith('dev-') ? text : `dev-${text.slice(4)}` }]
  try {
    version = normalize(text)
  } catch (error) {
    if (text.endsWith('-dev') && /^[0-9a-zA-Z./-]+$/.test(text)) return [{ op: OPS[basic[1] || '='] as Op, version: `dev-${text.slice(0, -4)}` }]
    throw new ComposerConstraintError(`could not parse version constraint ${JSON.stringify(input)}: ${(error as Error).message}`)
  }
  const op = (basic[1] ?? '') === '' ? '=' : basic[1] as string
  if (op !== '==' && op !== '=' && stabilityModifier !== undefined && parseStability(version) === 'stable') {
    version += '-' + stabilityModifier
  } else if (op === '<' || op === '>=') {
    if (!MOD_SUFFIX.test(text) && !text.startsWith('dev-')) version += '-dev'
  }
  return [{ op: OPS[op] as Op, version }]
}

/** VersionParser::parseConstraints: `||` (or `|`) separates alternatives, spaces or commas conjunctions. */
export function parseConstraints (text: string): ConstraintSet {
  // Long constraints are refused: the conjunction split below backtracks over runs of spaces.
  if (text.length > 1000) throw new ComposerConstraintError('a version constraint longer than 1000 characters')
  // `\s*\|\|?\s*` without the backtracking: split at the bars, then trim PCRE's whitespace.
  const ors = phpTrim(text).split(/\|\|?/).map((or) => or.replace(/^[ \t\n\v\f\r]+/, '').replace(/[ \t\n\v\f\r]+$/, ''))
  return ors.map((or) => {
    const ands = or.split(/(?<!^|as|[=>< ,]) *(?<!-)[, ](?!-) *(?!,|as|$)/)
    return ands.flatMap(parseOne)
  })
}

/** Constraint::versionCompare with branches not comparable. */
function versionCompare (a: string, b: string, op: Op): boolean {
  const aBranch = a.startsWith('dev-')
  const bBranch = b.startsWith('dev-')
  if (op === '!=' && (aBranch || bBranch)) return a !== b
  if (aBranch && bBranch) return op === '==' && a === b
  if (aBranch || bBranch) return false
  const c = phpVersionCompare(a, b)
  switch (op) {
    case '==': return c === 0
    case '!=': return c !== 0
    case '<': return c < 0
    case '<=': return c <= 0
    case '>': return c > 0
    case '>=': return c >= 0
  }
}

/** Semver::satisfies on a normalized version. */
export function satisfiesNormalized (constraints: ConstraintSet, normalized: string): boolean {
  return constraints.some((and) => and.every((c) => c === null || versionCompare(normalized, c.version, c.op)))
}

export { ComposerVersionError }
