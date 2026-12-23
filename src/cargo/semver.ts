// Cargo's versions and version requirements: a port of the Rust semver crate 1.0 (parse.rs, eval.rs), which Cargo
// uses to match dependency requirements ("1.2", "^1.2.3", "~1", ">=1.0, <2", "1.*").

export interface CargoVersion { major: bigint, minor: bigint, patch: bigint, pre: string, build: string }

export type Op = '=' | '>' | '>=' | '<' | '<=' | '~' | '^' | '*'

export interface Comparator {
  op: Op
  major: bigint
  minor: bigint | null
  patch: bigint | null
  pre: string
  /** Offsets of the comparator in the requirement string. */
  start: number
  end: number
}

export class CargoSemverError extends Error {
  override name = 'CargoSemverError'
}

const MAX_U64 = (1n << 64n) - 1n

function numeric (input: string, at: number): [bigint, number] {
  let i = at
  while (i < input.length && input[i] as string >= '0' && input[i] as string <= '9') i++
  if (i === at) throw new CargoSemverError(`expected a number at ${at} in ${JSON.stringify(input)}`)
  if (i - at > 1 && input[at] === '0') throw new CargoSemverError(`leading zero in ${JSON.stringify(input)}`)
  const value = BigInt(input.slice(at, i))
  if (value > MAX_U64) throw new CargoSemverError(`number too large in ${JSON.stringify(input)}`)
  return [value, i]
}

/** semver's identifier(): dot-separated [0-9A-Za-z-] segments; pre-release numbers without leading zeros. */
function identifier (input: string, at: number, pre: boolean): [string, number] {
  let i = at
  for (;;) {
    const start = i
    let nondigit = false
    while (i < input.length && /[0-9A-Za-z-]/.test(input[i] as string)) {
      if (!/[0-9]/.test(input[i] as string)) nondigit = true
      i++
    }
    if (i === start) {
      if (start === at && input[i] !== '.') return ['', at]
      throw new CargoSemverError(`empty identifier segment in ${JSON.stringify(input)}`)
    }
    if (pre && i - start > 1 && !nondigit && input[start] === '0') throw new CargoSemverError(`leading zero in ${JSON.stringify(input)}`)
    if (input[i] !== '.') return [input.slice(at, i), i]
    i++
  }
}

export function parseVersion (text: string): CargoVersion {
  let i = 0
  const [major, a] = numeric(text, i)
  if (text[a] !== '.') throw new CargoSemverError(`invalid version ${JSON.stringify(text)}`)
  const [minor, b] = numeric(text, a + 1)
  if (text[b] !== '.') throw new CargoSemverError(`invalid version ${JSON.stringify(text)}`)
  const [patch, c] = numeric(text, b + 1)
  i = c
  let pre = ''
  let build = ''
  if (text[i] === '-') {
    [pre, i] = identifier(text, i + 1, true)
    if (pre === '') throw new CargoSemverError(`empty pre-release in ${JSON.stringify(text)}`)
  }
  if (text[i] === '+') {
    [build, i] = identifier(text, i + 1, false)
    if (build === '') throw new CargoSemverError(`empty build metadata in ${JSON.stringify(text)}`)
  }
  if (i !== text.length) throw new CargoSemverError(`unexpected ${JSON.stringify(text.slice(i))} in ${JSON.stringify(text)}`)
  return { major, minor, patch, pre, build }
}

export function isValidVersion (text: string): boolean {
  try { parseVersion(text); return true } catch { return false }
}

/** Pre-release precedence (SemVer 11.4); the empty pre-release is above every other. */
export function comparePre (a: string, b: string): number {
  if (a === b) return 0
  if (a === '') return 1
  if (b === '') return -1
  const x = a.split('.')
  const y = b.split('.')
  for (let i = 0; i < Math.min(x.length, y.length); i++) {
    const p = x[i] as string
    const q = y[i] as string
    if (p === q) continue
    const pn = /^[0-9]+$/.test(p)
    const qn = /^[0-9]+$/.test(q)
    if (pn && qn) return p.length !== q.length ? (p.length < q.length ? -1 : 1) : (p < q ? -1 : 1)
    if (pn !== qn) return pn ? -1 : 1
    return p < q ? -1 : 1
  }
  return x.length === y.length ? 0 : x.length < y.length ? -1 : 1
}

const cmpBig = (a: bigint, b: bigint): number => (a < b ? -1 : a > b ? 1 : 0)

/** Version precedence; build metadata is ignored. */
export function compareVersions (a: string, b: string): number {
  const x = parseVersion(a)
  const y = parseVersion(b)
  return cmpBig(x.major, y.major) || cmpBig(x.minor, y.minor) || cmpBig(x.patch, y.patch) || comparePre(x.pre, y.pre)
}

const WILDCARD = new Set(['*', 'x', 'X'])

function skipSpaces (text: string, i: number): number {
  while (text[i] === ' ') i++
  return i
}

/** VersionReq::from_str. An empty list is `*` (every version that is not a pre-release). */
export function parseReq (text: string): Comparator[] {
  let i = skipSpaces(text, 0)
  if (WILDCARD.has(text[i] as string)) {
    const rest = skipSpaces(text, i + 1)
    if (rest === text.length) return []
    throw new CargoSemverError(`a wildcard must be the only comparator in ${JSON.stringify(text)}`)
  }
  const out: Comparator[] = []
  for (;;) {
    const start = i
    let op: Op = '^'
    let defaultOp = false
    if (text.startsWith('>=', i)) { op = '>='; i += 2 } else if (text.startsWith('<=', i)) { op = '<='; i += 2 } else if (text[i] === '=') { op = '='; i++ } else if (text[i] === '>') { op = '>'; i++ } else if (text[i] === '<') { op = '<'; i++ } else if (text[i] === '~') { op = '~'; i++ } else if (text[i] === '^') { op = '^'; i++ } else defaultOp = true
    i = skipSpaces(text, i)
    const [major, a] = numeric(text, i)
    i = a
    let minor: bigint | null = null
    let patch: bigint | null = null
    let wildcard = false
    if (text[i] === '.') {
      i++
      if (WILDCARD.has(text[i] as string)) { wildcard = true; i++; if (defaultOp) op = '*' } else { [minor, i] = numeric(text, i) }
    }
    if (text[i] === '.') {
      i++
      if (WILDCARD.has(text[i] as string)) {
        i++
        if (defaultOp) op = '*'
      } else if (wildcard) {
        throw new CargoSemverError(`unexpected after wildcard in ${JSON.stringify(text)}`)
      } else {
        [patch, i] = numeric(text, i)
      }
    }
    let pre = ''
    if (patch !== null && text[i] === '-') {
      [pre, i] = identifier(text, i + 1, true)
      if (pre === '') throw new CargoSemverError(`empty pre-release in ${JSON.stringify(text)}`)
    }
    if (patch !== null && text[i] === '+') {
      let build: string
      [build, i] = identifier(text, i + 1, false)
      if (build === '') throw new CargoSemverError(`empty build metadata in ${JSON.stringify(text)}`)
    }
    let end = i
    while (end > start && text[end - 1] === ' ') end--
    i = skipSpaces(text, i)
    out.push({ op, major, minor, patch, pre, start, end })
    if (i === text.length) return out
    if (text[i] !== ',') throw new CargoSemverError(`expected a comma in ${JSON.stringify(text)}`)
    if (out.length === 32) throw new CargoSemverError(`too many comparators in ${JSON.stringify(text)}`)
    i = skipSpaces(text, i + 1)
  }
}

function matchesExact (c: Comparator, v: CargoVersion): boolean {
  if (v.major !== c.major) return false
  if (c.minor !== null && v.minor !== c.minor) return false
  if (c.patch !== null && v.patch !== c.patch) return false
  return v.pre === c.pre
}

function matchesGreater (c: Comparator, v: CargoVersion): boolean {
  if (v.major !== c.major) return v.major > c.major
  if (c.minor === null) return false
  if (v.minor !== c.minor) return v.minor > c.minor
  if (c.patch === null) return false
  if (v.patch !== c.patch) return v.patch > c.patch
  return comparePre(v.pre, c.pre) > 0
}

function matchesLess (c: Comparator, v: CargoVersion): boolean {
  if (v.major !== c.major) return v.major < c.major
  if (c.minor === null) return false
  if (v.minor !== c.minor) return v.minor < c.minor
  if (c.patch === null) return false
  if (v.patch !== c.patch) return v.patch < c.patch
  return comparePre(v.pre, c.pre) < 0
}

function matchesTilde (c: Comparator, v: CargoVersion): boolean {
  if (v.major !== c.major) return false
  if (c.minor !== null && v.minor !== c.minor) return false
  if (c.patch !== null && v.patch !== c.patch) return v.patch > c.patch
  return comparePre(v.pre, c.pre) >= 0
}

function matchesCaret (c: Comparator, v: CargoVersion): boolean {
  if (v.major !== c.major) return false
  if (c.minor === null) return true
  if (c.patch === null) return c.major > 0n ? v.minor >= c.minor : v.minor === c.minor
  if (c.major > 0n) {
    if (v.minor !== c.minor) return v.minor > c.minor
    if (v.patch !== c.patch) return v.patch > c.patch
  } else if (c.minor > 0n) {
    if (v.minor !== c.minor) return false
    if (v.patch !== c.patch) return v.patch > c.patch
  } else if (v.minor !== c.minor || v.patch !== c.patch) return false
  return comparePre(v.pre, c.pre) >= 0
}

function matchesImpl (c: Comparator, v: CargoVersion): boolean {
  switch (c.op) {
    case '=':
    case '*': return matchesExact(c, v)
    case '>': return matchesGreater(c, v)
    case '>=': return matchesExact(c, v) || matchesGreater(c, v)
    case '<': return matchesLess(c, v)
    case '<=': return matchesExact(c, v) || matchesLess(c, v)
    case '~': return matchesTilde(c, v)
    case '^': return matchesCaret(c, v)
  }
}

const preCompatible = (c: Comparator, v: CargoVersion): boolean =>
  c.major === v.major && c.minor === v.minor && c.patch === v.patch && c.pre !== ''

/** VersionReq::matches: every comparator matches, and a pre-release only if a comparator names its release. */
export function matches (req: Comparator[], version: CargoVersion): boolean {
  if (!req.every((c) => matchesImpl(c, version))) return false
  return version.pre === '' || req.some((c) => preCompatible(c, version))
}
