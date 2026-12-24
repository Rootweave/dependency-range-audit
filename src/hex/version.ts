// Hex (Elixir) versions and requirements, as Elixir's Version module reads them: strict SemVer versions, requirements
// of "op version" clauses joined with "and" and "or" ("~> 1.2", ">= 1.0.0 and < 2.0.0"), where "~>" also takes
// MAJOR.MINOR. Hex 2's resolver (hex_solver) checks requirements as plain ranges, pre-releases included (it only
// prefers stable releases), which is Version.match? with its default allow_pre: true.

export interface HexVersion { major: bigint, minor: bigint, patch: bigint, pre: string[] }

const NUM = '(0|[1-9][0-9]*)'
const ID = '(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)'
const PRE = `(?:-(${ID}(?:\\.${ID})*))?`
const BUILD = '(?:\\+[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*)?'
const FULL = new RegExp(`^${NUM}\\.${NUM}\\.${NUM}${PRE}${BUILD}$`)
const PARTIAL = new RegExp(`^${NUM}\\.${NUM}${PRE}${BUILD}$`)

function build (m: RegExpExecArray, partial: boolean): HexVersion {
  return {
    major: BigInt(m[1] as string),
    minor: BigInt(m[2] as string),
    patch: partial ? 0n : BigInt(m[3] as string),
    pre: (partial ? m[3] : m[4]) === undefined ? [] : ((partial ? m[3] : m[4]) as string).split('.')
  }
}

export function parseHexVersion (text: string): HexVersion | null {
  const m = FULL.exec(text)
  return m === null ? null : build(m, false)
}

export const isValidHexVersion = (text: string): boolean => parseHexVersion(text) !== null

const cmp = (a: bigint, b: bigint): number => (a < b ? -1 : a > b ? 1 : 0)

function comparePre (a: string[], b: string[]): number {
  if (a.length === 0 || b.length === 0) return a.length === b.length ? 0 : a.length === 0 ? 1 : -1
  for (let i = 0; i < Math.min(a.length, b.length); i++) {
    const x = a[i] as string
    const y = b[i] as string
    if (x === y) continue
    const xn = /^[0-9]+$/.test(x)
    const yn = /^[0-9]+$/.test(y)
    if (xn && yn) return cmp(BigInt(x), BigInt(y))
    if (xn !== yn) return xn ? -1 : 1
    return x < y ? -1 : 1
  }
  return Math.sign(a.length - b.length)
}

export function compareHex (a: HexVersion, b: HexVersion): number {
  return cmp(a.major, b.major) || cmp(a.minor, b.minor) || cmp(a.patch, b.patch) || comparePre(a.pre, b.pre)
}

export function compareHexVersions (a: string, b: string): number {
  const x = parseHexVersion(a)
  const y = parseHexVersion(b)
  if (x === null || y === null) throw new Error(`invalid Hex version: ${JSON.stringify(x === null ? a : b)}`)
  return compareHex(x, y)
}

type Op = '==' | '!=' | '>' | '>=' | '<' | '<=' | '~>'
export interface HexClause { op: Op, version: HexVersion, partial: boolean }
/** A disjunction of conjunctions. */
export type HexRequirement = HexClause[][]

const OPS: Array<Op | '!'> = ['~>', '==', '!=', '>=', '<=', '>', '<', '!']

/** Version.parse_requirement. */
export function parseHexRequirement (text: string): HexRequirement | null {
  // Elixir's lexer separates tokens with spaces only.
  if (/[^\x21-\x7e ]/.test(text)) return null
  const tokens = text.trim().split(/ +/).filter((t) => t !== '')
  if (tokens.length === 0) return null
  const out: HexRequirement = [[]]
  let expectClause = true
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i] as string
    if (!expectClause) {
      if (t === 'and') { expectClause = true; continue }
      if (t === 'or') { out.push([]); expectClause = true; continue }
      return null
    }
    let op: Op = '=='
    let versionText = t
    const found = OPS.find((o) => t.startsWith(o))
    if (found !== undefined) {
      // "!" is Elixir's deprecated spelling of "!=".
      op = found === '!' ? '!=' : found
      versionText = t.slice(found.length)
      if (versionText === '') {
        versionText = tokens[++i] ?? ''
        if (versionText === '') return null
      }
    }
    const full = FULL.exec(versionText)
    const partial = full === null && op === '~>' ? PARTIAL.exec(versionText) : null
    if (full === null && partial === null) return null
    ;(out[out.length - 1] as HexClause[]).push({ op, version: build((full ?? partial) as RegExpExecArray, full === null), partial: full === null })
    expectClause = false
  }
  return expectClause ? null : out
}

/** Version.Requirement's match_op? with allow_pre: false. */
function clauseMatches (c: HexClause, v: HexVersion, allowPre: boolean): boolean {
  const x = compareHex(v, c.version)
  // With allow_pre: false, ~>, > and >= match a pre-release only if the clause's own version is a pre-release.
  const preOk = allowPre || c.version.pre.length > 0 || v.pre.length === 0
  switch (c.op) {
    case '==': return x === 0
    case '!=': return x !== 0
    case '<': return x < 0
    case '<=': return x <= 0
    case '>': return x > 0 && preOk
    case '>=': return x >= 0 && preOk
    case '~>': {
      // ~> 2.1 is >= 2.1.0 and < 3.0.0-0; ~> 2.1.2 is >= 2.1.2 and < 2.2.0-0.
      const upper: HexVersion = c.partial
        ? { major: c.version.major + 1n, minor: 0n, patch: 0n, pre: ['0'] }
        : { major: c.version.major, minor: c.version.minor + 1n, patch: 0n, pre: ['0'] }
      return x >= 0 && compareHex(v, upper) < 0 && preOk
    }
  }
}

/** Version.match?(version, requirement, allow_pre: allowPre); Hex's resolver matches with allow_pre: true. */
export function hexMatches (req: HexRequirement, version: string, allowPre = true): boolean {
  const v = parseHexVersion(version)
  if (v === null) return false
  return req.some((and) => and.every((c) => clauseMatches(c, v, allowPre)))
}
