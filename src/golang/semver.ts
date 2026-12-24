// Go module versions, as golang.org/x/mod/semver reads them: "v" + MAJOR[.MINOR[.PATCH]], an optional pre-release
// and build metadata (ignored in comparisons, as in "+incompatible"). Pseudo-versions are pre-releases.

export interface GoVersion { major: bigint, minor: bigint, patch: bigint, pre: string[] }

const NUM = '(0|[1-9][0-9]*)'
const IDENT = '[0-9A-Za-z-]+'
const PATTERN = new RegExp(`^v${NUM}(?:\\.${NUM}(?:\\.${NUM})?)?(?:-(${IDENT}(?:\\.${IDENT})*))?(?:\\+(${IDENT}(?:\\.${IDENT})*))?$`)

export function parseGoVersion (text: string): GoVersion | null {
  const m = PATTERN.exec(text)
  if (m === null) return null
  // The shorthands v1 and v1.2 have no pre-release or build part.
  if ((m[2] === undefined || m[3] === undefined) && (m[4] !== undefined || m[5] !== undefined)) return null
  const pre = m[4] === undefined ? [] : m[4].split('.')
  if (pre.some((p) => /^0[0-9]+$/.test(p))) return null
  return { major: BigInt(m[1] as string), minor: BigInt(m[2] ?? '0'), patch: BigInt(m[3] ?? '0'), pre }
}

export const isValidGoVersion = (text: string): boolean => parseGoVersion(text) !== null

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

/** semver.Compare: invalid versions are below every valid one and equal to each other. */
export function compareGoVersions (a: string, b: string): number {
  const x = parseGoVersion(a)
  const y = parseGoVersion(b)
  if (x === null || y === null) return x === y ? 0 : x === null ? -1 : 1
  return cmp(x.major, y.major) || cmp(x.minor, y.minor) || cmp(x.patch, y.patch) || comparePre(x.pre, y.pre)
}
