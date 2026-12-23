// PEP 440 versions (the Version Specifiers specification of the Python Packaging User Guide), with the
// normalization and ordering of packaging's Version.

export interface Pep440Version {
  epoch: string // digits without leading zeros ("0" if absent)
  release: string[] // digit strings without leading zeros
  pre: [string, string] | null // ['a' | 'b' | 'rc', number]
  post: string | null
  dev: string | null
  local: string[] | null // lowercase, '-' and '_' normalized to '.'
}

// No nested quantifiers that can backtrack against each other: every separator is optional and followed by a
// required, different token class.
const VERSION = /^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?(\d+)?)?(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d+)?)?(?:[-_.]?(dev)[-_.]?(\d+)?)?(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$/i

const PYTHON_SPACE = /^[\t\n\x0B\f\r \x1C-\x1F\x85\xA0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000]$/u

/** Python's str.strip(): Unicode whitespace as Python defines it. A loop, not an anchored regex. */
export function pyStrip (s: string): string {
  let start = 0
  let end = s.length
  while (start < end && PYTHON_SPACE.test(s[start] as string)) start++
  while (end > start && PYTHON_SPACE.test(s[end - 1] as string)) end--
  return s.slice(start, end)
}

const int = (digits: string): string => digits.replace(/^0+(?=\d)/, '')

const cache = new Map<string, Pep440Version | null>()

/** Parses a version; results are cached (and shared: do not modify them). */
export function parseVersion (input: string): Pep440Version | null {
  let v = cache.get(input)
  if (v === undefined) {
    v = parseUncached(input)
    if (cache.size >= 100_000) cache.clear()
    cache.set(input, v)
  }
  return v
}

function parseUncached (input: string): Pep440Version | null {
  const m = VERSION.exec(pyStrip(input))
  if (m === null) return null
  const [, epoch, release, preL, preN, postN1, postL, postN2, devL, devN, local] = m
  let pre: [string, string] | null = null
  if (preL !== undefined) {
    const l = preL.toLowerCase()
    pre = [l === 'alpha' ? 'a' : l === 'beta' ? 'b' : ['c', 'pre', 'preview'].includes(l) ? 'rc' : l, int(preN ?? '0')]
  }
  let post: string | null = null
  if (postN1 !== undefined) post = int(postN1)
  else if (postL !== undefined) post = int(postN2 ?? '0')
  return {
    epoch: int(epoch ?? '0'),
    release: (release as string).split('.').map(int),
    pre,
    post,
    dev: devL !== undefined ? int(devN ?? '0') : null,
    local: local !== undefined ? local.toLowerCase().split(/[-_.]/).map((p) => (/^\d+$/.test(p) ? int(p) : p)) : null
  }
}

export function isValidVersion (input: string): boolean {
  return parseVersion(input) !== null
}

export const isPrerelease = (v: Pep440Version): boolean => v.pre !== null || v.dev !== null

export function formatVersion (v: Pep440Version, withLocal = true): string {
  let s = (v.epoch !== '0' ? `${v.epoch}!` : '') + v.release.join('.')
  if (v.pre !== null) s += v.pre[0] + v.pre[1]
  if (v.post !== null) s += `.post${v.post}`
  if (v.dev !== null) s += `.dev${v.dev}`
  if (withLocal && v.local !== null) s += `+${v.local.join('.')}`
  return s
}

/** Numbers as digit strings without leading zeros: no precision limit. */
export function compareNumbers (a: string, b: string): number {
  if (a.length !== b.length) return a.length < b.length ? -1 : 1
  return a < b ? -1 : a > b ? 1 : 0
}

function compareRelease (a: string[], b: string[]): number {
  const n = Math.max(a.length, b.length)
  for (let i = 0; i < n; i++) {
    const c = compareNumbers(a[i] ?? '0', b[i] ?? '0')
    if (c !== 0) return c
  }
  return 0
}

const PRE_ORDER: Record<string, number> = { a: 0, b: 1, rc: 2 }

// packaging's _cmpkey: a dev release without pre and post sorts before every pre-release of the same release;
// no pre-release sorts after the pre-releases; no post-release before post-releases; no dev release after dev
// releases; no local version before local versions, numeric local parts above alphanumeric ones.
function preKey (v: Pep440Version): [number, number, string] {
  if (v.pre === null && v.post === null && v.dev !== null) return [-1, 0, '0']
  if (v.pre === null) return [1, 0, '0']
  return [0, PRE_ORDER[v.pre[0]] as number, v.pre[1]]
}

function compareLocal (a: string[] | null, b: string[] | null): number {
  if (a === null || b === null) return a === b ? 0 : a === null ? -1 : 1
  const n = Math.max(a.length, b.length)
  for (let i = 0; i < n; i++) {
    const x = a[i]
    const y = b[i]
    if (x === undefined || y === undefined) return x === y ? 0 : x === undefined ? -1 : 1
    const xn = /^\d+$/.test(x)
    const yn = /^\d+$/.test(y)
    let c: number
    if (xn && yn) c = compareNumbers(x, y)
    else if (xn !== yn) c = xn ? 1 : -1
    else c = x < y ? -1 : x > y ? 1 : 0
    if (c !== 0) return c
  }
  return 0
}

export function compareParsed (a: Pep440Version, b: Pep440Version, withLocal = true): number {
  let c = compareNumbers(a.epoch, b.epoch)
  if (c !== 0) return c
  c = compareRelease(a.release, b.release)
  if (c !== 0) return c
  const pa = preKey(a)
  const pb = preKey(b)
  c = pa[0] - pb[0] || pa[1] - pb[1] || compareNumbers(pa[2], pb[2])
  if (c !== 0) return Math.sign(c)
  if (a.post !== b.post) {
    if (a.post === null || b.post === null) return a.post === null ? -1 : 1
    c = compareNumbers(a.post, b.post)
    if (c !== 0) return c
  }
  if (a.dev !== b.dev) {
    if (a.dev === null || b.dev === null) return a.dev === null ? 1 : -1
    c = compareNumbers(a.dev, b.dev)
    if (c !== 0) return c
  }
  return withLocal ? compareLocal(a.local, b.local) : 0
}

export function compareVersions (a: string, b: string): number {
  const x = parseVersion(a)
  const y = parseVersion(b)
  if (x === null || y === null) throw new Error(`invalid PEP 440 version: ${JSON.stringify(x === null ? a : b)}`)
  return compareParsed(x, y)
}
