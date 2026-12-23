// Composer versions: VersionParser::normalize and PHP's version_compare. Copied from @rootweave/vers-ranges
// (src/schemes/composer.ts, same author, MIT), where both are tested against php-src's and composer/semver's tests.

export class ComposerVersionError extends Error {
  override name = 'ComposerVersionError'
}

// (Original header) Composer (Packagist) versions, ordered by PHP's version_compare() (php-src ext/standard/versioning.c) on the
// versions as written, without a leading "v" — the order osv.dev uses for Packagist (osv/ecosystems/packagist.py),
// which evaluates OSV and GitHub advisories, and which agrees with Composer's constraints at range bounds (">=8.0"
// includes 8.0.0-beta1). osv.dev matches PHP's special words exactly where PHP matches prefixes ("patch",
// "RCdev"); this follows PHP. Versions must be valid for Composer (composer/semver's
// VersionParser::normalize); named dev branches (dev-master) have no order and are rejected.

const MODIFIER = '[._-]?(?:(stable|beta|b|RC|alpha|a|patch|pl|p)((?:[.-]?\\d+(?:[.-]\\d+)*)?)?)?([.-]?dev)?'
const CLASSICAL = new RegExp(`^v?(\\d{1,5})(\\.\\d+)?(\\.\\d+)?(\\.\\d+)?${MODIFIER}$`, 'i')
const DATE = new RegExp(`^v?(\\d{4}(?:[.:-]?\\d{2}){1,6}(?:[.:-]?\\d{1,3}){0,2})${MODIFIER}$`, 'i')
const BRANCH = /^v?(\d+)(\.(?:\d+|[xX*]))?(\.(?:\d+|[xX*]))?(\.(?:\d+|[xX*]))?$/i

function expandStability (stability: string): string {
  switch (stability.toLowerCase()) {
    case 'a': return 'alpha'
    case 'b': return 'beta'
    case 'p':
    case 'pl': return 'patch'
    case 'rc': return 'RC'
    default: return stability.toLowerCase()
  }
}

// PHP's trim(): spaces, tabs, line breaks, NUL and vertical tab, not Unicode spaces. A loop, not a regex.
const PHP_SPACE = ' \t\n\r\0\x0B'
function phpTrim (s: string): string {
  let start = 0
  let end = s.length
  while (start < end && PHP_SPACE.includes(s[start] as string)) start++
  while (end > start && PHP_SPACE.includes(s[end - 1] as string)) end--
  return s.slice(start, end)
}

/** VersionParser::normalize, without aliases and stability flags (not versions); throws for dev branches. */
export function normalizeComposer (input: string): string {
  const fail = (why: string): never => { throw new ComposerVersionError(`invalid Composer version ${JSON.stringify(input)}: ${why}`) }
  let version = phpTrim(input)
  if (['master', 'trunk', 'default'].includes(version) || version.toLowerCase().startsWith('dev-')) {
    fail('a named dev branch has no version order')
  }
  // Build metadata.
  const plus = /^([^,\s+]+)\+\S+$/.exec(version)
  if (plus !== null) version = plus[1] as string
  let m = CLASSICAL.exec(version)
  let index = 5
  let normalized: string
  if (m !== null) {
    normalized = `${m[1]}${m[2] || '.0'}${m[3] || '.0'}${m[4] || '.0'}`
  } else {
    m = DATE.exec(version)
    if (m === null) {
      // Numeric dev branches: 1.x-dev, 2.1.*-dev.
      const dev = /^(.*?)[.-]?dev$/i.exec(version)
      const branch = dev === null ? null : BRANCH.exec((dev[1] as string).trim())
      if (branch === null) fail('not a version')
      let out = ''
      for (let i = 1; i < 5; i++) out += (branch as RegExpExecArray)[i]?.replace(/[*X]/g, 'x') ?? '.x'
      return out.replace(/x/g, '9999999') + '-dev'
    }
    normalized = (m[1] as string).replace(/\D/g, '.')
    index = 2
  }
  const stability = m[index]
  if (stability) {
    if (stability === 'stable') return normalized
    const number = m[index + 1]
    normalized += '-' + expandStability(stability) + (number ? number.replace(/^[.-]+/, '') : '')
  }
  if (m[index + 2]) normalized += '-dev'
  return normalized
}

// --- PHP's version_compare ---

const isDigit = (c: string | undefined): boolean => c !== undefined && c >= '0' && c <= '9'
const isAlnum = (c: string): boolean => /^[A-Za-z0-9]$/.test(c)

/** php_canonicalize_version: -, _, + become '.', and a '.' separates digits from other characters. */
function canonicalize (version: string): string {
  if (version === '') return ''
  // php_canonicalize_version_ex: the first character is copied as is (a NUL becomes '.').
  let out = version[0] === '\0' ? '.' : version[0] as string
  let last = out
  let previous = version[0] as string
  const dot = (): void => { if (last !== '.') { out += '.'; last = '.' } }
  for (let i = 1; i < version.length; i++) {
    const c = version[i] as string
    if (c === '-' || c === '_' || c === '+' || c === '\0') {
      dot()
    } else if ((previous !== '.' && !isDigit(previous) && isDigit(c)) || (isDigit(previous) && c !== '.' && !isDigit(c))) {
      dot()
      out += c
      last = c
    } else if (!isAlnum(c)) {
      dot()
    } else {
      out += c
      last = c
    }
    previous = c
  }
  return last === '.' ? out.slice(0, -1) : out
}

/** php_prepare_version_for_compare: a version starting with '#' is kept as is, NULs separate components. */
function prepare (version: string): string {
  if (version[0] !== '#') return canonicalize(version)
  let out = '#'
  let last = '#'
  for (let i = 1; i < version.length; i++) {
    const c = version[i] as string
    if (c === '\0') continue
    if (version[i - 1] === '\0' && last !== '.' && c !== '.') out += '.'
    out += c
    last = c
  }
  return out
}

const SPECIAL: Array<[string, number]> = [
  ['dev', 0], ['alpha', 1], ['a', 1], ['beta', 2], ['b', 2], ['RC', 3], ['rc', 3], ['#', 4], ['pl', 5], ['p', 5]
]

function specialOrder (form: string): number {
  for (const [name, order] of SPECIAL) if (form.startsWith(name)) return order
  return -1
}

const sign = (n: number): number => (n > 0 ? 1 : n < 0 ? -1 : 0)

/** compare_numeric_version_forms: the leading digit runs, without leading zeros (strspn). */
function compareNumbers (a: string, b: string): number {
  const x = /^0*(\d*)/.exec(a)?.[1] as string
  const y = /^0*(\d*)/.exec(b)?.[1] as string
  if (x.length !== y.length) return sign(x.length - y.length)
  return x < y ? -1 : x > y ? 1 : 0
}

function compareParts (p: string, q: string): number {
  if (isDigit(p[0]) && isDigit(q[0])) return compareNumbers(p, q)
  if (!isDigit(p[0]) && !isDigit(q[0])) return sign(specialOrder(p) - specialOrder(q))
  if (isDigit(p[0])) return sign(specialOrder('#N#') - specialOrder(q))
  return sign(specialOrder(p) - specialOrder('#N#'))
}

/** php_version_compare(rest, "#N#"), iteratively; rest is non-empty and does not start with a digit. */
function compareWithMarker (rest: string): number {
  let s = prepare(rest)
  let i = 0
  for (;;) {
    if (i >= s.length) return -1
    const dot = s.indexOf('.', i)
    const part = dot < 0 ? s.slice(i) : s.slice(i, dot)
    const result = isDigit(part[0]) ? 0 : sign(specialOrder(part) - specialOrder('#N#'))
    if (result !== 0 || dot < 0) return result
    i = dot + 1
    if (isDigit(s[i])) return 1
    // The rest is prepared again; only a rest that starts with '#' gets here again, and that is kept as is.
    if (s[i] !== '#') { s = prepare(s.slice(i)); i = 0 }
  }
}

// PHP compares bytes, and only ASCII bytes are digits, letters or separators: any non-ASCII character
// (2 to 4 bytes in UTF-8) acts like two non-ASCII bytes.
const bytes = (s: string): string => s.replace(/[^\x00-\x7f]/gu, '\x80\x80')

/** PHP's version_compare (php-src master): -1, 0 or 1. */
export function phpVersionCompare (a: string, b: string): number {
  if (a === '' || b === '') return sign(a.length - b.length)
  const s1 = prepare(bytes(a))
  const s2 = prepare(bytes(b))
  if (s1 === '' || s2 === '') return sign(s1.length - s2.length)
  let p1 = 0
  let p2 = 0
  let n1 = 0
  let n2 = 0
  let result = 0
  while (p1 < s1.length && p2 < s2.length && n1 >= 0 && n2 >= 0) {
    n1 = s1.indexOf('.', p1)
    n2 = s2.indexOf('.', p2)
    result = compareParts(n1 < 0 ? s1.slice(p1) : s1.slice(p1, n1), n2 < 0 ? s2.slice(p2) : s2.slice(p2, n2))
    if (result !== 0) return result
    if (n1 >= 0) p1 = n1 + 1
    if (n2 >= 0) p2 = n2 + 1
  }
  if (n1 >= 0) return isDigit(s1[p1]) ? 1 : (p1 >= s1.length ? -1 : compareWithMarker(s1.slice(p1)))
  if (n2 >= 0) return isDigit(s2[p2]) ? -1 : (p2 >= s2.length ? 1 : -compareWithMarker(s2.slice(p2)))
  return 0
}


export const stripV = (version: string): string => (version.startsWith('v') ? version.slice(1) : version)
export { phpTrim }
