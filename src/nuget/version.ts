// NuGet versions and version ranges (NuGet.Versioning): NuGetVersion.TryParse, version precedence, VersionRange.TryParse
// with floating versions ("1.*", "1.0.0-*"), and Satisfies. Developed against NuGet.Versioning 7.0.1 as an oracle
// (scripts/differential-nuget).

export interface NuGetVersion { parts: bigint[], release: string[], metadata: string }

const INT32_MAX = 2147483647n

/** NuGetVersion.TryParse: 1 to 4 numeric parts, optional "-labels" and "+metadata". */
export function parseNuGetVersion (input: string): NuGetVersion | null {
  const text = input.trim()
  if (text === '') return null
  const plus = text.indexOf('+')
  const metadata = plus < 0 ? '' : text.slice(plus + 1)
  const main = plus < 0 ? text : text.slice(0, plus)
  if (plus >= 0 && !/^[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*$/.test(metadata)) return null
  const dash = main.indexOf('-')
  const numbers = dash < 0 ? main : main.slice(0, dash)
  const labels = dash < 0 ? '' : main.slice(dash + 1)
  if (dash >= 0 && !/^[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*$/.test(labels)) return null
  // Numeric labels without leading zeros (SemVer 2.0).
  if (dash >= 0 && labels.split('.').some((l) => /^0\d+$/.test(l))) return null
  if (!/^\d+(\.\d+){0,3}$/.test(numbers)) return null
  const parts = numbers.split('.').map((p) => BigInt(p))
  if (parts.some((p) => p > INT32_MAX)) return null
  while (parts.length < 3) parts.push(0n)
  return { parts, release: labels === '' ? [] : labels.split('.'), metadata }
}

const cmpBig = (a: bigint, b: bigint): number => (a < b ? -1 : a > b ? 1 : 0)

/** Precedence: numbers (a missing fourth part is 0), then labels (case-insensitive, numeric below alphanumeric). */
export function compareNuGet (a: NuGetVersion, b: NuGetVersion): number {
  for (let i = 0; i < 4; i++) {
    const c = cmpBig(a.parts[i] ?? 0n, b.parts[i] ?? 0n)
    if (c !== 0) return c
  }
  if (a.release.length === 0 || b.release.length === 0) return a.release.length === b.release.length ? 0 : a.release.length === 0 ? 1 : -1
  for (let i = 0; i < Math.min(a.release.length, b.release.length); i++) {
    const x = a.release[i] as string
    const y = b.release[i] as string
    const xn = /^\d+$/.test(x)
    const yn = /^\d+$/.test(y)
    let c: number
    if (xn && yn) c = cmpBig(BigInt(x), BigInt(y))
    else if (xn !== yn) c = xn ? -1 : 1
    else {
      const xl = x.toLowerCase()
      const yl = y.toLowerCase()
      c = xl < yl ? -1 : xl > yl ? 1 : 0
    }
    if (c !== 0) return c
  }
  return Math.sign(a.release.length - b.release.length)
}

export const isNuGetPrerelease = (v: NuGetVersion): boolean => v.release.length > 0

/** A floating bound: "*", "1.*", "1.0.*", "1.0.0-*", "1.0.0-beta*", "*-*", "1.*-*". */
export interface Float { prefix: bigint[], numberFloat: boolean, releasePrefix: string | null }

export interface NuGetRange {
  min: NuGetVersion | null
  minInclusive: boolean
  max: NuGetVersion | null
  maxInclusive: boolean
  float: Float | null
}

function parseFloat (text: string): { float: Float, min: NuGetVersion } | null {
  if (!text.includes('*')) return null
  const dash = text.indexOf('-')
  const numbers = dash < 0 ? text : text.slice(0, dash)
  const labels = dash < 0 ? null : text.slice(dash + 1)
  let prefix: bigint[]
  let numberFloat = false
  if (numbers === '*') {
    prefix = []
    numberFloat = true
  } else if (/^\d+(\.\d+){0,2}\.\*$/.test(numbers)) {
    prefix = numbers.slice(0, -2).split('.').map((p) => BigInt(p))
    numberFloat = true
  } else if (/^\d+(\.\d+){0,3}$/.test(numbers)) {
    prefix = numbers.split('.').map((p) => BigInt(p))
  } else return null
  let releasePrefix: string | null = null
  if (labels !== null) {
    if (!labels.endsWith('*') || !/^([0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*\.?)?\*$/.test(labels)) return null
    if (labels.split('.').some((l) => /^0\d+/.test(l))) return null
    releasePrefix = labels.slice(0, -1)
  } else if (!numberFloat) return null
  if (prefix.some((p) => p > INT32_MAX)) return null
  const minParts = [...prefix]
  while (minParts.length < 3) minParts.push(0n)
  const min: NuGetVersion = { parts: minParts, release: releasePrefix === null ? [] : (releasePrefix === '' ? ['0'] : releasePrefix.replace(/\.$/, '.0').split('.')), metadata: '' }
  return { float: { prefix, numberFloat, releasePrefix }, min }
}

/** VersionRange.TryParse. */
export function parseNuGetRange (input: string): NuGetRange | null {
  const text = input.trim()
  if (text === '') return null
  const first = text[0] as string
  if (first !== '[' && first !== '(') {
    const f = parseFloat(text)
    if (f !== null) return { min: f.min, minInclusive: true, max: null, maxInclusive: false, float: f.float }
    const v = parseNuGetVersion(text)
    return v === null ? null : { min: v, minInclusive: true, max: null, maxInclusive: false, float: null }
  }
  const last = text[text.length - 1] as string
  if (last !== ']' && last !== ')') return null
  // Plain versions in a range are trimmed; floating ones are not ("(*,)" is a range, "(* , )" is not).
  const parts = text.slice(1, -1).split(',')
  if (parts.length > 2 || text.slice(1, -1) === ',') return null
  const minRaw = parts[0] as string
  const maxRaw = parts.length === 2 ? parts[1] as string : minRaw
  if (parts.length === 1) {
    // [1.0] is exact; (1.0), [1.0) and (1.0] are not ranges.
    if (first !== '[' || last !== ']' || minRaw.trim() === '') return null
    const v = parseNuGetVersion(minRaw)
    return v === null ? null : { min: v, minInclusive: true, max: v, maxInclusive: true, float: null }
  }
  let min: NuGetVersion | null = null
  let float: Float | null = null
  if (minRaw.trim() !== '') {
    if (minRaw.includes('*')) {
      // Leading spaces are accepted before a floating bound, trailing ones are not.
      const f = parseFloat(minRaw.trimStart())
      if (f === null) return null
      min = f.min
      float = f.float
    } else {
      min = parseNuGetVersion(minRaw)
      if (min === null) return null
    }
  }
  let max: NuGetVersion | null = null
  if (maxRaw.trim() !== '') {
    max = parseNuGetVersion(maxRaw)
    if (max === null) return null
  }
  const range = { min, minInclusive: first === '[', max, maxInclusive: last === ']', float }
  if (min !== null && max !== null) {
    // NuGet rejects min > max, and equal bounds with one side inclusive; "(1.0, 1.0)" is accepted (and empty).
    const c = compareNuGet(min, max)
    if (c > 0 || (c === 0 && range.minInclusive !== range.maxInclusive)) return null
  }
  return range
}

/** VersionRange.Satisfies: the version is within the bounds (pre-releases included). */
export function nugetSatisfies (range: NuGetRange, v: NuGetVersion): boolean {
  if (range.min !== null) {
    const c = compareNuGet(v, range.min)
    if (range.minInclusive ? c < 0 : c <= 0) return false
  }
  if (range.max !== null) {
    const c = compareNuGet(v, range.max)
    if (range.maxInclusive ? c > 0 : c >= 0) return false
  }
  return true
}

/** Whether NuGet considers pre-releases for the range: a pre-release bound, or a floating pre-release. */
export const nugetAllowsPrerelease = (range: NuGetRange): boolean =>
  (range.min !== null && isNuGetPrerelease(range.min)) || (range.max !== null && isNuGetPrerelease(range.max)) ||
  (range.float !== null && range.float.releasePrefix !== null)

/** Whether a version is a candidate for the range in NuGet's resolution (Satisfies, pre-releases only if allowed). */
export const nugetAdmits = (range: NuGetRange, v: NuGetVersion): boolean =>
  nugetSatisfies(range, v) && (!isNuGetPrerelease(v) || nugetAllowsPrerelease(range))

/** Whether a version matches the floating part of a range ("1.*" matches 1.x, "1.0.0-beta*" matches 1.0.0-beta...). */
export function matchesFloat (f: Float, v: NuGetVersion): boolean {
  for (let i = 0; i < f.prefix.length; i++) if ((v.parts[i] ?? 0n) !== f.prefix[i]) return false
  if (!f.numberFloat) for (let i = f.prefix.length; i < 4; i++) if ((v.parts[i] ?? 0n) !== 0n) return false
  // The release of the same version also matches a floating pre-release (1.0.0 for 1.0.0-beta*).
  // A numeric float (1.*) matches releases only.
  if (f.releasePrefix === null) return v.release.length === 0
  if (f.releasePrefix === '' || v.release.length === 0) return true
  return v.release.join('.').toLowerCase().startsWith(f.releasePrefix.toLowerCase())
}

/**
 * VersionRange.FindBestMatch: for a fixed range the lowest candidate (what NuGet installs), for a floating range the
 * highest candidate that matches the float (or, if none does, the lowest candidate above it).
 */
export function nugetBestMatch (range: NuGetRange, versions: NuGetVersion[]): NuGetVersion | null {
  const candidates = versions.filter((v) => nugetAdmits(range, v)).sort(compareNuGet)
  if (candidates.length === 0) return null
  if (range.float === null) return candidates[0] as NuGetVersion
  const floating = candidates.filter((v) => matchesFloat(range.float as Float, v))
  return floating.length > 0 ? floating[floating.length - 1] as NuGetVersion : candidates[0] as NuGetVersion
}

export function formatNuGet (v: NuGetVersion): string {
  const parts = v.parts.length === 4 && v.parts[3] === 0n ? v.parts.slice(0, 3) : v.parts
  return parts.join('.') + (v.release.length > 0 ? '-' + v.release.join('.') : '')
}
