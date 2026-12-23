// Copied from @rootweave/vers-ranges (src/schemes/gem.ts, same author, MIT).
// RubyGems versions, compared as Gem::Version does since RubyGems 3.5 (lib/rubygems/version.rb):
// numbers and letters separated by dots; '-' counts as ".pre."; a version with letters is a
// pre-release, which sorts before the release. Validation as Gem::Version.correct?.

type Segment = bigint | string

// Gem::Version::ANCHORED_VERSION_PATTERN without the surrounding \s* (trimmed separately, in linear time).
const PATTERN = /^[0-9]+(?:\.[0-9a-zA-Z]+)*(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/
// Ruby's \s: ASCII whitespace only.
const isSpace = (c: string | undefined): boolean => c === ' ' || c === '\t' || c === '\n' || c === '\v' || c === '\f' || c === '\r'
const isZeroOrDot = (c: string | undefined): boolean => c === '0' || c === '.'
const isLetter = (c: string | undefined): boolean => c !== undefined && /^[a-zA-Z]$/.test(c)

function trim (text: string): string {
  let start = 0
  let end = text.length
  while (start < end && isSpace(text[start])) start++
  while (end > start && isSpace(text[end - 1])) end--
  return text.slice(start, end)
}

// version.sub(/(?<=[a-zA-Z.])[.0]+\z/, ''): drops trailing zeros (1.0.0 -> 1., 1.a.0 -> 1.a.).
function dropTrailingZeros (v: string): string {
  let p = v.length
  while (p > 0 && isZeroOrDot(v[p - 1])) p--
  for (let s = p; s < v.length; s++) {
    if (s > 0 && (v[s - 1] === '.' || isLetter(v[s - 1]))) return v.slice(0, s)
  }
  return v
}

// version.sub(/(?<=\.|\A)[0.]+(?=[a-zA-Z])/, ''): drops the first run of zeros before letters (1.0.a -> 1.a).
function dropZerosBeforeLetters (v: string): string {
  let i = 0
  while (i < v.length) {
    if (!isZeroOrDot(v[i])) {
      i++
      continue
    }
    let end = i
    while (end < v.length && isZeroOrDot(v[end])) end++
    if (isLetter(v[end])) {
      // The leftmost start in this run that follows a '.' or the start of the string.
      for (let s = i; s < end; s++) {
        if (s === 0 || v[s - 1] === '.') return v.slice(0, s) + v.slice(end)
      }
    }
    i = end
  }
  return v
}

function canonicalSegments (version: string): Segment[] {
  if (typeof version !== 'string') throw new TypeError('a version is a string')
  let text = trim(version)
  if (text === '') text = '0'
  if (!PATTERN.test(text)) throw new GemVersionError(`invalid RubyGems version ${JSON.stringify(version)}`)
  text = text.replaceAll('-', '.pre.')
  let canonical = dropTrailingZeros(text)
  if (/[a-zA-Z]/.test(text)) canonical = dropZerosBeforeLetters(canonical)
  return (canonical.match(/[0-9]+|[a-zA-Z]+/g) ?? []).map((s) => (/^[0-9]/.test(s) ? BigInt(s) : s))
}

const cache = new Map<string, Segment[]>()

function parsed (version: string): Segment[] {
  let result = cache.get(version)
  if (result === undefined) {
    result = canonicalSegments(version)
    if (cache.size > 10000) cache.clear()
    cache.set(version, result)
  }
  return result
}

export class GemVersionError extends Error {
  override name = 'GemVersionError'
}

const cmp = (a: bigint | string, b: bigint | string): number => (a < b ? -1 : a > b ? 1 : 0)

export function isValidGemVersion (version: string): boolean {
  try { parsed(version); return true } catch { return false }
}

/** Gem::Version#<=>. */
export function compareGemVersions (a: string, b: string): number {
  const x = parsed(a)
  const y = parsed(b)
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const l = x[i] ?? 0n
    const r = y[i] ?? 0n
    if (l === r) continue
    // Letters (a pre-release) sort before numbers.
    if (typeof l === 'string' && typeof r === 'bigint') return -1
    if (typeof l === 'bigint' && typeof r === 'string') return 1
    return cmp(l, r)
  }
  return 0
}

/** Gem::Version#segments: numbers and letter runs of the version as written ('-' read as '.pre.'). */
export function gemSegments (version: string): Segment[] {
  let text = trim(version)
  if (text === '') text = '0'
  if (!PATTERN.test(text)) throw new GemVersionError(`invalid RubyGems version ${JSON.stringify(version)}`)
  return (text.replaceAll('-', '.pre.').match(/[0-9]+|[a-zA-Z]+/g) ?? []).map((s) => (/^[0-9]/.test(s) ? BigInt(s) : s))
}

/** Gem::Version#prerelease?: the version has a letter ('-' is read as '.pre.'). */
export const isGemPrerelease = (version: string): boolean => /[a-zA-Z-]/.test(version)

/** Gem::Version#release: the version without its pre-release part. */
export function gemRelease (version: string): string {
  if (!isGemPrerelease(version)) return version
  const s = gemSegments(version)
  while (s.some((x) => typeof x === 'string')) s.pop()
  return s.join('.')
}

/** Gem::Version#bump: drop the pre-release part and the last number, increment the new last one. */
export function gemBump (version: string): string {
  const s = gemSegments(version)
  while (s.some((x) => typeof x === 'string')) s.pop()
  if (s.length > 1) s.pop()
  s[s.length - 1] = (s[s.length - 1] as bigint) + 1n
  return s.join('.')
}
