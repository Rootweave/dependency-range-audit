// Poetry version constraints ([tool.poetry.dependencies]): "^1.2", "~1.2.3", "1.2.*", ">=1.0,<2", "^1 || ^2",
// translated into PEP 440 specifier sets, one per alternative, as poetry-core's parse_constraint reads them
// (poetry/core/constraints/version/parser.py).
import { parseSpecifiers, SpecifierError } from './specifier.js'
import { parseVersion, type Pep440Version } from './version.js'

// packaging's VERSION_PATTERN without anchors (the same grammar as ./version.ts).
const V = 'v?(?:\\d+!)?\\d+(?:\\.\\d+)*(?:[-_.]?(?:alpha|a|beta|b|preview|pre|c|rc)[-_.]?\\d*)?(?:-\\d+|[-_.]?(?:post|rev|r)[-_.]?\\d*)?(?:[-_.]?dev[-_.]?\\d*)?(?:\\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?'
const ANY = /^v?[xX*](\.[xX*])*$/i
const TILDE = new RegExp(`^~(?!=)\\s*(${V})$`, 'i')
const TILDE_PEP440 = new RegExp(`^~=\\s*(${V})$`, 'i')
const CARET = new RegExp(`^\\^\\s*(${V})$`, 'i')
const X = /^(!=|==)?\s*v?((\d+)(?:\.(\d+))?(?:\.(\d+))?)(?:\.\*)+$/
const BASIC = new RegExp(`^(<>|!=|>=?|<=?|==?)?\\s*(${V}|dev)(\\.\\*)?$`, 'i')

const fail = (text: string): never => { throw new SpecifierError(`invalid Poetry constraint ${JSON.stringify(text)}`) }

function version (text: string, whole: string): Pep440Version {
  const v = parseVersion(text)
  return v === null ? fail(whole) : v
}

const stableText = (v: Pep440Version): string => (v.epoch !== '0' ? `${v.epoch}!` : '') + v.release.join('.')

/** next_major / next_minor / next_patch of the stable release (the precision of the release decides "breaking"). */
function bump (v: Pep440Version, index: number): string {
  const r = [...v.release]
  while (r.length <= index) r.push('0')
  r[index] = (BigInt(r[index] as string) + 1n).toString()
  for (let i = index + 1; i < r.length; i++) r[i] = '0'
  return (v.epoch !== '0' ? `${v.epoch}!` : '') + r.slice(0, Math.max(index + 1, 1)).join('.')
}

/** Version.next_breaking(): ^1.2.3 -> 2, ^0.2.3 -> 0.3, ^0.0.3 -> 0.0.4, ^0 -> 1, ^0.0 -> 0.1. */
function nextBreaking (v: Pep440Version): string {
  const [major, minor, patch] = v.release
  if (major !== '0' || minor === undefined) return bump(v, 0)
  if (minor !== '0' || patch === undefined) return bump(v, 1)
  return bump(v, 2)
}

/** One Poetry constraint (no "," or "||") as alternatives of PEP 440 clauses. */
function single (text: string, whole: string): string[][] {
  // "!=V" stays PEP 440's !=V. poetry-core reads it as "<V || >V": alone that admits V's pre- and post-releases, as
  // PEP 440 does, but intersected with another constraint it excludes V's post-releases (a known difference).
  return [singleClauses(text, whole)]
}

function singleClauses (text: string, whole: string): string[] {
  if (ANY.test(text)) return []
  let m = TILDE.exec(text)
  if (m !== null) {
    const v = version(m[1] as string, whole)
    const high = v.release.length === 1 ? bump(v, 0) : bump(v, 1)
    return [`>=${m[1] as string}`, `<${high}`]
  }
  m = TILDE_PEP440.exec(text)
  if (m !== null) {
    const v = version(m[1] as string, whole)
    if (v.release.length >= 2) return [`~=${m[1] as string}`]
    return [`>=${m[1] as string}`, `<${bump(v, 0)}`]
  }
  m = CARET.exec(text)
  if (m !== null) {
    const v = version(m[1] as string, whole)
    return [`>=${m[1] as string}`, `<${nextBreaking(v)}`]
  }
  m = X.exec(text)
  if (m !== null) return [`${m[1] === '!=' ? '!=' : '=='}${m[2] as string}.*`]
  m = BASIC.exec(text)
  // poetry-core 2.5.0 reads "<>V" as the exact version V; such a constraint is not trusted here.
  if (m !== null && m[1] === '<>') fail(whole)
  if (m !== null) {
    const op = m[1] === undefined || m[1] === '=' ? '==' : m[1] === '<>' ? '!=' : m[1]
    const v = m[2] === 'dev' ? '0.0.dev0' : m[2] as string
    version(v, whole)
    if (m[3] !== undefined && (op === '==' || op === '!=')) return [`${op}${v}.*`]
    return [`${op}${v}`]
  }
  return fail(whole)
}

/** The alternatives of a Poetry constraint, each a PEP 440 specifier set ("" for any version); "!=V" adds some. */
export function poetryToPep440 (constraint: string): string[] {
  if (constraint.length > 1000) fail(constraint.slice(0, 40))
  if (constraint === '*') return ['']
  const ors = constraint.trim().split(/\|\|?/).map((o) => o.trim())
  return ors.map((or) => {
    let o = or
    while (o.endsWith(',')) o = o.slice(0, -1).trimEnd()
    const ands = o.split(/(?<!^)(?<![\^~=>< ,]) *(?<!-)[, ](?!-) *(?!,|$)/)
    // The conjunction distributed over the alternatives of each part.
    let product: string[][] = [[]]
    for (const a of ands) {
      const options = single(a, constraint)
      product = product.flatMap((p) => options.map((opt) => [...p, ...opt]))
      if (product.length > 64) fail(constraint.slice(0, 40))
    }
    return product.map((clauses) => {
      const spec = clauses.join(',')
      parseSpecifiers(spec)
      return spec
    })
  }).flat()
}

export { stableText }
