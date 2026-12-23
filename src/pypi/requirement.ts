// PEP 508 dependency specifiers ("requests[socks] >=2.20,<3 ; python_version >= '3.8'"), as far as an audit needs
// them: the name, the version specifier with its position, a direct URL, and the marker as text (not evaluated).
import { parseSpecifiers, SpecifierError } from './specifier.js'

export interface Requirement {
  name: string
  extras: string[]
  /** The specifier set as written, without parentheses ("" if there is none). */
  specifier: string
  /** Offsets of `specifier` in the requirement string (start = end where a specifier would go if there is none). */
  specifierStart: number
  specifierEnd: number
  /** A direct reference (`name @ url`), which has no version range. */
  url: string | null
  marker: string | null
}

const NAME = /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?/
const SPACE = /[ \t]/

/** PEP 503 normalization: lowercase, runs of '-', '_' and '.' become one '-'. */
export const normalizeName = (name: string): string => name.toLowerCase().replace(/[-_.]+/g, '-')

export function parseRequirement (text: string): Requirement {
  const fail = (why: string): never => { throw new SpecifierError(`invalid requirement ${JSON.stringify(text)}: ${why}`) }
  let i = 0
  const skip = (): void => { while (i < text.length && SPACE.test(text[i] as string)) i++ }
  skip()
  const name = NAME.exec(text.slice(i))?.[0]
  if (name === undefined) fail('no project name')
  i += (name as string).length
  skip()
  const extras: string[] = []
  if (text[i] === '[') {
    const close = text.indexOf(']', i)
    if (close < 0) fail('unclosed extras')
    const inner = text.slice(i + 1, close).trim()
    if (inner !== '') {
      for (const e of inner.split(',')) {
        const extra = e.trim()
        if (NAME.exec(extra)?.[0] !== extra) fail(`invalid extra ${JSON.stringify(extra)}`)
        extras.push(extra)
      }
    }
    i = close + 1
    skip()
  }
  let url: string | null = null
  let specifier = ''
  let specifierStart = i
  let specifierEnd = i
  let rest: string
  if (text[i] === '@') {
    i++
    skip()
    // The URL ends at whitespace; a marker after it must be separated by whitespace.
    let end = i
    while (end < text.length && !SPACE.test(text[end] as string)) end++
    url = text.slice(i, end)
    if (url === '') fail('empty URL')
    rest = text.slice(end)
  } else {
    let end = text.indexOf(';', i)
    if (end < 0) end = text.length
    let start = i
    let close = end
    if (text[i] === '(') {
      close = text.lastIndexOf(')', end)
      if (close < 0) fail('unclosed parenthesis')
      start = i + 1
      if (text.slice(close + 1, end).trim() !== '') fail('text after the parenthesis')
    }
    const raw = text.slice(start, close)
    const lead = raw.length - raw.trimStart().length
    specifier = raw.trim()
    specifierStart = start + lead
    specifierEnd = specifierStart + specifier.length
    // packaging accepts one trailing comma ("requests>=2.0,"), not empty clauses elsewhere.
    const parts = specifier.split(',')
    if (specifier !== '' && parts.some((c, i) => c.trim() === '' && !(i === parts.length - 1 && i > 0))) fail('empty specifier clause')
    parseSpecifiers(specifier)
    rest = text.slice(end)
  }
  let marker: string | null = null
  const r = rest.trim()
  if (r !== '') {
    if (!r.startsWith(';')) fail(`unexpected ${JSON.stringify(r)}`)
    marker = r.slice(1).trim()
    if (marker === '') fail('empty marker')
  }
  return { name: name as string, extras, specifier, specifierStart, specifierEnd, url, marker }
}
