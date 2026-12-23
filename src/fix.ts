// Writes suggested ranges back into a manifest, changing only the text of each declaration's range and only where
// the declaration can be found unambiguously.
import type { Finding } from './run.js'

export interface FixResult {
  content: string
  applied: Finding[]
  /** Findings with a suggestion that could not be applied, with the reason. */
  notApplied: Array<{ finding: Finding, reason: string }>
}

const escapeRegex = (s: string): string => s.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')

type Locate = (content: string) => Array<{ start: number, end: number, replacement: string }>

/** Where the declaration is in the file, and what replaces it. */
function locator (file: string, text: string, suggestion: string, range: string, newRange: string): Locate[] {
  const base = file.replace(/^.*[\\/]/, '')
  const all = (content: string, pattern: RegExp, replacement: (m: RegExpExecArray) => string): ReturnType<Locate> => {
    const found: ReturnType<Locate> = []
    for (const m of content.matchAll(pattern)) found.push({ start: m.index, end: m.index + m[0].length, replacement: replacement(m as RegExpExecArray) })
    return found
  }
  if (base === 'pyproject.toml') {
    // A TOML basic string (JSON's escaping covers what requirements contain) or a literal string.
    return [
      (c) => all(c, new RegExp(escapeRegex(JSON.stringify(text)), 'g'), () => JSON.stringify(suggestion)),
      (c) => all(c, new RegExp(escapeRegex(`'${text}'`), 'g'), () => `'${suggestion}'`)
    ]
  }
  if (base === 'package.json') {
    // "key": "value" with any spacing; for an npm: alias the range at the end of the value is replaced.
    const declaration = JSON.parse(`{${text}}`) as Record<string, string>
    const key = Object.keys(declaration)[0] as string
    const value = declaration[key] as string
    if (!value.endsWith(range)) return []
    const newValue = value.slice(0, value.length - range.length) + newRange
    const pattern = new RegExp(`(${escapeRegex(JSON.stringify(key))}\\s*:\\s*)${escapeRegex(JSON.stringify(value))}`, 'g')
    return [(c) => all(c, pattern, (m) => (m[1] as string) + JSON.stringify(newValue))]
  }
  // Requirements files: the whole requirement at the start of a line, followed by the end of the line, spaces or a
  // comment.
  return [(c) => all(c, new RegExp(`(?<=^[ \\t]*)${escapeRegex(text)}(?=[ \\t]|$)`, 'gm'), () => suggestion)]
}

export function applyFixes (content: string, file: string, findings: Finding[]): FixResult {
  let out = content
  const applied: Finding[] = []
  const notApplied: FixResult['notApplied'] = []
  for (const f of findings) {
    if (f.suggestion === null || f.declared.file !== file) continue
    if (f.suggestion === f.declared.text) continue
    let done = false
    let reason = 'the declaration was not found as written (put it on one line, or apply the suggestion by hand)'
    const newRange = f.audit.rewritten as string
    for (const locate of locator(file, f.declared.text, f.suggestion, f.declared.range, newRange)) {
      const at = locate(out)
      if (at.length === 0) continue
      if (at.length > 1) { reason = 'the declaration occurs more than once'; break }
      const { start, end, replacement } = at[0] as { start: number, end: number, replacement: string }
      out = out.slice(0, start) + replacement + out.slice(end)
      done = true
      break
    }
    if (done) applied.push(f)
    else notApplied.push({ finding: f, reason })
  }
  return { content: out, applied, notApplied }
}
