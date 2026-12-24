// Writes suggested ranges back into a manifest. Every edit is verified by parsing the result: exactly one
// declaration may change, from its old text to the suggested one, and nothing else in the parsed file may differ.
import { parse as parseToml } from 'smol-toml'
import { readManifest, type Declared, type ManifestEntries } from './manifests.js'
import type { Finding } from './run.js'

export interface FixResult {
  content: string
  applied: Finding[]
  /** Findings with a suggestion that could not be applied, with the reason. */
  notApplied: Array<{ finding: Finding, reason: string }>
}

const BOM = String.fromCharCode(0xfeff)
const baseName = (file: string): string => file.replace(/^.*[\\/]/, '')

function occurrences (haystack: string, needle: string): number[] {
  const at: number[] = []
  if (needle === '') return at
  for (let i = haystack.indexOf(needle); i >= 0; i = haystack.indexOf(needle, i + 1)) at.push(i)
  return at
}

interface Edit { start: number, end: number, replacement: string }

/** Candidate edits: every place where the declaration's text could be written. Verification picks among them. */
function candidates (content: string, file: string, finding: Finding): Edit[] {
  const { text } = finding.declared
  const suggestion = finding.suggestion as string
  const base = baseName(file)
  const edits: Edit[] = []
  if (base === 'pyproject.toml') {
    // A TOML basic string (JSON's escaping covers what requirements contain) or a literal string; for Poetry, the
    // constraint string.
    const poetryForm = finding.declared.flavor === 'poetry'
    const from0 = poetryForm ? finding.declared.range : text
    const to0 = poetryForm ? finding.audit.rewritten as string : suggestion
    for (const [from, to] of [[JSON.stringify(from0), JSON.stringify(to0)], [`'${from0}'`, `'${to0}'`]] as const) {
      for (const at of occurrences(content, from)) edits.push({ start: at, end: at + from.length, replacement: to })
    }
  } else if (/\.(cs|fs|vb)proj$|\.(props|targets)$/i.test(base)) {
    // The version attribute or element value; verification finds the one of this item.
    const range = finding.declared.range
    const next = finding.audit.rewritten as string
    for (const [from, to] of [[`"${range}"`, `"${next}"`], [`'${range}'`, `'${next}'`], [`>${range}<`, `>${next}<`]] as const) {
      for (const at of occurrences(content, from)) edits.push({ start: at, end: at + from.length, replacement: to })
    }
  } else if (base === 'mix.exs') {
    // The requirement string (tuples may be aligned or span lines); verification finds the one of this dependency.
    const from = JSON.stringify(finding.declared.range)
    const to = JSON.stringify(finding.audit.rewritten as string)
    for (const at of occurrences(content, from)) edits.push({ start: at, end: at + from.length, replacement: to })
  } else if (base === 'go.mod') {
    // "module version", in a require line or block (the path may be quoted, any spaces or tabs between);
    // verification finds the one of this requirement.
    const [mod, version] = text.split(' ') as [string, string]
    const esc = (x: string): string => x.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')
    const next = finding.audit.rewritten as string
    for (const m of content.matchAll(new RegExp(`(["\`]?${esc(mod)}["\`]?[ \t]+)${esc(version)}(?=[ \t]|$|\\r|//)`, 'gm'))) {
      edits.push({ start: m.index + (m[1] as string).length, end: m.index + m[0].length, replacement: next })
    }
  } else if (base === 'Pipfile') {
    // The version string ("*" for any version); verification finds the one of this package.
    const range = finding.declared.range === '' ? '*' : finding.declared.range
    const next = finding.audit.rewritten as string
    for (const [from, to] of [[JSON.stringify(range), JSON.stringify(next)], [`'${range}'`, `'${next}'`]] as const) {
      for (const at of occurrences(content, from)) edits.push({ start: at, end: at + from.length, replacement: to })
    }
  } else if (base === 'Cargo.toml') {
    // The version string (a basic or literal TOML string); verification finds the one of this dependency.
    const range = finding.declared.range
    const next = finding.audit.rewritten as string
    for (const [from, to] of [[JSON.stringify(range), JSON.stringify(next)], [`'${range}'`, `'${next}'`]] as const) {
      for (const at of occurrences(content, from)) edits.push({ start: at, end: at + from.length, replacement: to })
    }
  } else if (base === 'package.json' || base === 'composer.json') {
    // The value of the declaration's key, written as JSON.stringify writes it.
    const [key, value] = Object.entries(JSON.parse(`{${text}}`) as Record<string, string>)[0] as [string, string]
    const [, newValue] = Object.entries(JSON.parse(`{${suggestion}}`) as Record<string, string>)[0] as [string, string]
    const keyText = JSON.stringify(key)
    const valueText = JSON.stringify(value)
    for (const at of occurrences(content, keyText)) {
      let i = at + keyText.length
      while (i < content.length && /\s/.test(content[i] as string)) i++
      if (content[i] !== ':') continue
      i++
      while (i < content.length && /\s/.test(content[i] as string)) i++
      if (content.startsWith(valueText, i)) edits.push({ start: i, end: i + valueText.length, replacement: JSON.stringify(newValue) })
    }
  } else {
    // Requirements files: the requirement at the start of a line (after spaces, tabs or a byte order mark).
    for (const at of occurrences(content, text)) {
      let i = at
      while (i > 0 && (content[i - 1] === ' ' || content[i - 1] === '\t')) i--
      if (i > 0 && content[i - 1] !== '\n' && !(i === 1 && content[0] === BOM)) continue
      edits.push({ start: at, end: at + text.length, replacement: suggestion })
    }
  }
  return edits
}

/** Paths of the leaves (strings, numbers, ...) in which two parsed documents differ; null if their shapes differ. */
function leafDifferences (a: unknown, b: unknown, path = ''): string[] | null {
  const isObj = (x: unknown): x is Record<string, unknown> => typeof x === 'object' && x !== null && !(x instanceof Date)
  if (isObj(a) && isObj(b)) {
    if (Array.isArray(a) !== Array.isArray(b)) return null
    const ka = Object.keys(a)
    const kb = Object.keys(b)
    if (ka.length !== kb.length || ka.some((k, i) => k !== kb[i])) return null
    const out: string[] = []
    for (const k of ka) {
      const d = leafDifferences(a[k], b[k], `${path}/${k}`)
      if (d === null) return null
      out.push(...d)
    }
    return out
  }
  if (isObj(a) || isObj(b)) return null
  const same = a instanceof Date && b instanceof Date ? a.getTime() === b.getTime() : Object.is(a, b)
  return same ? [] : [path]
}

const identity = (d: Declared): string => JSON.stringify([d.section, d.name, d.range, d.text])

function withoutBom (content: string): string {
  return content.startsWith(BOM) ? content.slice(1) : content
}

function parseDocument (content: string, file: string): unknown {
  const base = baseName(file)
  if (base === 'pyproject.toml' || base === 'Cargo.toml' || base === 'Pipfile') return parseToml(withoutBom(content))
  if (base === 'package.json' || base === 'composer.json') return JSON.parse(withoutBom(content))
  return null
}

/** Whether `next` differs from the current content in exactly the finding's declaration, changed to the suggestion. */
function verify (next: string, file: string, finding: Finding, before: ManifestEntries, document: unknown): boolean {
  let after: ManifestEntries
  try {
    after = readManifest(withoutBom(next), file)
    if (document !== null) {
      const diff = leafDifferences(document, parseDocument(next, file))
      if (diff === null || diff.length !== 1) return false
    }
  } catch {
    return false
  }
  if (after.declared.length !== before.declared.length) return false
  const skippedKey = (e: ManifestEntries): string => JSON.stringify(e.skipped.map((s) => [s.section, s.text, s.reason]))
  if (skippedKey(after) !== skippedKey(before)) return false
  let changed = -1
  for (let i = 0; i < before.declared.length; i++) {
    if (identity(before.declared[i] as Declared) !== identity(after.declared[i] as Declared)) {
      if (changed >= 0) return false
      changed = i
    }
  }
  if (changed < 0) return false
  const b = before.declared[changed] as Declared
  const a = after.declared[changed] as Declared
  const d = finding.declared
  return b.section === d.section && b.name === d.name && b.text === d.text &&
    a.section === d.section && a.name === d.name && a.text === finding.suggestion && a.range === finding.audit.rewritten
}

export function applyFixes (content: string, file: string, findings: Finding[]): FixResult {
  let out = content
  const applied: Finding[] = []
  const notApplied: FixResult['notApplied'] = []
  for (const f of findings) {
    if (f.suggestion === null || f.declared.file !== file || f.suggestion === f.declared.text) continue
    let done = false
    try {
      const before = readManifest(withoutBom(out), file)
      const document = parseDocument(out, file)
      for (const edit of candidates(out, file, f)) {
        const next = out.slice(0, edit.start) + edit.replacement + out.slice(edit.end)
        if (verify(next, file, f, before, document)) {
          out = next
          done = true
          break
        }
      }
    } catch {
      done = false
    }
    if (done) applied.push(f)
    else notApplied.push({ finding: f, reason: 'no edit that changes this declaration alone was found (apply the suggestion by hand)' })
  }
  return { content: out, applied, notApplied }
}
