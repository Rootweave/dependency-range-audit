// Declared dependency ranges in manifests: requirements files, pyproject.toml and package.json.
import semver from 'semver'
import { parse as parseToml } from 'smol-toml'
import { parseRequirement } from './pypi/requirement.js'
import { ecosystems, poetry } from './ecosystems.js'
import { poetryToPep440 } from './pypi/poetry.js'
const poetryValid = (r: string): boolean => poetry.isValidRange(r)
import { parseGemComparator } from './rubygems/requirement.js'
import { isValidGoVersion } from './golang/semver.js'

export interface Declared {
  ecosystem: 'PyPI' | 'npm' | 'crates.io' | 'Packagist' | 'RubyGems' | 'NuGet' | 'Go' | 'Hex'
  /** The registry name. */
  name: string
  /** The range in the ecosystem's syntax ("" for any version). */
  range: string
  file: string
  /** Where in the manifest: "project.dependencies", "devDependencies", ... */
  section: string
  /** 1-based line of the declaration (0 if unknown). */
  line: number
  /** The declaration as written. */
  text: string
  /** Rebuilds the declaration text with another range. */
  withRange: (range: string) => string
  marker?: string | null
  /** Something the reader should know about this declaration. */
  note?: string
  /** A dialect of the ecosystem's range syntax: Poetry's constraints in pyproject.toml. */
  flavor?: 'poetry'
  /** What the manifest says beyond the range (minimum-stability, allow-prereleases). */
  context?: { minimumStability?: string, allowPrereleases?: boolean, projectPlatform?: string, excluded?: string[] }
}

export interface Skipped {
  file: string
  section: string
  line: number
  text: string
  reason: string
}

export interface ManifestEntries { declared: Declared[], skipped: Skipped[] }

/** Line numbers of offsets, by binary search over the line starts (computed once). */
function lineIndex (text: string): (index: number) => number {
  const starts = [0]
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) starts.push(i + 1)
  return (index) => {
    if (index < 0) return 0
    let lo = 0
    let hi = starts.length - 1
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1
      if ((starts[mid] as number) <= index) lo = mid
      else hi = mid - 1
    }
    return lo + 1
  }
}

function fromRequirement (requirement: string, file: string, section: string, line: number, out: ManifestEntries): void {
  let req
  try {
    req = parseRequirement(requirement)
  } catch (error) {
    out.skipped.push({ file, section, line, text: requirement, reason: (error as Error).message })
    return
  }
  if (req.url !== null) {
    out.skipped.push({ file, section, line, text: requirement, reason: 'a direct URL reference has no version range' })
    return
  }
  const { specifierStart, specifierEnd } = req
  out.declared.push({
    ecosystem: 'PyPI',
    name: req.name,
    range: req.specifier,
    file,
    section,
    line,
    text: requirement,
    marker: req.marker,
    withRange: (range) => {
      if (req.specifier !== '') return requirement.slice(0, specifierStart) + range + requirement.slice(specifierEnd)
      // No specifier yet: insert it right after the name and extras, before any spaces.
      let at = specifierStart
      while (at > 0 && /[ \t]/.test(requirement[at - 1] as string)) at--
      return requirement.slice(0, at) + range + requirement.slice(at)
    }
  })
}

/** A list of PEP 508 requirement strings (such as a package's Requires-Dist metadata). */
export function readRequirementList (requirements: string[], file: string, section: string): ManifestEntries {
  const out: ManifestEntries = { declared: [], skipped: [] }
  for (const r of requirements) fromRequirement(r, file, section, 0, out)
  return out
}

/** pip requirements files: comments, line continuations, options; -r/-c includes are listed as skipped. */
export function readRequirementsTxt (content: string, file: string): ManifestEntries {
  const out: ManifestEntries = { declared: [], skipped: [] }
  const lines = content.split(/\r?\n/)
  const isComment = (l: string): boolean => /^\s*#/.test(l)
  // pip's backslash rule: strip all leading and trailing backslashes of a continued line (line.strip("\\")).
  const stripBackslashes = (l: string): string => {
    let a = 0
    let b = l.length
    while (a < b && l[a] === '\\') a++
    while (b > a && l[b - 1] === '\\') b--
    return l.slice(a, b)
  }
  for (let i = 0; i < lines.length; i++) {
    const first = i + 1
    let line = lines[i] as string
    // pip's join_lines: a line ending in a backslash continues on the next line, unless it is a comment line; a
    // comment line also ends a continuation.
    if (line.endsWith('\\') && !isComment(line)) {
      let joined = stripBackslashes(line)
      while (i + 1 < lines.length) {
        const next = lines[++i] as string
        if (isComment(next)) break
        if (next.endsWith('\\')) { joined += stripBackslashes(next); continue }
        joined += next
        break
      }
      line = joined
    }
    // pip's comment rule: '#' at the start of the line or after whitespace.
    const hash = line.search(/(^|\s)#/)
    if (hash >= 0) line = line.slice(0, hash)
    const text = line.trim()
    if (text === '') continue
    if (text.startsWith('-')) {
      if (/^(-[rc]|--requirement|--constraint)/.test(text)) {
        out.skipped.push({ file, section: 'requirements', line: first, text, reason: 'an included file is not followed; audit it separately' })
      } else if (/^(-e|--editable)/.test(text)) {
        out.skipped.push({ file, section: 'requirements', line: first, text, reason: 'an editable requirement has no version range' })
      }
      continue
    }
    if (text.includes('${')) {
      out.skipped.push({ file, section: 'requirements', line: first, text, reason: 'contains an environment variable' })
      continue
    }
    // Per-requirement options (--hash=...) follow the requirement.
    // The requirement as written, up to the first option (so that --fix finds it in the file).
    const option = text.search(/\s--?[a-z]/)
    const requirement = option < 0 ? text : text.slice(0, option).trimEnd()
    if (/^[./]|:\/\/|\.(whl|zip|tar\.gz|tar\.bz2|tgz)$/i.test(requirement.split(/[\s;]/)[0] as string)) {
      out.skipped.push({ file, section: 'requirements', line: first, text, reason: 'a path or URL has no version range' })
      continue
    }
    fromRequirement(requirement, file, 'requirements', first, out)
  }
  return out
}

/** pyproject.toml: [project] dependencies and optional-dependencies, [dependency-groups], [build-system] requires. */
export function readPyproject (content: string, file: string): ManifestEntries {
  const out: ManifestEntries = { declared: [], skipped: [] }
  const data = parseToml(content) as Record<string, unknown>
  const lineOf = lineIndex(content)
  const next = new Map<string, number>()
  const locate = (requirement: string): number => {
    // The line of the next string literal with this text (for reporting only).
    for (const literal of [JSON.stringify(requirement), `'${requirement}'`, requirement]) {
      const at = content.indexOf(literal, next.get(literal) ?? 0)
      if (at >= 0) { next.set(literal, at + 1); return lineOf(at) }
    }
    return 0
  }
  const take = (list: unknown, section: string): void => {
    if (!Array.isArray(list)) return
    for (const item of list) {
      if (typeof item === 'string') fromRequirement(item, file, section, locate(item), out)
    }
  }
  const table = (x: unknown): Record<string, unknown> | null => (typeof x === 'object' && x !== null && !Array.isArray(x) ? x as Record<string, unknown> : null)
  const buildSystem = table(data['build-system'])
  const project = table(data.project)
  if (project !== null) {
    take(project.dependencies, 'project.dependencies')
    const optional = table(project['optional-dependencies'])
    if (optional !== null) for (const [extra, list] of Object.entries(optional)) take(list, `project.optional-dependencies.${extra}`)
  }
  const groups = table(data['dependency-groups'])
  if (groups !== null) for (const [group, list] of Object.entries(groups)) take(list, `dependency-groups.${group}`)
  if (buildSystem !== null) take(buildSystem.requires, 'build-system.requires')
  // Poetry: [tool.poetry.dependencies], [tool.poetry.dev-dependencies], [tool.poetry.group.NAME.dependencies].
  const tool = table(data.tool)
  const poetryTable = tool === null ? null : table(tool.poetry)
  if (poetryTable !== null) {
    const sections: Array<[string, unknown]> = [['tool.poetry.dependencies', poetryTable.dependencies], ['tool.poetry.dev-dependencies', poetryTable['dev-dependencies']]]
    const groups = table(poetryTable.group)
    if (groups !== null) for (const [g, v] of Object.entries(groups)) sections.push([`tool.poetry.group.${g}.dependencies`, table(v)?.dependencies])
    // Poetry 2 projects with [project] dependencies use [tool.poetry.dependencies] only to add settings to them.
    const pep621 = project !== null && Array.isArray(project.dependencies)
    const lines = content.split('\n')
    const lineOfKey = (section: string, key: string): number => {
      // The key's line within its section (for reporting only).
      const header = lines.findIndex((l) => l.replace(/["'\s]/g, '') === `[${section}]`)
      for (let i = header + 1; header >= 0 && i < lines.length; i++) {
        const l = (lines[i] as string).trim()
        if (l.startsWith('[')) break
        if (l.replace(/^["']/, '').startsWith(key) && /^["']?[^"'=\s]+["']?\s*=/.test(l) && l.replace(/["'\s]/g, '').split('=')[0] === key) return i + 1
      }
      return 0
    }
    for (const [section, deps] of sections) {
      const t = table(deps)
      if (t === null) continue
      for (const [key, spec] of Object.entries(t)) {
        if (key.toLowerCase() === 'python') continue
        const st = table(spec)
        const shown = typeof spec === 'string' ? `${key} = ${JSON.stringify(spec)}` : `${key} = ...`
        const line = lineOfKey(section, key)
        const skip = (reason: string): void => { out.skipped.push({ file, section, line, text: shown, reason }) }
        if (pep621 && section === 'tool.poetry.dependencies') { skip('Poetry 2 reads [project] dependencies; this entry only adds settings to them'); continue }
        let written: string
        let format = (v: string): string => `${key} = ${JSON.stringify(v)}`
        let allowPrereleases = false
        let pythonOnly: string | null = null
        if (typeof spec === 'string') written = spec
        else if (st !== null) {
          if (['git', 'path', 'url'].some((k) => k in st)) { skip('a git, path or URL dependency'); continue }
          if (typeof st.source === 'string') { skip('from another package source'); continue }
          if (st.version !== undefined && typeof st.version !== 'string') { skip('the version is not a string'); continue }
          // A table without a version is any version ("*"), as poetry-core reads it.
          written = typeof st.version === 'string' ? st.version : '*'
          allowPrereleases = st['allow-prereleases'] === true || st['allows-prereleases'] === true
          if (typeof st.python === 'string') pythonOnly = `python_version ${st.python}`
          const more = Object.keys(st).some((k) => k !== 'version') ? ', ...' : ''
          format = typeof st.version === 'string' ? (v) => `${key} = { version = ${JSON.stringify(v)}${more} }` : (v) => `${key} = { ... } (any version; add version = ${JSON.stringify(v)})`
        } else { skip(Array.isArray(spec) ? 'several constraints for different environments' : 'not a string or table'); continue }
        if (!poetryValid(written)) { skip('not a Poetry version constraint'); continue }
        out.declared.push({
          ecosystem: 'PyPI',
          flavor: 'poetry',
          name: key,
          range: written,
          file,
          section,
          line,
          text: format(written),
          withRange: format,
          marker: pythonOnly,
          ...(allowPrereleases ? { context: { allowPrereleases } } : {})
        })
      }
    }
  }
  // The project's own Python versions: [project] requires-python, or Poetry's python dependency.
  let projectPython: string | undefined = typeof project?.['requires-python'] === 'string' ? project['requires-python'] as string : undefined
  const poetryPython = table(table(table(data.tool)?.poetry)?.dependencies)?.python
  if (projectPython === undefined && typeof poetryPython === 'string') {
    try {
      const alts = poetry.alternatives?.(poetryPython).length === 1 ? poetryToPep440(poetryPython) : []
      if (alts.length === 1) projectPython = alts[0]
    } catch {}
  }
  if (projectPython !== undefined) {
    // Declarations for some Python versions only (a python_version marker, Poetry's python key) are not compared.
    for (const d of out.declared) {
      if (d.marker != null && /python_(full_)?version/.test(d.marker)) continue
      d.context = { ...(d.context ?? {}), projectPlatform: projectPython }
    }
  }
  return out
}

const NPM_SECTIONS = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'] as const

/** package.json: the four dependency sections; npm: aliases are audited under the real name. */
export function readPackageJson (content: string, file: string): ManifestEntries {
  const out: ManifestEntries = { declared: [], skipped: [] }
  const data = JSON.parse(content) as Record<string, unknown>
  const lineOf = lineIndex(content)
  // The Node.js versions the project supports.
  const engines = data.engines
  const nodeEngine = typeof engines === 'object' && engines !== null && typeof (engines as Record<string, unknown>).node === 'string' ? (engines as Record<string, string>).node : undefined
  for (const section of NPM_SECTIONS) {
    const deps = data[section]
    if (typeof deps !== 'object' || deps === null || Array.isArray(deps)) continue
    // Line numbers: the key after the section's own key (for reporting only).
    const sectionAt = content.search(new RegExp(`"${section}"\\s*:\\s*\\{`))
    for (const [key, value] of Object.entries(deps as Record<string, unknown>)) {
      const keyAt = content.indexOf(JSON.stringify(key), Math.max(sectionAt, 0))
      const line = lineOf(keyAt)
      if (typeof value !== 'string') {
        out.skipped.push({ file, section, line, text: `${JSON.stringify(key)}: ${JSON.stringify(value)}`, reason: 'not a string' })
        continue
      }
      const text = `${JSON.stringify(key)}: ${JSON.stringify(value)}`
      let name = key
      let range = value
      let prefix = ''
      const alias = /^npm:((?:@[^/@\s]+\/)?[^/@\s]+)(?:@(.*))?$/.exec(value)
      if (alias !== null) {
        name = alias[1] as string
        range = alias[2] ?? ''
        prefix = `npm:${name}@`
        if (alias[2] === undefined) {
          out.skipped.push({ file, section, line, text, reason: 'an alias without a range follows the latest tag' })
          continue
        }
      }
      if (semver.validRange(range) === null) {
        out.skipped.push({ file, section, line, text, reason: 'not a registry version range (tag, URL, git, file, workspace)' })
        continue
      }
      out.declared.push({
        ecosystem: 'npm',
        name,
        range,
        file,
        section,
        line,
        text,
        withRange: (r) => `${JSON.stringify(key)}: ${JSON.stringify(prefix + r)}`,
        ...(nodeEngine !== undefined ? { context: { projectPlatform: nodeEngine } } : {})
      })
    }
  }
  return out
}

/** Cargo.toml: [dependencies], [dev-dependencies], [build-dependencies], their [target.*] forms, and
 * [workspace.dependencies]. Renamed dependencies (`package = "..."`) are audited under the crate's name. */
export function readCargoToml (content: string, file: string): ManifestEntries {
  const out: ManifestEntries = { declared: [], skipped: [] }
  const data = parseToml(content) as Record<string, unknown>
  const table = (x: unknown): Record<string, unknown> | null => (typeof x === 'object' && x !== null && !Array.isArray(x) && !(x instanceof Date) ? x as Record<string, unknown> : null)
  // Cargo still reads the underscore spellings before edition 2024.
  const KINDS = ['dependencies', 'dev-dependencies', 'build-dependencies', 'dev_dependencies', 'build_dependencies']
  const sections: Array<[string, Record<string, unknown>]> = []
  for (const kind of KINDS) {
    const t = table(data[kind])
    if (t !== null) sections.push([kind, t])
  }
  const targets = table(data.target)
  if (targets !== null) {
    for (const [cfg, value] of Object.entries(targets)) {
      const t = table(value)
      if (t === null) continue
      for (const kind of KINDS) {
        const deps = table(t[kind])
        if (deps !== null) sections.push([`target.${cfg}.${kind}`, deps])
      }
    }
  }
  const workspace = table(data.workspace)
  const wsDeps = workspace === null ? null : table(workspace.dependencies)
  if (wsDeps !== null) sections.push(['workspace.dependencies', wsDeps])
  const findLine = cargoLineFinder(content)
  // The oldest Rust the project supports: package.rust-version (or the workspace's).
  const pkg = table(data.package)
  const wsPackage = workspace === null ? null : table(workspace.package)
  // The package's rust-version (`rust-version.workspace = true` takes the workspace's); [workspace.dependencies]
  // serve members with their own, so the workspace's is used for them.
  const wsRust = typeof wsPackage?.['rust-version'] === 'string' ? wsPackage['rust-version'] as string : undefined
  const ownRust = pkg?.['rust-version']
  const packageRust = typeof ownRust === 'string' ? ownRust : table(ownRust)?.workspace === true ? wsRust : undefined
  for (const [section, deps] of sections) {
    for (const [key, value] of Object.entries(deps)) {
      const line = findLine(section, key)
      const t = table(value)
      const shown = typeof value === 'string' ? `${key} = ${JSON.stringify(value)}` : `${key} = { ... }`
      const skip = (reason: string): void => { out.skipped.push({ file, section, line, text: shown, reason }) }
      let range: string
      let name = key
      let note: string | undefined
      let format = (r: string): string => `${key} = ${JSON.stringify(r)}`
      if (typeof value === 'string') {
        range = value
      } else if (t !== null) {
        if (t.workspace === true) { skip('inherited from the workspace (audit the workspace manifest)'); continue }
        if (typeof t.registry === 'string' || typeof t['registry-index'] === 'string') { skip('not from crates.io'); continue }
        if (typeof t.version !== 'string') { skip(typeof t.git === 'string' || typeof t.path === 'string' ? 'a git or path dependency without a version' : 'no version'); continue }
        range = t.version
        if (typeof t.package === 'string') name = t.package
        if (typeof t.git === 'string' || typeof t.path === 'string') {
          note = 'a path or git dependency: local builds use that source; the version is what the published crate depends on'
        }
        const rename = typeof t.package === 'string' ? `package = ${JSON.stringify(t.package)}, ` : ''
        const more = Object.keys(t).some((k) => k !== 'version' && k !== 'package') ? ', ...' : ''
        format = (r) => `${key} = { ${rename}version = ${JSON.stringify(r)}${more} }`
      } else {
        skip('not a string or table')
        continue
      }
      out.declared.push({
        ecosystem: 'crates.io',
        name,
        range,
        file,
        section,
        line,
        text: format(range),
        withRange: format,
        ...(note !== undefined ? { note } : {}),
        ...((section === 'workspace.dependencies' ? wsRust : packageRust) !== undefined ? { context: { projectPlatform: (section === 'workspace.dependencies' ? wsRust : packageRust) as string } } : {})
      })
    }
  }
  return out
}

/** Line numbers of Cargo dependencies: `key = ...` under the section's header, or a `[section.key]` header. */
function cargoLineFinder (content: string): (section: string, key: string) => number {
  const clean = (s: string): string => s.replace(/["' ]/g, '')
  const lines = content.split('\n')
  const headers: Array<{ name: string, line: number }> = []
  lines.forEach((l, i) => {
    const m = /^\s*\[([^\[\]]+)\]\s*(#.*)?$/.exec(l)
    if (m !== null) headers.push({ name: clean(m[1] as string), line: i })
  })
  // One pass: the first line of every key under every header.
  const at = new Map<string, number>()
  headers.forEach((header, h) => {
    if (!at.has(header.name)) at.set(header.name, header.line + 1)
    const end = (headers[h + 1]?.line) ?? lines.length
    for (let i = header.line + 1; i < end; i++) {
      const l = (lines[i] as string).trimStart()
      if (l === '' || l.startsWith('#')) continue
      const id = `${header.name}\0${clean(l.split(/[=.]/, 1)[0] as string)}`
      if (!at.has(id)) at.set(id, i + 1)
    }
  })
  return (section, key) => {
    const s = clean(section)
    const k = clean(key)
    return at.get(`${s}.${k}`) ?? at.get(`${s}\0${k}`) ?? 0
  }
}

/** Pipfile (pipenv): every package category ([packages], [dev-packages], custom ones); "*" is any version. */
export function readPipfile (content: string, file: string): ManifestEntries {
  const out: ManifestEntries = { declared: [], skipped: [] }
  const data = parseToml(content) as Record<string, unknown>
  const lineOf = lineIndex(content)
  // [pipenv] allow_prereleases = true is pip's --pre for every package.
  const settings = data.pipenv
  const allowPre = typeof settings === 'object' && settings !== null && (settings as Record<string, unknown>).allow_prereleases === true
  // [requires] python_version = "3.11" (or python_full_version): the project's Python.
  const requires = data.requires as Record<string, unknown> | undefined
  const pyFull = typeof requires?.python_full_version === 'string' ? `==${requires.python_full_version}` : undefined
  const pipfilePython = pyFull ?? (typeof requires?.python_version === 'string' && /^\d+\.\d+$/.test(requires.python_version) ? `==${requires.python_version}.*` : undefined)
  for (const [section, value] of Object.entries(data)) {
    if (['source', 'requires', 'pipenv', 'scripts'].includes(section)) continue
    if (typeof value !== 'object' || value === null || Array.isArray(value) || value instanceof Date) continue
    const sectionAt = content.search(new RegExp(`^\\[${section.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\]`, 'm'))
    for (const [key, spec] of Object.entries(value as Record<string, unknown>)) {
      const keyAt = content.slice(Math.max(sectionAt, 0)).search(new RegExp(`^\\s*["']?${key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}["']?\\s*=`, 'm'))
      const line = keyAt < 0 ? 0 : lineOf(Math.max(sectionAt, 0) + keyAt)
      const table = typeof spec === 'object' && spec !== null && !Array.isArray(spec) ? spec as Record<string, unknown> : null
      const shown = typeof spec === 'string' ? `${key} = ${JSON.stringify(spec)}` : `${key} = { ... }`
      const skip = (reason: string): void => { out.skipped.push({ file, section, line, text: shown, reason }) }
      let written: string
      let format = (v: string): string => `${key} = ${JSON.stringify(v)}`
      if (typeof spec === 'string') {
        written = spec
      } else if (table !== null) {
        if (['git', 'hg', 'svn', 'bzr', 'path', 'file', 'editable'].some((k) => k in table)) { skip('a version control, path or file dependency'); continue }
        if (typeof table.index === 'string') { skip('from another package index'); continue }
        if (table.version === undefined) { written = '*' } else if (typeof table.version !== 'string') { skip('the version is not a string'); continue } else written = table.version
        const more = Object.keys(table).some((k) => k !== 'version') ? ', ...' : ''
        format = (v) => `${key} = { version = ${JSON.stringify(v)}${more} }`
      } else { skip('not a string or table'); continue }
      // pipenv reads a version without an operator as "==version".
      const range = written.trim() === '*' ? '' : /^\s*v?\d/.test(written) ? `==${written.trim()}` : written
      if (!ecosystems.PyPI.isValidRange(range)) { skip('not a PEP 440 specifier'); continue }
      out.declared.push({
        ecosystem: 'PyPI',
        name: key,
        range,
        file,
        section,
        line,
        text: format(written),
        withRange: (r) => format(r === '' ? '*' : r),
        ...(allowPre || pipfilePython !== undefined ? { context: { ...(allowPre ? { allowPrereleases: true } : {}), ...(pipfilePython !== undefined ? { projectPlatform: pipfilePython } : {}) } } : {})
      })
    }
  }
  return out
}

/** composer.json: require and require-dev; platform packages (php, ext-*, lib-*, composer-*) are skipped. */
export function readComposerJson (content: string, file: string): ManifestEntries {
  const out: ManifestEntries = { declared: [], skipped: [] }
  const data = JSON.parse(content) as Record<string, unknown>
  const lineOf = lineIndex(content)
  const require = data.require
  const phpRequirement = typeof require === 'object' && require !== null && typeof (require as Record<string, unknown>).php === 'string' ? (require as Record<string, string>).php : undefined
  for (const section of ['require', 'require-dev']) {
    const deps = data[section]
    if (typeof deps !== 'object' || deps === null || Array.isArray(deps)) continue
    const sectionAt = content.search(new RegExp(`"${section}"\\s*:\\s*\\{`))
    for (const [key, value] of Object.entries(deps as Record<string, unknown>)) {
      const line = lineOf(content.indexOf(JSON.stringify(key), Math.max(sectionAt, 0)))
      const text = `${JSON.stringify(key)}: ${JSON.stringify(value)}`
      if (!key.includes('/')) {
        out.skipped.push({ file, section, line, text, reason: 'a platform package (PHP, an extension or a library of the system)' })
        continue
      }
      if (typeof value !== 'string') {
        out.skipped.push({ file, section, line, text, reason: 'not a string' })
        continue
      }
      if (!ecosystems.Packagist.isValidRange(value) || value.split(/\|\|?/).every((alt) => /(^|\s)dev-|-dev(@|$|\s)/i.test(alt.trim()) && !/^[~^]?v?\d+(\.\d+)*(\.[xX*])?-dev$/i.test(alt.trim()))) {
        out.skipped.push({ file, section, line, text, reason: 'not a version constraint with a version order (a dev branch?)' })
        continue
      }
      out.declared.push({
        ecosystem: 'Packagist',
        name: key.toLowerCase(),
        range: value,
        file,
        section,
        line,
        text,
        withRange: (r) => `${JSON.stringify(key)}: ${JSON.stringify(r)}`,
        context: {
          ...(typeof data['minimum-stability'] === 'string' ? { minimumStability: data['minimum-stability'] } : {}),
          ...(phpRequirement !== undefined ? { projectPlatform: phpRequirement } : {})
        }
      })
    }
  }
  return out
}

/** A Ruby string literal ('...' or "...") at `at`: its value and end, or null (interpolation counts as null). */
function rubyString (text: string, at: number): { value: string, end: number } | null {
  const q = text[at]
  if (q !== '"' && q !== "'") return null
  let i = at + 1
  let value = ''
  while (i < text.length && text[i] !== q) {
    if (text[i] === '\\') return null
    if (q === '"' && text[i] === '#' && text[i + 1] === '{') return null
    value += text[i]
    i++
  }
  return i < text.length ? { value, end: i + 1 } : null
}

/** The line without a trailing comment (a '#' outside string literals). */
function rubyCode (line: string): string {
  let quote: string | null = null
  for (let i = 0; i < line.length; i++) {
    const c = line[i] as string
    if (quote !== null) {
      if (c === '\\') i++
      else if (c === quote) quote = null
    } else if (c === '"' || c === "'") quote = c
    else if (c === '#') return line.slice(0, i)
  }
  return line
}

// The \w+.add_* methods first: a gemspec whose block variable is `gem` writes `gem.add_dependency`.
const GEM_CALL = /^(\s*)(\w+\.add_dependency|\w+\.add_runtime_dependency|\w+\.add_development_dependency|gem(?=[\s(]))(\s*\(?\s*)/
const SOURCE_KEYS = ['path', 'git', 'github', 'gist', 'gitlab', 'bitbucket', 'source']

/** The code with string literals blanked out (for checks that must not look inside strings). */
function withoutStrings (code: string): string {
  let out = ''
  let quote: string | null = null
  for (let i = 0; i < code.length; i++) {
    const c = code[i] as string
    if (quote !== null) {
      if (c === '\\') { i++; out += '  '; continue }
      if (c === quote) { quote = null; out += c } else out += ' '
    } else {
      if (c === '"' || c === "'") quote = c
      out += c
    }
  }
  return out
}

/**
 * Gemfile (gem "name", "~> 1.2", ...) and *.gemspec (spec.add_dependency "name", "~> 1.2"): string literal arguments
 * on one line. Gems from other sources (options, or source/git/path/github blocks), dynamic arguments and
 * declarations that continue on another line are listed as skipped.
 */
export function readGemfile (content: string, file: string): ManifestEntries {
  const out: ManifestEntries = { declared: [], skipped: [] }
  const gemspec = file.endsWith('.gemspec')
  const sourceKeys = [...SOURCE_KEYS]
  // Blocks: a stack of the first word of each `... do` line (and if/unless/case/begin/def/class/module/while).
  const blocks: string[] = []
  const groupNames: string[][] = []
  let inComment = false
  let heredoc: string | null = null
  const lines = content.split(/\r?\n/)
  for (let index = 0; index < lines.length; index++) {
    const raw = lines[index] as string
    const line = index + 1
    if (inComment) { if (/^=end\b/.test(raw)) inComment = false; continue }
    if (heredoc !== null) { if (raw.trim() === heredoc) heredoc = null; continue }
    if (/^=begin\b/.test(raw)) { inComment = true; continue }
    if (/^__END__\s*$/.test(raw)) break
    const code = rubyCode(raw).trimEnd()
    const bare = withoutStrings(code)
    const here = /<<[~-]?(['"]?)([A-Za-z_]\w*)\1/.exec(bare)
    if (here !== null) heredoc = here[2] as string
    const custom = /^\s*git_source\s*\(?\s*:(\w+)/.exec(bare)
    if (custom !== null) sourceKeys.push(custom[1] as string)
    const trimmed = bare.trim()
    if (/^end\b/.test(trimmed)) { blocks.pop(); groupNames.pop(); continue }
    const opens = /\bdo\s*(\|[^|]*\|)?\s*$/.test(trimmed) || /^(if|unless|case|begin|def|class|module|while|until)\b/.test(trimmed)
    const call = GEM_CALL.exec(code)
    if (opens && call === null) {
      const word = /^(\w+)/.exec(trimmed)?.[1] ?? ''
      blocks.push(word)
      // group :development, :test do
      groupNames.push(word === 'group' ? [...trimmed.matchAll(/:(\w+)|["'](\w+)["']/g)].map((g) => g[1] ?? g[2] as string) : [])
      continue
    }
    if (call === null) {
      if (/(^|[;{]|\bdo\b)\s*gem\s*\(?\s*["']/.test(bare)) {
        out.skipped.push({ file, section: 'gems', line, text: code.trim(), reason: 'several statements on one line' })
      }
      continue
    }
    const method = call[2] as string
    if (gemspec === (method === 'gem')) continue
    // A gem's groups: those of enclosing group blocks and a group:/groups: option.
    const groups = groupNames.flat()
    const option = /\bgroups?\s*:\s*(\[[^\]]*\]|:\w+|["']\w+["'])|:groups?\s*=>\s*(\[[^\]]*\]|:\w+|["']\w+["'])/.exec(code)
    if (option !== null) groups.push(...[...(option[1] ?? option[2] as string).matchAll(/:?["']?(\w+)["']?/g)].map((g) => g[1] as string))
    const section = method === 'gem' ? (groups.length > 0 ? `gems (group ${[...new Set(groups)].join(', ')})` : 'gems') : method.replace(/^\w+\./, '')
    const text = code.trim()
    const skip = (reason: string): void => { out.skipped.push({ file, section, line, text, reason }) }
    if (blocks.some((b) => sourceKeys.includes(b))) { skip('not from rubygems.org (inside a source, git or path block)'); continue }
    if (/;/.test(bare)) { skip('several statements on one line'); continue }
    let i = (call[0] as string).length
    const name = rubyString(code, i)
    if (name === null) { skip('the gem name is not a plain string literal'); continue }
    i = name.end
    const argsStart = i
    let argsEnd = i
    const requirements: string[] = []
    let dynamic = false
    for (;;) {
      let j = i
      while (code[j] === ' ' || code[j] === '\t') j++
      if (code[j] === '"' || code[j] === "'") { dynamic = true; break } // adjacent literals
      if (code[j] !== ',') break
      j++
      while (code[j] === ' ' || code[j] === '\t') j++
      if (code[j] === '[') {
        // An array of requirement strings.
        let k = j + 1
        const list: string[] = []
        for (;;) {
          while (code[k] === ' ' || code[k] === ',') k++
          if (code[k] === ']') break
          const s = rubyString(code, k)
          if (s === null) { dynamic = true; break }
          list.push(s.value)
          k = s.end
        }
        if (dynamic) break
        requirements.push(...list)
        i = argsEnd = k + 1
        continue
      }
      const s = rubyString(code, j)
      if (s === null) break
      requirements.push(s.value)
      i = argsEnd = s.end
    }
    const rest = code.slice(argsEnd)
    const bareRest = withoutStrings(rest)
    // After the requirements only options (key: value, :key => value) may follow.
    if (dynamic || (/^\s*,\s*\S/.test(rest) && !/^\s*,\s*(\w+:(?!:)|:\w+\s*=>)/.test(rest))) { skip('a requirement is not a plain string literal'); continue }
    const keys = sourceKeys.join('|')
    if (new RegExp(`(^|[\\s,(])(${keys}):(?!:)|:(${keys})\\s*=>`).test(bareRest)) { skip('not from rubygems.org (path, git or source option)'); continue }
    const opened = (bare.match(/\(/g) ?? []).length - (bare.match(/\)/g) ?? []).length
    if (bareRest.trim().endsWith(',') || code.endsWith('\\') || opened > 0) { skip('continues on the next line'); continue }
    // Bundler rejects requirement strings that are not one comparator each (">= 1, < 2", "").
    let valid = true
    try { for (const r of requirements) parseGemComparator(r) } catch { valid = false }
    if (!valid) { skip('not a valid RubyGems requirement'); continue }
    const range = requirements.join(', ')
    const prefix = code.slice(code.length - code.trimStart().length, argsStart)
    const q = code[(call[0] as string).length] as string
    out.declared.push({
      ecosystem: 'RubyGems',
      name: name.value,
      range,
      file,
      section,
      line,
      text,
      withRange: (r) => prefix + r.split(', ').filter((x) => x !== '').map((x) => `, ${q}${x}${q}`).join('') + rest
    })
  }
  return out
}

/** XML attribute values of one tag (single or double quotes). */
function xmlAttributes (tag: string): Map<string, { value: string, start: number }> {
  // MSBuild attribute names are case-insensitive: keys are lower-cased.
  const out = new Map<string, { value: string, start: number }>()
  for (const m of tag.matchAll(/([A-Za-z_][\w.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')/g)) {
    const value = m[2] ?? m[3] as string
    out.set((m[1] as string).toLowerCase(), { value, start: m.index + m[0].length - value.length - 1 })
  }
  return out
}

const xmlUnescape = (s: string): string => s
  .replace(/&#x([0-9a-fA-F]{1,6});/g, (_, h: string) => String.fromCodePoint(Math.min(parseInt(h, 16), 0x10ffff)))
  .replace(/&#([0-9]{1,7});/g, (_, d: string) => String.fromCodePoint(Math.min(parseInt(d, 10), 0x10ffff)))
  .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&')

/**
 * MSBuild project files (*.csproj, *.fsproj, *.vbproj, Directory.Packages.props, *.props, *.targets):
 * PackageReference and PackageVersion items with a Version (or VersionOverride) attribute or child element.
 * Values with MSBuild properties ($(...)) are skipped. Comments are ignored.
 */
export function readMsbuild (content: string, file: string): ManifestEntries {
  const out: ManifestEntries = { declared: [], skipped: [] }
  const lineOf = lineIndex(content)
  // Comments blanked out, keeping offsets.
  const code = content.replace(/<!--[\s\S]*?-->/g, (m) => m.replace(/[^\n]/g, ' '))
  // Start tags tokenized so that '>' inside quoted attribute values does not end them.
  const item = /<(PackageReference|PackageVersion|GlobalPackageReference)\b((?:[^>"']|"[^"]*"|'[^']*')*?)(\/>|>([\s\S]*?)<\/\1\s*>)/g
  for (const m of code.matchAll(item)) {
    // An element whose content runs into another package item is malformed.
    if (m[4] !== undefined && /<(PackageReference|PackageVersion|GlobalPackageReference)\b/.test(m[4])) {
      out.skipped.push({ file, section: m[1] as string, line: lineOf(m.index), text: (m[0] as string).slice(0, 80), reason: 'not a well-formed item' })
      continue
    }
    const kind = m[1] as string
    const attrs = xmlAttributes(m[2] as string)
    const line = lineOf(m.index)
    const name = attrs.get('include')?.value ?? attrs.get('update')?.value
    const text = (m[0] as string).replace(/\s+/g, ' ')
    if (name === undefined) continue
    let version = attrs.get('versionoverride') ?? attrs.get('version')
    let inChild = false
    if (version === undefined && m[4] !== undefined) {
      const child = /<VersionOverride>([^<]*)<\/VersionOverride>/i.exec(m[4] as string) ?? /<Version>([^<]*)<\/Version>/i.exec(m[4] as string)
      if (child !== null) { version = { value: child[1] as string, start: 0 }; inChild = true }
    }
    const skip = (reason: string): void => { out.skipped.push({ file, section: kind, line, text, reason }) }
    if (/[;$\s]/.test(name.trim()) || name.includes('$(')) { skip('the package name is an MSBuild expression or a list'); continue }
    if (version === undefined) { if (kind === 'PackageVersion' || attrs.has('include')) skip('no version (central package management or a property elsewhere)'); continue }
    const range = xmlUnescape(version.value).trim()
    if (range.includes('$(')) { skip('an MSBuild property'); continue }
    if (!ecosystems.NuGet.isValidRange(range)) { skip('not a NuGet version range'); continue }
    const nameText = xmlUnescape(name)
    const shown = `${kind} ${nameText} ${range}`
    out.declared.push({
      ecosystem: 'NuGet',
      name: nameText,
      range,
      file,
      section: kind,
      line,
      text: shown,
      withRange: (r) => `${kind} ${nameText} ${r}`,
      ...(inChild ? { note: 'the version is a child element' } : {})
    })
  }
  return out
}

/**
 * go.mod: require directives (single lines and blocks). A requirement is a minimum version. Modules that a replace
 * directive points elsewhere are skipped; `// indirect` requirements are audited too (in their own section).
 */
/** A Go version in canonical form: the shorthands v1 and v1.2 become v1.0.0 and v1.2.0; build metadata stays. */
function canonicalGo (v: string): string {
  const m = /^v(\d+)(?:\.(\d+))?$/.exec(v)
  return m === null ? v : `v${m[1] as string}.${m[2] ?? '0'}.0`
}

export function readGoMod (content: string, file: string, options: { asDependency?: boolean } = {}): ManifestEntries {
  const out: ManifestEntries = { declared: [], skipped: [] }
  const lines = content.split(/\r?\n/)
  const code = (l: string): string => {
    const c = l.indexOf('//')
    return (c < 0 ? l : l.slice(0, c)).trim()
  }
  const unquote = (s: string): string => (s.startsWith('"') && s.endsWith('"') ? s.slice(1, -1) : s.startsWith('`') && s.endsWith('`') ? s.slice(1, -1) : s)
  // replace OLD [VERSION] => NEW [VERSION]: OLD (in every version, or in that one) comes from elsewhere.
  const replaced = new Map<string, string | null>()
  const excluded = new Map<string, string[]>()
  let block: string | null = null
  const requires: Array<{ module: string, version: string, line: number, indirect: boolean, raw: string }> = []
  lines.forEach((raw, i) => {
    const c = code(raw)
    if (block !== null) {
      if (c === ')') { block = null; return }
      if (c === '') return
      handle(block, c, raw, i + 1)
      return
    }
    const m = /^(require|replace|exclude|retract)\s*\($/.exec(c)
    if (m !== null) { block = m[1] as string; return }
    const d = /^(require|replace|exclude)\s+(.+)$/.exec(c)
    if (d !== null) handle(d[1] as string, d[2] as string, raw, i + 1)
  })
  function handle (kind: string, body: string, raw: string, line: number): void {
    const parts = body.split(/\s+/)
    if (kind === 'exclude' && parts.length === 2) {
      const m = unquote(parts[0] as string)
      excluded.set(m, [...(excluded.get(m) ?? []), canonicalGo(unquote(parts[1] as string))])
      return
    }
    if (kind === 'replace') {
      const arrow = parts.indexOf('=>')
      if (arrow < 1) return
      replaced.set(unquote(parts[0] as string), arrow === 2 ? parts[1] as string : null)
      return
    }
    if (kind !== 'require' || parts.length !== 2) return
    // Go's rule: the line's comment is "indirect", or starts with "indirect;".
    const comment = raw.indexOf('//') < 0 ? '' : raw.slice(raw.indexOf('//') + 2).trim()
    requires.push({ module: unquote(parts[0] as string), version: unquote(parts[1] as string), line, indirect: comment === 'indirect' || comment.startsWith('indirect;'), raw: body })
  }
  for (const r of requires) {
    const section = r.indirect ? 'require (indirect)' : 'require'
    const text = `${r.module} ${r.version}`
    const rep = options.asDependency === true ? undefined : replaced.get(r.module)
    if (rep !== undefined && (rep === null || rep === r.version)) {
      out.skipped.push({ file, section, line: r.line, text, reason: 'replaced by a replace directive' })
      continue
    }
    if (!isValidGoVersion(r.version)) { out.skipped.push({ file, section, line: r.line, text, reason: 'not a module version' }); continue }
    // Module paths: what the go command accepts (no "." or ".." elements, no "@"), which also keeps URLs well-formed.
    if (!/^[A-Za-z0-9._~+\/-]+$/.test(r.module) || r.module.split('/').some((e) => e === '' || e === '.' || e === '..')) {
      out.skipped.push({ file, section, line: r.line, text, reason: 'not a module path' })
      continue
    }
    const ex = options.asDependency === true ? undefined : excluded.get(r.module)
    out.declared.push({
      ecosystem: 'Go',
      name: r.module,
      range: canonicalGo(r.version),
      file,
      section,
      line: r.line,
      text,
      withRange: (v) => `${r.module} ${v}`,
      ...(ex !== undefined ? { context: { excluded: ex } } : {})
    })
  }
  return out
}

/**
 * mix.exs: dependency tuples written on one line, {:name, "requirement", options}. Dependencies from git, a path or
 * another repository (organization:, repo:) are skipped; hex: :other names the package; only: [...] goes into the
 * section ("deps (only dev, test)").
 */
export function readMixExs (content: string, file: string): ManifestEntries {
  const out: ManifestEntries = { declared: [], skipped: [] }
  const lines = content.split(/\r?\n/)
  // Code only: comments and heredocs (triple-quoted strings) blanked out.
  const TRIPLE = /("""|''')/
  let inHeredoc = false
  const code = lines.map((raw) => {
    if (inHeredoc) {
      if (new RegExp(`^\\s*${TRIPLE.source}`).test(raw)) inHeredoc = false
      return ''
    }
    // A comment starts at a "#" outside strings.
    let quoteOpen = false
    let cut = raw.length
    for (let k = 0; k < raw.length; k++) {
      const c = raw[k] as string
      if (c === '"' && raw[k - 1] !== '\\') quoteOpen = !quoteOpen
      else if (c === '#' && !quoteOpen) { cut = k; break }
    }
    const withoutComment = raw.slice(0, cut)
    if (new RegExp(`${TRIPLE.source}\\s*$`).test(withoutComment)) {
      inHeredoc = true
      return withoutComment.replace(new RegExp(`${TRIPLE.source}\\s*$`), '')
    }
    return withoutComment
  })
  const handleTuple = (tuple: string, line: number): void => {
    const m = /^\{\s*:([a-z_][a-z0-9_]*)\s*,\s*(.*)\}$/.exec(tuple)
    if (m === null) {
      if (/^\{\s*:"/.test(tuple)) out.skipped.push({ file, section: 'deps', line, text: tuple, reason: 'not a plain dependency tuple' })
      return
    }
    const atom = m[1] as string
    const body = m[2] as string
    const req = /^"([^"#]*)"\s*(?:,|$)/.exec(body)
    const rest = req === null ? body : body.slice(req[0].length)
    const only = /\bonly:\s*(\[[^\]]*\]|:\w+)/.exec(rest)
    const groups = only === null ? [] : [...(only[1] as string).matchAll(/:(\w+)/g)].map((g) => g[1] as string)
    // A dependency also for :prod is a runtime one.
    const section = groups.length > 0 && !groups.includes('prod') ? `deps (only ${groups.join(', ')})` : 'deps'
    const skip = (reason: string): void => { out.skipped.push({ file, section, line, text: tuple, reason }) }
    if (/\b(path|git|github|in_umbrella|organization):/.test(rest) || (/\brepo:/.test(rest) && !/\brepo:\s*"hexpm"/.test(rest))) {
      skip('not from hex.pm (path, git, umbrella or another repository)')
      return
    }
    if (req === null) {
      if (/^[a-z_]+:/.test(body) || body.trim() === '') skip('no version requirement')
      else skip('the requirement is not a plain string (a module attribute, interpolation or sigil)')
      return
    }
    const range = req[1] as string
    if (!ecosystems.Hex.isValidRange(range)) { skip('not a Hex version requirement'); return }
    if (/(^|\s)!/.test(range)) { skip('Hex does not accept != requirements'); return }
    const hexName = /\bhex:\s*(?::([a-z_][a-z0-9_]*)|"([a-z_][a-z0-9_]*)")/.exec(rest)
    const original = `"${range}"`
    out.declared.push({
      ecosystem: 'Hex',
      name: hexName !== null ? (hexName[1] ?? hexName[2]) as string : atom,
      range,
      file,
      section,
      line,
      text: tuple,
      withRange: (r) => tuple.replace(original, JSON.stringify(r))
    })
  }
  for (let i = 0; i < code.length; i++) {
    const text = code[i] as string
    let at = text.indexOf('{:')
    while (at >= 0) {
      // The tuple up to its closing brace, joining the next lines if needed (braces counted outside strings).
      let depth = 0
      let inString = false
      let end = -1
      let k = at
      let joined = text
      let next = i
      for (;;) {
        for (; k < joined.length; k++) {
          const c = joined[k] as string
          if (c === '"' && joined[k - 1] !== '\\') inString = !inString
          else if (!inString && c === '{') depth++
          else if (!inString && c === '}') { depth--; if (depth === 0) { end = k; break } }
        }
        if (end >= 0 || next + 1 >= code.length || next - i > 20) break
        next++
        joined += ' ' + (code[next] as string).trim()
      }
      if (end < 0) break
      handleTuple(joined.slice(at, end + 1).replace(/\s+/g, ' '), i + 1)
      if (next > i) {
        // The rest of the tuple's last line is read next (another tuple may start there).
        const lastLine = code[next] as string
        const tail = joined.slice(end + 1)
        code[next] = ' '.repeat(Math.max(0, lastLine.length - tail.trimStart().length)) + tail.trimStart()
        i = next - 1
        break
      }
      at = text.indexOf('{:', end + 1)
    }
  }
  return out
}

export function readManifest (content: string, file: string): ManifestEntries {
  const original = file.replace(/^.*[\\/]/, '')
  const lower = original.toLowerCase()
  // File names are matched without regard to case (as on case-insensitive file systems).
  const canonical = ['package.json', 'pyproject.toml', 'Cargo.toml', 'composer.json', 'Pipfile', 'Gemfile', 'gems.rb', 'go.mod', 'mix.exs']
  const base = canonical.find((n) => n.toLowerCase() === lower) ?? original
  if (base === 'Cargo.toml') return readCargoToml(content, file)
  if (base === 'composer.json') return readComposerJson(content, file)
  if (base === 'Pipfile') return readPipfile(content, file)
  if (base === 'go.mod') return readGoMod(content, file)
  if (base === 'mix.exs') return readMixExs(content, file)
  if (base === 'Gemfile' || base === 'gems.rb' || base.endsWith('.gemspec')) return readGemfile(content, file)
  if (/\.(cs|fs|vb)proj$|\.(props|targets)$/i.test(base)) return readMsbuild(content, file)
  if (base === 'package.json') return readPackageJson(content, file)
  if (base === 'pyproject.toml') return readPyproject(content, file)
  if (/\.(txt|in)$/i.test(base)) return readRequirementsTxt(content, file)
  throw new Error(`${file}: unknown manifest type (expected package.json, pyproject.toml, Pipfile, go.mod, mix.exs, Cargo.toml, composer.json, Gemfile, *.gemspec, an MSBuild project file or a requirements .txt/.in file)`)
}
