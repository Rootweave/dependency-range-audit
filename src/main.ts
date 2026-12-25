// The command line: dependency-range-audit [--json | --sarif] [--fix] [MANIFEST ...]
import { existsSync, lstatSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { applyFixes } from './fix.js'
import { cachedSources } from './cache.js'
import { toSarif } from './sarif.js'
import { ecosystems } from './ecosystems.js'
import { parsePackageUrl, readPublished, type PackageRef } from './published.js'
import { readManifest, type ManifestEntries, type Declared, type Skipped } from './manifests.js'
import { auditDeclared, type Report } from './run.js'
import { onlineSources, type Sources } from './sources.js'

const USAGE = `usage: dependency-range-audit [--json | --sarif] [--fix] [--skip-dev] [--ignore ID] [--python SPEC]
       [--cache DIR [--cache-ttl MINUTES]] [MANIFEST | DIRECTORY | PACKAGE-URL ...]

Audits the version ranges declared in package.json, pyproject.toml, pip
requirements files, Pipfile, go.mod, mix.exs, Cargo.toml, composer.json, Gemfile, *.gemspec and MSBuild
project files (*.csproj, Directory.Packages.props) against OSV advisories. A DIRECTORY stands for the manifests in its tree (without
node_modules, virtual environments, site-packages, vendor, target, build,
dist, bin, obj, testdata, deps and _build next to a mix.exs, and hidden
directories). Use -- before a manifest whose name
starts with "-".
Without arguments, uses the manifests in the current directory. A
PACKAGE-URL (pkg:pypi/django@5.0, pkg:npm/express, pkg:cargo/tokio@1.40.0,
pkg:composer/laravel/framework, pkg:gem/rails, pkg:nuget/Serilog,
pkg:golang/github.com/gin-gonic/gin, pkg:hex/phoenix) audits the dependencies that
release declares (its newest one without @VERSION).
Exit status: 0 if no range admits a known-vulnerable version, 1 if one does
(or a dependency is a known-malicious package),
2 on errors. --fix writes the suggested ranges into the manifests: only
verified rewrites, and only edits after which the re-read manifest differs in
that one declaration and nothing else. --sarif prints SARIF 2.1.0 (for code
scanning) instead of the report. --skip-dev leaves out development sections
(devDependencies, dev groups, require-dev, dev-packages, ...). --ignore ID
(repeatable, or comma-separated) leaves out an advisory, given by its id or
an alias such as its CVE id. --python SPEC (such as ">=3.9") gives the
Python versions a project supports where its manifest does not say
(requirements files, Pipfile); pyproject.toml's requires-python is read.
--cache DIR keeps registry and OSV answers in DIR for --cache-ttl minutes
(default 60).`

function summarize (versions: string[]): string {
  if (versions.length <= 6) return versions.join(', ')
  return `${versions.slice(0, 3).join(', ')}, ... ${versions.slice(-2).join(', ')}`
}

/** " (Requires-Python X; drops Python 3.8, 3.9, which the project supports)" or "" (per the ecosystem's platform). */
function python (requires: string | null, dropped: string[], ecosystem: keyof typeof ecosystems): string {
  const platform = ecosystems[ecosystem].platform
  if (requires === null || platform === undefined) return ''
  return ` (${platform.label} ${requires}${dropped.length > 0 ? `; drops ${platform.name} ${dropped.join(', ')}, which the project supports` : ''})`
}

function printText (report: Report, out: (line: string) => void): void {
  const console = { log: out }
  for (const f of report.findings) {
    const { declared: d, audit: a } = f
    const malicious = (): void => {
      if (a.malicious.length > 0) console.log(`  OSV lists this package as malicious: ${a.malicious.join(', ')}`)
    }
    const withdrawn = (): void => {
      if (a.removedVulnerable.length === 0) return
      const n = a.removedVulnerable.length
      if (a.removedExcluded) {
        // Malicious-release ids stay visible; the others are in --json.
        const mal = [...new Set(a.removedVulnerable.flatMap((v) => v.advisories))].filter((id) => /^MAL-/.test(id)).sort()
        console.log(`  the suggested range also excludes ${n} known-vulnerable ${n === 1 ? 'version' : 'versions'} the registry has since removed or yanked (${summarize(a.removedVulnerable.map((v) => v.version))}${mal.length > 0 ? `; ${mal.join(', ')}` : ''}), which a lockfile from that time may hold`)
        return
      }
      const all = [...new Set(a.removedVulnerable.flatMap((v) => v.advisories))].sort()
      const ids = all.length > 8 ? [...all.slice(0, 8), '... (--json lists all)'] : all
      console.log(`  ${a.status === 'ok' || a.status === 'no-versions' ? 'it' : 'it also'} admitted ${a.removedVulnerable.length} known-vulnerable ${a.removedVulnerable.length === 1 ? 'version' : 'versions'} the registry has since removed or yanked (${summarize(a.removedVulnerable.map((v) => v.version))}; ${ids.join(', ')}): a lockfile from that time may hold one`)
    }
    if (a.status === 'ok') {
      if (a.malicious.length > 0 || a.removedVulnerable.length > 0) {
        console.log(`${d.file}${d.line > 0 ? `:${d.line}` : ''} [${d.section}] ${d.text}`)
        if (d.note !== undefined) console.log(`  note: ${d.note}`)
        malicious()
        withdrawn()
      }
      continue
    }
    console.log(`${d.file}${d.line > 0 ? `:${d.line}` : ''} [${d.section}] ${d.text}`)
    if (d.note !== undefined) console.log(`  note: ${d.note}`)
    malicious()
    if (d.ecosystem === 'Go' && a.published === 0) console.log('  note: the module proxy lists no tagged versions of this module (pseudo-versions only)')
    if (a.status === 'no-versions') {
      console.log(a.published === 0
        ? '  the registry has no versions of this package (a virtual, private or removed package?)'
        : '  admits no published version')
      withdrawn()
      continue
    }
    const ids = a.distinct
    console.log(`  admits ${a.admitted.length} published versions; ${a.vulnerable.length} known-vulnerable: ${summarize(a.vulnerable.map((v) => v.version))}`)
    console.log(`  ${ids.length} ${ids.length === 1 ? 'vulnerability' : 'vulnerabilities'}: ${ids.length <= 8 ? ids.join(', ') : `${ids.slice(0, 8).join(', ')}, ... (--json lists all)`}`)
    const lowest = a.admitted[0]
    if (d.ecosystem === 'NuGet' && lowest !== undefined && a.vulnerable[0]?.version === lowest && !/[*]/.test(d.range)) {
      console.log(`  NuGet installs the lowest admitted version, ${lowest}, which is known-vulnerable`)
    }
    if (a.status === 'raise-floor') {
      console.log(`  smallest safe lower bound: ${a.safeFloor as string}${python(a.platformRequirement, a.platformsDropped, d.ecosystem)}`)
      console.log(f.suggestion !== null ? `  suggested: ${f.suggestion}` : '  (no rewrite of the range was verified; raise the lower bound by hand)')
      if (f.perAlternativeSuggestion !== null) console.log(`  or, raising each alternative on its own: ${f.perAlternativeSuggestion}`)
      a.seriesFloors.forEach((sf, i) => {
        const rest = sf.stillVulnerable
        const platform = ecosystems[d.ecosystem].platform
        const py = sf.platformRequirement !== null && platform !== undefined ? `, ${platform.label} ${sf.platformRequirement}${sf.platformsDropped.length > 0 ? `, which drops ${platform.name} ${sf.platformsDropped.join(', ')}` : ''}` : ''
        console.log(`  or, for the ${sf.series} series: ${f.seriesSuggestions[i] ?? `lower bound ${sf.floor} (no rewrite verified)`} (${py.slice(2)}${py === '' ? '' : '; '}still admits ${rest.length} known-vulnerable newer ${rest.length === 1 ? 'version' : 'versions'}: ${summarize(rest)}${sf.stillWithdrawn.length > 0 ? `, and ${sf.stillWithdrawn.length} since withdrawn: ${summarize(sf.stillWithdrawn)}` : ''})`)
      })
      const platform = ecosystems[d.ecosystem].platform
      if (platform !== undefined && a.platformsDropped.length > 0) {
        // A higher bound admits fewer releases, so it cannot support more platform versions.
        console.log(`  no safe lower bound keeps every ${platform.name} version the project supports`)
      }
    } else {
      console.log(`  the newest admitted version is vulnerable; ${a.nextSafeOutside !== null ? `the next safe version, ${a.nextSafeOutside}${python(a.platformRequirement, a.platformsDropped, d.ecosystem)}, is outside the range` : 'no safe newer version is published'}`)
    }
    if (a.unevaluated.length > 0) console.log(`  could not evaluate: ${a.unevaluated.join(', ')}`)
    withdrawn()
  }
  for (const e of report.errors) console.log(`${e.declared.file}:${e.declared.line} ${e.declared.text}\n  error: ${e.error}`)
  const bad = report.findings.filter((f) => f.audit.vulnerable.length > 0).length
  const unreadable = report.unreadable ?? []
  for (const u of unreadable) console.log(`${u.file}\n  error: ${u.error}`)
  const malicious = new Set(report.findings.filter((f) => f.audit.malicious.length > 0).map((f) => `${f.declared.ecosystem}/${f.declared.name}`)).size
  const withdrawnCount = report.findings.filter((f) => f.audit.removedVulnerable.length > 0 && !f.audit.removedExcluded).length
  console.log(`\n${report.findings.length} ranges audited, ${bad} admit known-vulnerable versions,${malicious > 0 ? ` ${malicious} known-malicious ${malicious === 1 ? 'package' : 'packages'},` : ''}${withdrawnCount > 0 ? ` ${withdrawnCount} admitted since-withdrawn vulnerable versions,` : ''} ${report.skipped.length} declarations skipped, ${report.errors.length + unreadable.length} errors.`)
}

const MANIFEST = /^(package\.json|pyproject\.toml|go\.mod|mix\.exs|Cargo\.toml|composer\.json|Gemfile|gems\.rb|Directory\.Packages\.props|Pipfile|requirements[\w.-]*\.(txt|in)|.+\.(csproj|fsproj|vbproj|gemspec))$/i
// Directories of installed or built dependencies, virtual environments and version control.
// (Listed in the usage text; keep both in step.)
const SKIP = new Set(['testdata', 'node_modules', 'bower_components', '.git', '.hg', '.svn', '.venv', 'venv', '.tox', '.nox', '__pycache__',
  'site-packages', 'vendor', 'target', 'dist', 'build', 'bin', 'obj', '.next', '.cache', '.gradle', '.idea', '.vscode'])

/** The manifests in a directory tree (not following symbolic links), as paths that start with `dir`. */
export function findManifests (root: string, dir: string, limit = 10_000): string[] {
  const out: string[] = []
  const walk = (rel: string): void => {
    let entries: string[]
    try { entries = readdirSync(join(root, rel)).sort() } catch { return }
    // Mix keeps fetched dependencies and builds in deps/ and _build/ next to mix.exs.
    const mix = entries.includes('mix.exs')
    for (const name of entries) {
      if (out.length >= limit) return
      const path = rel === '' ? name : `${rel}/${name}`
      let stat
      try { stat = lstatSync(join(root, path)) } catch { continue }
      if (stat.isSymbolicLink()) continue
      if (stat.isDirectory()) {
        if (!SKIP.has(name) && !name.startsWith('.') && !(mix && (name === 'deps' || name === '_build'))) walk(path)
      } else if (stat.isFile() && MANIFEST.test(name)) out.push(path)
    }
  }
  walk('')
  return out.map((p) => (dir === '.' ? p : `${dir.replace(/[\\/]+$/, '')}/${p}`))
}

export interface CliOptions {
  sources?: Sources
  /** Reads the declarations of a published release (for package URL arguments); for tests. */
  readPublished?: (ref: PackageRef) => Promise<ManifestEntries>
  /** The directory manifests are found in and relative paths are resolved against. */
  cwd?: string
  out?: (line: string) => void
  err?: (line: string) => void
}

/** Runs the command line; returns the exit status. */
export async function runCli (argv: string[], options: CliOptions = {}): Promise<number> {
  const cwd = options.cwd ?? process.cwd()
  const console = { log: options.out ?? ((line: string) => process.stdout.write(line + '\n')), error: options.err ?? ((line: string) => process.stderr.write(line + '\n')) }
  const at = (file: string): string => resolve(cwd, file)
  let json = false
  let skipDev = false
  let cacheDir: string | undefined
  let cacheTtl = 60
  let cacheTtlGiven = false
  let python: string | undefined
  const ignore: string[] = []
  let sarif = false
  let fix = false
  const files: string[] = []
  let optionsEnded = false
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] as string
    if (optionsEnded) files.push(arg)
    else if (arg === '--') optionsEnded = true
    else if (arg === '--json') json = true
    else if (arg === '--sarif') sarif = true
    else if (arg === '--skip-dev') skipDev = true
    else if (arg === '--cache' || arg.startsWith('--cache=')) {
      const value = arg === '--cache' ? argv[++i] : arg.slice('--cache='.length)
      if (value === undefined || value === '' || value.startsWith('-')) { console.error(`--cache needs a directory\n${USAGE}`); return 2 }
      cacheDir = value
    } else if (arg === '--cache-ttl' || arg.startsWith('--cache-ttl=')) {
      const text = arg === '--cache-ttl' ? argv[++i] : arg.slice('--cache-ttl='.length)
      if (text === undefined || !/^[0-9]+(\.[0-9]+)?$/.test(text)) { console.error(`--cache-ttl needs a number of minutes\n${USAGE}`); return 2 }
      cacheTtl = Number(text)
      cacheTtlGiven = true
    }
    else if (arg === '--python' || arg.startsWith('--python=')) {
      const value = arg === '--python' ? argv[++i] : arg.slice('--python='.length)
      if (value === undefined || value.trim() === '' || !ecosystems.PyPI.isValidRange(value)) { console.error(`--python needs a version specifier such as ">=3.9"\n${USAGE}`); return 2 }
      python = value.trim()
    }
    else if (arg === '--ignore' || arg.startsWith('--ignore=')) {
      const value = arg === '--ignore' ? argv[++i] : arg.slice('--ignore='.length)
      if (value === undefined || value.trim() === '' || value.startsWith('-')) { console.error(`--ignore needs an advisory id\n${USAGE}`); return 2 }
      ignore.push(...value.split(',').map((id) => id.trim()).filter((id) => id !== ''))
    }
    else if (arg === '--fix') fix = true
    else if (arg === '-h' || arg === '--help') { console.log(USAGE); return 0 } else if (arg.startsWith('-')) { console.error(`unknown option ${arg}\n${USAGE}`); return 2 } else files.push(arg)
  }
  if (cacheTtlGiven && cacheDir === undefined) { console.error(`--cache-ttl needs --cache DIR\n${USAGE}`); return 2 }
  const named = files.length > 0
  // A directory argument stands for the manifests in its tree.
  for (let i = 0; i < files.length; i++) {
    const f = files[i] as string
    if (/^pkg:/i.test(f)) continue
    let isDir = false
    try { isDir = statSync(at(f)).isDirectory() } catch {}
    if (isDir) {
      const found = findManifests(at(f), f)
      if (found.length >= 10_000) console.error(`${f}: stopped after 10,000 manifests`)
      files.splice(i, 1, ...found)
      i += found.length - 1
      if (found.length === 0) console.error(`${f}: no manifest found`)
    }
  }
  if (files.length === 0 && named) return 2
  if (files.length === 0) {
    for (const f of ['package.json', 'pyproject.toml', 'requirements.txt', 'Pipfile', 'go.mod', 'mix.exs', 'Cargo.toml', 'composer.json', 'Gemfile', 'Directory.Packages.props']) if (existsSync(at(f))) files.push(f)
    for (const f of readdirSync(cwd)) if (/\.(cs|fs|vb)proj$|\.gemspec$/i.test(f)) files.push(f)
    if (files.length === 0) { console.error(`no manifest found in the current directory\n${USAGE}`); return 2 }
  }
  const declared: Declared[] = []
  const skipped: Skipped[] = []
  const contents = new Map<string, string>()
  // The same file given twice (or a directory and a file in it) is read once.
  const seen = new Set<string>()
  let unreadable = 0
  const unreadableFiles: Array<{ file: string, error: string }> = []
  for (const file of files) {
    // A package URL: the declarations of a published release.
    if (/^pkg:/i.test(file)) {
      if (seen.has(file.toLowerCase())) continue
      seen.add(file.toLowerCase())
      if (fix) console.error(`${file}: --fix does not apply to package URLs`)
      const ref = parsePackageUrl(file)
      if (ref === null) {
        console.error(`${file}: not a package URL of a supported type (pypi, npm, cargo, composer, gem, nuget, golang, hex) with a valid name`)
        unreadable++
        unreadableFiles.push({ file, error: 'not a package URL of a supported type with a valid name' })
        continue
      }
      try {
        const entries = await (options.readPublished ?? readPublished)(ref)
        declared.push(...entries.declared)
        skipped.push(...entries.skipped)
      } catch (error) {
        console.error(`${file}: ${(error as Error).message}`)
        unreadable++
        unreadableFiles.push({ file, error: (error as Error).message.split('\n')[0] as string })
      }
      continue
    }
    if (seen.has(at(file))) continue
    seen.add(at(file))
    try {
      const content = readFileSync(at(file), 'utf8')
      contents.set(file, content)
      const entries = readManifest(content.replace(/^\uFEFF/, ''), file)
      declared.push(...entries.declared)
      skipped.push(...entries.skipped)
    } catch (error) {
      // An unreadable manifest is reported, and the others are still audited (exit status 2).
      console.error(`${file}: ${(error as Error).message}`)
      unreadable++
      unreadableFiles.push({ file, error: (error as Error).message.split('\n')[0] as string })
    }
  }
  // Go: private modules (GONOPROXY, or GOPRIVATE) are neither looked up on the public proxy nor sent to OSV.
  const privatePatterns = (process.env.GONOPROXY ?? process.env.GOPRIVATE ?? '').split(',').map((p) => p.trim()).filter((p) => p !== '')
  if (privatePatterns.length > 0) {
    const glob = (pattern: string, element: string): boolean => new RegExp(`^${pattern.split('').map((c) => (c === '*' ? '[^/]*' : c === '?' ? '[^/]' : c.replace(/[.+^${}()|[\]\\]/g, '\\$&'))).join('')}$`).test(element)
    const isPrivate = (path: string): boolean => privatePatterns.some((p) => {
      const pe = p.split('/')
      const me = path.split('/')
      return me.length >= pe.length && pe.every((e, i) => glob(e, me[i] as string))
    })
    for (let i = declared.length - 1; i >= 0; i--) {
      const d = declared[i] as Declared
      if (d.ecosystem === 'Go' && isPrivate(d.name)) {
        skipped.push({ file: d.file, section: d.section, line: d.line, text: d.text, reason: 'a private module (GONOPROXY/GOPRIVATE)' })
        declared.splice(i, 1)
      }
    }
  }
  let sources = options.sources ?? onlineSources()
  if (cacheDir !== undefined) {
    sources = cachedSources(sources, resolve(cwd, cacheDir), cacheTtl * 60_000, Date.now, {
      onUnusable: (error) => console.error(`warning: the cache directory ${cacheDir as string} cannot be used (${error instanceof Error ? error.message : String(error)}); going on without it`)
    })
  }
  // Development sections: what only the project's own developers install.
  const DEV_WORDS = 'dev|develop|development|devDependencies|require-dev|dev-packages|dev-dependencies|dev_dependencies|add_development_dependency|test|tests|testing|doc|docs|documentation|lint|linting|typing|types|style|check|ci'
  const isDev = (section: string): boolean => new RegExp(`(^|[.\\s_:,()-])(${DEV_WORDS})([.\\s_:,()-]|$)`, 'i').test(section)
  // --python: the project's Python versions, for declarations whose manifest does not say (requirements files, Pipfile).
  if (python !== undefined) {
    for (const d of declared) if (d.ecosystem === 'PyPI' && d.context?.projectPlatform === undefined && !(d.marker != null && /python_(full_)?version/.test(d.marker))) d.context = { ...(d.context ?? {}), projectPlatform: python }
  }
  const audited = skipDev ? declared.filter((d) => !isDev(d.section)) : declared
  const report = await auditDeclared(audited, skipDev ? skipped.filter((d) => !isDev(d.section)) : skipped, sources, { ignore })
  report.unreadable = unreadableFiles
  if (sarif) console.log(JSON.stringify(toSarif(report), null, 2))
  else if (json) console.log(JSON.stringify(report, null, 2))
  else printText(report, console.log)
  if (fix) {
    for (const [file, content] of contents) {
      const result = applyFixes(content, file, report.findings)
      if (result.applied.length > 0) writeFileSync(at(file), result.content)
      const log = json || sarif ? console.error : console.log
      for (const f of result.applied) log(`fixed ${file}:${f.declared.line}: ${f.suggestion as string}`)
      if (result.applied.length > 0 && /(^|[\\/])go\.mod$/.test(file)) log(`${file}: run "go mod tidy" to update go.sum (it may also raise the go directive)`)
      for (const n of result.notApplied) log(`not fixed ${file}:${n.finding.declared.line}: ${n.reason}`)
    }
  }
  if (report.errors.length > 0 || unreadable > 0) return 2
  // Exit 1 also for a known-malicious package and for a declaration that admits nothing but withdrawn vulnerable
  // versions (a pin on one).
  return report.findings.some((f) => f.audit.vulnerable.length > 0 || f.audit.malicious.length > 0 ||
    (f.audit.admitted.length === 0 && f.audit.removedVulnerable.length > 0)) ? 1 : 0
}

