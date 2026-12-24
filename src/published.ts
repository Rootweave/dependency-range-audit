// The declared dependencies of a published package version, read from its registry's metadata: an argument like
// pkg:pypi/django@5.0 (a package URL) audits what that release declares.
import { readComposerJson, readGoMod, readPackageJson, readRequirementList, type Declared, type ManifestEntries } from './manifests.js'
import { cratesIndexPath, goEscape, SourceError } from './sources.js'
import { compareNuGet, formatNuGet, isNuGetPrerelease, parseNuGetVersion } from './nuget/version.js'
import { compareVersions as compareCargo, isValidVersion as isValidCargo } from './cargo/semver.js'
import { parseStability } from './composer/constraint.js'
import { normalizeComposer } from './composer/version.js'

export interface PackageRef { type: 'pypi' | 'npm' | 'cargo' | 'composer' | 'gem' | 'nuget' | 'golang' | 'hex', name: string, version: string | null }

const TYPES = new Set(['pypi', 'npm', 'cargo', 'composer', 'gem', 'nuget', 'golang', 'hex'])

// Names as the registries accept them (also what keeps "..", "." and "/" out of the registry URLs).
const NAMES: Record<PackageRef['type'], RegExp> = {
  pypi: /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/,
  npm: /^(?:@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/i,
  cargo: /^[A-Za-z][A-Za-z0-9_-]*$/,
  composer: /^[a-z0-9]([_.-]?[a-z0-9]+)*\/[a-z0-9](([_.]|-{1,2})?[a-z0-9]+)*$/i,
  gem: /^[A-Za-z0-9][A-Za-z0-9._-]*$/,
  nuget: /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/,
  golang: /^[A-Za-z0-9._~+-]+(\/[A-Za-z0-9._~+-]+)+$/,
  hex: /^[a-z][a-z0-9_]*$/i
}

const decode = (s: string): string | null => {
  try { return decodeURIComponent(s) } catch { return null }
}

/**
 * A package URL (pkg:TYPE/NAMESPACE/NAME@VERSION) of a supported type, as the purl specification parses it: the
 * version after the last "@"; qualifiers and subpaths are not supported. null if it is not one, or names no package
 * the registry could have.
 */
export function parsePackageUrl (text: string): PackageRef | null {
  const scheme = /^pkg:\/*/i.exec(text)
  if (scheme === null || /[?#]/.test(text)) return null
  let rest = text.slice(scheme[0].length).replace(/\/+$/, '')
  const slash = rest.indexOf('/')
  if (slash <= 0) return null
  const type = rest.slice(0, slash).toLowerCase()
  if (!TYPES.has(type)) return null
  rest = rest.slice(slash + 1)
  let version: string | null = null
  const at = rest.lastIndexOf('@')
  if (at > 0) {
    version = decode(rest.slice(at + 1))
    rest = rest.slice(0, at)
    if (version === null || version === '' || version === '.' || version === '..' || /[/\\]/.test(version)) return null
  }
  const path = rest.split('/').map(decode)
  if (path.some((p) => p === null || p === '' || p === '.' || p === '..' || /[/\\]/.test(p as string))) return null
  const parts = path as string[]
  const name = type === 'npm' || type === 'composer' || type === 'golang' ? parts.join('/') : parts.length === 1 ? parts[0] as string : null
  if (name === null || !NAMES[type as PackageRef['type']].test(name)) return null
  if (type === 'composer' && parts.length !== 2) return null
  if (type === 'npm' && parts.length === 2 && !(parts[0] as string).startsWith('@')) return null
  // Hex names are case-insensitive (lowercase on hex.pm).
  return { type: type as PackageRef['type'], name: type === 'hex' ? name.toLowerCase() : name, version }
}

const USER_AGENT = 'dependency-range-audit (https://github.com/Rootweave/dependency-range-audit)'

async function get (url: string, fetchFn: typeof fetch, text = false): Promise<unknown> {
  // A few attempts for rate limits and server errors.
  for (let attempt = 0; ; attempt++) {
    const response = await fetchFn(url, { headers: { 'User-Agent': USER_AGENT, Accept: 'application/json' }, signal: AbortSignal.timeout(60_000) })
    if (response.status === 404 || response.status === 410) throw new SourceError(`${url}: not found`)
    if ((response.status === 429 || response.status >= 500) && attempt < 3) {
      await new Promise((resolve) => setTimeout(resolve, 1000 * 2 ** attempt))
      continue
    }
    if (!response.ok) throw new SourceError(`${url}: HTTP ${response.status}`)
    return text ? await response.text() : await response.json()
  }
}

const isObject = (x: unknown): x is Record<string, unknown> => typeof x === 'object' && x !== null && !Array.isArray(x)

/** The declarations of the release (its newest version if none is given), labelled with its package URL. */
export async function readPublished (ref: PackageRef, fetchFn: typeof fetch = fetch): Promise<ManifestEntries> {
  const label = (version: string): string => `pkg:${ref.type}/${ref.type === 'composer' ? ref.name.toLowerCase() : ref.name}@${version}`
  if (ref.type === 'pypi') {
    const data = await get(`https://pypi.org/pypi/${encodeURIComponent(ref.name)}${ref.version === null ? '' : '/' + encodeURIComponent(ref.version)}/json`, fetchFn)
    const info = isObject(data) && isObject(data.info) ? data.info : {}
    const version = typeof info.version === 'string' ? info.version : ref.version ?? '?'
    const requires = Array.isArray(info.requires_dist) ? info.requires_dist.filter((r): r is string => typeof r === 'string') : []
    const out = readRequirementList(requires, label(version), 'Requires-Dist')
    if (!Array.isArray(info.requires_dist)) {
      out.skipped.push({ file: label(version), section: 'Requires-Dist', line: 0, text: '(no Requires-Dist)', reason: 'PyPI has no dependency metadata for this release: it declares none, or its metadata is not in the JSON API (older uploads)' })
    }
    // Dependencies of an extra are labelled with it (so that --skip-dev recognizes "dev", "test", ...).
    for (const d of out.declared) {
      const extra = d.marker == null ? null : /extra\s*==\s*["']([^"']+)["']/.exec(d.marker)
      if (extra !== null) d.section = `Requires-Dist (extra ${extra[1] as string})`
    }
    if (typeof info.requires_python === 'string' && info.requires_python !== '') {
      for (const d of out.declared) d.context = { ...(d.context ?? {}), projectPlatform: info.requires_python }
    }
    return out
  }
  if (ref.type === 'npm') {
    // The name is a valid npm name (parsePackageUrl checks it); a scope's slash stays literal, as the registry wants.
    const name = ref.name.split('/').map(encodeURIComponent).join('/')
    const data = await get(`https://registry.npmjs.org/${name}/${encodeURIComponent(ref.version ?? 'latest')}`, fetchFn)
    if (!isObject(data)) throw new SourceError('unexpected npm registry response')
    const pick = (k: string): Record<string, unknown> => (isObject(data[k]) ? data[k] as Record<string, unknown> : {})
    // Published documents list optional dependencies under dependencies too.
    const optional = pick('optionalDependencies')
    const dependencies = Object.fromEntries(Object.entries(pick('dependencies')).filter(([k]) => !(k in optional)))
    const out = readPackageJson(JSON.stringify({ dependencies, optionalDependencies: optional, peerDependencies: pick('peerDependencies'), engines: pick('engines') }), label(typeof data.version === 'string' ? data.version : '?'))
    const peerMeta = pick('peerDependenciesMeta')
    for (const d of out.declared) {
      d.line = 0
      const meta = peerMeta[d.text.slice(1, d.text.indexOf('":'))]
      if (d.section === 'peerDependencies' && isObject(meta) && meta.optional === true) d.section = 'peerDependencies (optional)'
    }
    for (const sk of out.skipped) sk.line = 0
    return out
  }
  if (ref.type === 'composer') {
    const data = await get(`https://repo.packagist.org/p2/${ref.name.toLowerCase().split('/').map(encodeURIComponent).join('/')}.json`, fetchFn)
    const entries = isObject(data) && isObject(data.packages) ? data.packages[ref.name.toLowerCase()] : undefined
    if (!Array.isArray(entries)) throw new SourceError(`${ref.name}: not on Packagist`)
    let current: Record<string, unknown> = {}
    const versions: Array<Record<string, unknown>> = []
    for (const e of entries) {
      if (!isObject(e)) continue
      current = { ...current }
      for (const [k, v] of Object.entries(e)) { if (v === '__unset') delete current[k]; else current[k] = v }
      versions.push(current)
    }
    const norm = (v: unknown): string | null => {
      if (typeof v !== 'string') return null
      try { return normalizeComposer(v) } catch { return null }
    }
    const wanted = ref.version === null ? null : norm(ref.version)
    // p2 lists releases newest first.
    const release = ref.version === null
      ? versions.find((v) => typeof v.version === 'string' && norm(v.version) !== null && parseStability(v.version) === 'stable')
      : versions.find((v) => wanted !== null && norm(v.version) === wanted)
    if (release === undefined) throw new SourceError(`${ref.name}: no such release`)
    const out = readComposerJson(JSON.stringify({ require: isObject(release.require) ? release.require : {} }), label(String(release.version)))
    for (const d of out.declared) d.line = 0
    for (const sk of out.skipped) sk.line = 0
    return out
  }
  if (ref.type === 'cargo') {
    const text = await get(`https://index.crates.io/${cratesIndexPath(ref.name).split('/').map(encodeURIComponent).join('/')}`, fetchFn, true) as string
    const lines = text.trim().split('\n').map((l) => JSON.parse(l) as Record<string, unknown>)
    // The newest release is the highest version (the index lists them in publication order).
    const candidates = lines.filter((e) => e.yanked !== true && typeof e.vers === 'string' && isValidCargo(e.vers) && !e.vers.includes('-'))
    const release = ref.version === null
      ? candidates.sort((a, b) => compareCargo(a.vers as string, b.vers as string)).at(-1)
      : lines.find((e) => e.vers === ref.version)
    if (release === undefined) throw new SourceError(`${ref.name}: no such release`)
    const out: ManifestEntries = { declared: [], skipped: [] }
    for (const dep of Array.isArray(release.deps) ? release.deps as Array<Record<string, unknown>> : []) {
      if (typeof dep.name !== 'string' || typeof dep.req !== 'string') continue
      const crate = typeof dep.package === 'string' ? dep.package : dep.name
      const kind = dep.kind === 'dev' ? 'dev-dependencies' : dep.kind === 'build' ? 'build-dependencies' : 'dependencies'
      const section = typeof dep.target === 'string' ? `target.${dep.target}.${kind}` : kind
      const shown = `${dep.name} = ${JSON.stringify(dep.req)}${crate !== dep.name ? ` (package ${crate})` : ''}${dep.optional === true ? ' (optional)' : ''}`
      if (dep.kind === 'dev') { out.skipped.push({ file: label(String(release.vers)), section, line: 0, text: shown, reason: 'a development dependency (not installed by the users of the crate)' }); continue }
      if (typeof dep.registry === 'string') { out.skipped.push({ file: label(String(release.vers)), section, line: 0, text: `${dep.name} = ${JSON.stringify(dep.req)}`, reason: 'not from crates.io' }); continue }
      const d: Declared = { ecosystem: 'crates.io', name: crate, range: dep.req, file: label(String(release.vers)), section, line: 0, text: shown, withRange: (r) => `${String(dep.name)} = ${JSON.stringify(r)}` }
      if (typeof release.rust_version === 'string') d.context = { projectPlatform: release.rust_version }
      out.declared.push(d)
    }
    return out
  }
  if (ref.type === 'nuget') return readNuget(ref, fetchFn, label)
  if (ref.type === 'golang') return readGolang(ref, fetchFn, label)
  if (ref.type === 'hex') return readHex(ref, fetchFn, label)
  // gem
  const data = ref.version === null
    ? await get(`https://rubygems.org/api/v1/gems/${encodeURIComponent(ref.name)}.json`, fetchFn)
    : await get(`https://rubygems.org/api/v2/rubygems/${encodeURIComponent(ref.name)}/versions/${encodeURIComponent(ref.version)}.json`, fetchFn)
  if (!isObject(data)) throw new SourceError('unexpected rubygems.org response')
  const version = typeof data.version === 'string' ? data.version : typeof data.number === 'string' ? data.number : ref.version ?? '?'
  const deps = isObject(data.dependencies) ? data.dependencies : {}
  const out: ManifestEntries = { declared: [], skipped: [] }
  for (const [kind, list] of [['runtime', deps.runtime], ['development', deps.development]] as const) {
    for (const dep of Array.isArray(list) ? list as Array<Record<string, unknown>> : []) {
      if (typeof dep.name !== 'string' || typeof dep.requirements !== 'string') continue
      const range = dep.requirements.split(',').map((r) => r.trim()).filter((r) => r !== '>= 0').join(', ')
      if (kind === 'development') { out.skipped.push({ file: label(version), section: 'add_development_dependency', line: 0, text: `${dep.name} ${dep.requirements}`, reason: 'a development dependency (not installed by the users of the gem)' }); continue }
      out.declared.push({ ecosystem: 'RubyGems', name: dep.name, range, file: label(version), section: kind === 'runtime' ? 'add_dependency' : 'add_development_dependency', line: 0, text: `${dep.name} ${dep.requirements}`, withRange: (r) => `${String(dep.name)} ${r}` })
    }
  }
  return out
}

async function readNuget (ref: PackageRef, fetchFn: typeof fetch, label: (v: string) => string): Promise<ManifestEntries> {
  const id = ref.name.toLowerCase()
  let version = ref.version
  if (version === null) {
    const index = await get(`https://api.nuget.org/v3-flatcontainer/${encodeURIComponent(id)}/index.json`, fetchFn)
    // The highest release (the index lists unlisted versions too, and its order is not documented).
    const versions = (isObject(index) && Array.isArray(index.versions) ? index.versions : [])
      .map((v) => (typeof v === 'string' ? parseNuGetVersion(v) : null)).filter((v): v is NonNullable<typeof v> => v !== null && !isNuGetPrerelease(v))
      .sort(compareNuGet)
    version = versions.length > 0 ? formatNuGet(versions[versions.length - 1] as NonNullable<ReturnType<typeof parseNuGetVersion>>) : null
    if (version === null) throw new SourceError(`${ref.name}: no release on NuGet`)
  }
  // NuGet's normalized form (4.0 -> 4.0.0), and the registration data that includes SemVer 2.0.0 releases.
  const parsed = parseNuGetVersion(version)
  if (parsed === null) throw new SourceError(`${ref.name}: ${version} is not a NuGet version`)
  version = formatNuGet(parsed)
  const leaf = await get(`https://api.nuget.org/v3/registration5-gz-semver2/${encodeURIComponent(id)}/${encodeURIComponent(version.toLowerCase())}.json`, fetchFn)
  const catalog = isObject(leaf) ? leaf.catalogEntry : undefined
  // The catalog entry is followed only on NuGet's own host.
  if (typeof catalog !== 'string' || !catalog.startsWith('https://api.nuget.org/')) throw new SourceError(`${ref.name}: unexpected NuGet registration data`)
  const entry = await get(catalog, fetchFn)
  const out: ManifestEntries = { declared: [], skipped: [] }
  const groups = isObject(entry) && Array.isArray(entry.dependencyGroups) ? entry.dependencyGroups as Array<Record<string, unknown>> : []
  // A dependency listed for several target frameworks with the same range is audited once.
  const merged = new Map<string, { id: string, range: string, frameworks: string[] }>()
  for (const g of groups) {
    for (const d of Array.isArray(g.dependencies) ? g.dependencies as Array<Record<string, unknown>> : []) {
      if (typeof d.id !== 'string') continue
      const range = typeof d.range === 'string' && d.range.trim() !== '' ? d.range : '0.0.0'
      const key = `${d.id.toLowerCase()} ${range}`
      const entry = merged.get(key) ?? { id: d.id, range, frameworks: [] }
      if (typeof g.targetFramework === 'string') entry.frameworks.push(g.targetFramework)
      merged.set(key, entry)
    }
  }
  for (const { id: dep, range, frameworks } of merged.values()) {
    const section = frameworks.length > 0 ? `dependencies (${frameworks.join(', ')})` : 'dependencies'
    const shown = range === '0.0.0' ? `${dep} (any version)` : `${dep} ${range}`
    out.declared.push({ ecosystem: 'NuGet', name: dep, range, file: label(version), section, line: 0, text: shown, withRange: (r) => `${dep} ${r}` })
  }
  return out
}

async function readGolang (ref: PackageRef, fetchFn: typeof fetch, label: (v: string) => string): Promise<ManifestEntries> {
  const base = `https://proxy.golang.org/${goEscape(ref.name).split('/').map(encodeURIComponent).join('/')}/@v`
  // The proxy resolves a version, a version without "v" or a commit through .info (@latest without one).
  // A version written without its "v" (1.9.1) gets one; commits are passed on as they are.
  const query = ref.version === null ? null : goEscape(/^\d+\.\d+\.\d+/.test(ref.version) ? `v${ref.version}` : ref.version)
  const info = await get(query === null ? `${base.slice(0, -3)}/@latest` : `${base}/${encodeURIComponent(query)}.info`, fetchFn)
  const version = isObject(info) && typeof info.Version === 'string' ? info.Version : null
  if (version === null) throw new SourceError(`${ref.name}: no such version on the module proxy`)
  const mod = await get(`${base}/${encodeURIComponent(goEscape(version))}.mod`, fetchFn, true) as string
  // In a module used as a dependency, Go ignores its replace and exclude directives.
  const out = readGoMod(mod, label(version), { asDependency: true })
  for (const d of out.declared) d.line = 0
  for (const sk of out.skipped) sk.line = 0
  return out
}

async function readHex (ref: PackageRef, fetchFn: typeof fetch, label: (v: string) => string): Promise<ManifestEntries> {
  let version = ref.version
  if (version === null) {
    const pkg = await get(`https://hex.pm/api/packages/${encodeURIComponent(ref.name)}`, fetchFn)
    version = isObject(pkg) && typeof pkg.latest_stable_version === 'string' ? pkg.latest_stable_version : null
    if (version === null) throw new SourceError(`${ref.name}: no release on hex.pm`)
  }
  const release = await get(`https://hex.pm/api/packages/${encodeURIComponent(ref.name)}/releases/${encodeURIComponent(version)}`, fetchFn)
  const requirements = isObject(release) && isObject(release.requirements) ? release.requirements : {}
  const out: ManifestEntries = { declared: [], skipped: [] }
  for (const [name, r] of Object.entries(requirements)) {
    if (!isObject(r) || typeof r.requirement !== 'string') continue
    const section = r.optional === true ? 'requirements (optional)' : 'requirements'
    out.declared.push({ ecosystem: 'Hex', name, range: r.requirement, file: label(version), section, line: 0, text: `{:${name}, ${JSON.stringify(r.requirement)}}`, withRange: (x) => `{:${name}, ${JSON.stringify(x)}}` })
  }
  return out
}
