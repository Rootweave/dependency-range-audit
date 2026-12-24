// The declared dependencies of a published package version, read from its registry's metadata: an argument like
// pkg:pypi/django@5.0 (a package URL) audits what that release declares.
import { readComposerJson, readPackageJson, readRequirementList, type Declared, type ManifestEntries } from './manifests.js'
import { cratesIndexPath, SourceError } from './sources.js'

export interface PackageRef { type: 'pypi' | 'npm' | 'cargo' | 'composer' | 'gem', name: string, version: string | null }

const TYPES = new Set(['pypi', 'npm', 'cargo', 'composer', 'gem'])

/** A package URL (pkg:TYPE/NAMESPACE/NAME@VERSION) of a supported type; qualifiers and subpaths are not allowed. */
export function parsePackageUrl (text: string): PackageRef | null {
  const m = /^pkg:([a-zA-Z][a-zA-Z0-9.+-]*)\/([^?#@]+)(?:@([^?#]+))?$/.exec(text)
  if (m === null) return null
  const type = (m[1] as string).toLowerCase()
  if (!TYPES.has(type)) return null
  const path = (m[2] as string).split('/').map((p) => decodeURIComponent(p))
  if (path.some((p) => p === '')) return null
  const name = type === 'npm' || type === 'composer' ? path.join('/') : path.length === 1 ? path[0] as string : null
  if (name === null) return null
  return { type: type as PackageRef['type'], name, version: m[3] === undefined ? null : decodeURIComponent(m[3]) }
}

const USER_AGENT = 'dependency-range-audit (https://github.com/Rootweave/dependency-range-audit)'

async function get (url: string, fetchFn: typeof fetch, text = false): Promise<unknown> {
  const response = await fetchFn(url, { headers: { 'User-Agent': USER_AGENT, Accept: 'application/json' }, signal: AbortSignal.timeout(60_000) })
  if (response.status === 404) throw new SourceError(`${url}: not found`)
  if (!response.ok) throw new SourceError(`${url}: HTTP ${response.status}`)
  return text ? await response.text() : await response.json()
}

const isObject = (x: unknown): x is Record<string, unknown> => typeof x === 'object' && x !== null && !Array.isArray(x)

/** The declarations of the release (its newest version if none is given), labelled with its package URL. */
export async function readPublished (ref: PackageRef, fetchFn: typeof fetch = fetch): Promise<ManifestEntries> {
  const label = (version: string): string => `pkg:${ref.type}/${ref.name}@${version}`
  if (ref.type === 'pypi') {
    const data = await get(`https://pypi.org/pypi/${encodeURIComponent(ref.name)}${ref.version === null ? '' : '/' + encodeURIComponent(ref.version)}/json`, fetchFn)
    const info = isObject(data) && isObject(data.info) ? data.info : {}
    const version = typeof info.version === 'string' ? info.version : ref.version ?? '?'
    const requires = Array.isArray(info.requires_dist) ? info.requires_dist.filter((r): r is string => typeof r === 'string') : []
    const out = readRequirementList(requires, label(version), 'Requires-Dist')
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
    const name = ref.name.startsWith('@') ? '@' + encodeURIComponent(ref.name.slice(1)) : encodeURIComponent(ref.name)
    const data = await get(`https://registry.npmjs.org/${name}/${encodeURIComponent(ref.version ?? 'latest')}`, fetchFn)
    if (!isObject(data)) throw new SourceError('unexpected npm registry response')
    const pick = (k: string): Record<string, unknown> => (isObject(data[k]) ? data[k] as Record<string, unknown> : {})
    return readPackageJson(JSON.stringify({ dependencies: pick('dependencies'), optionalDependencies: pick('optionalDependencies'), peerDependencies: pick('peerDependencies'), engines: pick('engines') }), label(typeof data.version === 'string' ? data.version : '?'))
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
    const strip = (v: unknown): string => (typeof v === 'string' ? v.replace(/^v/, '') : '')
    const release = ref.version === null
      ? versions.find((v) => typeof v.version === 'string' && !/(dev|alpha|beta|rc)/i.test(v.version))
      : versions.find((v) => strip(v.version) === ref.version!.replace(/^v/, ''))
    if (release === undefined) throw new SourceError(`${ref.name}: no such release`)
    return readComposerJson(JSON.stringify({ require: isObject(release.require) ? release.require : {} }), label(String(release.version)))
  }
  if (ref.type === 'cargo') {
    const text = await get(`https://index.crates.io/${cratesIndexPath(ref.name).split('/').map(encodeURIComponent).join('/')}`, fetchFn, true) as string
    const lines = text.trim().split('\n').map((l) => JSON.parse(l) as Record<string, unknown>)
    const release = ref.version === null
      ? [...lines].reverse().find((e) => e.yanked !== true && typeof e.vers === 'string' && !e.vers.includes('-'))
      : lines.find((e) => e.vers === ref.version)
    if (release === undefined) throw new SourceError(`${ref.name}: no such release`)
    const out: ManifestEntries = { declared: [], skipped: [] }
    for (const dep of Array.isArray(release.deps) ? release.deps as Array<Record<string, unknown>> : []) {
      if (typeof dep.name !== 'string' || typeof dep.req !== 'string') continue
      const crate = typeof dep.package === 'string' ? dep.package : dep.name
      const section = dep.kind === 'dev' ? 'dev-dependencies' : dep.kind === 'build' ? 'build-dependencies' : 'dependencies'
      if (typeof dep.registry === 'string') { out.skipped.push({ file: label(String(release.vers)), section, line: 0, text: `${dep.name} = ${JSON.stringify(dep.req)}`, reason: 'not from crates.io' }); continue }
      const d: Declared = { ecosystem: 'crates.io', name: crate, range: dep.req, file: label(String(release.vers)), section, line: 0, text: `${dep.name} = ${JSON.stringify(dep.req)}`, withRange: (r) => `${String(dep.name)} = ${JSON.stringify(r)}` }
      if (typeof release.rust_version === 'string') d.context = { projectPlatform: release.rust_version }
      out.declared.push(d)
    }
    return out
  }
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
      out.declared.push({ ecosystem: 'RubyGems', name: dep.name, range, file: label(version), section: kind === 'runtime' ? 'add_dependency' : 'add_development_dependency', line: 0, text: `${dep.name} ${dep.requirements}`, withRange: (r) => `${String(dep.name)} ${r}` })
    }
  }
  return out
}
