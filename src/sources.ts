// Published versions from the registries and advisories from the OSV API, fetched once per package and run.
import type { PublishedVersion } from './ecosystems.js'
import type { OsvRecord } from './osv.js'
import { compareGoVersions, isValidGoVersion } from './golang/semver.js'

export interface Sources {
  versions: (ecosystem: Ecosystem, name: string) => Promise<PublishedVersion[]>
  advisories: (ecosystem: Ecosystem, name: string) => Promise<OsvRecord[]>
}

/**
 * Answers that a transient failure left incomplete (a Go module's version list without its retractions, because the
 * go.mod could not be fetched): correct enough for this run, but not to be cached.
 */
export const incompleteAnswers = new WeakSet<object>()

export type Ecosystem = 'PyPI' | 'npm' | 'crates.io' | 'Packagist' | 'RubyGems' | 'NuGet' | 'Go' | 'Hex'

export class SourceError extends Error {
  override name = 'SourceError'
}

const USER_AGENT = 'dependency-range-audit (https://github.com/Rootweave/dependency-range-audit)'

type Fetch = typeof fetch

async function getJson (fetchFn: Fetch, url: string, init: RequestInit = {}, notFound: unknown = undefined): Promise<unknown> {
  let lastError: unknown
  for (let attempt = 0; attempt < 5; attempt++) {
    try {
      const response = await fetchFn(url, {
        ...init,
        headers: { 'User-Agent': USER_AGENT, Accept: 'application/json', ...(init.headers as Record<string, string> | undefined) },
        signal: AbortSignal.timeout(60_000)
      })
      if (response.status === 404 && notFound !== undefined) return notFound
      if (response.status === 429 || response.status >= 500) {
        lastError = new SourceError(`${url}: HTTP ${response.status}`)
        await new Promise((resolve) => setTimeout(resolve, retryDelay(response, attempt)))
        continue
      }
      if (!response.ok) throw new SourceError(`${url}: HTTP ${response.status}`)
      return await response.json()
    } catch (error) {
      if (error instanceof SourceError) throw error
      lastError = error
      await new Promise((resolve) => setTimeout(resolve, 1000 * 2 ** attempt))
    }
  }
  throw new SourceError(`${url}: ${String(lastError)}`)
}

async function getText (fetchFn: Fetch, url: string, absent: number[] = [404, 410]): Promise<string | null> {
  let lastError: unknown
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const response = await fetchFn(url, { headers: { 'User-Agent': USER_AGENT }, signal: AbortSignal.timeout(60_000) })
      if (absent.includes(response.status)) return null
      if (response.status === 429 || response.status >= 500) {
        lastError = new SourceError(`${url}: HTTP ${response.status}`)
        await new Promise((resolve) => setTimeout(resolve, 1000 * 2 ** attempt))
        continue
      }
      if (!response.ok) throw new SourceError(`${url}: HTTP ${response.status}`)
      return await response.text()
    } catch (error) {
      if (error instanceof SourceError) throw error
      lastError = error
      await new Promise((resolve) => setTimeout(resolve, 1000 * 2 ** attempt))
    }
  }
  throw new SourceError(`${url}: ${String(lastError)}`)
}

/**
 * How long to wait before retrying: Retry-After or a rate-limit reset time (hex.pm's x-ratelimit-reset) when the
 * server gives one (at most a minute), otherwise 1, 2, 4, ... seconds.
 */
function retryDelay (response: Response, attempt: number): number {
  const after = Number(response.headers.get('retry-after'))
  if (Number.isFinite(after) && after > 0) return Math.min(after, 60) * 1000
  const reset = Number(response.headers.get('x-ratelimit-reset'))
  if (Number.isFinite(reset) && reset > 0) return Math.min(Math.max(reset * 1000 - Date.now(), 1000), 60_000)
  return 1000 * 2 ** attempt
}

const isObject = (x: unknown): x is Record<string, unknown> => typeof x === 'object' && x !== null && !Array.isArray(x)

/** PyPI's JSON API: a release is yanked if all its files are; a release without files is not installable. */
export function pypiVersions (data: unknown): PublishedVersion[] {
  if (!isObject(data) || !isObject(data.releases)) throw new SourceError('unexpected PyPI response')
  const out: PublishedVersion[] = []
  for (const [version, files] of Object.entries(data.releases)) {
    if (!Array.isArray(files) || files.length === 0) continue
    // The release's Requires-Python only if all its files (yanked ones aside) state the same one.
    const live = files.filter((f) => isObject(f) && f.yanked !== true) as Array<Record<string, unknown>>
    const stated = new Set((live.length > 0 ? live : files as Array<Record<string, unknown>>).map((f) => (typeof f.requires_python === 'string' ? f.requires_python.trim() : '')))
    const requires = stated.size === 1 && !stated.has('') ? [...stated][0] as string : undefined
    out.push({
      version,
      yanked: files.every((f) => isObject(f) && f.yanked === true),
      ...(requires !== undefined ? { platform: requires } : {})
    })
  }
  return out
}

/** npm's abbreviated metadata ("corgi"). */
export function npmVersions (data: unknown): PublishedVersion[] {
  if (!isObject(data) || !isObject(data.versions)) throw new SourceError('unexpected npm registry response')
  return Object.entries(data.versions).map(([version, meta]) => {
    const engines = isObject(meta) && isObject(meta.engines) ? meta.engines : null
    return {
      version,
      deprecated: isObject(meta) && typeof meta.deprecated === 'string' && meta.deprecated !== '',
      ...(engines !== null && typeof engines.node === 'string' ? { platform: engines.node } : {})
    }
  })
}

/**
 * Packagist's metadata (repo.packagist.org/p2/VENDOR/NAME.json, tagged releases). Its "composer/2.0" minified form
 * lists only the fields that change from one version to the next.
 */
export function packagistVersions (data: unknown, name: string): PublishedVersion[] {
  if (!isObject(data) || !isObject(data.packages)) throw new SourceError('unexpected Packagist response')
  const entries = data.packages[name]
  if (entries === undefined) return []
  if (!Array.isArray(entries)) throw new SourceError('unexpected Packagist response')
  const out: PublishedVersion[] = []
  let current: Record<string, unknown> = {}
  for (const entry of entries) {
    if (!isObject(entry)) continue
    if (data.minified === 'composer/2.0') {
      current = { ...current }
      for (const [k, v] of Object.entries(entry)) {
        if (v === '__unset') delete current[k]
        else current[k] = v
      }
    } else {
      current = entry
    }
    const php = isObject(current.require) && typeof current.require.php === 'string' ? current.require.php : undefined
    if (typeof current.version === 'string') out.push({ version: current.version, ...(php !== undefined ? { platform: php } : {}) })
  }
  return out
}

/** rubygems.org's versions API (one entry per version and platform; yanked versions are not listed). */
export function rubygemsVersions (data: unknown): PublishedVersion[] {
  if (!Array.isArray(data)) throw new SourceError('unexpected rubygems.org response')
  const seen = new Set<string>()
  const out: PublishedVersion[] = []
  for (const entry of data) {
    if (!isObject(entry) || typeof entry.number !== 'string' || seen.has(entry.number)) continue
    seen.add(entry.number)
    out.push({ version: entry.number })
  }
  return out
}

/** NuGet's flat container index (api.nuget.org/v3-flatcontainer/ID/index.json): every version, unlisted ones too. */
export function nugetVersions (data: unknown): PublishedVersion[] {
  if (!isObject(data) || !Array.isArray(data.versions)) throw new SourceError('unexpected NuGet response')
  return data.versions.filter((v): v is string => typeof v === 'string').map((version) => ({ version }))
}

/** The module proxy's escaping of a module path: each uppercase letter becomes "!" and the lowercase letter. */
export const goEscape = (path: string): string => path.replace(/[A-Z]/g, (c) => `!${c.toLowerCase()}`)

/** proxy.golang.org/MODULE/@v/list: the tagged versions, one per line (pseudo-versions are not listed). */
export function goVersions (text: string, retracted: (v: string) => boolean = () => false): PublishedVersion[] {
  return text.split('\n').map((l) => l.trim()).filter((l) => l !== '').map((version) => ({ version, ...(retracted(version) ? { yanked: true } : {}) }))
}

/** The retract directives of a go.mod (single versions and [low, high] intervals), as a test for a version. */
export function goRetractions (mod: string, compare: (a: string, b: string) => number): (v: string) => boolean {
  const items: Array<[string, string]> = []
  let block = false
  for (const raw of mod.split(/\r?\n/)) {
    const line = raw.replace(/\/\/.*$/, '').trim()
    if (block) { if (line === ')') { block = false; continue } } else if (/^retract\s*\($/.test(line)) { block = true; continue } else if (!line.startsWith('retract')) continue
    const body = block ? line : line.replace(/^retract\s+/, '')
    const interval = /^\[\s*(\S+?)\s*,\s*(\S+?)\s*\]$/.exec(body)
    if (interval !== null) items.push([interval[1] as string, interval[2] as string])
    else if (/^v\S+$/.test(body)) items.push([body, body])
  }
  return (v) => items.some(([lo, hi]) => {
    try { return compare(v, lo) >= 0 && compare(v, hi) <= 0 } catch { return false }
  })
}

/** hex.pm's package API: the releases; retired releases (still installable) are marked as such. */
export function hexVersions (data: unknown): PublishedVersion[] {
  if (!isObject(data) || !Array.isArray(data.releases)) throw new SourceError('unexpected hex.pm response')
  const retired = isObject(data.retirements) ? data.retirements : {}
  return data.releases.filter((r): r is Record<string, unknown> => isObject(r) && typeof r.version === 'string')
    .map((r) => ({ version: r.version as string, ...(r.version as string in retired ? { deprecated: true } : {}) }))
}

/** The crates.io sparse index: one JSON object per line, with `vers` and `yanked`. */
export function cratesVersions (text: string): PublishedVersion[] {
  const out: PublishedVersion[] = []
  for (const line of text.split('\n')) {
    if (line.trim() === '') continue
    const entry = JSON.parse(line) as unknown
    if (!isObject(entry) || typeof entry.vers !== 'string') throw new SourceError('unexpected crates.io index entry')
    out.push({ version: entry.vers, yanked: entry.yanked === true, ...(typeof entry.rust_version === 'string' ? { platform: entry.rust_version } : {}) })
  }
  return out
}

/** The index path of a crate: 1/a, 2/ab, 3/a/abc, ab/cd/abcd... (lowercase). */
export function cratesIndexPath (name: string): string {
  const n = name.toLowerCase()
  if (n.length <= 2) return `${n.length}/${n}`
  if (n.length === 3) return `3/${n[0] as string}/${n}`
  return `${n.slice(0, 2)}/${n.slice(2, 4)}/${n}`
}

export interface OnlineOptions {
  fetch?: Fetch
  osvApi?: string
  pypi?: string
  npmRegistry?: string
  cratesIndex?: string
  packagist?: string
  rubygems?: string
  nuget?: string
  goProxy?: string
  hexApi?: string
}

export function onlineSources (options: OnlineOptions = {}): Sources {
  const fetchFn = options.fetch ?? fetch
  const osvApi = options.osvApi ?? 'https://api.osv.dev'
  const pypi = options.pypi ?? 'https://pypi.org'
  const npmRegistry = options.npmRegistry ?? 'https://registry.npmjs.org'
  const cratesIndex = options.cratesIndex ?? 'https://index.crates.io'
  const packagistRepo = options.packagist ?? 'https://repo.packagist.org'
  const rubygemsApi = options.rubygems ?? 'https://rubygems.org'
  const nugetApi = options.nuget ?? 'https://api.nuget.org/v3-flatcontainer'
  const goProxy = options.goProxy ?? 'https://proxy.golang.org'
  const hexApi = options.hexApi ?? 'https://hex.pm/api'
  const versionCache = new Map<string, Promise<PublishedVersion[]>>()
  const advisoryCache = new Map<string, Promise<OsvRecord[]>>()
  return {
    versions (ecosystem, name) {
      const key = `${ecosystem}\0${name}`
      let p = versionCache.get(key)
      if (p === undefined) {
        p = ecosystem === 'Hex'
          ? getJson(fetchFn, `${hexApi}/packages/${encodeURIComponent(name)}`, {}, null).then((d) => (d === null ? [] : hexVersions(d)))
          : ecosystem === 'Go'
          ? (async () => {
              const base = `${goProxy}/${goEscape(name).split('/').map(encodeURIComponent).join('/')}/@v`
              // The proxy answers 403 for modules it blocks (known-malicious ones): no versions.
              const list = await getText(fetchFn, `${base}/list`, [403, 404, 410])
              if (list === null || list.trim() === '') return []
              // Retractions are declared in the go.mod of the newest version.
              const versions = goVersions(list)
              const newest = versions.map((v) => v.version).filter(isValidGoVersion).sort(compareGoVersions).at(-1)
              let failed = false
              const mod = newest === undefined ? null : await getText(fetchFn, `${base}/${encodeURIComponent(newest)}.mod`).catch(() => { failed = true; return null })
              if (failed) incompleteAnswers.add(versions)
              return mod === null ? versions : goVersions(list, goRetractions(mod, compareGoVersions))
            })()
          : ecosystem === 'NuGet'
          ? getJson(fetchFn, `${nugetApi}/${encodeURIComponent(name.toLowerCase())}/index.json`, {}, null).then((d) => (d === null ? [] : nugetVersions(d)))
          : ecosystem === 'RubyGems'
          ? getJson(fetchFn, `${rubygemsApi}/api/v1/versions/${encodeURIComponent(name)}.json`, {}, null).then((d) => (d === null ? [] : rubygemsVersions(d)))
          : ecosystem === 'Packagist'
          ? getJson(fetchFn, `${packagistRepo}/p2/${name.toLowerCase().split('/').map(encodeURIComponent).join('/')}.json`, {}, null).then((d) => (d === null ? [] : packagistVersions(d, name.toLowerCase())))
          : ecosystem === 'crates.io'
          ? getText(fetchFn, `${cratesIndex}/${cratesIndexPath(name).split('/').map(encodeURIComponent).join('/')}`).then((t) => (t === null ? [] : cratesVersions(t)))
          : ecosystem === 'PyPI'
          ? getJson(fetchFn, `${pypi}/pypi/${encodeURIComponent(name)}/json`, {}, null).then((d) => (d === null ? [] : pypiVersions(d)))
          : getJson(fetchFn, `${npmRegistry}/${name.startsWith('@') ? '@' + encodeURIComponent(name.slice(1)) : encodeURIComponent(name)}`,
            { headers: { Accept: 'application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8' } }, null)
            .then((d) => (d === null ? [] : npmVersions(d)))
        versionCache.set(key, p)
      }
      return p
    },
    advisories (ecosystem, name) {
      const key = `${ecosystem}\0${name}`
      let p = advisoryCache.get(key)
      if (p === undefined) {
        p = (async () => {
          const records: OsvRecord[] = []
          let pageToken: string | undefined
          for (let page = 0; page < 100; page++) {
            const body: Record<string, unknown> = { package: { ecosystem, name } }
            if (pageToken !== undefined) body.page_token = pageToken
            const data = await getJson(fetchFn, `${osvApi}/v1/query`, {
              method: 'POST',
              body: JSON.stringify(body),
              headers: { 'Content-Type': 'application/json' }
            })
            if (!isObject(data)) throw new SourceError('unexpected OSV response')
            if (Array.isArray(data.vulns)) records.push(...(data.vulns as OsvRecord[]))
            pageToken = typeof data.next_page_token === 'string' && data.next_page_token !== '' ? data.next_page_token : undefined
            if (pageToken === undefined) return records
          }
          throw new SourceError(`OSV: too many pages for ${ecosystem} ${name}`)
        })()
        advisoryCache.set(key, p)
      }
      return p
    }
  }
}
