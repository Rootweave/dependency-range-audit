// An on-disk cache for registry versions and OSV advisories: one JSON file per package and kind, used while younger
// than the time to live. Reading or writing problems fall back to fetching.
import { createHash, randomBytes } from 'node:crypto'
import { createRequire } from 'node:module'
import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { normalizeName as normalizePypiName } from './pypi/requirement.js'
import { incompleteAnswers, type Ecosystem, type Sources } from './sources.js'

// Entries written by another release are not used: what the sources return may differ between releases.
const FORMAT = (() => {
  try { return `1/${String((createRequire(import.meta.url)('../package.json') as { version?: unknown }).version)}` } catch { return '1' }
})()

interface Entry { format: string, time: number, data: unknown }

const isObject = (x: unknown): x is Record<string, unknown> => typeof x === 'object' && x !== null && !Array.isArray(x)
const optional = (x: unknown, type: string): boolean => x === undefined || typeof x === type
const validVersions = (data: unknown): boolean => Array.isArray(data) && data.every((v) =>
  isObject(v) && typeof v.version === 'string' && optional(v.yanked, 'boolean') && optional(v.deprecated, 'boolean') &&
  (v.platform === undefined || v.platform === null || typeof v.platform === 'string'))
const validAdvisories = (data: unknown): boolean => Array.isArray(data) && data.every((r) => isObject(r) && typeof r.id === 'string')

// Spellings the registry and OSV treat as one package share an entry (crates.io's index files differ by spelling,
// so its names are kept as written, like npm's, RubyGems' and Go's).
function keyName (ecosystem: Ecosystem, name: string): string {
  if (ecosystem === 'PyPI') return normalizePypiName(name)
  if (ecosystem === 'NuGet' || ecosystem === 'Packagist' || ecosystem === 'Hex') return name.toLowerCase()
  return name
}

export interface CacheOptions {
  /** Called once if the directory cannot be created or written (the run goes on without the cache). */
  onUnusable?: (error: unknown) => void
}

export function cachedSources (inner: Sources, dir: string, ttlMs = 60 * 60 * 1000, now: () => number = Date.now, options: CacheOptions = {}): Sources {
  let unusable = false
  const fail = (error: unknown): void => {
    if (!unusable) options.onUnusable?.(error)
    unusable = true
  }
  try { mkdirSync(dir, { recursive: true }) } catch (error) { fail(error) }
  const path = (kind: string, ecosystem: Ecosystem, name: string): string =>
    join(dir, `${kind}-${createHash('sha256').update(`${ecosystem}\0${keyName(ecosystem, name)}`).digest('hex').slice(0, 32)}.json`)
  async function through<T extends object> (kind: string, ecosystem: Ecosystem, name: string, valid: (data: unknown) => boolean, fetch: () => Promise<T>): Promise<T> {
    const file = path(kind, ecosystem, name)
    if (!unusable) {
      try {
        // An entry of another shape (damaged, edited, or written by another version) is fetched again.
        const entry = JSON.parse(readFileSync(file, 'utf8')) as Entry
        if (entry.format === FORMAT && typeof entry.time === 'number' && now() - entry.time < ttlMs && entry.time <= now() && valid(entry.data)) return entry.data as T
      } catch {}
    }
    const data = await fetch()
    if (!unusable && !incompleteAnswers.has(data)) {
      // Written to a new file of a random name (never through an existing file or link) and renamed, so that
      // concurrent runs never read half a file.
      const tmp = `${file}.${randomBytes(8).toString('hex')}.tmp`
      try {
        writeFileSync(tmp, JSON.stringify({ format: FORMAT, time: now(), data }), { flag: 'wx' })
        renameSync(tmp, file)
      } catch (error) {
        try { rmSync(tmp, { force: true }) } catch {}
        fail(error)
      }
    }
    return data
  }
  return {
    versions: (ecosystem, name) => through('versions', ecosystem, name, validVersions, () => inner.versions(ecosystem, name)),
    advisories: (ecosystem, name) => through('advisories', ecosystem, name, validAdvisories, () => inner.advisories(ecosystem, name))
  }
}
