// An on-disk cache for registry versions and OSV advisories: one JSON file per package and kind, used while younger
// than the time to live. Reading or writing problems fall back to fetching.
import { createHash } from 'node:crypto'
import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import type { Sources } from './sources.js'

interface Entry { time: number, data: unknown }

const isObject = (x: unknown): x is Record<string, unknown> => typeof x === 'object' && x !== null && !Array.isArray(x)
const optional = (x: unknown, type: string): boolean => x === undefined || typeof x === type
const validVersions = (data: unknown): boolean => Array.isArray(data) && data.every((v) =>
  isObject(v) && typeof v.version === 'string' && optional(v.yanked, 'boolean') && optional(v.deprecated, 'boolean') &&
  (v.platform === undefined || v.platform === null || typeof v.platform === 'string'))
const validAdvisories = (data: unknown): boolean => Array.isArray(data) && data.every((r) => isObject(r) && typeof r.id === 'string')

export function cachedSources (inner: Sources, dir: string, ttlMs = 60 * 60 * 1000, now: () => number = Date.now): Sources {
  try { mkdirSync(dir, { recursive: true }) } catch {}
  const path = (kind: string, ecosystem: string, name: string): string =>
    join(dir, `${kind}-${createHash('sha256').update(`${ecosystem}\0${name}`).digest('hex').slice(0, 32)}.json`)
  async function through<T> (kind: string, ecosystem: string, name: string, valid: (data: unknown) => boolean, fetch: () => Promise<T>): Promise<T> {
    const file = path(kind, ecosystem, name)
    try {
      // An entry of another shape (damaged, edited, or written by another version) is fetched again.
      const entry = JSON.parse(readFileSync(file, 'utf8')) as Entry
      if (typeof entry.time === 'number' && now() - entry.time < ttlMs && entry.time <= now() && valid(entry.data)) return entry.data as T
    } catch {}
    const data = await fetch()
    try {
      // Written to a temporary file and renamed, so that concurrent runs never read half a file.
      const tmp = `${file}.${process.pid}.tmp`
      writeFileSync(tmp, JSON.stringify({ time: now(), data }))
      renameSync(tmp, file)
    } catch {}
    return data
  }
  return {
    versions: (ecosystem, name) => through('versions', ecosystem, name, validVersions, () => inner.versions(ecosystem, name)),
    advisories: (ecosystem, name) => through('advisories', ecosystem, name, validAdvisories, () => inner.advisories(ecosystem, name))
  }
}
