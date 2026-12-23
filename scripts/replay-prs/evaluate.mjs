// Replays collected floor-raising PRs (collect.py): for each changed requirement, the audit of the range before the
// PR with the versions and advisories published before the merge, compared with the range the maintainers chose.
// Advisory ranges are today's (OSV records are edited after publication); versions are those uploaded before the
// merge. Usage: node evaluate.mjs PRS.jsonl [npm] > result.json
import { readFileSync } from 'node:fs'
import { auditRange, pypi, npm } from '../../dist/index.js'

const NPM = process.argv[3] === 'npm'
const eco = NPM ? npm : pypi

const UA = { 'User-Agent': 'dependency-range-audit (https://github.com/Rootweave/dependency-range-audit)' }
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))
async function getJson (url, init = {}) {
  for (let attempt = 0; ; attempt++) {
    const r = await fetch(url, { ...init, headers: { ...UA, ...(init.headers ?? {}) } })
    if (r.status === 404) return null
    if ((r.status === 429 || r.status >= 500) && attempt < 4) { await sleep(3000 * 2 ** attempt); continue }
    if (!r.ok) throw new Error(`${url}: ${r.status}`)
    return r.json()
  }
}
const cache = new Map()
async function packageData (name) {
  if (!cache.has(name)) {
    cache.set(name, (async () => {
      const versions = []
      if (NPM) {
        // The full document has each version's publication time.
        const meta = await getJson(`https://registry.npmjs.org/${name.startsWith('@') ? '@' + encodeURIComponent(name.slice(1)) : encodeURIComponent(name)}`)
        if (meta === null || meta.time === undefined) return null
        for (const version of Object.keys(meta.versions ?? {})) if (meta.time[version]) versions.push({ version, uploaded: meta.time[version] })
      } else {
        const meta = await getJson(`https://pypi.org/pypi/${encodeURIComponent(name)}/json`)
        if (meta === null) return null
        for (const [version, files] of Object.entries(meta.releases)) {
          if (files.length === 0) continue
          const uploaded = files.map((f) => f.upload_time_iso_8601).sort()[0]
          versions.push({ version, yanked: files.every((f) => f.yanked), uploaded })
        }
      }
      const records = []
      let page
      do {
        const r = await getJson('https://api.osv.dev/v1/query', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ package: { ecosystem: NPM ? 'npm' : 'PyPI', name }, ...(page ? { page_token: page } : {}) }) })
        records.push(...(r?.vulns ?? []))
        page = r?.next_page_token
      } while (page)
      return { versions, records }
    })())
  }
  return cache.get(name)
}

// The same change in several files of one PR counts once.
const seenRows = new Set()
const rows = readFileSync(process.argv[2], 'utf8').trim().split('\n').map((l) => JSON.parse(l)).filter((r) => {
  const key = JSON.stringify([r.repo, r.number, r.name, r.before, r.after])
  if (seenRows.has(key)) return false
  seenRows.add(key)
  return true
})
const results = []
const counts = {}
for (const row of rows) {
  let outcome
  const detail = { ...row }
  try {
    if (!eco.isValidRange(row.before) || !eco.isValidRange(row.after)) throw new Error(NPM ? 'not an npm range' : 'not a PEP 440 specifier')
    const data = await packageData(row.name)
    if (data === null) throw new Error('not on PyPI')
    const asOf = row.merged_at
    const versions = data.versions.filter((v) => v.uploaded <= asOf)
    const records = data.records.filter((r) => (r.published ?? r.modified ?? '') <= asOf)
    const before = auditRange(eco, row.name, row.before, versions, records)
    const after = auditRange(eco, row.name, row.after, versions, records)
    const humanLowest = after.admitted[0] ?? null
    Object.assign(detail, { status: before.status, safeFloor: before.safeFloor, rewritten: before.rewritten, humanLowest, afterVulnerable: after.vulnerable.map((v) => v.version), nextSafeOutside: before.nextSafeOutside })
    detail.seriesFloors = before.seriesFloors.map((f) => f.floor)
    if (before.status === 'ok') outcome = 'before admitted no known-vulnerable version'
    else if (before.status === 'no-versions') outcome = 'before admitted no version'
    else if (after.vulnerable.length > 0 && before.seriesFloors.some((f) => f.floor === humanLowest)) outcome = 'same as a series floor'
    else if (after.vulnerable.length > 0) {
      outcome = after.vulnerable[0].version === humanLowest
        ? 'after still admits known-vulnerable versions, including its lowest'
        : 'after still admits known-vulnerable versions above a safe lowest one'
    }
    else if (before.status === 'no-safe-version') outcome = 'no safe version in the old range; maintainers widened it'
    else if (before.perAlternative !== null && before.perAlternative.replace(/\s+/g, ' ') === row.after.trim().replace(/\s+/g, ' ')) outcome = 'same as each alternative raised on its own'
    else if (humanLowest === before.safeFloor) outcome = 'same floor'
    else if (before.seriesFloors.some((f) => f.floor === humanLowest)) outcome = 'same as a series floor'
    else if (humanLowest !== null && eco.compare(humanLowest, before.safeFloor) > 0) outcome = 'maintainers chose a higher floor'
    else outcome = 'maintainers chose a lower floor'
  } catch (error) {
    outcome = `not evaluated: ${error.message}`
  }
  detail.outcome = outcome
  counts[outcome] = (counts[outcome] ?? 0) + 1
  results.push(detail)
}
console.log(JSON.stringify({ rows: rows.length, counts, results }, null, 1))
