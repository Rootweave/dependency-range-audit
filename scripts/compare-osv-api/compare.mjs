// Compares this package's evaluation of OSV records with osv.dev's own answers: for every published version of the
// given packages, the advisories osv.dev returns for a version query (/v1/querybatch) and the ones auditRange's
// evaluation finds. Usage: node compare.mjs ECOSYSTEM:NAME ... > result.json
import { affects } from '../../dist/osv.js'
import { ecosystems } from '../../dist/ecosystems.js'
import { onlineSources } from '../../dist/sources.js'

const sources = onlineSources()
const UA = { 'User-Agent': 'dependency-range-audit (https://github.com/Rootweave/dependency-range-audit)', 'Content-Type': 'application/json' }

async function osvIdsFor (ecosystem, name, versions) {
  const out = new Map()
  for (let i = 0; i < versions.length; i += 500) {
    const chunk = versions.slice(i, i + 500)
    const res = await fetch('https://api.osv.dev/v1/querybatch', {
      method: 'POST', headers: UA,
      body: JSON.stringify({ queries: chunk.map((version) => ({ package: { ecosystem, name }, version })) })
    })
    if (!res.ok) throw new Error(`querybatch HTTP ${res.status}`)
    const data = await res.json()
    data.results.forEach((r, j) => {
      if (r.next_page_token) throw new Error(`paged result for ${name} ${chunk[j]}`)
      out.set(chunk[j], new Set((r.vulns ?? []).map((v) => v.id)))
    })
  }
  return out
}

const summary = { pairs: 0, agree: 0, onlyMine: 0, onlyOsv: 0, unevaluated: 0, differences: [] }
for (const arg of process.argv.slice(2)) {
  const [ecosystem, name] = [arg.slice(0, arg.indexOf(':')), arg.slice(arg.indexOf(':') + 1)]
  const eco = ecosystems[ecosystem]
  const published = (await sources.versions(ecosystem, name)).filter((p) => eco.isValid(p.version)).map((p) => p.version)
  const records = await sources.advisories(ecosystem, name)
  const theirs = await osvIdsFor(ecosystem, name, published)
  const options = { ecosystem, name, normalizeName: eco.normalizeName, compare: eco.compare, same: eco.same }
  for (const v of published) {
    const mine = new Set()
    for (const r of records) {
      const hit = affects(r, v, options)
      if (hit === true) mine.add(r.id)
      if (hit === null) summary.unevaluated++
    }
    const t = theirs.get(v) ?? new Set()
    for (const id of new Set([...mine, ...t])) {
      summary.pairs++
      if (mine.has(id) && t.has(id)) summary.agree++
      else {
        if (mine.has(id)) summary.onlyMine++
        else summary.onlyOsv++
        summary.differences.push({ ecosystem, name, version: v, id, side: mine.has(id) ? 'mine' : 'osv.dev' })
      }
    }
  }
  console.error(arg, published.length, 'versions', records.length, 'records')
}
console.log(JSON.stringify(summary, null, 1))
