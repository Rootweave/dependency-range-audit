// Compares src/pypi with packaging's answers from generate.py. Usage: node check.mjs CASES.json
import { readFileSync } from 'node:fs'
import { parseSpecifiers, filterVersions } from '../../dist/pypi/specifier.js'
import { parseVersion, formatVersion, compareVersions } from '../../dist/pypi/version.js'

const cases = JSON.parse(readFileSync(process.argv[2], 'utf8'))
const failures = { valid: 0, normalized: 0, order: 0, filter: 0 }
const show = (kind, detail) => { if (failures[kind]++ < 8) console.log(kind, JSON.stringify(detail)) }
for (const c of cases) {
  c.versions.forEach((v, i) => {
    const p = parseVersion(v)
    const mine = p === null ? null : formatVersion(p)
    if (mine !== c.normalized[i]) show('normalized', { v, mine, packaging: c.normalized[i] })
  })
  for (const [a, b, r] of c.order) {
    const mine = compareVersions(a, b)
    if (mine !== r) show('order', { a, b, mine, packaging: r })
  }
  let clauses = null
  try { clauses = parseSpecifiers(c.spec) } catch {}
  if ((clauses !== null) !== c.valid) { show('valid', { spec: c.spec, mine: clauses !== null, packaging: c.valid }); continue }
  if (clauses === null) continue
  const mine = filterVersions(clauses, c.versions)
  if (JSON.stringify(mine) !== JSON.stringify(c.filter)) show('filter', { spec: c.spec, versions: c.versions, mine, packaging: c.filter })
}
console.log(cases.length, 'cases; failures', failures)
process.exitCode = Object.values(failures).some((n) => n > 0) ? 1 : 0
