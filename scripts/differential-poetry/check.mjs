// Compares src/pypi/poetry.ts (Poetry constraints as PEP 440 specifier sets) with poetry-core's allows().
// Usage: node check.mjs CASES.json
import { readFileSync } from 'node:fs'
import { poetryToPep440 } from '../../dist/pypi/poetry.js'
import { parseSpecifiers, matchesClause } from '../../dist/pypi/specifier.js'
import { parseVersion } from '../../dist/pypi/version.js'

const cases = JSON.parse(readFileSync(process.argv[2], 'utf8'))
let failures = 0
const fail = (...a) => { if (failures++ < 12) console.log(...a) }
for (const c of cases) {
  let alts = null
  try { alts = poetryToPep440(c.constraint) } catch {}
  if ((alts !== null) !== c.valid) { fail('validity', JSON.stringify(c.constraint), alts, c.valid); continue }
  if (alts === null) continue
  const sets = alts.map(parseSpecifiers)
  c.versions.forEach((v, i) => {
    const pv = parseVersion(v)
    const mine = sets.some((clauses) => clauses.every((cl) => matchesClause(cl, v, pv)))
    if (mine !== c.allows[i]) fail('allows', JSON.stringify(c.constraint), JSON.stringify(alts), v, mine, c.allows[i])
  })
}
console.log(cases.length, 'constraints; failures', failures)
process.exitCode = failures > 0 ? 1 : 0
