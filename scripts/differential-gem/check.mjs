// Random requirements and versions, evaluated by src/rubygems and by RubyGems itself (oracle.rb).
// Usage: node check.mjs RUBY COUNT SEED
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { parseGemRequirement, gemSatisfiedBy, gemRequirementPrerelease } from '../../dist/rubygems/requirement.js'
import { isValidGemVersion, compareGemVersions } from '../../dist/rubygems/version.js'

const [ruby, count, seed] = [process.argv[2], Number(process.argv[3] ?? 2000), Number(process.argv[4] ?? 1)]
let state = seed >>> 0
const rand = () => { state = (state + 0x6D2B79F5) >>> 0; let t = state; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296 }
const pick = (xs) => xs[Math.floor(rand() * xs.length)]
const num = () => pick(['0', '1', '2', '3', '10', '00', '01', '99999999999999999999'])
function version () {
  let v = Array.from({ length: 1 + Math.floor(rand() * 4) }, num).join('.')
  if (rand() < 0.3) v += pick(['.a', '.beta', '.rc1', '-pre', '-1', '.pre.2', 'a', '.0.a'])
  if (rand() < 0.05) v = pick(['', ' 1.0 ', '1..0', 'v1', '1.0-', '1.0.x'])
  return v
}
function req () {
  return pick(['', '=', '!=', '>', '<', '>=', '<=', '~>', '~> ']) + pick(['', ' ']) + version()
}
const cases = []
for (let i = 0; i < count; i++) {
  const reqs = Array.from({ length: Math.floor(rand() * 3) }, req)
  const versions = Array.from({ length: 6 }, version)
  for (const r of reqs) {
    const m = /[0-9][0-9A-Za-z.-]*/.exec(r)
    if (m === null) continue
    const parts = m[0].split('.')
    versions.push(m[0], `${m[0]}.1`, `${m[0]}.a`, parts.slice(0, -1).concat(String(Number(parts[parts.length - 1]) + 1 || 1)).join('.'))
  }
  cases.push([reqs, versions])
}
const expected = JSON.parse(execFileSync(ruby, [fileURLToPath(new URL('./oracle.rb', import.meta.url))], { input: JSON.stringify(cases), maxBuffer: 1 << 28 }).toString())
let failures = 0
const fail = (...a) => { if (failures++ < 10) console.log(...a) }
cases.forEach(([reqs, versions], i) => {
  const [valid, pre, results, order] = expected[i]
  let mine = null
  try { mine = parseGemRequirement(reqs) } catch {}
  if ((mine !== null) !== valid) return fail('validity', JSON.stringify(reqs), mine !== null, valid)
  if (mine !== null && gemRequirementPrerelease(mine) !== pre) fail('prerelease?', JSON.stringify(reqs))
  versions.forEach((v, j) => {
    const got = !isValidGemVersion(v) ? null : mine === null ? 'valid' : gemSatisfiedBy(mine, v)
    if (got !== results[j]) fail('match', JSON.stringify(reqs), JSON.stringify(v), got, results[j])
  })
  const ok = versions.filter(isValidGemVersion)
  ok.slice(1).forEach((b, j) => { if (compareGemVersions(ok[j], b) !== order[j]) fail('order', ok[j], b) })
})
console.log(cases.length, 'cases; failures', failures)
process.exitCode = failures > 0 ? 1 : 0
