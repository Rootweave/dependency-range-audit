// Random requirements and versions, matched by src/cargo/semver.ts and by the semver crate (oracle/).
// Usage: node check.mjs COUNT SEED   (builds the oracle with cargo on first use)
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { parseReq, parseVersion, matches } from '../../dist/cargo/semver.js'

const [count, seed] = [Number(process.argv[2] ?? 2000), Number(process.argv[3] ?? 1)]
let state = seed >>> 0
const rand = () => { state = (state + 0x6D2B79F5) >>> 0; let t = state; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296 }
const pick = (xs) => xs[Math.floor(rand() * xs.length)]
const num = () => pick(['0', '1', '2', '3', '10', '01', '18446744073709551615', '18446744073709551616'])
const pre = () => pick(['alpha', 'alpha.1', 'beta', 'rc.1', '1', '01', 'x-y', 'a..b', ''])
function version () {
  let v = `${num()}.${num()}.${num()}`
  if (rand() < 0.3) v += '-' + pre()
  if (rand() < 0.1) v += '+' + pick(['build', '001', 'a.b'])
  if (rand() < 0.05) v = pick(['1.2', 'v1.2.3', ' 1.2.3', '1.2.3 '])
  return v
}
function comparator () {
  const op = pick(['', '', '^', '~', '=', '>', '>=', '<', '<=', '~>'])
  const parts = [num(), num(), num()].slice(0, 1 + Math.floor(rand() * 3))
  if (rand() < 0.15) parts[parts.length - 1] = pick(['*', 'x', 'X'])
  let v = parts.join('.')
  if (parts.length === 3 && rand() < 0.3) v += '-' + pre()
  return op + pick(['', ' ']) + v
}
const cases = []
for (let i = 0; i < count; i++) {
  const req = rand() < 0.05 ? pick(['*', ' x ', '*, 1', '']) : Array.from({ length: 1 + Math.floor(rand() * 3) }, comparator).join(pick([',', ', ', ' , ']))
  const versions = Array.from({ length: 6 }, version)
  // Versions next to the requirement's numbers.
  for (const m of req.matchAll(/(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?/g)) {
    versions.push(`${m[1]}.${m[2]}.${m[3]}`, `${m[1]}.${m[2]}.${m[3]}-alpha`, `${m[1]}.${m[2]}.${m[3]}${m[4] ?? '-rc.1'}`, `${m[1]}.${m[2]}.${Number(m[3]) + 1}`)
  }
  cases.push([req, versions])
}
const oracleDir = fileURLToPath(new URL('./oracle/', import.meta.url))
const expected = JSON.parse(execFileSync('cargo', ['run', '-q', '--release', '--manifest-path', `${oracleDir}Cargo.toml`], { input: JSON.stringify(cases), maxBuffer: 1 << 28 }).toString())
let failures = 0
cases.forEach(([req, versions], i) => {
  const [valid, results] = expected[i]
  let mine = null
  try { mine = parseReq(req) } catch {}
  if ((mine !== null) !== valid) { if (failures++ < 10) console.log('validity', JSON.stringify(req), 'mine', mine !== null, 'crate', valid); return }
  versions.forEach((v, j) => {
    let pv = null
    try { pv = parseVersion(v) } catch {}
    const want = results[j]
    const got = pv === null ? null : mine === null ? 'valid' : matches(mine, pv)
    if (got !== want) { if (failures++ < 10) console.log('match', JSON.stringify(req), JSON.stringify(v), 'mine', got, 'crate', want) }
  })
})
console.log(cases.length, 'requirements,', cases.reduce((n, c) => n + c[1].length, 0), 'versions; failures', failures)
process.exitCode = failures > 0 ? 1 : 0
