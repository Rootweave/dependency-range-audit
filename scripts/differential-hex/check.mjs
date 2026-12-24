// Random requirements and versions, evaluated by src/hex and by Elixir's Version (oracle.exs, allow_pre: true).
// Usage: node check.mjs ELIXIR COUNT SEED   (ELIXIR: the elixir executable, with erl on PATH)
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { parseHexRequirement, hexMatches, isValidHexVersion, compareHexVersions } from '../../dist/hex/version.js'

const [elixir, count, seed] = [process.argv[2], Number(process.argv[3] ?? 2000), Number(process.argv[4] ?? 1)]
let state = seed >>> 0
const rand = () => { state = (state + 0x6D2B79F5) >>> 0; let t = state; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296 }
const pick = (xs) => xs[Math.floor(rand() * xs.length)]
const num = () => pick(['0', '1', '2', '3', '10', '01'])
function version (parts = 3) {
  let v = Array.from({ length: parts }, num).join('.')
  if (rand() < 0.3) v += '-' + pick(['rc.1', 'alpha', 'beta.2', '0', '01', 'x-y', 'a..b'])
  if (rand() < 0.1) v += '+' + pick(['build', 'b.1'])
  return v
}
function clause () {
  const op = pick(['', '==', '!=', '>', '>=', '<', '<=', '~>', '~> ', '>= ', '!'])
  return op + version(op.startsWith('~>') ? pick([2, 3]) : pick([3, 3, 3, 2]))
}
const cases = []
for (let i = 0; i < count; i++) {
  const n = 1 + Math.floor(rand() * 3)
  let req = clause()
  for (let k = 1; k < n; k++) req += pick([' and ', ' or ', ' and ']) + clause()
  if (rand() < 0.03) req = pick(['', 'and', '~> 1.0 or', '~> 1'])
  const versions = Array.from({ length: 6 }, () => version())
  if (rand() < 0.1) req = req.replace(/ /g, pick(['\t', '\u00a0', '  ']))
  for (const m of req.matchAll(/\d+\.\d+(\.\d+)?(-[0-9A-Za-z.-]+)?/g)) {
    const base = m[0].replace(/-.*/, '')
    const full = m[1] === undefined ? `${base}.0` : base
    versions.push(full, `${full}-rc.1`, full.replace(/\.(\d+)$/, (_, p) => `.${Number(p) + 1}`), full.replace(/^(\d+)\./, (_, p) => `${Number(p) + 1}.`))
  }
  cases.push([req, versions])
}
const expected = JSON.parse(execFileSync(elixir, [fileURLToPath(new URL('./oracle.exs', import.meta.url))], { input: JSON.stringify(cases), maxBuffer: 1 << 28, stdio: ['pipe', 'pipe', 'ignore'] }).toString())
let failures = 0
const fail = (...a) => { if (failures++ < 12) console.log(...a) }
cases.forEach(([req, versions], i) => {
  const [valid, results, order] = expected[i]
  const r = parseHexRequirement(req)
  if ((r !== null) !== valid) return fail('validity', JSON.stringify(req), r !== null, valid)
  versions.forEach((v, j) => {
    const got = !isValidHexVersion(v) ? null : r === null ? 'valid' : hexMatches(r, v)
    if (got !== results[j]) fail('match', JSON.stringify(req), v, got, results[j])
  })
  const ok = versions.filter(isValidHexVersion)
  ok.slice(1).forEach((b, j) => { if (compareHexVersions(ok[j], b) !== order[j]) fail('order', ok[j], b) })
})
console.log(cases.length, 'requirements; failures', failures)
process.exitCode = failures > 0 ? 1 : 0
