// Random Go versions compared by src/golang/semver.ts and by golang.org/x/mod/semver (this directory's main.go).
// Usage: node check.mjs COUNT SEED   (needs go)
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { compareGoVersions, isValidGoVersion } from '../../dist/golang/semver.js'

const [count, seed] = [Number(process.argv[2] ?? 5000), Number(process.argv[3] ?? 1)]
let state = seed >>> 0
const rand = () => { state = (state + 0x6D2B79F5) >>> 0; let t = state; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296 }
const pick = (xs) => xs[Math.floor(rand() * xs.length)]
const num = () => pick(['0', '1', '2', '10', '01', '99999999999999999999'])
function version () {
  let v = pick(['v', 'v', 'v', '', 'V']) + Array.from({ length: 1 + Math.floor(rand() * 3) }, num).join('.')
  if (rand() < 0.4) v += '-' + pick(['alpha', 'beta.1', 'rc.01', '0.20200101000000-abcdefabcdef', '1', 'x-y', '', 'a..b'])
  if (rand() < 0.2) v += '+' + pick(['incompatible', 'build.1', '', 'x..y'])
  return v
}
const pairs = Array.from({ length: count }, () => [version(), version()])
const dir = fileURLToPath(new URL('.', import.meta.url))
const expected = JSON.parse(execFileSync('go', ['run', '.'], { cwd: dir, input: JSON.stringify(pairs), maxBuffer: 1 << 26 }).toString())
let failures = 0
pairs.forEach(([a, b], i) => {
  const [va, vb, c] = expected[i]
  const mine = [isValidGoVersion(a) ? 1 : 0, isValidGoVersion(b) ? 1 : 0, compareGoVersions(a, b)]
  if (mine.join() !== [va, vb, c].join()) { if (failures++ < 10) console.log(JSON.stringify([a, b]), 'mine', mine, 'x/mod', [va, vb, c]) }
})
console.log(pairs.length, 'pairs; failures', failures)
process.exitCode = failures > 0 ? 1 : 0
