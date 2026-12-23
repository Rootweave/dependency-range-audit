// Random NuGet ranges and versions, evaluated by src/nuget and by NuGet.Versioning (oracle/, .NET).
// Usage: node check.mjs DOTNET COUNT SEED   (build the oracle first: dotnet build -c Release oracle)
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { parseNuGetRange, parseNuGetVersion, nugetSatisfies, compareNuGet, nugetBestMatch, formatNuGet } from '../../dist/nuget/version.js'

const [dotnet, count, seed] = [process.argv[2], Number(process.argv[3] ?? 2000), Number(process.argv[4] ?? 1)]
let state = seed >>> 0
const rand = () => { state = (state + 0x6D2B79F5) >>> 0; let t = state; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296 }
const pick = (xs) => xs[Math.floor(rand() * xs.length)]
const num = () => pick(['0', '1', '2', '3', '10', '01', '2147483647', '2147483648'])
function version () {
  let v = Array.from({ length: 1 + Math.floor(rand() * 4) }, num).join('.')
  if (rand() < 0.3) v += '-' + pick(['alpha', 'beta.1', 'rc.01', 'RC', 'a-b', '1', 'x..y'])
  if (rand() < 0.1) v += '+' + pick(['build', 'a.b', ''])
  if (rand() < 0.05) v = pick(['', ' 1.0', '1.0 ', 'v1.0', '1.0.0.0.0', '1.'])
  return v
}
function bound () {
  if (rand() < 0.15) return pick(['*', '1.*', '1.0.*', '1.0.0-*', '1.0.0-beta*', '*-*', '1.*-*', '1.0.0-beta.*'])
  return version()
}
function range () {
  const r = rand()
  if (r < 0.35) return bound()
  if (r < 0.45) return `[${version()}]`
  const lo = rand() < 0.2 ? '' : bound()
  const hi = rand() < 0.2 ? '' : version()
  return `${pick(['[', '('])}${lo}${pick([',', ', ', ' , '])}${hi}${pick([']', ')'])}`
}
const cases = []
for (let i = 0; i < count; i++) {
  const text = range()
  const versions = Array.from({ length: 6 }, version)
  for (const m of text.matchAll(/\d+(\.\d+)*(-[0-9A-Za-z.-]+)?/g)) versions.push(m[0], `${m[0]}.1`.replace(/-.*\.1$/, ''), `${m[0].replace(/-.*/, '')}-beta`)
  cases.push([text, versions])
}
const oracle = fileURLToPath(new URL('./oracle/bin/Release/net9.0/oracle.dll', import.meta.url))
const expected = JSON.parse(execFileSync(dotnet, [oracle], { input: JSON.stringify(cases), maxBuffer: 1 << 28 }).toString())
let failures = 0
const fail = (...a) => { if (failures++ < 12) console.log(...a) }
cases.forEach(([text, versions], i) => {
  const [valid, , results, best, order] = expected[i]
  const ok = versions.map(parseNuGetVersion).filter((v) => v !== null)
  ok.slice(1).forEach((b, j) => { if (compareNuGet(ok[j], b) !== order[j]) fail('order', JSON.stringify(versions), j) })
  const r = parseNuGetRange(text)
  if ((r !== null) !== valid) return fail('range validity', JSON.stringify(text), r !== null, valid)
  if (r !== null) {
    const mine = nugetBestMatch(r, ok)
    const got = mine === null ? null : formatNuGet(mine)
    if (got !== best) fail('best match', JSON.stringify(text), JSON.stringify(versions), got, best)
  }
  versions.forEach((v, j) => {
    const pv = parseNuGetVersion(v)
    const got = pv === null ? null : r === null ? 'valid' : nugetSatisfies(r, pv)
    if (got !== results[j]) fail('version', JSON.stringify(text), JSON.stringify(v), got, results[j])
  })
})
console.log(cases.length, 'ranges; failures', failures)
process.exitCode = failures > 0 ? 1 : 0
