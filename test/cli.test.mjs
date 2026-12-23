import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, writeFileSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { runCli } from '../dist/index.js'

// Offline sources: versions 1.0.0 to 3.0.0 for every package; versions below 2.0.0 are vulnerable.
const versions = ['1.0.0', '1.5.0', '2.0.0', '2.1.0', '3.0.0'].map((version) => ({ version }))
const sources = {
  versions: async () => versions,
  advisories: async (ecosystem, name) => [{ id: `GHSA-${name}`, affected: [{ package: { ecosystem, name }, ranges: [{ type: ecosystem === 'npm' ? 'SEMVER' : 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '2.0.0' }] }] }] }]
}

async function run (files, argv) {
  const cwd = mkdtempSync(join(tmpdir(), 'dra-cli-'))
  for (const [name, content] of Object.entries(files)) writeFileSync(join(cwd, name), content)
  const out = []
  const err = []
  const code = await runCli(argv, { sources, cwd, out: (l) => out.push(l), err: (l) => err.push(l) })
  return { code, out: out.join('\n'), err: err.join('\n'), read: (name) => readFileSync(join(cwd, name), 'utf8') }
}

test('exit status 1 for a vulnerable range, 0 otherwise; manifests found in the directory', async () => {
  const bad = await run({ 'requirements.txt': 'pkg>=1.0\n' }, [])
  assert.equal(bad.code, 1)
  assert.match(bad.out, /suggested: pkg>=2\.0\.0/)
  const good = await run({ 'requirements.txt': 'pkg>=2.0\n', 'app.csproj': '<Project><ItemGroup><PackageReference Include="P" Version="2.0.0" /></ItemGroup></Project>' }, [])
  assert.equal(good.code, 0)
  assert.match(good.out, /2 ranges audited, 0 admit/)
})

test('--json, --sarif and --fix', async () => {
  const json = await run({ 'package.json': '{"dependencies": {"p": "^1.0.0 || ^2.0.0"}}' }, ['--json', 'package.json'])
  assert.equal(JSON.parse(json.out).findings[0].suggestion, '"p": "^2.0.0"')
  const sarif = await run({ 'package.json': '{"dependencies": {"p": "^1.0.0 || ^2.0.0"}}' }, ['--sarif', 'package.json'])
  assert.equal(JSON.parse(sarif.out).runs[0].results.length, 1)
  const fix = await run({ 'Cargo.toml': '[dependencies]\nc = ">=1.0.0"\n' }, ['--fix', 'Cargo.toml'])
  assert.equal(fix.read('Cargo.toml'), '[dependencies]\nc = ">=2.0.0"\n')
  assert.match(fix.out, /fixed Cargo\.toml:2/)
})

test('errors: unknown options, unreadable or unknown manifests, nothing to audit', async () => {
  assert.equal((await run({}, ['--bogus'])).code, 2)
  assert.equal((await run({}, ['missing.txt'])).code, 2)
  assert.equal((await run({ 'build.gradle': '' }, ['build.gradle'])).code, 2)
  assert.equal((await run({}, [])).code, 2)
})
