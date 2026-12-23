import { test } from 'node:test'
import assert from 'node:assert/strict'
import { applyFixes, readManifest, auditDeclared } from '../dist/index.js'

// Offline sources: every package has versions 1.0.0 to 3.0.0; versions below 2.0.0 are vulnerable.
const versions = ['1.0.0', '1.5.0', '2.0.0', '2.1.0', '3.0.0'].map((version) => ({ version }))
const sources = {
  versions: async () => versions,
  advisories: async (ecosystem, name) => [{ id: `X-${name}`, affected: [{ package: { ecosystem, name }, ranges: [{ type: ecosystem === 'npm' ? 'SEMVER' : 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '2.0.0' }] }] }] }]
}

async function fix (content, file) {
  const { declared, skipped } = readManifest(content, file)
  const report = await auditDeclared(declared, skipped, sources)
  return applyFixes(content, file, report.findings)
}

test('requirements files: only whole requirements at the start of a line', async () => {
  const content = 'pkg>=1.0  # comment\ntypes-pkg>=1.0\n  other ; python_version>"3"\n'
  const r = await fix(content, 'requirements.txt')
  assert.equal(r.content, 'pkg>=2.0.0  # comment\ntypes-pkg>=2.0.0\n  other>=2.0.0 ; python_version>"3"\n')
  assert.equal(r.applied.length, 3)
})

test('requirements files: a declaration that occurs twice is not changed', async () => {
  const content = 'pkg>=1.0\npkg>=1.0\n'
  const r = await fix(content, 'requirements.txt')
  assert.equal(r.content, content)
  assert.equal(r.notApplied.length, 2)
  assert.match(r.notApplied[0].reason, /more than once/)
})

test('pyproject.toml: basic and literal strings', async () => {
  const content = '[project]\ndependencies = [\n  "pkg>=1.0",\n  \'other<3; os_name == "nt"\',\n]\n'
  const r = await fix(content, 'pyproject.toml')
  assert.equal(r.content, '[project]\ndependencies = [\n  "pkg>=2.0.0",\n  \'other<3,>=2.0.0; os_name == "nt"\',\n]\n')
})

test('package.json: any spacing, aliases, other sections untouched', async () => {
  const content = '{\n  "dependencies": {\n    "pkg":"^1.0.0 || ^2.0.0",\n    "alias": "npm:real@~1.5.0",\n    "ok": "^2.0.0"\n  }\n}\n'
  const r = await fix(content, 'package.json')
  assert.equal(r.content, '{\n  "dependencies": {\n    "pkg":"^2.0.0",\n    "alias": "npm:real@~1.5.0",\n    "ok": "^2.0.0"\n  }\n}\n')
  // ~1.5.0 admits only 1.5.x, all vulnerable: there is no floor to raise, so nothing is written.
  assert.equal(r.applied.length, 1)
})
