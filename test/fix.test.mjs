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
  const { declared, skipped } = readManifest(content.replace(/^\uFEFF/, ''), file)
  const report = await auditDeclared(declared, skipped, sources)
  return applyFixes(content, file, report.findings)
}

test('requirements files: only whole requirements at the start of a line', async () => {
  const content = 'pkg>=1.0  # comment\ntypes-pkg>=1.0\n  other ; python_version>"3"\n'
  const r = await fix(content, 'requirements.txt')
  assert.equal(r.content, 'pkg>=2.0.0  # comment\ntypes-pkg>=2.0.0\n  other>=2.0.0 ; python_version>"3"\n')
  assert.equal(r.applied.length, 3)
})

test('requirements files: identical declarations are fixed one by one', async () => {
  const r = await fix('pkg>=1.0\npkg>=1.0\n', 'requirements.txt')
  assert.equal(r.content, 'pkg>=2.0.0\npkg>=2.0.0\n')
  assert.equal(r.applied.length, 2)
})

test('review 1, F1: comments and other tables that contain the same text are not edited', async () => {
  const comment = '[project]\nname = "x"\n# was "pkg>=1.0" before\ndependencies = [\'pkg>=1.0\']\n'
  assert.equal((await fix(comment, 'pyproject.toml')).content, '[project]\nname = "x"\n# was "pkg>=1.0" before\ndependencies = [\'pkg>=2.0.0\']\n')
  const table = '[project]\nname = "x"\ndependencies = [\'pkg>=1.0\']\n[tool.notes]\nold = "pkg>=1.0"\n'
  assert.equal((await fix(table, 'pyproject.toml')).content, '[project]\nname = "x"\ndependencies = [\'pkg>=2.0.0\']\n[tool.notes]\nold = "pkg>=1.0"\n')
  const json = '{"overrides": {"pkg": "^1.0.0 || ^2.0.0"}, "dependencies": {"pkg": "^1.0.0 \\u007c| ^2.0.0"}}'
  const r = await fix(json, 'package.json')
  assert.equal(r.content, json, 'the escaped declaration is not found, and the override is not touched')
  assert.equal(r.notApplied.length, 1)
})

test('review 1, F8 and F11: keys with quotes, byte order marks', async () => {
  const json = '{"dependencies": {"my\\"pkg": "npm:pkg@^1.0.0 || ^2.0.0"}}'
  assert.equal((await fix(json, 'package.json')).content, '{"dependencies": {"my\\"pkg": "npm:pkg@^2.0.0"}}')
  const bom = String.fromCharCode(0xfeff) + 'pkg>=1.0\n'
  assert.equal((await fix(bom, 'requirements.txt')).content, String.fromCharCode(0xfeff) + 'pkg>=2.0.0\n')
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

test('Cargo.toml: string and table forms; the same range text elsewhere is not touched', async () => {
  const content = '[package]\nname = "x"\n[package.metadata]\nnote = ">=1.0.0"\n[dependencies]\na = ">=1.0.0"\nb = { version = ">=1.0.0", features = ["x"] }\n'
  const r = await fix(content, 'Cargo.toml')
  assert.equal(r.content, '[package]\nname = "x"\n[package.metadata]\nnote = ">=1.0.0"\n[dependencies]\na = ">=2.0.0"\nb = { version = ">=2.0.0", features = ["x"] }\n')
  assert.equal(r.applied.length, 2)
})

test('composer.json', async () => {
  const content = '{\n    "require": {\n        "php": ">=8.1",\n        "v/p": "^1.0 || ^2.0"\n    }\n}\n'
  const r = await fix(content, 'composer.json')
  assert.equal(r.content, '{\n    "require": {\n        "php": ">=8.1",\n        "v/p": "^2.0"\n    }\n}\n')
})

test('Gemfile: requirements and options, comments kept; another gem with the same text is not touched', async () => {
  const content = 'gem "pkg", ">= 1.0", require: false # note\n# gem "pkg", ">= 1.0"\n'
  const r = await fix(content, 'Gemfile')
  assert.equal(r.content, 'gem "pkg", ">= 2.0.0", require: false # note\n# gem "pkg", ">= 1.0"\n')
})

test('MSBuild: the item, not a comment with the same text', async () => {
  const content = '<Project>\n  <!-- <PackageReference Include="pkg" Version="1.0.0" /> -->\n  <PackageReference Include="pkg" Version="1.0.0" />\n</Project>\n'
  const r = await fix(content, 'app.csproj')
  assert.equal(r.content, '<Project>\n  <!-- <PackageReference Include="pkg" Version="1.0.0" /> -->\n  <PackageReference Include="pkg" Version="2.0.0" />\n</Project>\n')
})

test('SARIF: one result per declaration with known-vulnerable versions, at its line', async () => {
  const { toSarif } = await import('../dist/index.js')
  const content = 'pkg>=1.0\nother>=2.0.0\n'
  const { declared, skipped } = readManifest(content, 'requirements.txt')
  const report = await auditDeclared(declared, skipped, sources)
  const sarif = toSarif(report)
  assert.equal(sarif.version, '2.1.0')
  const results = sarif.runs[0].results
  assert.equal(results.length, 1)
  assert.equal(results[0].ruleId, 'admits-vulnerable-versions')
  assert.deepEqual(results[0].locations[0].physicalLocation, { artifactLocation: { uri: 'requirements.txt' }, region: { startLine: 1 } })
  assert.match(results[0].message.text, /pkg>=2\.0\.0/)
})

test('pyproject.toml: Poetry constraints', async () => {
  const content = '[tool.poetry.dependencies]\npython = "^3.10"\npkg = "^1.0"\nother = { version = ">=1.0", optional = true }\n'
  const r = await fix(content, 'pyproject.toml')
  assert.equal(r.content, '[tool.poetry.dependencies]\npython = "^3.10"\npkg = "^1.0"\nother = { version = ">=2.0.0", optional = true }\n')
})

test('go.mod: single-line and block requirements; a comment with the same text is not touched', async () => {
  const content = 'module x\n\n// was: example.com/m v1.0.0\nrequire example.com/m v1.0.0\nrequire (\n\texample.com/n v1.0.0 // indirect\n)\n'
  const goSources = { versions: async () => ['v1.0.0', 'v1.5.0', 'v2.0.0', 'v2.1.0'].map((version) => ({ version })), advisories: sources.advisories }
  const { declared, skipped } = readManifest(content, 'go.mod')
  const report = await auditDeclared(declared, skipped, goSources)
  const r = applyFixes(content, 'go.mod', report.findings)
  assert.equal(r.content, 'module x\n\n// was: example.com/m v1.0.0\nrequire example.com/m v2.0.0\nrequire (\n\texample.com/n v2.0.0 // indirect\n)\n')
})

test('mix.exs: aligned and multi-line tuples', async () => {
  const content = 'defp deps do\n  [\n    {:pkg,   ">= 1.0.0"},\n    {:other,\n     ">= 1.0.0", only: :test}\n  ]\nend\n'
  const r = await fix(content, 'mix.exs')
  assert.equal(r.content, 'defp deps do\n  [\n    {:pkg,   ">= 2.0.0"},\n    {:other,\n     ">= 2.0.0", only: :test}\n  ]\nend\n')
})
