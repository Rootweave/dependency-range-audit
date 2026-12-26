import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, writeFileSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { runCli, withExtraAdvisories } from '../dist/index.js'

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

test('a directory argument stands for the manifests in its tree', async () => {
  const { mkdirSync } = await import('node:fs')
  const cwd = mkdtempSync(join(tmpdir(), 'dra-tree-'))
  for (const d of ['repo/app', 'repo/node_modules/x', 'repo/.venv', 'repo/lib']) mkdirSync(join(cwd, d), { recursive: true })
  writeFileSync(join(cwd, 'repo/app/requirements-dev.txt'), 'pkg>=1.0\n')
  writeFileSync(join(cwd, 'repo/node_modules/x/package.json'), '{"dependencies": {"p": "^1.0.0"}}')
  writeFileSync(join(cwd, 'repo/.venv/pyproject.toml'), '[project]\ndependencies = ["pkg>=1.0"]\n')
  writeFileSync(join(cwd, 'repo/lib/Pipfile'), '[packages]\npkg = "*"\n')
  writeFileSync(join(cwd, 'repo/README.md'), '')
  const { findManifests } = await import('../dist/index.js')
  assert.deepEqual(findManifests(join(cwd, 'repo'), 'repo'), ['repo/app/requirements-dev.txt', 'repo/lib/Pipfile'])
  const out = []
  const code = await runCli(['--fix', 'repo'], { sources, cwd, out: (l) => out.push(l), err: () => {} })
  assert.equal(code, 1)
  assert.equal(readFileSync(join(cwd, 'repo/lib/Pipfile'), 'utf8'), '[packages]\npkg = ">=2.0.0"\n')
  assert.equal(readFileSync(join(cwd, 'repo/app/requirements-dev.txt'), 'utf8'), 'pkg>=2.0.0\n')
})

test('review 6: a broken manifest does not stop the others; files given twice are read once', async () => {
  const r = await run({ 'requirements.txt': 'pkg>=1.0\n', 'pyproject.toml': 'not toml [' }, ['.', 'requirements.txt'])
  assert.equal(r.code, 2)
  // Text mode lists the error once, in the report; with --json it also goes to stderr.
  assert.equal(r.err, '')
  assert.match(r.out, /pyproject\.toml\n {2}error: /)
  assert.match(r.out, /1 range audited/)
  const j = await run({ 'requirements.txt': 'pkg>=1.0\n', 'pyproject.toml': 'not toml [' }, ['--json', '.'])
  assert.match(j.err, /^pyproject\.toml: /)
  assert.equal(JSON.parse(j.out).unreadable[0].file, 'pyproject.toml')
})

test('--ignore (ids and aliases) and --skip-dev', async () => {
  const withAlias = { ...sources, advisories: async (ecosystem, name) => (await sources.advisories(ecosystem, name)).map((r) => ({ ...r, aliases: ['CVE-2026-1'] })) }
  const cwd = mkdtempSync(join(tmpdir(), 'dra-ign-'))
  writeFileSync(join(cwd, 'package.json'), '{"dependencies": {"p": "^1.0.0 || ^2.0.0"}, "devDependencies": {"d": "^1.0.0 || ^2.0.0"}}')
  const go = async (argv) => {
    const out = []
    const code = await runCli(argv, { sources: withAlias, cwd, out: (l) => out.push(l), err: () => {} })
    return { code, out: out.join('\n') }
  }
  assert.equal((await go(['package.json'])).code, 1)
  assert.equal((await go(['--ignore', 'cve-2026-1', 'package.json'])).code, 0)
  assert.equal((await go(['--ignore=GHSA-p,GHSA-d', 'package.json'])).code, 0)
  assert.equal((await go(['--ignore=GHSA-p', 'package.json'])).code, 1)
  const dev = await go(['--skip-dev', '--ignore=GHSA-p', 'package.json'])
  assert.equal(dev.code, 0)
  assert.match(dev.out, /1 range audited/)
  assert.equal((await go(['--ignore'])).code, 2)
})

test('review 7: --ignore without manifests, --ignore lists, --, dev groups in Gemfiles, unreadable manifests in the summary', async () => {
  const cwd = mkdtempSync(join(tmpdir(), 'dra-r7-'))
  writeFileSync(join(cwd, 'requirements.txt'), 'pkg>=1.0\n')
  writeFileSync(join(cwd, 'Gemfile'), 'gem "a", ">= 1.0"\ngroup :development, :test do\n  gem "b", ">= 1.0"\nend\ngem "c", ">= 1.0", group: :test\n')
  writeFileSync(join(cwd, '-odd.txt'), 'pkg>=2.0\n')
  const go = async (argv) => {
    const out = []
    const code = await runCli(argv, { sources, cwd, out: (l) => out.push(l), err: () => {} })
    return { code, out: out.join('\n') }
  }
  assert.equal((await go(['--ignore', 'GHSA-pkg'])).code, 1, 'the manifests of the directory are still audited (Gemfile)')
  assert.equal((await go(['--ignore', 'GHSA-pkg, GHSA-a, GHSA-b, GHSA-c'])).code, 0)
  assert.equal((await go(['--ignore', '--json'])).code, 2)
  assert.equal((await go(['--', '-odd.txt'])).code, 0)
  const dev = await go(['--skip-dev', 'Gemfile'])
  assert.match(dev.out, /1 range audited/)
  writeFileSync(join(cwd, 'pyproject.toml'), 'broken [')
  const broken = await go(['requirements.txt', 'pyproject.toml'])
  assert.equal(broken.code, 2)
  assert.match(broken.out, /pyproject\.toml\n {2}error: Invalid TOML document[^\n]*\n\n1 range audited, 1 admits known-vulnerable versions, 0 declarations skipped, 1 error\./)
})

test('--python for requirements files', async () => {
  const py = { ...sources, versions: async () => versions.map((v) => ({ ...v, platform: v.version >= '2' ? '>=3.10' : '>=3.6' })) }
  const cwd = mkdtempSync(join(tmpdir(), 'dra-py-'))
  writeFileSync(join(cwd, 'requirements.txt'), 'pkg>=1.0\n')
  const out = []
  await runCli(['--python', '>=3.8', 'requirements.txt'], { sources: py, cwd, out: (l) => out.push(l), err: () => {} })
  assert.match(out.join('\n'), /smallest safe lower bound: 2\.0\.0 \(Requires-Python >=3\.10; drops Python 3\.8, 3\.9, which the project supports\)/)
  assert.match(out.join('\n'), /no safe lower bound keeps every Python version the project supports/)
  assert.equal(await runCli(['--python', 'nonsense', 'requirements.txt'], { sources: py, cwd, out: () => {}, err: () => {} }), 2)
})

test('package URLs: the declarations of a published release', async () => {
  const { parsePackageUrl } = await import('../dist/index.js')
  assert.deepEqual(parsePackageUrl('pkg:pypi/django@5.0'), { type: 'pypi', name: 'django', version: '5.0' })
  assert.deepEqual(parsePackageUrl('pkg:npm/%40babel/core'), { type: 'npm', name: '@babel/core', version: null })
  assert.deepEqual(parsePackageUrl('pkg:composer/laravel/framework@v11.0.0'), { type: 'composer', name: 'laravel/framework', version: 'v11.0.0' })
  assert.equal(parsePackageUrl('pkg:maven/a/b@1'), null)
  assert.equal(parsePackageUrl('pkg:pypi/a/b'), null)
  const readPublished = async (ref) => ({
    declared: [{ ecosystem: 'PyPI', name: 'pkg', range: '>=1.0', file: `pkg:pypi/${ref.name}@1`, section: 'Requires-Dist', line: 0, text: 'pkg>=1.0', withRange: (r) => `pkg${r}` }],
    skipped: []
  })
  const out = []
  const code = await runCli(['pkg:pypi/lib'], { sources, readPublished, cwd: tmpdir(), out: (l) => out.push(l), err: () => {} })
  assert.equal(code, 1)
  assert.match(out.join('\n'), /pkg:pypi\/lib@1 \[Requires-Dist\] pkg>=1\.0/)
  assert.equal(await runCli(['pkg:maven/a/b'], { sources, readPublished, cwd: tmpdir(), out: () => {}, err: () => {} }), 2)
})

test('review 9: package URL parsing and published metadata', async () => {
  const { parsePackageUrl, readPublished } = await import('../dist/index.js')
  assert.deepEqual(parsePackageUrl('pkg:npm/@babel/core@7.0.0'), { type: 'npm', name: '@babel/core', version: '7.0.0' })
  assert.deepEqual(parsePackageUrl('PKG://pypi/django/'), { type: 'pypi', name: 'django', version: null })
  for (const bad of ['pkg:pypi/django@5.0%', 'pkg:npm/express@..', 'pkg:cargo/se%2F..%2Fsyn', 'pkg:cargo/..', 'pkg:npm/babel/core', 'pkg:composer/laravel', 'pkg:pypi/django?x=1']) {
    assert.equal(parsePackageUrl(bad), null, bad)
  }
  const fake = (body) => async () => ({ ok: true, status: 200, json: async () => body, text: async () => body })
  // npm: optional dependencies once, optional peers labelled, no line numbers.
  const npmDoc = { version: '2.1.8', dependencies: { a: '^1.0.0', fsevents: '^1.2.7' }, optionalDependencies: { fsevents: '^1.2.7' }, peerDependencies: { p: '^1.0.0' }, peerDependenciesMeta: { p: { optional: true } } }
  const n = await readPublished({ type: 'npm', name: 'chokidar', version: '2.1.8' }, fake(npmDoc))
  assert.deepEqual(n.declared.map((d) => [d.section, d.name, d.line]), [['dependencies', 'a', 0], ['optionalDependencies', 'fsevents', 0], ['peerDependencies (optional)', 'p', 0]])
  // cargo: the highest version, not the last line; dev dependencies skipped.
  const index = [
    { vers: '0.10.2', yanked: false, deps: [{ name: 'x', req: '^1', kind: 'normal' }] },
    { vers: '0.8.8', yanked: false, deps: [{ name: 'y', req: '^1', kind: 'normal' }] },
    { vers: '0.11.0-alpha', yanked: false, deps: [] }
  ].map((l) => JSON.stringify(l)).join('\n')
  const c = await readPublished({ type: 'cargo', name: 'rand', version: null }, fake(index))
  assert.deepEqual(c.declared.map((d) => [d.file, d.name]), [['pkg:cargo/rand@0.10.2', 'x']])
  // PyPI: no Requires-Dist is said, not silently empty.
  const p = await readPublished({ type: 'pypi', name: 'flask', version: '0.12.2' }, fake({ info: { version: '0.12.2', requires_dist: null } }))
  assert.equal(p.declared.length, 0)
  assert.match(p.skipped[0].reason, /no dependency metadata/)
})

test('package URLs for NuGet, Go and Hex', async () => {
  const { parsePackageUrl, readPublished } = await import('../dist/index.js')
  assert.deepEqual(parsePackageUrl('pkg:golang/github.com/gin-gonic/gin@v1.9.1'), { type: 'golang', name: 'github.com/gin-gonic/gin', version: 'v1.9.1' })
  assert.deepEqual(parsePackageUrl('pkg:nuget/Newtonsoft.Json@13.0.1'), { type: 'nuget', name: 'Newtonsoft.Json', version: '13.0.1' })
  assert.deepEqual(parsePackageUrl('pkg:hex/phoenix@1.7.0'), { type: 'hex', name: 'phoenix', version: '1.7.0' })
  assert.equal(parsePackageUrl('pkg:golang/gin'), null)
  const routes = (map) => async (url) => {
    const body = map[url]
    return body === undefined ? { ok: false, status: 404 } : { ok: true, status: 200, json: async () => body, text: async () => body }
  }
  const nuget = await readPublished({ type: 'nuget', name: 'Lib', version: '1.0.0' }, routes({
    'https://api.nuget.org/v3/registration5-gz-semver2/lib/1.0.0.json': { catalogEntry: 'https://api.nuget.org/v3/catalog0/data/x.json' },
    'https://api.nuget.org/v3/catalog0/data/x.json': { dependencyGroups: [{ targetFramework: 'net8.0', dependencies: [{ id: 'Dep', range: '[1.2.0, )' }] }] }
  }))
  assert.deepEqual(nuget.declared.map((d) => [d.section, d.name, d.range]), [['dependencies (net8.0)', 'Dep', '[1.2.0, )']])
  await assert.rejects(readPublished({ type: 'nuget', name: 'Lib', version: '1.0.0' }, routes({
    'https://api.nuget.org/v3/registration5-gz-semver2/lib/1.0.0.json': { catalogEntry: 'https://example.com/x.json' }
  })), /unexpected NuGet registration data/)
  const hexRel = await readPublished({ type: 'hex', name: 'phoenix', version: '1.7.0' }, routes({
    'https://hex.pm/api/packages/phoenix/releases/1.7.0': { requirements: { jason: { requirement: '~> 1.0', optional: true }, plug: { requirement: '~> 1.14', optional: false } } }
  }))
  assert.deepEqual(hexRel.declared.map((d) => [d.section, d.name, d.range]), [['requirements (optional)', 'jason', '~> 1.0'], ['requirements', 'plug', '~> 1.14']])
  const go = await readPublished({ type: 'golang', name: 'example.com/m', version: '1.0.0' }, routes({
    'https://proxy.golang.org/example.com/m/@v/v1.0.0.info': { Version: 'v1.0.0' },
    'https://proxy.golang.org/example.com/m/@v/v1.0.0.mod': 'module example.com/m\n\nrequire example.com/dep v1.2.0\n\nreplace example.com/dep => ../dep\n'
  }))
  assert.deepEqual(go.declared.map((d) => [d.file, d.name, d.range, d.line]), [['pkg:golang/example.com/m@v1.0.0', 'example.com/dep', 'v1.2.0', 0]])
})

test('a known-malicious dependency sets exit status 1', async () => {
  const malSources = { versions: async () => [], advisories: async (e, n) => [{ id: 'MAL-2025-1', affected: [{ package: { ecosystem: e, name: n }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }] }] }] }
  const cwd = mkdtempSync(join(tmpdir(), 'dra-mal-'))
  writeFileSync(join(cwd, 'package.json'), '{"dependencies": {"bad": "^1.0.0"}}')
  const out = []
  assert.equal(await runCli(['package.json'], { sources: malSources, cwd, out: (l) => out.push(l), err: () => {} }), 1)
  assert.match(out.join('\n'), /OSV lists this package as malicious: MAL-2025-1/)
  assert.match(out.join('\n'), /1 known-malicious package,/)
})

test('review 13: a pin on a removed vulnerable version sets exit status 1', async () => {
  const src = { versions: async () => [{ version: '3.3.4' }, { version: '4.0.0' }], advisories: async (e, n) => [{ id: 'GHSA-x', affected: [{ package: { ecosystem: e, name: n }, versions: ['3.3.6'], ranges: [{ type: 'SEMVER', events: [{ introduced: '3.3.6' }, { fixed: '4.0.0' }] }] }] }] }
  const cwd = mkdtempSync(join(tmpdir(), 'dra-pin-'))
  writeFileSync(join(cwd, 'package.json'), '{"dependencies": {"event-stream": "3.3.6"}}')
  const out = []
  assert.equal(await runCli(['package.json'], { sources: src, cwd, out: (l) => out.push(l), err: () => {} }), 1)
  assert.match(out.join('\n'), /admits only versions the registry has withdrawn; the next safe version is 4\.0\.0\n/)
  assert.match(out.join('\n'), /1 declaration admits only withdrawn vulnerable versions,/)
  assert.match(out.join('\n'), /it admitted 1 known-vulnerable version the registry has since withdrawn \(removed 3\.3\.6; GHSA-x\)/)
})

test('withdrawn versions below the suggested floor get a short note; long advisory lists are cut', async () => {
  // PyPI: 1.0 vulnerable and published, 1.1 yanked and vulnerable, 2.0 safe; 2.1 yanked and vulnerable (above 2.0).
  const ids = Array.from({ length: 12 }, (_, i) => `PYSEC-${i}`)
  const mk = (yankedAbove) => ({
    versions: async () => [{ version: '1.0' }, { version: '1.1', yanked: true }, { version: '2.0' }, ...(yankedAbove ? [{ version: '2.1', yanked: true }] : [])],
    advisories: async (e, n) => ids.map((id) => ({ id, affected: [{ package: { ecosystem: e, name: n }, versions: ['1.0', '1.1', '2.1'] }] }))
  })
  const run = async (src, argv) => {
    const cwd = mkdtempSync(join(tmpdir(), 'dra-wd-'))
    writeFileSync(join(cwd, 'requirements.txt'), 'pkg>=1.0\n')
    const out = []
    const code = await runCli(argv, { sources: src, cwd, out: (l) => out.push(l), err: () => {} })
    return { code, out: out.join('\n') }
  }
  const below = await run(mk(false), ['requirements.txt'])
  assert.equal(below.code, 1)
  assert.match(below.out, /suggested: pkg>=2\.0/)
  assert.match(below.out, /the suggested range also excludes 1 known-vulnerable version the registry has since withdrawn \(yanked 1\.1\), which a lockfile from that time may hold\n/)
  assert.doesNotMatch(below.out, /since-withdrawn/)
  assert.equal(JSON.parse((await run(mk(false), ['--json', 'requirements.txt'])).out).findings[0].audit.withdrawnExcluded, true)
  assert.equal(JSON.parse((await run(mk(false), ['--sarif', 'requirements.txt'])).out).runs[0].results.filter((r) => r.ruleId === 'admitted-withdrawn-versions' && /excludes them too/.test(r.message.text)).length, 1)
  const above = await run(mk(true), ['requirements.txt'])
  assert.match(above.out, /it also admitted 2 known-vulnerable versions the registry has since withdrawn \(yanked 1\.1, 2\.1; PYSEC-0, PYSEC-1, PYSEC-10, PYSEC-11, PYSEC-2, PYSEC-3, PYSEC-4, PYSEC-5, \.\.\. \(--json lists all\)\)/)
  assert.match(above.out, /1 declaration also admitted since-withdrawn vulnerable versions,/)
  assert.match(above.out, /the suggested range still admits 1 of them: yanked 2\.1\n/)
  assert.deepEqual(JSON.parse((await run(mk(true), ['--json', 'requirements.txt'])).out).findings[0].audit.stillWithdrawn, ['2.1'])
})

test('review 14: series and per-alternative suggestions are checked against withdrawn versions', async () => {
  const live = ['1.0.0', '1.1.0', '1.3.0', '2.0.0', '2.1.0', '2.5.0'].map((version) => ({ version }))
  const records = [
    { id: 'GHSA-old1', affected: [{ package: { ecosystem: 'npm', name: 'p' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.1.0' }] }] }] },
    { id: 'GHSA-two', affected: [{ package: { ecosystem: 'npm', name: 'p' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '2.0.0' }, { fixed: '2.5.0' }] }] }] },
    { id: 'MAL-2026-1', affected: [{ package: { ecosystem: 'npm', name: 'p' }, versions: ['1.9.0'] }] }
  ]
  const cwd = mkdtempSync(join(tmpdir(), 'dra-r14-'))
  writeFileSync(join(cwd, 'package.json'), '{"dependencies": {"p": "^1.0.0 || ^2.0.0"}}')
  const out = []
  const code = await runCli(['--json', 'package.json'], { sources: { versions: async () => live, advisories: async () => records }, cwd, out: (l) => out.push(l), err: () => {} })
  assert.equal(code, 1)
  const a = JSON.parse(out.join('\n')).findings[0].audit
  assert.equal(a.rewritten, '^2.5.0')
  assert.equal(a.withdrawnExcluded, true)
  // "^1.1.0 || ^2.5.0" would admit the withdrawn 1.9.0: not offered.
  assert.equal(a.perAlternative, null)
  assert.deepEqual(a.seriesFloors.map((s) => [s.series, s.stillWithdrawn]), [['1.1', ['1.9.0']]])
})

test('review 15: no arguments find what "." finds in the directory; --version; --json with --sarif; --skip-dev count', async () => {
  const none = await run({ 'requirements-dev.txt': 'pkg>=2.0\n', 'requirements.in': 'other>=2.0\n', 'gems.rb': "gem 'rack', '>= 2.0'\n" }, [])
  assert.equal(none.code, 0)
  assert.match(none.out, /3 ranges audited/)
  const version = await run({}, ['--version'])
  assert.equal(version.code, 0)
  assert.match(version.out, /^\d+\.\d+\.\d+/)
  assert.equal((await run({ 'requirements.txt': 'pkg>=2.0\n' }, ['--json', '--sarif'])).code, 2)
  const dev = await run({ 'package.json': '{"dependencies": {"a": "^2.0.0"}, "devDependencies": {"b": "^2.0.0", "c": "^2.0.0"}}' }, ['--skip-dev'])
  assert.match(dev.out, /1 range audited, .* 2 development declarations left out \(--skip-dev\)/)
})

test('--cve-records: advisories from @rootweave/cve-package-advisories added per package', async () => {
  const cwd = mkdtempSync(join(tmpdir(), 'dra-cpa-'))
  writeFileSync(join(cwd, 'package.json'), '{"dependencies": {"clean": "^2.0.0"}}')
  const live = ['2.0.0', '2.1.0', '2.2.0'].map((version) => ({ version }))
  const src = { versions: async () => live, advisories: async () => [] }
  const extra = { id: 'CVEPKG-2026-1', aliases: ['CVE-2026-1'], affected: [{ package: { ecosystem: 'npm', name: 'clean' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '2.1.0' }] }] }] }
  const cpa = { advisoriesFor: (e, n) => (e === 'npm' && n === 'clean' ? [extra] : []) }
  const run = async (argv, load) => { const out = []; const err = []; const code = await runCli(argv, { sources: src, cwd, out: (l) => out.push(l), err: (l) => err.push(l), loadCveRecords: load }); return { code, out: out.join('\n'), err: err.join('\n') } }
  const without = await run(['package.json'], async () => cpa)
  assert.equal(without.code, 0)
  const withIt = await run(['package.json', '--cve-records'], async () => cpa)
  assert.equal(withIt.code, 1)
  assert.match(withIt.out, /CVEPKG-2026-1/)
  assert.match(withIt.out, /suggested: "clean": "\^2\.1\.0"/)
  const missing = await run(['package.json', '--cve-records'], async () => { throw new Error('Cannot find package') })
  assert.equal(missing.code, 2)
  assert.match(missing.err, /npm install @rootweave\/cve-package-advisories/)
  // The same record from OSV is not added twice.
  const both = withExtraAdvisories({ versions: src.versions, advisories: async () => [extra] }, () => [extra])
  assert.equal((await both.advisories('npm', 'clean')).length, 1)
})

test('review 16: stale extra records give way to OSV by alias; a broken optional package is an error', async () => {
  const osvRecord = { id: 'GHSA-xxxx', aliases: ['CVE-2026-1'], affected: [{ package: { ecosystem: 'npm', name: 'p' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.2.0' }] }] }] }
  const stale = { id: 'CVEPKG-2026-1', aliases: ['CVE-2026-1'], affected: [{ package: { ecosystem: 'npm', name: 'p' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.4.0' }] }] }] }
  const src = withExtraAdvisories({ versions: async () => [], advisories: async () => [osvRecord] }, () => [stale])
  assert.deepEqual((await src.advisories('npm', 'p')).map((r) => r.id), ['GHSA-xxxx'])
  const cwd = mkdtempSync(join(tmpdir(), 'dra-cpa2-'))
  writeFileSync(join(cwd, 'package.json'), '{"dependencies": {"p": "^1.0.0"}}')
  const run = async (load) => { const err = []; const code = await runCli(['package.json', '--cve-records'], { sources: { versions: async () => [{ version: '1.0.0' }], advisories: async () => [] }, cwd, out: () => {}, err: (l) => err.push(l), loadCveRecords: load }); return { code, err: err.join('\n') } }
  const noFn = await run(async () => ({}))
  assert.equal(noFn.code, 2)
  assert.match(noFn.err, /cannot be used \(it has no advisoriesFor\(\)\)/)
  const corrupt = await run(async () => ({ advisoriesFor: () => { throw new SyntaxError('Unexpected token in JSON') } }))
  assert.equal(corrupt.code, 2)
  assert.match(corrupt.err, /Unexpected token/)
  const broken = await run(async () => { throw new TypeError('x is not a function') })
  assert.match(broken.err, /could not be loaded \(x is not a function\)/)
})
