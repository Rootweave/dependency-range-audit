import { test } from 'node:test'
import assert from 'node:assert/strict'
import { auditRange, distinctAdvisories, pypi, npm, cargo, rangeContains, affects, packagist } from '../dist/index.js'

const pub = (...vs) => vs.map((version) => (typeof version === 'string' ? { version } : version))
const record = (id, ecosystem, name, events, extra = {}) => ({ id, affected: [{ package: { ecosystem, name }, ranges: [{ type: 'ECOSYSTEM', events }] }], ...extra })

test('OSV range evaluation', () => {
  const r = { type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1.2' }, { introduced: '2.0' }, { last_affected: '2.1' }] }
  const c = pypi.compare
  assert.equal(rangeContains(r, '1.1', c), true)
  assert.equal(rangeContains(r, '1.2', c), false)
  assert.equal(rangeContains(r, '2.1', c), true)
  assert.equal(rangeContains(r, '2.2', c), false)
  assert.equal(rangeContains({ type: 'GIT', events: [{ introduced: '0' }] }, '1.0', c), false)
  assert.equal(rangeContains({ type: 'ECOSYSTEM', events: [{ introduced: 'not a version' }] }, '1.0', c), null)
  const options = { ecosystem: 'PyPI', name: 'Foo_Bar', normalizeName: pypi.normalizeName, compare: c, same: pypi.same }
  assert.equal(affects(record('X', 'PyPI', 'foo-bar', [{ introduced: '0' }]), '1.0', options), true)
  assert.equal(affects(record('X', 'PyPI', 'foo-bar', [{ introduced: '0' }], { withdrawn: '2024-01-01T00:00:00Z' }), '1.0', options), false)
  assert.equal(affects(record('X', 'npm', 'foo-bar', [{ introduced: '0' }]), '1.0', options), false)
  assert.equal(affects({ id: 'Y', affected: [{ package: { ecosystem: 'PyPI', name: 'foo-bar' }, versions: ['1.0.0'] }] }, '1.0', options), true)
})

test('raise-floor: the smallest admitted version above every vulnerable one, rewritten in place', () => {
  const versions = pub('1.0', '1.1', '1.2', '1.3', '2.0', '2.1')
  const records = [record('A', 'PyPI', 'pkg', [{ introduced: '0' }, { fixed: '1.2' }]), record('B', 'PyPI', 'pkg', [{ introduced: '1.3' }, { fixed: '2.0' }])]
  const a = auditRange(pypi, 'pkg', '>=1.0,<3', versions, records)
  assert.equal(a.status, 'raise-floor')
  assert.deepEqual(a.vulnerable.map((v) => v.version), ['1.0', '1.1', '1.3'])
  assert.equal(a.safeFloor, '2.0', 'a vulnerability that comes back in 1.3 moves the floor past it')
  assert.equal(a.rewritten, '>=2.0,<3')
  assert.equal(auditRange(pypi, 'pkg', '', versions, records).rewritten, '>=2.0')
  assert.equal(auditRange(pypi, 'pkg', '<3', versions, records).rewritten, '<3,>=2.0')
  assert.equal(auditRange(pypi, 'pkg', '~=1.0', pub('1.0', '1.1', '1.2', '2.0'), records.slice(0, 1)).rewritten, '~=1.2')
})

test('no-safe-version and no-versions', () => {
  const versions = pub('1.0', '1.1', '2.0', '2.1')
  const records = [record('A', 'PyPI', 'pkg', [{ introduced: '0' }, { fixed: '2.1' }])]
  const a = auditRange(pypi, 'pkg', '==1.*', versions, records)
  assert.equal(a.status, 'no-safe-version')
  assert.equal(a.nextSafeOutside, '2.1')
  assert.equal(auditRange(pypi, 'pkg', '>=3', versions, records).status, 'no-versions')
  assert.equal(auditRange(pypi, 'pkg', '>=2.1', versions, records).status, 'ok')
})

test('yanked releases are admitted only if nothing else matches', () => {
  const versions = pub('1.0', { version: '1.1', yanked: true }, '1.2')
  const records = [record('A', 'PyPI', 'pkg', [{ introduced: '1.1' }, { fixed: '1.2' }])]
  assert.equal(auditRange(pypi, 'pkg', '>=1.0', versions, records).status, 'ok')
  assert.equal(auditRange(pypi, 'pkg', '==1.1', versions, records).status, 'no-safe-version')
})

test('npm: caret, tilde, x-ranges, hyphen ranges and alternatives keep their form', () => {
  const versions = pub('1.0.0', '1.2.0', '1.2.5', '1.3.0', '2.0.0', '2.1.0', '3.0.0-beta.1')
  const records = [{ id: 'A', affected: [{ package: { ecosystem: 'npm', name: 'p' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.2.5' }] }] }] }]
  const floor = (range) => auditRange(npm, 'p', range, versions, records)
  assert.equal(floor('^1.0.0').rewritten, '^1.2.5')
  assert.equal(floor('~1.2.0').rewritten, '~1.2.5')
  assert.equal(floor('1.x').rewritten, '^1.2.5')
  assert.equal(floor('1.0.0 - 1.3.0').rewritten, '1.2.5 - 1.3.0')
  assert.equal(floor('>=1.0.0 <2.0.0').rewritten, '>=1.2.5 <2.0.0')
  assert.equal(floor('*').rewritten, '>=1.2.5')
  assert.equal(floor('^1.0.0 || ^2.0.0').rewritten, '^1.2.5 || ^2.0.0')
  assert.equal(floor('1.0.0').status, 'no-safe-version')
  const later = [{ id: 'B', affected: [{ package: { ecosystem: 'npm', name: 'p' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '2.0.0' }] }] }] }]
  assert.equal(auditRange(npm, 'p', '^1.0.0 || ^2.0.0', versions, later).rewritten, '^2.0.0', 'an alternative below the floor is dropped')
})

test('aliases are counted once', () => {
  const records = [{ id: 'GHSA-1', aliases: ['CVE-1'] }, { id: 'PYSEC-1', aliases: ['CVE-1'] }, { id: 'PYSEC-2' }]
  assert.deepEqual(distinctAdvisories(['GHSA-1', 'PYSEC-1', 'PYSEC-2'], records), ['GHSA-1', 'PYSEC-2'])
})

test('review 1, F2: a PyPI rewrite never adds or removes a pre-release clause', () => {
  const records = [record('A', 'PyPI', 'pkg', [{ introduced: '2.0a1' }, { fixed: '2.0b1' }])]
  const a = auditRange(pypi, 'pkg', '>=1.5', pub('1.0', '2.0a1', '2.0b1'), records)
  assert.equal(a.safeFloor, '2.0b1')
  assert.equal(a.rewritten, null)
  const b = auditRange(pypi, 'pkg', '>=1.0rc1,<2', pub('1.0rc1', '1.0', '1.1'), [record('B', 'PyPI', 'pkg', [{ introduced: '0' }, { fixed: '1.1' }])])
  assert.equal(b.rewritten, '>=1.0rc1,<2,>=1.1')
})

test('review 1, F4: yanked releases as pip treats them', () => {
  const none = []
  assert.deepEqual(auditRange(pypi, 'pkg', '>=1.0', pub('0.9', { version: '1.0', yanked: true }), none).admitted, [])
  assert.deepEqual(auditRange(pypi, 'pkg', '>=1.0', pub({ version: '1.0', yanked: true }, '1.1rc1'), none).admitted, [])
  assert.deepEqual(auditRange(pypi, 'pkg', '==1.0', pub({ version: '1.0', yanked: true }, '1.1'), none).admitted, ['1.0'])
})

test('review 1, F5: a trailing comma does not end up doubled', () => {
  const records = [record('A', 'PyPI', 'pkg', [{ introduced: '0' }, { fixed: '1.2' }])]
  assert.equal(auditRange(pypi, 'pkg', '<3,', pub('1.0', '1.2', '2.0'), records).rewritten, '<3,>=1.2')
})

test('review 1, F7: npm alternatives with pre-releases above the floor are kept', () => {
  const records = [{ id: 'A', affected: [{ package: { ecosystem: 'npm', name: 'p' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.1.1' }] }] }] }]
  const a = auditRange(npm, 'p', '1.2.0-beta.1 || >1.0.1 <1.2.2', pub('1.0.2', '1.1.0', '1.1.1', '1.2.1'), records)
  assert.equal(a.rewritten, '1.2.0-beta.1 || >=1.1.1 <1.2.2')
})

test('review 1, F10: a null range is reported as unevaluated', () => {
  const a = auditRange(pypi, 'pkg', '', pub('1.0'), [{ id: 'X', affected: [{ package: { ecosystem: 'PyPI', name: 'pkg' }, ranges: [null] }] }])
  assert.deepEqual(a.unevaluated, ['X'])
})

test('series floors: an older release series can be made safe on its own', () => {
  const versions = pub('5.2', '5.2.1', '5.2.2', '6.0', '6.0.1', '6.1', '6.1.1')
  const records = [
    record('A', 'PyPI', 'django', [{ introduced: '5.2' }, { fixed: '5.2.2' }, { introduced: '6.0' }, { fixed: '6.0.1' }]),
    record('B', 'PyPI', 'django', [{ introduced: '6.1' }, { fixed: '6.1.1' }])
  ]
  const a = auditRange(pypi, 'django', '>=5.2', versions, records)
  assert.equal(a.safeFloor, '6.1.1')
  assert.deepEqual(a.seriesFloors.map((s) => [s.series, s.floor, s.rewritten, s.stillVulnerable]), [
    ['5.2', '5.2.2', '>=5.2.2', ['6.0', '6.1']],
    ['6.0', '6.0.1', '>=6.0.1', ['6.1']]
  ])
  const n = auditRange(npm, 'p', '>=1.0.0', pub('1.0.0', '1.0.1', '2.0.0', '2.0.1'),
    [{ id: 'A', affected: [{ package: { ecosystem: 'npm', name: 'p' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.0.1' }, { introduced: '2.0.0' }, { fixed: '2.0.1' }] }] }] }])
  assert.deepEqual(n.seriesFloors.map((s) => [s.series, s.floor]), [['1.0', '1.0.1']])
})

test('crates.io: Cargo requirements keep their form', () => {
  const versions = pub('0.9.0', '1.0.0', '1.2.0', '1.2.5', { version: '1.2.6', yanked: true }, '1.3.0', '2.0.0', '1.4.0-rc.1')
  const records = [{ id: 'A', affected: [{ package: { ecosystem: 'crates.io', name: 'c' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0.0.0-0' }, { fixed: '1.2.5' }] }] }] }]
  const floor = (range) => auditRange(cargo, 'c', range, versions, records)
  assert.equal(floor('1.0').rewritten, '1.2.5')
  assert.equal(floor('^1.0.0').rewritten, '^1.2.5')
  assert.equal(floor('~1.2').rewritten, '~1.2.5')
  assert.equal(floor('1.*').rewritten, '^1.2.5')
  assert.equal(floor('>=0.9, <2').rewritten, '>=1.2.5, <2')
  assert.equal(floor('*').rewritten, '>=1.2.5')
  assert.deepEqual(floor('1.0').admitted, ['1.0.0', '1.2.0', '1.2.5', '1.3.0'], 'yanked versions and pre-releases are not admitted')
  assert.equal(floor('=1.2.0').status, 'no-safe-version')
  // 0.x caret ranges stay within their minor version: ^0.9 cannot become ^1.2.5.
  assert.equal(floor('0.9').status, 'no-safe-version')
})

test('review 2: Cargo bounds at u64::MAX, build metadata, npm pre-release floors and collapsed ranges', () => {
  const none = []
  assert.doesNotThrow(() => cargo.raiseFloor('>=1, <=18446744073709551615', '1.5.0', pub('1.0.0', '1.5.0')))
  assert.equal(cargo.raiseFloor('~0.16', '0.16.2+1.7.2', pub('0.16.1+1.7.1', '0.16.2+1.7.2')), '~0.16.2')
  assert.equal(npm.raiseFloor('>=0.9.0 || 1.0.0-rc.1', '1.0.0-rc.1', pub('0.9.0', '0.9.1', '1.0.0-rc.1', '1.0.0')), null)
  const r = npm.raiseFloor('2.0.0-beta.1 || *', '1.2.0', pub('1.0.0', '1.2.0', '1.3.0'))
  assert.ok(r === null || !npm.admitted(r, pub('2.0.0-beta.1')).includes('2.0.0-beta.1'))
  assert.deepEqual(none, [])
})

test('review 2: PyPI series pad the release; dominated series floors are dropped', () => {
  const records = [record('A', 'PyPI', 'p', [{ introduced: '1.0' }, { fixed: '1.1' }]), record('B', 'PyPI', 'p', [{ introduced: '2.0.1' }, { fixed: '3.0' }])]
  const a = auditRange(pypi, 'p', '>=1', pub('1.0', '1.1', '2', '2.0.1', '2.1', '3.0'), records)
  assert.deepEqual(a.seriesFloors.map((s) => [s.series, s.floor]), [['1.1', '1.1']])
  const b = auditRange(pypi, 'p', '>=1.0', pub('1.0.0', '1.1.0', '1.2.0', '1.3.0', '1.4.0'),
    [record('A', 'PyPI', 'p', [{ introduced: '1.0.0' }, { fixed: '1.1.0' }]), record('B', 'PyPI', 'p', [{ introduced: '1.3.0' }, { fixed: '1.4.0' }])])
  assert.deepEqual(b.seriesFloors.map((s) => s.floor), ['1.1.0'])
})

test('Packagist: Composer constraints keep their form; only stable releases are admitted', async () => {
  const { packagist } = await import('../dist/index.js')
  const versions = pub('v1.0.0', 'v1.2.0', 'v1.2.5', 'v1.3.0-beta1', 'v1.3.0', 'v2.0.0', 'v2.1.0')
  const records = [record('A', 'Packagist', 'v/p', [{ introduced: '0' }, { fixed: '1.2.5' }])]
  const floor = (range) => auditRange(packagist, 'v/p', range, versions, records)
  assert.deepEqual(floor('^1.0').admitted, ['v1.0.0', 'v1.2.0', 'v1.2.5', 'v1.3.0'])
  assert.equal(floor('^1.0').rewritten, '^1.2.5')
  assert.equal(floor('~1.2.0').rewritten, '~1.2.5')
  assert.equal(floor('1.*').rewritten, '^1.2.5')
  assert.equal(floor('>=1.0 <2.0').rewritten, '>=1.2.5 <2.0')
  assert.equal(floor('1.0.0 - 1.3.0').rewritten, '1.2.5 - 1.3.0')
  assert.equal(floor('^1.0 || ^2.0').rewritten, '^1.2.5 || ^2.0')
  assert.equal(floor('~1.0').rewritten, '^1.2.5', '~1.0 is >=1.0 <2.0; ~1.2.5 would be <1.3')
})

test('RubyGems: requirements gain or replace a ">=" requirement; pre-releases only when named', async () => {
  const { rubygems } = await import('../dist/index.js')
  const versions = pub('1.0.0', '1.2.0', '1.2.5', '1.3.0.rc1', '1.3.0', '2.0.0')
  const records = [record('A', 'RubyGems', 'g', [{ introduced: '0' }, { fixed: '1.2.5' }])]
  const floor = (range) => auditRange(rubygems, 'g', range, versions, records)
  assert.deepEqual(floor('~> 1.0').admitted, ['1.0.0', '1.2.0', '1.2.5', '1.3.0'])
  assert.equal(floor('~> 1.0').rewritten, '~> 1.0, >= 1.2.5')
  assert.equal(floor('>= 1.0, < 2').rewritten, '>= 1.2.5, < 2')
  assert.equal(floor('').rewritten, '>= 1.2.5')
  assert.equal(floor('~> 1.2.0').rewritten, '~> 1.2.0, >= 1.2.5')
  assert.equal(floor('= 1.2.0').status, 'no-safe-version')
})

test('review 4: Bundler falls back to pre-releases when no release matches', async () => {
  const { rubygems } = await import('../dist/index.js')
  assert.deepEqual(auditRange(rubygems, 'g', '>= 2.1', pub('2.0.0', '3.0.0.beta'), []).admitted, ['3.0.0.beta'])
  assert.deepEqual(auditRange(rubygems, 'g', '', pub('0.1.0.pre'), []).admitted, ['0.1.0.pre'])
  assert.deepEqual(auditRange(rubygems, 'g', '>= 2.0', pub('2.0.0', '3.0.0.beta'), []).admitted, ['2.0.0'])
})

test('review 3: Composer root stability, branches in alternatives, flags and aliases, long constraints', async () => {
  const { packagist, readComposerJson } = await import('../dist/index.js')
  const { parseConstraints } = await import('../dist/composer/constraint.js')
  const versions = pub('1.0.0-RC1', '1.0.0', '2.0.0', '2.1.0-beta1')
  assert.deepEqual(auditRange(packagist, 'v/p', '1.0.0-RC1', versions, []).admitted, ['1.0.0-RC1'])
  assert.deepEqual(auditRange(packagist, 'v/p', '^2.0@beta', versions, []).admitted, ['2.0.0', '2.1.0-beta1'])
  assert.deepEqual(auditRange(packagist, 'v/p', '^2.0', versions, [], { minimumStability: 'beta' }).admitted, ['2.0.0', '2.1.0-beta1'])
  // Composer infers the stability dev from a requirement that names a dev branch.
  assert.deepEqual(auditRange(packagist, 'v/p', '^1.0 || dev-main', versions, []).admitted, ['1.0.0-RC1', '1.0.0'])
  assert.deepEqual(auditRange(packagist, 'v/p', '^1.0 || ^2.0', versions, []).admitted, ['1.0.0', '2.0.0'])
  assert.equal(packagist.raiseFloor('>=1.0@dev', '1.0.0', versions), null, 'flags are not dropped by a rewrite')
  assert.doesNotThrow(() => parseConstraints('>= 2.0@dev'))
  assert.doesNotThrow(() => parseConstraints('>= 1.0 as 2.0'))
  assert.throws(() => parseConstraints('^1.0' + ' '.repeat(2000) + '|| ^2.0'))
  assert.equal(packagist.series('1.01.5'), packagist.series('1.1.0'))
  const { declared, skipped } = readComposerJson(JSON.stringify({ 'minimum-stability': 'dev', require: { 'a/b': 'dev-main', 'c/d': '^1.0 || dev-main' } }), 'composer.json')
  assert.deepEqual(declared.map((d) => [d.name, d.context]), [['c/d', { minimumStability: 'dev' }]])
  assert.equal(skipped.length, 1)
})

test('NuGet: lower bounds and bracket ranges; pre-releases only when a bound names one', async () => {
  const { nuget } = await import('../dist/index.js')
  const versions = pub('1.0.0', '1.2.0', '1.2.5', '1.3.0-beta', '1.3.0', '2.0.0')
  const records = [record('A', 'NuGet', 'P', [{ introduced: '0' }, { fixed: '1.2.5' }])]
  const floor = (range) => auditRange(nuget, 'p', range, versions, records)
  assert.deepEqual(floor('1.0.0').admitted, ['1.0.0', '1.2.0', '1.2.5', '1.3.0', '2.0.0'])
  assert.equal(floor('1.0.0').rewritten, '1.2.5')
  assert.equal(floor('[1.0.0, 2.0.0)').rewritten, '[1.2.5, 2.0.0)')
  assert.equal(floor('[1.0.0]').status, 'no-safe-version')
  assert.equal(floor('1.*').rewritten, null, 'floating ranges are not rewritten')
  assert.deepEqual(floor('[1.0.0-alpha, 2.0.0)').admitted, ['1.0.0', '1.2.0', '1.2.5', '1.3.0-beta', '1.3.0'])
})

test('review 5: a floating NuGet range is audited on the versions it resolves to; more floating forms', async () => {
  const { nuget } = await import('../dist/index.js')
  const { parseNuGetRange } = await import('../dist/nuget/version.js')
  const a = auditRange(nuget, 'p', '1.*', pub('1.0.0', '1.5.0', '2.0.0', '3.0.0'), [record('A', 'NuGet', 'p', [{ introduced: '2.0.0' }])])
  assert.deepEqual(a.admitted, ['1.0.0', '1.5.0'])
  assert.equal(a.status, 'ok')
  for (const ok of ['*-rc*', '1.*-beta*', '[*-rc*, 2.0)', '[ 1.*, 2.0)']) assert.notEqual(parseNuGetRange(ok), null, ok)
  for (const bad of ['1.0.0.0.*', '1.0.0-01*', '2147483648.*']) assert.equal(parseNuGetRange(bad), null, bad)
})

test('Poetry constraints as PEP 440 alternatives; rewrites keep the Poetry form', async () => {
  const { poetry } = await import('../dist/index.js')
  const { poetryToPep440 } = await import('../dist/pypi/poetry.js')
  assert.deepEqual(poetryToPep440('^1.2.3'), ['>=1.2.3,<2'])
  assert.deepEqual(poetryToPep440('^0.2.3'), ['>=0.2.3,<0.3'])
  assert.deepEqual(poetryToPep440('^0.0.3'), ['>=0.0.3,<0.0.4'])
  assert.deepEqual(poetryToPep440('~1.2'), ['>=1.2,<1.3'])
  assert.deepEqual(poetryToPep440('~1'), ['>=1,<2'])
  assert.deepEqual(poetryToPep440('1.2.*'), ['==1.2.*'])
  assert.deepEqual(poetryToPep440('>=1,<2 || ^3'), ['>=1,<2', '>=3,<4'])
  assert.deepEqual(poetryToPep440('1.2'), ['==1.2'])
  assert.deepEqual(poetryToPep440('*'), [''])
  const versions = pub('1.0.0', '1.2.0', '1.2.5', '1.3.0', '2.0.0', '3.0.0')
  const records = [record('A', 'PyPI', 'p', [{ introduced: '0' }, { fixed: '1.2.5' }])]
  const floor = (range) => auditRange(poetry, 'p', range, versions, records)
  assert.equal(floor('^1.0').rewritten, '^1.2.5')
  assert.equal(floor('~1.2').rewritten, '~1.2.5')
  assert.equal(floor('>=1.0,<3').rewritten, '>=1.2.5,<3')
  assert.equal(floor('*').rewritten, '>=1.2.5')
  assert.equal(floor('^1.0 || ^2.0').rewritten, '^1.2.5 || ^2.0')
  assert.equal(floor('1.2.*').rewritten, '1.2.*,>=1.2.5')
})

test('review 6: Poetry selection (stable first, allow-prereleases, yanked), <> rejected, rewrites keep upper bounds', async () => {
  const { poetry } = await import('../dist/index.js')
  const { poetryToPep440 } = await import('../dist/pypi/poetry.js')
  const pre = record('A', 'PyPI', 'p', [{ introduced: '1.1b1' }, { fixed: '1.1' }])
  assert.deepEqual(auditRange(poetry, 'p', '>=1.0b1', pub('0.9', '1.0b1', '1.0', '1.1b1'), [pre]).admitted, ['1.0'])
  assert.deepEqual(auditRange(poetry, 'p', '>=1.0', pub('1.0', '1.1b1'), [pre], { allowPrereleases: true }).admitted, ['1.0', '1.1b1'])
  assert.deepEqual(auditRange(poetry, 'p', '>=1.5', pub('1.0', '2.0b1'), []).admitted, ['2.0b1'], 'pre-releases when no stable version matches')
  assert.deepEqual(auditRange(poetry, 'p', '1.0 || 2.0', pub({ version: '1.0', yanked: true }, '2.0'), []).admitted, ['2.0'])
  assert.deepEqual(auditRange(poetry, 'p', '1.0', pub({ version: '1.0', yanked: true }, '2.0'), []).admitted, ['1.0'])
  assert.throws(() => poetryToPep440('<>1.0'))
  const fix = record('B', 'PyPI', 'p', [{ introduced: '0' }, { fixed: '2.6.5' }])
  assert.equal(auditRange(poetry, 'p', '~2', pub('2.0', '2.5', '2.6.4', '2.6.5'), [fix]).rewritten, '~2,>=2.6.5')
  const fix0 = record('C', 'PyPI', 'p', [{ introduced: '0' }, { fixed: '0.5.1' }])
  const r0 = auditRange(poetry, 'p', '^0', pub('0.1', '0.4', '0.5.0', '0.5.1'), [fix0]).rewritten
  assert.notEqual(r0, '^0.5.1')
  assert.ok(poetry.admitted(r0, pub('0.5.1', '0.6.0', '0.9.0')).includes('0.9.0'), r0)
})

test('review 6: pip --pre semantics for pipenv allow_prereleases', async () => {
  assert.deepEqual(auditRange(pypi, 'p', '>=1.0', pub('1.0', '2.0b1'), [], { allowPrereleases: true }).admitted, ['1.0', '2.0b1'])
  assert.deepEqual(auditRange(pypi, 'p', '>=1.0', pub('1.0', '2.0b1'), []).admitted, ['1.0'])
})

test('alternatives raised on their own: "^7.0.0 || ^8.0.0" -> "^7.3.8 || ^8.3.7"', () => {
  const versions = pub('7.0.0', '7.3.7', '7.3.8', '8.0.0', '8.3.6', '8.3.7')
  const records = [{ id: 'A', affected: [{ package: { ecosystem: 'npm', name: 'vite' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '7.3.8' }, { introduced: '8.0.0' }, { fixed: '8.3.7' }] }] }] }]
  const a = auditRange(npm, 'vite', '^7.0.0 || ^8.0.0', versions, records)
  assert.equal(a.rewritten, '^8.3.7')
  assert.equal(a.perAlternative, '^7.3.8 || ^8.3.7')
  assert.equal(auditRange(npm, 'vite', '^8.0.0', versions, records).perAlternative, null)
  const b = auditRange(npm, 'vite', '^6.0.0 || ^7.0.0 || ^8.0.0', [...versions, ...pub('6.0.0')], [{ id: 'B', affected: [{ package: { ecosystem: 'npm', name: 'vite' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '7.3.8' }, { introduced: '8.0.0' }, { fixed: '8.3.7' }] }] }] }])
  assert.equal(b.perAlternative, '^7.3.8 || ^8.3.7', 'an alternative without a safe version is dropped')
})

test('review 7: per-alternative suggestions stay within the original, differ from the main one, keep unpublished alternatives', () => {
  const rec = (events) => [{ id: 'A', affected: [{ package: { ecosystem: 'npm', name: 'p' }, ranges: [{ type: 'SEMVER', events }] }] }]
  const a = auditRange(npm, 'p', '* || 1.0.0-beta.1', pub('1.0.0-beta.1', '1.0.0', '1.0.1'), rec([{ introduced: '0' }, { fixed: '1.0.1' }]))
  assert.ok(a.perAlternative === null || !npm.admitted(a.perAlternative, pub('1.0.0-beta.1')).includes('1.0.0-beta.1'))
  const b = auditRange(npm, 'p', '^1.0.0 || ^4.0.0', pub('1.0.0', '1.0.1'), rec([{ introduced: '0' }, { fixed: '1.0.1' }]))
  assert.equal(b.rewritten, '^1.0.1 || ^4.0.0')
  assert.equal(b.perAlternative, null)
  const c = auditRange(npm, 'p', '~1.0.0 || ~2.0.0 || 3.0.0', pub('1.0.0', '1.0.1', '2.0.0', '2.0.1', '3.0.0'),
    rec([{ introduced: '0' }, { fixed: '1.0.1' }, { introduced: '2.0.0' }, { fixed: '2.0.1' }, { introduced: '3.0.0' }]))
  assert.equal(c.status, 'no-safe-version')
  assert.equal(c.perAlternative, '~1.0.1 || ~2.0.1')
  const d = auditRange(npm, 'p', '^1.0.0 || ^2.0.0', pub('1.0.0', '2.0.0', '2.0.1'), rec([{ introduced: '0' }, { fixed: '2.0.1' }]))
  assert.equal(d.rewritten, '^2.0.1')
  assert.equal(d.perAlternative, null, 'not repeated when it equals the main suggestion')
})

test('review 7: --ignore drops a whole alias group', async () => {
  const { auditDeclared } = await import('../dist/index.js')
  const records = [{ id: 'GHSA-1', aliases: ['CVE-1'], affected: [{ package: { ecosystem: 'PyPI', name: 'p' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }] }] },
    { id: 'PYSEC-1', aliases: ['CVE-1'], affected: [{ package: { ecosystem: 'PyPI', name: 'p' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }] }] }]
  const src = { versions: async () => pub('1.0'), advisories: async () => records }
  const d = { ecosystem: 'PyPI', name: 'p', range: '', file: 'r.txt', section: 'requirements', line: 1, text: 'p', withRange: (r) => `p${r}` }
  const report = await auditDeclared([d], [], src, { ignore: ['GHSA-1'] })
  assert.deepEqual(report.findings[0].audit.vulnerable, [])
})

test('Python versions a raised lower bound would drop', async () => {
  const { pythonsDropped } = await import('../dist/pypi/python.js')
  assert.deepEqual(pythonsDropped('>=3.8', '>=3.10'), ['3.8', '3.9'])
  assert.deepEqual(pythonsDropped('>=3.10', '>=3.8'), [])
  assert.deepEqual(pythonsDropped('>=2.7,!=3.0.*,!=3.1.*', '>=3.6'), ['2.7', '3.4', '3.5'])
  assert.deepEqual(pythonsDropped(undefined, '>=3.10'), [])
  assert.deepEqual(pythonsDropped('>=3.8', null), [])
  const versions = [{ version: '1.0', platform: '>=3.7' }, { version: '2.0', platform: '>=3.10' }]
  const a = auditRange(pypi, 'p', '>=1.0', versions, [record('A', 'PyPI', 'p', [{ introduced: '0' }, { fixed: '2.0' }])], { projectPlatform: '>=3.8' })
  assert.equal(a.safeFloor, '2.0')
  assert.deepEqual(a.platformsDropped, ['3.8', '3.9'])
})

test('platforms: Node.js, Rust and PHP versions a raised lower bound would drop', async () => {
  const { node, rust, php, python } = await import('../dist/platforms.js')
  assert.deepEqual(node.dropped('>=18', ['>=20']), ['18'])
  assert.deepEqual(node.dropped('^18 || ^20', ['^18.17.0 || >=20']), [])
  assert.deepEqual(node.dropped('>=18', ['>=20.0.0-rc.1']), ['18'])
  assert.deepEqual(rust.dropped('1.65', ['1.71']), ['1.65', '1.66', '1.67', '1.68', '1.69', '1.70'])
  assert.deepEqual(rust.dropped('1.70', ['1.71', '1.75']), ['1.70'])
  assert.deepEqual(rust.dropped('1.75', ['1.71']), [])
  assert.deepEqual(php.dropped('>=7.4', ['>=8.1.0']), ['7.4', '8.0'])
  assert.deepEqual(php.dropped('^8.2', ['^7.2.5 || ^8.0']), [])
  assert.deepEqual(php.dropped('>=7.4', ['>=7.4.33']), [], 'late patch releases count')
  // A platform version is dropped only if no admitted release supports it.
  assert.deepEqual(python.dropped('>=3.8', ['>=3.8,<3.11', '>=3.10']), [])
  assert.deepEqual(python.dropped('>=3.8', ['>=3.10', null]), [], 'a release without a requirement supports every version')
})

test('review 8: the dropped list covers every release the raised range admits', () => {
  const versions = [{ version: '1.5', platform: '>=3.6' }, { version: '1.8.0', platform: '>=3.8,<3.11' }, { version: '1.14.0', platform: '>=3.10' }]
  const a = auditRange(pypi, 'scipy', '>=1.5', versions, [record('A', 'PyPI', 'scipy', [{ introduced: '0' }, { fixed: '1.8.0' }])], { projectPlatform: '>=3.8' })
  assert.equal(a.safeFloor, '1.8.0')
  assert.deepEqual(a.platformsDropped, [])
})

test('Go modules: a requirement is a minimum; OSV versions without "v" and with leading zeros', async () => {
  const { golang, goEscape } = await import('../dist/index.js')
  const versions = pub('v1.6.0', 'v1.7.0', 'v1.8.0', 'v1.9.0-rc.1', 'v1.9.1', 'v2.0.0+incompatible')
  const records = [{ id: 'A', affected: [{ package: { ecosystem: 'Go', name: 'm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.9.1' }] }] }] }]
  const a = auditRange(golang, 'm', 'v1.7.0', versions, records)
  assert.deepEqual(a.admitted, ['v1.7.0', 'v1.8.0', 'v1.9.1', 'v2.0.0+incompatible'])
  assert.equal(a.rewritten, 'v1.9.1')
  const pseudo = auditRange(golang, 'm', 'v0.0.0-20210107192922-496545a6307b', pub('v0.1.0'), [])
  assert.deepEqual(pseudo.admitted, ['v0.0.0-20210107192922-496545a6307b', 'v0.1.0'])
  const docker = [{ id: 'D', affected: [{ package: { ecosystem: 'Go', name: 'm' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '19.03.0' }, { fixed: '23.0.15' }] }] }] }]
  assert.deepEqual(auditRange(golang, 'm', 'v1.0.0', pub('v1.0.0', 'v20.10.0+incompatible', 'v24.0.0+incompatible'), docker).vulnerable.map((v) => v.version), ['v20.10.0+incompatible'])
  assert.equal(goEscape('github.com/BurntSushi/toml'), 'github.com/!burnt!sushi/toml')
})

test('review 10: Go versions OSV writes oddly, excluded and retracted versions', async () => {
  const { golang, goVersions } = await import('../dist/index.js')
  const { goRetractions } = await import('../dist/sources.js')
  const { compareGoVersions } = await import('../dist/golang/semver.js')
  const odd = (events) => [{ id: 'O', affected: [{ package: { ecosystem: 'Go', name: 'm' }, ranges: [{ type: 'ECOSYSTEM', events }] }] }]
  assert.deepEqual(auditRange(golang, 'm', 'v1.0.0', pub('v1.0.0', 'v2.1.0'), odd([{ introduced: '0' }, { fixed: '2.1-beta.5' }])).vulnerable.map((v) => v.version), ['v1.0.0'])
  assert.deepEqual(auditRange(golang, 'm', 'v1.0.0', pub('v1.0.0'), odd([{ introduced: '0' }, { fixed: '1.0.25.1' }])).unevaluated, ['O'])
  const versions = pub('v1.0.0', 'v1.1.0', { version: 'v1.2.0', yanked: true }, 'v1.3.0')
  const recs = odd([{ introduced: '0' }, { fixed: '1.1.0' }])
  assert.equal(auditRange(golang, 'm', 'v1.0.0', versions, recs).rewritten, 'v1.1.0')
  assert.equal(auditRange(golang, 'm', 'v1.0.0', versions, recs, { excluded: ['v1.1.0'] }).rewritten, 'v1.3.0')
  assert.deepEqual(auditRange(golang, 'm', 'v1.0.0', pub('v1.0.0'), recs, { excluded: ['v1.0.0'] }).admitted, ['v1.0.0'], 'the required version itself stays')
  const retracted = goRetractions('module m\nretract v1.2.0 // broken\nretract (\n\t[v1.4.0, v1.4.9]\n)\n', compareGoVersions)
  assert.deepEqual(goVersions('v1.2.0\nv1.3.0\nv1.4.2\n', retracted).map((v) => [v.version, v.yanked === true]), [['v1.2.0', true], ['v1.3.0', false], ['v1.4.2', true]])
})

test('Hex: Elixir requirements, rewrites in Elixir syntax', async () => {
  const { hex } = await import('../dist/index.js')
  const versions = pub('1.4.0', '1.6.0', '1.6.18', '1.6.19', '1.7.0', '2.0.0', '1.7.0-rc.1')
  const records = [{ id: 'A', affected: [{ package: { ecosystem: 'Hex', name: 'p' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.6.19' }] }] }] }]
  const floor = (range) => auditRange(hex, 'p', range, versions, records)
  // Hex's resolver admits pre-releases (it only prefers stable releases).
  assert.deepEqual(floor('~> 1.4').admitted, ['1.4.0', '1.6.0', '1.6.18', '1.6.19', '1.7.0-rc.1', '1.7.0'])
  assert.equal(floor('~> 1.6.0').rewritten, '~> 1.6.0 and >= 1.6.19')
  assert.equal(floor('~> 1.4').rewritten, '~> 1.4 and >= 1.6.19')
  assert.equal(floor('>= 1.0.0').rewritten, '>= 1.6.19')
  assert.equal(floor('~> 1.4 or ~> 2.0').rewritten, '~> 1.4 and >= 1.6.19 or ~> 2.0')
  const minor = [{ id: 'B', affected: [{ package: { ecosystem: 'Hex', name: 'p' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.7.0' }] }] }] }]
  assert.equal(auditRange(hex, 'p', '~> 1.4', versions, minor).rewritten, '~> 1.7')
})

test('review 11: Hex pre-releases are candidates; per-alternative suggestions joined with "or"', async () => {
  const { hex } = await import('../dist/index.js')
  const rec = (events) => [{ id: 'A', affected: [{ package: { ecosystem: 'Hex', name: 'p' }, ranges: [{ type: 'SEMVER', events }] }] }]
  assert.equal(auditRange(hex, 'p', '~> 1.0', pub('1.0.0', '1.2.0-rc.1'), rec([{ introduced: '1.2.0-rc.1' }, { fixed: '1.2.0' }])).status, 'no-safe-version')
  assert.deepEqual(auditRange(hex, 'p', '>= 0.0.0', pub('1.0.0-rc.1'), []).admitted, ['1.0.0-rc.1'])
  const a = auditRange(hex, 'p', '~> 1.0 or ~> 2.0', pub('1.0.0', '1.0.1', '2.0.0', '2.0.1'), rec([{ introduced: '0' }, { fixed: '1.0.1' }, { introduced: '2.0.0' }, { fixed: '2.0.1' }]))
  assert.equal(a.perAlternative, '~> 1.0 and >= 1.0.1 or ~> 2.0 and >= 2.0.1')
})

test('removed known-vulnerable versions and malicious packages', () => {
  const rec = { id: 'GHSA-mh6f-8j2x-4483', affected: [{ package: { ecosystem: 'npm', name: 'event-stream' }, versions: ['3.3.6'], ranges: [{ type: 'SEMVER', events: [{ introduced: '3.3.6' }, { fixed: '4.0.0' }] }] }] }
  const a = auditRange(npm, 'event-stream', '^3.3.4', pub('3.3.4', '3.3.5', '4.0.0'), [rec])
  assert.equal(a.status, 'ok')
  assert.deepEqual(a.withdrawnVulnerable, [{ version: '3.3.6', advisories: ['GHSA-mh6f-8j2x-4483'], withdrawn: 'removed' }])
  assert.deepEqual(auditRange(npm, 'event-stream', '^4.0.0', pub('3.3.4', '4.0.0'), [rec]).withdrawnVulnerable, [])
  const mal = auditRange(npm, 'bad-pkg', '^1.0.0', [], [{ id: 'MAL-2025-1', affected: [{ package: { ecosystem: 'npm', name: 'bad-pkg' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }] }] }])
  assert.deepEqual(mal.malicious, ['MAL-2025-1'])
  assert.equal(mal.status, 'no-versions')
})

test('malicious: only MAL- records for every version; removed versions outside npm only from MAL- records', () => {
  const someVersions = [{ id: 'MAL-2025-46974', affected: [{ package: { ecosystem: 'npm', name: 'debug' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '4.4.2' }, { fixed: '4.4.3' }] }], versions: ['4.4.2'] }] }]
  assert.deepEqual(auditRange(npm, 'debug', '^4.3.2', pub('4.3.2', '4.4.1', '4.4.3'), someVersions).malicious, [])
  assert.deepEqual(auditRange(npm, 'debug', '^4.3.2', pub('4.3.2', '4.4.1', '4.4.3'), someVersions).withdrawnVulnerable.map((v) => v.version), ['4.4.2'])
  const tags = [{ id: 'PYSEC-1', affected: [{ package: { ecosystem: 'PyPI', name: 'requests' }, versions: ['0.0.1', 'v0.10.5'], ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '2.0' }] }] }] }]
  assert.deepEqual(auditRange(pypi, 'requests', '', pub('1.0', '2.0'), tags).withdrawnVulnerable, [])
})

test('review 13: malicious records with version lists, GIT and 0.0.0 ranges; yanked and Go withdrawn versions', async () => {
  const { golang } = await import('../dist/index.js')
  const mal = (affected) => [{ id: 'MAL-1', affected: [{ package: { ecosystem: 'npm', name: 'p' }, ...affected }] }]
  assert.deepEqual(auditRange(npm, 'p', '^1.1.0', pub('0.0.1-security'), mal({ versions: ['1.1.0', '1.2.0'], ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }] })).malicious, ['MAL-1'])
  assert.deepEqual(auditRange(npm, 'p', '^1.0.0', pub('1.0.0', '1.1.0'), mal({ versions: ['1.0.0', '1.1.0'] })).malicious, ['MAL-1'])
  assert.deepEqual(auditRange(npm, 'p', '^1.0.0', pub('1.0.0', '1.1.0'), mal({ versions: ['1.1.0'] })).malicious, [])
  assert.deepEqual(auditRange(npm, 'p', '^1.0.0', pub('1.0.0'), mal({ ranges: [{ type: 'SEMVER', events: [{ introduced: '0.0.0-0' }] }] })).malicious, ['MAL-1'])
  assert.deepEqual(auditRange(npm, 'p', '^1.0.0', pub('1.0.0'), mal({ ranges: [{ type: 'GIT', repo: 'x', events: [{ introduced: '0' }] }] })).malicious, [])
  const yanked = auditRange(pypi, 'p', '>=1.0', pub('1.0', { version: '1.1', yanked: true }, '1.2'), [record('A', 'PyPI', 'p', [{ introduced: '1.1' }, { fixed: '1.2' }])])
  assert.deepEqual(yanked.withdrawnVulnerable.map((v) => [v.version, v.withdrawn]), [['1.1', 'yanked']])
  const goRec = [{ id: 'MAL-2', affected: [{ package: { ecosystem: 'Go', name: 'm' }, versions: ['1.0.1'], ranges: [{ type: 'SEMVER', events: [{ introduced: '1.0.1' }, { fixed: '1.0.2' }] }] }] }]
  assert.deepEqual(auditRange(golang, 'm', 'v1.0.0', pub('v1.0.0', 'v1.0.2'), goRec).withdrawnVulnerable.map((v) => v.version), ['v1.0.1'])
})

test('review 14: Packagist spellings of one release are the same version', () => {
  assert.equal(packagist.same('1.0', '1.0.0'), true)
  assert.equal(packagist.same('v1.0.0', '1.0.0.0'), true)
  assert.equal(packagist.same('1.0', '1.0.1'), false)
  // A MAL- record listing "1.0" names the published 1.0.0: not a withdrawn version.
  const live = ['0.9.0', '1.0.0', '1.1.0'].map((version) => ({ version }))
  const records = [
    { id: 'GHSA-a', affected: [{ package: { ecosystem: 'Packagist', name: 'v/p' }, versions: ['0.9.0'] }] },
    { id: 'MAL-2026-2', affected: [{ package: { ecosystem: 'Packagist', name: 'v/p' }, versions: ['1.0'] }] }
  ]
  const a = auditRange(packagist, 'v/p', '>=0.9', live, records)
  assert.deepEqual(a.withdrawnVulnerable, [])
})
