import { test } from 'node:test'
import assert from 'node:assert/strict'
import { parseVersion, formatVersion, compareVersions } from '../dist/pypi/version.js'
import { parseSpecifiers, filterVersions, SpecifierError } from '../dist/pypi/specifier.js'
import { parseRequirement, normalizeName } from '../dist/pypi/requirement.js'

const filter = (spec, versions) => filterVersions(parseSpecifiers(spec), versions)

test('versions normalize and order as in PEP 440', () => {
  assert.equal(formatVersion(parseVersion(' V1.0-ALPHA.1_Post-2.DEV3+Ubuntu-1 ')), '1.0a1.post2.dev3+ubuntu.1')
  assert.equal(formatVersion(parseVersion('1.0-1')), '1.0.post1')
  assert.equal(parseVersion('1.0.x'), null)
  const sorted = ['1.0.dev0', '1.0a1.dev0', '1.0a1', '1.0b1', '1.0rc1', '1.0', '1.0+local', '1.0.post1.dev0', '1.0.post1', '1.0.1', '1!0.1']
  for (let i = 0; i + 1 < sorted.length; i++) assert.equal(compareVersions(sorted[i], sorted[i + 1]), -1, `${sorted[i]} < ${sorted[i + 1]}`)
  assert.equal(compareVersions('1.0', '1.0.0'), 0)
  assert.equal(compareVersions('99999999999999999999999.1', '99999999999999999999998.9'), 1)
})

test('specifier sets filter as pip does', () => {
  const all = ['1.0', '1.1a1', '1.1', '1.4.2', '1.5.dev0', '2.0', '2.0.post1', '2.1', '3.0rc1']
  assert.deepEqual(filter('>=1.1,<2', all), ['1.1', '1.4.2'])
  assert.deepEqual(filter('~=1.1', all), ['1.1', '1.4.2'])
  assert.deepEqual(filter('==1.*', all), ['1.0', '1.1', '1.4.2'])
  assert.deepEqual(filter('>2.0', all), ['2.1'], '>V excludes post-releases of V')
  assert.deepEqual(filter('<2.1', ['2.1a1', '2.0']), ['2.0'], '<V excludes pre-releases of V')
  assert.deepEqual(filter('>=3.0rc1', all), ['3.0rc1'], 'a pre-release in a clause admits pre-releases')
  assert.deepEqual(filter('>2.5', all), ['3.0rc1'], 'pre-releases only if no final release matches')
  assert.deepEqual(filter('', ['1.0', 'not a version', '2.0a1']), ['1.0', 'not a version'])
  assert.deepEqual(filter('>=1,', ['1.0']), ['1.0'], 'empty clauses are ignored')
  assert.throws(() => parseSpecifiers('>=1.0.*'), SpecifierError)
  assert.throws(() => parseSpecifiers('~=1'), SpecifierError)
  assert.throws(() => parseSpecifiers('1.0'), SpecifierError)
})

test('clause offsets point into the specifier string', () => {
  const s = ' >= 1.0 , < 2'
  const clauses = parseSpecifiers(s)
  assert.deepEqual(clauses.map((c) => s.slice(c.start, c.end)), ['>= 1.0', '< 2'])
})

test('PEP 508 requirements', () => {
  const r = parseRequirement('Requests[socks, security] (>=2.20,<3) ; python_version >= "3.8"')
  assert.equal(r.name, 'Requests')
  assert.deepEqual(r.extras, ['socks', 'security'])
  assert.equal(r.specifier, '>=2.20,<3')
  assert.equal(r.marker, 'python_version >= "3.8"')
  const text = 'requests >=2.20 ;python_version<"3"'
  const s = parseRequirement(text)
  assert.equal(text.slice(s.specifierStart, s.specifierEnd), '>=2.20')
  assert.equal(parseRequirement('pkg @ https://example.com/pkg.whl ; os_name == "nt"').url, 'https://example.com/pkg.whl')
  assert.equal(parseRequirement('pkg').specifier, '')
  // packaging 26.4 accepts one trailing comma, nothing else empty.
  assert.equal(parseRequirement('pkg >=1,').specifier, '>=1,')
  assert.equal(parseRequirement('pkg (>=1,)').specifier, '>=1,')
  for (const bad of ['pkg >=1,,', 'pkg ,', 'pkg ,>=1']) assert.throws(() => parseRequirement(bad), SpecifierError, bad)
  assert.throws(() => parseRequirement('-pkg'), SpecifierError)
  assert.equal(normalizeName('Foo.Bar__baz'), 'foo-bar-baz')
})
