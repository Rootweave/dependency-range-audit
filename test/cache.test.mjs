import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { cachedSources, runCli } from '../dist/index.js'
import { incompleteAnswers } from '../dist/sources.js'

function counting () {
  const calls = []
  return {
    calls,
    sources: {
      versions: async (ecosystem, name) => { calls.push(['versions', ecosystem, name]); return [{ version: '1.0.0' }, { version: '2.0.0', yanked: true }] },
      advisories: async (ecosystem, name) => { calls.push(['advisories', ecosystem, name]); return [{ id: `GHSA-${name}`, affected: [] }] }
    }
  }
}

test('answers are read from the cache while younger than the time to live', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'dra-cache-'))
  const { calls, sources } = counting()
  let now = 1_000_000
  const cached = cachedSources(sources, dir, 60_000, () => now)
  const first = await cached.versions('npm', 'a')
  assert.deepEqual(await cached.versions('npm', 'a'), first)
  assert.deepEqual(first, [{ version: '1.0.0' }, { version: '2.0.0', yanked: true }])
  await cached.advisories('npm', 'a')
  await cached.advisories('npm', 'a')
  await cached.versions('PyPI', 'a') // another ecosystem, another entry
  assert.equal(calls.length, 3)
  // A second instance (another run) reads the same files.
  const again = cachedSources(sources, dir, 60_000, () => now)
  await again.versions('npm', 'a')
  assert.equal(calls.length, 3)
  now += 60_000
  await again.versions('npm', 'a')
  assert.equal(calls.length, 4)
  // An entry from the future (a clock set back) is not trusted.
  now -= 120_000
  await again.versions('npm', 'a')
  assert.equal(calls.length, 5)
  assert.equal(readdirSync(dir).filter((f) => f.endsWith('.tmp')).length, 0)
})

test('a damaged entry is fetched again; a failed fetch is not cached; an unusable directory still works', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'dra-cache-'))
  const { calls, sources } = counting()
  const cached = cachedSources(sources, dir)
  await cached.versions('npm', 'a')
  for (const f of readdirSync(dir)) writeFileSync(join(dir, f), '{"time":')
  await cached.versions('npm', 'a')
  assert.equal(calls.length, 2)
  // Valid JSON of another shape is not used either.
  for (const data of [5, null, [{ version: 1 }], [{ version: '1', yanked: 'yes' }], {}]) {
    for (const f of readdirSync(dir)) writeFileSync(join(dir, f), JSON.stringify({ time: Date.now(), data }))
    assert.deepEqual(await cached.versions('npm', 'a'), [{ version: '1.0.0' }, { version: '2.0.0', yanked: true }])
  }
  for (const f of readdirSync(dir)) writeFileSync(join(dir, f), JSON.stringify({ time: Date.now(), data: [{ notAnId: 1 }] }))
  assert.deepEqual(await cached.advisories('npm', 'a'), [{ id: 'GHSA-a', affected: [] }])
  assert.equal(calls.length, 8)
  let fail = true
  const flaky = cachedSources({ versions: async () => { if (fail) throw new Error('down'); return [] }, advisories: async () => [] }, dir)
  await assert.rejects(flaky.versions('npm', 'b'), /down/)
  fail = false
  assert.deepEqual(await flaky.versions('npm', 'b'), [])
  const file = join(dir, 'not-a-directory')
  writeFileSync(file, '')
  const broken = cachedSources(sources, join(file, 'sub'))
  assert.deepEqual(await broken.versions('npm', 'c'), [{ version: '1.0.0' }, { version: '2.0.0', yanked: true }])
})

test('--cache and --cache-ttl on the command line', async () => {
  const cwd = mkdtempSync(join(tmpdir(), 'dra-cli-'))
  writeFileSync(join(cwd, 'requirements.txt'), 'pkg>=1.0\n')
  const { calls, sources } = counting()
  const run = async (argv) => {
    const out = []
    const err = []
    const code = await runCli(argv, { sources, cwd, out: (l) => out.push(l), err: (l) => err.push(l) })
    return { code, out: out.join('\n'), err: err.join('\n') }
  }
  assert.equal((await run(['--cache', '.cache', 'requirements.txt'])).code, 0)
  assert.equal(calls.length, 2)
  assert.equal((await run(['--cache=.cache', '--cache-ttl=5', 'requirements.txt'])).code, 0)
  assert.equal(calls.length, 2)
  assert.equal((await run(['--cache=.cache', '--cache-ttl', '0', 'requirements.txt'])).code, 0)
  assert.equal(calls.length, 4)
  assert.equal((await run(['--cache'])).code, 2)
  assert.equal((await run(['--cache', '--json'])).code, 2)
  assert.equal((await run(['--cache-ttl', 'x'])).code, 2)
  assert.equal((await run(['--cache-ttl=-1'])).code, 2)
  // The cache directory inside the project is not searched for manifests.
  assert.doesNotMatch((await run(['--cache', '.cache'])).out, /\.cache/)
})

test('review 14: spellings share an entry; incomplete answers are not cached; an unusable directory is reported once', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'dra-cache-'))
  const { calls, sources } = counting()
  const cached = cachedSources(sources, dir)
  await cached.versions('PyPI', 'Django_Rest')
  await cached.versions('PyPI', 'django-rest')
  await cached.versions('NuGet', 'Newtonsoft.Json')
  await cached.versions('NuGet', 'newtonsoft.json')
  await cached.versions('npm', 'React')
  await cached.versions('npm', 'react') // npm names are case-sensitive
  assert.equal(calls.length, 4)
  const partial = []
  incompleteAnswers.add(partial)
  let n = 0
  const flaky = cachedSources({ versions: async () => { n++; return partial }, advisories: async () => [] }, dir)
  await flaky.versions('Go', 'example.com/m')
  await flaky.versions('Go', 'example.com/m')
  assert.equal(n, 2)
  assert.equal(readdirSync(dir).filter((f) => f.endsWith('.tmp')).length, 0)
  const file = join(dir, 'a-file')
  writeFileSync(file, '')
  const reported = []
  const broken = cachedSources(sources, join(file, 'sub'), 60_000, Date.now, { onUnusable: (e) => reported.push(e) })
  await broken.versions('npm', 'x')
  await broken.versions('npm', 'y')
  assert.equal(reported.length, 1)
})

test('review 14: --cache-ttl needs a plain number and --cache; an unusable cache directory gives a warning', async () => {
  const cwd = mkdtempSync(join(tmpdir(), 'dra-cli-'))
  writeFileSync(join(cwd, 'requirements.txt'), 'pkg>=1.0\n')
  writeFileSync(join(cwd, 'a-file'), '')
  const { sources } = counting()
  const run = async (argv) => {
    const err = []
    const code = await runCli(argv, { sources, cwd, out: () => {}, err: (l) => err.push(l) })
    return { code, err: err.join('\n') }
  }
  for (const bad of [['--cache', 'c', '--cache-ttl='], ['--cache', 'c', '--cache-ttl', ' '], ['--cache', 'c', '--cache-ttl=0x10'], ['--cache', 'c', '--cache-ttl=1e3']]) {
    assert.equal((await run([...bad, 'requirements.txt'])).code, 2, bad.join(' '))
  }
  assert.equal((await run(['--cache-ttl', '5', 'requirements.txt'])).code, 2)
  assert.equal((await run(['--cache', 'c', '--cache-ttl', '2.5', 'requirements.txt'])).code, 0)
  const warned = await run(['--cache', 'a-file/sub', 'requirements.txt'])
  assert.equal(warned.code, 0)
  assert.match(warned.err, /warning: the cache directory a-file\/sub cannot be used/)
  assert.equal(warned.err.split('\n').filter((l) => /warning/.test(l)).length, 1)
})
