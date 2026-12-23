import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { parseConstraints, satisfiesNormalized, parseStability } from '../dist/composer/constraint.js'

// Vectors from composer/semver's tests/VersionParserTest.php (MIT, see test/composer/LICENSE), extracted by
// scripts/extract-composer-vectors.py. Expected constraints are compared by meaning on versions around their bounds.
const vectors = JSON.parse(readFileSync(new URL('./composer/parse-vectors.json', import.meta.url), 'utf8'))

const toSet = (dnf) => dnf.map((and) => and.map((c) => (c === null ? null : { op: c[0], version: c[1] })))

function probes (sets) {
  const out = new Set(['0.0.0.0', '0.0.0.0-dev', '9999999.0.0.0'])
  for (const s of sets) {
    for (const and of s) {
      for (const c of and) {
        if (c === null || c.version.startsWith('dev-')) continue
        const base = c.version.replace(/-.*$/, '')
        const parts = base.split('.').map(Number)
        out.add(c.version)
        for (let i = 0; i < 4; i++) {
          for (const d of [-1, 1]) {
            const p = [...parts]
            p[i] = (p[i] ?? 0) + d
            if (p[i] < 0) continue
            const v = p.join('.')
            for (const suffix of ['', '-dev', '-alpha1', '-beta2', '-RC1', '-patch1']) out.add(v + suffix)
          }
        }
        for (const suffix of ['', '-dev', '-alpha1', '-beta2', '-RC1', '-patch1']) out.add(base + suffix)
      }
    }
  }
  return [...out]
}

test('composer/semver parse vectors', () => {
  let compared = 0
  let branches = 0
  for (const v of vectors) {
    if (v.fails) {
      assert.throws(() => parseConstraints(v.input), undefined, v.input)
      continue
    }
    const expected = toSet(v.expected)
    if (JSON.stringify(v.expected).includes('dev-')) {
      // Named branches have no version order; such constraints are rejected here.
      assert.throws(() => parseConstraints(v.input), undefined, v.input)
      branches++
      continue
    }
    const mine = parseConstraints(v.input)
    for (const p of probes([expected, mine])) {
      assert.equal(satisfiesNormalized(mine, p), satisfiesNormalized(expected, p), `${v.input} on ${p}`)
    }
    compared++
  }
  assert.ok(compared > 100, `compared ${compared}`)
  assert.ok(branches < 20, `branches ${branches}`)
})

test('stability', () => {
  assert.equal(parseStability('1.0.0'), 'stable')
  assert.equal(parseStability('1.0.0-RC1'), 'RC')
  assert.equal(parseStability('1.0.0-beta.2'), 'beta')
  assert.equal(parseStability('v2.0-alpha'), 'alpha')
  assert.equal(parseStability('1.0.x-dev'), 'dev')
  assert.equal(parseStability('1.0.0-patch1'), 'stable')
})
