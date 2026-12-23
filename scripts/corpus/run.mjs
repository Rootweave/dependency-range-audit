// Audits the declared dependencies of popular packages: the Requires-Dist of the top PyPI projects (latest release)
// and the dependencies of popular npm packages (latest version). Prints statistics and writes all findings.
// Usage: node run.mjs PYPI_COUNT NPM_COUNT OUT.json
import { writeFileSync } from 'node:fs'
import semver from 'semver'
import { auditDeclared, onlineSources, readRequirementList, readPackageJson } from '../../dist/index.js'

const [pypiCount, npmCount, out] = [Number(process.argv[2]), Number(process.argv[3]), process.argv[4]]
const UA = { 'User-Agent': 'dependency-range-audit (https://github.com/Rootweave/dependency-range-audit)' }
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))
const getJson = async (url) => {
  for (let attempt = 0; ; attempt++) {
    const r = await fetch(url, { headers: UA })
    if (r.status === 429 && attempt < 5) { await sleep(5000 * 2 ** attempt); continue }
    if (!r.ok) throw new Error(`${url}: ${r.status}`)
    return r.json()
  }
}

const declared = []
const skipped = []
if (pypiCount > 0) {
  const top = await getJson('https://hugovk.github.io/top-pypi-packages/top-pypi-packages-30-days.min.json')
  const names = top.rows.slice(0, pypiCount).map((r) => r.project)
  for (let i = 0; i < names.length; i += 16) {
    await Promise.all(names.slice(i, i + 16).map(async (name) => {
      try {
        const meta = await getJson(`https://pypi.org/pypi/${encodeURIComponent(name)}/json`)
        const e = readRequirementList(meta.info.requires_dist ?? [], `pypi:${name}==${meta.info.version}`, 'Requires-Dist')
        declared.push(...e.declared); skipped.push(...e.skipped)
      } catch (error) { console.error(name, error.message) }
    }))
  }
}
if (npmCount > 0) {
  // npm's search cannot list the most popular packages; crawl breadth-first from widely used packages instead.
  const seeds = ['react', 'express', 'webpack', 'typescript', 'eslint', 'jest', 'next', 'vue', '@angular/core', 'lodash',
    'axios', 'vite', 'mocha', 'prettier', 'rollup', '@babel/core', 'commander', 'chalk', 'debug', 'yargs', 'socket.io',
    'mongoose', 'koa', 'fastify', 'nodemon', 'webpack-dev-server', 'puppeteer', 'electron', 'gatsby', 'nuxt']
  const names = []
  const metas = new Map()
  const seen = new Set(seeds)
  const queue = [...seeds]
  while (queue.length > 0 && names.length < npmCount) {
    const batch = queue.splice(0, 4)
    await Promise.all(batch.map(async (name) => {
      try {
        const meta = await getJson(`https://registry.npmjs.org/${name.replace('/', '%2F')}/latest`)
        names.push(name)
        metas.set(name, meta)
        for (const dep of Object.keys(meta.dependencies ?? {})) if (!seen.has(dep)) { seen.add(dep); queue.push(dep) }
      } catch {}
    }))
  }
  for (let i = 0; i < Math.min(npmCount, names.length); i += 4) {
    await Promise.all(names.slice(i, Math.min(i + 4, npmCount)).map(async (name) => {
      try {
        const meta = metas.get(name)
        const e = readPackageJson(JSON.stringify({ dependencies: meta.dependencies ?? {}, peerDependencies: meta.peerDependencies ?? {}, optionalDependencies: meta.optionalDependencies ?? {} }), `npm:${name}@${meta.version}`)
        declared.push(...e.declared); skipped.push(...e.skipped)
      } catch (error) { console.error(name, error.message) }
    }))
  }
}
console.error(`${declared.length} declared ranges, ${skipped.length} skipped; auditing`)
const report = await auditDeclared(declared, skipped, onlineSources())
const stats = { ranges: report.findings.length, errors: report.errors.length, skipped: report.skipped.length, byEcosystem: {} }
for (const f of report.findings) {
  const e = (stats.byEcosystem[f.declared.ecosystem] ??= { ranges: 0, ok: 0, 'raise-floor': 0, 'no-safe-version': 0, 'no-versions': 0, rewriteVerified: 0, rewriteMissing: 0, unevaluated: 0 })
  e.ranges++
  e[f.audit.status]++
  if (f.audit.status === 'raise-floor') f.audit.rewritten !== null ? e.rewriteVerified++ : e.rewriteMissing++
  if (f.audit.unevaluated.length > 0) e.unevaluated++
}
console.log(JSON.stringify(stats, null, 1))
writeFileSync(out, JSON.stringify({ stats, findings: report.findings.map((f) => ({ ...f.declared, status: f.audit.status, admitted: f.audit.admitted.length, vulnerable: f.audit.vulnerable.map((v) => v.version), distinct: f.audit.distinct, safeFloor: f.audit.safeFloor, rewritten: f.audit.rewritten, suggestion: f.suggestion, nextSafeOutside: f.audit.nextSafeOutside, unevaluated: f.audit.unevaluated })), errors: report.errors, skipped: report.skipped }, null, 1))
