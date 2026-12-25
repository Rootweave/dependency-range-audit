// Audits the declared dependencies of popular packages: the Requires-Dist of the top PyPI projects (latest release)
// and the dependencies of popular npm packages (latest version). Prints statistics and writes all findings.
// Usage: node run.mjs PYPI_COUNT NPM_COUNT OUT.json [CRATES_COUNT] [PACKAGIST_COUNT] [GEMS_COUNT]
import { writeFileSync } from 'node:fs'
import semver from 'semver'
import { auditDeclared, onlineSources, readRequirementList, readPackageJson, readComposerJson, packagistVersions, cratesIndexPath } from '../../dist/index.js'

const [pypiCount, npmCount, out, cratesCount] = [Number(process.argv[2]), Number(process.argv[3]), process.argv[4], Number(process.argv[5] ?? 0)]
const packagistCount = Number(process.argv[6] ?? 0)
const gemsCount = Number(process.argv[7] ?? 0)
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
if (cratesCount > 0) {
  // The most downloaded crates (crates.io API, one request per second as its crawler policy asks), and the
  // dependencies of each one's newest non-yanked version from the sparse index.
  const names = []
  for (let page = 1; names.length < cratesCount; page++) {
    const r = await getJson(`https://crates.io/api/v1/crates?sort=downloads&per_page=100&page=${page}`)
    names.push(...r.crates.map((c) => c.id))
    await sleep(1000)
  }
  for (const name of names.slice(0, cratesCount)) {
    try {
      const r = await fetch(`https://index.crates.io/${cratesIndexPath(name)}`, { headers: UA })
      const lines = (await r.text()).trim().split('\n').map((l) => JSON.parse(l)).filter((e) => !e.yanked && !e.vers.includes('-'))
      const latest = lines[lines.length - 1]
      for (const dep of latest.deps ?? []) {
        if (dep.registry) continue
        const crate = dep.package ?? dep.name
        const section = dep.kind === 'normal' ? 'dependencies' : `${dep.kind}-dependencies`
        declared.push({ ecosystem: 'crates.io', name: crate, range: dep.req, file: `crates:${name}@${latest.vers}`, section, line: 0, text: `${dep.name} = ${JSON.stringify(dep.req)}`, withRange: (x) => `${dep.name} = ${JSON.stringify(x)}` })
      }
    } catch (error) { console.error(name, error.message) }
  }
}
if (packagistCount > 0) {
  // Packagist's most popular packages, and the require of each one's newest stable release.
  const names = []
  for (let page = 1; names.length < packagistCount; page++) {
    const r = await getJson(`https://packagist.org/explore/popular.json?per_page=100&page=${page}`)
    names.push(...r.packages.map((p) => p.name))
  }
  for (const name of names.slice(0, packagistCount)) {
    try {
      const data = await getJson(`https://repo.packagist.org/p2/${name}.json`)
      const versions = []
      let current = {}
      for (const e of data.packages[name]) {
        current = { ...current }
        for (const [k, v] of Object.entries(e)) { if (v === '__unset') delete current[k]; else current[k] = v }
        versions.push(current)
      }
      const latest = versions.find((v) => !/-(dev|alpha|beta|rc|RC)/i.test(v.version) && !/(alpha|beta|RC)\d*$/i.test(v.version))
      if (latest === undefined) continue
      const e = readComposerJson(JSON.stringify({ require: latest.require ?? {} }), `packagist:${name}@${latest.version}`)
      declared.push(...e.declared); skipped.push(...e.skipped)
    } catch (error) { console.error(name, error.message) }
  }
}
if (gemsCount > 0) {
  // rubygems.org lists no most-downloaded gems; crawl breadth-first from widely used ones (runtime dependencies).
  const seeds = ['rails', 'rack', 'puma', 'nokogiri', 'devise', 'sidekiq', 'rspec', 'rubocop', 'faraday', 'aws-sdk-core', 'jekyll', 'sinatra', 'pg', 'redis', 'capybara', 'factory_bot', 'httparty', 'grape', 'sprockets', 'thor']
  const seen = new Set(seeds)
  const queue = [...seeds]
  let done = 0
  while (queue.length > 0 && done < gemsCount) {
    const name = queue.shift()
    try {
      const meta = await getJson(`https://rubygems.org/api/v1/gems/${encodeURIComponent(name)}.json`)
      done++
      for (const dep of meta.dependencies?.runtime ?? []) {
        const range = dep.requirements.split(',').map((r) => r.trim()).filter((r) => r !== '>= 0').join(', ')
        declared.push({ ecosystem: 'RubyGems', name: dep.name, range, file: `gem:${name}@${meta.version}`, section: 'runtime', line: 0, text: `${dep.name} ${dep.requirements}`, withRange: (x) => `${dep.name} ${x}` })
        if (!seen.has(dep.name)) { seen.add(dep.name); queue.push(dep.name) }
      }
      await sleep(100)
    } catch (error) { console.error(name, error.message) }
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
writeFileSync(out, JSON.stringify({ stats, findings: report.findings.map((f) => ({ ...f.declared, status: f.audit.status, admitted: f.audit.admitted.length, vulnerable: f.audit.vulnerable.map((v) => v.version), distinct: f.audit.distinct, safeFloor: f.audit.safeFloor, rewritten: f.audit.rewritten, suggestion: f.suggestion, nextSafeOutside: f.audit.nextSafeOutside, unevaluated: f.audit.unevaluated, withdrawnVulnerable: f.audit.withdrawnVulnerable, withdrawnExcluded: f.audit.withdrawnExcluded, stillWithdrawn: f.audit.stillWithdrawn, malicious: f.audit.malicious })), errors: report.errors, skipped: report.skipped }, null, 1))
