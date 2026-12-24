// The platform a release needs (Python, Node.js, Rust, PHP), compared with the platform versions the project
// supports: which of those a raised lower bound would drop. A platform version is dropped only if no release the
// raised range admits supports it.
import semver from 'semver'
import { parseConstraints, satisfiesNormalized } from './composer/constraint.js'
import { supportedPythons, PYTHONS } from './pypi/python.js'

export interface Platform {
  /** How the requirement is named in the report: "Requires-Python", "engines.node", "rust-version", "PHP". */
  label: string
  name: string
  /**
   * The platform versions the project supports that none of the releases supports, oldest first; [] if unknown
   * (a release without a stated requirement supports every version).
   */
  dropped: (project: string, releases: Array<string | null>) => string[]
}

/** dropped() from per-requirement sets of supported versions: project minus the union over the releases. */
function bySets (all: string[], supported: (requirement: string) => Set<string> | null): Platform['dropped'] {
  return (project, releases) => {
    const p = supported(project)
    if (p === null || releases.length === 0) return []
    const union = new Set<string>()
    for (const r of releases) {
      if (r === null) return []
      const s = supported(r)
      if (s === null) return []
      for (const v of s) union.add(v)
    }
    return all.filter((v) => p.has(v) && !union.has(v))
  }
}

// Even majors only: odd ones are short-lived releases that never become LTS, which projects rarely mean to support.
const NODE_MAJORS = Array.from({ length: 27 }, (_, i) => i + 4).filter((m) => m % 2 === 0)

export const node: Platform = {
  label: 'engines.node',
  name: 'Node.js',
  dropped: bySets(NODE_MAJORS.map(String), (range) => {
    if (semver.validRange(range) === null) return null
    return new Set(NODE_MAJORS.filter((m) => semver.intersects(range, `>=${m}.0.0-0 <${m + 1}.0.0-0`, { includePrerelease: true })).map(String))
  })
}

export const python: Platform = {
  label: 'Requires-Python',
  name: 'Python',
  dropped: bySets(PYTHONS, supportedPythons)
}

const rustVersion = (v: string): [number, number] | null => {
  const m = /^\s*(\d+)\.(\d+)(?:\.\d+)?\s*$/.exec(v)
  return m === null ? null : [Number(m[1]), Number(m[2])]
}

/** rust-version is a minimum: releases needing at least 1.71 drop 1.65 to 1.70 for a project at 1.65. */
export const rust: Platform = {
  label: 'rust-version',
  name: 'Rust',
  dropped: (project, releases) => {
    const p = rustVersion(project)
    if (p === null || p[0] !== 1 || releases.length === 0) return []
    let lowest = Infinity
    for (const r of releases) {
      if (r === null) return []
      const v = rustVersion(r)
      if (v === null || v[0] !== 1) return []
      lowest = Math.min(lowest, v[1])
    }
    if (lowest <= p[1]) return []
    return lowest - 1 === p[1] ? [`1.${p[1]}`] : [`1.${p[1]} to 1.${lowest - 1}`]
  }
}

const PHP_MINORS = ['5.3', '5.4', '5.5', '5.6', '7.0', '7.1', '7.2', '7.3', '7.4', '8.0', '8.1', '8.2', '8.3', '8.4', '8.5']

export const php: Platform = {
  label: 'PHP',
  name: 'PHP',
  dropped: bySets(PHP_MINORS, (constraint) => {
    let set
    try { set = parseConstraints(constraint) } catch { return null }
    const out = new Set<string>()
    for (const minor of PHP_MINORS) {
      for (let patch = 0; patch <= 60; patch++) {
        if (satisfiesNormalized(set, `${minor}.${patch}.0`)) { out.add(minor); break }
      }
    }
    return out
  })
}
