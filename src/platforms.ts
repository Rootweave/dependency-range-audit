// The platform a release needs (Python, Node.js, Rust, PHP), compared with the platform versions the project
// supports: which of those a raised lower bound would drop.
import semver from 'semver'
import { parseConstraints, satisfiesNormalized } from './composer/constraint.js'
import { pythonsDropped } from './pypi/python.js'

export interface Platform {
  /** How the requirement is named in the report: "Requires-Python", "engines.node", "rust-version", "PHP". */
  label: string
  name: string
  /** The platform versions the project supports and the release does not, oldest first. */
  dropped: (project: string, release: string) => string[]
}

const NODE_MAJORS = Array.from({ length: 21 }, (_, i) => i + 10)

function nodeMajors (range: string): Set<number> | null {
  if (semver.validRange(range) === null) return null
  return new Set(NODE_MAJORS.filter((m) => semver.intersects(range, `>=${m}.0.0 <${m + 1}.0.0`)))
}

export const node: Platform = {
  label: 'engines.node',
  name: 'Node.js',
  dropped: (project, release) => {
    const p = nodeMajors(project)
    const r = nodeMajors(release)
    if (p === null || r === null) return []
    return NODE_MAJORS.filter((m) => p.has(m) && !r.has(m)).map(String)
  }
}

export const python: Platform = {
  label: 'Requires-Python',
  name: 'Python',
  dropped: (project, release) => pythonsDropped(project, release)
}

const rustVersion = (v: string): [number, number] | null => {
  const m = /^\s*(\d+)\.(\d+)(?:\.\d+)?\s*$/.exec(v)
  return m === null ? null : [Number(m[1]), Number(m[2])]
}

/** rust-version is a minimum: a release that needs 1.70 drops 1.65 to 1.69 for a project at 1.65. */
export const rust: Platform = {
  label: 'rust-version',
  name: 'Rust',
  dropped: (project, release) => {
    const p = rustVersion(project)
    const r = rustVersion(release)
    if (p === null || r === null || p[0] !== 1 || r[0] !== 1 || r[1] <= p[1]) return []
    return r[1] - 1 === p[1] ? [`1.${p[1]}`] : [`1.${p[1]} to 1.${r[1] - 1}`]
  }
}

const PHP_MINORS = ['5.6', '7.0', '7.1', '7.2', '7.3', '7.4', '8.0', '8.1', '8.2', '8.3', '8.4', '8.5', '8.6']

function phpMinors (constraint: string): Set<string> | null {
  let set
  try { set = parseConstraints(constraint) } catch { return null }
  const out = new Set<string>()
  for (const minor of PHP_MINORS) {
    for (const patch of ['0', '1', '10', '30']) {
      if (satisfiesNormalized(set, `${minor}.${patch}.0`)) { out.add(minor); break }
    }
  }
  return out
}

export const php: Platform = {
  label: 'PHP',
  name: 'PHP',
  dropped: (project, release) => {
    const p = phpMinors(project)
    const r = phpMinors(release)
    if (p === null || r === null) return []
    return PHP_MINORS.filter((m) => p.has(m) && !r.has(m))
  }
}
