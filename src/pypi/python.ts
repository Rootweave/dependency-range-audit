// Python versions: which ones a project supports (its requires-python) that a dependency's release does not (its
// Requires-Python), for the Python versions there are.
import { matchesClause, parseSpecifiers } from './specifier.js'
import { parseVersion } from './version.js'

const PYTHONS = ['2.7', '3.5', '3.6', '3.7', '3.8', '3.9', '3.10', '3.11', '3.12', '3.13', '3.14', '3.15']

/** The minor versions a Requires-Python specifier admits (a minor version counts if its .0 or a later patch does). */
function admittedPythons (spec: string): Set<string> | null {
  let clauses
  try { clauses = parseSpecifiers(spec) } catch { return null }
  const out = new Set<string>()
  for (const minor of PYTHONS) {
    for (const patch of ['0', '1', '5', '10', '20']) {
      const text = `${minor}.${patch}`
      const v = parseVersion(text)
      if (v !== null && clauses.every((c) => matchesClause(c, text, v))) { out.add(minor); break }
    }
  }
  return out
}

/** The Python versions the project supports and the release does not, oldest first; [] if unknown. */
export function pythonsDropped (projectRequiresPython: string | undefined, releaseRequiresPython: string | null): string[] {
  if (projectRequiresPython === undefined || releaseRequiresPython === null) return []
  const project = admittedPythons(projectRequiresPython)
  const release = admittedPythons(releaseRequiresPython)
  if (project === null || release === null) return []
  return PYTHONS.filter((p) => project.has(p) && !release.has(p))
}
