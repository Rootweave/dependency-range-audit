// Python versions a Requires-Python specifier admits, by minor version.
import { matchesClause, parseSpecifiers } from './specifier.js'
import { parseVersion } from './version.js'

export const PYTHONS = ['2.7', '3.4', '3.5', '3.6', '3.7', '3.8', '3.9', '3.10', '3.11', '3.12', '3.13', '3.14', '3.15']

/** The minor versions a Requires-Python specifier admits (a minor version counts if any of its patches does). */
export function supportedPythons (spec: string): Set<string> | null {
  let clauses
  try { clauses = parseSpecifiers(spec) } catch { return null }
  const out = new Set<string>()
  for (const minor of PYTHONS) {
    for (let patch = 0; patch <= 50; patch++) {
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
  const project = supportedPythons(projectRequiresPython)
  const release = supportedPythons(releaseRequiresPython)
  if (project === null || release === null) return []
  return PYTHONS.filter((p) => project.has(p) && !release.has(p))
}
