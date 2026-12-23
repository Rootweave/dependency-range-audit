// RubyGems requirements (Gem::Requirement): a list of "op version" strings that must all hold; `~> 1.2` is
// `>= 1.2` and `< 2` (Gem::Version#bump).
import { compareGemVersions, gemBump, gemRelease, GemVersionError, isGemPrerelease } from './version.js'

export type GemOp = '=' | '!=' | '>' | '<' | '>=' | '<=' | '~>'
export interface GemComparator { op: GemOp, version: string }

// Gem::Requirement::PATTERN (Ruby's \s is ASCII whitespace). Two-character operators come first in the alternation; in
// Ruby, backtracking from a failed version match reaches them, with the same result.
const SPACE = '[ \\t\\n\\v\\f\\r]*'
const PATTERN = new RegExp(`^${SPACE}(>=|<=|~>|!=|=|>|<)?${SPACE}([0-9]+(?:\\.[0-9a-zA-Z]+)*(?:-[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*)?)${SPACE}$`)

/** Gem::Requirement.parse for one requirement string. */
export function parseGemComparator (text: string): GemComparator {
  const m = PATTERN.exec(text)
  if (m === null) throw new GemVersionError(`invalid RubyGems requirement ${JSON.stringify(text)}`)
  return { op: (m[1] ?? '=') as GemOp, version: m[2] as string }
}

/** Gem::Requirement.new(strings): every string one comparator; none is ">= 0". */
export function parseGemRequirement (strings: string[]): GemComparator[] {
  const list = strings.map(parseGemComparator)
  return list.length === 0 ? [{ op: '>=', version: '0' }] : list
}

function holds (c: GemComparator, v: string): boolean {
  const x = compareGemVersions(v, c.version)
  switch (c.op) {
    case '=': return x === 0
    case '!=': return x !== 0
    case '>': return x > 0
    case '<': return x < 0
    case '>=': return x >= 0
    case '<=': return x <= 0
    case '~>': return x >= 0 && compareGemVersions(gemRelease(v), gemBump(c.version)) < 0
  }
}

/** Gem::Requirement#satisfied_by?. */
export const gemSatisfiedBy = (req: GemComparator[], version: string): boolean => req.every((c) => holds(c, version))

/** Gem::Requirement#prerelease?: a comparator names a pre-release (Bundler then considers pre-releases). */
export const gemRequirementPrerelease = (req: GemComparator[]): boolean => req.some((c) => isGemPrerelease(c.version))
