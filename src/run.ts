// Audits the declared ranges of manifests with the given sources.
import { auditRange, type RangeAudit } from './audit.js'
import { ecosystems, poetry } from './ecosystems.js'
import type { Declared, Skipped } from './manifests.js'
import type { Sources } from './sources.js'
import type { OsvRecord } from './osv.js'

export interface Finding {
  declared: Omit<Declared, 'withRange'>
  audit: RangeAudit
  /** The declaration with the rewritten range, if there is one. */
  suggestion: string | null
  /** The declaration with each series floor's rewritten range (see RangeAudit.seriesFloors). */
  seriesSuggestions: Array<string | null>
  /** The declaration with RangeAudit.perAlternative, if there is one. */
  perAlternativeSuggestion: string | null
}

export interface Report {
  /** Manifests that could not be read or parsed. */
  unreadable?: Array<{ file: string, error: string }>
  findings: Finding[]
  skipped: Skipped[]
  errors: Array<{ declared: Omit<Declared, 'withRange'>, error: string }>
}

async function mapLimit<T, R> (items: T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const results = new Array<R>(items.length)
  let next = 0
  const worker = async (): Promise<void> => {
    while (next < items.length) {
      const i = next++
      results[i] = await fn(items[i] as T)
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker))
  return results
}

const plain = ({ withRange: _, ...rest }: Declared): Omit<Declared, 'withRange'> => rest

/**
 * The records without the ignored advisories: an id or alias names a vulnerability, and every record linked to it
 * through aliases (in either direction) is left out, as the report groups them.
 */
function withoutIgnored (records: OsvRecord[], ignored: Set<string>): OsvRecord[] {
  const names = (r: OsvRecord): string[] => [r.id, ...(Array.isArray(r.aliases) ? r.aliases : [])].filter((x): x is string => typeof x === 'string').map((x) => x.toUpperCase())
  const dropped = new Set<string>(ignored)
  let changed = true
  while (changed) {
    changed = false
    for (const r of records) {
      const n = names(r)
      if (n.some((x) => dropped.has(x)) && n.some((x) => !dropped.has(x))) {
        for (const x of n) dropped.add(x)
        changed = true
      }
    }
  }
  return records.filter((r) => !names(r).some((x) => dropped.has(x)))
}

export interface AuditOptions {
  concurrency?: number
  /** Advisory ids (or aliases such as CVE ids) to leave out. */
  ignore?: string[]
}

export async function auditDeclared (declared: Declared[], skipped: Skipped[], sources: Sources, options: AuditOptions | number = {}): Promise<Report> {
  const { concurrency = 8, ignore = [] } = typeof options === 'number' ? { concurrency: options } : options
  const ignored = new Set(ignore.map((id) => id.toUpperCase()))
  const report: Report = { findings: [], skipped, errors: [] }
  const outcomes = await mapLimit(declared, concurrency, async (d) => {
    const eco = d.flavor === 'poetry' ? poetry : ecosystems[d.ecosystem]
    try {
      const [published, allRecords] = await Promise.all([sources.versions(d.ecosystem, d.name), sources.advisories(d.ecosystem, d.name)])
      const records = ignored.size === 0 ? allRecords : withoutIgnored(allRecords, ignored)
      const audit = auditRange(eco, d.name, d.range, published, records, d.context)
      const suggestion = audit.rewritten === null ? null : d.withRange(audit.rewritten)
      const seriesSuggestions = audit.seriesFloors.map((s) => (s.rewritten === null ? null : d.withRange(s.rewritten)))
      const perAlternativeSuggestion = audit.perAlternative === null ? null : d.withRange(audit.perAlternative)
      return { finding: { declared: plain(d), audit, suggestion, seriesSuggestions, perAlternativeSuggestion } }
    } catch (error) {
      return { error: { declared: plain(d), error: (error as Error).message } }
    }
  })
  for (const o of outcomes) {
    if (o.finding !== undefined) report.findings.push(o.finding)
    else if (o.error !== undefined) report.errors.push(o.error)
  }
  return report
}
