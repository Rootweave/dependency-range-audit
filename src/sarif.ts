// SARIF 2.1.0 output (for GitHub code scanning and other SARIF viewers): one result per declaration that admits
// known-vulnerable versions, at the declaration's line.
import { readFileSync } from 'node:fs'
import type { Report } from './run.js'

function toolVersion (): string {
  try {
    return (JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version: string }).version
  } catch {
    return 'unknown'
  }
}

export function toSarif (report: Report): object {
  const results = report.findings.filter((f) => f.audit.vulnerable.length > 0).map((f) => {
    const { declared: d, audit: a } = f
    const lines = [
      `${d.text} admits ${a.vulnerable.length} known-vulnerable ${a.vulnerable.length === 1 ? 'version' : 'versions'} of ${d.name} (${a.distinct.join(', ')}).`
    ]
    if (a.status === 'raise-floor') {
      lines.push(f.suggestion !== null ? `Smallest safe lower bound ${a.safeFloor as string}: ${f.suggestion}` : `Smallest safe lower bound: ${a.safeFloor as string}.`)
    } else {
      lines.push(a.nextSafeOutside !== null ? `The newest admitted version is vulnerable; the next safe version, ${a.nextSafeOutside}, is outside the range.` : 'The newest admitted version is vulnerable, and no safe newer version is published.')
    }
    return {
      ruleId: a.status === 'raise-floor' ? 'admits-vulnerable-versions' : 'no-safe-version-in-range',
      level: a.status === 'raise-floor' ? 'warning' : 'error',
      message: { text: lines.join(' ') },
      locations: [{
        physicalLocation: {
          artifactLocation: { uri: d.file.replace(/\\/g, '/') },
          ...(d.line > 0 ? { region: { startLine: d.line } } : {})
        }
      }],
      partialFingerprints: { declaration: `${d.ecosystem}/${d.name}/${d.section}` },
      properties: { ecosystem: d.ecosystem, package: d.name, range: d.range, advisories: a.distinct, vulnerableVersions: a.vulnerable.map((v) => v.version), safeFloor: a.safeFloor, suggestion: f.suggestion }
    }
  })
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'dependency-range-audit',
          version: toolVersion(),
          informationUri: 'https://github.com/Rootweave/dependency-range-audit',
          rules: [
            { id: 'admits-vulnerable-versions', shortDescription: { text: 'A declared dependency range admits known-vulnerable versions; a higher lower bound excludes them.' } },
            { id: 'no-safe-version-in-range', shortDescription: { text: 'A declared dependency range admits known-vulnerable versions and no safe version.' } }
          ]
        }
      },
      results,
      // Manifests that could not be read are reported as failed tool executions.
      invocations: [{
        executionSuccessful: (report.unreadable ?? []).length === 0 && report.errors.length === 0,
        toolExecutionNotifications: [
          ...(report.unreadable ?? []).map((u) => ({ level: 'error', message: { text: `${u.file}: ${u.error}` } })),
          ...report.errors.map((e) => ({ level: 'error', message: { text: `${e.declared.file}:${e.declared.line} ${e.declared.text}: ${e.error}` } }))
        ]
      }]
    }]
  }
}
