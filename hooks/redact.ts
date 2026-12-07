export type Finding = {
  entity: string
  mode: 'mask' | 'block'
  score: number
  start: number
  end: number
}

export type ScanResult = {
  action: 'allow' | 'mask' | 'block'
  text: string
  lang: string
  findings: Finding[]
  blockedEntities: string[]
  ms: number
  roundTripMs: number
}

export function formatBlockReason(source: string, entities: readonly string[]): string {
  const unique = Array.from(new Set(entities))
  const list = unique.length > 0 ? unique.join(', ') : 'SENSITIVE_DATA'
  return `Blocked by presidio-guard (${source}): detected sensitive data [${list}]. Remove or allowlist it before sending to Claude.`
}

export function formatErrorBlockReason(source: string, reason: string): string {
  return `Blocked by presidio-guard (${source}): Presidio scanner failed (${reason}) and onError is set to "block".`
}

export function summarizeFindings(findings: readonly Finding[]): string {
  const counts = new Map<string, number>()
  for (const item of findings) {
    counts.set(item.entity, (counts.get(item.entity) ?? 0) + 1)
  }
  return Array.from(counts.entries())
    .map(([entity, count]) => (count > 1 ? `${entity}×${count}` : entity))
    .join(', ')
}

export function isPathExcluded(filePath: string | undefined, excludePaths: readonly string[]): boolean {
  if (!filePath || excludePaths.length === 0) return false
  const normalized = filePath.replaceAll('\\', '/')
  for (const pattern of excludePaths) {
    const clean = pattern.replaceAll('\\', '/').trim()
    if (!clean) continue
    if (normalized === clean || normalized.endsWith('/' + clean) || normalized.includes(clean)) {
      return true
    }
  }
  return false
}
