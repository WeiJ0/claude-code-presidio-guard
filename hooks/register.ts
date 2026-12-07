import type { EngineInterface, On } from 'claude-code'
import { closeWorker, ensureWorker, getStats, recordError, scanText } from './client'
import { buildDefaultConfig, loadConfig } from './config'
import type { PluginUserConfig, ResolvedConfig } from './config'
import {
  formatBlockReason,
  formatErrorBlockReason,
  isPathExcluded,
  summarizeFindings,
} from './redact'
import type { ScanResult } from './redact'

let savedOptions: PluginUserConfig = {}
let cachedConfig: ResolvedConfig | undefined

async function getConfig($: EngineInterface): Promise<ResolvedConfig> {
  if (cachedConfig) return cachedConfig
  let cwd = ''
  try {
    cwd = await $.session.cwd()
  } catch {
    cwd = ''
  }
  cachedConfig = await loadConfig($, savedOptions, cwd)
  return cachedConfig
}

function getEffectiveOnError(): 'block' | 'allow' {
  if (cachedConfig) return cachedConfig.onError
  return savedOptions.onError === 'allow' ? 'allow' : 'block'
}

type SafeScanOutcome =
  | { kind: 'ok'; result: ScanResult }
  | { kind: 'error-block'; reason: string }
  | { kind: 'error-allow'; reason: string }

async function safeScan(
  $: EngineInterface,
  text: string,
  source: string,
): Promise<SafeScanOutcome> {
  const cfg = await getConfig($)
  try {
    const result = await scanText($, cfg, text, source)
    if (result.action === 'mask' && result.findings.length > 0) {
      $.ui.status(
        `masked ${result.findings.length} (${summarizeFindings(result.findings)}) in ${source} [${result.roundTripMs}ms]`,
      )
    } else if (result.action === 'block') {
      $.ui.status(`blocked ${source}: ${result.blockedEntities.join(', ')}`)
    }
    return { kind: 'ok', result }
  } catch (err) {
    recordError()
    const detail = err instanceof Error ? err.message : String(err)
    $.ui.log(`presidio-guard error (${source}): ${detail}`, { to: 'debug' })
    if (cfg.onError === 'allow') {
      $.ui.status(`scanner error (${source}) — allowed (onError=allow)`)
      return { kind: 'error-allow', reason: detail }
    }
    $.ui.status(`scanner error (${source}) — blocked (onError=block)`)
    return { kind: 'error-block', reason: formatErrorBlockReason(source, detail) }
  }
}

async function warmupInBackground($: EngineInterface, cwd: string): Promise<void> {
  cachedConfig = await loadConfig($, savedOptions, cwd)
  if (!cachedConfig.enabled) return
  try {
    await ensureWorker($, cachedConfig)
  } catch (err) {
    $.ui.log(`presidio-guard warmup failed: ${String(err)}`, { to: 'debug' })
  }
}

function formatStatusReport(cfg: ResolvedConfig): string {
  const s = getStats()
  const lines = [
    `presidio-guard status`,
    `- enabled: ${cfg.enabled}`,
    `- defaultMode: ${cfg.defaultMode} | scoreThreshold: ${cfg.scoreThreshold} | onError: ${cfg.onError} | binaryAction: ${cfg.binaryAction}`,
    `- configSource: ${cfg.configSource}`,
    `- workerRunning: ${s.workerRunning}${s.workerLoadMs !== null ? ` (load ${s.workerLoadMs}ms)` : ''}`,
    `- scans: ${s.scans} | maskedItems: ${s.maskedItems} | blockedEvents: ${s.blockedEvents} | errors: ${s.errors}`,
    `- latency: last=${s.lastRoundTripMs ?? '-'}ms (presidio ${s.lastPresidioMs ?? '-'}ms), avg=${s.avgRoundTripMs ?? '-'}ms (presidio ${s.avgPresidioMs ?? '-'}ms)`,
  ]
  return lines.join('\n')
}

export function register(on: On, options?: PluginUserConfig): void {
  savedOptions = options ?? {}
  cachedConfig = undefined

  // 1. Session lifecycle: register /presidio-status and warm up the persistent Presidio worker
  on('session.start', async ($, e, next) => {
    try {
      await $.command.register({
        name: 'presidio-status',
        description: 'Show presidio-guard protection status, policy, and scan latency',
      })
    } catch (err) {
      $.ui.log(`Failed to register /presidio-status: ${String(err)}`, { to: 'debug' })
    }
    const started = await next(e)
    void warmupInBackground($, e.cwd)
    return started
  })

  on('session.end', async ($, e, next) => {
    await closeWorker($)
    return next(e)
  })

  // 2. Status slash command
  on('command.run', { command: 'presidio-status' }, async $ => {
    const cfg = cachedConfig ?? buildDefaultConfig($.plugin.root, savedOptions)
    return { text: formatStatusReport(cfg), isTextDisplayOnly: true }
  })

  // 3. Slash command arguments (prompt.submit cannot rewrite text when e.command is set)
  on('command.run', async ($, e, next) => {
    if (e.command === 'presidio-status' || !e.args || !e.args.trim()) {
      return next(e)
    }
    const outcome = await safeScan($, e.args, `command /${e.command}`)
    if (outcome.kind === 'error-block') {
      return { text: outcome.reason, isTextDisplayOnly: true }
    }
    if (outcome.kind === 'error-allow') {
      return next(e)
    }
    if (outcome.result.action === 'block') {
      return {
        text: formatBlockReason(`command /${e.command}`, outcome.result.blockedEntities),
        isTextDisplayOnly: true,
      }
    }
    if (outcome.result.action === 'mask') {
      return next({ ...e, args: outcome.result.text })
    }
    return next(e)
  }).catch(($, e, next) => {
    if (next.called || getEffectiveOnError() === 'allow') return next(e)
    return {
      text: formatErrorBlockReason(`command /${e.command}`, next.error.kind),
      isTextDisplayOnly: true,
    }
  })

  // 4. User prompts
  on('prompt.submit', async ($, e, next) => {
    if (e.command || !e.text || !e.text.trim()) {
      return next(e)
    }
    const outcome = await safeScan($, e.text, 'prompt')
    if (outcome.kind === 'error-block') {
      return { drop: outcome.reason }
    }
    if (outcome.kind === 'error-allow') {
      return next(e)
    }
    if (outcome.result.action === 'block') {
      return { drop: formatBlockReason('prompt', outcome.result.blockedEntities) }
    }
    if (outcome.result.action === 'mask') {
      return next({ ...e, text: outcome.result.text })
    }
    return next(e)
  }).catch(($, e, next) => {
    if (next.called || getEffectiveOnError() === 'allow') return next(e)
    return { drop: formatErrorBlockReason('prompt', next.error.kind) }
  })

  // 5. @file mentions, IDE file context, nested memory, and MCP resource attachments
  // Narrowed with a matcher so Claude Code skips our hook on internal engine reminders
  // (such as skill_listing and output_style_instructions).
  on(
    'prompt.attachment',
    {
      type: [
        'file',
        'edited_text_file',
        'changed_file',
        'mcp_resource',
        'nested_memory',
        'opened_file_in_ide',
        'selected_lines_in_ide',
        'queued_command',
      ],
    },
    async ($, e, next) => {
      const text = (e as { text?: unknown }).text
      const origin = (e as { origin?: { kind?: string } }).origin
      if (typeof text !== 'string' || !text.trim() || origin?.kind === 'plugin') {
        return next(e)
      }
      const label = `attachment (${String((e as { type?: string }).type ?? 'file')})`
      const outcome = await safeScan($, text, label)
      if (outcome.kind === 'error-block') {
        return { text: `[${outcome.reason}]` }
      }
      if (outcome.kind === 'error-allow') {
        return next(e)
      }
      if (outcome.result.action === 'block') {
        return { text: `[${formatBlockReason(label, outcome.result.blockedEntities)}]` }
      }
      if (outcome.result.action === 'mask') {
        return next({ ...e, text: outcome.result.text } as typeof e)
      }
      return next(e)
    },
  ).catch(($, e, next) => {
    if (next.called || getEffectiveOnError() === 'allow') return next(e)
    return { text: `[${formatErrorBlockReason('attachment', next.error.kind)}]` }
  })

  // 6. Skill prompt expansions
  on('skill.prompt', async ($, e, next) => {
    if (!e.text || !e.text.trim()) return next(e)
    const label = `skill ${String((e as { skill?: string }).skill ?? '')}`.trim()
    const outcome = await safeScan($, e.text, label)
    if (outcome.kind === 'error-block') {
      return { text: `[${outcome.reason}]` }
    }
    if (outcome.kind === 'error-allow') {
      return next(e)
    }
    if (outcome.result.action === 'block') {
      return { text: `[${formatBlockReason(label, outcome.result.blockedEntities)}]` }
    }
    if (outcome.result.action === 'mask') {
      return next({ ...e, text: outcome.result.text })
    }
    return next(e)
  }).catch(($, e, next) => {
    if (next.called || getEffectiveOnError() === 'allow') return next(e)
    return { text: `[${formatErrorBlockReason('skill', next.error.kind)}]` }
  })

  // 7. Read tool: mask or block file contents; handle binary (image/PDF) per binaryAction
  on('tool.call', { tool: 'Read' }, async ($, e, next) => {
    const ran = await next(e)
    if (ran.deny !== undefined || ran.isError) return ran

    const cfg = await getConfig($)
    const filePath = typeof (e as { file_path?: unknown }).file_path === 'string'
      ? (e as { file_path: string }).file_path
      : ''
    if (!cfg.enabled || isPathExcluded(filePath, cfg.excludePaths)) {
      return ran
    }

    const resObj = ran.result as
      | { type?: string; file?: { content?: string; [k: string]: unknown }; [k: string]: unknown }
      | undefined
    if (!resObj || typeof resObj !== 'object') return ran

    if (resObj.type !== 'text') {
      if (cfg.binaryAction === 'block') {
        return {
          deny: `Blocked by presidio-guard (Read ${filePath}): binary content (${String(resObj.type ?? 'unknown')}) cannot be scanned by text Presidio and binaryAction is "block".`,
        }
      }
      if (cfg.binaryAction === 'warn') {
        $.ui.log(
          `presidio-guard: skipped binary Read (${String(resObj.type ?? 'unknown')}) for ${filePath}`,
        )
      }
      return ran
    }

    const content = resObj.file?.content
    if (typeof content !== 'string' || !content.trim()) return ran

    const outcome = await safeScan($, content, `Read ${filePath}`)
    if (outcome.kind === 'error-block') return { deny: outcome.reason }
    if (outcome.kind === 'error-allow') return ran
    if (outcome.result.action === 'block') {
      return { deny: formatBlockReason(`Read ${filePath}`, outcome.result.blockedEntities) }
    }
    if (outcome.result.action === 'mask') {
      return {
        result: {
          ...resObj,
          file: { ...resObj.file, content: outcome.result.text },
        },
      }
    }
    return ran
  }).catch(($, e, next) => {
    if (getEffectiveOnError() === 'allow') return next(e)
    return { deny: formatErrorBlockReason('Read', next.error.kind) }
  })

  // 8. Bash tool: mask or block stdout and stderr
  on('tool.call', { tool: 'Bash' }, async ($, e, next) => {
    const ran = await next(e)
    if (ran.deny !== undefined || ran.isError) return ran

    const resObj = ran.result as { stdout?: unknown; stderr?: unknown; [k: string]: unknown } | undefined
    if (!resObj || typeof resObj !== 'object') return ran

    const stdout = typeof resObj.stdout === 'string' ? resObj.stdout : ''
    const stderr = typeof resObj.stderr === 'string' ? resObj.stderr : ''
    if (!stdout.trim() && !stderr.trim()) return ran

    const cmdPreview = typeof (e as { command?: unknown }).command === 'string'
      ? (e as { command: string }).command.slice(0, 48)
      : 'Bash'

    const [outRes, errRes] = await Promise.all([
      stdout.trim() ? safeScan($, stdout, `Bash stdout (${cmdPreview})`) : Promise.resolve(null),
      stderr.trim() ? safeScan($, stderr, `Bash stderr (${cmdPreview})`) : Promise.resolve(null),
    ])

    for (const item of [outRes, errRes]) {
      if (!item) continue
      if (item.kind === 'error-block') return { deny: item.reason }
      if (item.kind === 'ok' && item.result.action === 'block') {
        return { deny: formatBlockReason(`Bash (${cmdPreview})`, item.result.blockedEntities) }
      }
    }

    const maskedStdout = outRes?.kind === 'ok' && outRes.result.action === 'mask' ? outRes.result.text : stdout
    const maskedStderr = errRes?.kind === 'ok' && errRes.result.action === 'mask' ? errRes.result.text : stderr
    if (maskedStdout === stdout && maskedStderr === stderr) return ran

    return {
      result: {
        ...resObj,
        stdout: maskedStdout,
        stderr: maskedStderr,
      },
    }
  }).catch(($, e, next) => {
    if (getEffectiveOnError() === 'allow') return next(e)
    return { deny: formatErrorBlockReason('Bash', next.error.kind) }
  })

  // 9. Grep tool: mask or block matched file content
  on('tool.call', { tool: 'Grep' }, async ($, e, next) => {
    const ran = await next(e)
    if (ran.deny !== undefined || ran.isError) return ran

    const resObj = ran.result as { content?: unknown; [k: string]: unknown } | undefined
    if (!resObj || typeof resObj !== 'object' || typeof resObj.content !== 'string' || !resObj.content.trim()) {
      return ran
    }

    const outcome = await safeScan($, resObj.content, 'Grep')
    if (outcome.kind === 'error-block') return { deny: outcome.reason }
    if (outcome.kind === 'error-allow') return ran
    if (outcome.result.action === 'block') {
      return { deny: formatBlockReason('Grep', outcome.result.blockedEntities) }
    }
    if (outcome.result.action === 'mask') {
      return { result: { ...resObj, content: outcome.result.text } }
    }
    return ran
  }).catch(($, e, next) => {
    if (getEffectiveOnError() === 'allow') return next(e)
    return { deny: formatErrorBlockReason('Grep', next.error.kind) }
  })

  // 10. WebFetch tool: mask or block fetched text
  on('tool.call', { tool: 'WebFetch' }, async ($, e, next) => {
    const ran = await next(e)
    if (ran.deny !== undefined || ran.isError) return ran

    const resObj = ran.result as { result?: unknown; [k: string]: unknown } | undefined
    if (!resObj || typeof resObj !== 'object' || typeof resObj.result !== 'string' || !resObj.result.trim()) {
      return ran
    }

    const outcome = await safeScan($, resObj.result, 'WebFetch')
    if (outcome.kind === 'error-block') return { deny: outcome.reason }
    if (outcome.kind === 'error-allow') return ran
    if (outcome.result.action === 'block') {
      return { deny: formatBlockReason('WebFetch', outcome.result.blockedEntities) }
    }
    if (outcome.result.action === 'mask') {
      return { result: { ...resObj, result: outcome.result.text } }
    }
    return ran
  }).catch(($, e, next) => {
    if (getEffectiveOnError() === 'allow') return next(e)
    return { deny: formatErrorBlockReason('WebFetch', next.error.kind) }
  })

  // 11. MCP tools: tool.run supports replacing what Claude reads via `content` blocks
  on('tool.run', { tool: /^mcp__/ }, async ($, e, next) => {
    const ran = await next(e)
    if (ran.deny !== undefined || ran.isError) return ran

    const text = typeof ran.text === 'string'
      ? ran.text
      : typeof ran.result === 'string'
        ? ran.result
        : ''
    if (!text.trim()) return ran

    const toolName = String(e.tool)
    const outcome = await safeScan($, text, `MCP ${toolName}`)
    if (outcome.kind === 'error-block') return { deny: outcome.reason }
    if (outcome.kind === 'error-allow') return ran
    if (outcome.result.action === 'block') {
      return { deny: formatBlockReason(`MCP ${toolName}`, outcome.result.blockedEntities) }
    }
    if (outcome.result.action === 'mask') {
      return {
        result: ran.result,
        content: [{ type: 'text', text: outcome.result.text }],
      }
    }
    return ran
  }).catch(($, e, next) => {
    if (getEffectiveOnError() === 'allow') return next(e)
    return { deny: formatErrorBlockReason(`MCP ${String(e.tool)}`, next.error.kind) }
  })
}
