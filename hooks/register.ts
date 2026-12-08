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
import { isSetupRunning, runPresidioSetup } from './setup'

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

// Errored tool results (e.g. Bash exiting non-zero) still carry stdout/stderr in `text`,
// and the model reads that text, so it must be scanned like a successful result.
// A hook cannot hand back a rewritten error record, so masked or blocked output goes out as a deny.
async function guardErroredResult<T extends { isError?: boolean; text?: unknown; result?: unknown }>(
  $: EngineInterface,
  ran: T,
  source: string,
): Promise<T | { deny: string }> {
  const text = typeof ran.text === 'string'
    ? ran.text
    : typeof ran.result === 'string'
      ? ran.result
      : ''
  if (!text.trim()) return ran
  const cfg = await getConfig($)
  if (!cfg.enabled) return ran
  const outcome = await safeScan($, text, source)
  if (outcome.kind === 'error-block') return { deny: outcome.reason }
  if (outcome.kind === 'error-allow') return ran
  if (outcome.result.action === 'block') {
    return { deny: formatBlockReason(source, outcome.result.blockedEntities) }
  }
  if (outcome.result.action === 'mask') return { deny: outcome.result.text }
  return ran
}

// Result-checking hooks have already run the tool once next.called is true; calling next
// again could execute the tool a second time, so the result is withheld instead.
function toolCatchFallback(called: boolean, source: string, reason: string): { deny: string } | undefined {
  if (!called && getEffectiveOnError() === 'allow') return undefined
  return { deny: formatErrorBlockReason(source, reason) }
}

async function warmupInBackground($: EngineInterface, cwd: string): Promise<void> {
  cachedConfig = await loadConfig($, savedOptions, cwd)
  if (!cachedConfig.enabled) return

  let pythonExists = false
  try {
    pythonExists = await $.fs.exists(cachedConfig.pythonPath)
  } catch {
    pythonExists = false
  }

  if (!pythonExists) {
    $.ui.status('not set up — run /presidio-setup')
    $.ui.toast(
      'presidio-guard: run /presidio-setup to install Python & spaCy models (~91 MB, or --en-only ~15 MB)',
    )
    return
  }

  try {
    await ensureWorker($, cachedConfig)
  } catch (err) {
    $.ui.log(`presidio-guard warmup failed: ${String(err)}`, { to: 'debug' })
  }
}

async function formatStatusReport($: EngineInterface, cfg: ResolvedConfig): Promise<string> {
  const s = getStats()
  let pythonExists = false
  try {
    pythonExists = await $.fs.exists(cfg.pythonPath)
  } catch {
    pythonExists = false
  }
  const lines = [
    `presidio-guard status`,
    `- enabled: ${cfg.enabled}`,
    `- defaultMode: ${cfg.defaultMode} | scoreThreshold: ${cfg.scoreThreshold} | onError: ${cfg.onError} | binaryAction: ${cfg.binaryAction}`,
    `- configSource: ${cfg.configSource}`,
    `- python: ${cfg.pythonPath} (${cfg.pythonSource}, ${pythonExists ? 'ready' : 'not installed'})`,
    `- workerRunning: ${s.workerRunning}${s.workerLoadMs !== null ? ` (load ${s.workerLoadMs}ms)` : ''}${isSetupRunning() ? ' [setup in progress]' : ''}`,
    `- scans: ${s.scans} | maskedItems: ${s.maskedItems} | blockedEvents: ${s.blockedEvents} | errors: ${s.errors}`,
    `- latency: last=${s.lastRoundTripMs ?? '-'}ms (presidio ${s.lastPresidioMs ?? '-'}ms), avg=${s.avgRoundTripMs ?? '-'}ms (presidio ${s.avgPresidioMs ?? '-'}ms)`,
  ]
  if (!pythonExists) {
    lines.push('- next step: run /presidio-setup (or /presidio-setup --en-only for English-only ~15 MB)')
  }
  return lines.join('\n')
}

async function handleSetupCommand($: EngineInterface, args: string): Promise<string> {
  const tokens = args.trim().split(/\s+/).filter(Boolean)
  const enOnly = tokens.includes('--en-only')
  const reinstall = tokens.includes('--reinstall')

  let cwd = ''
  try {
    cwd = await $.session.cwd()
  } catch {
    cwd = ''
  }

  const cfg = await loadConfig($, savedOptions, cwd)
  await closeWorker($)
  const outcome = await runPresidioSetup($, cfg, { enOnly, reinstall })
  if (!outcome.ok) {
    return outcome.message
  }

  cachedConfig = await loadConfig($, savedOptions, cwd)
  try {
    await ensureWorker($, cachedConfig)
  } catch (err) {
    return `${outcome.message}\nWarning: worker warmup failed: ${String(err)}`
  }
  return outcome.message
}

type NotebookOutput = {
  output_type?: string
  text?: unknown
  image?: unknown
  [k: string]: unknown
}

type NotebookCell = {
  cellType?: string
  cell_id?: string
  source?: unknown
  outputs?: unknown
  [k: string]: unknown
}

type ReadPartsPage = {
  base64?: unknown
  mediaType?: unknown
  error?: unknown
  text?: unknown
  [k: string]: unknown
}

type ReadResultObject = {
  type?: string
  file?: {
    content?: unknown
    cells?: unknown
    [k: string]: unknown
  }
  pages?: unknown
  [k: string]: unknown
}

async function handleNotebookRead(
  $: EngineInterface,
  cfg: ResolvedConfig,
  filePath: string,
  resObj: ReadResultObject,
): Promise<{ kind: 'unchanged' } | { kind: 'masked'; result: ReadResultObject } | { kind: 'deny'; reason: string }> {
  const rawCells = resObj.file?.cells
  if (!Array.isArray(rawCells) || rawCells.length === 0) {
    return { kind: 'unchanged' }
  }

  let changed = false
  let imageOutputCount = 0
  const nextCells: unknown[] = []

  for (let i = 0; i < rawCells.length; i += 1) {
    const cell = rawCells[i]
    if (!cell || typeof cell !== 'object') {
      nextCells.push(cell)
      continue
    }

    const cellObj = cell as NotebookCell
    const cellId = typeof cellObj.cell_id === 'string' && cellObj.cell_id ? cellObj.cell_id : `#${i}`
    let cellChanged = false
    let nextSource = cellObj.source

    if (typeof cellObj.source === 'string' && cellObj.source.trim()) {
      const outcome = await safeScan($, cellObj.source, `Read ${filePath} [cell ${cellId}]`)
      if (outcome.kind === 'error-block') return { kind: 'deny', reason: outcome.reason }
      if (outcome.kind === 'ok' && outcome.result.action === 'block') {
        return {
          kind: 'deny',
          reason: formatBlockReason(`Read ${filePath} [cell ${cellId}]`, outcome.result.blockedEntities),
        }
      }
      if (outcome.kind === 'ok' && outcome.result.action === 'mask') {
        nextSource = outcome.result.text
        cellChanged = true
      }
    }

    let nextOutputs = cellObj.outputs
    if (Array.isArray(cellObj.outputs)) {
      let outputsChanged = false
      const mappedOutputs: unknown[] = []

      for (let j = 0; j < cellObj.outputs.length; j += 1) {
        const out = cellObj.outputs[j]
        if (!out || typeof out !== 'object') {
          mappedOutputs.push(out)
          continue
        }
        const outObj = out as NotebookOutput

        if (outObj.image !== undefined && outObj.image !== null) {
          imageOutputCount += 1
          if (cfg.binaryAction === 'block') {
            return {
              kind: 'deny',
              reason: `Blocked by presidio-guard (Read ${filePath} [cell ${cellId} output #${j}]): notebook image output cannot be scanned by text Presidio and binaryAction is "block".`,
            }
          }
        }

        if (typeof outObj.text === 'string' && outObj.text.trim()) {
          const outcome = await safeScan($, outObj.text, `Read ${filePath} [cell ${cellId} output #${j}]`)
          if (outcome.kind === 'error-block') return { kind: 'deny', reason: outcome.reason }
          if (outcome.kind === 'ok' && outcome.result.action === 'block') {
            return {
              kind: 'deny',
              reason: formatBlockReason(
                `Read ${filePath} [cell ${cellId} output #${j}]`,
                outcome.result.blockedEntities,
              ),
            }
          }
          if (outcome.kind === 'ok' && outcome.result.action === 'mask') {
            mappedOutputs.push({ ...outObj, text: outcome.result.text })
            outputsChanged = true
            continue
          }
        }

        mappedOutputs.push(outObj)
      }

      if (outputsChanged) {
        nextOutputs = mappedOutputs
        cellChanged = true
      }
    }

    if (cellChanged) {
      changed = true
      nextCells.push({ ...cellObj, source: nextSource, outputs: nextOutputs })
    } else {
      nextCells.push(cellObj)
    }
  }

  if (imageOutputCount > 0 && cfg.binaryAction === 'warn') {
    $.ui.log(
      `presidio-guard: skipped ${imageOutputCount} binary image output(s) in notebook ${filePath}`,
    )
  }

  if (!changed) return { kind: 'unchanged' }
  return {
    kind: 'masked',
    result: {
      ...resObj,
      file: { ...resObj.file, cells: nextCells },
    },
  }
}

async function handlePartsRead(
  $: EngineInterface,
  cfg: ResolvedConfig,
  filePath: string,
  resObj: ReadResultObject,
): Promise<{ kind: 'unchanged' } | { kind: 'masked'; result: ReadResultObject } | { kind: 'deny'; reason: string }> {
  const rawPages = Array.isArray(resObj.pages) ? resObj.pages : []
  const hasBinaryPage = rawPages.length === 0 || rawPages.some(p => Boolean(p && typeof p === 'object' && (p as ReadPartsPage).base64))

  if (hasBinaryPage && cfg.binaryAction === 'block') {
    return {
      kind: 'deny',
      reason: `Blocked by presidio-guard (Read ${filePath}): binary content (parts/PDF pages) cannot be scanned by text Presidio and binaryAction is "block".`,
    }
  }

  let changed = false
  const nextPages: unknown[] = []
  for (let i = 0; i < rawPages.length; i += 1) {
    const page = rawPages[i]
    if (!page || typeof page !== 'object') {
      nextPages.push(page)
      continue
    }
    const pageObj = page as ReadPartsPage
    if (typeof pageObj.text === 'string' && pageObj.text.trim()) {
      const outcome = await safeScan($, pageObj.text, `Read ${filePath} [page #${i + 1}]`)
      if (outcome.kind === 'error-block') return { kind: 'deny', reason: outcome.reason }
      if (outcome.kind === 'ok' && outcome.result.action === 'block') {
        return {
          kind: 'deny',
          reason: formatBlockReason(`Read ${filePath} [page #${i + 1}]`, outcome.result.blockedEntities),
        }
      }
      if (outcome.kind === 'ok' && outcome.result.action === 'mask') {
        nextPages.push({ ...pageObj, text: outcome.result.text })
        changed = true
        continue
      }
    }
    nextPages.push(pageObj)
  }

  if (hasBinaryPage && cfg.binaryAction === 'warn') {
    $.ui.log(`presidio-guard: skipped binary page image(s) in Read (parts) for ${filePath}`)
  }

  if (!changed) return { kind: 'unchanged' }
  return {
    kind: 'masked',
    result: { ...resObj, pages: nextPages },
  }
}

export function register(on: On, options?: PluginUserConfig): void {
  savedOptions = options ?? {}
  cachedConfig = undefined

  // 1. Session lifecycle: register /presidio-status & /presidio-setup and warm up worker
  on('session.start', async ($, e, next) => {
    try {
      await $.command.register({
        name: 'presidio-status',
        description: 'Show presidio-guard protection status, policy, and scan latency',
      })
    } catch (err) {
      $.ui.log(`Failed to register /presidio-status: ${String(err)}`, { to: 'debug' })
    }
    try {
      await $.command.register({
        name: 'presidio-setup',
        description: 'Install Presidio Python venv and spaCy models via uv into the plugin data directory',
        argumentHint: '[--en-only] [--reinstall]',
      })
    } catch (err) {
      $.ui.log(`Failed to register /presidio-setup: ${String(err)}`, { to: 'debug' })
    }
    const started = await next(e)
    void warmupInBackground($, e.cwd)
    return started
  })

  on('session.end', async ($, e, next) => {
    await closeWorker($)
    return next(e)
  })

  // 2. Built-in mod slash commands
  on('command.run', { command: 'presidio-status' }, async $ => {
    const cfg = cachedConfig ?? (await getConfig($)) ?? buildDefaultConfig($.plugin.root, savedOptions)
    return { text: await formatStatusReport($, cfg), isTextDisplayOnly: true }
  })

  on('command.run', { command: 'presidio-setup' }, async ($, e) => {
    const text = await handleSetupCommand($, e.args ?? '')
    return { text, isTextDisplayOnly: true }
  })

  // 3. Slash command arguments (prompt.submit cannot rewrite text when e.command is set)
  on('command.run', async ($, e, next) => {
    if (e.command === 'presidio-status' || e.command === 'presidio-setup' || !e.args || !e.args.trim()) {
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

  // 7. Read tool: mask or block text, notebook (.ipynb), and PDF parts text; handle binary per binaryAction
  on('tool.call', { tool: 'Read' }, async ($, e, next) => {
    const ran = await next(e)
    if (ran.deny !== undefined) return ran
    if (ran.isError) return guardErroredResult($, ran, 'Read')

    const cfg = await getConfig($)
    const filePath = typeof (e as { file_path?: unknown }).file_path === 'string'
      ? (e as { file_path: string }).file_path
      : ''
    if (!cfg.enabled || isPathExcluded(filePath, cfg.excludePaths)) {
      return ran
    }

    const resObj = ran.result as ReadResultObject | undefined
    if (!resObj || typeof resObj !== 'object') return ran

    if (resObj.type === 'notebook') {
      const nb = await handleNotebookRead($, cfg, filePath, resObj)
      if (nb.kind === 'deny') return { deny: nb.reason }
      if (nb.kind === 'masked') return { result: nb.result }
      return ran
    }

    if (resObj.type === 'parts') {
      const parts = await handlePartsRead($, cfg, filePath, resObj)
      if (parts.kind === 'deny') return { deny: parts.reason }
      if (parts.kind === 'masked') return { result: parts.result }
      return ran
    }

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
    return toolCatchFallback(next.called, 'Read', next.error.kind) ?? next(e)
  })

  // 8. Bash tool: mask or block stdout and stderr
  on('tool.call', { tool: 'Bash' }, async ($, e, next) => {
    const ran = await next(e)
    if (ran.deny !== undefined) return ran
    if (ran.isError) return guardErroredResult($, ran, 'Bash')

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
    return toolCatchFallback(next.called, 'Bash', next.error.kind) ?? next(e)
  })

  // 9. Grep tool: mask or block matched file content
  on('tool.call', { tool: 'Grep' }, async ($, e, next) => {
    const ran = await next(e)
    if (ran.deny !== undefined) return ran
    if (ran.isError) return guardErroredResult($, ran, 'Grep')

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
    return toolCatchFallback(next.called, 'Grep', next.error.kind) ?? next(e)
  })

  // 10. WebFetch tool: mask or block fetched text
  on('tool.call', { tool: 'WebFetch' }, async ($, e, next) => {
    const ran = await next(e)
    if (ran.deny !== undefined) return ran
    if (ran.isError) return guardErroredResult($, ran, 'WebFetch')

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
    return toolCatchFallback(next.called, 'WebFetch', next.error.kind) ?? next(e)
  })

  // 11. MCP tools: tool.run supports replacing what Claude reads via `content` blocks
  on('tool.run', { tool: /^mcp__/ }, async ($, e, next) => {
    const ran = await next(e)
    if (ran.deny !== undefined) return ran
    if (ran.isError) return guardErroredResult($, ran, `MCP ${String(e.tool)}`)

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
    return toolCatchFallback(next.called, `MCP ${String(e.tool)}`, next.error.kind) ?? next(e)
  })
}
