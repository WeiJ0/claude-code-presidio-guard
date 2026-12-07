import type { Child, EngineInterface } from 'claude-code'
import type { ResolvedConfig } from './config'
import type { Finding, ScanResult } from './redact'
import { isSetupRunning } from './setup'

type RawWorkerMessage = {
  ready?: boolean
  loadMs?: number
  languages?: string[]
  id?: number
  ok?: boolean
  action?: 'allow' | 'mask' | 'block'
  text?: string
  lang?: string
  findings?: Finding[]
  blockedEntities?: string[]
  ms?: number
  error?: string
}

type PendingEntry = {
  resolve: (msg: RawWorkerMessage) => void
  reject: (err: Error) => void
  cancelTimer: () => void
}

export type GuardStats = {
  scans: number
  maskedItems: number
  blockedEvents: number
  errors: number
  workerRunning: boolean
  workerLoadMs: number | null
  lastPresidioMs: number | null
  lastRoundTripMs: number | null
  avgPresidioMs: number | null
  avgRoundTripMs: number | null
}

let activeToken: Child | undefined
let readyPromise: Promise<void> | undefined
let nextRequestId = 1
const pending = new Map<number, PendingEntry>()

let totalScans = 0
let totalMaskedItems = 0
let totalBlockedEvents = 0
let totalErrors = 0
let workerLoadMs: number | null = null
let lastPresidioMs: number | null = null
let lastRoundTripMs: number | null = null
let sumPresidioMs = 0
let sumRoundTripMs = 0

export function getStats(): GuardStats {
  return {
    scans: totalScans,
    maskedItems: totalMaskedItems,
    blockedEvents: totalBlockedEvents,
    errors: totalErrors,
    workerRunning: activeToken !== undefined,
    workerLoadMs,
    lastPresidioMs,
    lastRoundTripMs,
    avgPresidioMs: totalScans > 0 ? Math.round((sumPresidioMs / totalScans) * 10) / 10 : null,
    avgRoundTripMs: totalScans > 0 ? Math.round((sumRoundTripMs / totalScans) * 10) / 10 : null,
  }
}

export function recordError(): void {
  totalErrors += 1
}

function rejectAllPending(err: Error): void {
  for (const [id, entry] of pending.entries()) {
    pending.delete(id)
    entry.cancelTimer()
    entry.reject(err)
  }
}

async function pumpWorker(
  $: EngineInterface,
  token: Child,
  onReady: () => void,
  onFail: (err: Error) => void,
): Promise<void> {
  let buffer = ''
  let becameReady = false

  for (;;) {
    let piece
    try {
      piece = await $.process.read({ token })
    } catch (err) {
      const error = err instanceof Error ? err : new Error(String(err))
      if (!becameReady) onFail(error)
      if (activeToken === token) {
        activeToken = undefined
        readyPromise = undefined
      }
      rejectAllPending(error)
      return
    }

    if ('exit' in piece) {
      const error = new Error(
        `presidio worker exited (code=${String(piece.exit.code)}, signal=${String(piece.exit.signal)})`,
      )
      if (!becameReady) onFail(error)
      if (activeToken === token) {
        activeToken = undefined
        readyPromise = undefined
      }
      rejectAllPending(error)
      return
    }

    if (piece.stream === 'stderr') {
      if ('text' in piece && piece.text) {
        $.ui.log(`presidio stderr: ${piece.text.trim()}`, { to: 'debug' })
      }
      continue
    }

    if (!('text' in piece) || !piece.text) continue
    buffer += piece.text

    let nlIndex: number
    while ((nlIndex = buffer.indexOf('\n')) >= 0) {
      const line = buffer.slice(0, nlIndex).trim()
      buffer = buffer.slice(nlIndex + 1)
      if (!line) continue

      let msg: RawWorkerMessage
      try {
        msg = JSON.parse(line) as RawWorkerMessage
      } catch (err) {
        $.ui.log(`presidio invalid JSON line: ${String(err)}`, { to: 'debug' })
        continue
      }

      if (msg.ready) {
        becameReady = true
        workerLoadMs = typeof msg.loadMs === 'number' ? msg.loadMs : null
        onReady()
        continue
      }

      if (typeof msg.id === 'number') {
        const entry = pending.get(msg.id)
        if (entry) {
          pending.delete(msg.id)
          entry.cancelTimer()
          if (msg.error) {
            entry.reject(new Error(msg.error))
          } else {
            entry.resolve(msg)
          }
        }
      }
    }
  }
}

async function startWorkerInternal($: EngineInterface, cfg: ResolvedConfig): Promise<void> {
  if (isSetupRunning()) {
    readyPromise = undefined
    throw new Error('Python environment setup is in progress. Wait for /presidio-setup to finish and try again.')
  }

  let pythonExists = true
  try {
    pythonExists = await $.fs.exists(cfg.pythonPath)
  } catch {
    pythonExists = true
  }
  if (!pythonExists) {
    readyPromise = undefined
    throw new Error(
      `Python environment not found at ${cfg.pythonPath}. Run /presidio-setup to install Presidio and spaCy models (~91 MB via uv, or /presidio-setup --en-only for ~15 MB), or set pythonPath.`,
    )
  }

  const pluginRoot = $.plugin.root
  const serverScript = `${pluginRoot}/server/server.py`
  const env: Record<string, string> = {
    PYTHONUNBUFFERED: '1',
    PRESIDIO_GUARD_LANGUAGES: cfg.languages.join(','),
  }
  if (cfg.logFile) {
    env.PRESIDIO_GUARD_LOG = cfg.logFile
  }

  let opened: { token: Child }
  try {
    opened = await $.process.open({
      argv: [cfg.pythonPath, serverScript],
      cwd: pluginRoot,
      env,
    })
  } catch (err) {
    readyPromise = undefined
    throw new Error(
      `Failed to start Presidio worker (${cfg.pythonPath} ${serverScript}): ${String(err)}`,
    )
  }

  const token = opened.token
  activeToken = token

  try {
    await new Promise<void>((resolve, reject) => {
      let settled = false
      const timer = $.clock.after(15000, () => {
        if (!settled) {
          settled = true
          reject(new Error('Presidio worker startup timed out after 15000ms'))
        }
      })

      void pumpWorker(
        $,
        token,
        () => {
          if (!settled) {
            settled = true
            timer.cancel()
            resolve()
          }
        },
        err => {
          if (!settled) {
            settled = true
            timer.cancel()
            reject(err)
          }
        },
      )
    })
  } catch (err) {
    if (activeToken === token) {
      activeToken = undefined
      readyPromise = undefined
      try {
        await $.process.close({ token })
      } catch {
        // Ignore close errors after failed startup
      }
    }
    throw err
  }
}

export async function ensureWorker($: EngineInterface, cfg: ResolvedConfig): Promise<void> {
  if (!readyPromise) {
    readyPromise = startWorkerInternal($, cfg)
  }
  await readyPromise
}

export async function closeWorker($: EngineInterface): Promise<void> {
  const token = activeToken
  activeToken = undefined
  readyPromise = undefined
  rejectAllPending(new Error('presidio worker closed'))
  if (token) {
    try {
      await $.process.close({ token })
    } catch {
      // Ignore close errors during shutdown
    }
  }
}

export async function scanText(
  $: EngineInterface,
  cfg: ResolvedConfig,
  text: string,
  source: string,
): Promise<ScanResult> {
  if (!cfg.enabled || !text || !text.trim()) {
    return {
      action: 'allow',
      text,
      lang: 'en',
      findings: [],
      blockedEntities: [],
      ms: 0,
      roundTripMs: 0,
    }
  }

  await ensureWorker($, cfg)
  const token = activeToken
  if (!token) {
    throw new Error('Presidio worker is not running')
  }

  const id = nextRequestId
  nextRequestId += 1

  const startedAt = await $.clock.now()
  const payload = JSON.stringify({
    id,
    op: 'scan',
    text,
    policy: cfg.policy,
  })

  const responsePromise = new Promise<RawWorkerMessage>((resolve, reject) => {
    const timer = $.clock.after(cfg.timeoutMs, () => {
      if (pending.has(id)) {
        pending.delete(id)
        reject(new Error(`Presidio scan timed out after ${cfg.timeoutMs}ms`))
      }
    })
    pending.set(id, {
      resolve,
      reject,
      cancelTimer: () => timer.cancel(),
    })
  })

  await $.process.send({ token, text: payload + '\n' })
  const msg = await responsePromise
  const finishedAt = await $.clock.now()
  const roundTripMs = Math.max(0, Math.round((finishedAt - startedAt) * 10) / 10)
  const presidioMs = typeof msg.ms === 'number' ? msg.ms : 0

  const result: ScanResult = {
    action: msg.action ?? 'allow',
    text: typeof msg.text === 'string' ? msg.text : text,
    lang: typeof msg.lang === 'string' ? msg.lang : 'en',
    findings: Array.isArray(msg.findings) ? msg.findings : [],
    blockedEntities: Array.isArray(msg.blockedEntities) ? msg.blockedEntities : [],
    ms: presidioMs,
    roundTripMs,
  }

  totalScans += 1
  lastPresidioMs = presidioMs
  lastRoundTripMs = roundTripMs
  sumPresidioMs += presidioMs
  sumRoundTripMs += roundTripMs
  if (result.action === 'mask') {
    totalMaskedItems += result.findings.length
  } else if (result.action === 'block') {
    totalBlockedEvents += 1
  }

  if (cfg.logFile && activeToken) {
    const logLine = JSON.stringify({
      op: 'log',
      logFile: cfg.logFile,
      entry: {
        ts: finishedAt,
        source,
        chars: text.length,
        action: result.action,
        entities: result.findings.map(f => f.entity),
        presidioMs: result.ms,
        roundTripMs: result.roundTripMs,
      },
    })
    try {
      await $.process.send({ token: activeToken, text: logLine + '\n' })
    } catch {
      // Never fail a scan because audit logging failed
    }
  }

  return result
}
