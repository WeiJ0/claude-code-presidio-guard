import type { EngineInterface } from 'claude-code'

export type Mode = 'mask' | 'block'
export type ErrorBehavior = 'block' | 'allow'
export type BinaryAction = 'warn' | 'allow' | 'block'

export type EntityConfig =
  | boolean
  | {
      enabled?: boolean
      mode?: Mode
      threshold?: number
      placeholder?: string
    }

export type AllowlistConfig =
  | string[]
  | {
      values?: string[]
      regexes?: string[]
    }

export type PolicyPayload = {
  enabled: boolean
  defaultMode: Mode
  scoreThreshold: number
  languages: string[]
  entities?: Record<string, EntityConfig>
  allowlist?: AllowlistConfig
}

export type ResolvedConfig = {
  enabled: boolean
  defaultMode: Mode
  scoreThreshold: number
  onError: ErrorBehavior
  binaryAction: BinaryAction
  timeoutMs: number
  pythonPath: string
  pythonSource: 'env' | 'config' | 'plugin-root' | 'plugin-data'
  pluginDataDir: string
  logFile: string
  excludePaths: string[]
  languages: string[]
  configSource: string
  policy: PolicyPayload
}

export type PluginUserConfig = {
  defaultMode?: unknown
  onError?: unknown
  scoreThreshold?: unknown
  binaryAction?: unknown
  pythonPath?: unknown
  configPath?: unknown
}

function asMode(val: unknown, fallback: Mode): Mode {
  return val === 'block' || val === 'mask' ? val : fallback
}

function asErrorBehavior(val: unknown, fallback: ErrorBehavior): ErrorBehavior {
  return val === 'allow' || val === 'block' ? val : fallback
}

function asBinaryAction(val: unknown, fallback: BinaryAction): BinaryAction {
  return val === 'allow' || val === 'block' || val === 'warn' ? val : fallback
}

function asNumber(val: unknown, fallback: number): number {
  return typeof val === 'number' && Number.isFinite(val) ? val : fallback
}

function asString(val: unknown, fallback: string): string {
  return typeof val === 'string' && val.trim().length > 0 ? val.trim() : fallback
}

function asStringList(val: unknown, fallback: string[]): string[] {
  if (!Array.isArray(val)) return fallback
  const out = val.filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
  return out.length > 0 ? out : fallback
}

export function buildDefaultConfig(
  pluginRoot: string,
  options: PluginUserConfig = {},
  pluginDataDir = '',
): ResolvedConfig {
  const defaultMode = asMode(options.defaultMode, 'mask')
  const scoreThreshold = asNumber(options.scoreThreshold, 0.4)
  const languages = ['en', 'zh']
  const explicitPython = asString(options.pythonPath, '')
  const fallbackPython = pluginDataDir
    ? `${pluginDataDir}/.venv/bin/python`
    : `${pluginRoot}/.venv/bin/python`

  return {
    enabled: true,
    defaultMode,
    scoreThreshold,
    onError: asErrorBehavior(options.onError, 'block'),
    binaryAction: asBinaryAction(options.binaryAction, 'warn'),
    timeoutMs: 8000,
    pythonPath: explicitPython || fallbackPython,
    pythonSource: explicitPython ? 'config' : pluginDataDir ? 'plugin-data' : 'plugin-root',
    pluginDataDir,
    logFile: '',
    excludePaths: [],
    languages,
    configSource: 'defaults',
    policy: {
      enabled: true,
      defaultMode,
      scoreThreshold,
      languages,
    },
  }
}

export function mergeFileConfig(
  base: ResolvedConfig,
  raw: Record<string, unknown>,
  sourcePath: string,
): ResolvedConfig {
  const enabled = typeof raw.enabled === 'boolean' ? raw.enabled : base.enabled
  const defaultMode = asMode(raw.defaultMode, base.defaultMode)
  const scoreThreshold = asNumber(raw.scoreThreshold, base.scoreThreshold)
  const onError = asErrorBehavior(raw.onError, base.onError)
  const binaryAction = asBinaryAction(raw.binaryAction, base.binaryAction)
  const timeoutMs = Math.max(500, Math.min(30000, asNumber(raw.timeoutMs, base.timeoutMs)))
  const explicitFilePython = asString(raw.pythonPath, '')
  const pythonPath = explicitFilePython || base.pythonPath
  const pythonSource = explicitFilePython ? 'config' : base.pythonSource
  const logFile = asString(raw.logFile, base.logFile)
  const excludePaths = Array.isArray(raw.excludePaths)
    ? raw.excludePaths.filter((x): x is string => typeof x === 'string' && x.length > 0)
    : base.excludePaths
  const languages = asStringList(raw.languages, base.languages)

  const policy: PolicyPayload = {
    enabled,
    defaultMode,
    scoreThreshold,
    languages,
  }
  if (raw.entities && typeof raw.entities === 'object' && !Array.isArray(raw.entities)) {
    policy.entities = raw.entities as Record<string, EntityConfig>
  }
  if (raw.allowlist !== undefined) {
    policy.allowlist = raw.allowlist as AllowlistConfig
  }

  return {
    enabled,
    defaultMode,
    scoreThreshold,
    onError,
    binaryAction,
    timeoutMs,
    pythonPath,
    pythonSource,
    pluginDataDir: base.pluginDataDir,
    logFile,
    excludePaths,
    languages,
    configSource: sourcePath,
    policy,
  }
}

async function resolveDefaultPython(
  $: EngineInterface,
  pluginRoot: string,
  pluginDataDir: string,
): Promise<{ pythonPath: string; pythonSource: 'plugin-root' | 'plugin-data' }> {
  const rootPython = `${pluginRoot}/.venv/bin/python`
  try {
    if (await $.fs.exists(rootPython)) {
      return { pythonPath: rootPython, pythonSource: 'plugin-root' }
    }
  } catch {
    // Ignore fs errors and fall through to pluginDataDir
  }

  if (pluginDataDir) {
    return { pythonPath: `${pluginDataDir}/.venv/bin/python`, pythonSource: 'plugin-data' }
  }

  return { pythonPath: rootPython, pythonSource: 'plugin-root' }
}

export async function loadConfig(
  $: EngineInterface,
  options: PluginUserConfig,
  cwd: string,
): Promise<ResolvedConfig> {
  const pluginRoot = $.plugin.root

  let pluginDataDir = ''
  try {
    const hookEnv = await $.process.hookEnv()
    if (hookEnv && typeof hookEnv.CLAUDE_PLUGIN_DATA === 'string') {
      pluginDataDir = hookEnv.CLAUDE_PLUGIN_DATA
    }
  } catch {
    // hookEnv may be unstubbed in unit tests; fall back cleanly
  }

  let cfg = buildDefaultConfig(pluginRoot, options, pluginDataDir)

  // If userConfig didn't pin pythonPath, prefer an existing local dev .venv over CLAUDE_PLUGIN_DATA/.venv
  if (cfg.pythonSource !== 'config') {
    const resolved = await resolveDefaultPython($, pluginRoot, pluginDataDir)
    cfg = { ...cfg, pythonPath: resolved.pythonPath, pythonSource: resolved.pythonSource }
  }

  const envPython = await $.env.get('PRESIDIO_GUARD_PYTHON')
  if (envPython) cfg = { ...cfg, pythonPath: envPython, pythonSource: 'env' }

  const envLog = await $.env.get('PRESIDIO_GUARD_LOG')
  if (envLog) cfg = { ...cfg, logFile: envLog }

  const envConfigPath = await $.env.get('PRESIDIO_GUARD_CONFIG')
  const optionConfigPath = asString(options.configPath, '')

  const candidates: string[] = []
  if (envConfigPath) candidates.push(envConfigPath)
  if (optionConfigPath) candidates.push(optionConfigPath)
  if (cwd) {
    candidates.push(`${cwd}/presidio-guard.json`)
    candidates.push(`${cwd}/.claude/presidio-guard.json`)
  }

  for (const candidate of candidates) {
    try {
      const exists = await $.fs.exists(candidate)
      if (!exists) continue
      const content = await $.fs.read(candidate)
      const parsed = JSON.parse(content)
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        cfg = mergeFileConfig(cfg, parsed as Record<string, unknown>, candidate)
        // Re-apply explicit env overrides so CI/test runs take precedence
        if (envPython) cfg = { ...cfg, pythonPath: envPython, pythonSource: 'env' }
        if (envLog) cfg = { ...cfg, logFile: envLog }
        break
      }
    } catch (err) {
      $.ui.log(`Failed to read config ${candidate}: ${String(err)}`, { to: 'debug' })
    }
  }

  return cfg
}
