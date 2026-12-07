import type { EngineInterface } from 'claude-code'
import type { ResolvedConfig } from './config'

export const EN_MODEL_WHEEL =
  'https://github.com/explosion/spacy-models/releases/download/en_core_web_sm-3.8.0/en_core_web_sm-3.8.0-py3-none-any.whl'
export const ZH_MODEL_WHEEL =
  'https://github.com/explosion/spacy-models/releases/download/zh_core_web_sm-3.8.0/zh_core_web_sm-3.8.0-py3-none-any.whl'

export type SetupOptions = {
  enOnly?: boolean
  reinstall?: boolean
}

export type SetupOutcome = {
  ok: boolean
  venvDir: string
  pythonPath: string
  languages: string[]
  message: string
}

let activeSetup: Promise<SetupOutcome> | undefined

export function isSetupRunning(): boolean {
  return activeSetup !== undefined
}

export function resolveSetupVenvDir(pluginRoot: string, cfg: ResolvedConfig): string {
  if (cfg.pluginDataDir) {
    return `${cfg.pluginDataDir}/.venv`
  }
  return `${pluginRoot}/.venv`
}

async function runSetupInternal(
  $: EngineInterface,
  cfg: ResolvedConfig,
  opts: SetupOptions,
): Promise<SetupOutcome> {
  const pluginRoot = $.plugin.root
  const venvDir = resolveSetupVenvDir(pluginRoot, cfg)
  const pythonPath = `${venvDir}/bin/python`
  const languages = opts.enOnly ? ['en'] : ['en', 'zh']

  // 1. Verify uv is available
  let uvCheck
  try {
    uvCheck = await $.process.run(['uv', '--version'], { timeoutMs: 10000 })
  } catch (err) {
    const msg =
      `presidio-guard setup failed: "uv" was not found on PATH (${String(err)}).\n` +
      `Install uv from https://docs.astral.sh/uv/ and re-run /presidio-setup, or set pythonPath in presidio-guard.json.`
    $.ui.status('setup failed: uv not found')
    return { ok: false, venvDir, pythonPath, languages, message: msg }
  }
  if (uvCheck.exitCode !== 0) {
    const msg =
      `presidio-guard setup failed: "uv --version" exited ${uvCheck.exitCode}: ${uvCheck.stderr.trim()}\n` +
      `Install uv from https://docs.astral.sh/uv/ and re-run /presidio-setup.`
    $.ui.status('setup failed: uv error')
    return { ok: false, venvDir, pythonPath, languages, message: msg }
  }

  // 2. Sync pinned Python dependencies into the persistent data venv
  $.ui.status('setting up Python environment via uv (step 1/3: installing packages)...')
  $.ui.log(`presidio-guard: syncing Python dependencies into ${venvDir}`)

  const syncArgs = ['uv', 'sync', '--project', pluginRoot, '--no-dev', '--frozen']
  if (opts.reinstall) {
    syncArgs.push('--reinstall')
  }

  let syncRes
  try {
    syncRes = await $.process.run(syncArgs, {
      cwd: pluginRoot,
      env: { UV_PROJECT_ENVIRONMENT: venvDir },
      timeoutMs: 300000,
    })
  } catch (err) {
    const msg = `presidio-guard setup failed during "uv sync": ${String(err)}`
    $.ui.status('setup failed during uv sync')
    return { ok: false, venvDir, pythonPath, languages, message: msg }
  }

  if (syncRes.exitCode !== 0) {
    const detail = (syncRes.stderr || syncRes.stdout).trim().slice(0, 600)
    const msg = `presidio-guard setup failed: "uv sync" exited ${syncRes.exitCode}.\n${detail}`
    $.ui.status('setup failed during uv sync')
    return { ok: false, venvDir, pythonPath, languages, message: msg }
  }

  // 3. Install spaCy models
  const modelLabel = opts.enOnly ? 'en_core_web_sm (~15 MB)' : 'en_core_web_sm + zh_core_web_sm (~91 MB)'
  $.ui.status(`setting up Python environment (step 2/3: downloading ${modelLabel})...`)
  $.ui.log(`presidio-guard: installing spaCy models: ${modelLabel}`)

  const modelWheels = opts.enOnly ? [EN_MODEL_WHEEL] : [EN_MODEL_WHEEL, ZH_MODEL_WHEEL]
  let pipRes
  try {
    pipRes = await $.process.run(
      ['uv', 'pip', 'install', '--python', pythonPath, ...modelWheels],
      { cwd: pluginRoot, timeoutMs: 300000 },
    )
  } catch (err) {
    const msg = `presidio-guard setup failed while installing spaCy models: ${String(err)}`
    $.ui.status('setup failed downloading models')
    return { ok: false, venvDir, pythonPath, languages, message: msg }
  }

  if (pipRes.exitCode !== 0) {
    const detail = (pipRes.stderr || pipRes.stdout).trim().slice(0, 600)
    const msg = `presidio-guard setup failed installing spaCy models (exit ${pipRes.exitCode}).\n${detail}`
    $.ui.status('setup failed downloading models')
    return { ok: false, venvDir, pythonPath, languages, message: msg }
  }

  // 4. Verify Presidio imports & selected spaCy models load
  $.ui.status('setting up Python environment (step 3/3: verifying Presidio)...')
  let verifyRes
  try {
    verifyRes = await $.process.run(
      [
        pythonPath,
        '-c',
        'from server.server import PresidioService; s = PresidioService(); print(",".join(s.languages))',
      ],
      {
        cwd: pluginRoot,
        env: { PRESIDIO_GUARD_LANGUAGES: languages.join(',') },
        timeoutMs: 60000,
      },
    )
  } catch (err) {
    const msg = `presidio-guard setup verification failed: ${String(err)}`
    $.ui.status('setup verification failed')
    return { ok: false, venvDir, pythonPath, languages, message: msg }
  }

  if (verifyRes.exitCode !== 0) {
    const detail = (verifyRes.stderr || verifyRes.stdout).trim().slice(0, 600)
    const msg = `presidio-guard verification exited ${verifyRes.exitCode}.\n${detail}`
    $.ui.status('setup verification failed')
    return { ok: false, venvDir, pythonPath, languages, message: msg }
  }

  const readyLangs = verifyRes.stdout.trim() || languages.join(',')
  $.ui.status(`presidio-guard ready (${readyLangs})`)

  const summary = [
    'presidio-guard setup complete!',
    `- venv: ${venvDir}`,
    `- python: ${pythonPath}`,
    `- models loaded: ${readyLangs}`,
    '- Presidio worker is ready to scan prompts and tool outputs.',
  ].join('\n')

  return { ok: true, venvDir, pythonPath, languages, message: summary }
}

export async function runPresidioSetup(
  $: EngineInterface,
  cfg: ResolvedConfig,
  opts: SetupOptions = {},
): Promise<SetupOutcome> {
  if (!activeSetup) {
    activeSetup = runSetupInternal($, cfg, opts).finally(() => {
      activeSetup = undefined
    })
  }
  return activeSetup
}
