# Presidio Guard for Claude Code

[繁體中文 (Traditional Chinese)](./README.zh-TW.md)

A [Claude Code mod](https://code.claude.com/docs/en/plugins/mods/overview) powered by [Microsoft Presidio](https://presidio.dataprivacystack.org/) that detects, masks, or blocks PII and developer secrets **before** they are sent to the model.

> **Defense in Depth**: This mod is an additional local safeguard, not a guarantee against data leakage. Pattern matching and NER can miss unusual phrasing or produce false positives. Never rely on redaction alone for regulated secrets—use proper secret management, Claude Code permission rules, and `.claudeignore` / deny rules alongside it.

## Features

- **In-process interception before model transmission**:
  - User prompts (`prompt.submit`) — rewrite in place or drop
  - Slash command arguments (`command.run`) & skill prompts (`skill.prompt`)
  - `@file` mentions, IDE file context, nested memory, and MCP resource attachments (`prompt.attachment`)
  - Built-in tool outputs: `Read` (text files, `.ipynb` notebook cells/outputs, and PDF `parts` text), `Bash` (`stdout` & `stderr`), `Grep`, `WebFetch` (`tool.call`)
  - MCP tool results (`tool.run` on `/^mcp__/`)
- **Built-in + Taiwan & developer secret recognizers**:
  - Presidio built-ins: `EMAIL_ADDRESS`, `PHONE_NUMBER`, `CREDIT_CARD`, `IP_ADDRESS`, `IBAN_CODE`, optional `PERSON`
  - `TW_NATIONAL_ID`: Taiwan National ID (`[A-Z][12]\d{8}`) with official MOI checksum validation
  - `TW_ARC`: Taiwan Alien Resident Certificate, both new-style (`[A-Z][89]\d{8}`) and old-style (`[A-Z][A-D]\d{8}`), with checksum validation
  - `TW_UBN`: Taiwan Unified Business Number (統一編號, 8 digits) with MOF 2023 mod-5 checksum + nearby/CSV-column context validation
  - `PHONE_NUMBER` (Taiwan): mobile (`09xx-xxx-xxx`, `+886 9xx...`, `09xxxxxxxx`) and landline (`(02) 2345-6789`, `04-2345-6789`, `037-123-456`, `+886-2-...`) with suppression of technical prefixes (`build 0912345678`, `order ...`)
  - `API_KEY`: Anthropic (`sk-ant-`), OpenAI (`sk-`, `sk-proj-`), AWS (`AKIA`/`ASIA`), GitHub (`ghp_`/`github_pat_`), GitLab (`glpat-`), Stripe, Slack, Google (`AIza`), HuggingFace, npm, PyPI, JWT
  - `PRIVATE_KEY`: PEM private keys. Any block that has its `BEGIN ... PRIVATE KEY` line is blocked, whole or cut off before the `END` line (`head`, partial `Read`). When only the key body is present (no `BEGIN` line), detection covers RSA (PKCS#1 / PKCS#8), EC SEC1 P-256, Ed25519 and OpenSSH keys; body-only EC PKCS#8 (Apple `.p8`, `openssl genpkey` EC), EC SEC1 P-384 / P-521 / secp256k1, DSA, Ed448, X25519 and encrypted PKCS#8 are **not** detected. Blocked by default; see Known Limitations for the settings that weaken it
  - `ENV_SECRET`: `.env` / config `KEY=value` secret assignments with Shannon entropy & placeholder filtering
- **Per-entity policy**: configure `mask` (e.g. `<TW_NATIONAL_ID>`) or `block` independently per entity, customize placeholders, tune confidence thresholds, define exact/regex allowlists, and control fail-closed (`onError: "block"`, default) vs fail-open behavior.
- **Persistent local worker (no port, no per-call model reload)**: uses Claude Code's `$.process.open` (v2.1.336+) to keep a single Python Presidio process warm over stdin/stdout JSON lines (~4–11 ms warm short-text round-trip after ~0.67 s model load / ~1.19 s worker startup).
- **Setup & status commands**: if you download from GitHub Releases, run `./scripts/setup.sh`; if you install via `/plugin`, run `/presidio-setup` (`--en-only` supported) to build the Python venv inside the plugin data directory. Use `/presidio-status` in either setup to inspect active policy, worker health, scan counts, and latency.

## How It Works

```text
  User Prompt / @file / Read / Bash / Grep / WebFetch / MCP Tool Output
                                   │
                                   ▼
                 ┌───────────────────────────────────┐
                 │  Claude Code Mod (hooks/*.ts)     │
                 │  - prompt.submit / command.run    │
                 │  - prompt.attachment / skill      │
                 │  - tool.call / tool.run           │
                 └─────────────────┬─────────────────┘
                                   │ stdin/stdout JSON lines
                                   │ ($.process.open, ~1-4 ms IPC)
                                   ▼
                 ┌───────────────────────────────────┐
                 │  Persistent Python Worker         │
                 │  (server/server.py)               │
                 │  - Presidio Analyzer + Anonymizer │
                 │  - spaCy en_core_web_sm + zh      │
                 │  - Custom TW & Secret Recognizers │
                 └─────────────────┬─────────────────┘
                                   │
                 ┌─────────────────┴─────────────────┐
                 ▼                                   ▼
        action == "block"                   action == "mask"
     (or error & fail-closed)              Replace spans with
     Drop prompt / deny result          <TW_NATIONAL_ID>, <API_KEY>
     -> result withheld from Claude     -> Claude sees masked text
```

## What Can & Cannot Be Intercepted

| Source | Hook / Mechanism | Mask (Rewrite)? | Block? | Notes |
| --- | --- | --- | --- | --- |
| User prompt (plain text) | `prompt.submit` | Yes (`next({ ...e, text })`) | Yes (`{ drop }`) | Rewrites before reaching model; transcript shows masked text |
| Slash command args | `command.run` | Yes (`next({ ...e, args })`) | Yes (`{ text }`) | `prompt.submit` cannot rewrite when `e.command` is set |
| `@file` mentions & IDE context | `prompt.attachment` | Yes (`next({ ...e, text })`) | Yes (replace text) | Scoped to file/resource attachment types so engine reminders add 0 ms |
| Skill body expansions | `skill.prompt` | Yes (`next({ ...e, text })`) | Yes (replace text) | Scans expanded skill prompt text |
| `Read` (text files) | `tool.call` (`Read`) | Yes (`result.file.content`) | Yes (`{ deny }`) | Verified in `claude -p`; `excludePaths` supported |
| `Read` (`.ipynb` notebooks) | `tool.call` (`Read`) | Yes (`cells[].source` & `outputs[].text`) | Yes (`{ deny }`) | Verified in `claude -p`; cell image outputs follow `binaryAction` |
| `Read` (images / PDFs / `parts`) | `tool.call` (`Read`) | `parts` text: Yes; base64: No | Yes (`binaryAction: "block"`) | Scans extracted `pages[].text` on `parts`; cannot OCR base64 images/PDFs (`binaryAction` defaults to `"warn"`) |
| `Bash` output | `tool.call` (`Bash`) | Yes (`stdout` & `stderr`) | Yes (`{ deny }`) | Command already executed before output inspection; output of failed commands (non-zero exit) is scanned too and returned as a masked error |
| `Grep` / `WebFetch` | `tool.call` (`Grep` / `WebFetch`) | Yes (`content` / `result`) | Yes (`{ deny }`) | Note: hooking `WebFetch` disables its background move |
| MCP tool results | `tool.run` (`/^mcp__/`) | Yes (`content` blocks) | Yes (`{ deny }`) | Replaces text blocks Claude reads; binary images not OCR'd |
| Subagent tool calls | `tool.call` / `tool.run` | Yes | Yes | Subagent tool calls fire `tool.call` / `tool.run` |
| Classic settings hooks (for comparison) | `UserPromptSubmit` / `PostToolUse` | Prompt: **No**; Tool: Yes (`updatedToolOutput`) | Yes | Only a **mod** can mask user prompts in place |

> **Important**: All gating hooks attach `.catch(...)` handlers so that timeouts or crashes fail **closed** (blocking the prompt or withholding the tool result) by default when `onError` is `"block"`.

## Requirements

- **Claude Code** `>= 2.1.336` (required for `$.process.open`; verify with `claude --version`)
- **Python** `>= 3.11` and [`uv`](https://docs.astral.sh/uv/)
- Disk space: **~243 MB** total inside `.venv`
  - `en_core_web_sm` (3.8.0): ~15 MB
  - `zh_core_web_sm` (3.8.0): ~76 MB
  - `spacy` (3.8.18): ~24 MB, `phonenumbers`: ~23 MB, `presidio-analyzer` + `presidio-anonymizer`: ~3 MB, plus supporting libraries

## Installation

### Download from GitHub Releases (Recommended)

1. **Prerequisites**: Claude Code `>= 2.1.336`, Python `>= 3.11`, and [`uv`](https://docs.astral.sh/uv/).
2. Download **Source code (zip)** from the [latest GitHub Release](https://github.com/WeiJ0/claude-code-presidio-guard/releases/latest), extract it (for example, `claude-code-presidio-guard-0.1.2/`), and move/rename the folder to a fixed location such as `~/presidio-guard`:

```bash
mv claude-code-presidio-guard-* ~/presidio-guard
cd ~/presidio-guard
```

3. Run the setup script inside that folder to create `.venv` and download the spaCy models (`en_core_web_sm` + `zh_core_web_sm`):

```bash
./scripts/setup.sh
```

4. Start Claude Code with `--plugin-dir` (applies only to that session and does not modify global settings):

```bash
claude --plugin-dir ~/presidio-guard
```

5. To keep `presidio-guard` active across every project, add an alias to `~/.zshrc` (or your shell profile):

```bash
alias claude='claude --plugin-dir ~/presidio-guard'
```

6. Verify inside a session with `/presidio-status`, or check non-interactively from your terminal:

```bash
claude -p "/presidio-status" --plugin-dir ~/presidio-guard
```

> **Developing or modifying the source code?** Use `git clone` instead of downloading the release zip, then follow the exact same steps above:
>
> ```bash
> git clone https://github.com/WeiJ0/claude-code-presidio-guard.git ~/presidio-guard
> cd ~/presidio-guard
> ./scripts/setup.sh
> ```

### Install with `/plugin` (Alternative)

As an alternative to `--plugin-dir`, you can install `presidio-guard` through Claude Code's built-in plugin marketplace so it loads automatically across all projects (requires [`uv`](https://docs.astral.sh/uv/) on your `PATH`):

```text
/plugin marketplace add WeiJ0/claude-code-presidio-guard
/plugin install presidio-guard@presidio-guard
```

Then run the one-time environment setup inside Claude Code (or start a new session and run it):

```text
/presidio-setup
```

- `/presidio-setup` uses `uv` to create a persistent Python virtual environment in Claude Code's plugin data directory (`CLAUDE_PLUGIN_DATA/.venv`, preserved across plugin updates) and downloads `en_core_web_sm` + `zh_core_web_sm` (~91 MB total).
- For an English-only install (~15 MB, saves ~76 MB; regex-based Taiwan ID/ARC/UBN/phone recognizers still work), run `/presidio-setup --en-only`.
- Nothing is downloaded automatically in the background. Until `/presidio-setup` completes, scans follow `onError` (`"block"` by default) and remind you to run `/presidio-setup`.
- You can verify everything is active with `/presidio-status`.

> Prefer shell CLI commands? Run `claude plugin marketplace add WeiJ0/claude-code-presidio-guard && claude plugin install presidio-guard@presidio-guard`, then start Claude Code and run `/presidio-setup`.

#### Project-Level Sharing (Team Repository)

To enable the plugin for everyone cloning a repository, declare the marketplace and plugin in your project's `.claude/settings.json`:

```json
{
  "extraKnownMarketplaces": {
    "presidio-guard": {
      "source": {
        "source": "github",
        "repo": "WeiJ0/claude-code-presidio-guard"
      }
    }
  },
  "enabledPlugins": {
    "presidio-guard@presidio-guard": true
  }
}
```

Each collaborator accepts the workspace trust dialog and runs `/presidio-setup` once.

## Configuration

Place a `presidio-guard.json` file at your project root (or `.claude/presidio-guard.json`). See [`examples/presidio-guard.example.json`](./examples/presidio-guard.example.json) for a full template:

```json
{
  "enabled": true,
  "defaultMode": "mask",
  "scoreThreshold": 0.4,
  "onError": "block",
  "binaryAction": "warn",
  "timeoutMs": 8000,
  "languages": ["en", "zh"],
  "entities": {
    "TW_NATIONAL_ID": { "enabled": true, "mode": "mask", "placeholder": "<TW_NATIONAL_ID>" },
    "TW_ARC": { "enabled": true, "mode": "mask", "placeholder": "<TW_ARC>" },
    "TW_UBN": { "enabled": true, "mode": "mask", "placeholder": "<TW_UBN>" },
    "PHONE_NUMBER": { "enabled": true, "mode": "mask" },
    "EMAIL_ADDRESS": { "enabled": true, "mode": "mask" },
    "CREDIT_CARD": { "enabled": true, "mode": "mask" },
    "IP_ADDRESS": { "enabled": true, "mode": "mask" },
    "API_KEY": { "enabled": true, "mode": "mask" },
    "PRIVATE_KEY": { "enabled": true, "mode": "block" },
    "ENV_SECRET": { "enabled": true, "mode": "mask" },
    "PERSON": { "enabled": false, "mode": "mask" }
  },
  "allowlist": {
    "values": ["127.0.0.1", "0.0.0.0"],
    "regexes": ["^192\\.168\\.\\d+\\.\\d+$", "@example\\.invalid$"]
  },
  "excludePaths": ["tests/fixtures/"]
}
```

`allowlist.regexes` does not apply to `PRIVATE_KEY`; to let a specific key through, list its exact text under `allowlist.values`.

### Environment Variables

- `PRESIDIO_GUARD_PYTHON`: override Python executable path (defaults to `<pluginRoot>/.venv/bin/python`)
- `PRESIDIO_GUARD_CONFIG`: override path to `presidio-guard.json`
- `PRESIDIO_GUARD_LOG`: optional path to write JSONL scan/latency audit entries (logs entity types and timing only, never raw secret values)

## Running Tests & Benchmarks

```bash
# 1. Python unit & persistent worker integration tests (78 tests)
uv run pytest -v

# 2. Validate Claude Code plugin manifest and static hook analysis
claude plugin validate .

# 3. Claude Code mod automated tests (24 tests, no network or LLM calls)
claude plugin test .

# 4. Detection accuracy & latency benchmark
uv run python scripts/benchmark.py
```

### Measured Performance (Apple M2, macOS 26.5.2, Claude Code v2.1.337, Python 3.14.6 — 2026-12-07)

| Metric | Measured Result |
| --- | --- |
| One-shot Python spawn + load + 1 scan (for comparison) | **1,851.8 ms** per call |
| Persistent worker warmup (`session.start`) | **671.3 ms** (`loadMs`) / **1,191.8 ms** spawn-to-ready wall time (once per session) |
| Warm short-text scan (Presidio, 18-sentence corpus) | median **2.42 ms** (min **1.64 ms**, max **88.34 ms** on first Chinese NER call) |
| Warm short-text scan (IPC wall time) | median **2.48 ms** (min **1.69 ms**) |
| Mod end-to-end round-trip (`claude -p`) | **4–11 ms** warm short prompts; **119–160 ms** first multi-line `Read`/`Bash`/`@file` scan in a fresh session (IPC overhead **1–4 ms**) |
| Large CSV (14,795 chars, 1,000 findings) | **502.62 ms** Presidio (**504.4 ms** IPC wall) |
| Synthetic corpus accuracy (18 sentences, 21 entities) | **19/21 (90.5%)**, **0 false positives on this 18-sentence corpus** (real-world false positives do occur; see Known Limitations) |

## Known Limitations

- **Unstructured / colloquial secrets & spoken numbers**: phrases like `"資料庫密碼是 MyP@ssword"` (no `KEY=value` syntax) or Chinese-numeral phone numbers (`零九一二三四五六七八`) are not detected.
- **Chinese person names (`PERSON`)**: disabled by default because `zh_core_web_sm` has inconsistent recall on Chinese names and NER can over-mask code identifiers or library names. Enable `"PERSON": { "enabled": true }` if you want English/Chinese NER on prose documents.
- **Images, PDFs, and screenshots**: text Presidio cannot inspect binary or base64 image/PDF payloads. Set `"binaryAction": "block"` if you want strict blocking on binary `Read` calls.
- **Tool side effects & local transcripts**: `tool.call` inspects tool output *after* a command runs (e.g., `Bash` still executed on your machine; blocking only withholds the result from Claude). Blocked prompts or raw files on disk are not erased by this mod.
- **Known false positives**: `ENV_SECRET` matches key names containing `PWD` or `TOKEN`, so `env` output such as `PWD=/Users/...`, `OLDPWD=...`, or `MAX_TOKENS=100000` gets masked. Add such values to the allowlist if they get in the way.
- **Masked text can be written back to files**: Claude only sees placeholders like `<ENV_SECRET>`. If it then edits or rewrites that file, it may write the placeholder back and overwrite the real value. Review diffs on files that hold secrets, or keep those files out of Claude's reach with deny rules.
- **Private key markers in source code**: any text containing a PEM private key header (for example a parser or test file with the string `BEGIN RSA PRIVATE KEY` wrapped in five dashes on each side) is treated as a key and the whole tool result is blocked, even when no real key follows. Use `excludePaths` for such files, or relax `entities.PRIVATE_KEY` for that project.
- **Key-body prefixes in source code**: text that contains the leading base64 of a private key (for example a test file with a sample RSA key body starting with `MIIE`) is also treated as a key and blocked. Same workarounds as above.
- **Key fragments with no recognizable marker**: lines from the middle of a key (no `BEGIN`/`END` line, not the first body line) and the ciphertext of an encrypted key whose `BEGIN` and `Proc-Type`/`DEK-Info` lines were cut off look like ordinary base64 and are not detected.
- **Key tails with prefixed or indented lines**: a key tail (base64 lines plus the `END` line, no `BEGIN`) is only recognized when each line starts at column 0 with plain `\n` line breaks. Line-numbered or decorated output (`cat -n`, `grep -n`, `diff` `+` lines), YAML or other indentation, `>` quoting, JSON-escaped `\n`, trailing spaces, and bare `\r` line breaks hide the tail.
- **Settings that weaken key detection**: besides an explicit `entities.PRIVATE_KEY.mode`, setting `scoreThreshold` (or `entities.PRIVATE_KEY.threshold`) to 0.9 or higher turns off key-body detection, because body-only matches score 0.9.
- **Other key formats**: PGP private key blocks and PuTTY `.ppk` files are not detected, nor is encrypted ciphertext that keeps a `Proc-Type` line but has lost both its `BEGIN` and `END` lines.
- **Large tool output is only partly scanned**: when a tool's output exceeds about 30 KB, Claude Code hands the hook only a preview of roughly the first 2 KB; the rest is not scanned (the full output is saved to a local tool-results file).
- **Large output is slow**: about 2 s for 100 KB; around 500 KB takes about 10 s and exceeds the default 8 s `timeoutMs` (blocked by default, passed through unmasked with `onError: "allow"`); above 1 MB the scan fails with an error.
- **Local telemetry / earlier hooks**: hooks in managed settings or OpenTelemetry spans captured before rewrite may observe original values.

## Project Structure

```text
.
├── .claude-plugin/
│   ├── plugin.json                   # Claude Code plugin manifest & userConfig
│   └── marketplace.json              # Self-hosted plugin marketplace catalog
├── hooks/
│   ├── hooks.json                    # Registers ./register.ts as the mod module
│   ├── register.ts                   # Mod hooks, /presidio-setup & /presidio-status
│   ├── setup.ts                      # One-time uv venv & spaCy model setup into CLAUDE_PLUGIN_DATA
│   ├── client.ts                     # Persistent $.process.open JSON-lines client
│   ├── config.ts                     # Policy loader (project JSON + userConfig + env)
│   └── redact.ts                     # Formatting & path exclusion helpers
├── server/
│   ├── server.py                     # Persistent Presidio stdin/stdout worker
│   ├── config.py                     # Policy evaluation, thresholds, allowlist
│   └── recognizers.py                # Taiwan ID/ARC/UBN/Phone + API/PEM/.env recognizers
├── tests/
│   ├── mod/presidio-guard.test.ts    # `claude plugin test` integration suite
│   ├── python/                       # `pytest` unit & worker integration tests
│   └── fixtures/corpus.jsonl         # Synthetic accuracy evaluation corpus
├── examples/
│   ├── presidio-guard.example.json   # Full example configuration
│   └── demo-project/                 # Synthetic fixtures for `claude -p` verification
└── scripts/
    ├── setup.sh                      # One-step uv + spaCy model installer
    └── benchmark.py                  # Cold vs warm latency & corpus evaluator
```

## License

[MIT](./LICENSE)
