# Presidio Guard for Claude Code

[English](./README.md)

這是一個結合 [Microsoft Presidio](https://presidio.dataprivacystack.org/) 的 [Claude Code mod](https://code.claude.com/docs/en/plugins/mods/overview)，會在內容送往模型**之前**自動偵測敏感個資與開發者機密，並依照設定進行**遮蔽（mask）**或**擋下（block）**。

> **縱深防禦提醒**：本 mod 只是多一層本機保護，無法保證 100% 零外洩。規則比對與 NER 模型仍可能漏抓（例如口語描述的密碼）或誤判。請務必搭配正常的密鑰管理、Claude Code 權限規則與敏感檔案拒絕規則一起使用。

## 功能特色

- **送出模型前即攔截與改寫**：
  - 使用者輸入的 prompt（`prompt.submit`）：原地遮蔽或直接擋下
  - Slash command 參數（`command.run`）與 skill 展開內容（`skill.prompt`）
  - `@file` 檔案提及、IDE 開啟/選取檔案內容、nested memory 與 MCP 資源附件（`prompt.attachment`）
  - 內建工具輸出：`Read`（文字檔、`.ipynb` notebook 儲存格與文字輸出、PDF `parts` 擷取文字）、`Bash`（`stdout` 與 `stderr`）、`Grep`、`WebFetch`（`tool.call`）
  - MCP 工具回傳（`tool.run`，以 `/^mcp__/` 比對）
- **Presidio 內建 + 台灣格式與開發者金鑰自訂 Recognizer**：
  - Presidio 內建：`EMAIL_ADDRESS`、`PHONE_NUMBER`、`CREDIT_CARD`、`IP_ADDRESS`、`IBAN_CODE`、選用 `PERSON`
  - `TW_NATIONAL_ID`：台灣國民身分證字號（`[A-Z][12]\d{8}`），含內政部檢查碼驗證
  - `TW_ARC`：台灣外來人口統一證號，同時支援新式（`[A-Z][89]\d{8}`）與舊式（`[A-Z][A-D]\d{8}`）檢查碼驗證
  - `TW_UBN`：台灣統一編號（8 碼），採用財政部 2023 年改制後的 `% 5` 檢查碼 + 上下文/CSV 欄位表頭檢查，避免與訂單編號、日期撞號
  - `PHONE_NUMBER`（台灣）：手機（`09xx-xxx-xxx`、`+886 9xx...`、`09xxxxxxxx`）與市話（`(02) 2345-6789`、`04-2345-6789`、`037-123-456`、`+886-2-...`），自動抑制 `build 0912345678`、單號等技術前綴誤判
  - `API_KEY`：Anthropic（`sk-ant-`）、OpenAI（`sk-`、`sk-proj-`）、AWS（`AKIA`/`ASIA`）、GitHub（`ghp_`/`github_pat_`）、GitLab（`glpat-`）、Stripe、Slack、Google（`AIza`）、HuggingFace、npm、PyPI、JWT
  - `PRIVATE_KEY`：PEM 私鑰。只要有 `BEGIN ... PRIVATE KEY` 那一行，不論完整或少了 `END` 行的截斷內容（`head`、只讀部分的 `Read`）都會擋下。只有金鑰本體、沒有 `BEGIN` 行時，偵測範圍是 RSA（PKCS#1／PKCS#8）、EC SEC1 P-256、Ed25519、OpenSSH；只有本體的 EC PKCS#8（Apple `.p8`、`openssl genpkey` 產生的 EC）、EC SEC1 P-384／P-521／secp256k1、DSA、Ed448、X25519、加密 PKCS#8 **偵測不到**。預設 `block` 擋下；會削弱偵測的設定見已知限制
  - `ENV_SECRET`：`.env` 或設定檔中 `KEY=value` 形式的密碼/權杖（以 Shannon 熵值與佔位符過濾降低誤判）
- **彈性政策設定**：可分實體指定 `mask`（換成 `<TW_NATIONAL_ID>` 等標記）或 `block`、自訂取代標記、設定信心門檻、設定精確值與 regex allowlist（放行專案測試假號碼），以及設定 Presidio 異常時要擋下（預設 `onError: "block"`，fail-closed）或放行（`"allow"`）。
- **常駐本機程序，不開 port、不重複載模型**：透過 Claude Code v2.1.336+ 的 `$.process.open` 維持單一 Python 常駐程序，走 stdin/stdout JSON lines。每次 session 暖機約 0.67 秒（含啟動程序 wall 約 1.19 秒），暖機後短文字掃描來回約 **4–11 ms**。
- **環境建置與狀態指令**：從 GitHub Releases 下載者執行 `./scripts/setup.sh`，透過 `/plugin` 安裝者執行 `/presidio-setup`（支援 `--en-only`）在 plugin 專屬資料目錄建置 Python 環境。兩種方式皆可用 `/presidio-status` 檢視目前設定、常駐 worker 狀態、遮蔽或阻擋次數與延遲統計。

## 運作流程

```text
  使用者 Prompt / @file / Read / Bash / Grep / WebFetch / MCP 回傳
                                   │
                                   ▼
                 ┌───────────────────────────────────┐
                 │  Claude Code Mod (hooks/*.ts)     │
                 │  - prompt.submit / command.run    │
                 │  - prompt.attachment / skill      │
                 │  - tool.call / tool.run           │
                 └─────────────────┬─────────────────┘
                                   │ stdin/stdout JSON lines
                                   │ ($.process.open，IPC 約 1–4 ms)
                                   ▼
                 ┌───────────────────────────────────┐
                 │  常駐 Python Worker               │
                 │  (server/server.py)               │
                 │  - Presidio Analyzer + Anonymizer │
                 │  - spaCy en_core_web_sm + zh      │
                 │  - 台灣個資與金鑰自訂 Recognizer   │
                 └─────────────────┬─────────────────┘
                                   │
                 ┌─────────────────┴─────────────────┐
                 ▼                                   ▼
        action == "block"                   action == "mask"
     （或錯誤且設為 fail-closed）           將敏感片段替換為
     直接擋下 prompt / 扣留工具結果       <TW_NATIONAL_ID>、<API_KEY>
     -> 原值不會送給模型                  -> 模型只收到遮蔽後內容
```

## 攔截與改寫能力對照

| 來源 | Hook / 機制 | 能否改寫（遮蔽）？ | 能否擋下？ | 說明 |
| --- | --- | --- | --- | --- |
| 使用者純文字 prompt | `prompt.submit` | 可以（`next({ ...e, text })`） | 可以（`{ drop }`） | 送給模型前原地替換；對話紀錄顯示遮蔽後文字 |
| Slash command 參數 | `command.run` | 可以（`next({ ...e, args })`） | 可以（`{ text }`） | `prompt.submit` 在 `e.command` 存在時無法改寫 `text` |
| `@file` 檔案與 IDE 附件 | `prompt.attachment` | 可以（`next({ ...e, text })`） | 可以（取代文字） | 透過 matcher 只攔檔案/資源類附件，不掃內部系統提醒（0 ms 額外負擔） |
| Skill 展開內文 | `skill.prompt` | 可以（`next({ ...e, text })`） | 可以（取代文字） | 掃描 skill 展開後的 prompt 文字 |
| `Read`（文字檔） | `tool.call`（`Read`） | 可以（`result.file.content`） | 可以（`{ deny }`） | 已於 `claude -p` 實測通過；支援 `excludePaths` |
| `Read`（`.ipynb` notebook） | `tool.call`（`Read`） | 可以（`cells[].source` 與 `outputs[].text`） | 可以（`{ deny }`） | 已於 `claude -p` 實測通過；儲存格圖片輸出依 `binaryAction` 處理 |
| `Read`（圖片 / PDF / `parts`） | `tool.call`（`Read`） | `parts` 文字：可以；base64：無法 | 可以（`binaryAction: "block"`） | 會掃描 `parts` 頁面附帶的 `pages[].text`；純文字 Presidio 無法 OCR base64 圖片/PDF（預設 `"warn"`） |
| `Bash` 輸出 | `tool.call`（`Bash`） | 可以（`stdout` 與 `stderr`） | 可以（`{ deny }`） | 指令已在本機執行完畢，遮蔽/擋下保護的是送給模型的輸出；指令失敗（非零結束）的輸出也會掃描，以遮蔽後的錯誤訊息回傳 |
| `Grep` / `WebFetch` | `tool.call`（`Grep` / `WebFetch`） | 可以（`content` / `result`） | 可以（`{ deny }`） | 掛 `WebFetch` hook 會停用其自動轉背景功能 |
| MCP 工具回傳 | `tool.run`（`/^mcp__/`） | 可以（`content` blocks） | 可以（`{ deny }`） | 以遮蔽後文字區塊取代模型看到的結果；不 OCR 圖片 |
| 子代理工具呼叫 | `tool.call` / `tool.run` | 可以 | 可以 | 子代理的工具呼叫同樣會觸發 `tool.call` / `tool.run` |
| 傳統 settings hooks（對照） | `UserPromptSubmit` / `PostToolUse` | Prompt：**不行**；工具：可以（`updatedToolOutput`） | 可以 | 只有 **mod** 能在送出前改寫使用者 prompt |

> **失敗預設擋下（Fail-Closed）**：所有守門 hook 皆加上 `.catch(...)`。預設 `onError: "block"` 時，若 Presidio worker 無法啟動、崩潰或逾時，會直接擋下 prompt 或扣留工具結果，不會靜默放行。

## 環境需求

- **Claude Code** `>= 2.1.336`（`$.process.open` 需要此版本；可用 `claude --version` 確認）
- **Python** `>= 3.11` 與 [`uv`](https://docs.astral.sh/uv/)
- 磁碟空間：repo 內 `.venv` 總計約 **243 MB**
  - `en_core_web_sm`（3.8.0）：約 15 MB
  - `zh_core_web_sm`（3.8.0）：約 76 MB
  - `spacy`（3.8.18）：約 24 MB、`phonenumbers`：約 23 MB、`presidio-analyzer` + `presidio-anonymizer`：約 3 MB 與相依套件

## 安裝步驟

### 從 GitHub Releases 下載（推薦）

1. **先決條件**：確認本機已安裝 Claude Code `2.1.336` 以上、Python `3.11` 以上與 [`uv`](https://docs.astral.sh/uv/)。
2. 到 [GitHub Releases 最新版本頁面](https://github.com/WeiJ0/claude-code-presidio-guard/releases/latest)下載 **Source code (zip)**，解壓縮（例如 `claude-code-presidio-guard-0.1.2/`）後改名移到固定位置，例如 `~/presidio-guard`：

```bash
mv claude-code-presidio-guard-* ~/presidio-guard
cd ~/presidio-guard
```

3. 在資料夾內執行安裝腳本，建立 `.venv` 並下載 spaCy 模型（`en_core_web_sm` 與 `zh_core_web_sm`）：

```bash
./scripts/setup.sh
```

4. 以 `--plugin-dir` 啟動 Claude Code（僅對該次啟動有效，不會更動全域設定）：

```bash
claude --plugin-dir ~/presidio-guard
```

5. 若希望在每個專案都自動開啟，可在 `~/.zshrc` 加入 alias：

```bash
alias claude='claude --plugin-dir ~/presidio-guard'
```

6. 在對話中輸入 `/presidio-status` 確認狀態，或直接從終端機檢查：

```bash
claude -p "/presidio-status" --plugin-dir ~/presidio-guard
```

> **需要修改原始碼或本機開發？** 用 `git clone` 取代下載 zip，其餘步驟完全相同：
>
> ```bash
> git clone https://github.com/WeiJ0/claude-code-presidio-guard.git ~/presidio-guard
> cd ~/presidio-guard
> ./scripts/setup.sh
> ```

### 用 `/plugin` 安裝（另一種方式）

如果不使用 `--plugin-dir`，也可以透過 Claude Code 內建的 plugin marketplace 安裝，讓所有專案自動載入（需確保 `PATH` 中有 [`uv`](https://docs.astral.sh/uv/)）：

```text
/plugin marketplace add WeiJ0/claude-code-presidio-guard
/plugin install presidio-guard@presidio-guard
```

裝好後在 Claude Code 裡執行一次環境初始化：

```text
/presidio-setup
```

- `/presidio-setup` 會透過 `uv` 在 Claude Code 的 plugin 持久資料目錄（`CLAUDE_PLUGIN_DATA/.venv`，升級 plugin 版本時不會被清掉）建立 Python 虛擬環境，並下載 `en_core_web_sm` + `zh_core_web_sm`（共約 91 MB）。
- 若只需要英文模型（約 15 MB，可省下約 76 MB；以正規表示式實作的台灣身分證、居留證、統編、手機與金鑰 recognizer 仍可正常運作），可改執行 `/presidio-setup --en-only`。
- **不會在背景自動下載大檔**：在還沒執行 `/presidio-setup` 之前，啟動時會顯示提示，掃描會照 `onError`（預設 `"block"`）擋下並明確提示你先跑 `/presidio-setup`，不會默默放行。
- 執行 `/presidio-status` 即可確認環境與 worker 運作正常。

> 習慣在終端機安裝也可以：`claude plugin marketplace add WeiJ0/claude-code-presidio-guard && claude plugin install presidio-guard@presidio-guard`，接著進 Claude Code 跑 `/presidio-setup`。

#### 專案層級共用（團隊 repo）

若想讓整個團隊 clone 專案時自動帶出這個 plugin，可在專案的 `.claude/settings.json` 宣告：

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

團隊成員信任工作目錄後，執行一次 `/presidio-setup` 即可。

## 設定範例

在專案根目錄建立 `presidio-guard.json`（或 `.claude/presidio-guard.json`），完整範本見 [`examples/presidio-guard.example.json`](./examples/presidio-guard.example.json)：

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

`allowlist.regexes` 不套用在 `PRIVATE_KEY`；要放行特定金鑰，請把完整內容寫進 `allowlist.values`。

### 環境變數

- `PRESIDIO_GUARD_PYTHON`：指定 Python 執行檔路徑（預設 `<pluginRoot>/.venv/bin/python`）
- `PRESIDIO_GUARD_CONFIG`：指定自訂 `presidio-guard.json` 路徑
- `PRESIDIO_GUARD_LOG`：若設定路徑，會寫入 JSONL 稽核與延遲紀錄（只記實體類型與耗時，不記原始機密值）

## 執行測試與效能基準

```bash
# 1. Python 單元測試與常駐服務整合測試（78 項）
uv run pytest -v

# 2. 靜態檢查 plugin manifest 與 mod hooks
claude plugin validate .

# 3. Claude Code mod 自動化測試（24 項，不連網、不呼叫模型）
claude plugin test .

# 4. 偵測率與延遲基準測試
uv run python scripts/benchmark.py
```

### 實測效能數據（Apple M2、macOS 26.5.2、Claude Code v2.1.337、Python 3.14.6，2026-12-07）

| 項目 | 實測結果 |
| --- | --- |
| 每次重新 spawn Python + 載模型 + 1 次掃描（對照組） | 每次 **1,851.8 ms** |
| 常駐 worker 暖機（`session.start`） | 每次 session 一次，**671.3 ms**（`loadMs`）/ **1,191.8 ms**（啟動至就緒 wall 時間） |
| 暖機後短文字掃描（Presidio 本體，18 句語料） | 中位數 **2.42 ms**（最快 **1.64 ms**，首次中文 NER **88.34 ms**） |
| 暖機後短文字掃描（IPC wall 時間） | 中位數 **2.48 ms**（最快 **1.69 ms**） |
| Mod 端到端來回（`claude -p`） | 暖機短 prompt **4–11 ms**；新 session 首次多行 `Read`/`Bash`/`@file` **119–160 ms**（IPC 額外耗時 **1–4 ms**） |
| 14,795 字大型 CSV（含 1,000 個敏感欄位） | **502.62 ms** Presidio（**504.4 ms** IPC wall） |
| 18 句虛構測試語料（21 個預期實體） | 命中 **19/21（90.5%）**，**在這 18 句測試語料上 0 誤判**（實際使用仍會有誤判，見已知限制） |

## 已知限制

- **口語密碼與國字數字**：例如「資料庫密碼是 Fake-Pa55w0rd」（非 `KEY=value` 結構）或「零九一二三四五六七八」這類非數字寫法會漏抓。
- **中文人名（`PERSON`）**：預設關閉，因為 `zh_core_web_sm` 對中文人名召回率不穩定，且在程式碼中容易誤將變數名或套件名標成人名。若處理純文字文件需要人名偵測，可在設定中開啟 `"PERSON": { "enabled": true }`。
- **圖片、PDF 與截圖**：純文字版 Presidio 無法辨識 base64 圖片或 PDF 內文。如需嚴格阻擋圖片/PDF 讀取，請將 `binaryAction` 設為 `"block"`。
- **工具副作用與本機檔案**：`Bash` 等工具在 `tool.call` 取得輸出前已經在本機執行完畢，本 mod 只保護「送給模型的內容」，不會撤銷指令副作用，也不會刪除本機檔案。
- **已知誤判**：`ENV_SECRET` 會比對含 `PWD`、`TOKEN` 的變數名稱，所以 `env` 輸出裡的 `PWD=/Users/...`、`OLDPWD=...`、`MAX_TOKENS=100000` 會被遮蔽。造成困擾時可以加進 allowlist。
- **遮蔽內容可能被寫回檔案**：模型只看得到 `<ENV_SECRET>` 這類佔位符，如果接著修改或重寫那個檔案，可能把佔位符寫回去、蓋掉真正的值。含密鑰的檔案請檢查 diff，或用拒絕規則讓 Claude 碰不到。
- **原始碼裡的私鑰標頭字串**：只要內容含有 PEM 私鑰標頭（例如解析器或測試檔裡寫著前後各五個破折號的 `BEGIN RSA PRIVATE KEY` 字串），就會當成私鑰、整個工具結果被擋下，即使後面沒有真的金鑰。這類檔案可以設定 `excludePaths`，或在該專案放寬 `entities.PRIVATE_KEY`。
- **原始碼裡的金鑰本體開頭字串**：內容含有私鑰本體開頭的 base64（例如測試檔裡以 `MIIE` 開頭的範例 RSA 金鑰本體）也會被當成私鑰擋下。處理方式同上。
- **沒有可辨識特徵的金鑰片段**：金鑰中段的幾行（沒有 `BEGIN`／`END` 行，也不是本體第一行），以及加密私鑰被截掉 `BEGIN`、`Proc-Type`／`DEK-Info` 後只剩的密文，看起來和一般 base64 一樣，偵測不到。
- **行首有前綴或縮排的金鑰尾段**：金鑰尾段（base64 行加 `END` 行、沒有 `BEGIN`）只有在每行都從行首開始、用一般 `\n` 換行時才認得出來。加了行號或標記的輸出（`cat -n`、`grep -n`、`diff` 的 `+` 行）、YAML 或其他縮排、`>` 引用、JSON 轉義的 `\n`、行尾空白、只有 `\r` 換行，都會讓尾段偵測失效。
- **會削弱私鑰偵測的設定**：除了明確設定 `entities.PRIVATE_KEY.mode`，把 `scoreThreshold`（或 `entities.PRIVATE_KEY.threshold`）設到 0.9 以上，也會關掉金鑰本體偵測，因為只有本體時的分數是 0.9。
- **其他金鑰格式**：PGP 私鑰區塊、PuTTY `.ppk` 檔不偵測；加密私鑰只剩 `Proc-Type` 行、`BEGIN` 和 `END` 行都不在時的密文也不偵測。
- **大量工具輸出只掃描一部分**：工具輸出超過約 30 KB 時，Claude Code 只把前約 2 KB 的預覽交給 hook，後面的內容不會被掃描（完整輸出會存在本機的 tool-results 檔案）。
- **大量輸出很慢**：約 100 KB 要 2 秒；約 500 KB 要 10 秒左右，會超過預設 8 秒的 `timeoutMs`（預設會擋下，設 `onError: "allow"` 時會原文放行）；超過 1 MB 會掃描失敗、回報錯誤。
- **先於 mod 執行的紀錄**：企業 managed settings 的 hooks 或更早階段的 OpenTelemetry telemetry 仍可能看到改寫前的值。

## 授權

[MIT](./LICENSE)
