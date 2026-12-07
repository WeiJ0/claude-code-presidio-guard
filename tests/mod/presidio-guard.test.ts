import type { On } from 'claude-code'
import { expect, mock, test } from 'claude-code/testing'

type MockResponder = (req: { id: number; op: string; text?: string; policy?: unknown }) => unknown

/**
 * Helper that stubs $.process.open / send / read / close with an in-memory JSON-lines worker,
 * plus common environment/fs/ui stubs so tests run fast and deterministically.
 */
function setupMockWorker(
  on: On,
  responder: MockResponder,
  opts: {
    files?: Record<string, string>
    failOpen?: boolean
    exitOnSend?: boolean
  } = {},
) {
  mock.clock(on, { now: 1000 })
  mock.env(on, {})

  const files = opts.files ?? {}
  on('fs.exists', ($, e) => ({
    value: Object.keys(files).some(k => e.path.endsWith(k)),
  }))
  on('fs.read', ($, e) => {
    const match = Object.keys(files).find(k => e.path.endsWith(k))
    return { value: match ? (files[match] ?? '') : '' }
  })
  on('session.cwd', () => ({ value: '/demo-project' }))
  on('command.register', ($, e) => ({ value: { command: e.name } }))
  on('ui.log', () => ({ value: undefined }))
  on('ui.status', () => ({ value: undefined }))

  if (opts.failOpen) {
    on('process.open', () => ({ deny: 'python not found' }))
    return
  }

  const outQueue: Array<{ stream: 'stdout'; text: string } | { exit: { code: number; signal: null } }> = [
    { stream: 'stdout', text: JSON.stringify({ ready: true, loadMs: 42, languages: ['en', 'zh'] }) + '\n' },
  ]
  const waiters: Array<(piece: (typeof outQueue)[number]) => void> = []

  function pushPiece(piece: (typeof outQueue)[number]) {
    const waiter = waiters.shift()
    if (waiter) {
      waiter(piece)
    } else {
      outQueue.push(piece)
    }
  }

  on('process.open', () => ({ value: { token: 'mock-child' as never, pid: 12345 } }))
  on('process.close', () => {
    pushPiece({ exit: { code: 0, signal: null } })
    return { value: undefined }
  })
  on('process.read', async () => {
    if (outQueue.length > 0) {
      return { value: outQueue.shift()! }
    }
    const piece = await new Promise<(typeof outQueue)[number]>(resolve => {
      waiters.push(resolve)
    })
    return { value: piece }
  })
  on('process.send', ($, e) => {
    if (opts.exitOnSend) {
      pushPiece({ exit: { code: 1, signal: null } })
      return { value: undefined }
    }
    for (const rawLine of e.text.split('\n')) {
      const line = rawLine.trim()
      if (!line) continue
      const req = JSON.parse(line)
      if (req.op === 'log') continue
      const reply = responder(req)
      pushPiece({ stream: 'stdout', text: JSON.stringify(reply) + '\n' })
    }
    return { value: undefined }
  })
}

function defaultResponder(req: { id: number; op: string; text?: string }) {
  const text = req.text ?? ''
  if (text.includes('PRIVATE KEY')) {
    return {
      id: req.id,
      action: 'block',
      text,
      lang: 'en',
      findings: [{ entity: 'PRIVATE_KEY', mode: 'block', score: 1.0, start: 0, end: 11 }],
      blockedEntities: ['PRIVATE_KEY'],
      ms: 1.2,
    }
  }
  let masked = text
  const findings = []
  if (masked.includes('A123456789')) {
    masked = masked.replaceAll('A123456789', '<TW_NATIONAL_ID>')
    findings.push({ entity: 'TW_NATIONAL_ID', mode: 'mask', score: 1.0, start: 0, end: 10 })
  }
  if (masked.includes('0912-345-678')) {
    masked = masked.replaceAll('0912-345-678', '<PHONE_NUMBER>')
    findings.push({ entity: 'PHONE_NUMBER', mode: 'mask', score: 0.85, start: 0, end: 12 })
  }
  if (masked.includes('sk-ant-FAKE')) {
    masked = masked.replaceAll('sk-ant-FAKE', '<API_KEY>')
    findings.push({ entity: 'API_KEY', mode: 'mask', score: 0.95, start: 0, end: 11 })
  }
  return {
    id: req.id,
    action: findings.length > 0 ? 'mask' : 'allow',
    text: masked,
    lang: 'zh',
    findings,
    blockedEntities: [],
    ms: 2.1,
  }
}

test('masks PII in user prompt before sending to Claude', async ($, on) => {
  setupMockWorker(on, defaultResponder)
  let forwardedText = ''
  on('prompt.submit', ($, e) => {
    forwardedText = e.text
    return { text: e.text }
  })

  const res = await $.prompt.submit({
    text: '查一下 A123456789 的手機 0912-345-678',
    wait: false,
    origin: { kind: 'composer' },
  })
  expect(forwardedText).toBe('查一下 <TW_NATIONAL_ID> 的手機 <PHONE_NUMBER>')
  expect(res.text).toBe('查一下 <TW_NATIONAL_ID> 的手機 <PHONE_NUMBER>')
})

test('drops user prompt when blocked entity is detected', async ($, on) => {
  setupMockWorker(on, defaultResponder)
  let reachedModel = false
  on('prompt.submit', ($, e) => {
    reachedModel = true
    return { text: e.text }
  })

  const res = await $.prompt.submit({
    text: '-----BEGIN RSA PRIVATE KEY-----\nFAKE\n-----END RSA PRIVATE KEY-----',
    wait: false,
    origin: { kind: 'composer' },
  })
  expect(reachedModel).toBe(false)
  expect(res.drop).toContain('PRIVATE_KEY')
})

test('masks slash command arguments in command.run and serves /presidio-status', async ($, on) => {
  setupMockWorker(on, defaultResponder)
  let receivedArgs = ''
  on('command.run', ($, e) => {
    receivedArgs = e.args
    return { text: 'ran: ' + e.args }
  })

  const cmdRes = await $.command.run({ command: 'review', args: 'check A123456789' } as never)
  expect(receivedArgs).toBe('check <TW_NATIONAL_ID>')
  expect(cmdRes.text).toBe('ran: check <TW_NATIONAL_ID>')

  const status = await $.command.run({ command: 'presidio-status', args: '' } as never)
  expect(status.text).toContain('presidio-guard status')
  expect(status.text).toContain('scans: 1')
})

test('masks @file attachment content via prompt.attachment', async ($, on) => {
  setupMockWorker(on, defaultResponder)
  let forwardedAttachment = ''
  on('prompt.attachment', ($, e) => {
    forwardedAttachment = (e as { text: string }).text
    return { text: forwardedAttachment }
  })

  const res = await $.prompt.attachment({
    type: 'file',
    text: 'customer_id=A123456789\nphone=0912-345-678',
    origin: { kind: 'engine' },
  } as never)
  expect(forwardedAttachment).toBe('customer_id=<TW_NATIONAL_ID>\nphone=<PHONE_NUMBER>')
  expect(res.text).toBe('customer_id=<TW_NATIONAL_ID>\nphone=<PHONE_NUMBER>')
})

test('masks Read text file content and blocks private keys', async ($, on) => {
  setupMockWorker(on, defaultResponder)
  on('tool.call', ($, e) => {
    const filePath = (e as { file_path: string }).file_path
    if (filePath.endsWith('id_rsa')) {
      return {
        result: {
          type: 'text',
          file: { filePath, content: '-----BEGIN RSA PRIVATE KEY-----\nFAKE' },
        },
      }
    }
    return {
      result: {
        type: 'text',
        file: { filePath, content: 'id=A123456789\nkey=sk-ant-FAKE' },
      },
    }
  })

  const masked = await $.tool.call({ tool: 'Read', file_path: '/demo/notes.txt' })
  expect(masked.deny).toBeUndefined()
  expect((masked.result as { file: { content: string } }).file.content).toBe(
    'id=<TW_NATIONAL_ID>\nkey=<API_KEY>',
  )

  const blocked = await $.tool.call({ tool: 'Read', file_path: '/demo/id_rsa' })
  expect(blocked.deny).toContain('PRIVATE_KEY')
})

test('blocks binary Read when binaryAction is block', { options: { binaryAction: 'block' } }, async ($, on) => {
  setupMockWorker(on, defaultResponder)
  on('tool.call', () => ({
    result: { type: 'image', file: { base64: 'iVBORw0KGgo=' } },
  }))

  const res = await $.tool.call({ tool: 'Read', file_path: '/demo/id-card.png' })
  expect(res.deny).toContain('binary content')
})

test('masks Bash stdout and stderr concurrently', async ($, on) => {
  setupMockWorker(on, defaultResponder)
  on('tool.call', () => ({
    result: {
      stdout: 'token=sk-ant-FAKE',
      stderr: 'warn: phone 0912-345-678',
      interrupted: false,
      isImage: false,
    },
  }))

  const res = await $.tool.call({ tool: 'Bash', command: 'env' })
  expect(res.deny).toBeUndefined()
  const out = res.result as { stdout: string; stderr: string }
  expect(out.stdout).toBe('token=<API_KEY>')
  expect(out.stderr).toBe('warn: phone <PHONE_NUMBER>')
})

test('masks Grep and WebFetch results', async ($, on) => {
  setupMockWorker(on, defaultResponder)
  on('tool.call', ($, e) => {
    if (e.tool === 'Grep') {
      return { result: { mode: 'content', content: 'users.csv:1:A123456789', numFiles: 1, filenames: ['users.csv'] } }
    }
    return { result: { result: 'Contact 0912-345-678', bytes: 20, code: 200 } }
  })

  const grepRes = await $.tool.call({ tool: 'Grep', pattern: 'A123' })
  expect((grepRes.result as { content: string }).content).toBe('users.csv:1:<TW_NATIONAL_ID>')

  const webRes = await $.tool.call({ tool: 'WebFetch', url: 'https://example.com', prompt: 'extract' })
  expect((webRes.result as { result: string }).result).toBe('Contact <PHONE_NUMBER>')
})

test('masks MCP tool output via tool.run content blocks', async ($, on) => {
  setupMockWorker(on, defaultResponder)
  on('tool.run', () => ({
    result: { rows: [{ id: 'A123456789' }] },
    text: 'Customer ID: A123456789, Key: sk-ant-FAKE',
  }))

  const res = await $.tool.run({ tool: 'mcp__crm__lookup', customer: '1' } as never)
  expect(res.deny).toBeUndefined()
  expect(res.content).toEqual([{ type: 'text', text: 'Customer ID: <TW_NATIONAL_ID>, Key: <API_KEY>' }])
})

test('fails closed (blocks) by default when Presidio worker fails to start', async ($, on) => {
  setupMockWorker(on, defaultResponder, { failOpen: true })
  on('prompt.submit', ($, e) => ({ text: e.text }))
  on('tool.call', () => ({
    result: { stdout: 'secret A123456789', stderr: '', interrupted: false, isImage: false },
  }))

  const promptRes = await $.prompt.submit({
    text: 'A123456789',
    wait: false,
    origin: { kind: 'composer' },
  })
  expect(promptRes.drop).toContain('onError is set to "block"')

  const bashRes = await $.tool.call({ tool: 'Bash', command: 'echo secret' })
  expect(bashRes.deny).toContain('onError is set to "block"')
})

test('fails open (allows) when onError is configured to allow', { options: { onError: 'allow' } }, async ($, on) => {
  setupMockWorker(on, defaultResponder, { failOpen: true })
  on('prompt.submit', ($, e) => ({ text: e.text }))

  const promptRes = await $.prompt.submit({
    text: 'A123456789',
    wait: false,
    origin: { kind: 'composer' },
  })
  expect(promptRes.drop).toBeUndefined()
  expect(promptRes.text).toBe('A123456789')
})

test('loads project presidio-guard.json and respects excludePaths', async ($, on) => {
  setupMockWorker(on, defaultResponder, {
    files: {
      'presidio-guard.json': JSON.stringify({
        excludePaths: ['tests/fixtures/'],
      }),
    },
  })
  on('tool.call', ($, e) => ({
    result: {
      type: 'text',
      file: { filePath: (e as { file_path: string }).file_path, content: 'A123456789' },
    },
  }))

  const excluded = await $.tool.call({ tool: 'Read', file_path: '/demo/tests/fixtures/sample.txt' })
  expect((excluded.result as { file: { content: string } }).file.content).toBe('A123456789')

  const scanned = await $.tool.call({ tool: 'Read', file_path: '/demo/src/app.txt' })
  expect((scanned.result as { file: { content: string } }).file.content).toBe('<TW_NATIONAL_ID>')
})

test('masks notebook (.ipynb) cell sources and text outputs in Read', async ($, on) => {
  setupMockWorker(on, defaultResponder)
  const fakeKey = 'sk-ant' + '-FAKE' // split to avoid GitHub secret scanning
  on('tool.call', () => ({
    result: {
      type: 'notebook',
      file: {
        filePath: '/demo/sample.ipynb',
        cells: [
          {
            cellType: 'markdown',
            cell_id: 'md1',
            source: 'Contact: 0912-345-678',
          },
          {
            cellType: 'code',
            cell_id: 'code1',
            source: `id = "A123456789"\nkey = "${fakeKey}"`,
            outputs: [
              { output_type: 'stream', text: `stdout id=A123456789 key=${fakeKey}` },
              {
                output_type: 'display_data',
                text: 'caption 0912-345-678',
                image: { image_data: 'iVBORw0KGgo=', media_type: 'image/png' },
              },
            ],
          },
        ],
      },
    },
  }))

  const res = await $.tool.call({ tool: 'Read', file_path: '/demo/sample.ipynb' })
  expect(res.deny).toBeUndefined()
  const cells = (res.result as { file: { cells: Array<{ source: string; outputs?: Array<{ text?: string; image?: unknown }> }> } }).file.cells
  expect(cells[0]?.source).toBe('Contact: <PHONE_NUMBER>')
  expect(cells[1]?.source).toBe('id = "<TW_NATIONAL_ID>"\nkey = "<API_KEY>"')
  expect(cells[1]?.outputs?.[0]?.text).toBe('stdout id=<TW_NATIONAL_ID> key=<API_KEY>')
  expect(cells[1]?.outputs?.[1]?.text).toBe('caption <PHONE_NUMBER>')
  expect(cells[1]?.outputs?.[1]?.image).toBeDefined()
})

test('blocks notebook (.ipynb) when cell output contains a blocked entity', async ($, on) => {
  setupMockWorker(on, defaultResponder)
  const fakePem = '-----BEGIN RSA ' + 'PRIVATE KEY-----\nFAKE' // split to avoid GitHub secret scanning
  on('tool.call', () => ({
    result: {
      type: 'notebook',
      file: {
        filePath: '/demo/secret.ipynb',
        cells: [
          {
            cellType: 'code',
            cell_id: 'code1',
            source: 'print(key)',
            outputs: [{ output_type: 'stream', text: fakePem }],
          },
        ],
      },
    },
  }))

  const res = await $.tool.call({ tool: 'Read', file_path: '/demo/secret.ipynb' })
  expect(res.deny).toContain('PRIVATE_KEY')
})

test(
  'blocks notebook (.ipynb) image outputs when binaryAction is block',
  { options: { binaryAction: 'block' } },
  async ($, on) => {
    setupMockWorker(on, defaultResponder)
    on('tool.call', () => ({
      result: {
        type: 'notebook',
        file: {
          filePath: '/demo/chart.ipynb',
          cells: [
            {
              cellType: 'code',
              cell_id: 'code1',
              source: 'plot()',
              outputs: [
                {
                  output_type: 'display_data',
                  text: '<Figure>',
                  image: { image_data: 'iVBORw0KGgo=', media_type: 'image/png' },
                },
              ],
            },
          ],
        },
      },
    }))

    const res = await $.tool.call({ tool: 'Read', file_path: '/demo/chart.ipynb' })
    expect(res.deny).toContain('notebook image output')
  },
)

test('masks text inside Read parts (PDF pages) and respects binaryAction', async ($, on) => {
  setupMockWorker(on, defaultResponder)
  on('tool.call', () => ({
    result: {
      type: 'parts',
      file: { filePath: '/demo/report.pdf', originalSize: 1024, count: 1, outputDir: '/tmp' },
      pages: [{ base64: 'iVBORw0KGgo=', mediaType: 'image/png', text: 'Customer A123456789' }],
    },
  }))

  const res = await $.tool.call({ tool: 'Read', file_path: '/demo/report.pdf' })
  expect(res.deny).toBeUndefined()
  const pages = (res.result as { pages: Array<{ text: string }> }).pages
  expect(pages[0]?.text).toBe('Customer <TW_NATIONAL_ID>')
})
