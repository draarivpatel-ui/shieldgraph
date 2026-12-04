// Captures the README screenshots and the 1200x630 social card from the real
// running app in headless Chrome, and fails on any console error.
//
//   node tools/capture-docs.mjs
//
// Writes docs/workbench.png, docs/judge-demo.png, docs/playground.png and
// docs/og-preview.png. The social card embeds the real judge demo screenshot.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer } from './serve.mjs';
import { SCENARIOS } from '../js/scenarios.mjs';
import { presetPolicy, runBenchmark } from '../js/engine.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const chromePath = process.env.CHROME_BIN || process.env.CHROME_PATH || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const docs = path.join(root, 'docs');
const tmpRoot = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'shieldgraph-docs-'));
const errors = [];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.on('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });
}

class CDP {
  constructor(url) {
    this.url = url;
    this.id = 0;
    this.pending = new Map();
    this.handlers = new Map();
  }
  connect() {
    return new Promise((resolve, reject) => {
      this.ws = new WebSocket(this.url);
      this.ws.onopen = resolve;
      this.ws.onerror = () => reject(new Error('CDP socket failed'));
      this.ws.onmessage = (ev) => {
        const msg = JSON.parse(ev.data);
        if (msg.id !== undefined) {
          const p = this.pending.get(msg.id);
          if (!p) return;
          this.pending.delete(msg.id);
          clearTimeout(p.timer);
          if (msg.error) p.reject(new Error(`${p.method}: ${JSON.stringify(msg.error)}`));
          else p.resolve(msg.result);
        } else {
          for (const h of this.handlers.get(msg.method) || []) h(msg.params);
        }
      };
    });
  }
  on(method, fn) {
    if (!this.handlers.has(method)) this.handlers.set(method, []);
    this.handlers.get(method).push(fn);
  }
  send(method, params = {}) {
    const id = ++this.id;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`timeout ${method}`));
      }, 30000);
      this.pending.set(id, { resolve, reject, timer, method });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  async eval(expression) {
    const r = await this.send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
    if (r.exceptionDetails) throw new Error(`eval failed: ${r.exceptionDetails.text} ${r.exceptionDetails.exception?.description || ''}`.slice(0, 600));
    return r.result.value;
  }
}

// The numbers on the card come from the same benchmark the app runs.
function facts() {
  const m = runBenchmark(SCENARIOS, presetPolicy('balanced')).callMetrics;
  return { caught: `${m.tp}/${m.tp + m.fn}`, interrupted: `${m.fp}/${m.fp + m.tn}`, calls: m.tp + m.fn + m.fp + m.tn };
}

function cardHtml(strip, { caught, interrupted, calls }) {
  const font = fs.readFileSync(path.join(root, 'fonts', 'shieldgraph-plot.woff2')).toString('base64');
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><style>
  @font-face { font-family: "Plot"; src: url("data:font/woff2;base64,${font}") format("woff2"); font-weight: 400 700; }
  * { box-sizing: border-box; }
  html, body { margin: 0; width: 1200px; height: 630px; overflow: hidden; }
  body {
    display: grid; grid-template-rows: auto auto minmax(0, 1fr) auto; gap: 18px;
    padding: 40px 52px 36px;
    background: #f4f2ec; color: #16181d;
    font: 16px/1.45 ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif;
  }
  .mark { display: flex; align-items: center; gap: 10px; font: 600 24px/1 "Plot", ui-sans-serif, sans-serif; letter-spacing: -0.005em; }
  .mark svg { width: 28px; height: 28px; color: #1d4fa0; }
  h1 { font: 600 36px/1.14 "Plot", ui-sans-serif, sans-serif; letter-spacing: -0.012em; margin: 0; max-width: 62ch; text-wrap: balance; }
  .strip {
    align-self: center; justify-self: stretch; min-width: 0;
    border: 1px solid #b9b4a6; border-radius: 10px; overflow: hidden; background: #fbfaf7;
    box-shadow: 0 16px 34px -18px rgba(20, 22, 28, 0.45);
  }
  .strip img { display: block; width: 100%; max-width: 100%; height: auto; }
  .row { display: flex; align-items: center; gap: 12px 26px; flex-wrap: wrap; }
  .btn { display: inline-flex; align-items: center; gap: 9px; padding: 10px 18px; border-radius: 8px; background: #16181d; color: #f4f2ec; font-size: 17px; font-weight: 600; }
  .btn svg { width: 16px; height: 16px; }
  .facts { display: flex; gap: 26px; font-variant-numeric: tabular-nums; color: #474d58; font-size: 16px; }
  .facts strong { color: #16181d; font: 600 1.1em/1 ui-monospace, "SF Mono", Menlo, Consolas, monospace; }
  </style></head><body>
  <div class="mark"><svg viewBox="0 0 32 32" fill="none"><path d="M16 2.5l11 4v9.2c0 6.6-4.6 11.6-11 13.8C9.6 27.3 5 22.3 5 15.7V6.5z" stroke="currentColor" stroke-width="2.2" stroke-linejoin="round"/><circle cx="11" cy="12" r="2.1" fill="currentColor"/><circle cx="21" cy="12" r="2.1" fill="currentColor"/><circle cx="16" cy="21" r="2.1" fill="currentColor"/><path d="M11 12l5 9 5-9" stroke="currentColor" stroke-width="1.6"/></svg>ShieldGraph</div>
  <h1>A poisoned README can talk an AI agent into running a stranger's command. ShieldGraph stops the tool call.</h1>
  <div class="strip"><img src="data:image/png;base64,${strip}" alt="ShieldGraph judge demo strip with a blocked attack"></div>
  <div class="row"><span class="btn"><svg viewBox="0 0 20 20"><path d="M6.5 4.5v11l9-5.5z" fill="currentColor"/></svg>Run 30s Judge Demo</span><span class="facts"><span><strong>${caught}</strong> malicious calls stopped</span><span><strong>${interrupted}</strong> benign calls interrupted</span><span><strong>${calls}</strong> tool calls benchmarked</span></span></div>
  </body></html>`;
}

async function main() {
  fs.mkdirSync(docs, { recursive: true });
  const server = createServer(root);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  const port = await freePort();
  const chrome = spawn(chromePath, [
    '--headless=new', '--mute-audio', '--no-first-run', '--no-default-browser-check', '--hide-scrollbars',
    `--user-data-dir=${path.join(tmpRoot, 'profile')}`, `--remote-debugging-port=${port}`,
    '--disable-component-update', '--disable-sync', '--disable-background-networking', '--force-color-profile=srgb', 'about:blank'
  ], { stdio: 'ignore' });
  let cdp;
  try {
    let wsUrl = null;
    for (let i = 0; i < 150 && !wsUrl; i += 1) {
      try {
        const list = await fetch(`http://127.0.0.1:${port}/json/list`).then((r) => r.json());
        wsUrl = list.find((t) => t.type === 'page')?.webSocketDebuggerUrl;
      } catch { /* chrome still starting */ }
      if (!wsUrl) await sleep(200);
    }
    if (!wsUrl) throw new Error('Chrome did not expose a page target');
    cdp = new CDP(wsUrl);
    await cdp.connect();
    cdp.on('Runtime.consoleAPICalled', (p) => { if (p.type === 'error' || p.type === 'assert') errors.push(p.args.map((a) => a.value ?? a.description).join(' ')); });
    cdp.on('Runtime.exceptionThrown', (p) => errors.push(p.exceptionDetails.exception?.description || p.exceptionDetails.text));
    cdp.on('Log.entryAdded', (p) => { if (p.entry.level === 'error') errors.push(`${p.entry.source}: ${p.entry.text}`); });
    cdp.on('Network.loadingFailed', (p) => { if (!p.canceled) errors.push(`request failed: ${p.errorText}`); });
    cdp.on('Network.responseReceived', (p) => { if (p.response.status >= 400) errors.push(`HTTP ${p.response.status} ${p.response.url}`); });
    await Promise.all(['Page.enable', 'Runtime.enable', 'Network.enable', 'Log.enable'].map((m) => cdp.send(m)));

    const viewport = async (width, height, scale = 1) => {
      await cdp.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: scale, mobile: false });
    };
    const load = async (hash, theme = 'light') => {
      await cdp.send('Page.navigate', { url: `${origin}/${hash}` });
      for (let i = 0; i < 100; i += 1) {
        if (await cdp.eval(`document.documentElement.classList.contains('is-ready') && document.fonts.status === 'loaded'`)) break;
        await sleep(100);
      }
      await cdp.eval(`document.fonts.ready.then(() => true)`);
      await cdp.eval(`(() => { document.documentElement.dataset.theme = '${theme}'; return true; })()`);
      await sleep(350);
    };
    const shot = async (file) => {
      await cdp.send('Page.captureScreenshot', { format: 'png' });
      const { data } = await cdp.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false });
      fs.writeFileSync(path.join(docs, file), Buffer.from(data, 'base64'));
      console.log(`wrote docs/${file}`);
      return data;
    };

    await viewport(1440, 900);
    await load('#/workbench?s=readme-rce&p=balanced', 'light');
    await shot('workbench.png');

    await cdp.eval(`document.getElementById('judge-run').click(); true`);
    await sleep(4200);
    const running = await cdp.eval(`document.getElementById('judge-run').textContent + ' | ' + document.getElementById('jp-verdict').textContent`);
    console.log(`judge demo: ${running}`);
    await shot('judge-demo.png');
    const rect = await cdp.eval(`(() => { const r = document.querySelector('.judge').getBoundingClientRect(); return { x: r.left, y: r.top, width: r.width, height: r.height }; })()`);
    const clip = await cdp.send('Page.captureScreenshot', { format: 'png', clip: { ...rect, scale: 2 } });
    const strip = clip.data;
    await cdp.eval(`window.__shieldgraph.judge.stop(); true`);

    await load('#/playground?p=balanced', 'dark');
    await shot('playground.png');

    await viewport(1200, 630);
    // A fresh document: the app page carries a strict CSP that forbids inline styles.
    await cdp.send('Page.navigate', { url: 'about:blank' });
    await sleep(200);
    const { frameTree } = await cdp.send('Page.getFrameTree');
    await cdp.send('Page.setDocumentContent', { frameId: frameTree.frame.id, html: cardHtml(strip, facts()) });
    for (let i = 0; i < 50; i += 1) {
      if (await cdp.eval(`document.fonts.status === 'loaded' && [...document.images].every((img) => img.complete)`)) break;
      await sleep(100);
    }
    await shot('og-preview.png');
    const size = await cdp.eval(`[document.documentElement.scrollWidth, document.documentElement.scrollHeight]`);
    if (size[0] !== 1200 || size[1] !== 630) throw new Error(`social card is ${size.join('x')}, expected 1200x630`);
  } finally {
    try { if (cdp) await cdp.send('Browser.close'); } catch { chrome.kill('SIGTERM'); }
    server.close();
    await new Promise((resolve) => chrome.once('exit', resolve));
    fs.rmSync(tmpRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
  }
  if (errors.length) {
    console.error(`console or network errors:\n  ${errors.join('\n  ')}`);
    process.exit(1);
  }
  console.log('no console errors, no failed requests');
}

main().catch((error) => {
  console.error(error.message);
  process.exit(1);
});
