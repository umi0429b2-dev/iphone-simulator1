#!/usr/bin/env node
/* iPhoneシミュレーター用 Webプロキシ（Node.js 18.14+ / 依存なし）
   使い方:  node proxy-server.js   →  http://localhost:3000/ を開く
   X-Frame-Options / CSP を外し、リンク・画像・CSS・fetch/XHR を中継して iframe 内で閲覧可能にします。
   個人のローカル利用専用です。外部公開しないでください。 */
'use strict';
const http = require('http'), fs = require('fs'), path = require('path'), net = require('net');
const dns = require('dns').promises;
const { Readable } = require('stream');
const PORT = +process.env.PORT || 3000, HOST = process.env.HOST || '127.0.0.1';
const ALLOW_PRIVATE = process.env.ALLOW_PRIVATE === '1';
const UA = 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1';
const jar = new Map(); // host -> Map(name -> value)
const DROP = new Set(['x-frame-options', 'content-security-policy', 'content-security-policy-report-only', 'report-to', 'nel',
  'strict-transport-security', 'content-encoding', 'content-length', 'transfer-encoding', 'set-cookie', 'connection', 'alt-svc',
  'cross-origin-opener-policy', 'cross-origin-embedder-policy', 'cross-origin-resource-policy', 'permissions-policy', 'keep-alive']);

function isPrivate(ip) {
  if (net.isIPv6(ip)) {
    const l = ip.toLowerCase();
    if (l === '::1' || l === '::' || /^f[cd]/.test(l) || l.startsWith('fe80')) return true;
    const m = l.match(/::ffff:(\d+\.\d+\.\d+\.\d+)$/); return m ? isPrivate(m[1]) : false;
  }
  const p = ip.split('.').map(Number);
  return p[0] === 10 || p[0] === 127 || p[0] === 0 || (p[0] === 169 && p[1] === 254) || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
    (p[0] === 192 && p[1] === 168) || (p[0] === 100 && p[1] >= 64 && p[1] <= 127);
}
const toProxy = u => '/p/' + u.protocol.slice(0, -1) + '/' + u.host + u.pathname + u.search + u.hash;
function mapUrl(val, base) {
  val = (val || '').trim();
  if (!val || /^(#|data:|blob:|javascript:|mailto:|tel:|about:)/i.test(val)) return null;
  try { const u = new URL(val.replace(/&amp;/g, '&'), base); return /^https?:$/.test(u.protocol) ? toProxy(u) : null; } catch { return null; }
}
function rewriteCss(css, base) {
  return css
    .replace(/url\(\s*(['"]?)(.*?)\1\s*\)/gi, (m, q, v) => { const r = mapUrl(v, base); return r ? `url(${q}${r}${q})` : m; })
    .replace(/@import\s+(['"])(.*?)\1/gi, (m, q, v) => { const r = mapUrl(v, base); return r ? `@import ${q}${r}${q}` : m; });
}
function clientScript(scheme, host) {
  return '<script>(function(){var S=' + JSON.stringify(scheme) + ',H=' + JSON.stringify(host) + ';' +
  `function px(u){try{var a=new URL(u,location.href);if(!/^https?:$/.test(a.protocol))return u;
if(a.origin===location.origin){if(/^\\/(p\\/|proxy\\?)/.test(a.pathname+a.search))return a.href;return location.origin+'/p/'+S+'/'+H+a.pathname+a.search+a.hash;}
return location.origin+'/p/'+a.protocol.slice(0,-1)+'/'+a.host+a.pathname+a.search+a.hash;}catch(e){return u}}
var F=window.fetch;if(F)window.fetch=function(i,o){try{if(typeof i==='string'||i instanceof URL)i=px(String(i));else if(i&&i.url)i=new Request(px(i.url),i);}catch(e){}return F.call(this,i,o)};
var O=XMLHttpRequest.prototype.open;XMLHttpRequest.prototype.open=function(m,u){arguments[1]=px(String(u));return O.apply(this,arguments)};
var W=window.open;window.open=function(u,t,f){return W.call(window,u?px(String(u)):u,t,f)};
document.addEventListener('click',function(e){if(e.defaultPrevented||e.metaKey||e.ctrlKey||e.shiftKey)return;var a=e.target.closest&&e.target.closest('a[href]');if(!a)return;
var h=a.getAttribute('href');if(!h||h[0]==='#'||/^(javascript|mailto|tel|data|blob):/i.test(h))return;var n=px(a.href);e.preventDefault();location.href=n;},true);
document.addEventListener('submit',function(e){var f=e.target;try{f.setAttribute('action',px(f.action));f.removeAttribute('target');}catch(x){}},true);
function note(){var m=location.pathname.match(/^\\/p\\/(https?)\\/([^\\/]+)(\\/.*)?$/);if(m)parent.postMessage({t:'iphone-nav',url:m[1]+'://'+m[2]+(m[3]||'/')+location.search+location.hash,title:document.title},'*');}
['pushState','replaceState'].forEach(function(k){var f=history[k];history[k]=function(){var r=f.apply(this,arguments);setTimeout(note,0);return r}});
addEventListener('popstate',note);addEventListener('hashchange',note);addEventListener('load',note);document.addEventListener('DOMContentLoaded',note);
})();</script>`;
}
function rewriteHtml(html, base, scheme, host) {
  const bm = html.match(/<base\b[^>]*\shref=["']([^"']+)["']/i);
  if (bm) { try { base = new URL(bm[1], base).href; } catch {} }
  html = html.replace(/<base\b[^>]*>/gi, '')
    .replace(/<meta[^>]+http-equiv=["']?content-security-policy["']?[^>]*>/gi, '')
    .replace(/\s(integrity|nonce)=("[^"]*"|'[^']*')/gi, '')
    .replace(/(\s)(href|src|action|poster|data-src|data-href)=(["'])(.*?)\3/gi, (m, s, a, q, v) => { const r = mapUrl(v, base); return r ? `${s}${a}=${q}${r}${q}` : m; })
    .replace(/(\s)(srcset|data-srcset)=(["'])(.*?)\3/gi, (m, s, a, q, v) =>
      `${s}${a}=${q}${v.split(',').map(p => { const t = p.trim().split(/\s+/); const r = mapUrl(t[0], base); return r ? [r].concat(t.slice(1)).join(' ') : p.trim(); }).join(', ')}${q}`)
    .replace(/(<meta[^>]+http-equiv=["']?refresh["']?[^>]*content=["']\s*\d+\s*;\s*url=)([^"']+)/i, (m, a, v) => a + (mapUrl(v, base) || v))
    .replace(/(<style\b[^>]*>)([\s\S]*?)(<\/style>)/gi, (m, a, c, z) => a + rewriteCss(c, base) + z)
    .replace(/(\sstyle=)(["'])(.*?)\2/gi, (m, a, q, c) => a + q + rewriteCss(c, base) + q);
  const inj = clientScript(scheme, host);
  return /<head[^>]*>/i.test(html) ? html.replace(/<head[^>]*>/i, m => m + inj) : inj + html;
}
function decode(buf, ct) {
  let cs = (ct.match(/charset=["']?([\w-]+)/i) || [])[1];
  if (!cs) cs = (buf.slice(0, 2048).toString('latin1').match(/<meta[^>]+charset=["']?([\w-]+)/i) || [])[1];
  try { return new TextDecoder(cs || 'utf-8').decode(buf); } catch { return buf.toString('utf8'); }
}
function fail(res, code, msg) {
  res.writeHead(code, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(`<meta name=viewport content="width=device-width"><body style="font-family:-apple-system,sans-serif;padding:24px;color:#333"><h3>${code} 読み込みに失敗しました</h3><p style="font-size:13px;word-break:break-all">${String(msg).replace(/</g, '&lt;')}</p>`);
}
async function forward(req, res, scheme, host, pth, qs) {
  const hostname = host.replace(/:\d+$/, '').replace(/^\[|\]$/g, '');
  if (!ALLOW_PRIVATE) {
    let ips; try { ips = await dns.lookup(hostname, { all: true }); } catch { return fail(res, 502, 'DNS解決に失敗: ' + hostname); }
    if (ips.some(i => isPrivate(i.address))) return fail(res, 403, 'ローカル/プライベートアドレスへの接続はブロックされています（ALLOW_PRIVATE=1 で許可）');
  }
  const target = `${scheme}://${host}${pth}${qs}`;
  const headers = { 'user-agent': UA, accept: req.headers.accept || '*/*', 'accept-language': req.headers['accept-language'] || 'ja,en;q=0.8', referer: `${scheme}://${host}/` };
  for (const h of ['range', 'content-type']) if (req.headers[h]) headers[h] = req.headers[h];
  let body;
  if (!['GET', 'HEAD'].includes(req.method)) {
    const ch = []; for await (const c of req) ch.push(c); body = Buffer.concat(ch); headers.origin = `${scheme}://${host}`;
  }
  const ck = jar.get(host); if (ck && ck.size) headers.cookie = [...ck].map(([k, v]) => k + '=' + v).join('; ');
  const r = await fetch(target, { method: req.method, headers, body, redirect: 'manual' });
  const sc = (r.headers.getSetCookie && r.headers.getSetCookie()) || [];
  if (sc.length) {
    const m = jar.get(host) || new Map(); jar.set(host, m);
    sc.forEach(c => { const kv = c.split(';')[0]; const i = kv.indexOf('='); if (i < 1) return; const k = kv.slice(0, i).trim(), v = kv.slice(i + 1).trim();
      if (!v || /max-age=0/i.test(c)) m.delete(k); else m.set(k, v); });
  }
  const loc = r.headers.get('location');
  if (r.status >= 300 && r.status < 400 && loc) {
    let l = loc; try { l = toProxy(new URL(loc, target)); } catch {}
    res.writeHead(r.status, { Location: l }); return res.end();
  }
  const out = {}; r.headers.forEach((v, k) => { if (!DROP.has(k)) out[k] = v; });
  const ct = r.headers.get('content-type') || '';
  if (/text\/html/i.test(ct) && req.method !== 'HEAD') {
    const html = rewriteHtml(decode(Buffer.from(await r.arrayBuffer()), ct), target, scheme, host);
    out['content-type'] = 'text/html; charset=utf-8'; res.writeHead(r.status, out); return res.end(html);
  }
  if (/text\/css/i.test(ct)) {
    const css = rewriteCss(decode(Buffer.from(await r.arrayBuffer()), ct), target);
    out['content-type'] = 'text/css; charset=utf-8'; res.writeHead(r.status, out); return res.end(css);
  }
  res.writeHead(r.status, out);
  if (!r.body || req.method === 'HEAD') return res.end();
  const s = Readable.fromWeb(r.body); s.on('error', () => res.destroy()); res.on('close', () => s.destroy()); s.pipe(res);
}

/* =========================================================
   リアルChrome遠隔操作（PC上の本物のChromeをiPhone画面にライブ表示）
   - ログイン状態は ./remote-profile に保存されます（初回だけChromeウィンドウ側でログイン可）
   - 認証トークン必須・localhostのみ。file:// 等は開けません。
========================================================= */
const crypto = require('crypto');
const { spawn } = require('child_process');
const TOKEN = crypto.randomBytes(16).toString('hex');
const DEBUG_PORT = +process.env.CHROME_PORT || 9223;
const POPUP_FIX = "(function(){window.open=function(u){if(u){location.href=u}return window};document.addEventListener('click',function(e){var a=e.target.closest&&e.target.closest('a[target]');if(a&&a.target!=='_self'&&a.target!=='')a.target='_self'},true);})();";
const KEYS = { Enter: 13, Backspace: 8, Tab: 9, Escape: 27, ArrowLeft: 37, ArrowUp: 38, ArrowRight: 39, ArrowDown: 40, Delete: 46, Home: 36, End: 35, PageUp: 33, PageDown: 34 };
const tabs = new Map();
let cdp = null, cdpPromise = null, chromeProc = null;

function findChrome() {
  if (process.env.CHROME_PATH) return process.env.CHROME_PATH;
  const c = [];
  if (process.platform === 'win32') {
    const pf = process.env['PROGRAMFILES'] || 'C:\\Program Files', pf86 = process.env['PROGRAMFILES(X86)'] || 'C:\\Program Files (x86)', la = process.env.LOCALAPPDATA || '';
    c.push(pf + '\\Google\\Chrome\\Application\\chrome.exe', pf86 + '\\Google\\Chrome\\Application\\chrome.exe', la + '\\Google\\Chrome\\Application\\chrome.exe',
      pf86 + '\\Microsoft\\Edge\\Application\\msedge.exe', pf + '\\Microsoft\\Edge\\Application\\msedge.exe');
  } else if (process.platform === 'darwin') {
    c.push('/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge');
  } else {
    c.push('/usr/bin/google-chrome', '/usr/bin/google-chrome-stable', '/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/microsoft-edge');
  }
  return c.find(x => x && fs.existsSync(x)) || null;
}
async function waitVersion(ms) {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) {
    try { const r = await fetch(`http://127.0.0.1:${DEBUG_PORT}/json/version`); if (r.ok) return await r.json(); } catch {}
    await new Promise(r => setTimeout(r, 300));
  }
  throw new Error('Chromeの起動を確認できませんでした');
}
function getCdp() {
  if (cdp && cdp.ws.readyState === 1) return Promise.resolve(cdp);
  if (cdpPromise) return cdpPromise;
  cdpPromise = (async () => {
    if (typeof WebSocket === 'undefined') throw new Error('Node.js 22 以上が必要です');
    let info = null;
    try { const r = await fetch(`http://127.0.0.1:${DEBUG_PORT}/json/version`); if (r.ok) info = await r.json(); } catch {}
    if (!info) {
      const exe = findChrome();
      if (!exe) throw new Error('Chrome/Edge が見つかりません（CHROME_PATH で指定できます）');
      const args = [`--remote-debugging-port=${DEBUG_PORT}`, `--user-data-dir=${path.join(__dirname, 'remote-profile')}`, '--no-first-run', '--no-default-browser-check',
        '--disable-backgrounding-occluded-windows', '--disable-renderer-backgrounding', '--disable-background-timer-throttling', '--window-size=480,900'];
      if (process.env.REMOTE_HEADLESS === '1') args.push('--headless=new');
      chromeProc = spawn(exe, args.concat('about:blank'), { stdio: 'ignore' });
      chromeProc.on('exit', () => { chromeProc = null; });
      info = await waitVersion(20000);
    }
    const ws = new WebSocket(info.webSocketDebuggerUrl);
    await new Promise((ok, ng) => { ws.onopen = ok; ws.onerror = () => ng(new Error('Chromeへの接続に失敗しました')); });
    const c = { ws, nid: 0, pending: new Map() };
    ws.onmessage = m => {
      const d = JSON.parse(typeof m.data === 'string' ? m.data : Buffer.from(m.data).toString());
      if (d.id && c.pending.has(d.id)) { const p = c.pending.get(d.id); c.pending.delete(d.id); d.error ? p.ng(new Error(d.error.message)) : p.ok(d.result); }
      else if (d.method) onCdpEvent(c, d);
    };
    ws.onclose = () => { if (cdp === c) cdp = null; tabs.clear(); };
    c.send = (method, params, sessionId) => new Promise((ok, ng) => {
      const id = ++c.nid; c.pending.set(id, { ok, ng });
      ws.send(JSON.stringify({ id, method, params: params || {}, sessionId }));
      setTimeout(() => { if (c.pending.delete(id)) ng(new Error('CDP timeout: ' + method)); }, 15000);
    });
    cdp = c; return c;
  })().finally(() => { cdpPromise = null; });
  return cdpPromise;
}
function tabBySession(sid) { for (const t of tabs.values()) if (t.sessionId === sid) return t; return null; }
function pushFrame(t, buf) {
  t.last = buf;
  for (const r of t.clients) {
    if (r.writableNeedDrain) continue;
    r.write(`--frame\r\nContent-Type: image/jpeg\r\nContent-Length: ${buf.length}\r\n\r\n`); r.write(buf); r.write('\r\n');
  }
}
function onCdpEvent(c, d) {
  const t = tabBySession(d.sessionId); if (!t) return;
  if (d.method === 'Page.screencastFrame') {
    c.send('Page.screencastFrameAck', { sessionId: d.params.sessionId }, t.sessionId).catch(() => {});
    pushFrame(t, Buffer.from(d.params.data, 'base64'));
  } else if (d.method === 'Page.javascriptDialogOpening') {
    c.send('Page.handleJavaScriptDialog', { accept: true, promptText: d.params.defaultPrompt || '' }, t.sessionId).catch(() => {});
  }
}
const okUrl = u => /^https?:\/\//i.test(u || '');
function applyViewport(c, t) {
  return c.send('Emulation.setDeviceMetricsOverride', { width: t.w, height: t.h, deviceScaleFactor: 2, mobile: true }, t.sessionId);
}
async function openTab(key, url, w, h, resume) {
  if (url && !okUrl(url)) throw new Error('http/https のURLのみ開けます');
  w = Math.max(200, Math.min(1000, w | 0 || 390)); h = Math.max(300, Math.min(2000, h | 0 || 760));
  const c = await getCdp();
  let t = tabs.get(key);
  if (t) { try { await c.send('Target.getTargetInfo', { targetId: t.targetId }); } catch { tabs.delete(key); t = null; } }
  if (!t) {
    if (tabs.size >= 8) throw new Error('同時に開けるアプリは8個までです');
    const { targetId } = await c.send('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await c.send('Target.attachToTarget', { targetId, flatten: true });
    t = { key, targetId, sessionId, w, h, clients: new Set(), last: null, casting: false };
    tabs.set(key, t);
    const S = (m, p) => c.send(m, p, sessionId);
    await S('Page.enable');
    await S('Page.addScriptToEvaluateOnNewDocument', { source: POPUP_FIX });
    await applyViewport(c, t);
    await S('Emulation.setUserAgentOverride', { userAgent: UA, acceptLanguage: 'ja-JP,ja;q=0.9,en;q=0.8', platform: 'iPhone' });
    await S('Emulation.setTouchEmulationEnabled', { enabled: true, maxTouchPoints: 5 });
    await S('Emulation.setEmitTouchEventsForMouse', { enabled: true, configuration: 'mobile' });
    if (url) await S('Page.navigate', { url });
  } else {
    if (w !== t.w || h !== t.h) { t.w = w; t.h = h; await applyViewport(c, t); }
    if (url && !resume) await c.send('Page.navigate', { url }, t.sessionId);
  }
  return t;
}
async function sendInput(t, e) {
  const c = await getCdp(), S = (m, p) => c.send(m, p, t.sessionId);
  const x = +e.x || 0, y = +e.y || 0;
  if (e.type === 'mouse') {
    const ty = { down: 'mousePressed', move: 'mouseMoved', up: 'mouseReleased' }[e.action]; if (!ty) return;
    return S('Input.dispatchMouseEvent', { type: ty, x, y, button: e.action === 'move' && !e.pressed ? 'none' : 'left', buttons: e.action === 'up' ? 0 : 1, clickCount: e.action === 'move' ? 0 : 1 });
  }
  if (e.type === 'wheel') return S('Input.dispatchMouseEvent', { type: 'mouseWheel', x, y, deltaX: +e.dx || 0, deltaY: +e.dy || 0 });
  if (e.type === 'text') return S('Input.insertText', { text: String(e.text || '').slice(0, 5000) });
  if (e.type === 'key') {
    const vk = KEYS[e.key] || (e.cmd ? 65 : 0); if (!vk) return;
    const base = { key: e.key, windowsVirtualKeyCode: vk, modifiers: e.cmd ? 2 : 0 };
    if (e.cmd === 'selectAll') base.commands = ['selectAll'];
    await S('Input.dispatchKeyEvent', Object.assign({ type: e.key === 'Enter' ? 'keyDown' : 'rawKeyDown' }, base, e.key === 'Enter' ? { text: '\r' } : {}));
    return S('Input.dispatchKeyEvent', Object.assign({ type: 'keyUp' }, base, { commands: undefined }));
  }
  if (e.type === 'nav') {
    if (e.action === 'reload') return S('Page.reload');
    if (e.action === 'goto') { if (!okUrl(e.url)) throw new Error('bad url'); return S('Page.navigate', { url: e.url }); }
    if (e.action === 'back' || e.action === 'forward') {
      const h = await S('Page.getNavigationHistory'), i = h.currentIndex + (e.action === 'back' ? -1 : 1);
      if (h.entries[i]) return S('Page.navigateToHistoryEntry', { entryId: h.entries[i].id });
    }
  }
}
const readJson = async req => { const ch = []; let n = 0; for await (const c of req) { n += c.length; if (n > 1e6) throw new Error('too large'); ch.push(c); } try { return JSON.parse(Buffer.concat(ch).toString() || '{}'); } catch { return {}; } };
const sendJson = (res, code, o) => { res.writeHead(code, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }); res.end(JSON.stringify(o)); };

async function handleRemote(req, res, u) {
  if (!/^(localhost|127\.0\.0\.1)(:\d+)?$/.test(req.headers.host || '') || u.searchParams.get('t') !== TOKEN) return sendJson(res, 403, { error: 'forbidden' });
  const act = u.pathname.slice('/remote/'.length), id = u.searchParams.get('id');
  try {
    if (act === 'status') return sendJson(res, 200, { chrome: findChrome() || (cdp ? 'running' : null), ws: typeof WebSocket !== 'undefined', tabs: tabs.size });
    if (act === 'open') {
      const b = await readJson(req); const t = await openTab(String(b.key || '').slice(0, 80) || 'default', b.url, b.w, b.h, !!b.resume);
      return sendJson(res, 200, { id: t.key });
    }
    const t = tabs.get(id);
    if (!t) return sendJson(res, 404, { error: 'no tab' });
    if (act === 'stream') {
      const c = await getCdp(); const S = (m, p) => c.send(m, p, t.sessionId);
      res.writeHead(200, { 'Content-Type': 'multipart/x-mixed-replace; boundary=frame', 'Cache-Control': 'no-store', Connection: 'keep-alive' });
      t.clients.add(res);
      if (t.last) pushFrame(t, t.last);
      if (!t.casting) { t.casting = true; await S('Page.startScreencast', { format: 'jpeg', quality: 70, maxWidth: t.w * 2, maxHeight: t.h * 2, everyNthFrame: 1 }); }
      req.on('close', () => { t.clients.delete(res); if (!t.clients.size && t.casting) { t.casting = false; S('Page.stopScreencast').catch(() => {}); } });
      return;
    }
    if (act === 'input') { await sendInput(t, await readJson(req)); return sendJson(res, 200, { ok: true }); }
    if (act === 'info') {
      const c = await getCdp();
      const r = await c.send('Runtime.evaluate', { expression: 'JSON.stringify([location.href,document.title])', returnByValue: true }, t.sessionId);
      const [url, title] = JSON.parse(r.result.value || '["",""]'); return sendJson(res, 200, { url, title });
    }
    if (act === 'close') {
      const c = await getCdp(); tabs.delete(t.key); t.clients.forEach(r => r.end()); await c.send('Target.closeTarget', { targetId: t.targetId }).catch(() => {});
      return sendJson(res, 200, { ok: true });
    }
    sendJson(res, 404, { error: 'unknown' });
  } catch (e) { if (!res.headersSent) sendJson(res, 500, { error: e.message }); else res.end(); }
}
process.on('exit', () => { try { chromeProc && chromeProc.kill(); } catch {} });

http.createServer(async (req, res) => {
  try {
    const u = new URL(req.url, 'http://x');
    if (u.pathname.startsWith('/remote/')) return await handleRemote(req, res, u);
    if (u.pathname === '/health') { res.writeHead(200, { 'Access-Control-Allow-Origin': '*', 'Content-Type': 'text/plain' }); return res.end('ok'); }
    if (u.pathname === '/proxy') {
      try { res.writeHead(302, { Location: toProxy(new URL(u.searchParams.get('url'))) }); } catch { res.writeHead(400); }
      return res.end();
    }
    const m = req.url.match(/^\/p\/(https?)\/([^\/?#]+)(\/[^?#]*)?(\?.*)?$/);
    if (m) return await forward(req, res, m[1], m[2], m[3] || '/', m[4] || '');
    const rm = (req.headers.referer || '').match(/\/p\/(https?)\/([^\/?#]+)/); // 動的に生成された /xxx へのリクエストを救済
    if (rm) { res.writeHead(307, { Location: `/p/${rm[1]}/${rm[2]}${req.url}` }); return res.end(); }
    if (u.pathname === '/' || u.pathname === '/iphone.html') {
      const f = path.join(__dirname, 'iphone.html');
      if (fs.existsSync(f)) {
        let html = fs.readFileSync(f, 'utf8');
        if (/^localhost(:\d+)?$/.test(req.headers.host || '')) html = html.replace('</head>', `<script>window.__REMOTE_TOKEN__=${JSON.stringify(TOKEN)}</script></head>`);
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' }); return res.end(html);
      }
    }
    res.writeHead(404); res.end('not found');
  } catch (e) { if (!res.headersSent) fail(res, 502, e.message + (e.cause ? ' / ' + e.cause.message : '')); else res.destroy(); }
}).listen(PORT, HOST, () => {
  console.log(`起動: http://localhost:${PORT}/  （iphone.html を同じフォルダに置いてください）`);
  const ch = findChrome();
  console.log(ch ? '[リアルChrome] 使用するブラウザ: ' + ch : '[リアルChrome] ✗ Chrome/Edge が見つかりません。CHROME_PATH 環境変数で指定してください');
  console.log('[リアルChrome] Node ' + process.version + (typeof WebSocket === 'undefined' ? ' ✗ Node.js 22以上が必要です' : ' ✓'));
  console.log('※ 必ず http://localhost:' + PORT + '/ で開いてください（127.0.0.1 やファイル直開きは不可）');
});
