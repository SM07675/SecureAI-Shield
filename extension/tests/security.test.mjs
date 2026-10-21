import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { build } from 'esbuild';
const bundle = async path => (await build({ entryPoints: [new URL(path, import.meta.url).pathname.replace(/^\/(\w:)/, '$1')], bundle: true, write: false, format: 'iife', globalName: 'tested', platform: 'browser' })).outputFiles[0].text;
const securityCode = await bundle('../src/shared/security.ts');
const detectorCode = await bundle('../src/background/local-detector.ts');
const backgroundCode = await bundle('../src/background/index.ts');
function runtime(config = {}, fetcher = async () => { throw new Error('offline'); }) {
  const local = { ...config }, session = {}, callbacks = {}, updates = [], calls = [];
  const storage = data => ({
    get: async names => Object.fromEntries((Array.isArray(names) ? names : [names]).map(name => [name, data[name]])),
    set: async value => Object.assign(data, value),
    remove: async names => { for (const name of Array.isArray(names) ? names : [names]) delete data[name]; },
  });
  const event = name => ({ addListener: listener => { callbacks[name] = listener; } });
  const tabs = { 1: { id: 1, url: 'https://secure-paypal-verify.xyz/login' } };
  const context = vm.createContext({ URL, console, AbortController, setTimeout, clearTimeout, crypto: { randomUUID: () => Math.random().toString() },
    fetch: async (...args) => { calls.push(args); return fetcher(...args); },
    chrome: {
      storage: { local: storage(local), session: storage(session), onChanged: event('changed') },
      runtime: { getURL: path => `chrome-extension://test/${path}`, onMessage: event('message') },
      webNavigation: { onBeforeNavigate: event('navigate'), onHistoryStateUpdated: event('spa') },
      tabs: { get: async id => tabs[id], update: async (id, change) => { updates.push(change); Object.assign(tabs[id], change); }, onRemoved: event('removed') },
      action: { setBadgeText: async () => {}, setBadgeBackgroundColor: async () => {} },
    },
  });
  vm.runInContext(backgroundCode, context);
  const message = (value, sender = { url: 'chrome-extension://test/src/popup/index.html' }) => new Promise(resolve => callbacks.message(value, sender, resolve));
  return { message, session, local, tabs, updates, calls, callbacks };
}
const tick = () => new Promise(resolve => setImmediate(resolve));
const toolsContext = vm.createContext({ URL });
vm.runInContext(securityCode, toolsContext);
const security = toolsContext.tested;
vm.runInContext(detectorCode, toolsContext);
const detector = toolsContext.tested;

test('reject unsafe destinations and insecure remote service URLs', () => {
  assert.equal(security.webUrl('javascript:alert(1)'), null);
  assert.equal(security.webUrl('https://user:password@example.com'), null);
  assert.throws(() => security.serviceUrl('http://remote.example.com'));
  assert.equal(security.serviceUrl('http://localhost:8000/'), 'http://localhost:8000');
});
test('canonical block decisions override low scores', () => {
  assert.equal(security.isBlocked({ decision: 'BLOCK', risk_score: 5 }), true);
  assert.equal(security.needsReview({ decision: 'DEEP_SCAN', risk_score: 5 }), true);
});
test('familiar domains still receive transport and form checks', () => {
  assert.equal(detector.evaluateUrlLocally('http://google.com').score, 15);
  assert.equal(detector.evaluateUrlLocally('https://github.com', { password_fields: 1, external_form_actions: ['https://collector.example.net'] }).score, 35);
  assert.equal(detector.evaluateUrlLocally('https://example.org/?next=paypal-login').score, 0);
});
test('privacy mode performs no network requests and still scores URLs', async () => {
  const app = runtime({ privacyMode: true });
  const result = await app.message({ type: 'RESCAN_TAB', tabId: 1 });
  assert.equal(result.source, 'local'); assert.equal(result.riskScore, 60); assert.equal(app.calls.length, 0); assert.equal(app.updates.length, 1);
});
test('alerts-only mode never redirects', async () => {
  const app = runtime({ privacyMode: true, autoBlock: false });
  await app.message({ type: 'RESCAN_TAB', tabId: 1 });
  assert.equal(app.updates.length, 0);
});
test('bypass is confined to one URL and one tab', async () => {
  const app = runtime({ privacyMode: true });
  await app.message({ type: 'RESCAN_TAB', tabId: 1 });
  const url = 'https://secure-paypal-verify.xyz/login';
  const sender = { url: 'chrome-extension://test/src/gateway/index.html', tab: { id: 1 } };
  assert.equal((await app.message({ type: 'ALLOW_NAVIGATION_FOR_TAB', url }, sender)).status, 'approved');
  assert.equal(app.session.approval_1.url, url);
  assert.ok(app.session.approval_1.expires - Date.now() <= 300000);
  assert.equal(app.session.approved_domains, undefined);
  assert.ok((await app.message({ type: 'ALLOW_NAVIGATION_FOR_TAB', url: 'https://secure-paypal-verify.xyz/steal' }, sender)).error);
  assert.equal(await app.message({ type: 'ALLOW_NAVIGATION_FOR_TAB', url }, { url, tab: { id: 1 } }), null);
});
test('old scan cannot redirect or overwrite a new tab navigation', async () => {
  let finish;
  const app = runtime({}, () => new Promise(resolve => { finish = resolve; }));
  const pending = app.message({ type: 'RESCAN_TAB', tabId: 1 });
  while (!finish) await tick();
  app.tabs[1].url = 'https://example.org';
  finish({ ok: true, json: async () => ({ risk_score: 99, decision: 'BLOCK' }) });
  assert.equal(await pending, null); assert.equal(app.updates.length, 0); assert.equal(app.session.tab_1, undefined);
});
test('backend acknowledgement does not erase the baseline risk', async () => {
  const app = runtime({ autoBlock: false }, async url => ({ ok: true, json: async () => url.endsWith('fast-scan') ? { risk_score: 85, decision: 'BLOCK', scan_id: 'scan-test' } : { status: 'acknowledged' } }));
  await app.message({ type: 'RESCAN_TAB', tabId: 1 });
  const result = await app.message({ type: 'PAGE_ANALYSIS_REQUEST', payload: { url: app.tabs[1].url, pageData: {} } }, { url: app.tabs[1].url, tab: { id: 1 }, frameId: 0 });
  assert.equal(result.riskScore, 85); assert.equal(result.shouldBlock, false);
});
test('spoofed telemetry is rejected and closed tabs are cleaned up', async () => {
  const app = runtime({ privacyMode: true });
  const result = await app.message({ type: 'PAGE_ANALYSIS_REQUEST', payload: { url: 'https://other.example' } }, { url: app.tabs[1].url, tab: { id: 1 }, frameId: 0 });
  assert.ok(result.error); assert.equal(app.calls.length, 0);
  app.session.tab_1 = {}; app.session.approval_1 = {};
  app.callbacks.removed(1); await tick();
  assert.equal(app.session.tab_1, undefined); assert.equal(app.session.approval_1, undefined);
});
test('localhost appearing in an attacker URL does not bypass scanning', async () => {
  const app = runtime({ privacyMode: true, autoBlock: false });
  app.tabs[1].url = 'https://attacker.example/path?next=localhost:5173';
  assert.equal((await app.message({ type: 'RESCAN_TAB', tabId: 1 })).source, 'local');
});

test('malformed backend assessments fall back to actual local checks', async () => {
  const app = runtime({ autoBlock: false }, async () => ({ ok: true, json: async () => ({ status: 'unknown' }) }));
  const result = await app.message({ type: 'RESCAN_TAB', tabId: 1 });
  assert.equal(result.source, 'local'); assert.equal(result.riskScore, 60);
});

test('server-side SSRF restrictions do not classify an intranet page as malicious', async () => {
  const app = runtime({ autoBlock: false }, async () => ({ ok: true, json: async () => ({ risk_score: 100, decision: 'BLOCK', attack_category: 'SSRF_EXPLOIT_ATTEMPT' }) }));
  app.tabs[1].url = 'https://192.168.1.1';
  const result = await app.message({ type: 'RESCAN_TAB', tabId: 1 });
  assert.equal(result.source, 'local'); assert.equal(result.riskScore, 35);
});

const domCode = await bundle('../src/content/dom-analyzer.ts');
test('DOM analysis resolves protocol-relative form actions and zero-size frames', () => {
  const password = { type: 'password', name: 'password' };
  const form = { querySelectorAll: () => [password], getAttribute: () => '//collector.example.net/submit' };
  const iframe = { width: '', height: '' };
  const context = vm.createContext({ URL,
    window: { location: { href: 'https://portal.example.com/login', hostname: 'portal.example.com', origin: 'https://portal.example.com' }, getComputedStyle: () => ({ width: '0px', height: '0px', display: 'block', visibility: 'visible', opacity: '1' }) },
    document: { baseURI: 'https://portal.example.com/login', title: 'Login', scripts: [], querySelector: () => null,
      querySelectorAll: selector => selector === 'form' ? [form] : selector === 'input[type="password"]' ? [password] : selector === 'iframe' ? [iframe] : [] },
  });
  vm.runInContext(domCode, context);
  const data = context.tested.extractPageSecurityMetadata();
  assert.deepEqual(Array.from(data.external_form_actions), ['https://collector.example.net/submit']);
  assert.equal(data.hidden_iframes, 1); assert.equal(data.is_same_origin_login, false); assert.equal(data.password_fields, 1);
});

test('HTTP password forms and insecure provider destinations raise warnings', () => {
  assert.ok(detector.evaluateUrlLocally('http://google.com/login', { password_fields: 1 }).score >= 41);
  assert.equal(detector.evaluateUrlLocally('https://example.org', { password_fields: 1, external_form_actions: ['http://google.com/submit'] }).score, 35);
});

test('navigation to browser pages clears stale status and badge state', async () => {
  const app = runtime({ privacyMode: true });
  app.session.tab_1 = { riskScore: 90 };
  app.callbacks.navigate({ tabId: 1, frameId: 0, url: 'about:blank' });
  await tick();
  assert.equal(app.session.tab_1, undefined);
});
