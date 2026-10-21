import { evaluateUrlLocally } from './local-detector';
import { executeFastScan, submitPageData } from './api-client';
import { isBlocked, needsReview, webUrl, serviceUrl, DEFAULT_API_URL } from '../shared/security';

const generations = new Map<number, string>();
const recent = new Map<number, { url: string; time: number }>();
const key = (tabId: number) => `tab_${tabId}`;
async function approved(tabId: number, url: string): Promise<boolean> {
  const name = `approval_${tabId}`;
  const data = await chrome.storage.session.get(name);
  return data[name]?.url === url && data[name]?.expires > Date.now();
}
function localReport(url: string, pageData?: any) {
  const local = evaluateUrlLocally(url, pageData);
  return {
    risk_score: local.score, severity: local.score >= 76 ? 'critical' : local.score >= 41 ? 'medium' : 'low',
    decision: local.score >= 76 ? 'BLOCK' : local.score >= 41 ? 'WARN' : 'ALLOW',
    recommendation: local.signals.join('. ') || 'No URL warning signs found. Local checks cannot establish that a site is safe.', source: 'local',
  };
}
async function saveStatus(tabId: number, url: string, report: any, navigationId?: string) {
  const riskScore = Math.max(0, Math.min(100, Number(report.risk_score) || 0));
  const status = {
    url, scan_id: report.scan_id, navigation_id: navigationId, riskScore,
    severity: report.severity, decision: report.decision, action: report.action || report.decision,
    reason: report.recommendation || report.recommendations?.[0] || (needsReview(report) ? 'The URL assessment requires further review.' : 'The URL assessment found no major warning signs. See the report for available checks.'), source: report.source || 'backend',
    timestamp: Date.now(), attack_category: report.attack_category,
  };
  await chrome.storage.session.set({ [key(tabId)]: status });
  await Promise.all([
    chrome.action.setBadgeText({ tabId, text: isBlocked(report) ? '!' : needsReview(report) ? '?' : report.source === 'local' ? 'LOC' : 'OK' }),
    chrome.action.setBadgeBackgroundColor({ tabId, color: isBlocked(report) ? '#f87171' : needsReview(report) ? '#fbbf24' : report.source === 'local' ? '#64748b' : '#36d6b0' }),
  ]);
  return status;
}
async function scanNavigation(tabId: number, rawUrl: string, source: string, force = false) {
  const url = webUrl(rawUrl);
  if (!url || tabId < 0) return null;
  const settings = await chrome.storage.local.get(['privacyMode', 'autoBlock', 'apiUrl', 'dashboardUrl']);
  const parsed = new URL(url);
  const ownOrigins = [settings.apiUrl || DEFAULT_API_URL, settings.dashboardUrl || 'http://localhost:5173']
    .map(value => { try { return new URL(value).origin; } catch { return ''; } });
  if (ownOrigins.includes(parsed.origin) && !parsed.pathname.includes('demo-target')) return null;
  if (!force && recent.get(tabId)?.url === url && Date.now() - recent.get(tabId)!.time < 2000) return null;
  recent.set(tabId, { url, time: Date.now() });
  const navigationId = crypto.randomUUID();
  generations.set(tabId, navigationId);
  await chrome.storage.session.remove(key(tabId));
  await chrome.action.setBadgeText({ tabId, text: '…' });
  const remote = !settings.privacyMode && await executeFastScan(url, tabId, navigationId, undefined, source);
  const report = remote && Number.isFinite(remote.risk_score) && remote.attack_category !== 'SSRF_EXPLOIT_ATTEMPT' ? remote : localReport(url);
  if (generations.get(tabId) !== navigationId) return null;
  const tab = await chrome.tabs.get(tabId);
  if (![tab.url, tab.pendingUrl].some(value => webUrl(value) === url)) return null;
  const status = await saveStatus(tabId, url, report, navigationId);
  if (needsReview(report) && settings.autoBlock !== false && !await approved(tabId, url)) {
    await chrome.storage.session.set({ [`pending_${tabId}`]: { targetUrl: url, navigationId, scanId: report.scan_id, preliminaryScore: report.risk_score, preliminaryDecision: report.decision } });
    await chrome.tabs.update(tabId, { url: chrome.runtime.getURL(`src/gateway/index.html?target=${encodeURIComponent(url)}`) });
  } else if (source === 'spa_route') {
    void chrome.tabs.sendMessage(tabId, { type: 'ANALYZE_PAGE' }).catch(() => {});
  }
  return status;
}
chrome.webNavigation.onBeforeNavigate.addListener(details => {
  if (details.frameId !== 0) return;
  if (!webUrl(details.url)) {
    generations.delete(details.tabId);
    recent.delete(details.tabId);
    if (!details.url.startsWith(chrome.runtime.getURL('src/gateway/')) && !details.url.startsWith(chrome.runtime.getURL('src/warning/'))) {
      void chrome.storage.session.remove([key(details.tabId), `pending_${details.tabId}`]);
      void chrome.action.setBadgeText({ tabId: details.tabId, text: '' });
    }
    return;
  }
  void scanNavigation(details.tabId, details.url, 'navigation').catch(console.error);
});
chrome.webNavigation.onHistoryStateUpdated.addListener(details => {
  if (details.frameId === 0) void scanNavigation(details.tabId, details.url, 'spa_route').catch(console.error);
});
chrome.tabs.onRemoved.addListener(tabId => {
  generations.delete(tabId); recent.delete(tabId);
  void chrome.storage.session.remove([key(tabId), `pending_${tabId}`, `approval_${tabId}`]);
});
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const extensionPage = !!sender.url?.startsWith(chrome.runtime.getURL(''));
  (async () => {
    if (message.type === 'ALLOW_NAVIGATION_FOR_TAB' && extensionPage && sender.tab?.id !== undefined) {
      const tabId = sender.tab.id;
      const url = webUrl(message.url);
      const stored = await chrome.storage.session.get([key(tabId), `pending_${tabId}`]);
      if (!url || (stored[key(tabId)]?.url !== url && stored[`pending_${tabId}`]?.targetUrl !== url)) throw new Error('No matching navigation to approve.');
      await chrome.storage.session.set({ [`approval_${tabId}`]: { url, expires: Date.now() + 300000 } });
      return { status: 'approved' };
    }
    if (message.type === 'GET_TAB_SECURITY_STATUS' && extensionPage) {
      const data = await chrome.storage.session.get(key(message.tabId));
      return data[key(message.tabId)] || null;
    }
    if (message.type === 'REVIEW_RESULT' && extensionPage && sender.tab?.id !== undefined) {
      const tabId = sender.tab.id;
      const url = webUrl(message.url);
      const stored = await chrome.storage.session.get([key(tabId), `pending_${tabId}`]);
      if (!url || (stored[key(tabId)]?.url !== url && stored[`pending_${tabId}`]?.targetUrl !== url) || !Number.isFinite(message.report?.risk_score)) throw new Error('Review does not match the pending destination.');
      return await saveStatus(tabId, url, message.report, stored[`pending_${tabId}`]?.navigationId);
    }
    if (message.type === 'RESCAN_TAB' && extensionPage) {
      const tab = await chrome.tabs.get(message.tabId);
      return await scanNavigation(message.tabId, tab.url || '', 'manual', true);
    }
    if (message.type === 'PAGE_ANALYSIS_REQUEST' && sender.tab?.id !== undefined && sender.frameId === 0) {
      const tabId = sender.tab.id;
      const url = webUrl(sender.url);
      if (!url || webUrl(message.payload?.url) !== url) throw new Error('Page URL mismatch.');
      const settings = await chrome.storage.local.get(['privacyMode', 'autoBlock']);
      const stored = (await chrome.storage.session.get(key(tabId)))[key(tabId)];
      const generation = generations.get(tabId);
      const pageData = message.payload?.pageData || {};
      const response = !settings.privacyMode ? await submitPageData(url, pageData, tabId, stored?.navigation_id, stored?.scan_id) : null;
      let report: any = response?.risk_score !== undefined ? response : stored?.source === 'backend' ? {
        risk_score: stored.riskScore, severity: stored.severity, decision: stored.decision, action: stored.action,
        scan_id: stored.scan_id, recommendation: stored.reason,
      } : localReport(url, pageData);
      const local = localReport(url, pageData);
      if (local.risk_score > report.risk_score) {
        report = { ...local, scan_id: report.scan_id, recommendation: local.recommendation, source: settings.privacyMode ? 'local' : 'combined' };
      }
      const tab = await chrome.tabs.get(tabId);
      if (webUrl(tab.url) !== url || generations.get(tabId) !== generation) return null;
      const status = await saveStatus(tabId, url, report, stored?.navigation_id);
      return { ...status, shouldBlock: isBlocked(report) && settings.autoBlock !== false && !await approved(tabId, url) };
    }
    return null;
  })().then(sendResponse).catch(error => sendResponse({ error: error.message }));
  return true;
});
let socket: WebSocket | null = null;
let reconnect: ReturnType<typeof setTimeout> | undefined;
async function connectFeed() {
  clearTimeout(reconnect);
  const previous = socket; socket = null;
  if (previous) { previous.onclose = null; previous.close(); }
  const settings = await chrome.storage.local.get(['apiUrl', 'authToken', 'privacyMode']);
  if (settings.privacyMode || !settings.authToken) return;
  try {
    const url = new URL(serviceUrl(settings.apiUrl || DEFAULT_API_URL) + '/ws/soc');
    url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
    url.searchParams.set('token', settings.authToken);
    const current = new WebSocket(url.href); socket = current;
    current.onmessage = event => {
      try {
        const message = JSON.parse(event.data);
        const alert = message.payload || message.data || message;
        if (['ALERT_CREATED', 'new_alert'].includes(message.type || message.event) && ['critical', 'high'].includes(alert.severity)) {
          void chrome.notifications.create({ type: 'basic', iconUrl: 'icons/icon128.png', title: alert.title || 'Security warning', message: alert.summary || 'Open your dashboard for details.' });
        }
      } catch { /* Ignore malformed feed messages. */ }
    };
    current.onclose = () => { if (socket === current) reconnect = setTimeout(() => void connectFeed(), 8000); };
    current.onerror = () => current.close();
  } catch { /* Local protection continues if the feed is unavailable. */ }
}
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'local' && ['apiUrl', 'authToken', 'privacyMode'].some(name => name in changes)) void connectFeed().catch(console.error);
});
void connectFeed().catch(console.error);
