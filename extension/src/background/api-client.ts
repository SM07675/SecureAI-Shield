import { DEFAULT_API_URL, serviceUrl } from '../shared/security';

async function request(path: string, body: Record<string, unknown>, timeoutMs: number) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const settings = await chrome.storage.local.get(['apiUrl', 'authToken', 'privacyMode']);
    if (settings.privacyMode) return null;
    const apiUrl = serviceUrl(settings.apiUrl || DEFAULT_API_URL);
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (settings.authToken) headers.Authorization = `Bearer ${settings.authToken}`;
    // Anonymous sessions cannot attach telemetry to an existing owned scan.
    if (!settings.authToken) delete body.scan_id;
    const response = await fetch(`${apiUrl}${path}`, { method: 'POST', headers, body: JSON.stringify(body), signal: controller.signal });
    return response.ok ? await response.json() : null;
  } catch { return null; }
  finally { clearTimeout(timeout); }
}
export async function startNavigationScan(url: string, tabId?: number, navigationId?: string, source = 'typed') {
  return request('/api/gateway/navigation/start', { url, tab_id: tabId, navigation_id: navigationId, navigation_source: source }, 3500);
}
export async function executeFastScan(url: string, tabId?: number, navigationId?: string, scanId?: string, source = 'typed') {
  return request('/api/gateway/navigation/fast-scan', { url, tab_id: tabId, navigation_id: navigationId, scan_id: scanId, navigation_source: source }, 4000);
}
export async function submitPageData(url: string, pageData: unknown, tabId?: number, navigationId?: string, scanId?: string) {
  return request('/api/gateway/navigation/page-data', { url, tab_id: tabId, navigation_id: navigationId, scan_id: scanId, page_data: pageData }, 5000);
}
export async function checkUrlWithBackend(url: string, pageData?: unknown) {
  return request('/api/phishing/analyze/quick', { url, page_data: pageData }, 4000);
}
