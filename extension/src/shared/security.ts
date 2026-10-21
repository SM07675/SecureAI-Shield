export const DEFAULT_API_URL = 'http://localhost:8000';
export const DEFAULT_DASHBOARD_URL = 'http://localhost:5173';
export function webUrl(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  try {
    const url = new URL(value);
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) return null;
    url.hash = '';
    return url.href;
  } catch { return null; }
}
export function serviceUrl(value: string): string {
  const valid = webUrl(value.trim());
  if (!valid) throw new Error('Enter a valid HTTP or HTTPS URL without credentials.');
  const url = new URL(valid);
  if (url.protocol !== 'https:' && !['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)) throw new Error('Use HTTPS for remote services to protect browsing data.');
  if (url.search) throw new Error('Service URLs cannot contain query parameters.');
  return valid.replace(/\/$/, '');
}
export function isBlocked(result: any): boolean {
  return result?.action === 'BLOCK' || ['BLOCK', 'MALICIOUS'].includes(result?.decision) || result?.is_blocked === true || Number(result?.risk_score ?? result?.riskScore) >= 76;
}
export function needsReview(result: any): boolean {
  return isBlocked(result) || result?.need_deep_scan === true || ['WARN', 'DEEP_SCAN'].includes(result?.action) || ['WARN', 'SUSPICIOUS', 'DEEP_SCAN'].includes(result?.decision) || Number(result?.risk_score ?? result?.riskScore) >= 41;
}
export async function openDashboard(path = '') {
  const settings = await chrome.storage.local.get(['dashboardUrl']);
  await chrome.tabs.create({ url: `${serviceUrl(settings.dashboardUrl || DEFAULT_DASHBOARD_URL)}${path}` });
}
