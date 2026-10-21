/**
 * SecureAI Shield — Content Script: Behavior Monitor & Form Interceptor
 */

function getRegisteredDomain(hostname: string): string {
  const parts = hostname.toLowerCase().split('.');
  if (parts.length <= 2) return hostname;
  // Handle common 2-level TLDs
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  const twoLevelTlds = ['co.uk', 'com.au', 'co.nz', 'co.jp', 'co.in', 'com.br'];
  if (twoLevelTlds.includes(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

export function setupFormInterceptor(onSuspiciousSubmit: (details: { action: string; hasPassword: boolean; isExternal: boolean }) => void) {
  document.addEventListener('submit', (e) => {
    const target = e.target;
    if (!(target instanceof HTMLFormElement)) return;

    const submitter = (e as SubmitEvent).submitter;
    const action = (submitter instanceof HTMLButtonElement || submitter instanceof HTMLInputElement) && submitter.hasAttribute('formaction') ? submitter.formAction : target.action || window.location.href;
    const hasPassword = !!target.querySelector('input[type="password"]');

    try {
      const actionUrl = new URL(action);
      const currentHost = window.location.hostname;

      const VERIFIED_AUTH_PROVIDERS = [
        'google.com', 'microsoft.com', 'microsoftonline.com', 'live.com',
        'apple.com', 'github.com', 'okta.com', 'auth0.com', 'onelogin.com',
        'pingidentity.com', 'cloudflare.com', 'salesforce.com', 'slack.com',
        'zoom.us', 'dropbox.com', 'atlassian.com', 'paypal.com'
      ];
      const isVerifiedIdP = actionUrl.protocol === 'https:' && VERIFIED_AUTH_PROVIDERS.some(domain => actionUrl.hostname === domain || actionUrl.hostname.endsWith('.' + domain));

      const isExternal = actionUrl.origin !== window.location.origin;
      if (isExternal && !isVerifiedIdP) {
        onSuspiciousSubmit({ action, hasPassword, isExternal: true });
      }
    } catch {}
  }, true);
}

export function setupDownloadMonitor(onDownloadAttempt: (url: string) => void) {
  document.addEventListener('click', (e) => {
    const target = e.target instanceof Element ? e.target.closest('a') : null;
    if (!target) return;

    const href = target.href || '';
    const suspiciousExts = ['.exe', '.scr', '.bat', '.cmd', '.vbs', '.js', '.ps1'];
    let pathname = '';
    try { pathname = decodeURIComponent(new URL(href).pathname).toLowerCase(); } catch { return; }
    const isSuspicious = suspiciousExts.some((ext) => pathname.endsWith(ext));

    if (isSuspicious) {
      onDownloadAttempt(href);
    }
  }, true);
}
