/**
 * SecureAI Shield — Content Script: Behavior Monitor & Form Interceptor
 */

export function setupFormInterceptor(onSuspiciousSubmit: (details: { action: string; hasPassword: boolean }) => void) {
  document.addEventListener('submit', (e) => {
    const target = e.target as HTMLFormElement;
    if (!target) return;

    const action = target.action || window.location.href;
    const hasPassword = !!target.querySelector('input[type="password"]');

    try {
      const actionUrl = new URL(action);
      const currentHost = window.location.hostname;

      if (actionUrl.hostname !== currentHost && !actionUrl.hostname.endsWith(`.${currentHost}`)) {
        onSuspiciousSubmit({ action, hasPassword });
      }
    } catch {}
  }, true);
}

export function setupDownloadMonitor(onDownloadAttempt: (url: string) => void) {
  document.addEventListener('click', (e) => {
    const target = (e.target as HTMLElement).closest('a');
    if (!target) return;

    const href = target.href || '';
    const suspiciousExts = ['.exe', '.scr', '.bat', '.cmd', '.vbs', '.js', '.ps1'];
    const isSuspicious = suspiciousExts.some((ext) => href.toLowerCase().endsWith(ext));

    if (isSuspicious) {
      onDownloadAttempt(href);
    }
  }, true);
}
