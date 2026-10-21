/**
 * SecureAI Shield — Content Script Entry Point & In-Page Security Toast
 */

import { extractPageSecurityMetadata } from './dom-analyzer';
import { setupFormInterceptor, setupDownloadMonitor } from './behavior-monitor';

// Render a polished in-page security toast for medium/caution events
function showSecurityToast(title: string, message: string, severity: 'medium' | 'high' | 'safe' = 'medium') {
  if (document.getElementById('secureai-shield-toast-root')) return;

  const container = document.createElement('div');
  container.id = 'secureai-shield-toast-root';
  container.style.cssText = `
    position: fixed;
    bottom: 24px;
    right: 24px;
    z-index: 2147483647;
    background: #0d1322;
    border: 1px solid ${severity === 'high' ? '#f97316' : '#f59e0b'};
    box-shadow: 0 10px 30px rgba(0,0,0,0.6);
    border-radius: 12px;
    padding: 14px 18px;
    max-width: 360px;
    color: #f8fafc;
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    display: flex;
    align-items: flex-start;
    gap: 12px;
    animation: secureaiSlideIn 0.3s ease-out;
  `;

  const icon = severity === 'high' ? '🟠' : '🟡';

  container.innerHTML = `
    <div style="font-size: 1.3rem; line-height: 1;">${icon}</div>
    <div style="flex: 1;">
      <div data-shield-title style="font-size: 0.85rem; font-weight: 800; color: #ffffff; margin-bottom: 2px;"></div>
      <div data-shield-message style="font-size: 0.75rem; color: #94a3b8; line-height: 1.4;"></div>
    </div>
    <button id="secureai-toast-close" style="background: transparent; border: none; color: #64748b; font-size: 1rem; cursor: pointer; padding: 0 4px;">✕</button>
  `;
  container.querySelector('[data-shield-title]')!.textContent = title;
  container.querySelector('[data-shield-message]')!.textContent = message;

  document.body.appendChild(container);

  const closeBtn = document.getElementById('secureai-toast-close');
  closeBtn?.addEventListener('click', () => {
    container.remove();
  });

  // Auto remove after 6 seconds
  setTimeout(() => {
    if (document.body.contains(container)) {
      container.remove();
    }
  }, 6000);
}

// Run analysis on page load
function analyzePage() {
  if (window.location.protocol.startsWith('chrome')) return;
  const analyzedUrl = window.location.href;

  const metadata = extractPageSecurityMetadata();

  chrome.runtime.sendMessage({
    type: 'PAGE_ANALYSIS_REQUEST',
    payload: {
      url: analyzedUrl,
      pageData: metadata,
      timestamp: new Date().toISOString(),
    },
  }, (response) => {
    if (chrome.runtime.lastError) return;
    if (window.location.href !== analyzedUrl) return;

    if (response?.shouldBlock) {
      // Redirect to full-page specialized warning interstitial
      const warningUrl = chrome.runtime.getURL(`src/warning/index.html?url=${encodeURIComponent(window.location.href)}&score=${response.riskScore}&reason=${encodeURIComponent(response.reason || 'High Risk Threat Detected')}`);
      window.location.href = warningUrl;
    } else if (response?.riskScore >= 41 || response?.action === 'WARN' || ['WARN', 'SUSPICIOUS', 'DEEP_SCAN'].includes(response?.decision)) {
      // Non-blocking caution toast
      showSecurityToast('Caution Advised', response.reason || 'Elevated risk factors detected on this destination.', 'medium');
    }
  });
}

// Monitor suspicious form submissions
setupFormInterceptor((details) => {
  // Only notify user if credentials are being submitted to an unverified cross-origin target
  if (details.hasPassword && details.isExternal) {
    showSecurityToast('Cross-Origin Form Alert', 'Password submitted to a third-party domain.', 'high');
  }
});

// Monitor suspicious downloads
setupDownloadMonitor((downloadUrl) => {
  showSecurityToast('Review this download', 'Executable or script file detected. Only open files from a source you trust.', 'high');
});

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', analyzePage);
} else {
  analyzePage();
}
chrome.runtime.onMessage.addListener((message) => {
  if (message.type === 'ANALYZE_PAGE') analyzePage();
});
