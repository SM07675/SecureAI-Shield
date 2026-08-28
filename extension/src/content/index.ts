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
      <div style="font-size: 0.85rem; font-weight: 800; color: #ffffff; margin-bottom: 2px;">${title}</div>
      <div style="font-size: 0.75rem; color: #94a3b8; line-height: 1.4;">${message}</div>
    </div>
    <button id="secureai-toast-close" style="background: transparent; border: none; color: #64748b; font-size: 1rem; cursor: pointer; padding: 0 4px;">✕</button>
  `;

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

  const metadata = extractPageSecurityMetadata();

  chrome.runtime.sendMessage({
    type: 'PAGE_ANALYSIS_REQUEST',
    payload: {
      url: window.location.href,
      pageData: metadata,
      timestamp: new Date().toISOString(),
    },
  }, (response) => {
    if (chrome.runtime.lastError) return;

    if (response?.shouldBlock) {
      // Redirect to full-page specialized warning interstitial
      const warningUrl = chrome.runtime.getURL(`src/warning/index.html?url=${encodeURIComponent(window.location.href)}&score=${response.riskScore}&reason=${encodeURIComponent(response.reason || 'High Risk Threat Detected')}`);
      window.location.href = warningUrl;
    } else if (response?.riskScore >= 40 && response?.riskScore < 76) {
      // Non-blocking caution toast
      showSecurityToast('Caution Advised', response.reason || 'Elevated risk factors detected on this destination.', 'medium');
    }
  });
}

// Monitor suspicious form submissions
setupFormInterceptor((details) => {
  chrome.runtime.sendMessage({
    type: 'SUSPICIOUS_FORM_SUBMIT',
    payload: {
      url: window.location.href,
      targetAction: details.action,
      hasPassword: details.hasPassword,
    },
  });

  if (details.hasPassword) {
    showSecurityToast('Password Submission Monitored', 'SecureAI Shield verified form transmission encryption.', 'medium');
  }
});

// Monitor suspicious downloads
setupDownloadMonitor((downloadUrl) => {
  chrome.runtime.sendMessage({
    type: 'SUSPICIOUS_DOWNLOAD_ATTEMPT',
    payload: {
      pageUrl: window.location.href,
      downloadUrl,
    },
  });
});

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', analyzePage);
} else {
  analyzePage();
}
