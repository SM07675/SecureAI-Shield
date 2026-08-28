/**
 * SecureAI Shield — Background Service Worker & Pre-Navigation Gateway Interceptor
 * Intercepts all external navigations before the destination website loads.
 */

import { evaluateUrlLocally } from './local-detector';
import { checkUrlWithBackend } from './api-client';

// Cache for approved navigation targets to prevent redirect loops
const approvedUrls = new Set<string>();

// Update badge based on risk score
function updateBadge(tabId: number, score: number, severity: string) {
  let badgeText = 'OK';
  let badgeColor = '#22c55e'; // Safe green

  if (score >= 76) {
    badgeText = 'CRIT';
    badgeColor = '#ef4444'; // Red
  } else if (score >= 51) {
    badgeText = 'HIGH';
    badgeColor = '#f97316'; // Orange
  } else if (score >= 21) {
    badgeText = 'MED';
    badgeColor = '#f59e0b'; // Yellow
  } else {
    badgeText = 'OK';
    badgeColor = '#22c55e'; // Green
  }

  chrome.action.setBadgeText({ tabId, text: badgeText });
  chrome.action.setBadgeBackgroundColor({ tabId, color: badgeColor });
}

// -------------------------------------------------------------
// PRE-NAVIGATION INTERCEPTION GATEWAY
// -------------------------------------------------------------
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  // Only intercept main frame navigations (top-level tabs)
  if (details.frameId !== 0) return;

  const url = details.url;
  if (!url) return;

  // Ignore internal extension, browser system pages, or search engines if needed
  if (
    url.startsWith('chrome-extension://') ||
    url.startsWith('chrome://') ||
    url.startsWith('edge://') ||
    url.startsWith('devtools://') ||
    url.startsWith('about:') ||
    url.startsWith('view-source:')
  ) {
    return;
  }

  // Allow local dashboard without intercepting
  if (url.includes('localhost:5173') || url.includes('127.0.0.1:5173')) {
    return;
  }

  // Allow backend docs/health without intercepting
  if ((url.includes('localhost:8000') || url.includes('127.0.0.1:8000')) && !url.includes('demo-target')) {
    return;
  }

  // Check if this navigation was approved by the user at the Gateway screen
  if (approvedUrls.has(url) || approvedUrls.has(url.replace(/\/$/, ''))) {
    approvedUrls.delete(url);
    approvedUrls.delete(url.replace(/\/$/, ''));
    return;
  }

  // Check protection mode settings
  const settings = await chrome.storage.local.get(['gatewayEnabled', 'whitelistedDomains']);
  const isGatewayEnabled = settings.gatewayEnabled ?? true;
  const whitelisted: string[] = settings.whitelistedDomains || [];

  if (!isGatewayEnabled) return;

  try {
    const parsed = new URL(url);
    if (whitelisted.includes(parsed.hostname)) {
      return;
    }
  } catch {
    // Malformed URL will be intercepted by gateway
  }

  // Intercept navigation and redirect to SecureAI Shield Gateway checkpoint
  const gatewayUrl = chrome.runtime.getURL(`src/gateway/index.html?target=${encodeURIComponent(url)}`);

  chrome.tabs.update(details.tabId, { url: gatewayUrl });
});

// -------------------------------------------------------------
// MESSAGE HANDLERS
// -------------------------------------------------------------
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  // 1. User clicked "Proceed / Bypass" on Gateway screen
  if (message.type === 'ALLOW_NAVIGATION_FOR_TAB') {
    const targetUrl = message.url;
    if (targetUrl) {
      approvedUrls.add(targetUrl);
      approvedUrls.add(targetUrl.replace(/\/$/, ''));
    }
    sendResponse({ status: 'approved' });
    return true;
  }

  // 2. Content script post-load telemetry
  if (message.type === 'PAGE_ANALYSIS_REQUEST') {
    const { url, pageData } = message.payload;
    const tabId = sender.tab?.id;

    (async () => {
      const backendResult = await checkUrlWithBackend(url, pageData);

      let finalScore = 0;
      let finalSeverity = 'safe';
      let reason = '';

      if (backendResult) {
        finalScore = backendResult.risk_score;
        finalSeverity = backendResult.severity;
        reason = backendResult.recommendations?.[0] || 'AI Detection Model Match';
      } else {
        const localResult = evaluateUrlLocally(url, pageData);
        finalScore = localResult.score;
        finalSeverity = finalScore >= 76 ? 'critical' : finalScore >= 51 ? 'high' : finalScore >= 21 ? 'medium' : 'safe';
        reason = localResult.signals.join(', ') || 'Local heuristic evaluation';
      }

      if (tabId) {
        updateBadge(tabId, finalScore, finalSeverity);
        chrome.storage.session.set({
          [`tab_${tabId}`]: {
            url,
            riskScore: finalScore,
            severity: finalSeverity,
            reason,
            timestamp: Date.now(),
          },
        });
      }

      sendResponse({
        riskScore: finalScore,
        severity: finalSeverity,
        shouldBlock: finalScore >= 76,
        reason,
      });
    })();

    return true;
  }

  // 3. Tab security status query for Popup UI
  if (message.type === 'GET_TAB_SECURITY_STATUS') {
    const tabId = message.tabId;
    chrome.storage.session.get([`tab_${tabId}`], (res) => {
      sendResponse(res[`tab_${tabId}`] || null);
    });
    return true;
  }
});
