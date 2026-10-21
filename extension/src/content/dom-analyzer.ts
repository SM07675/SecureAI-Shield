/**
 * SecureAI Shield — Content Script: DOM Analyzer
 * Privacy-preserving extraction of security-relevant structural features.
 * Does NOT collect user input, credentials, or complete DOM content.
 */

export interface PageSecurityMetadata {
  url: string;
  hostname: string;
  form_count: number;
  password_fields: number;
  input_count: number;
  iframe_count: number;
  hidden_iframes: number;
  external_domain_count: number;
  external_form_actions: string[];
  has_suspicious_keywords: boolean;
  script_count: number;
  has_meta_refresh: boolean;
  is_same_origin_login: boolean;
  is_federated_auth: boolean;
}

function getRegisteredDomain(hostname: string): string {
  const parts = hostname.toLowerCase().split('.');
  if (parts.length <= 2) return hostname;
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  const twoLevelTlds = ['co.uk', 'com.au', 'co.nz', 'co.jp', 'co.in', 'com.br'];
  if (twoLevelTlds.includes(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

export function extractPageSecurityMetadata(): PageSecurityMetadata {
  const currentUrl = window.location.href;
  const currentHostname = window.location.hostname;

  // Form & Password Analysis
  const forms = Array.from(document.querySelectorAll('form'));
  let passwordFields = 0;
  let totalInputs = 0;
  const externalFormActions: string[] = [];

  forms.forEach((form) => {
    const inputs = form.querySelectorAll('input');
    totalInputs += inputs.length;

    inputs.forEach((input) => {
      if (input.type === 'password' || input.name.toLowerCase().includes('pass')) {
        passwordFields++;
      }
    });

    const action = form.getAttribute('action') || currentUrl;
    {
      try {
        const actionUrl = new URL(action, document.baseURI);
        if (actionUrl.origin !== window.location.origin) {
          externalFormActions.push(actionUrl.href);
        }
      } catch {}
    }
  });

  // Also check password fields outside forms
  const allPasswords = document.querySelectorAll('input[type="password"]');
  passwordFields = Math.max(passwordFields, allPasswords.length);

  // Iframe Analysis
  const iframes = Array.from(document.querySelectorAll('iframe'));
  let hiddenIframes = 0;

  iframes.forEach((iframe) => {
    const style = window.getComputedStyle(iframe);
    const width = Number.isFinite(parseFloat(style.width)) ? parseFloat(style.width) : parseFloat(iframe.width) || 100;
    const height = Number.isFinite(parseFloat(style.height)) ? parseFloat(style.height) : parseFloat(iframe.height) || 100;

    if (
      style.display === 'none' ||
      style.visibility === 'hidden' ||
      style.opacity === '0' ||
      width <= 1 ||
      height <= 1
    ) {
      hiddenIframes++;
    }
  });

  // External Domains referenced in scripts/links
  const externalDomains = new Set<string>();
  const resourceUrls: string[] = [];

  document.querySelectorAll('script[src], link[href], img[src]').forEach((el) => {
    const src = el.getAttribute('src') || el.getAttribute('href');
    if (src && (src.startsWith('http://') || src.startsWith('https://'))) {
      try {
        const host = new URL(src).hostname;
        if (host && host !== currentHostname) {
          externalDomains.add(host);
        }
      } catch {}
    }
  });

  // Meta Refresh detection
  const metaRefresh = document.querySelector('meta[http-equiv="refresh"]');

  // Page keyword heuristic check (urgent phishing phrases, not generic login)
  const textContent = document.title.toLowerCase();
  const phishingKeywords = [
    'account suspended',
    'account locked',
    'action required immediately',
    'verify identity to avoid suspension',
    'urgent security notification',
    'unauthorized login detected',
  ];
  const hasSuspiciousKeywords = phishingKeywords.some((kw) => textContent.includes(kw));

  // Authentication Context Evaluation
  const KNOWN_AUTH_PROVIDERS = [
    'google.com', 'microsoft.com', 'microsoftonline.com', 'live.com',
    'apple.com', 'github.com', 'okta.com', 'auth0.com', 'onelogin.com',
    'pingidentity.com', 'cloudflare.com', 'salesforce.com', 'slack.com',
    'zoom.us', 'dropbox.com', 'atlassian.com', 'paypal.com'
  ];

  const isFederatedAuth = externalFormActions.some((action) => {
    const host = new URL(action).hostname.toLowerCase();
    return KNOWN_AUTH_PROVIDERS.some(domain => host === domain || host.endsWith('.' + domain));
  });

  const isSameOriginLogin = passwordFields > 0 && externalFormActions.length === 0;

  return {
    url: currentUrl,
    hostname: currentHostname,
    form_count: forms.length,
    password_fields: passwordFields,
    input_count: totalInputs,
    iframe_count: iframes.length,
    hidden_iframes: hiddenIframes,
    external_domain_count: externalDomains.size,
    external_form_actions: externalFormActions,
    has_suspicious_keywords: hasSuspiciousKeywords,
    script_count: document.scripts.length,
    has_meta_refresh: !!metaRefresh,
    is_same_origin_login: isSameOriginLogin,
    is_federated_auth: isFederatedAuth,
  };
}
