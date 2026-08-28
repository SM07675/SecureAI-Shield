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

    const action = form.getAttribute('action') || '';
    if (action.startsWith('http://') || action.startsWith('https://')) {
      try {
        const actionHost = new URL(action).hostname;
        if (actionHost !== currentHostname && !actionHost.endsWith(`.${currentHostname}`)) {
          externalFormActions.push(actionHost);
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
    const width = parseFloat(style.width) || iframe.width ? parseFloat(String(iframe.width)) : 100;
    const height = parseFloat(style.height) || iframe.height ? parseFloat(String(iframe.height)) : 100;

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

  // Page keyword heuristic check
  const textContent = document.title.toLowerCase();
  const phishingKeywords = ['login', 'verify', 'update account', 'suspend', 'banking', 'security alert'];
  const hasSuspiciousKeywords = phishingKeywords.some((kw) => textContent.includes(kw));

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
  };
}
