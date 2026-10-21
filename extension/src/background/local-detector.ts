/**
 * SecureAI Shield — Local Offline Detector
 * Lightweight rule-based detection for offline / degraded mode.
 */

const BRAND_PATTERNS: Array<{ brand: string; pattern: RegExp; legitimateHosts: string[] }> = [
  {
    brand: 'paypal',
    pattern: /paypal.*(?:verify|secure|update|login|account)/i,
    legitimateHosts: ['paypal.com', 'www.paypal.com'],
  },
  {
    brand: 'microsoft',
    pattern: /microsoft.*(?:security|verify|login|account|update)/i,
    legitimateHosts: ['microsoft.com', 'microsoftonline.com', 'live.com', 'office.com', 'azure.com'],
  },
  {
    brand: 'apple',
    pattern: /appleid.*(?:account|update|verify|login)/i,
    legitimateHosts: ['apple.com', 'appleid.apple.com'],
  },
  {
    brand: 'google',
    pattern: /google.*(?:verify|security|signin|account)/i,
    legitimateHosts: ['google.com', 'accounts.google.com'],
  },
  {
    brand: 'generic_ip_login',
    pattern: /\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}.*login/i,
    legitimateHosts: [],
  },
];

const SUSPICIOUS_TLDS = ['.xyz', '.top', '.club', '.buzz', '.icu', '.site', '.cam', '.cf', '.gq', '.ml', '.tk'];

const VERIFIED_AUTH_DOMAINS = [
  'google.com',
  'accounts.google.com',
  'microsoft.com',
  'microsoftonline.com',
  'live.com',
  'office.com',
  'azure.com',
  'b2clogin.com',
  'apple.com',
  'appleid.apple.com',
  'github.com',
  'gitlab.com',
  'atlassian.com',
  'bitbucket.org',
  'amazon.com',
  'okta.com',
  'oktapreview.com',
  'auth0.com',
  'onelogin.com',
  'pingidentity.com',
  'duosecurity.com',
  'paypal.com',
  'cloudflare.com',
  'salesforce.com',
  'force.com',
  'slack.com',
  'zoom.us',
  'zoom.com',
  'dropbox.com',
  'box.com',
];

export interface LocalDetectionResult {
  isSuspicious: boolean;
  score: number;
  signals: string[];
}

function isHostVerified(hostname: string): boolean {
  const host = hostname.toLowerCase();
  return VERIFIED_AUTH_DOMAINS.some((d) => host === d || host.endsWith('.' + d));
}

export function evaluateUrlLocally(url: string, pageData?: any): LocalDetectionResult {
  const signals: string[] = [];
  let score = 0;

  try {
    const parsed = new URL(url);
    const host = parsed.hostname.toLowerCase();

    // A familiar hostname does not excuse insecure transport or dangerous forms.
    if (parsed.protocol === 'http:') {
      signals.push('Connection is not encrypted (HTTP)');
      score += 15;
    }
    if (parsed.username || parsed.password) {
      signals.push('URL contains embedded credentials');
      score += 25;
    }

    // 2. IP URL check
    if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host) || host.startsWith('[')) {
      signals.push('IP-based hostname');
      score += 35;
    }

    // 3. Suspicious TLD check
    if (SUSPICIOUS_TLDS.some((tld) => host.endsWith(tld))) {
      signals.push('Suspicious TLD');
      score += 20;
    }

    // 4. Genuine Brand Impersonation check (only flags if foreign domain matches brand pattern)
    for (const item of BRAND_PATTERNS) {
      if (item.pattern.test(host + parsed.pathname)) {
        const isLegit = item.legitimateHosts.some((lh) => host === lh || host.endsWith('.' + lh));
        if (!isLegit) {
          signals.push(`Deceptive brand impersonation pattern: ${item.brand}`);
          score += 40;
          break;
        }
      }
    }

    // 5. Punycode check
    if (host.includes('xn--')) {
      signals.push('Punycode domain (possible homoglyph deception)');
      score += 30;
    }

    // 6. Page metadata analysis (context-aware!)
    if (pageData) {
      const extActions: string[] = pageData.external_form_actions || [];
      const hasPassword = (pageData.password_fields || 0) > 0;
      if (hasPassword && parsed.protocol === 'http:') {
        signals.push('Password fields on an unencrypted page');
        score += 35;
      }

      // Check if external actions are legitimate federated identity providers
      const untrustedExternalActions = extActions.filter((actionUrl) => {
        try {
          const action = new URL(actionUrl);
          return action.protocol !== 'https:' || !isHostVerified(action.hostname.toLowerCase());
        } catch {
          return true;
        }
      });

      if (hasPassword && untrustedExternalActions.length > 0) {
        signals.push('Password fields submitting to unauthorized external target');
        score += 35;
      } else if (untrustedExternalActions.length > 0) {
        signals.push('External form submission target');
        score += 15;
      }

      // Hidden iframes are only suspicious if combined with suspicious TLD or IP
      if (pageData.hidden_iframes > 2 && (score > 15 || host.includes('xn--'))) {
        signals.push('Hidden iframes detected on unverified destination');
        score += 10;
      }
    }
  } catch {
    signals.push('Malformed URL');
    score += 10;
  }

  score = Math.min(score, 100);

  return {
    isSuspicious: score >= 50,
    score,
    signals,
  };
}
