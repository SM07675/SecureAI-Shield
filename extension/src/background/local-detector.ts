/**
 * SecureAI Shield — Local Offline Detector
 * Lightweight rule-based detection for offline / degraded mode.
 */

const LOCAL_KNOWN_MALICIOUS_PATTERNS = [
  /paypal.*verify/i,
  /microsoft.*security.*login/i,
  /appleid.*account.*update/i,
  /bank.*secure.*update/i,
  /\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}.*login/i,
];

const SUSPICIOUS_TLDS = ['.xyz', '.top', '.club', '.buzz', '.icu', '.site'];

export interface LocalDetectionResult {
  isSuspicious: boolean;
  score: number;
  signals: string[];
}

export function evaluateUrlLocally(url: string, pageData?: any): LocalDetectionResult {
  const signals: string[] = [];
  let score = 0;

  try {
    const parsed = new URL(url);

    // IP URL check
    if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(parsed.hostname)) {
      signals.push('IP-based hostname');
      score += 35;
    }

    // TLD check
    if (SUSPICIOUS_TLDS.some((tld) => parsed.hostname.endsWith(tld))) {
      signals.push('Suspicious TLD');
      score += 20;
    }

    // Pattern matches
    if (LOCAL_KNOWN_MALICIOUS_PATTERNS.some((pattern) => pattern.test(url))) {
      signals.push('Suspicious keyword combination');
      score += 30;
    }

    // Punycode
    if (parsed.hostname.includes('xn--')) {
      signals.push('Punycode domain');
      score += 30;
    }

    // Page metadata checks if available
    if (pageData) {
      if (pageData.password_fields > 0 && score > 20) {
        signals.push('Password fields on suspicious domain');
        score += 25;
      }
      if (pageData.hidden_iframes > 0) {
        signals.push('Hidden iframe detected');
        score += 15;
      }
      if (pageData.external_form_actions?.length > 0) {
        signals.push('External form submission target');
        score += 20;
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
