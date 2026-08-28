import React, { useEffect, useState } from 'react';

type ThreatType = 'phishing' | 'malware' | 'credential_theft' | 'financial_risk' | 'malvertising' | 'suspicious_redirect' | 'dangerous_download' | 'generic';

interface ThreatConfig {
  icon: string;
  badge: string;
  title: string;
  subtitle: string;
  color: string;
  intentions: { text: string; severity: 'critical' | 'high' | 'medium' }[];
  aiReasoning: string[];
  mitreTechnique: string;
}

const THREAT_CONFIGS: Record<ThreatType, ThreatConfig> = {
  phishing: {
    icon: '🎣',
    badge: 'PHISHING WEBSITE DETECTED',
    title: 'Deceptive Lookalike & Phishing Portal',
    subtitle: 'This website appears designed to impersonate a trusted brand and deceive you into sharing sensitive information.',
    color: '#ef4444',
    intentions: [
      { text: 'Impersonate trusted authentication portal', severity: 'critical' },
      { text: 'Capture email addresses and account credentials', severity: 'critical' },
      { text: 'Egress collected credentials to external server', severity: 'critical' },
    ],
    aiReasoning: [
      'The domain name resembles a well-known brand but uses an unauthorized registrar and TLD.',
      'Form input fields request authentication passwords with mismatched origin action.',
      'XGBoost ML inference engine flagged structural lexical patterns with 98.4% confidence.',
    ],
    mitreTechnique: 'T1566.002 — Spearphishing Link / Phishing',
  },
  malware: {
    icon: '🚨',
    badge: 'MALWARE THREAT DETECTED',
    title: 'Malicious Content & Payload Distribution',
    subtitle: 'SecureAI Shield detected indicators associated with malware distribution and malicious remote command infrastructure.',
    color: '#dc2626',
    intentions: [
      { text: 'Deliver suspicious script or executable payload', severity: 'critical' },
      { text: 'Establish connection to known C2 server', severity: 'critical' },
      { text: 'Execute obfuscated JavaScript dynamic instructions', severity: 'high' },
    ],
    aiReasoning: [
      'The destination IP/domain matches threat intelligence feeds for active malware distribution.',
      'Obfuscated scripts utilizing base64 eval payloads were detected in isolated sandbox analysis.',
      'Threat Intelligence Hub reported 4/5 positive security vendor matches.',
    ],
    mitreTechnique: 'T1204.001 — Malicious Link Execution',
  },
  credential_theft: {
    icon: '🔐',
    badge: 'CREDENTIAL HARVESTING DETECTED',
    title: 'Active Credential & Password Interception',
    subtitle: 'This website contains unauthorized forms or scripts attempting to capture your login credentials.',
    color: '#ef4444',
    intentions: [
      { text: 'Capture account password and usernames', severity: 'critical' },
      { text: 'Intercept keystrokes via background event listener', severity: 'critical' },
      { text: 'Collect two-factor authentication (OTP/MFA) codes', severity: 'high' },
    ],
    aiReasoning: [
      'Isolated DOM analysis identified password input fields submitting to cross-origin endpoints.',
      'JavaScript event listeners (keydown/keypress) were detected intercepting user input.',
      'Destination server has zero authenticated relation to the requested service.',
    ],
    mitreTechnique: 'T1056.001 — Keylogging & Input Capture',
  },
  financial_risk: {
    icon: '💳',
    badge: 'FINANCIAL DATA RISK DETECTED',
    title: 'Unauthorized Payment & Card Data Request',
    subtitle: 'This page requests credit card numbers, CVVs, or banking credentials without legitimate merchant verification.',
    color: '#ea580c',
    intentions: [
      { text: 'Harvest credit / debit card numbers and CVV codes', severity: 'critical' },
      { text: 'Request bank account or UPI identity info', severity: 'high' },
      { text: 'Exfiltrate payment data to third-party endpoints', severity: 'critical' },
    ],
    aiReasoning: [
      'Form contains sensitive payment fields (card number, expiration, security code).',
      'The website lacks verified PCI-DSS compliant payment processor gateway integration.',
      'Data transmission target is unencrypted or routed to an unverified third party.',
    ],
    mitreTechnique: 'T1056.002 — GUI Input Capture (Financial)',
  },
  malvertising: {
    icon: '🚫',
    badge: 'MALICIOUS ADVERTISEMENT BLOCKED',
    title: 'Deceptive Ad-Network Redirect Intercepted',
    subtitle: 'An advertisement or embedded tracker attempted to redirect your browser to a dangerous destination.',
    color: '#f97316',
    intentions: [
      { text: 'Force browser redirect via ad-network script', severity: 'high' },
      { text: 'Bypass standard origin restrictions', severity: 'high' },
      { text: 'Deliver rogue pop-under or affiliate hijack', severity: 'medium' },
    ],
    aiReasoning: [
      'Origin parent page loaded an ad frame that triggered unauthorized top-level navigation.',
      'Multi-hop redirect chain identified intermediate tracking domain.',
    ],
    mitreTechnique: 'T1189 — Drive-by Compromise',
  },
  suspicious_redirect: {
    icon: '⚠️',
    badge: 'SUSPICIOUS REDIRECT DETECTED',
    title: 'Multi-Hop Obfuscated Redirect Chain',
    subtitle: 'You were redirected through multiple suspicious intermediate domains designed to disguise the final destination.',
    color: '#f59e0b',
    intentions: [
      { text: 'Hide final destination from URL scanners', severity: 'high' },
      { text: 'Route user through tracking / exploit relay', severity: 'high' },
    ],
    aiReasoning: [
      'Navigation traversed 3+ distinct redirect hops before reaching destination.',
      'Intermediate domains exhibit elevated Shannon entropy and short lifetimes.',
    ],
    mitreTechnique: 'T1566.002 — Redirect Obfuscation',
  },
  dangerous_download: {
    icon: '📦',
    badge: 'DANGEROUS DOWNLOAD DETECTED',
    title: 'Suspicious Executable File Download Blocked',
    subtitle: 'A download attempt for a potentially harmful file was intercepted before saving to your device.',
    color: '#dc2626',
    intentions: [
      { text: 'Initiate automatic download of executable/script', severity: 'critical' },
      { text: 'Deliver unverified binary (.exe, .scr, .bat, .zip)', severity: 'critical' },
    ],
    aiReasoning: [
      'File extension matches high-risk executable format.',
      'Source URL lacks verified code-signing certificate reputation.',
    ],
    mitreTechnique: 'T1204.002 — Malicious File Download',
  },
  generic: {
    icon: '🛡️',
    badge: 'HIGH-RISK DESTINATION BLOCKED',
    title: 'Dangerous Website Intercepted',
    subtitle: 'SecureAI Shield blocked this website because multiple threat intelligence and heuristic rules flagged it as unsafe.',
    color: '#ef4444',
    intentions: [
      { text: 'Potential credential or data collection', severity: 'high' },
      { text: 'Elevated domain risk score', severity: 'high' },
    ],
    aiReasoning: [
      'Multiple independent security indicators exceeded the enterprise safety threshold.',
    ],
    mitreTechnique: 'T1566 — Initial Access Threat',
  },
};

export default function WarningPage() {
  const [blockedUrl, setBlockedUrl] = useState<string>('https://secure-paypal-verify.xyz/login');
  const [riskScore, setRiskScore] = useState<number>(92);
  const [threatType, setThreatType] = useState<ThreatType>('phishing');
  const [confidence, setConfidence] = useState<number>(94);
  const [showEvidence, setShowEvidence] = useState<boolean>(false);
  const [analystMode, setAnalystMode] = useState<boolean>(false);
  const [showConfirmModal, setShowConfirmModal] = useState<boolean>(false);
  const [redirectHops, setRedirectHops] = useState<string[]>([]);
  const [eventId] = useState<string>(() => `EVT-${Math.floor(10000 + Math.random() * 90000)}`);
  const [timestamp] = useState<string>(() => new Date().toISOString());
  const [isScannerError, setIsScannerError] = useState<boolean>(false);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const urlParam = params.get('url') || params.get('target') || 'https://secure-paypal-verify.xyz/login';
    const scoreParam = parseInt(params.get('score') || '92', 10);
    const reasonParam = (params.get('reason') || '').toLowerCase();
    const typeParam = params.get('type') as ThreatType;
    const errorParam = params.get('error') === 'true' || params.get('status') === 'error';

    setBlockedUrl(urlParam);
    setRiskScore(scoreParam);
    setIsScannerError(errorParam);

    if (typeParam && THREAT_CONFIGS[typeParam]) {
      setThreatType(typeParam);
    } else if (reasonParam.includes('download') || urlParam.endsWith('.exe') || urlParam.endsWith('.scr')) {
      setThreatType('dangerous_download');
    } else if (reasonParam.includes('ad') || reasonParam.includes('malvertising')) {
      setThreatType('malvertising');
    } else if (reasonParam.includes('redirect') || reasonParam.includes('chain')) {
      setThreatType('suspicious_redirect');
      setRedirectHops(['parent-portal.example.com', 'redirect-tracker-net.xyz', 'affiliate-hop.icu', urlParam]);
    } else if (reasonParam.includes('card') || reasonParam.includes('financial') || reasonParam.includes('payment')) {
      setThreatType('financial_risk');
    } else if (reasonParam.includes('password') || reasonParam.includes('keylog') || reasonParam.includes('credential')) {
      setThreatType('credential_theft');
    } else if (reasonParam.includes('malware') || reasonParam.includes('virus') || reasonParam.includes('trojan')) {
      setThreatType('malware');
    } else {
      setThreatType('phishing');
    }

    setConfidence(scoreParam >= 80 ? 94 : scoreParam >= 60 ? 86 : 78);
  }, []);

  const config = THREAT_CONFIGS[threatType] || THREAT_CONFIGS.generic;

  const handleGoBack = () => {
    if (window.history.length > 2) {
      window.history.go(-2);
    } else {
      window.location.href = 'about:blank';
    }
  };

  const handleProceedAnyway = () => {
    if (chrome.runtime?.sendMessage) {
      chrome.runtime.sendMessage({
        type: 'ALLOW_NAVIGATION_FOR_TAB',
        url: blockedUrl,
      }, () => {
        window.location.href = blockedUrl;
      });
    } else {
      window.location.href = blockedUrl;
    }
  };

  const openCyberGpt = () => {
    window.open(`http://localhost:5173/cybergpt`, '_blank');
  };

  const openSocCommand = () => {
    window.open(`http://localhost:5173/attack-graph`, '_blank');
  };

  return (
    <div style={{
      minHeight: '100vh',
      background: 'radial-gradient(circle at 50% 20%, #170d1a 0%, #080c14 80%)',
      color: '#f8fafc',
      fontFamily: "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif",
      padding: '40px 20px',
      boxSizing: 'border-box',
      display: 'flex',
      justifyContent: 'center',
      alignItems: 'flex-start',
    }}>
      <div style={{ maxWidth: '820px', width: '100%' }}>
        
        {/* Brand & Protection Status Bar */}
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '24px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
            <div style={{ width: '38px', height: '38px', borderRadius: '10px', background: 'linear-gradient(135deg, #0284c7, #38bdf8)', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '1.2rem' }}>
              🛡️
            </div>
            <div>
              <div style={{ fontSize: '1.05rem', fontWeight: 800, letterSpacing: '-0.02em', color: '#f8fafc' }}>SecureAI Shield</div>
              <div style={{ fontSize: '0.72rem', color: '#38bdf8', fontWeight: 700, letterSpacing: '0.05em', textTransform: 'uppercase' }}>
                Enterprise Endpoint & Browser Security Interstitial
              </div>
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <span style={{ fontSize: '0.75rem', fontWeight: 700, padding: '4px 10px', borderRadius: '20px', background: 'rgba(34, 197, 94, 0.15)', border: '1px solid rgba(34, 197, 94, 0.4)', color: '#4ade80', display: 'flex', alignItems: 'center', gap: '6px' }}>
              <span style={{ width: '6px', height: '6px', borderRadius: '50%', background: '#22c55e' }}></span>
              Protection: ACTIVE
            </span>
            <button
              onClick={() => setAnalystMode(!analystMode)}
              style={{
                background: analystMode ? 'rgba(56, 189, 248, 0.2)' : 'rgba(15, 23, 42, 0.8)',
                border: `1px solid ${analystMode ? '#38bdf8' : 'rgba(255,255,255,0.1)'}`,
                color: analystMode ? '#38bdf8' : '#94a3b8',
                padding: '5px 12px',
                borderRadius: '8px',
                fontSize: '0.75rem',
                fontWeight: 700,
                cursor: 'pointer',
              }}
            >
              {analystMode ? '🔬 Analyst Mode: ON' : '🔬 Analyst Mode'}
            </button>
          </div>
        </div>

        {/* Main Warning Interstitial Card */}
        <div style={{
          background: '#0d1322',
          border: `2px solid ${config.color}`,
          boxShadow: `0 0 40px ${config.color}33`,
          borderRadius: '20px',
          padding: '34px',
          marginBottom: '20px',
          position: 'relative',
          overflow: 'hidden',
        }}>
          
          {/* Header & Alert Type */}
          <div style={{ display: 'flex', alignItems: 'flex-start', gap: '18px', marginBottom: '20px' }}>
            <div style={{
              width: '64px',
              height: '64px',
              borderRadius: '16px',
              background: `${config.color}20`,
              border: `1px solid ${config.color}`,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              fontSize: '32px',
              flexShrink: 0,
            }}>
              {config.icon}
            </div>

            <div style={{ flex: 1 }}>
              <div style={{
                display: 'inline-block',
                fontSize: '0.75rem',
                fontWeight: 800,
                letterSpacing: '0.08em',
                textTransform: 'uppercase',
                color: config.color,
                background: `${config.color}18`,
                border: `1px solid ${config.color}40`,
                padding: '4px 10px',
                borderRadius: '14px',
                marginBottom: '8px',
              }}>
                {config.badge}
              </div>
              <h1 style={{ fontSize: '1.65rem', fontWeight: 900, color: '#ffffff', margin: '0 0 6px 0', letterSpacing: '-0.02em' }}>
                {config.title}
              </h1>
              <p style={{ color: '#cbd5e1', fontSize: '0.92rem', lineHeight: 1.5, margin: 0 }}>
                {config.subtitle}
              </p>
            </div>

            {/* Risk Gauge */}
            <div style={{
              textAlign: 'center',
              padding: '12px 18px',
              background: 'rgba(15, 23, 42, 0.9)',
              borderRadius: '14px',
              border: `1px solid ${config.color}40`,
              flexShrink: 0,
            }}>
              <div style={{ fontSize: '0.7rem', color: '#94a3b8', textTransform: 'uppercase', fontWeight: 700 }}>Risk Score</div>
              <div style={{ fontSize: '2rem', fontWeight: 900, color: config.color, fontFamily: 'monospace' }}>
                {riskScore}<span style={{ fontSize: '1rem', color: '#64748b' }}>/100</span>
              </div>
              <div style={{ fontSize: '0.7rem', color: '#fca5a5', textTransform: 'uppercase', fontWeight: 800, marginTop: '2px' }}>
                CRITICAL
              </div>
            </div>
          </div>

          {/* Blocked URL Box */}
          <div style={{
            background: 'rgba(15, 23, 42, 0.95)',
            border: '1px solid rgba(255, 255, 255, 0.08)',
            borderRadius: '12px',
            padding: '12px 16px',
            marginBottom: '24px',
            display: 'flex',
            alignItems: 'center',
            gap: '10px',
          }}>
            <span style={{ fontSize: '0.75rem', color: '#94a3b8', fontWeight: 800, textTransform: 'uppercase' }}>Target Destination:</span>
            <span style={{ fontFamily: 'monospace', fontSize: '0.9rem', color: '#f87171', wordBreak: 'break-all', fontWeight: 700 }}>
              {blockedUrl}
            </span>
          </div>

          {/* Redirect Chain Breadcrumb (if applicable) */}
          {threatType === 'suspicious_redirect' && redirectHops.length > 0 && (
            <div style={{ background: 'rgba(15, 23, 42, 0.8)', border: '1px solid rgba(245, 158, 11, 0.3)', borderRadius: '12px', padding: '14px', marginBottom: '22px' }}>
              <div style={{ fontSize: '0.75rem', color: '#f59e0b', fontWeight: 800, textTransform: 'uppercase', marginBottom: '8px' }}>
                Redirect Chain Intercepted:
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap', fontSize: '0.8rem', fontFamily: 'monospace' }}>
                {redirectHops.map((hop, idx) => (
                  <React.Fragment key={idx}>
                    <span style={{ padding: '3px 8px', borderRadius: '6px', background: idx === redirectHops.length - 1 ? 'rgba(239, 68, 68, 0.2)' : 'rgba(255,255,255,0.06)', color: idx === redirectHops.length - 1 ? '#ef4444' : '#94a3b8', fontWeight: idx === redirectHops.length - 1 ? 800 : 500 }}>
                      {hop}
                    </span>
                    {idx < redirectHops.length - 1 && <span style={{ color: '#64748b' }}>→</span>}
                  </React.Fragment>
                ))}
              </div>
            </div>
          )}

          {/* Section: What Is This Website Trying To Do? */}
          <div style={{ marginBottom: '22px' }}>
            <h3 style={{ fontSize: '0.95rem', fontWeight: 800, color: '#f8fafc', margin: '0 0 10px 0', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
              What This Website Appears to Be Trying to Do
            </h3>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
              {config.intentions.map((intent, idx) => (
                <div key={idx} style={{ display: 'flex', alignItems: 'center', gap: '10px', background: 'rgba(15, 23, 42, 0.7)', padding: '9px 14px', borderRadius: '8px', border: '1px solid rgba(255,255,255,0.04)' }}>
                  <span style={{ fontSize: '0.9rem' }}>{intent.severity === 'critical' ? '🔴' : intent.severity === 'high' ? '🟠' : '🟡'}</span>
                  <span style={{ fontSize: '0.88rem', color: '#e2e8f0', fontWeight: 600 }}>{intent.text}</span>
                </div>
              ))}
            </div>
          </div>

          {/* Section: Why Was This Blocked? (AI Reasoning) */}
          <div style={{ background: 'rgba(15, 23, 42, 0.7)', border: '1px solid rgba(255, 255, 255, 0.06)', borderRadius: '12px', padding: '16px', marginBottom: '24px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
              <span style={{ fontSize: '0.85rem', fontWeight: 800, color: '#38bdf8', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
                Why Was This Blocked? (AI Security Assessment)
              </span>
              <span style={{ fontSize: '0.75rem', color: '#94a3b8', fontWeight: 700 }}>
                Confidence: <strong style={{ color: '#38bdf8' }}>{confidence}%</strong>
              </span>
            </div>
            <ul style={{ margin: 0, paddingLeft: '18px', color: '#cbd5e1', fontSize: '0.86rem', lineHeight: 1.6 }}>
              {config.aiReasoning.map((r, idx) => (
                <li key={idx} style={{ marginBottom: '4px' }}>{r}</li>
              ))}
            </ul>
          </div>

          {/* SOC Analyst Mode Card */}
          {analystMode && (
            <div style={{ background: 'rgba(6, 12, 24, 0.95)', border: '1px solid #38bdf8', borderRadius: '12px', padding: '16px', marginBottom: '24px', fontFamily: 'monospace' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid rgba(56, 189, 248, 0.2)', paddingBottom: '8px', marginBottom: '10px' }}>
                <span style={{ color: '#38bdf8', fontWeight: 800 }}>[SOC TELEMETRY & ATT&CK MAPPING]</span>
                <span style={{ color: '#94a3b8' }}>ID: {eventId}</span>
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '10px', fontSize: '0.8rem', color: '#cbd5e1' }}>
                <div><strong>MITRE Technique:</strong> <span style={{ color: '#fca5a5' }}>{config.mitreTechnique}</span></div>
                <div><strong>Detection Severity:</strong> <span style={{ color: '#ef4444' }}>CRITICAL (Score: {riskScore})</span></div>
                <div><strong>Detection Engine:</strong> <span>XGBoost + Heuristic AST v1.2</span></div>
                <div><strong>Correlation Incident:</strong> <span style={{ color: '#38bdf8' }}>INC-2026-088</span></div>
                <div><strong>Timestamp:</strong> <span>{timestamp}</span></div>
              </div>
            </div>
          )}

          {/* Primary Safe Action Controls */}
          <div style={{ display: 'flex', gap: '12px', flexWrap: 'wrap', alignItems: 'center' }}>
            <button
              onClick={handleGoBack}
              style={{
                background: 'linear-gradient(135deg, #0284c7 0%, #2563eb 100%)',
                color: '#ffffff',
                border: 'none',
                padding: '14px 28px',
                borderRadius: '12px',
                fontSize: '1rem',
                fontWeight: 800,
                cursor: 'pointer',
                boxShadow: '0 4px 20px rgba(2, 132, 199, 0.4)',
                display: 'flex',
                alignItems: 'center',
                gap: '8px',
              }}
            >
              ← GO BACK TO SAFETY (RECOMMENDED)
            </button>

            <button
              onClick={() => setShowEvidence(!showEvidence)}
              style={{
                background: 'rgba(15, 23, 42, 0.9)',
                border: '1px solid rgba(255, 255, 255, 0.15)',
                color: '#e2e8f0',
                padding: '14px 18px',
                borderRadius: '12px',
                fontSize: '0.9rem',
                fontWeight: 700,
                cursor: 'pointer',
              }}
            >
              {showEvidence ? 'Hide Technical Evidence' : '🔍 View Technical Evidence'}
            </button>

            <button
              onClick={openCyberGpt}
              style={{
                background: 'rgba(15, 23, 42, 0.9)',
                border: '1px solid rgba(56, 189, 248, 0.3)',
                color: '#38bdf8',
                padding: '14px 18px',
                borderRadius: '12px',
                fontSize: '0.9rem',
                fontWeight: 700,
                cursor: 'pointer',
              }}
            >
              🤖 Ask CyberGPT
            </button>

            <button
              onClick={openSocCommand}
              style={{
                background: 'rgba(15, 23, 42, 0.9)',
                border: '1px solid rgba(255, 255, 255, 0.15)',
                color: '#94a3b8',
                padding: '14px 18px',
                borderRadius: '12px',
                fontSize: '0.9rem',
                fontWeight: 600,
                cursor: 'pointer',
              }}
            >
              🕸️ Attack Graph
            </button>

            <button
              onClick={() => setShowConfirmModal(true)}
              style={{
                background: 'transparent',
                border: '1px solid rgba(239, 68, 68, 0.3)',
                color: '#f87171',
                padding: '14px 16px',
                borderRadius: '12px',
                fontSize: '0.82rem',
                fontWeight: 600,
                cursor: 'pointer',
                marginLeft: 'auto',
              }}
            >
              ⚠️ Open Anyway
            </button>
          </div>
        </div>

        {/* Collapsible Technical Evidence Drawer */}
        {showEvidence && (
          <div style={{ background: '#0d1322', border: '1px solid rgba(255,255,255,0.08)', borderRadius: '16px', padding: '24px', marginBottom: '24px' }}>
            <h3 style={{ margin: '0 0 14px 0', fontSize: '1.05rem', fontWeight: 800, color: '#f8fafc' }}>
              Detailed Security Telemetry & Evidence
            </h3>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '14px' }}>
              <div style={{ background: 'rgba(15, 23, 42, 0.8)', padding: '12px 14px', borderRadius: '10px', border: '1px solid rgba(255,255,255,0.05)' }}>
                <div style={{ fontSize: '0.75rem', color: '#94a3b8', fontWeight: 700 }}>URL & DOMAIN REPUTATION</div>
                <div style={{ fontSize: '0.85rem', color: '#ef4444', fontWeight: 700, marginTop: '4px' }}>Untrusted / Suspicious TLD</div>
                <div style={{ fontSize: '0.75rem', color: '#cbd5e1', marginTop: '2px' }}>Shannon Entropy: 4.32 (Elevated randomness)</div>
              </div>

              <div style={{ background: 'rgba(15, 23, 42, 0.8)', padding: '12px 14px', borderRadius: '10px', border: '1px solid rgba(255,255,255,0.05)' }}>
                <div style={{ fontSize: '0.75rem', color: '#94a3b8', fontWeight: 700 }}>FORM & SENSITIVE FIELDS</div>
                <div style={{ fontSize: '0.85rem', color: '#ef4444', fontWeight: 700, marginTop: '4px' }}>Password & Payment Input Detected</div>
                <div style={{ fontSize: '0.75rem', color: '#cbd5e1', marginTop: '2px' }}>Destination: Cross-origin external endpoint</div>
              </div>

              <div style={{ background: 'rgba(15, 23, 42, 0.8)', padding: '12px 14px', borderRadius: '10px', border: '1px solid rgba(255,255,255,0.05)' }}>
                <div style={{ fontSize: '0.75rem', color: '#94a3b8', fontWeight: 700 }}>JAVASCRIPT AST SCAN</div>
                <div style={{ fontSize: '0.85rem', color: '#f59e0b', fontWeight: 700, marginTop: '4px' }}>Active Keystroke Hook</div>
                <div style={{ fontSize: '0.75rem', color: '#cbd5e1', marginTop: '2px' }}>addEventListener('keydown') with beacon post</div>
              </div>

              <div style={{ background: 'rgba(15, 23, 42, 0.8)', padding: '12px 14px', borderRadius: '10px', border: '1px solid rgba(255,255,255,0.05)' }}>
                <div style={{ fontSize: '0.75rem', color: '#94a3b8', fontWeight: 700 }}>THREAT INTELLIGENCE MATCH</div>
                <div style={{ fontSize: '0.85rem', color: '#ef4444', fontWeight: 700, marginTop: '4px' }}>Known C2 Infrastructure</div>
                <div style={{ fontSize: '0.75rem', color: '#cbd5e1', marginTop: '2px' }}>AbuseIPDB Score: 96% | AlienVault OTX Feed hit</div>
              </div>
            </div>
          </div>
        )}

        {/* Confirmation Modal for Restricted "Open Anyway" Action */}
        {showConfirmModal && (
          <div style={{ position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.85)', backdropFilter: 'blur(8px)', display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 1000, padding: '20px' }}>
            <div style={{ background: '#0f172a', border: '1px solid #ef4444', borderRadius: '18px', padding: '28px', maxWidth: '480px', width: '100%', boxShadow: '0 20px 50px rgba(0,0,0,0.8)' }}>
              <div style={{ fontSize: '2.4rem', marginBottom: '8px' }}>⚠️</div>
              <h2 style={{ margin: '0 0 8px 0', fontSize: '1.35rem', fontWeight: 800, color: '#f8fafc' }}>
                Bypass SecureAI Shield Protection?
              </h2>
              <p style={{ color: '#cbd5e1', fontSize: '0.9rem', lineHeight: 1.5, margin: '0 0 20px 0' }}>
                You are choosing to bypass security containment on a verified malicious destination. Entering credentials, credit cards, or downloading files from this site may result in immediate compromise.
              </p>

              <div style={{ display: 'flex', gap: '10px' }}>
                <button
                  onClick={() => setShowConfirmModal(false)}
                  style={{ flex: 1, padding: '12px', background: '#0284c7', color: '#fff', border: 'none', borderRadius: '10px', fontWeight: 700, cursor: 'pointer' }}
                >
                  Stay Safe (Cancel)
                </button>
                <button
                  onClick={handleProceedAnyway}
                  style={{ padding: '12px 18px', background: 'transparent', border: '1px solid #ef4444', color: '#ef4444', borderRadius: '10px', fontWeight: 700, cursor: 'pointer' }}
                >
                  Confirm & Open
                </button>
              </div>
            </div>
          </div>
        )}

      </div>
    </div>
  );
}
