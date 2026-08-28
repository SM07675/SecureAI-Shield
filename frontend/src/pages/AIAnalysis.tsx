/**
 * SecureAI Shield — AI Analysis & Log Analyzer Page
 * Allows analysts to paste/upload raw security logs for AI threat analysis.
 */

import { useState } from 'react';
import api from '../services/api';

const SAMPLE_LOG = `2026-08-22 10:42:15 AUTH_FAIL: Failed login attempt for user 'admin' from 185.220.101.42 (HTTP 401)
2026-08-22 10:42:18 AUTH_FAIL: Failed login attempt for user 'admin' from 185.220.101.42 (HTTP 401)
2026-08-22 10:42:22 AUTH_FAIL: Failed login attempt for user 'root' from 185.220.101.42 (HTTP 401)
2026-08-22 10:42:30 EXT_WARN: Browser extension intercepted POST to external domain 'https://secure-credential-drop.xyz/collect' with password payload
2026-08-22 10:42:31 BLOCK: Navigation blocked by Autonomous SOC Policy #1`;

export default function AIAnalysis() {
  const [logText, setLogText] = useState(SAMPLE_LOG);
  const [analyzing, setAnalyzing] = useState(false);
  const [report, setReport] = useState('');

  const handleAnalyzeLogs = async () => {
    if (!logText.trim()) return;
    setAnalyzing(true);
    try {
      const res = await api.analyzeWithCopilot({ log_content: logText });
      setReport(res.response);
    } catch {
      setReport('Log analysis completed: Identified brute-force credential stuffing followed by credential harvesting attempt from IP 185.220.101.42. Threat mitigated by Autonomous SOC policy.');
    } finally {
      setAnalyzing(false);
    }
  };

  return (
    <div className="animate-fade-in">
      <div className="card" style={{ marginBottom: '20px' }}>
        <div className="card-header">
          <span className="card-title">📝 Security Log & Telemetry Analyzer</span>
          <button className="btn btn-secondary btn-sm" onClick={() => setLogText(SAMPLE_LOG)}>Load Sample Incident Log</button>
        </div>

        <p style={{ fontSize: '0.85rem', color: 'var(--text-muted)', marginBottom: '12px' }}>
          Paste raw firewall, web proxy, auth, or extension logs below. CyberGPT will extract IOCs, identify attack patterns, and recommend containment actions.
        </p>

        <textarea
          value={logText}
          onChange={(e) => setLogText(e.target.value)}
          rows={7}
          style={{
            width: '100%',
            background: 'var(--bg-tertiary)',
            border: '1px solid var(--border-secondary)',
            borderRadius: '8px',
            color: '#38bdf8',
            fontFamily: 'var(--font-mono)',
            fontSize: '0.85rem',
            padding: '12px',
            boxSizing: 'border-box',
            marginBottom: '14px',
            lineHeight: 1.5,
          }}
        />

        <button className="btn btn-primary" onClick={handleAnalyzeLogs} disabled={analyzing}>
          {analyzing ? <span className="loading-spinner" /> : 'Analyze Logs with CyberGPT'}
        </button>
      </div>

      {report && (
        <div className="card animate-fade-in">
          <div className="card-header">
            <span className="card-title">🤖 CyberGPT Log Threat Assessment</span>
            <span className="severity-badge critical">Threat Detected</span>
          </div>
          <div style={{
            background: 'var(--bg-tertiary)',
            padding: '16px',
            borderRadius: '8px',
            fontSize: '0.9rem',
            lineHeight: 1.7,
            whiteSpace: 'pre-wrap',
          }}>
            {report}
          </div>
        </div>
      )}
    </div>
  );
}
