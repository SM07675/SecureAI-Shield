/**
 * SecureAI Shield — Incident Reports & Audit Page
 */

import { useState } from 'react';

const SAMPLE_REPORTS = [
  {
    id: 'REP-2026-0801',
    title: 'Phishing Campaign Interception Report: secure-paypal-verify.xyz',
    date: '2026-08-22',
    severity: 'critical',
    affected: 'User-104 (Alex M.)',
    status: 'Auto-Contained',
  },
  {
    id: 'REP-2026-0802',
    title: 'Malicious Outbound IP Connection Report: 185.220.101.42',
    date: '2026-08-21',
    severity: 'high',
    affected: 'User-102 (Sarah K.)',
    status: 'Contained',
  },
  {
    id: 'REP-2026-0803',
    title: 'Suspicious Credential Harvester Intercept on Fake Microsoft Sign-In',
    date: '2026-08-20',
    severity: 'critical',
    affected: 'User-100 (David L.)',
    status: 'Resolved',
  },
];

export default function Reports() {
  const [selectedReport, setSelectedReport] = useState<any>(SAMPLE_REPORTS[0]);

  const handlePrint = () => {
    window.print();
  };

  return (
    <div className="animate-fade-in">
      <div className="card" style={{ marginBottom: '20px' }}>
        <div className="card-header">
          <div>
            <h3 style={{ margin: 0, fontSize: '1.1rem', fontWeight: 700 }}>Executive & Technical Incident Reports</h3>
            <p style={{ margin: '4px 0 0', fontSize: '0.85rem', color: 'var(--text-muted)' }}>
              Export structured, audit-compliant security reports with timelines and AI attribution.
            </p>
          </div>
          <button className="btn btn-primary btn-sm" onClick={handlePrint}>🖨️ Export PDF Report</button>
        </div>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 2fr', gap: '20px' }}>
        {/* Report List */}
        <div className="card">
          <div className="card-header">
            <span className="card-title">Generated Reports</span>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
            {SAMPLE_REPORTS.map((rep) => (
              <div
                key={rep.id}
                onClick={() => setSelectedReport(rep)}
                style={{
                  padding: '12px',
                  background: selectedReport?.id === rep.id ? 'var(--bg-card-hover)' : 'var(--bg-tertiary)',
                  border: selectedReport?.id === rep.id ? '1px solid var(--accent-blue)' : '1px solid transparent',
                  borderRadius: '8px',
                  cursor: 'pointer',
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '4px' }}>
                  <span style={{ fontSize: '0.75rem', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }}>{rep.id}</span>
                  <span className={`severity-badge ${rep.severity}`}>{rep.severity}</span>
                </div>
                <div style={{ fontSize: '0.9rem', fontWeight: 600 }}>{rep.title}</div>
                <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginTop: '4px' }}>Date: {rep.date}</div>
              </div>
            ))}
          </div>
        </div>

        {/* Report Preview */}
        {selectedReport && (
          <div className="card" style={{ background: '#0f172a' }}>
            <div style={{ borderBottom: '2px solid #1e293b', paddingBottom: '16px', marginBottom: '16px' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                <div>
                  <span style={{ fontSize: '0.8rem', color: '#94a3b8', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
                    SECUREAI SHIELD INCIDENT AUDIT REPORT
                  </span>
                  <h2 style={{ fontSize: '1.3rem', fontWeight: 800, margin: '6px 0 0', color: '#fff' }}>
                    {selectedReport.title}
                  </h2>
                </div>
                <span className={`severity-badge ${selectedReport.severity}`} style={{ height: 'fit-content' }}>
                  {selectedReport.severity}
                </span>
              </div>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: '12px', marginBottom: '20px' }}>
              <div style={{ background: '#1e293b', padding: '10px 12px', borderRadius: '6px' }}>
                <span style={{ fontSize: '0.75rem', color: '#94a3b8' }}>Report ID</span>
                <div style={{ fontWeight: 700, fontFamily: 'monospace' }}>{selectedReport.id}</div>
              </div>
              <div style={{ background: '#1e293b', padding: '10px 12px', borderRadius: '6px' }}>
                <span style={{ fontSize: '0.75rem', color: '#94a3b8' }}>Target User</span>
                <div style={{ fontWeight: 700 }}>{selectedReport.affected}</div>
              </div>
              <div style={{ background: '#1e293b', padding: '10px 12px', borderRadius: '6px' }}>
                <span style={{ fontSize: '0.75rem', color: '#94a3b8' }}>Containment Status</span>
                <div style={{ fontWeight: 700, color: '#22c55e' }}>{selectedReport.status}</div>
              </div>
            </div>

            <h4 style={{ fontSize: '0.95rem', fontWeight: 700, marginBottom: '8px' }}>Executive Summary</h4>
            <p style={{ fontSize: '0.85rem', color: '#cbd5e1', lineHeight: '1.7', marginBottom: '16px' }}>
              The SecureAI Shield browser extension agent detected a high-confidence credential phishing attack targeting user credentials. The domain matched XGBoost lexical indicators and contained password collection forms. Autonomous Response Policy #1 immediately terminated navigation and quarantined the indicator.
            </p>

            <h4 style={{ fontSize: '0.95rem', fontWeight: 700, marginBottom: '8px' }}>Evidence Chain & IOCs</h4>
            <ul style={{ fontSize: '0.85rem', color: '#94a3b8', lineHeight: '1.8', paddingLeft: '20px' }}>
              <li><strong>Target Domain:</strong> secure-paypal-verify.xyz (Reputation: Malicious)</li>
              <li><strong>Hosting IP:</strong> 185.220.101.42 (AbuseIPDB Score: 92/100)</li>
              <li><strong>AI Confidence:</strong> 96.4% (XGBoost v1.0.0)</li>
              <li><strong>MITRE ATT&CK Mapping:</strong> T1566.002 (Spearphishing Link)</li>
            </ul>
          </div>
        )}
      </div>
    </div>
  );
}
