/**
 * SecureAI Shield — Alerts Page
 */

import { useEffect, useState } from 'react';
import api from '../services/api';

interface Alert {
  id: number;
  title: string;
  severity: string;
  status: string;
  risk_score: number;
  detection_method: string | null;
  domain: string | null;
  ai_explanation: string | null;
  evidence: Record<string, unknown> | null;
  created_at: string;
}

export default function Alerts() {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState('');
  const [selectedAlert, setSelectedAlert] = useState<Alert | null>(null);

  useEffect(() => { loadAlerts(); }, [filter]);

  const loadAlerts = async () => {
    try {
      const data = await api.getAlerts({ severity: filter || undefined, limit: 100 });
      setAlerts(data);
    } catch { setAlerts([]); }
    finally { setLoading(false); }
  };

  const handleFeedback = async (alertId: number, feedback: string) => {
    try {
      await api.updateAlert(alertId, { feedback });
      loadAlerts();
    } catch (err) { console.error(err); }
  };

  if (loading) return <div className="loading-overlay"><span className="loading-spinner" /> Loading alerts...</div>;

  return (
    <div className="animate-fade-in">
      {/* Filters */}
      <div style={{ display: 'flex', gap: '8px', marginBottom: '20px' }}>
        {['', 'critical', 'high', 'medium', 'low', 'safe'].map((sev) => (
          <button
            key={sev}
            className={`btn btn-sm ${filter === sev ? 'btn-primary' : 'btn-secondary'}`}
            onClick={() => setFilter(sev)}
          >
            {sev ? sev.charAt(0).toUpperCase() + sev.slice(1) : 'All'}
          </button>
        ))}
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: selectedAlert ? '1fr 1fr' : '1fr', gap: '16px' }}>
        {/* Alert List */}
        <div className="card">
          <div className="card-header">
            <span className="card-title">Security Alerts ({alerts.length})</span>
          </div>
          {alerts.length > 0 ? (
            <table className="data-table">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Title</th>
                  <th>Score</th>
                  <th>Status</th>
                  <th>Time</th>
                </tr>
              </thead>
              <tbody>
                {alerts.map((alert) => (
                  <tr key={alert.id} onClick={() => setSelectedAlert(alert)}
                    style={{ background: selectedAlert?.id === alert.id ? 'var(--bg-card-hover)' : undefined }}>
                    <td><span className={`severity-badge ${alert.severity}`}>{alert.severity}</span></td>
                    <td style={{ fontWeight: 500, maxWidth: '300px', overflow: 'hidden', textOverflow: 'ellipsis' }}>{alert.title}</td>
                    <td style={{ fontFamily: 'var(--font-mono)', fontWeight: 700 }}>{alert.risk_score}</td>
                    <td><span className={`severity-badge ${alert.status === 'new' ? 'medium' : 'low'}`}>{alert.status}</span></td>
                    <td style={{ color: 'var(--text-muted)', fontSize: '0.85rem' }}>{new Date(alert.created_at).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <div className="loading-overlay">No alerts found. Run a simulation to generate alerts.</div>
          )}
        </div>

        {/* Alert Detail Panel */}
        {selectedAlert && (
          <div className="card">
            <div className="card-header">
              <span className="card-title">Alert Investigation</span>
              <button className="btn btn-secondary btn-sm" onClick={() => setSelectedAlert(null)}>✕</button>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
              <div>
                <span className={`severity-badge ${selectedAlert.severity}`}>{selectedAlert.severity}</span>
                <h3 style={{ marginTop: '8px', fontSize: '1.1rem', fontWeight: 600 }}>{selectedAlert.title}</h3>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '12px' }}>
                <div>
                  <span style={{ color: 'var(--text-muted)', fontSize: '0.8rem' }}>Risk Score</span>
                  <div style={{
                    fontFamily: 'var(--font-mono)', fontSize: '2rem', fontWeight: 800,
                    color: selectedAlert.risk_score >= 80 ? 'var(--color-critical)' : selectedAlert.risk_score >= 60 ? 'var(--color-high)' : 'var(--text-primary)'
                  }}>
                    {selectedAlert.risk_score}/100
                  </div>
                </div>
                <div>
                  <span style={{ color: 'var(--text-muted)', fontSize: '0.8rem' }}>Domain</span>
                  <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.9rem' }}>{selectedAlert.domain || 'N/A'}</div>
                </div>
              </div>

              {selectedAlert.ai_explanation && (
                <div>
                  <span style={{ color: 'var(--text-muted)', fontSize: '0.8rem' }}>AI Explanation</span>
                  <div style={{ padding: '12px', background: 'var(--bg-tertiary)', borderRadius: 'var(--radius-md)', fontSize: '0.9rem', marginTop: '4px' }}>
                    {selectedAlert.ai_explanation}
                  </div>
                </div>
              )}

              {selectedAlert.evidence && (
                <div>
                  <span style={{ color: 'var(--text-muted)', fontSize: '0.8rem' }}>Evidence</span>
                  <pre style={{
                    padding: '12px', background: 'var(--bg-tertiary)', borderRadius: 'var(--radius-md)',
                    fontSize: '0.8rem', fontFamily: 'var(--font-mono)', overflow: 'auto', marginTop: '4px',
                    color: 'var(--text-secondary)'
                  }}>
                    {JSON.stringify(selectedAlert.evidence, null, 2)}
                  </pre>
                </div>
              )}

              <div style={{ display: 'flex', gap: '8px' }}>
                <button className="btn btn-primary btn-sm" onClick={() => handleFeedback(selectedAlert.id, 'TRUE_POSITIVE')}>
                  ✓ True Positive
                </button>
                <button className="btn btn-secondary btn-sm" onClick={() => handleFeedback(selectedAlert.id, 'FALSE_POSITIVE')}>
                  ✗ False Positive
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
