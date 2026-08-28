/**
 * SecureAI Shield — Incidents Page
 */

import { useEffect, useState } from 'react';
import api from '../services/api';

interface Incident {
  id: number;
  title: string;
  severity: string;
  status: string;
  description: string | null;
  risk_score: number | null;
  timeline: Array<{ timestamp: string; action: string; user?: string }> | null;
  ai_analysis: string | null;
  created_at: string;
  updated_at: string;
}

const STATUS_OPTIONS = ['new', 'investigating', 'contained', 'resolved', 'false_positive'];

export default function Incidents() {
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState<Incident | null>(null);

  useEffect(() => { loadIncidents(); }, []);

  const loadIncidents = async () => {
    try {
      const data = await api.getIncidents({ limit: 100 });
      setIncidents(data);
    } catch { setIncidents([]); }
    finally { setLoading(false); }
  };

  const updateStatus = async (id: number, status: string) => {
    try {
      await api.updateIncident(id, { status });
      loadIncidents();
      if (selected?.id === id) {
        const updated = await api.getIncident(id);
        setSelected(updated);
      }
    } catch (err) { console.error(err); }
  };

  if (loading) return <div className="loading-overlay"><span className="loading-spinner" /> Loading incidents...</div>;

  return (
    <div className="animate-fade-in">
      <div style={{ display: 'grid', gridTemplateColumns: selected ? '1fr 1fr' : '1fr', gap: '16px' }}>
        {/* Incident List */}
        <div className="card">
          <div className="card-header">
            <span className="card-title">Security Incidents ({incidents.length})</span>
          </div>
          {incidents.length > 0 ? (
            <table className="data-table">
              <thead><tr><th>Severity</th><th>Title</th><th>Status</th><th>Created</th></tr></thead>
              <tbody>
                {incidents.map((inc) => (
                  <tr key={inc.id} onClick={() => setSelected(inc)}
                    style={{ background: selected?.id === inc.id ? 'var(--bg-card-hover)' : undefined }}>
                    <td><span className={`severity-badge ${inc.severity}`}>{inc.severity}</span></td>
                    <td style={{ fontWeight: 500 }}>{inc.title}</td>
                    <td><span className={`severity-badge ${inc.status === 'new' ? 'high' : inc.status === 'resolved' ? 'safe' : 'medium'}`}>{inc.status}</span></td>
                    <td style={{ color: 'var(--text-muted)', fontSize: '0.85rem' }}>{new Date(inc.created_at).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <div className="loading-overlay">No incidents. Run a simulation to create incidents.</div>
          )}
        </div>

        {/* Incident Detail */}
        {selected && (
          <div className="card">
            <div className="card-header">
              <span className="card-title">Incident #{selected.id}</span>
              <button className="btn btn-secondary btn-sm" onClick={() => setSelected(null)}>✕</button>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
              <div>
                <span className={`severity-badge ${selected.severity}`}>{selected.severity}</span>
                <h3 style={{ marginTop: '8px', fontWeight: 600 }}>{selected.title}</h3>
                {selected.description && <p style={{ color: 'var(--text-secondary)', marginTop: '4px', fontSize: '0.9rem' }}>{selected.description}</p>}
              </div>

              {/* Status Controls */}
              <div>
                <span style={{ color: 'var(--text-muted)', fontSize: '0.8rem', display: 'block', marginBottom: '8px' }}>Update Status</span>
                <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
                  {STATUS_OPTIONS.map((s) => (
                    <button key={s} className={`btn btn-sm ${selected.status === s ? 'btn-primary' : 'btn-secondary'}`}
                      onClick={() => updateStatus(selected.id, s)}>
                      {s.replace('_', ' ')}
                    </button>
                  ))}
                </div>
              </div>

              {/* Timeline */}
              {selected.timeline && selected.timeline.length > 0 && (
                <div>
                  <span style={{ color: 'var(--text-muted)', fontSize: '0.8rem' }}>Timeline</span>
                  <div style={{ marginTop: '8px', display: 'flex', flexDirection: 'column', gap: '8px' }}>
                    {selected.timeline.map((entry, i) => (
                      <div key={i} style={{
                        padding: '10px 12px',
                        background: 'var(--bg-tertiary)',
                        borderRadius: 'var(--radius-md)',
                        borderLeft: '3px solid var(--accent-blue)',
                        fontSize: '0.85rem',
                      }}>
                        <div style={{ fontWeight: 600 }}>{entry.action}</div>
                        <div style={{ color: 'var(--text-muted)', fontSize: '0.75rem', marginTop: '2px' }}>
                          {new Date(entry.timestamp).toLocaleString()}{entry.user ? ` • ${entry.user}` : ''}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {selected.ai_analysis && (
                <div>
                  <span style={{ color: 'var(--text-muted)', fontSize: '0.8rem' }}>AI Analysis</span>
                  <div style={{ padding: '12px', background: 'var(--bg-tertiary)', borderRadius: 'var(--radius-md)', fontSize: '0.9rem', marginTop: '4px', whiteSpace: 'pre-wrap' }}>
                    {selected.ai_analysis}
                  </div>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
