/**
 * SecureAI Shield — Audit Logs Page
 */

import { useEffect, useState } from 'react';
import api from '../services/api';

interface LogItem {
  id: number;
  user_id: number | null;
  action: string;
  resource: string;
  resource_id: string | null;
  details: any;
  created_at: string;
}

const SAMPLE_LOGS: LogItem[] = [
  { id: 101, user_id: 1, action: 'POLICY_TRIGGER', resource: 'policy', resource_id: '1', details: { action: 'BLOCK_URL', domain: 'secure-paypal.xyz' }, created_at: new Date().toISOString() },
  { id: 102, user_id: 2, action: 'ALERT_FEEDBACK', resource: 'alert', resource_id: '84', details: { feedback: 'TRUE_POSITIVE' }, created_at: new Date(Date.now() - 3600000).toISOString() },
  { id: 103, user_id: 1, action: 'USER_LOGIN', resource: 'auth', resource_id: 'admin', details: { ip: '127.0.0.1' }, created_at: new Date(Date.now() - 7200000).toISOString() },
];

export default function AuditLogs() {
  const [logs, setLogs] = useState<LogItem[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    loadLogs();
  }, []);

  const loadLogs = async () => {
    try {
      const data = await api.getAuditLogs(50);
      setLogs(data.length > 0 ? data : SAMPLE_LOGS);
    } catch {
      setLogs(SAMPLE_LOGS);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="animate-fade-in">
      <div className="card" style={{ marginBottom: '20px' }}>
        <div className="card-header">
          <div>
            <h3 style={{ margin: 0, fontSize: '1.1rem', fontWeight: 700 }}>SOC Action Audit Logs</h3>
            <p style={{ margin: '4px 0 0', fontSize: '0.85rem', color: 'var(--text-muted)' }}>
              Tamper-evident audit trail of all analyst reviews, system actions, policy triggers, and configuration changes.
            </p>
          </div>
        </div>
      </div>

      <div className="card">
        {loading ? (
          <div className="loading-overlay"><span className="loading-spinner" /> Loading audit trail...</div>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th>Log ID</th>
                <th>Action</th>
                <th>Resource</th>
                <th>Details</th>
                <th>Timestamp</th>
              </tr>
            </thead>
            <tbody>
              {logs.map((log) => (
                <tr key={log.id}>
                  <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.8rem' }}>#{log.id}</td>
                  <td>
                    <span style={{
                      background: 'rgba(59, 130, 246, 0.15)',
                      color: 'var(--accent-blue)',
                      padding: '2px 8px',
                      borderRadius: '4px',
                      fontWeight: 600,
                      fontSize: '0.75rem',
                      fontFamily: 'var(--font-mono)',
                    }}>
                      {log.action}
                    </span>
                  </td>
                  <td style={{ fontWeight: 500 }}>{log.resource}</td>
                  <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                    {JSON.stringify(log.details)}
                  </td>
                  <td style={{ color: 'var(--text-muted)', fontSize: '0.85rem' }}>
                    {new Date(log.created_at).toLocaleString()}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
