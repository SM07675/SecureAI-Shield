/**
 * SecureAI Shield — Users & User Risk Analytics Page
 */

import { useState } from 'react';

const SAMPLE_USERS = [
  { id: 104, name: 'Alex Miller', username: 'user-104', role: 'USER', riskScore: 82, warnings: 3, status: 'Active (Flagged)' },
  { id: 102, name: 'Sarah Connor', username: 'user-102', role: 'USER', riskScore: 45, warnings: 1, status: 'Active' },
  { id: 100, name: 'David Lee', username: 'user-100', role: 'USER', riskScore: 18, warnings: 0, status: 'Active' },
  { id: 1, name: 'Security Admin', username: 'admin', role: 'ADMIN', riskScore: 5, warnings: 0, status: 'Active' },
];

export default function Users() {
  const [users] = useState(SAMPLE_USERS);

  return (
    <div className="animate-fade-in">
      <div className="card" style={{ marginBottom: '20px' }}>
        <div className="card-header">
          <div>
            <h3 style={{ margin: 0, fontSize: '1.1rem', fontWeight: 700 }}>Monitored Users & Behavioral Risk Profiles</h3>
            <p style={{ margin: '4px 0 0', fontSize: '0.85rem', color: 'var(--text-muted)' }}>
              Privacy-conscious user risk scoring derived from anomaly detection models without storing invasive browsing history.
            </p>
          </div>
        </div>
      </div>

      <div className="card">
        <table className="data-table">
          <thead>
            <tr>
              <th>User</th>
              <th>Role</th>
              <th>Risk Score</th>
              <th>Security Warnings</th>
              <th>Account Status</th>
            </tr>
          </thead>
          <tbody>
            {users.map((u) => (
              <tr key={u.id}>
                <td>
                  <div style={{ fontWeight: 600 }}>{u.name}</div>
                  <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>@{u.username}</div>
                </td>
                <td>
                  <span className={`severity-badge ${u.role === 'ADMIN' ? 'low' : 'safe'}`}>{u.role}</span>
                </td>
                <td style={{
                  fontFamily: 'var(--font-mono)', fontWeight: 800, fontSize: '1.1rem',
                  color: u.riskScore >= 80 ? 'var(--color-critical)' : u.riskScore >= 40 ? 'var(--color-medium)' : 'var(--color-safe)'
                }}>
                  {u.riskScore}/100
                </td>
                <td>{u.warnings} flagged events</td>
                <td>
                  <span className={`severity-badge ${u.riskScore >= 80 ? 'critical' : 'safe'}`}>
                    {u.status}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
