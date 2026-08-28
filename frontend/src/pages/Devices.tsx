/**
 * SecureAI Shield — Devices & Browser Endpoints Page
 */

import { useState } from 'react';

const SAMPLE_DEVICES = [
  { id: 1, deviceName: 'MacBook Pro 16" (Workstation)', browser: 'Chrome 128 (SecureAI Agent v1.0)', ip: '192.168.1.45', lastSeen: 'Just now', user: 'user-104', status: 'online' },
  { id: 2, deviceName: 'Dell XPS 15 (Dev)', browser: 'Chrome 128 (SecureAI Agent v1.0)', ip: '192.168.1.62', lastSeen: '5m ago', user: 'user-102', status: 'online' },
  { id: 3, deviceName: 'ThinkPad X1 Carbon', browser: 'Brave (SecureAI Agent v1.0)', ip: '192.168.1.88', lastSeen: '2h ago', user: 'user-100', status: 'offline' },
];

export default function Devices() {
  const [devices] = useState(SAMPLE_DEVICES);

  return (
    <div className="animate-fade-in">
      <div className="card" style={{ marginBottom: '20px' }}>
        <div className="card-header">
          <div>
            <h3 style={{ margin: 0, fontSize: '1.1rem', fontWeight: 700 }}>Monitored Browser Devices</h3>
            <p style={{ margin: '4px 0 0', fontSize: '0.85rem', color: 'var(--text-muted)' }}>
              Active Chrome extension endpoints enrolled in SecureAI Shield real-time monitoring.
            </p>
          </div>
        </div>
      </div>

      <div className="card">
        <table className="data-table">
          <thead>
            <tr>
              <th>Device Name</th>
              <th>Browser Agent</th>
              <th>IP Address</th>
              <th>Assigned User</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {devices.map((d) => (
              <tr key={d.id}>
                <td style={{ fontWeight: 600 }}>{d.deviceName}</td>
                <td style={{ fontSize: '0.85rem', color: 'var(--text-secondary)' }}>{d.browser}</td>
                <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.85rem' }}>{d.ip}</td>
                <td>@{d.user}</td>
                <td>
                  <span className={`severity-badge ${d.status === 'online' ? 'safe' : 'low'}`}>
                    ● {d.status}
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
