/**
 * SecureAI Shield — Live Threats Stream Page
 * Connects directly to backend WebSocket for live event streaming.
 */

import { useEffect, useState } from 'react';

interface ThreatEvent {
  id: string | number;
  title: string;
  severity: string;
  risk_score: number;
  domain?: string;
  source?: string;
  created_at: string;
}

export default function LiveThreats() {
  const [events, setEvents] = useState<ThreatEvent[]>([]);
  const [wsStatus, setWsStatus] = useState<'connected' | 'connecting' | 'disconnected'>('connecting');

  useEffect(() => {
    const wsUrl = (import.meta.env.VITE_WS_URL || 'ws://localhost:8000') + '/ws/soc';
    let socket: WebSocket;

    try {
      socket = new WebSocket(wsUrl);

      socket.onopen = () => {
        setWsStatus('connected');
      };

      socket.onmessage = (event) => {
        try {
          const data = JSON.parse(event.data);
          if (data.type === 'new_alert' || data.type === 'siem_alert') {
            const raw = data.data || data;
            const newEvent: ThreatEvent = {
              id: raw.id || Date.now(),
              title: raw.title || 'Security Alert',
              severity: raw.severity || 'high',
              risk_score: raw.risk_score || 75,
              domain: raw.domain || raw.ip_address || 'Unknown',
              created_at: raw.created_at || new Date().toISOString(),
            };
            setEvents((prev) => [newEvent, ...prev.slice(0, 50)]);
          }
        } catch {}
      };

      socket.onclose = () => {
        setWsStatus('disconnected');
      };

      socket.onerror = () => {
        setWsStatus('disconnected');
      };
    } catch {
      setWsStatus('disconnected');
    }

    return () => {
      socket?.close();
    };
  }, []);

  return (
    <div className="animate-fade-in">
      <div className="card" style={{ marginBottom: '20px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <div>
            <h2 style={{ fontSize: '1.2rem', fontWeight: 700, margin: 0 }}>⚡ Live Threat Telemetry Stream</h2>
            <p style={{ fontSize: '0.85rem', color: 'var(--text-muted)', margin: '4px 0 0' }}>
              Real-time incoming alerts from Chrome extensions, ML inference, and SIEM webhooks via WebSockets.
            </p>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <span style={{
              width: '10px', height: '10px', borderRadius: '50%',
              background: wsStatus === 'connected' ? 'var(--color-safe)' : 'var(--color-critical)',
              display: 'inline-block',
            }} />
            <span style={{ fontSize: '0.85rem', fontWeight: 600, textTransform: 'capitalize' }}>
              WebSocket {wsStatus}
            </span>
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <span className="card-title">Live Event Feed ({events.length})</span>
          <button className="btn btn-secondary btn-sm" onClick={() => setEvents([])}>Clear Feed</button>
        </div>

        {events.length > 0 ? (
          <table className="data-table">
            <thead>
              <tr>
                <th>Severity</th>
                <th>Threat Event</th>
                <th>Target / Host</th>
                <th>Risk Score</th>
                <th>Timestamp</th>
              </tr>
            </thead>
            <tbody>
              {events.map((ev) => (
                <tr key={ev.id}>
                  <td><span className={`severity-badge ${ev.severity}`}>{ev.severity}</span></td>
                  <td style={{ fontWeight: 600 }}>{ev.title}</td>
                  <td style={{ fontFamily: 'var(--font-mono)' }}>{ev.domain}</td>
                  <td style={{
                    fontFamily: 'var(--font-mono)', fontWeight: 800,
                    color: ev.risk_score >= 80 ? 'var(--color-critical)' : 'var(--color-high)'
                  }}>
                    {ev.risk_score}/100
                  </td>
                  <td style={{ color: 'var(--text-muted)', fontSize: '0.85rem' }}>
                    {new Date(ev.created_at).toLocaleTimeString()}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <div className="loading-overlay" style={{ minHeight: '260px' }}>
            Listening for live events... Trigger an attack on the Simulation page to see it stream here instantly.
          </div>
        )}
      </div>
    </div>
  );
}
