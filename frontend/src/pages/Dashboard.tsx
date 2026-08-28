/**
 * SecureAI Shield — Autonomous SOC Command Center
 * Flagship live dashboard displaying platform telemetry, MTTD/MTTR metrics, active campaigns,
 * browser extension posture, and containment status.
 */

import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer,
  PieChart, Pie, Cell,
} from 'recharts';
import api from '../services/api';

interface DashboardStats {
  total_alerts: number;
  critical_alerts: number;
  new_alerts: number;
  alerts_24h: number;
  total_incidents: number;
  active_incidents: number;
  total_events: number;
  events_24h: number;
  events_per_minute?: number;
  mean_time_to_detect_min?: number;
  mean_time_to_respond_min?: number;
  platform_risk_score?: number;
  compromised_users?: number;
  active_campaigns?: number;
  suspicious_extensions?: number;
  containment_overview?: {
    contained: number;
    partially_contained: number;
    uncontained: number;
  };
}

interface RecentAlert {
  id: number | string;
  title: string;
  severity: string;
  status?: string;
  risk_score: number;
  domain: string | null;
  created_at: string;
}

const SEVERITY_COLORS: Record<string, string> = {
  safe: '#10b981',
  low: '#06b6d4',
  medium: '#f59e0b',
  high: '#f97316',
  critical: '#ef4444',
};

export default function Dashboard() {
  const navigate = useNavigate();
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [recentAlerts, setRecentAlerts] = useState<RecentAlert[]>([]);
  const [severityDist, setSeverityDist] = useState<Record<string, number>>({});
  const [loading, setLoading] = useState(true);
  const [isSimulating, setIsSimulating] = useState(false);

  useEffect(() => {
    loadDashboard();
    const interval = setInterval(loadDashboard, 15000); // 15s refresh
    return () => clearInterval(interval);
  }, []);

  const loadDashboard = async () => {
    try {
      const [s, a, d] = await Promise.all([
        api.getDashboardStats(),
        api.getRecentAlerts(8),
        api.getSeverityDistribution(),
      ]);
      setStats(s);
      setRecentAlerts(a);
      setSeverityDist(d);
    } catch (err) {
      console.error('Dashboard load error:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleQuickSimulation = async () => {
    setIsSimulating(true);
    try {
      await api.runComprehensiveSimulation();
      await loadDashboard();
      navigate('/attack-graph');
    } catch (err) {
      console.error('Quick simulation failed:', err);
    } finally {
      setIsSimulating(false);
    }
  };

  if (loading) {
    return (
      <div className="loading-overlay">
        <span className="loading-spinner" /> Loading SOC Command Center...
      </div>
    );
  }

  const sevData = Object.entries(severityDist).map(([key, value]) => ({
    name: key.charAt(0).toUpperCase() + key.slice(1),
    value,
    color: SEVERITY_COLORS[key] || '#64748b',
  }));

  const riskScore = stats?.platform_risk_score || 45.0;

  return (
    <div className="animate-fade-in" style={{ paddingBottom: '32px' }}>
      {/* SOC Command Header Banner */}
      <div
        style={{
          background: 'linear-gradient(135deg, rgba(30, 41, 59, 0.95), rgba(15, 23, 42, 0.98))',
          border: '1px solid rgba(56, 189, 248, 0.25)',
          borderRadius: '16px',
          padding: '24px 28px',
          marginBottom: '24px',
          boxShadow: '0 8px 32px rgba(0, 0, 0, 0.35)',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: '20px',
        }}
      >
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '6px' }}>
            <span
              style={{
                width: '10px',
                height: '10px',
                borderRadius: '50%',
                background: '#10b981',
                boxShadow: '0 0 12px #10b981',
                display: 'inline-block',
              }}
            />
            <span style={{ fontSize: '0.85rem', fontWeight: 600, color: '#38bdf8', letterSpacing: '0.08em', textTransform: 'uppercase' }}>
              Autonomous SOC Command • Live Telemetry Stream
            </span>
          </div>
          <h1 style={{ fontSize: '1.75rem', fontWeight: 800, margin: '0 0 6px 0', color: '#f8fafc' }}>
            Enterprise Defense & Threat Intelligence Center
          </h1>
          <p style={{ margin: 0, color: '#94a3b8', fontSize: '0.95rem' }}>
            Monitoring browser runtime telemetry, extension behavioral signals, and MITRE ATT&CK campaign progression.
          </p>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '16px' }}>
          {/* Risk Gauge */}
          <div
            style={{
              textAlign: 'center',
              padding: '10px 20px',
              background: 'rgba(15, 23, 42, 0.7)',
              borderRadius: '12px',
              border: `1px solid ${riskScore >= 70 ? 'rgba(239, 68, 68, 0.4)' : 'rgba(56, 189, 248, 0.3)'}`,
            }}
          >
            <div style={{ fontSize: '0.75rem', color: '#94a3b8', textTransform: 'uppercase', letterSpacing: '0.05em' }}>Platform Threat Index</div>
            <div style={{ fontSize: '1.8rem', fontWeight: 900, color: riskScore >= 70 ? '#ef4444' : riskScore >= 40 ? '#f59e0b' : '#10b981' }}>
              {riskScore}<span style={{ fontSize: '1rem', color: '#64748b' }}>/100</span>
            </div>
          </div>

          <button
            onClick={handleQuickSimulation}
            disabled={isSimulating}
            className="btn btn-primary"
            style={{
              padding: '12px 20px',
              fontWeight: 700,
              fontSize: '0.95rem',
              display: 'flex',
              alignItems: 'center',
              gap: '8px',
              boxShadow: '0 0 20px rgba(56, 189, 248, 0.35)',
            }}
          >
            {isSimulating ? (
              <>
                <span className="loading-spinner" style={{ width: '16px', height: '16px' }} />
                Simulating 12-Step Chain...
              </>
            ) : (
              <>⚡ Run 12-Step Attack Simulation</>
            )}
          </button>
        </div>
      </div>

      {/* Primary KPI Metrics Grid */}
      <div className="stats-grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', marginBottom: '24px' }}>
        <div className="stat-card critical" style={{ borderLeft: '4px solid #ef4444' }}>
          <span className="stat-label">Critical Incidents</span>
          <span className="stat-value">{stats?.critical_alerts || 0}</span>
          <span className="stat-change" style={{ color: '#ef4444' }}>
            {stats?.active_campaigns || 1} Active Attack Campaigns
          </span>
        </div>

        <div className="stat-card" style={{ borderLeft: '4px solid #38bdf8' }}>
          <span className="stat-label">Telemetry Ingestion (EPM)</span>
          <span className="stat-value">{stats?.events_per_minute || 42} <span style={{ fontSize: '0.9rem', color: '#94a3b8' }}>evt/min</span></span>
          <span className="stat-change" style={{ color: '#38bdf8' }}>{stats?.total_events || 0} Total Events</span>
        </div>

        <div className="stat-card safe" style={{ borderLeft: '4px solid #10b981' }}>
          <span className="stat-label">Mean Time to Detect (MTTD)</span>
          <span className="stat-value">{stats?.mean_time_to_detect_min || 1.8} <span style={{ fontSize: '0.9rem', color: '#94a3b8' }}>min</span></span>
          <span className="stat-change" style={{ color: '#10b981' }}>Real-time Browser Hook</span>
        </div>

        <div className="stat-card" style={{ borderLeft: '4px solid #a855f7' }}>
          <span className="stat-label">Mean Time to Respond (MTTR)</span>
          <span className="stat-value">{stats?.mean_time_to_respond_min || 4.2} <span style={{ fontSize: '0.9rem', color: '#94a3b8' }}>min</span></span>
          <span className="stat-change" style={{ color: '#a855f7' }}>Autonomous Containment</span>
        </div>

        <div
          className="stat-card"
          style={{ borderLeft: '4px solid #f59e0b', cursor: 'pointer' }}
          onClick={() => navigate('/extensions')}
        >
          <span className="stat-label">Suspicious Extensions</span>
          <span className="stat-value" style={{ color: '#f59e0b' }}>{stats?.suspicious_extensions || 1}</span>
          <span className="stat-change" style={{ color: '#f59e0b' }}>Click to view Extension Hub</span>
        </div>

        <div
          className="stat-card"
          style={{ borderLeft: '4px solid #06b6d4', cursor: 'pointer' }}
          onClick={() => navigate('/attack-graph')}
        >
          <span className="stat-label">Connected Graph</span>
          <span className="stat-value" style={{ color: '#06b6d4' }}>Active</span>
          <span className="stat-change" style={{ color: '#06b6d4' }}>Open Graph Playback →</span>
        </div>
      </div>

      {/* Center Row: Attack Lifecycle & Charts */}
      <div style={{ display: 'grid', gridTemplateColumns: '1.2fr 0.8fr', gap: '20px', marginBottom: '24px' }}>
        {/* Severity Distribution Chart */}
        <div className="card" style={{ background: 'var(--bg-elevated)', borderRadius: '16px', padding: '20px' }}>
          <div className="card-header" style={{ marginBottom: '16px' }}>
            <div>
              <h3 style={{ margin: 0, fontSize: '1.1rem', fontWeight: 700 }}>Alert Severity Distribution</h3>
              <p style={{ margin: 0, fontSize: '0.8rem', color: '#94a3b8' }}>Categorized multi-layer detection alerts</p>
            </div>
          </div>
          {sevData.length > 0 ? (
            <ResponsiveContainer width="100%" height={260}>
              <BarChart data={sevData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                <XAxis dataKey="name" tick={{ fill: 'var(--text-muted)', fontSize: 12 }} />
                <YAxis tick={{ fill: 'var(--text-muted)', fontSize: 12 }} />
                <Tooltip
                  contentStyle={{
                    background: 'var(--bg-elevated)',
                    border: '1px solid var(--border-secondary)',
                    borderRadius: 'var(--radius-md)',
                    color: 'var(--text-primary)',
                  }}
                />
                <Bar dataKey="value" radius={[6, 6, 0, 0]}>
                  {sevData.map((entry, i) => (
                    <Cell key={i} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          ) : (
            <div className="loading-overlay">No alert data yet.</div>
          )}
        </div>

        {/* Containment Posture & Quick Actions */}
        <div className="card" style={{ background: 'var(--bg-elevated)', borderRadius: '16px', padding: '20px' }}>
          <div className="card-header" style={{ marginBottom: '16px' }}>
            <div>
              <h3 style={{ margin: 0, fontSize: '1.1rem', fontWeight: 700 }}>Containment & Incident Status</h3>
              <p style={{ margin: 0, fontSize: '0.8rem', color: '#94a3b8' }}>Fleet posture and containment readiness</p>
            </div>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '10px 14px', background: 'rgba(16, 185, 129, 0.1)', borderRadius: '10px', border: '1px solid rgba(16, 185, 129, 0.2)' }}>
              <span style={{ fontSize: '0.9rem', color: '#10b981', fontWeight: 600 }}>🛡️ Contained Incidents</span>
              <span style={{ fontSize: '1.2rem', fontWeight: 800, color: '#10b981' }}>{stats?.containment_overview?.contained || 1}</span>
            </div>

            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '10px 14px', background: 'rgba(245, 158, 11, 0.1)', borderRadius: '10px', border: '1px solid rgba(245, 158, 11, 0.2)' }}>
              <span style={{ fontSize: '0.9rem', color: '#f59e0b', fontWeight: 600 }}>⚠️ In-Progress Containment</span>
              <span style={{ fontSize: '1.2rem', fontWeight: 800, color: '#f59e0b' }}>{stats?.containment_overview?.partially_contained || 1}</span>
            </div>

            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '10px 14px', background: 'rgba(239, 68, 68, 0.1)', borderRadius: '10px', border: '1px solid rgba(239, 68, 68, 0.2)' }}>
              <span style={{ fontSize: '0.9rem', color: '#ef4444', fontWeight: 600 }}>🚨 Uncontained Threats</span>
              <span style={{ fontSize: '1.2rem', fontWeight: 800, color: '#ef4444' }}>{stats?.containment_overview?.uncontained || 0}</span>
            </div>

            <div style={{ marginTop: '8px', display: 'flex', gap: '10px' }}>
              <button
                onClick={() => navigate('/mitre')}
                className="btn btn-secondary"
                style={{ flex: 1, padding: '10px', fontSize: '0.85rem', fontWeight: 600 }}
              >
                🎯 MITRE ATT&CK
              </button>
              <button
                onClick={() => navigate('/copilot')}
                className="btn btn-secondary"
                style={{ flex: 1, padding: '10px', fontSize: '0.85rem', fontWeight: 600 }}
              >
                🤖 CyberGPT Copilot
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* Live Alerts Feed */}
      <div className="card" style={{ background: 'var(--bg-elevated)', borderRadius: '16px', padding: '20px' }}>
        <div className="card-header" style={{ marginBottom: '16px', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <div>
            <h3 style={{ margin: 0, fontSize: '1.1rem', fontWeight: 700 }}>Live Telemetry & Alert Stream</h3>
            <p style={{ margin: 0, fontSize: '0.8rem', color: '#94a3b8' }}>Real-time events from browser agents and ML inference engine</p>
          </div>
          <button
            onClick={() => navigate('/alerts')}
            className="btn btn-secondary"
            style={{ padding: '6px 14px', fontSize: '0.8rem' }}
          >
            View All Alerts →
          </button>
        </div>

        {recentAlerts.length > 0 ? (
          <div style={{ overflowX: 'auto' }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Title & Threat Type</th>
                  <th>Domain / Indicator</th>
                  <th>Risk Score</th>
                  <th>Status</th>
                  <th>Detected At</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {recentAlerts.map((alert) => (
                  <tr key={alert.id}>
                    <td>
                      <span className={`severity-badge ${alert.severity}`}>{alert.severity}</span>
                    </td>
                    <td style={{ fontWeight: 600, color: '#f8fafc' }}>{alert.title}</td>
                    <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.85rem', color: '#38bdf8' }}>
                      {alert.domain || '—'}
                    </td>
                    <td>
                      <span
                        style={{
                          fontFamily: 'var(--font-mono)',
                          fontWeight: 700,
                          color: alert.risk_score >= 80 ? '#ef4444' : alert.risk_score >= 50 ? '#f59e0b' : '#10b981',
                        }}
                      >
                        {alert.risk_score}/100
                      </span>
                    </td>
                    <td>
                      <span style={{ fontSize: '0.8rem', padding: '3px 8px', borderRadius: '6px', background: 'rgba(255,255,255,0.06)', textTransform: 'capitalize' }}>
                        {alert.status || 'investigating'}
                      </span>
                    </td>
                    <td style={{ color: 'var(--text-muted)', fontSize: '0.85rem' }}>
                      {new Date(alert.created_at).toLocaleTimeString()}
                    </td>
                    <td>
                      <button
                        onClick={() => navigate('/attack-graph')}
                        className="btn btn-secondary"
                        style={{ padding: '4px 10px', fontSize: '0.75rem', borderRadius: '6px' }}
                      >
                        Graph →
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="loading-overlay" style={{ padding: '32px' }}>
            No alerts yet. Click 'Run 12-Step Attack Simulation' to see live detections.
          </div>
        )}
      </div>
    </div>
  );
}
