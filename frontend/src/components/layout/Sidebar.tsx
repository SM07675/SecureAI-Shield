/**
 * SecureAI Shield — Sidebar Navigation
 * SOC Monitoring, Campaign Correlation, Extension Hub & AI Copilot navigation.
 */

import React from 'react';
import { useNavigate, useLocation } from 'react-router-dom';

const NAV_SECTIONS = [
  {
    title: 'Operations',
    items: [
      { path: '/', label: 'SOC Command Center', icon: '📊' },
      { path: '/incidents', label: 'Incidents & Campaigns', icon: '📋' },
      { path: '/alerts', label: 'Alerts & Telemetry', icon: '🚨' },
      { path: '/investigation', label: 'Alert Investigation', icon: '🔬' },
    ],
  },
  {
    title: 'Attack Surface & Threat Graph',
    items: [
      { path: '/attack-graph', label: 'Attack Graph Studio', icon: '🕸️' },
      { path: '/extensions', label: 'Browser Extensions', icon: '🧩' },
      { path: '/mitre', label: 'MITRE ATT&CK Matrix', icon: '🎯' },
      { path: '/threat-intelligence', label: 'Threat Intel Feeds', icon: '🔍' },
    ],
  },
  {
    title: 'AI & Autonomous Response',
    items: [
      { path: '/cybergpt', label: 'CyberGPT Copilot', icon: '🤖' },
      { path: '/simulation', label: '12-Step Attack Lab', icon: '⚡' },
      { path: '/ai-analysis', label: 'AI Log Forensics', icon: '📝' },
      { path: '/audit-logs', label: 'Audit Trail', icon: '📜' },
    ],
  },
  {
    title: 'Fleet & Policy',
    items: [
      { path: '/users', label: 'User Posture', icon: '👥' },
      { path: '/devices', label: 'Monitored Endpoints', icon: '💻' },
      { path: '/policies', label: 'Containment Rules', icon: '🛡️' },
      { path: '/settings', label: 'Platform Config', icon: '⚙️' },
    ],
  },
];

export default function Sidebar() {
  const navigate = useNavigate();
  const location = useLocation();

  return (
    <aside className="sidebar">
      <div className="sidebar-brand">
        <div className="shield-icon">🛡️</div>
        <div>
          <h1 style={{ margin: 0, fontSize: '1.05rem', fontWeight: 800 }}>SecureAI Shield</h1>
          <div style={{ fontSize: '0.65rem', color: '#38bdf8', letterSpacing: '0.08em', textTransform: 'uppercase', fontWeight: 700 }}>
            Autonomous SOC Platform
          </div>
        </div>
      </div>

      <nav className="sidebar-nav">
        {NAV_SECTIONS.map((section) => (
          <div key={section.title}>
            <div className="nav-section-title">{section.title}</div>
            {section.items.map((item) => (
              <div
                key={item.path}
                className={`nav-item ${location.pathname === item.path ? 'active' : ''}`}
                onClick={() => navigate(item.path)}
              >
                <span className="icon">{item.icon}</span>
                <span>{item.label}</span>
              </div>
            ))}
          </div>
        ))}
      </nav>

      <div
        style={{
          padding: '14px',
          borderTop: '1px solid var(--border-primary)',
          fontSize: '0.75rem',
          color: 'var(--text-muted)',
          textAlign: 'center',
          background: 'rgba(10, 15, 29, 0.4)',
        }}
      >
        <div style={{ color: '#10b981', fontWeight: 700 }}>● SOC Engine Online</div>
        <div style={{ marginTop: '2px', fontSize: '0.7rem' }}>NVIDIA NIM • Llama 3.2 11B</div>
      </div>
    </aside>
  );
}
