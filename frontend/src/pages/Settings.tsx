/**
 * SecureAI Shield — Settings Page
 */

import { useState } from 'react';

interface SettingToggle {
  id: string;
  label: string;
  description: string;
  defaultValue: boolean;
}

const SETTINGS: SettingToggle[] = [
  { id: 'security_protection', label: 'Security Protection', description: 'Enable real-time URL and website analysis', defaultValue: true },
  { id: 'threat_intelligence', label: 'Threat Intelligence', description: 'Query external threat intel providers', defaultValue: true },
  { id: 'behavior_monitoring', label: 'Behavior Monitoring', description: 'Track security-relevant user behavior patterns', defaultValue: true },
  { id: 'automatic_blocking', label: 'Automatic Blocking', description: 'Automatically block high-risk websites', defaultValue: false },
  { id: 'simulation_mode', label: 'Simulation Mode', description: 'Enable safe simulation/demonstration features', defaultValue: true },
  { id: 'privacy_mode', label: 'Privacy Mode', description: 'Minimize data collection and transmission', defaultValue: false },
];

export default function Settings() {
  const [values, setValues] = useState<Record<string, boolean>>(
    Object.fromEntries(SETTINGS.map(s => [s.id, s.defaultValue]))
  );

  const toggle = (id: string) => {
    setValues(prev => ({ ...prev, [id]: !prev[id] }));
  };

  return (
    <div className="animate-fade-in">
      <div className="card" style={{ maxWidth: '700px' }}>
        <div className="card-header">
          <span className="card-title">Security Settings</span>
        </div>
        <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
          {SETTINGS.map((setting) => (
            <div key={setting.id} style={{
              display: 'flex', alignItems: 'center', justifyContent: 'space-between',
              padding: '14px 0', borderBottom: '1px solid var(--border-primary)',
            }}>
              <div>
                <div style={{ fontWeight: 600, fontSize: '0.95rem' }}>{setting.label}</div>
                <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)', marginTop: '2px' }}>{setting.description}</div>
              </div>
              <button
                onClick={() => toggle(setting.id)}
                style={{
                  width: '48px', height: '26px', borderRadius: '13px', border: 'none', cursor: 'pointer',
                  background: values[setting.id] ? 'var(--accent-blue)' : 'var(--bg-tertiary)',
                  position: 'relative', transition: 'background var(--transition-fast)',
                  flexShrink: 0,
                }}
              >
                <div style={{
                  width: '20px', height: '20px', borderRadius: '50%', background: 'white',
                  position: 'absolute', top: '3px',
                  left: values[setting.id] ? '25px' : '3px',
                  transition: 'left var(--transition-fast)',
                }} />
              </button>
            </div>
          ))}
        </div>
      </div>

      {/* Privacy Settings */}
      <div className="card" style={{ maxWidth: '700px', marginTop: '16px' }}>
        <div className="card-header">
          <span className="card-title">🔒 Privacy Controls</span>
        </div>
        <div style={{ fontSize: '0.9rem', color: 'var(--text-secondary)', lineHeight: 1.8 }}>
          <p>SecureAI Shield follows privacy-first architecture:</p>
          <ul style={{ paddingLeft: '20px', marginTop: '8px' }}>
            <li>No complete browsing history is stored</li>
            <li>Page content is not uploaded by default</li>
            <li>Only security-relevant signals are transmitted</li>
            <li>Users can disable monitoring at any time</li>
            <li>All analysis data can be deleted on request</li>
          </ul>
        </div>
      </div>
    </div>
  );
}
