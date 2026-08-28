/**
 * SecureAI Shield — Security Response Policies Page
 */

import { useState } from 'react';

interface PolicyItem {
  id: number;
  name: string;
  condition: string;
  actions: string[];
  active: boolean;
}

const INITIAL_POLICIES: PolicyItem[] = [
  {
    id: 1,
    name: 'Auto-Contain Critical Phishing',
    condition: 'IF Risk Score >= 85 AND Severity = CRITICAL',
    actions: ['Block Browser Navigation', 'Add Domain to Blocklist', 'Create Critical Incident', 'Notify SOC Analyst'],
    active: true,
  },
  {
    id: 2,
    name: 'High Threat Warning & Review',
    condition: 'IF Risk Score >= 60 AND Threat Intel = MALICIOUS',
    actions: ['Show Browser Warning', 'Create Alert', 'Notify SOC Analyst'],
    active: true,
  },
  {
    id: 3,
    name: 'Behavioral Anomaly Response',
    condition: 'IF Isolation Forest Anomaly Score >= 40',
    actions: ['Create Investigation Alert', 'Trigger User MFA', 'Request Analyst Review'],
    active: true,
  },
];

export default function Policies() {
  const [policies, setPolicies] = useState<PolicyItem[]>(INITIAL_POLICIES);

  const togglePolicy = (id: number) => {
    setPolicies((prev) =>
      prev.map((p) => (p.id === id ? { ...p, active: !p.active } : p))
    );
  };

  return (
    <div className="animate-fade-in">
      <div className="card" style={{ marginBottom: '20px' }}>
        <div className="card-header">
          <div>
            <h3 style={{ margin: 0, fontSize: '1.1rem', fontWeight: 700 }}>Autonomous Incident Response Policies</h3>
            <p style={{ margin: '4px 0 0', fontSize: '0.85rem', color: 'var(--text-muted)' }}>
              Configure rule-based automated actions executed immediately upon threat detection.
            </p>
          </div>
          <button className="btn btn-primary btn-sm">+ New Policy</button>
        </div>
      </div>

      <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
        {policies.map((p) => (
          <div key={p.id} className="card" style={{ borderLeft: p.active ? '4px solid var(--accent-blue)' : '4px solid #475569' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '10px' }}>
              <div>
                <span style={{ fontSize: '0.75rem', fontWeight: 700, color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                  Policy #{p.id}
                </span>
                <h4 style={{ fontSize: '1.05rem', fontWeight: 700, margin: '2px 0 6px' }}>{p.name}</h4>
              </div>
              <button
                onClick={() => togglePolicy(p.id)}
                className={`btn btn-sm ${p.active ? 'btn-primary' : 'btn-secondary'}`}
              >
                {p.active ? 'Active' : 'Disabled'}
              </button>
            </div>

            <div style={{
              background: 'var(--bg-tertiary)',
              padding: '10px 14px',
              borderRadius: '6px',
              fontFamily: 'var(--font-mono)',
              fontSize: '0.85rem',
              color: '#38bdf8',
              marginBottom: '12px',
            }}>
              {p.condition}
            </div>

            <div>
              <span style={{ fontSize: '0.8rem', color: 'var(--text-muted)', fontWeight: 600 }}>THEN EXECUTE ACTIONS:</span>
              <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', marginTop: '6px' }}>
                {p.actions.map((act, i) => (
                  <span key={i} style={{
                    fontSize: '0.8rem',
                    background: 'rgba(34, 197, 94, 0.15)',
                    color: '#22c55e',
                    border: '1px solid rgba(34, 197, 94, 0.3)',
                    padding: '3px 8px',
                    borderRadius: '4px',
                    fontWeight: 500,
                  }}>
                    ✓ {act}
                  </span>
                ))}
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
