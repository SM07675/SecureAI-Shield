/**
 * SecureAI Shield — Autonomous SOC Attack Simulation Studio
 * Demonstrates the complete 12-step attack lifecycle:
 * Telemetry Ingest -> DOM Scan -> Rule Engine -> XGBoost ML -> Threat Intel -> Correlation -> Attack Graph -> MITRE ATT&CK -> CyberGPT -> Containment.
 */

import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import api from '../services/api';

interface StepProgress {
  step: number;
  title: string;
  desc: string;
  status: string;
}

interface SimResult {
  scenario: string;
  event_id: string;
  severity: string;
  risk_score: number;
  incident_id?: number;
  campaign_id?: string;
  steps?: StepProgress[];
  details: Record<string, unknown>;
  pipeline_results: Record<string, unknown>;
  response_actions: string[];
  message: string;
}

const GRANULAR_SCENARIOS = [
  { id: 'phishing', name: 'Spearphishing & Login Lookalike', icon: '🎣', severity: 'critical', description: 'Simulate high-risk domain navigation with DOM credential harvesting' },
  { id: 'malicious_ip', name: 'C2 Infrastructure Beaconing', icon: '📡', severity: 'high', description: 'Simulate outbound telemetry connection to bulletproof hosting IP' },
  { id: 'credential_theft', name: 'DOM Password Interception', icon: '🔐', severity: 'critical', description: 'Simulate keylogger content-script intercepting password field' },
  { id: 'suspicious_download', name: 'Unverified Extension Ingestion', icon: '🧩', severity: 'high', description: 'Simulate rogue extension install requesting <all_urls> permissions' },
];

export default function Simulation() {
  const navigate = useNavigate();
  const [results, setResults] = useState<SimResult[]>([]);
  const [runningScenario, setRunningScenario] = useState('');
  const [comprehensiveResult, setComprehensiveResult] = useState<SimResult | null>(null);

  const runComprehensive = async () => {
    setRunningScenario('comprehensive');
    try {
      const result = await api.runComprehensiveSimulation();
      setComprehensiveResult(result);
      setResults((prev) => [result, ...prev]);
    } catch (err) {
      console.error('Comprehensive simulation failed:', err);
    } finally {
      setRunningScenario('');
    }
  };

  const runSingle = async (scenarioId: string) => {
    setRunningScenario(scenarioId);
    try {
      const result = await api.runSimulation(scenarioId);
      setResults((prev) => [result, ...prev]);
    } catch (err) {
      console.error('Simulation error:', err);
    } finally {
      setRunningScenario('');
    }
  };

  return (
    <div className="animate-fade-in" style={{ paddingBottom: '32px' }}>
      {/* Flagship Hero Card: 12-Step Full Attack Lifecycle */}
      <div
        className="card"
        style={{
          background: 'linear-gradient(135deg, rgba(30, 41, 59, 0.95), rgba(15, 23, 42, 0.98))',
          border: '1px solid rgba(56, 189, 248, 0.35)',
          borderRadius: '18px',
          padding: '28px',
          marginBottom: '24px',
          boxShadow: '0 10px 40px rgba(0, 0, 0, 0.4)',
        }}
      >
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '20px', marginBottom: '20px' }}>
          <div>
            <span style={{ fontSize: '0.8rem', fontWeight: 700, color: '#38bdf8', letterSpacing: '0.08em', textTransform: 'uppercase' }}>
              Flagship Hackathon Demonstration
            </span>
            <h2 style={{ fontSize: '1.8rem', fontWeight: 900, margin: '4px 0 8px', color: '#f8fafc' }}>
              12-Step Full Attack Lifecycle Simulator
            </h2>
            <p style={{ margin: 0, color: '#94a3b8', fontSize: '0.95rem', maxWidth: '750px' }}>
              Executes a complete end-to-end cyber attack scenario: Rogue Extension Activation → Phishing Navigation → DOM Credential Interception → Threat Intel C2 Match → Campaign Alert Correlation → ReactFlow Attack Graph Construction → MITRE ATT&CK Matrix Mapping → CyberGPT Reasoning → Autonomous Containment.
            </p>
          </div>

          <button
            onClick={runComprehensive}
            disabled={!!runningScenario}
            className="btn btn-primary"
            style={{
              padding: '14px 28px',
              fontSize: '1rem',
              fontWeight: 800,
              boxShadow: '0 0 25px rgba(56, 189, 248, 0.4)',
              display: 'flex',
              alignItems: 'center',
              gap: '10px',
            }}
          >
            {runningScenario === 'comprehensive' ? (
              <>
                <span className="loading-spinner" /> Executing 12-Step Pipeline...
              </>
            ) : (
              <>⚡ Launch 12-Step Attack Lifecycle</>
            )}
          </button>
        </div>

        {/* 12-Step Stepper Display (when run) */}
        {comprehensiveResult?.steps && (
          <div style={{ marginTop: '24px', paddingTop: '20px', borderTop: '1px solid var(--border-secondary)' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
              <span style={{ fontSize: '0.9rem', fontWeight: 700, color: '#10b981' }}>
                ✓ Execution Complete: Incident #{comprehensiveResult.incident_id} Spawned
              </span>
              <div style={{ display: 'flex', gap: '10px' }}>
                <button
                  onClick={() => navigate('/attack-graph')}
                  className="btn btn-primary"
                  style={{ padding: '6px 14px', fontSize: '0.8rem', fontWeight: 700 }}
                >
                  🌐 View Attack Graph →
                </button>
                <button
                  onClick={() => navigate('/incidents')}
                  className="btn btn-secondary"
                  style={{ padding: '6px 14px', fontSize: '0.8rem' }}
                >
                  📋 View Incidents →
                </button>
                <button
                  onClick={() => navigate('/mitre')}
                  className="btn btn-secondary"
                  style={{ padding: '6px 14px', fontSize: '0.8rem' }}
                >
                  🎯 MITRE Matrix →
                </button>
              </div>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '10px' }}>
              {comprehensiveResult.steps.map((st) => (
                <div
                  key={st.step}
                  style={{
                    background: 'rgba(15, 23, 42, 0.8)',
                    border: '1px solid rgba(16, 185, 129, 0.3)',
                    borderRadius: '10px',
                    padding: '10px 12px',
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '4px' }}>
                    <span style={{ fontSize: '0.7rem', fontWeight: 800, color: '#38bdf8' }}>STEP {st.step}</span>
                    <span style={{ color: '#10b981', fontSize: '0.75rem', fontWeight: 700 }}>✓ PASS</span>
                  </div>
                  <div style={{ fontSize: '0.85rem', fontWeight: 700, color: '#f8fafc' }}>{st.title}</div>
                  <div style={{ fontSize: '0.75rem', color: '#94a3b8', marginTop: '4px' }}>{st.desc}</div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Individual Granular Scenario Cards */}
      <h3 style={{ fontSize: '1.2rem', fontWeight: 800, color: '#f8fafc', marginBottom: '14px' }}>
        Granular Attack Scenarios
      </h3>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '16px', marginBottom: '24px' }}>
        {GRANULAR_SCENARIOS.map((sc) => (
          <div key={sc.id} className="card" style={{ background: 'var(--bg-elevated)', borderRadius: '14px', padding: '18px' }}>
            <div style={{ display: 'flex', gap: '14px' }}>
              <div
                style={{
                  width: '44px',
                  height: '44px',
                  borderRadius: '10px',
                  background: 'rgba(15, 23, 42, 0.8)',
                  border: '1px solid rgba(255,255,255,0.06)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  fontSize: '1.4rem',
                  flexShrink: 0,
                }}
              >
                {sc.icon}
              </div>
              <div style={{ flex: 1 }}>
                <h4 style={{ margin: '0 0 4px', fontSize: '0.95rem', fontWeight: 700, color: '#f8fafc' }}>{sc.name}</h4>
                <p style={{ margin: '0 0 12px', fontSize: '0.8rem', color: '#94a3b8' }}>{sc.description}</p>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span className={`severity-badge ${sc.severity}`} style={{ fontSize: '0.7rem' }}>
                    {sc.severity}
                  </span>
                  <button
                    onClick={() => runSingle(sc.id)}
                    disabled={!!runningScenario}
                    className="btn btn-secondary"
                    style={{ padding: '4px 12px', fontSize: '0.8rem', fontWeight: 600 }}
                  >
                    {runningScenario === sc.id ? 'Running...' : 'Trigger Scenario'}
                  </button>
                </div>
              </div>
            </div>
          </div>
        ))}
      </div>

      {/* Live Simulation History */}
      {results.length > 0 && (
        <div className="card" style={{ background: 'var(--bg-elevated)', borderRadius: '16px', padding: '20px' }}>
          <div className="card-header" style={{ marginBottom: '14px', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span style={{ fontSize: '1.1rem', fontWeight: 700 }}>Simulation Log History ({results.length})</span>
            <button onClick={() => setResults([])} className="btn btn-secondary" style={{ padding: '4px 12px', fontSize: '0.8rem' }}>
              Clear Log
            </button>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
            {results.map((res, i) => (
              <div
                key={i}
                style={{
                  background: 'rgba(15, 23, 42, 0.7)',
                  border: '1px solid rgba(255,255,255,0.06)',
                  borderLeft: `4px solid ${res.severity === 'critical' ? '#ef4444' : '#f59e0b'}`,
                  borderRadius: '10px',
                  padding: '14px 16px',
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '6px' }}>
                  <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
                    <span className={`severity-badge ${res.severity}`}>{res.severity}</span>
                    <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.8rem', color: '#94a3b8' }}>
                      {res.event_id}
                    </span>
                  </div>
                  <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 800, color: '#ef4444' }}>
                    Score: {res.risk_score}/100
                  </span>
                </div>
                <div style={{ fontSize: '0.9rem', fontWeight: 600, color: '#f8fafc', marginBottom: '6px' }}>
                  {res.message}
                </div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
                  {res.response_actions.map((act, j) => (
                    <span key={j} style={{ fontSize: '0.75rem', color: '#10b981', background: 'rgba(16, 185, 129, 0.1)', padding: '2px 8px', borderRadius: '4px' }}>
                      {act}
                    </span>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
