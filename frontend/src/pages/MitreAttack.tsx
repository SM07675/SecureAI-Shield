/**
 * SecureAI Shield — MITRE ATT&CK Enterprise Matrix
 * Interactive visualization of adversary tactics and techniques mapped directly to platform detections.
 */

import React, { useEffect, useState } from 'react';
import api from '../services/api';

interface MitreEvidence {
  incident_id: number;
  incident_title: string;
  severity: string;
  confidence: number;
  tactic: string;
  timestamp: string;
}

interface MitreTechnique {
  id: string;
  name: string;
  score_impact: number;
  detection: string;
  active_hits: number;
  is_active: boolean;
  evidence: MitreEvidence[];
}

interface MitreTactic {
  tactic_id: string;
  name: string;
  description: string;
  techniques: MitreTechnique[];
}

export default function MitreAttack() {
  const [tactics, setTactics] = useState<MitreTactic[]>([]);
  const [totalHits, setTotalHits] = useState<number>(0);
  const [activeCount, setActiveCount] = useState<number>(0);
  const [selectedTech, setSelectedTech] = useState<MitreTechnique | null>(null);
  const [loading, setLoading] = useState<boolean>(true);

  const loadMatrix = async () => {
    try {
      setLoading(true);
      const data = await api.getMitreMatrix();
      setTactics(data.tactics || []);
      setTotalHits(data.total_technique_detections || 0);
      setActiveCount(data.total_mapped_techniques || 0);
    } catch (err) {
      console.error('Failed to load MITRE matrix:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadMatrix();
  }, []);

  if (loading) {
    return (
      <div className="loading-overlay">
        <span className="loading-spinner" /> Loading MITRE ATT&CK Matrix...
      </div>
    );
  }

  return (
    <div className="animate-fade-in" style={{ paddingBottom: '32px' }}>
      {/* Header Banner */}
      <div
        className="card"
        style={{
          background: 'linear-gradient(135deg, rgba(30, 41, 59, 0.95), rgba(15, 23, 42, 0.98))',
          border: '1px solid rgba(168, 85, 247, 0.25)',
          borderRadius: '16px',
          padding: '24px 28px',
          marginBottom: '24px',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: '16px',
        }}
      >
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '4px' }}>
            <span style={{ fontSize: '0.8rem', fontWeight: 700, color: '#c084fc', letterSpacing: '0.08em', textTransform: 'uppercase' }}>
              Threat Framework Mapping
            </span>
          </div>
          <h1 style={{ fontSize: '1.75rem', fontWeight: 800, margin: '0 0 6px 0', color: '#f8fafc' }}>
            MITRE ATT&CK Matrix & Coverage
          </h1>
          <p style={{ margin: 0, color: '#94a3b8', fontSize: '0.95rem' }}>
            Tactics and techniques linked to live telemetry signals, browser heuristics, and active campaign incidents.
          </p>
        </div>

        <div style={{ display: 'flex', gap: '16px' }}>
          <div style={{ background: 'rgba(15, 23, 42, 0.8)', padding: '8px 16px', borderRadius: '10px', border: '1px solid rgba(255,255,255,0.06)' }}>
            <div style={{ fontSize: '0.75rem', color: '#94a3b8' }}>Active Techniques</div>
            <div style={{ fontSize: '1.4rem', fontWeight: 800, color: '#38bdf8' }}>{activeCount}</div>
          </div>
          <div style={{ background: 'rgba(15, 23, 42, 0.8)', padding: '8px 16px', borderRadius: '10px', border: '1px solid rgba(255,255,255,0.06)' }}>
            <div style={{ fontSize: '0.75rem', color: '#94a3b8' }}>Total Detections</div>
            <div style={{ fontSize: '1.4rem', fontWeight: 800, color: '#a855f7' }}>{totalHits}</div>
          </div>
        </div>
      </div>

      {/* MITRE Matrix Grid Columns */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))',
          gap: '16px',
          alignItems: 'start',
        }}
      >
        {tactics.map((tac) => (
          <div
            key={tac.tactic_id}
            className="card"
            style={{
              background: 'var(--bg-elevated)',
              borderRadius: '14px',
              padding: '16px',
              border: '1px solid var(--border-secondary)',
            }}
          >
            <div style={{ borderBottom: '1px solid var(--border-secondary)', paddingBottom: '10px', marginBottom: '12px' }}>
              <span style={{ fontSize: '0.7rem', fontWeight: 700, color: '#a855f7', textTransform: 'uppercase' }}>
                {tac.tactic_id}
              </span>
              <h3 style={{ margin: '2px 0 0', fontSize: '1rem', fontWeight: 700, color: '#f8fafc' }}>
                {tac.name}
              </h3>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
              {tac.techniques.map((tech) => (
                <div
                  key={tech.id}
                  onClick={() => setSelectedTech(tech)}
                  style={{
                    background: tech.is_active ? 'rgba(239, 68, 68, 0.12)' : 'rgba(15, 23, 42, 0.6)',
                    border: `1px solid ${tech.is_active ? '#ef4444' : 'rgba(255,255,255,0.06)'}`,
                    borderRadius: '8px',
                    padding: '10px 12px',
                    cursor: 'pointer',
                    transition: 'all 0.15s ease',
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span style={{ fontSize: '0.75rem', fontFamily: 'var(--font-mono)', fontWeight: 700, color: tech.is_active ? '#fca5a5' : '#38bdf8' }}>
                      {tech.id}
                    </span>
                    {tech.is_active && (
                      <span
                        style={{
                          background: '#ef4444',
                          color: '#fff',
                          fontSize: '0.65rem',
                          fontWeight: 800,
                          padding: '2px 6px',
                          borderRadius: '4px',
                        }}
                      >
                        {tech.active_hits} HIT{tech.active_hits > 1 ? 'S' : ''}
                      </span>
                    )}
                  </div>
                  <div style={{ fontSize: '0.85rem', fontWeight: 600, color: '#f8fafc', marginTop: '4px' }}>
                    {tech.name}
                  </div>
                  <div style={{ fontSize: '0.7rem', color: '#94a3b8', marginTop: '4px' }}>
                    Sensor: {tech.detection}
                  </div>
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>

      {/* Technique Evidence Modal */}
      {selectedTech && (
        <div
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(0,0,0,0.7)',
            backdropFilter: 'blur(4px)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 1000,
            padding: '20px',
          }}
          onClick={() => setSelectedTech(null)}
        >
          <div
            style={{
              background: '#0f172a',
              border: '1px solid #334155',
              borderRadius: '16px',
              maxWidth: '560px',
              width: '100%',
              padding: '24px',
              boxShadow: '0 20px 40px rgba(0,0,0,0.6)',
            }}
            onClick={(e) => e.stopPropagation()}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '14px' }}>
              <div>
                <span style={{ fontSize: '0.75rem', fontWeight: 700, color: '#38bdf8', textTransform: 'uppercase' }}>
                  {selectedTech.id} Details
                </span>
                <h2 style={{ margin: '2px 0', fontSize: '1.25rem', fontWeight: 800, color: '#f8fafc' }}>
                  {selectedTech.name}
                </h2>
              </div>
              <button
                onClick={() => setSelectedTech(null)}
                style={{ background: 'none', border: 'none', color: '#94a3b8', fontSize: '1.5rem', cursor: 'pointer' }}
              >
                ✕
              </button>
            </div>

            <div style={{ marginBottom: '16px' }}>
              <div style={{ fontSize: '0.85rem', color: '#94a3b8' }}>Detection Engine:</div>
              <div style={{ fontSize: '0.9rem', color: '#f8fafc', fontWeight: 600 }}>{selectedTech.detection}</div>
            </div>

            <div style={{ marginBottom: '16px' }}>
              <span style={{ fontSize: '0.75rem', fontWeight: 700, color: '#94a3b8', textTransform: 'uppercase' }}>
                Correlated Incidents & Detections:
              </span>
              <div style={{ marginTop: '8px', display: 'flex', flexDirection: 'column', gap: '8px', maxHeight: '200px', overflowY: 'auto' }}>
                {selectedTech.evidence && selectedTech.evidence.length > 0 ? (
                  selectedTech.evidence.map((ev, idx) => (
                    <div
                      key={idx}
                      style={{
                        background: 'rgba(15, 23, 42, 0.8)',
                        border: '1px solid rgba(255,255,255,0.08)',
                        borderRadius: '8px',
                        padding: '8px 12px',
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <span style={{ fontSize: '0.85rem', fontWeight: 700, color: '#f8fafc' }}>
                          Incident #{ev.incident_id}
                        </span>
                        <span className={`severity-badge ${ev.severity}`} style={{ fontSize: '0.7rem' }}>
                          {ev.severity}
                        </span>
                      </div>
                      <div style={{ fontSize: '0.8rem', color: '#94a3b8', marginTop: '2px' }}>
                        {ev.incident_title}
                      </div>
                      <div style={{ fontSize: '0.7rem', color: '#64748b', marginTop: '4px' }}>
                        Confidence: {(ev.confidence * 100).toFixed(0)}% • {new Date(ev.timestamp).toLocaleTimeString()}
                      </div>
                    </div>
                  ))
                ) : (
                  <div style={{ color: '#64748b', fontSize: '0.85rem', padding: '8px' }}>
                    No active detections recorded for this technique yet.
                  </div>
                )}
              </div>
            </div>

            <button
              onClick={() => setSelectedTech(null)}
              className="btn btn-primary"
              style={{ width: '100%', padding: '10px', fontWeight: 700 }}
            >
              Close Inspector
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
