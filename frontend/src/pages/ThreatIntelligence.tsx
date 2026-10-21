/**
 * SecureAI Shield — Threat Intelligence Page
 */

import { useState } from 'react';
import api from '../services/api';

interface TIResult {
  indicator: string;
  type: string;
  malicious: boolean;
  confidence: number;
  sources: string[];
  source_count: number;
  provider_results: Array<Record<string, unknown>>;
  errors: string[];
}

export default function ThreatIntelligence() {
  const [indicator, setIndicator] = useState('');
  const [type, setType] = useState('domain');
  const [result, setResult] = useState<TIResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const handleLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!indicator.trim()) return;
    setLoading(true);
    setError('');
    try {
      const data = await api.lookupIndicator(indicator.trim(), type);
      setResult(data);
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Lookup failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="animate-fade-in">
      {/* Lookup Form */}
      <div className="card" style={{ marginBottom: '20px' }}>
        <div className="card-header">
          <span className="card-title">🔍 Indicator Lookup</span>
        </div>
        <form onSubmit={handleLookup} style={{ display: 'flex', gap: '12px', alignItems: 'flex-end' }}>
          <div style={{ flex: 1 }}>
            <label style={{ display: 'block', marginBottom: '6px', fontSize: '0.8rem', color: 'var(--text-muted)' }}>Indicator</label>
            <input className="input" value={indicator} onChange={(e) => setIndicator(e.target.value)}
              placeholder="Enter domain, IP, URL, or hash..." />
          </div>
          <div style={{ width: '150px' }}>
            <label style={{ display: 'block', marginBottom: '6px', fontSize: '0.8rem', color: 'var(--text-muted)' }}>Type</label>
            <select className="input" value={type} onChange={(e) => setType(e.target.value)}>
              <option value="domain">Domain</option>
              <option value="ip">IP Address</option>
              <option value="url">URL</option>
              <option value="hash">File Hash</option>
            </select>
          </div>
          <button type="submit" className="btn btn-primary" disabled={loading} style={{ height: '42px' }}>
            {loading ? <span className="loading-spinner" /> : 'Search'}
          </button>
        </form>
        {error && <div style={{ marginTop: '12px', color: 'var(--color-critical)', fontSize: '0.85rem' }}>{error}</div>}
      </div>

      {/* Results */}
      {result && (
        <div className="card">
          <div className="card-header">
            <span className="card-title">Results for: <span style={{ fontFamily: 'var(--font-mono)' }}>{result.indicator}</span></span>
            <span className={`severity-badge ${result.malicious ? 'critical' : 'safe'}`}>
              {result.malicious ? '⚠ MALICIOUS' : '✓ CLEAN'}
            </span>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '16px', marginBottom: '20px' }}>
            <div className="stat-card">
              <span className="stat-label">Verdict</span>
              <span className="stat-value" style={{
                fontSize: '1.2rem',
                color: result.malicious ? 'var(--color-critical)' : 'var(--color-safe)',
              }}>
                {result.malicious ? 'MALICIOUS' : 'CLEAN'}
              </span>
            </div>
            <div className="stat-card">
              <span className="stat-label">Confidence</span>
              <span className="stat-value" style={{ fontSize: '1.2rem' }}>
                {(result.confidence * 100).toFixed(1)}%
              </span>
            </div>
            <div className="stat-card">
              <span className="stat-label">Sources Checked</span>
              <span className="stat-value" style={{ fontSize: '1.2rem' }}>
                {result.source_count}
              </span>
            </div>
          </div>

          {/* Provider Details */}
          {result.provider_results.length > 0 && (
            <div>
              <h4 style={{ fontSize: '0.9rem', fontWeight: 600, marginBottom: '12px' }}>Provider Results</h4>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                {result.provider_results.map((pr, i) => (
                  <div key={i} style={{
                    padding: '12px',
                    background: 'var(--bg-tertiary)',
                    borderRadius: 'var(--radius-md)',
                    borderLeft: `3px solid ${(pr as any).malicious ? 'var(--color-critical)' : 'var(--color-safe)'}`,
                  }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '4px' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                        <span style={{ fontWeight: 600, textTransform: 'uppercase', fontSize: '0.8rem' }}>{(pr as any).provider}</span>
                        {((pr as any).raw_data?.mode || (pr as any).mode) && (
                          <span
                            style={{
                              fontSize: '0.65rem',
                              padding: '1px 6px',
                              borderRadius: '4px',
                              fontWeight: 800,
                              background: ((pr as any).raw_data?.mode || (pr as any).mode) === 'LIVE' ? 'rgba(34, 197, 94, 0.15)' : 'rgba(234, 179, 8, 0.15)',
                              color: ((pr as any).raw_data?.mode || (pr as any).mode) === 'LIVE' ? '#22c55e' : '#eab308',
                              border: `1px solid ${((pr as any).raw_data?.mode || (pr as any).mode) === 'LIVE' ? 'rgba(34, 197, 94, 0.4)' : 'rgba(234, 179, 8, 0.4)'}`,
                              letterSpacing: '0.05em',
                            }}
                          >
                            {(pr as any).raw_data?.mode || (pr as any).mode}
                          </span>
                        )}
                      </div>
                      <span className={`severity-badge ${(pr as any).malicious ? 'critical' : 'safe'}`} style={{ fontSize: '0.7rem' }}>
                        {(pr as any).malicious ? 'MALICIOUS' : 'CLEAN'}
                      </span>
                    </div>
                    <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                      Confidence: {((pr as any).confidence * 100).toFixed(1)}%
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {result.errors.length > 0 && (
            <div style={{ marginTop: '12px' }}>
              <h4 style={{ fontSize: '0.85rem', color: 'var(--color-medium)', marginBottom: '4px' }}>Notices</h4>
              {result.errors.map((err, i) => (
                <div key={i} style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>• {err}</div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
