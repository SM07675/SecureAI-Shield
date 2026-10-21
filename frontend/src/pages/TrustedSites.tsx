/**
 * SecureAI Shield — Trusted Sites & Identity Providers
 * Section 31 compliant:
 * - Every user manages their own trusted sites (isolated in DB)
 * - Supports Permanent, Session, and Temporary trust
 * - Separate tab for Global Verified Identity Providers and URL Trust Evaluator
 */

import React, { useState, useEffect } from 'react';
import api from '../services/api';

interface UserTrustedSite {
  id: number;
  domain: string;
  trust_type: 'permanent' | 'session' | 'temporary';
  reason: string;
  expires_at: string | null;
  created_at: string;
}

interface VerifiedProvider {
  provider: string;
  registered_domain: string;
  auth_subdomains: string[];
  allowed_submission_domains: string[];
  trust_level: string;
  auth_types: string[];
  is_system_verified: boolean;
}

export default function TrustedSites() {
  const [activeTab, setActiveTab] = useState<'my_sites' | 'verified_idps' | 'evaluator'>('my_sites');

  // Personal Trusted Sites State
  const [mySites, setMySites] = useState<UserTrustedSite[]>([]);
  const [newDomain, setNewDomain] = useState('');
  const [newTrustType, setNewTrustType] = useState<'permanent' | 'session' | 'temporary'>('permanent');
  const [newReason, setNewReason] = useState('');
  const [expiresInHours, setExpiresInHours] = useState(24);
  const [submitting, setSubmitting] = useState(false);

  // Global Verified Providers
  const [verifiedProviders, setVerifiedProviders] = useState<VerifiedProvider[]>([]);

  // Evaluator State
  const [testUrl, setTestUrl] = useState('');
  const [evaluation, setEvaluation] = useState<any | null>(null);
  const [evaluating, setEvaluating] = useState(false);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  useEffect(() => {
    loadData();
  }, []);

  const loadData = async () => {
    setLoading(true);
    setError(null);
    try {
      const [personalRes, globalRes] = await Promise.all([
        api.getMyTrustedSites(),
        api.getTrustedSites().catch(() => ({ verified_identity_providers: [] })),
      ]);
      setMySites(personalRes.trusted_sites || []);
      setVerifiedProviders(globalRes.verified_identity_providers || []);
    } catch (err: any) {
      console.error('Failed to load trusted sites:', err);
      setError(err.response?.data?.detail || 'Failed to load trusted sites.');
    } finally {
      setLoading(false);
    }
  };

  const handleAddPersonalSite = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newDomain.trim()) return;

    try {
      setSubmitting(true);
      setError(null);
      setSuccess(null);
      await api.addMyTrustedSite({
        domain: newDomain.trim().toLowerCase(),
        trust_type: newTrustType,
        reason: newReason.trim() || 'User trusted site',
        expires_in_hours: newTrustType === 'temporary' ? expiresInHours : undefined,
      });
      setSuccess(`Added "${newDomain.trim().toLowerCase()}" to your personal trusted list.`);
      setNewDomain('');
      setNewReason('');
      const res = await api.getMyTrustedSites();
      setMySites(res.trusted_sites || []);
      setTimeout(() => setSuccess(null), 3500);
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Failed to add trusted site');
    } finally {
      setSubmitting(false);
    }
  };

  const handleDeletePersonalSite = async (id: number, domain: string) => {
    if (!window.confirm(`Remove "${domain}" from your trusted sites?`)) return;
    try {
      await api.deleteMyTrustedSite(id);
      setSuccess(`Removed "${domain}" from your trusted sites.`);
      const res = await api.getMyTrustedSites();
      setMySites(res.trusted_sites || []);
      setTimeout(() => setSuccess(null), 3000);
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Failed to remove trusted site');
    }
  };

  const handleEvaluateUrl = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!testUrl.trim()) return;
    try {
      setEvaluating(true);
      const res = await api.evaluateUrlTrust(testUrl.trim());
      setEvaluation(res);
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Failed to evaluate URL trust');
    } finally {
      setEvaluating(false);
    }
  };

  return (
    <div className="page-content">
      {/* Page Header */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.5rem' }}>
        <div>
          <h2 style={{ fontSize: '1.5rem', fontWeight: 800, margin: 0 }}>Trusted Sites Management</h2>
          <p style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', margin: '4px 0 0 0' }}>
            Manage your personal whitelisted domains, view global identity providers, and evaluate trust context
          </p>
        </div>
        <button className="btn btn-secondary btn-sm" onClick={loadData} disabled={loading}>
          {loading ? 'Refreshing...' : '🔄 Refresh'}
        </button>
      </div>

      {/* Tabs */}
      <div style={{ display: 'flex', gap: '8px', borderBottom: '1px solid var(--border-primary)', marginBottom: '1.5rem', paddingBottom: '2px' }}>
        <button
          type="button"
          className={`btn btn-sm ${activeTab === 'my_sites' ? 'btn-primary' : 'btn-secondary'}`}
          onClick={() => setActiveTab('my_sites')}
        >
          My Trusted Sites ({mySites.length})
        </button>
        <button
          type="button"
          className={`btn btn-sm ${activeTab === 'verified_idps' ? 'btn-primary' : 'btn-secondary'}`}
          onClick={() => setActiveTab('verified_idps')}
        >
          Global Verified Identity Providers ({verifiedProviders.length})
        </button>
        <button
          type="button"
          className={`btn btn-sm ${activeTab === 'evaluator' ? 'btn-primary' : 'btn-secondary'}`}
          onClick={() => setActiveTab('evaluator')}
        >
          Trust Evaluator
        </button>
      </div>

      {error && (
        <div className="card" style={{ borderColor: '#ef4444', background: 'rgba(239, 68, 68, 0.1)', padding: '12px 16px', marginBottom: '1.5rem', color: '#fca5a5' }}>
          ⚠️ {error}
        </div>
      )}

      {success && (
        <div className="card" style={{ borderColor: '#22c55e', background: 'rgba(34, 197, 94, 0.1)', padding: '12px 16px', marginBottom: '1.5rem', color: '#86efac' }}>
          ✓ {success}
        </div>
      )}

      {/* TAB 1: My Trusted Sites (Personal Isolation) */}
      {activeTab === 'my_sites' && (
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 2fr', gap: '1.5rem' }}>
          {/* Add Trusted Site Form */}
          <div className="card" style={{ padding: '1.5rem', height: 'fit-content' }}>
            <h3 style={{ fontSize: '1.1rem', fontWeight: 700, margin: '0 0 1rem 0' }}>Add Personal Trusted Site</h3>
            <form onSubmit={handleAddPersonalSite} style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
              <div>
                <label style={{ fontSize: '0.8rem', color: 'var(--text-muted)', display: 'block', marginBottom: '4px' }}>
                  Domain (e.g. corp-portal.internal.net)
                </label>
                <input
                  type="text"
                  className="form-control"
                  placeholder="domain.com"
                  value={newDomain}
                  onChange={(e) => setNewDomain(e.target.value)}
                  required
                />
              </div>

              <div>
                <label style={{ fontSize: '0.8rem', color: 'var(--text-muted)', display: 'block', marginBottom: '4px' }}>
                  Trust Duration (Section 31)
                </label>
                <select
                  className="form-control"
                  value={newTrustType}
                  onChange={(e: any) => setNewTrustType(e.target.value)}
                >
                  <option value="permanent">Permanent Trust</option>
                  <option value="session">Session Trust (Current Active Session)</option>
                  <option value="temporary">Temporary Trust (Time-Limited)</option>
                </select>
              </div>

              {newTrustType === 'temporary' && (
                <div>
                  <label style={{ fontSize: '0.8rem', color: 'var(--text-muted)', display: 'block', marginBottom: '4px' }}>
                    Expires In Hours
                  </label>
                  <input
                    type="number"
                    min="1"
                    max="720"
                    className="form-control"
                    value={expiresInHours}
                    onChange={(e) => setExpiresInHours(Number(e.target.value))}
                  />
                </div>
              )}

              <div>
                <label style={{ fontSize: '0.8rem', color: 'var(--text-muted)', display: 'block', marginBottom: '4px' }}>
                  Reason (Optional)
                </label>
                <input
                  type="text"
                  className="form-control"
                  placeholder="Internal workspace / verified corporate tool"
                  value={newReason}
                  onChange={(e) => setNewReason(e.target.value)}
                />
              </div>

              <button
                type="submit"
                className="btn btn-primary"
                disabled={submitting || !newDomain.trim()}
                style={{ marginTop: '0.5rem', fontWeight: 700 }}
              >
                {submitting ? 'Adding...' : '+ Add to My Trusted Sites'}
              </button>
            </form>
          </div>

          {/* List of Personal Trusted Sites */}
          <div className="card">
            <div style={{ padding: '1.25rem 1.5rem', borderBottom: '1px solid var(--border-primary)' }}>
              <h3 style={{ fontSize: '1.1rem', fontWeight: 700, margin: 0 }}>Your Whitelisted Domains</h3>
              <p style={{ color: 'var(--text-muted)', fontSize: '0.8rem', margin: '2px 0 0 0' }}>
                Websites in this list will receive reputation credits and bypass false positive blocking
              </p>
            </div>

            {mySites.length === 0 ? (
              <div style={{ padding: '3rem', textAlign: 'center', color: 'var(--text-muted)' }}>
                <div style={{ fontSize: '2rem', marginBottom: '0.5rem' }}>✅</div>
                <h4>No personal trusted sites yet</h4>
                <p style={{ fontSize: '0.85rem' }}>Add frequently visited internal tools or domains using the form on the left.</p>
              </div>
            ) : (
              <div className="table-container">
                <table className="table">
                  <thead>
                    <tr>
                      <th>Domain</th>
                      <th>Trust Type</th>
                      <th>Reason</th>
                      <th>Expires</th>
                      <th style={{ textAlign: 'right' }}>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {mySites.map((site) => (
                      <tr key={site.id}>
                        <td>
                          <strong style={{ color: '#86efac' }}>{site.domain}</strong>
                        </td>
                        <td>
                          <span
                            style={{
                              padding: '2px 8px',
                              borderRadius: '4px',
                              background: 'rgba(34, 197, 94, 0.15)',
                              color: '#22c55e',
                              fontSize: '0.75rem',
                              fontWeight: 700,
                              textTransform: 'uppercase',
                            }}
                          >
                            {site.trust_type}
                          </span>
                        </td>
                        <td style={{ fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
                          {site.reason || 'User Approved'}
                        </td>
                        <td style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                          {site.expires_at ? new Date(site.expires_at).toLocaleString() : 'Never'}
                        </td>
                        <td style={{ textAlign: 'right' }}>
                          <button
                            className="btn btn-secondary btn-sm"
                            onClick={() => handleDeletePersonalSite(site.id, site.domain)}
                            style={{ fontSize: '0.75rem', padding: '4px 10px' }}
                          >
                            Remove
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 2: Global Verified Identity Providers */}
      {activeTab === 'verified_idps' && (
        <div className="card">
          <div style={{ padding: '1.25rem 1.5rem', borderBottom: '1px solid var(--border-primary)' }}>
            <h3 style={{ fontSize: '1.1rem', fontWeight: 700, margin: 0 }}>System Verified Identity Providers</h3>
            <p style={{ color: 'var(--text-muted)', fontSize: '0.8rem', margin: '2px 0 0 0' }}>
              Hardened authentication providers recognized by SecureAI Shield (Google, Microsoft, Okta, GitLab, etc.)
            </p>
          </div>

          <div className="table-container">
            <table className="table">
              <thead>
                <tr>
                  <th>Provider</th>
                  <th>Registered Domain</th>
                  <th>Allowed Submission Domains</th>
                  <th>Trust Level</th>
                </tr>
              </thead>
              <tbody>
                {verifiedProviders.map((p, idx) => (
                  <tr key={idx}>
                    <td>
                      <strong style={{ color: 'var(--text-primary)' }}>{p.provider}</strong>
                    </td>
                    <td style={{ color: '#38bdf8', fontFamily: 'monospace', fontSize: '0.85rem' }}>
                      {p.registered_domain}
                    </td>
                    <td style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                      {(p.allowed_submission_domains || []).slice(0, 3).join(', ')}
                    </td>
                    <td>
                      <span className="severity-badge safe">VERIFIED</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 3: URL Trust Evaluator */}
      {activeTab === 'evaluator' && (
        <div className="card" style={{ padding: '1.5rem' }}>
          <h3 style={{ fontSize: '1.1rem', fontWeight: 700, margin: '0 0 0.5rem 0' }}>Evaluate URL Trust Context</h3>
          <p style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', margin: '0 0 1rem 0' }}>
            Simulate how the Pre-Navigation Trust Engine evaluates identity provider subdomains and OAuth2 endpoints.
          </p>

          <form onSubmit={handleEvaluateUrl} style={{ display: 'flex', gap: '8px', marginBottom: '1.5rem' }}>
            <input
              type="text"
              className="form-control"
              placeholder="e.g. https://accounts.google.com/signin/v2"
              value={testUrl}
              onChange={(e) => setTestUrl(e.target.value)}
              style={{ flex: 1, height: '42px' }}
            />
            <button type="submit" className="btn btn-primary" disabled={evaluating || !testUrl.trim()} style={{ height: '42px', padding: '0 1.5rem' }}>
              {evaluating ? 'Evaluating...' : 'Evaluate Trust'}
            </button>
          </form>

          {evaluation && (
            <div style={{ background: 'rgba(15, 23, 42, 0.7)', padding: '1.25rem', borderRadius: '8px', border: '1px solid var(--border-primary)' }}>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '1rem' }}>
                <div>
                  <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>Hostname</div>
                  <div style={{ fontWeight: 700, color: 'var(--text-primary)', marginTop: '2px' }}>{evaluation.hostname}</div>
                </div>
                <div>
                  <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>Trust Level</div>
                  <div style={{ fontWeight: 700, color: evaluation.trust_level === 'VERIFIED' ? '#22c55e' : '#f59e0b', marginTop: '2px' }}>
                    {evaluation.trust_level}
                  </div>
                </div>
                <div>
                  <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>Auth Provider</div>
                  <div style={{ fontWeight: 700, color: 'var(--text-primary)', marginTop: '2px' }}>
                    {evaluation.is_authenticated_provider ? `Yes (${evaluation.provider_name || 'IdP'})` : 'No'}
                  </div>
                </div>
                <div>
                  <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>Cross-Origin Violation</div>
                  <div style={{ fontWeight: 700, color: evaluation.cross_origin_violation ? '#ef4444' : '#22c55e', marginTop: '2px' }}>
                    {evaluation.cross_origin_violation ? 'VIOLATION DETECTED' : 'None (Safe)'}
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
