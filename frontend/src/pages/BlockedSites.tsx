/**
 * SecureAI Shield — User Blocked Sites Page
 * Section 32 compliant:
 * Shows Domain, Reason, Risk Score, Attack Type, Date Blocked, and Unblock Action.
 * User-isolated data model strictly loaded from /api/me/blocked-sites.
 */

import React, { useState, useEffect } from 'react';
import api from '../services/api';

interface BlockedItem {
  id: number;
  domain: string;
  reason: string;
  risk_score: number;
  attack_category: string;
  created_at: string;
}

export default function BlockedSites() {
  const [blocked, setBlocked] = useState<BlockedItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);

  useEffect(() => {
    fetchBlockedSites();
  }, []);

  const fetchBlockedSites = async () => {
    try {
      setLoading(true);
      setError(null);
      const data = await api.getMyBlockedSites();
      setBlocked(data.blocked_sites || []);
    } catch (err: any) {
      console.error('Failed to load blocked sites:', err);
      setError(err.response?.data?.detail || 'Unable to load blocked sites list.');
    } finally {
      setLoading(false);
    }
  };

  const handleUnblock = async (id: number, domain: string) => {
    if (!window.confirm(`Are you sure you want to unblock "${domain}"?`)) return;

    try {
      await api.unblockMySite(id);
      setActionMsg(`Successfully unblocked ${domain}`);
      fetchBlockedSites();
      setTimeout(() => setActionMsg(null), 3000);
    } catch (err: any) {
      alert(err.response?.data?.detail || 'Failed to unblock site');
    }
  };

  return (
    <div className="page-content">
      {/* Header */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.5rem' }}>
        <div>
          <h2 style={{ fontSize: '1.5rem', fontWeight: 800, margin: 0 }}>Blocked Sites</h2>
          <p style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', margin: '4px 0 0 0' }}>
            Websites automatically or manually blocked to protect your credentials and endpoint security
          </p>
        </div>
      </div>

      {actionMsg && (
        <div className="card" style={{ background: 'rgba(34, 197, 94, 0.15)', borderColor: '#22c55e', color: '#86efac', padding: '10px 16px', marginBottom: '1.5rem', fontSize: '0.85rem' }}>
          ✓ {actionMsg}
        </div>
      )}

      {loading ? (
        <div className="card" style={{ padding: '3rem', textAlign: 'center' }}>
          <div style={{ fontSize: '2rem', marginBottom: '1rem', animation: 'spin 2s linear infinite' }}>🚫</div>
          <h4 style={{ color: 'var(--text-secondary)' }}>Loading blocked domains...</h4>
        </div>
      ) : error ? (
        <div className="card" style={{ padding: '2rem', textAlign: 'center', borderColor: '#ef4444' }}>
          <h4 style={{ color: '#ef4444' }}>{error}</h4>
          <button className="btn btn-primary btn-sm" onClick={fetchBlockedSites} style={{ marginTop: '1rem' }}>
            Retry
          </button>
        </div>
      ) : blocked.length === 0 ? (
        <div className="card" style={{ padding: '3.5rem 1.5rem', textAlign: 'center' }}>
          <div style={{ fontSize: '2.5rem', marginBottom: '0.75rem' }}>🛡️</div>
          <h3 style={{ color: 'var(--text-primary)', marginBottom: '0.5rem' }}>No Blocked Sites</h3>
          <p style={{ color: 'var(--text-secondary)', fontSize: '0.9rem', maxWidth: '460px', margin: '0 auto' }}>
            Your blocked sites list is clean. Any critical phishing or malicious domain detected during browsing will be listed here.
          </p>
        </div>
      ) : (
        <div className="card">
          <div className="table-container">
            <table className="table">
              <thead>
                <tr>
                  <th>Domain</th>
                  <th>Reason</th>
                  <th>Risk Score</th>
                  <th>Attack Type</th>
                  <th>Date Blocked</th>
                  <th style={{ textAlign: 'right' }}>Action</th>
                </tr>
              </thead>
              <tbody>
                {blocked.map((item) => (
                  <tr key={item.id}>
                    <td>
                      <strong style={{ color: '#fca5a5' }}>{item.domain}</strong>
                    </td>
                    <td style={{ fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
                      {item.reason}
                    </td>
                    <td>
                      <span style={{ fontWeight: 800, color: '#ef4444' }}>
                        {item.risk_score} / 100
                      </span>
                    </td>
                    <td>
                      <span
                        style={{
                          padding: '2px 8px',
                          borderRadius: '4px',
                          background: 'rgba(239, 68, 68, 0.2)',
                          color: '#fca5a5',
                          fontSize: '0.75rem',
                          fontWeight: 700,
                        }}
                      >
                        {item.attack_category}
                      </span>
                    </td>
                    <td style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                      {item.created_at ? new Date(item.created_at).toLocaleDateString() : '-'}
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      <button
                        className="btn btn-secondary btn-sm"
                        onClick={() => handleUnblock(item.id, item.domain)}
                        style={{ fontSize: '0.75rem', padding: '4px 10px' }}
                      >
                        Unblock
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
