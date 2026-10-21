/**
 * SecureAI Shield — User Attack History Page
 * Section 30 compliant:
 * Shows historical security activity with filters:
 * - Today / 7 days / 30 days
 * - Severity
 * - Attack type
 * - Allowed / Warned / Blocked
 */

import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import api from '../services/api';

interface HistoryItem {
  id: number;
  scan_id: string;
  domain: string;
  url: string;
  risk_score: number;
  severity: string;
  decision: string;
  action: string;
  is_blocked: boolean;
  attack_category: string;
  created_at: string;
}

export default function AttackHistory() {
  const navigate = useNavigate();
  const [history, setHistory] = useState<HistoryItem[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Filters
  const [timeframe, setTimeframe] = useState('7d');
  const [severity, setSeverity] = useState('');
  const [attackType, setAttackType] = useState('');
  const [actionFilter, setActionFilter] = useState('');

  const fetchHistory = async () => {
    try {
      setLoading(true);
      setError(null);
      const params: any = { timeframe };
      if (severity) params.severity = severity;
      if (attackType) params.attack_type = attackType;
      if (actionFilter) params.action = actionFilter;

      const data = await api.getMyHistory(params);
      setHistory(data.history || []);
      setTotal(data.total || 0);
    } catch (err: any) {
      console.error('Failed to load attack history:', err);
      setError(err.response?.data?.detail || 'Unable to load security history.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchHistory();
  }, [timeframe, severity, attackType, actionFilter]);

  const getActionBadge = (item: HistoryItem) => {
    if (item.is_blocked || item.action === 'BLOCK') {
      return <span style={{ color: '#ef4444', fontWeight: 700 }}>🛑 Blocked</span>;
    }
    if (item.action === 'WARN' || item.decision === 'SUSPICIOUS') {
      return <span style={{ color: '#f59e0b', fontWeight: 700 }}>⚠️ Warned</span>;
    }
    return <span style={{ color: '#10b981', fontWeight: 600 }}>✓ Allowed</span>;
  };

  return (
    <div className="page-content">
      {/* Header */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.5rem' }}>
        <div>
          <h2 style={{ fontSize: '1.5rem', fontWeight: 800, margin: 0 }}>Attack History & Timeline</h2>
          <p style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', margin: '4px 0 0 0' }}>
            Chronological log of threats, warnings, and safe navigations evaluated across your sessions
          </p>
        </div>
      </div>

      {/* Filter Bar */}
      <div className="card" style={{ padding: '1.25rem', marginBottom: '1.5rem' }}>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '1rem', alignItems: 'center', justifyContent: 'space-between' }}>
          {/* Timeframe */}
          <div style={{ display: 'flex', gap: '6px' }}>
            {[
              { label: 'Today', val: 'today' },
              { label: '7 Days', val: '7d' },
              { label: '30 Days', val: '30d' },
              { label: 'All History', val: 'all' },
            ].map((t) => (
              <button
                key={t.val}
                type="button"
                className={`btn btn-sm ${timeframe === t.val ? 'btn-primary' : 'btn-secondary'}`}
                onClick={() => setTimeframe(t.val)}
              >
                {t.label}
              </button>
            ))}
          </div>

          {/* Dropdown Filters */}
          <div style={{ display: 'flex', gap: '8px' }}>
            <select
              className="form-control"
              value={severity}
              onChange={(e) => setSeverity(e.target.value)}
              style={{ height: '38px', fontSize: '0.85rem' }}
            >
              <option value="">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="safe">Safe</option>
            </select>

            <select
              className="form-control"
              value={actionFilter}
              onChange={(e) => setActionFilter(e.target.value)}
              style={{ height: '38px', fontSize: '0.85rem' }}
            >
              <option value="">All Actions</option>
              <option value="BLOCK">Blocked</option>
              <option value="WARN">Warned</option>
              <option value="ALLOW">Allowed</option>
            </select>
          </div>
        </div>
      </div>

      {loading ? (
        <div className="card" style={{ padding: '3rem', textAlign: 'center' }}>
          <div style={{ fontSize: '2rem', marginBottom: '1rem', animation: 'spin 2s linear infinite' }}>📜</div>
          <h4 style={{ color: 'var(--text-secondary)' }}>Loading security history...</h4>
        </div>
      ) : error ? (
        <div className="card" style={{ padding: '2rem', textAlign: 'center', borderColor: '#ef4444' }}>
          <h4 style={{ color: '#ef4444' }}>{error}</h4>
          <button className="btn btn-primary btn-sm" onClick={fetchHistory} style={{ marginTop: '1rem' }}>
            Retry
          </button>
        </div>
      ) : history.length === 0 ? (
        <div className="card" style={{ padding: '3.5rem 1.5rem', textAlign: 'center' }}>
          <div style={{ fontSize: '2.5rem', marginBottom: '0.75rem' }}>🛡️</div>
          <h3 style={{ color: 'var(--text-primary)', marginBottom: '0.5rem' }}>No Historical Records</h3>
          <p style={{ color: 'var(--text-secondary)', fontSize: '0.9rem', maxWidth: '440px', margin: '0 auto' }}>
            No security activity found for the selected timeframe. As you navigate and scan websites, records will be logged here.
          </p>
        </div>
      ) : (
        <div className="card">
          <div className="table-container">
            <table className="table">
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Target Domain</th>
                  <th>Attack Category</th>
                  <th>Risk Score</th>
                  <th>Action</th>
                  <th style={{ textAlign: 'right' }}>Audit</th>
                </tr>
              </thead>
              <tbody>
                {history.map((item) => (
                  <tr
                    key={item.id}
                    onClick={() => navigate(`/scans/${item.scan_id}`)}
                    style={{ cursor: 'pointer' }}
                  >
                    <td style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>
                      {item.created_at ? new Date(item.created_at).toLocaleString() : '-'}
                    </td>
                    <td>
                      <strong style={{ color: 'var(--text-primary)' }}>{item.domain}</strong>
                    </td>
                    <td>
                      <span
                        style={{
                          padding: '2px 8px',
                          borderRadius: '4px',
                          background: item.attack_category !== 'Clean / Benign' && item.attack_category !== 'None' ? 'rgba(239, 68, 68, 0.2)' : 'rgba(34, 197, 94, 0.1)',
                          color: item.attack_category !== 'Clean / Benign' && item.attack_category !== 'None' ? '#fca5a5' : '#86efac',
                          fontSize: '0.75rem',
                          fontWeight: 700,
                        }}
                      >
                        {item.attack_category || 'Clean / Benign'}
                      </span>
                    </td>
                    <td>
                      <span style={{ fontWeight: 800, color: item.risk_score >= 76 ? '#ef4444' : item.risk_score >= 41 ? '#f59e0b' : '#10b981' }}>
                        {item.risk_score}
                      </span>
                      <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}> / 100</span>
                    </td>
                    <td>{getActionBadge(item)}</td>
                    <td style={{ textAlign: 'right' }}>
                      <button
                        className="btn btn-secondary btn-sm"
                        onClick={(e) => {
                          e.stopPropagation();
                          navigate(`/scans/${item.scan_id}`);
                        }}
                        style={{ fontSize: '0.75rem', padding: '4px 10px' }}
                      >
                        Details →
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
