/**
 * SecureAI Shield — Website Scans Page
 * Displays user's isolated website scans with filters, search, and pagination.
 * Section 11, 30, 40 compliant.
 */

import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import api from '../services/api';

interface ScanItem {
  id: number;
  scan_id: string;
  url: string;
  sanitized_url: string;
  domain: string;
  risk_score: number;
  severity: string;
  decision: string;
  action: string;
  is_blocked: boolean;
  attack_category: string;
  confidence: number;
  status: string;
  scan_duration_ms: number;
  created_at: string;
}

export default function WebsiteScans() {
  const navigate = useNavigate();
  const [scans, setScans] = useState<ScanItem[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Filters
  const [timeframe, setTimeframe] = useState('all');
  const [severity, setSeverity] = useState('');
  const [decision, setDecision] = useState('');
  const [searchTerm, setSearchTerm] = useState('');
  const [page, setPage] = useState(0);
  const pageSize = 20;

  const fetchScans = async () => {
    try {
      setLoading(true);
      setError(null);
      const params: any = {
        timeframe,
        limit: pageSize,
        offset: page * pageSize,
      };
      if (severity) params.severity = severity;
      if (decision) params.decision = decision;
      if (searchTerm.trim()) params.search = searchTerm.trim();

      const res = await api.getMyScans(params);
      setScans(res.items || []);
      setTotal(res.total || 0);
    } catch (err: any) {
      console.error('Failed to fetch scans:', err);
      setError(err.response?.data?.detail || 'Unable to load your website scan history.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchScans();
  }, [timeframe, severity, decision, page]);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setPage(0);
    fetchScans();
  };

  const getSeverityBadgeClass = (sev: string) => {
    const s = sev.toLowerCase();
    if (s === 'safe') return 'severity-badge safe';
    if (s === 'low') return 'severity-badge low';
    if (s === 'medium') return 'severity-badge medium';
    if (s === 'high') return 'severity-badge high';
    return 'severity-badge critical';
  };

  const getDecisionBadge = (item: ScanItem) => {
    if (item.is_blocked || item.action === 'BLOCK' || item.decision === 'MALICIOUS') {
      return (
        <span style={{ color: '#ef4444', fontWeight: 700, display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
          🛑 Blocked
        </span>
      );
    }
    if (item.action === 'WARN' || item.decision === 'SUSPICIOUS') {
      return (
        <span style={{ color: '#f59e0b', fontWeight: 700, display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
          ⚠️ Warned
        </span>
      );
    }
    return (
      <span style={{ color: '#10b981', fontWeight: 600, display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
        ✓ Allowed
      </span>
    );
  };

  const getScanStatusBadge = (status: string) => {
    const s = (status || 'COMPLETED').toUpperCase();
    if (s === 'COMPLETED') {
      return <span style={{ color: '#22c55e', background: 'rgba(34, 197, 94, 0.15)', padding: '2px 6px', borderRadius: '4px', fontSize: '0.75rem', fontWeight: 700 }}>COMPLETED</span>;
    }
    if (s === 'STARTED' || s === 'FAST_SCANNING' || s === 'DEEP_SCANNING' || s === 'RISK_CALCULATION') {
      return <span style={{ color: '#38bdf8', background: 'rgba(56, 189, 248, 0.15)', padding: '2px 6px', borderRadius: '4px', fontSize: '0.75rem', fontWeight: 700 }}>SCANNING</span>;
    }
    if (s === 'PARTIAL') {
      return <span style={{ color: '#f59e0b', background: 'rgba(245, 158, 11, 0.15)', padding: '2px 6px', borderRadius: '4px', fontSize: '0.75rem', fontWeight: 700 }}>PARTIAL</span>;
    }
    if (s === 'SUPERSEDED') {
      return <span style={{ color: '#94a3b8', background: 'rgba(148, 163, 184, 0.15)', padding: '2px 6px', borderRadius: '4px', fontSize: '0.75rem', fontWeight: 600 }}>SUPERSEDED</span>;
    }
    return <span style={{ color: '#ef4444', background: 'rgba(239, 68, 68, 0.15)', padding: '2px 6px', borderRadius: '4px', fontSize: '0.75rem', fontWeight: 700 }}>{s}</span>;
  };

  return (
    <div className="page-content">
      {/* Top Header */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.5rem' }}>
        <div>
          <h2 style={{ fontSize: '1.5rem', fontWeight: 800, margin: 0 }}>Website Scans</h2>
          <p style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', margin: '4px 0 0 0' }}>
            Comprehensive audit log of all websites evaluated by your Pre-Navigation Gateway
          </p>
        </div>
        <button className="btn btn-primary" onClick={() => navigate('/live-protection')}>
          + New Live Scan
        </button>
      </div>

      {/* Filter Controls Card */}
      <div className="card" style={{ padding: '1.25rem', marginBottom: '1.5rem' }}>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '1rem', alignItems: 'center', justifyContent: 'space-between' }}>
          {/* Search */}
          <form onSubmit={handleSearchSubmit} style={{ display: 'flex', gap: '8px', flex: '1 1 300px' }}>
            <input
              type="text"
              className="form-control"
              placeholder="Search by domain or URL..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              style={{ height: '38px', fontSize: '0.9rem' }}
            />
            <button type="submit" className="btn btn-secondary btn-sm" style={{ height: '38px', padding: '0 1rem' }}>
              Search
            </button>
          </form>

          {/* Timeframe Filter */}
          <div style={{ display: 'flex', gap: '6px' }}>
            {['today', '7d', '30d', 'all'].map((tf) => (
              <button
                key={tf}
                type="button"
                className={`btn btn-sm ${timeframe === tf ? 'btn-primary' : 'btn-secondary'}`}
                onClick={() => {
                  setTimeframe(tf);
                  setPage(0);
                }}
                style={{ textTransform: 'capitalize' }}
              >
                {tf === 'all' ? 'All Time' : tf === 'today' ? 'Today' : `${tf.slice(0, -1)} Days`}
              </button>
            ))}
          </div>

          {/* Severity & Decision Dropdowns */}
          <div style={{ display: 'flex', gap: '8px' }}>
            <select
              className="form-control"
              value={severity}
              onChange={(e) => {
                setSeverity(e.target.value);
                setPage(0);
              }}
              style={{ height: '38px', fontSize: '0.85rem', minWidth: '130px' }}
            >
              <option value="">All Severities</option>
              <option value="safe">Safe (0-20)</option>
              <option value="low">Low (21-40)</option>
              <option value="medium">Medium (41-60)</option>
              <option value="high">High (61-80)</option>
              <option value="critical">Critical (81-100)</option>
            </select>

            <select
              className="form-control"
              value={decision}
              onChange={(e) => {
                setDecision(e.target.value);
                setPage(0);
              }}
              style={{ height: '38px', fontSize: '0.85rem', minWidth: '130px' }}
            >
              <option value="">All Decisions</option>
              <option value="ALLOW">Allowed</option>
              <option value="WARN">Warned</option>
              <option value="BLOCK">Blocked</option>
            </select>
          </div>
        </div>
      </div>

      {/* Loading State */}
      {loading ? (
        <div className="card" style={{ padding: '3rem', textAlign: 'center' }}>
          <div style={{ fontSize: '2rem', marginBottom: '1rem', animation: 'spin 2s linear infinite' }}>🌐</div>
          <h4 style={{ color: 'var(--text-secondary)' }}>Analyzing website scan records...</h4>
        </div>
      ) : error ? (
        <div className="card" style={{ padding: '2.5rem', textAlign: 'center', borderColor: '#ef4444' }}>
          <div style={{ fontSize: '2rem', marginBottom: '0.5rem' }}>⚠️</div>
          <h4 style={{ color: '#ef4444' }}>{error}</h4>
          <button className="btn btn-primary btn-sm" onClick={fetchScans} style={{ marginTop: '1rem' }}>
            Retry
          </button>
        </div>
      ) : scans.length === 0 ? (
        <div className="card" style={{ padding: '3.5rem 1.5rem', textAlign: 'center' }}>
          <div style={{ fontSize: '2.5rem', marginBottom: '0.75rem' }}>🔍</div>
          <h3 style={{ color: 'var(--text-primary)', marginBottom: '0.5rem' }}>No website scans yet</h3>
          <p style={{ color: 'var(--text-secondary)', fontSize: '0.9rem', maxWidth: '480px', margin: '0 auto 1.5rem auto' }}>
            No security inspection records matched your current filters. Start a scan to begin populating your personal security history.
          </p>
          <button className="btn btn-primary" onClick={() => navigate('/live-protection')}>
            Run First Scan
          </button>
        </div>
      ) : (
        /* Scans Table */
        <div className="card">
          <div className="table-container">
            <table className="table">
              <thead>
                <tr>
                  <th>Website</th>
                  <th>Risk Score</th>
                  <th>Severity</th>
                  <th>Decision</th>
                  <th>Scan Status</th>
                  <th>Main Threat</th>
                  <th>Time</th>
                  <th>Duration</th>
                  <th style={{ textAlign: 'right' }}>Action</th>
                </tr>
              </thead>
              <tbody>
                {scans.map((scan) => (
                  <tr
                    key={scan.scan_id}
                    onClick={() => navigate(`/scans/${scan.scan_id}`)}
                    style={{ cursor: 'pointer' }}
                  >
                    <td>
                      <div style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{scan.domain}</div>
                      <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', maxWidth: '340px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {scan.sanitized_url}
                      </div>
                    </td>
                    <td>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                        <span style={{ fontWeight: 800, fontSize: '1.1rem', color: scan.risk_score >= 76 ? '#ef4444' : scan.risk_score >= 41 ? '#f59e0b' : '#10b981' }}>
                          {scan.risk_score}
                        </span>
                        <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>/ 100</span>
                      </div>
                    </td>
                    <td>
                      <span className={getSeverityBadgeClass(scan.severity)}>
                        {scan.severity.toUpperCase()}
                      </span>
                    </td>
                    <td>{getDecisionBadge(scan)}</td>
                    <td>{getScanStatusBadge(scan.status)}</td>
                    <td>
                      <span style={{ fontSize: '0.85rem', color: scan.attack_category !== 'None' ? '#fca5a5' : 'var(--text-secondary)' }}>
                        {scan.attack_category || 'None'}
                      </span>
                    </td>
                    <td style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                      {scan.created_at ? new Date(scan.created_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : '-'}
                    </td>
                    <td style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                      {scan.scan_duration_ms ? `${(scan.scan_duration_ms / 1000).toFixed(2)}s` : '-'}
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      <button
                        className="btn btn-secondary btn-sm"
                        onClick={(e) => {
                          e.stopPropagation();
                          navigate(`/scans/${scan.scan_id}`);
                        }}
                      >
                        Report →
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {/* Pagination Controls */}
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '1rem 1.5rem', borderTop: '1px solid var(--border-primary)' }}>
            <div style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>
              Showing {page * pageSize + 1} - {Math.min((page + 1) * pageSize, total)} of {total} scans
            </div>
            <div style={{ display: 'flex', gap: '8px' }}>
              <button
                className="btn btn-secondary btn-sm"
                disabled={page === 0}
                onClick={() => setPage((p) => p - 1)}
              >
                Previous
              </button>
              <button
                className="btn btn-secondary btn-sm"
                disabled={(page + 1) * pageSize >= total}
                onClick={() => setPage((p) => p + 1)}
              >
                Next
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
