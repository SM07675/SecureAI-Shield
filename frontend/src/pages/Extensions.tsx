/**
 * SecureAI Shield — Browser Extension Security Hub
 * Fleet-wide browser extension inventory, transparent permission risk scoring,
 * domain communication tracking, and SOC quarantine controls.
 */

import React, { useEffect, useState } from 'react';
import api from '../services/api';

interface BrowserExtensionItem {
  id: number;
  extension_id: string;
  name: string;
  version: string;
  publisher?: string;
  description?: string;
  permissions: string[];
  risk_score: number;
  risk_factors: string[];
  is_blocked: boolean;
  is_quarantined: boolean;
  accessed_domains: string[];
  user_count: number;
  threat_intel_matches?: string[];
  last_seen_at: string;
}

export default function Extensions() {
  const [extensions, setExtensions] = useState<BrowserExtensionItem[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [actionLoading, setActionLoading] = useState<string | null>(null);
  const [selectedExt, setSelectedExt] = useState<BrowserExtensionItem | null>(null);

  const loadExtensions = async () => {
    try {
      setLoading(true);
      const data = await api.getExtensions();
      setExtensions(data);
      if (data.length > 0 && !selectedExt) {
        setSelectedExt(data[0]);
      }
    } catch (err) {
      console.error('Failed to load extensions:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadExtensions();
  }, []);

  const handleToggleQuarantine = async (ext: BrowserExtensionItem) => {
    try {
      setActionLoading(ext.extension_id);
      const updatedStatus = !ext.is_quarantined;
      await api.quarantineExtension(ext.extension_id, updatedStatus, 'SOC Analyst Manual Action');
      await loadExtensions();
      if (selectedExt?.extension_id === ext.extension_id) {
        setSelectedExt({ ...ext, is_quarantined: updatedStatus, is_blocked: updatedStatus });
      }
    } catch (err) {
      console.error('Quarantine toggle error:', err);
    } finally {
      setActionLoading(null);
    }
  };

  if (loading) {
    return (
      <div className="loading-overlay">
        <span className="loading-spinner" /> Loading Browser Extension Security Hub...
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
          border: '1px solid rgba(244, 63, 94, 0.25)',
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
            <span style={{ fontSize: '0.8rem', fontWeight: 700, color: '#f43f5e', letterSpacing: '0.08em', textTransform: 'uppercase' }}>
              Browser Runtime Security Posture
            </span>
          </div>
          <h1 style={{ fontSize: '1.75rem', fontWeight: 800, margin: '0 0 6px 0', color: '#f8fafc' }}>
            Browser Extension Security Hub
          </h1>
          <p style={{ margin: 0, color: '#94a3b8', fontSize: '0.95rem' }}>
            Automated permission risk scoring, unscoped content-script detection, and fleet-wide extension containment.
          </p>
        </div>

        <div style={{ display: 'flex', gap: '12px' }}>
          <button
            onClick={loadExtensions}
            className="btn btn-secondary"
            style={{ padding: '10px 18px', fontSize: '0.85rem' }}
          >
            🔄 Refresh Fleet Posture
          </button>
        </div>
      </div>

      {/* Grid Layout: Inventory Table & Detail Panel */}
      <div style={{ display: 'grid', gridTemplateColumns: '1.2fr 0.8fr', gap: '20px' }}>
        {/* Extension Inventory Table */}
        <div className="card" style={{ background: 'var(--bg-elevated)', borderRadius: '16px', padding: '20px' }}>
          <div className="card-header" style={{ marginBottom: '16px' }}>
            <div>
              <h3 style={{ margin: 0, fontSize: '1.1rem', fontWeight: 700 }}>Fleet Extension Inventory</h3>
              <p style={{ margin: 0, fontSize: '0.8rem', color: '#94a3b8' }}>Ranked by composite threat risk score</p>
            </div>
          </div>

          <div style={{ overflowX: 'auto' }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Extension</th>
                  <th>Risk Score</th>
                  <th>Status</th>
                  <th>Endpoints</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {extensions.map((ext) => (
                  <tr
                    key={ext.extension_id}
                    onClick={() => setSelectedExt(ext)}
                    style={{
                      cursor: 'pointer',
                      background: selectedExt?.extension_id === ext.extension_id ? 'rgba(56, 189, 248, 0.08)' : 'transparent',
                    }}
                  >
                    <td>
                      <div style={{ fontWeight: 700, color: '#f8fafc' }}>{ext.name}</div>
                      <div style={{ fontSize: '0.75rem', color: '#64748b', fontFamily: 'var(--font-mono)' }}>
                        ID: {ext.extension_id} • v{ext.version}
                      </div>
                    </td>
                    <td>
                      <span
                        style={{
                          fontFamily: 'var(--font-mono)',
                          fontWeight: 800,
                          fontSize: '1rem',
                          color: ext.risk_score >= 80 ? '#ef4444' : ext.risk_score >= 40 ? '#f59e0b' : '#10b981',
                        }}
                      >
                        {ext.risk_score}/100
                      </span>
                    </td>
                    <td>
                      {ext.is_quarantined ? (
                        <span className="severity-badge critical" style={{ fontSize: '0.75rem' }}>
                          QUARANTINED
                        </span>
                      ) : ext.risk_score >= 60 ? (
                        <span className="severity-badge high" style={{ fontSize: '0.75rem' }}>
                          HIGH RISK
                        </span>
                      ) : (
                        <span className="severity-badge safe" style={{ fontSize: '0.75rem' }}>
                          MONITORED
                        </span>
                      )}
                    </td>
                    <td style={{ color: '#94a3b8', fontSize: '0.85rem' }}>
                      {ext.user_count || 1} User(s)
                    </td>
                    <td>
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          handleToggleQuarantine(ext);
                        }}
                        disabled={actionLoading === ext.extension_id}
                        className={`btn ${ext.is_quarantined ? 'btn-secondary' : 'btn-primary'}`}
                        style={{ padding: '6px 12px', fontSize: '0.75rem', fontWeight: 700 }}
                      >
                        {actionLoading === ext.extension_id ? '...' : ext.is_quarantined ? 'Release' : 'Quarantine'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Extension Inspector & Permission Analysis */}
        <div className="card" style={{ background: 'var(--bg-elevated)', borderRadius: '16px', padding: '20px' }}>
          {selectedExt ? (
            <div>
              <div style={{ borderBottom: '1px solid var(--border-secondary)', paddingBottom: '14px', marginBottom: '16px' }}>
                <span style={{ fontSize: '0.75rem', fontWeight: 700, color: '#f43f5e', textTransform: 'uppercase' }}>
                  Risk Factor Breakdown
                </span>
                <h2 style={{ margin: '4px 0', fontSize: '1.3rem', fontWeight: 800, color: '#f8fafc' }}>
                  {selectedExt.name}
                </h2>
                <p style={{ margin: 0, fontSize: '0.85rem', color: '#94a3b8' }}>
                  Publisher: {selectedExt.publisher || 'Unverified Vendor'} • Last Seen: {new Date(selectedExt.last_seen_at).toLocaleTimeString()}
                </p>
              </div>

              {/* Risk Gauge Bar */}
              <div style={{ marginBottom: '18px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '6px' }}>
                  <span style={{ fontSize: '0.8rem', color: '#94a3b8' }}>Composite Threat Score</span>
                  <span style={{ fontSize: '0.95rem', fontWeight: 800, color: selectedExt.risk_score >= 70 ? '#ef4444' : '#10b981' }}>
                    {selectedExt.risk_score} / 100
                  </span>
                </div>
                <div style={{ width: '100%', height: '8px', background: 'rgba(255,255,255,0.08)', borderRadius: '4px', overflow: 'hidden' }}>
                  <div
                    style={{
                      width: `${selectedExt.risk_score}%`,
                      height: '100%',
                      background: selectedExt.risk_score >= 70 ? '#ef4444' : selectedExt.risk_score >= 40 ? '#f59e0b' : '#10b981',
                      borderRadius: '4px',
                    }}
                  />
                </div>
              </div>

              {/* Explanatory Risk Factors */}
              <div style={{ marginBottom: '16px' }}>
                <span style={{ fontSize: '0.75rem', fontWeight: 700, color: '#94a3b8', textTransform: 'uppercase' }}>
                  Risk Factors Detected:
                </span>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '6px', marginTop: '8px' }}>
                  {selectedExt.risk_factors && selectedExt.risk_factors.length > 0 ? (
                    selectedExt.risk_factors.map((rf, idx) => (
                      <div
                        key={idx}
                        style={{
                          background: 'rgba(239, 68, 68, 0.1)',
                          border: '1px solid rgba(239, 68, 68, 0.25)',
                          borderRadius: '8px',
                          padding: '6px 10px',
                          fontSize: '0.8rem',
                          color: '#fca5a5',
                        }}
                      >
                        ⚠️ {rf}
                      </div>
                    ))
                  ) : (
                    <div style={{ color: '#10b981', fontSize: '0.85rem' }}>No dangerous risk factors detected.</div>
                  )}
                </div>
              </div>

              {/* Declared Permissions */}
              <div style={{ marginBottom: '16px' }}>
                <span style={{ fontSize: '0.75rem', fontWeight: 700, color: '#94a3b8', textTransform: 'uppercase' }}>
                  Declared Permissions:
                </span>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px', marginTop: '8px' }}>
                  {selectedExt.permissions.map((perm) => {
                    const isDangerous = ['<all_urls>', '*://*/*', 'webRequestBlocking', 'cookies', 'nativeMessaging', 'debugger'].includes(perm);
                    return (
                      <span
                        key={perm}
                        style={{
                          background: isDangerous ? 'rgba(239, 68, 68, 0.2)' : 'rgba(255, 255, 255, 0.06)',
                          border: `1px solid ${isDangerous ? '#ef4444' : 'rgba(255, 255, 255, 0.1)'}`,
                          color: isDangerous ? '#fca5a5' : '#e2e8f0',
                          padding: '3px 8px',
                          borderRadius: '6px',
                          fontSize: '0.75rem',
                          fontFamily: 'var(--font-mono)',
                          fontWeight: isDangerous ? 700 : 500,
                        }}
                      >
                        {perm}
                      </span>
                    );
                  })}
                </div>
              </div>

              {/* Accessed Domains */}
              <div style={{ marginBottom: '20px' }}>
                <span style={{ fontSize: '0.75rem', fontWeight: 700, color: '#94a3b8', textTransform: 'uppercase' }}>
                  Observed Domain Egress:
                </span>
                <div style={{ marginTop: '8px', display: 'flex', flexDirection: 'column', gap: '4px' }}>
                  {selectedExt.accessed_domains && selectedExt.accessed_domains.length > 0 ? (
                    selectedExt.accessed_domains.map((dom, idx) => (
                      <div
                        key={idx}
                        style={{
                          fontSize: '0.8rem',
                          fontFamily: 'var(--font-mono)',
                          color: '#38bdf8',
                          background: 'rgba(56, 189, 248, 0.08)',
                          padding: '4px 8px',
                          borderRadius: '6px',
                        }}
                      >
                        🌐 {dom}
                      </div>
                    ))
                  ) : (
                    <span style={{ fontSize: '0.8rem', color: '#64748b' }}>No external domain egress recorded</span>
                  )}
                </div>
              </div>

              {/* Action Buttons */}
              <div style={{ display: 'flex', gap: '10px' }}>
                <button
                  onClick={() => handleToggleQuarantine(selectedExt)}
                  disabled={actionLoading === selectedExt.extension_id}
                  className={`btn ${selectedExt.is_quarantined ? 'btn-secondary' : 'btn-primary'}`}
                  style={{ flex: 1, padding: '10px', fontWeight: 700 }}
                >
                  {selectedExt.is_quarantined ? '🛡️ Release from Quarantine' : '🚨 Quarantine Across Fleet'}
                </button>
              </div>
            </div>
          ) : (
            <div style={{ textAlign: 'center', color: '#64748b', padding: '40px 0' }}>
              Select an extension from the list to view risk telemetry.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
