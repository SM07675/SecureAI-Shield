/**
 * SecureAI Shield — User Profile Page
 * Section 6 compliant:
 * Shows Name, Email, Account role, Joined date, Protection status,
 * Connected extension status, Last active device, Trusted sites count, Blocked sites count.
 * Never exposes sensitive passwords or tokens.
 */

import React, { useState, useEffect } from 'react';
import api from '../services/api';
import { useAuthStore } from '../store/authStore';

interface ProfileData {
  id: number;
  email: string;
  username: string;
  full_name: string;
  role: string;
  is_active: boolean;
  is_verified: boolean;
  joined_date: string | null;
  protection_status: string;
  extension_connected: boolean;
  last_active_device: string;
  trusted_sites_count: number;
  blocked_sites_count: number;
  total_scans_count: number;
}

export default function Profile() {
  const { user } = useAuthStore();
  const [profile, setProfile] = useState<ProfileData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetchProfile();
  }, []);

  const fetchProfile = async () => {
    try {
      setLoading(true);
      setError(null);
      const data = await api.getMyProfile();
      setProfile(data);
    } catch (err: any) {
      console.error('Failed to load user profile:', err);
      setError(err.response?.data?.detail || 'Unable to retrieve profile details.');
    } finally {
      setLoading(false);
    }
  };

  if (loading) {
    return (
      <div className="page-content" style={{ textAlign: 'center', padding: '3rem' }}>
        <div style={{ fontSize: '2rem', marginBottom: '1rem', animation: 'spin 2s linear infinite' }}>👤</div>
        <h4 style={{ color: 'var(--text-secondary)' }}>Loading user security profile...</h4>
      </div>
    );
  }

  if (error || !profile) {
    return (
      <div className="page-content">
        <div className="card" style={{ maxWidth: '500px', margin: '3rem auto', padding: '2rem', textAlign: 'center', borderColor: '#ef4444' }}>
          <h4 style={{ color: '#ef4444', marginBottom: '1rem' }}>Profile Error</h4>
          <p style={{ color: 'var(--text-secondary)', marginBottom: '1.5rem' }}>{error}</p>
          <button className="btn btn-primary btn-sm" onClick={fetchProfile}>
            Retry
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="page-content">
      {/* Header */}
      <div style={{ marginBottom: '1.5rem' }}>
        <h2 style={{ fontSize: '1.5rem', fontWeight: 800, margin: 0 }}>User Profile & Identity</h2>
        <p style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', margin: '4px 0 0 0' }}>
          Your authenticated security credentials, device posture, and personal protection counts
        </p>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 2fr', gap: '1.5rem' }}>
        {/* Left Column: Avatar & Role Card */}
        <div className="card" style={{ padding: '1.75rem', textAlign: 'center' }}>
          <div
            style={{
              width: '80px',
              height: '80px',
              borderRadius: '50%',
              background: 'linear-gradient(135deg, #3b82f6, #8b5cf6)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              fontSize: '2rem',
              fontWeight: 800,
              color: '#fff',
              margin: '0 auto 1rem auto',
            }}
          >
            {(profile.full_name || profile.username || 'U')[0].toUpperCase()}
          </div>

          <h3 style={{ margin: '0 0 4px 0', fontSize: '1.25rem', color: '#f8fafc' }}>
            {profile.full_name}
          </h3>
          <div style={{ color: 'var(--text-muted)', fontSize: '0.85rem', marginBottom: '1rem' }}>
            @{profile.username}
          </div>

          <div
            style={{
              display: 'inline-block',
              padding: '4px 12px',
              borderRadius: '9999px',
              background: profile.role.includes('admin') ? 'rgba(239, 68, 68, 0.2)' : 'rgba(59, 130, 246, 0.2)',
              color: profile.role.includes('admin') ? '#fca5a5' : '#93c5fd',
              fontSize: '0.75rem',
              fontWeight: 700,
              textTransform: 'uppercase',
              letterSpacing: '0.05em',
              marginBottom: '1.5rem',
            }}
          >
            Role: {profile.role}
          </div>

          <div style={{ borderTop: '1px solid var(--border-primary)', paddingTop: '1rem', display: 'flex', flexDirection: 'column', gap: '8px', textAlign: 'left', fontSize: '0.85rem' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between' }}>
              <span style={{ color: 'var(--text-muted)' }}>Status:</span>
              <span style={{ color: '#22c55e', fontWeight: 600 }}>Active</span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between' }}>
              <span style={{ color: 'var(--text-muted)' }}>Member Since:</span>
              <span style={{ color: 'var(--text-secondary)' }}>
                {profile.joined_date ? new Date(profile.joined_date).toLocaleDateString() : 'Active'}
              </span>
            </div>
          </div>
        </div>

        {/* Right Column: Protection Posture & Metric Counters */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
          {/* System Posture Summary */}
          <div className="card" style={{ padding: '1.5rem' }}>
            <h4 style={{ margin: '0 0 1rem 0', fontSize: '1.05rem', fontWeight: 700 }}>Security Posture & Connectivity</h4>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '1rem' }}>
              <div style={{ background: 'rgba(15, 23, 42, 0.6)', padding: '12px', borderRadius: '8px', border: '1px solid var(--border-primary)' }}>
                <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)', textTransform: 'uppercase', fontWeight: 700 }}>Protection Status</div>
                <div style={{ fontSize: '1.1rem', fontWeight: 800, color: '#22c55e', marginTop: '2px' }}>
                  ● {profile.protection_status}
                </div>
              </div>

              <div style={{ background: 'rgba(15, 23, 42, 0.6)', padding: '12px', borderRadius: '8px', border: '1px solid var(--border-primary)' }}>
                <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)', textTransform: 'uppercase', fontWeight: 700 }}>Browser Extension</div>
                <div style={{ fontSize: '1.1rem', fontWeight: 700, color: '#38bdf8', marginTop: '2px' }}>
                  {profile.extension_connected ? 'Connected' : 'Disconnected'}
                </div>
              </div>

              <div style={{ background: 'rgba(15, 23, 42, 0.6)', padding: '12px', borderRadius: '8px', border: '1px solid var(--border-primary)' }}>
                <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)', textTransform: 'uppercase', fontWeight: 700 }}>Last Active Device</div>
                <div style={{ fontSize: '1rem', fontWeight: 600, color: 'var(--text-primary)', marginTop: '2px' }}>
                  {profile.last_active_device}
                </div>
              </div>
            </div>
          </div>

          {/* User Isolated Metric Counters */}
          <div className="card" style={{ padding: '1.5rem' }}>
            <h4 style={{ margin: '0 0 1rem 0', fontSize: '1.05rem', fontWeight: 700 }}>Personal Security Database Counts</h4>
            <div className="stats-grid">
              <div className="stat-card">
                <div className="stat-label">Total Website Scans</div>
                <div className="stat-value" style={{ color: '#60a5fa' }}>{profile.total_scans_count}</div>
                <div className="stat-subtext">Isolated under your account</div>
              </div>

              <div className="stat-card">
                <div className="stat-label">Trusted Sites</div>
                <div className="stat-value" style={{ color: '#34d399' }}>{profile.trusted_sites_count}</div>
                <div className="stat-subtext">Personal whitelisted domains</div>
              </div>

              <div className="stat-card">
                <div className="stat-label">Blocked Sites</div>
                <div className="stat-value" style={{ color: '#f87171' }}>{profile.blocked_sites_count}</div>
                <div className="stat-subtext">Domains blocked for protection</div>
              </div>
            </div>
          </div>

          {/* Account Details Table */}
          <div className="card" style={{ padding: '1.5rem' }}>
            <h4 style={{ margin: '0 0 1rem 0', fontSize: '1.05rem', fontWeight: 700 }}>Account Telemetry</h4>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', fontSize: '0.9rem' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid var(--border-primary)', paddingBottom: '8px' }}>
                <span style={{ color: 'var(--text-muted)' }}>Email Address:</span>
                <strong style={{ color: 'var(--text-primary)' }}>{profile.email}</strong>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid var(--border-primary)', paddingBottom: '8px' }}>
                <span style={{ color: 'var(--text-muted)' }}>Username:</span>
                <strong style={{ color: 'var(--text-primary)' }}>{profile.username}</strong>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid var(--border-primary)', paddingBottom: '8px' }}>
                <span style={{ color: 'var(--text-muted)' }}>Security Token Type:</span>
                <span style={{ color: '#38bdf8', fontFamily: 'monospace' }}>JWT / Bearer</span>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
