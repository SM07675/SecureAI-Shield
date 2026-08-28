import React, { useEffect, useState } from 'react';

export default function OptionsPage() {
  const [apiUrl, setApiUrl] = useState('http://localhost:8000');
  const [autoBlock, setAutoBlock] = useState(true);
  const [privacyMode, setPrivacyMode] = useState(false);
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    chrome.storage.local.get(['apiUrl', 'autoBlock', 'privacyMode'], (res) => {
      if (res.apiUrl) setApiUrl(res.apiUrl);
      if (res.autoBlock !== undefined) setAutoBlock(res.autoBlock);
      if (res.privacyMode !== undefined) setPrivacyMode(res.privacyMode);
    });
  }, []);

  const handleSave = () => {
    chrome.storage.local.set({ apiUrl, autoBlock, privacyMode }, () => {
      setSaved(true);
      setTimeout(() => setSaved(false), 2000);
    });
  };

  return (
    <div style={{ maxWidth: '640px', margin: '40px auto', padding: '0 20px' }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: '12px', marginBottom: '24px' }}>
        <span style={{ fontSize: '32px' }}>🛡️</span>
        <div>
          <h1 style={{ fontSize: '20px', fontWeight: 800, margin: 0 }}>SecureAI Shield Settings</h1>
          <p style={{ color: '#94a3b8', fontSize: '13px', margin: '4px 0 0' }}>Configure browser protection parameters</p>
        </div>
      </div>

      <div style={{ background: '#111827', border: '1px solid #1e293b', borderRadius: '12px', padding: '24px', display: 'flex', flexDirection: 'column', gap: '20px' }}>
        <div>
          <label style={{ display: 'block', fontSize: '13px', fontWeight: 600, color: '#e2e8f0', marginBottom: '6px' }}>
            SOC Backend API URL
          </label>
          <input
            type="text"
            value={apiUrl}
            onChange={(e) => setApiUrl(e.target.value)}
            style={{
              width: '100%',
              padding: '10px 14px',
              background: '#1a2332',
              border: '1px solid #2d3a4e',
              borderRadius: '6px',
              color: '#fff',
              fontSize: '13px',
              boxSizing: 'border-box',
            }}
          />
        </div>

        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', paddingTop: '12px', borderTop: '1px solid #1e293b' }}>
          <div>
            <div style={{ fontSize: '14px', fontWeight: 600 }}>Automatic Threat Blocking</div>
            <div style={{ fontSize: '12px', color: '#94a3b8' }}>Automatically block navigation to critical risk (80+) domains</div>
          </div>
          <input
            type="checkbox"
            checked={autoBlock}
            onChange={(e) => setAutoBlock(e.target.checked)}
            style={{ width: '18px', height: '18px', cursor: 'pointer' }}
          />
        </div>

        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', paddingTop: '12px', borderTop: '1px solid #1e293b' }}>
          <div>
            <div style={{ fontSize: '14px', fontWeight: 600 }}>Enhanced Privacy Mode</div>
            <div style={{ fontSize: '12px', color: '#94a3b8' }}>Use only local heuristics; do not send domain telemetry</div>
          </div>
          <input
            type="checkbox"
            checked={privacyMode}
            onChange={(e) => setPrivacyMode(e.target.checked)}
            style={{ width: '18px', height: '18px', cursor: 'pointer' }}
          />
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '12px', marginTop: '10px' }}>
          <button
            onClick={handleSave}
            style={{
              padding: '10px 20px',
              background: 'linear-gradient(135deg, #3b82f6 0%, #8b5cf6 100%)',
              border: 'none',
              borderRadius: '6px',
              color: 'white',
              fontWeight: 700,
              cursor: 'pointer',
            }}
          >
            Save Settings
          </button>
          {saved && <span style={{ color: '#22c55e', fontSize: '13px', fontWeight: 600 }}>✓ Settings Saved</span>}
        </div>
      </div>
    </div>
  );
}
