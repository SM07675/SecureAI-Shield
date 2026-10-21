import React, { useEffect, useState } from 'react';
import { DEFAULT_API_URL, DEFAULT_DASHBOARD_URL, serviceUrl } from '../shared/security';
import './options.css';
export default function OptionsPage() {
  const [config, setConfig] = useState({ apiUrl: DEFAULT_API_URL, dashboardUrl: DEFAULT_DASHBOARD_URL, authToken: '', autoBlock: true, privacyMode: false });
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (typeof chrome === 'undefined' || !chrome.storage) return;
    chrome.storage.local.get(Object.keys(config)).then(saved => setConfig(current => ({ ...current, ...saved }))).catch(() => setError('Unable to load settings.'));
  }, []);
  const save = async (event: React.FormEvent) => {
    event.preventDefault(); setNotice(''); setError(''); setBusy(true);
    try {
      const next = { ...config, apiUrl: serviceUrl(config.apiUrl), dashboardUrl: serviceUrl(config.dashboardUrl), authToken: config.authToken.trim() };
      await chrome.storage.local.set(next); setConfig(next); setNotice('Settings saved. Your preferences apply to new scans.');
    } catch (e) { setError(e instanceof Error ? e.message : 'Unable to save settings.'); }
    finally { setBusy(false); }
  };
  return <main className="settings-shell"><header><div className="settings-brand">◈ <span>SecureAI <strong>Shield</strong></span></div><span className="settings-tag">YOUR PROTECTION, YOUR CHOICE</span></header><div className="settings-intro"><span className="settings-eyebrow">CONTROL CENTER</span><h1>Make security feel effortless.</h1><p>Choose how Shield checks websites and handles suspicious activity.</p></div><form onSubmit={save}><section className="settings-card"><h2>Browsing protection</h2><p>Local checks keep running when the security service is unavailable.</p><label className="toggle-row"><span><strong>Automatic protection</strong><small>Open a review screen for suspicious or blocked results. Turn off to receive alerts only.</small></span><input type="checkbox" checked={config.autoBlock} onChange={e => setConfig({ ...config, autoBlock: e.target.checked })} /><span className="switch" aria-hidden="true" /></label><label className="toggle-row"><span><strong>Private browsing checks</strong><small>Use local rules only. No page telemetry, remote inspection, or alert feed connections.</small></span><input type="checkbox" checked={config.privacyMode} onChange={e => setConfig({ ...config, privacyMode: e.target.checked })} /><span className="switch" aria-hidden="true" /></label></section><section className="settings-card"><h2>Connected services</h2><p>Use HTTPS for remote services. Localhost is supported for development.</p><label className="field">Security service URL<input type="url" required value={config.apiUrl} onChange={e => setConfig({ ...config, apiUrl: e.target.value })} /></label><label className="field">Dashboard URL<input type="url" required value={config.dashboardUrl} onChange={e => setConfig({ ...config, dashboardUrl: e.target.value })} /></label><label className="field">Access token <span className="optional">Optional</span><input type="password" autoComplete="off" value={config.authToken} onChange={e => setConfig({ ...config, authToken: e.target.value })} placeholder="Paste your dashboard access token" /><small>Links remote scans to your account. Stored in this browser’s extension settings.</small></label></section><div className="settings-save"><button disabled={busy} type="submit">{busy ? 'Saving…' : 'Save preferences'}</button><span role="status">{notice}</span></div>{error && <p className="settings-error" role="alert">{error}</p>}</form><footer>Shield helps identify risky websites. Local rules and remote scans cannot detect every threat.</footer></main>;
}
