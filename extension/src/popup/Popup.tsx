import React, { useEffect, useState } from 'react';
import { isBlocked, needsReview, openDashboard, webUrl } from '../shared/security';
import './popup.css';

export default function Popup() {
  const [status, setStatus] = useState<any>(null);
  const [tab, setTab] = useState<chrome.tabs.Tab | null>(null);
  const [loading, setLoading] = useState(true);
  const [settings, setSettings] = useState<any>({});
  const [error, setError] = useState('');
  useEffect(() => {
    let alive = true;
    const refresh = async () => {
      try {
        if (typeof chrome === 'undefined' || !chrome.tabs) return;
        const [tabs, config] = await Promise.all([chrome.tabs.query({ active: true, currentWindow: true }), chrome.storage.local.get(['privacyMode', 'autoBlock'])]);
        const active = tabs[0];
        const result = active?.id !== undefined ? await chrome.runtime.sendMessage({ type: 'GET_TAB_SECURITY_STATUS', tabId: active.id }) : null;
        const internal = active?.url?.startsWith(chrome.runtime.getURL('src/gateway/')) || active?.url?.startsWith(chrome.runtime.getURL('src/warning/'));
        if (alive) { setTab(active || null); setSettings(config); setStatus(result?.error ? null : internal || webUrl(result?.url) === webUrl(active?.url) ? result : null); }
      } catch { if (alive) setError('Unable to read protection status. Reload the extension and try again.'); }
      finally { if (alive) setLoading(false); }
    };
    void refresh();
    const changed = () => { void refresh(); };
    if (typeof chrome !== 'undefined') chrome.storage?.onChanged?.addListener(changed);
    return () => { alive = false; if (typeof chrome !== 'undefined') chrome.storage?.onChanged?.removeListener(changed); };
  }, []);
  const score = status ? Math.round(status.riskScore) : null;
  const threat = status && isBlocked(status);
  const caution = status && needsReview(status);
  const tone = threat ? 'danger' : caution ? 'caution' : status ? 'clear' : 'unknown';
  const title = loading ? 'Checking this tab' : threat ? 'Threat detected' : caution ? 'Take a closer look' : status ? 'No major warning signs' : 'This page is unscanned';
  const subtitle = threat ? 'Avoid entering personal information or downloading files.' : caution ? 'Review the findings before sharing sensitive information.' : status ? 'Keep browsing with care. A low score is not a safety guarantee.' : 'Run a scan on a website to see its risk assessment.';
  let hostname = 'Browser page';
  try { hostname = new URL(status?.url || tab?.url || '').hostname; } catch { /* Browser page. */ }
  const scan = async () => {
    if (tab?.id === undefined) return;
    setLoading(true); setError('');
    try {
      const result = await chrome.runtime.sendMessage({ type: 'RESCAN_TAB', tabId: tab.id });
      if (result?.error) throw new Error(result.error);
      setStatus(result);
      if (!result) setError('This page cannot be scanned. Open an HTTP or HTTPS website.');
    } catch (e) { setError(e instanceof Error ? e.message : 'Scan unavailable.'); }
    finally { setLoading(false); }
  };
  const analysis = () => { void openDashboard(status?.scan_id ? `/scans/${encodeURIComponent(status.scan_id)}` : '/live-protection').catch(() => setError('Check your dashboard URL in Settings.')); };
  return <main className={`shield-popup ${tone}`}>
    <header className="popup-header"><div className="brand"><span className="brand-icon" aria-hidden="true">◈</span><div>SecureAI <strong>Shield</strong><small>BROWSER SECURITY</small></div></div><button className="icon-button" aria-label="Open settings" title="Settings" onClick={() => chrome.runtime.openOptionsPage()}>⚙</button></header>
    <div className="mode-line"><span className="mode-dot" />{settings.privacyMode ? 'Private · local checks only' : status?.source === 'local' ? 'Offline · local checks only' : 'Website risk monitoring'}<span>{settings.autoBlock === false ? 'Alerts only' : 'Auto protection'}</span></div>
    <section className="verdict" aria-live="polite"><div className="shield-orbit"><svg viewBox="0 0 64 72" aria-hidden="true"><path d="M32 5 56 14v20c0 15-10 27-24 33C18 61 8 49 8 34V14Z" /><path className="shield-mark" d={threat || caution ? 'M32 23v16 M32 48v1' : status ? 'm21 35 8 8 15-17' : 'M25 28a7 7 0 0 1 14 0c0 7-7 5-7 12 M32 48v1'} /></svg></div><div className="eyebrow">CURRENT WEBSITE</div><h1>{title}</h1><p>{subtitle}</p><div className="site-pill"><span aria-hidden="true">↗</span><span title={status?.url || tab?.url}>{hostname}</span></div></section>
    <section className="risk-panel"><div><span className="eyebrow">RISK SCORE</span><div className="score">{loading ? '…' : score ?? '—'}<small>/ 100</small></div></div><div className="risk-description"><strong>{score === null ? 'Awaiting a scan' : threat ? 'High risk' : caution ? 'Needs review' : 'Lower risk'}</strong><span>{status?.source === 'local' ? 'Local assessment' : status?.source === 'combined' ? 'Backend + local checks' : status ? 'Backend assessment' : 'No assessment available'}</span></div><div className="risk-track"><span style={{ width: `${score ?? 0}%` }} /></div></section>
    <section className="finding"><div className="section-label">WHAT WE FOUND<span>{status?.timestamp ? new Date(status.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : '—'}</span></div><p>{status?.reason || 'No findings yet. Unavailable checks are never counted as passed.'}</p></section>
    {error && <p role="alert" className="error-message">{error}</p>}
    <div className="popup-actions"><button className="primary-button" disabled={loading || (!threat && !webUrl(tab?.url))} onClick={threat ? () => { if (tab?.id !== undefined) void chrome.tabs.update(tab.id, { url: 'about:blank' }).catch(() => setError('Unable to leave this tab.')); } : scan}>{loading ? 'Scanning…' : threat ? 'Leave this site' : '↻  Scan this page'}</button><button className="secondary-button" onClick={analysis}>View report ↗</button></div>
    <footer className="popup-footer"><span>◈ Your browsing. Your control.</span><button onClick={() => void openDashboard().catch(() => setError('Check your dashboard URL in Settings.'))}>Dashboard ↗</button></footer>
  </main>;
}
