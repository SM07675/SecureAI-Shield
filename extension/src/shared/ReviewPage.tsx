import React, { useEffect, useState } from 'react';
import { evaluateUrlLocally } from '../background/local-detector';
import { isBlocked, needsReview, openDashboard, serviceUrl, webUrl, DEFAULT_API_URL } from './security';
import './review.css';
export default function ReviewPage({ warning = false }: { warning?: boolean }) {
  const params = new URLSearchParams(location.search);
  const target = webUrl(params.get('target') || params.get('url'));
  const [report, setReport] = useState<any>(null);
  const [loading, setLoading] = useState(!warning);
  const [error, setError] = useState('');
  const [confirm, setConfirm] = useState(false);
  const [opening, setOpening] = useState(false);
  useEffect(() => {
    let alive = true;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 15000);
    const run = async () => {
      if (!target) { setError('This review has no valid HTTP or HTTPS destination.'); setLoading(false); return; }
      try {
        const tab = await chrome.tabs.getCurrent();
        const saved = tab?.id !== undefined ? await chrome.storage.session.get([`tab_${tab.id}`, `pending_${tab.id}`]) : {};
        const status = saved[`tab_${tab?.id}`];
        const pending = saved[`pending_${tab?.id}`];
        if (status?.url !== target && pending?.targetUrl !== target) throw new Error('No matching scan for this destination. Open the website to start a new scan.');
        if (warning && status) {
          if (alive) setReport({ risk_score: status.riskScore, decision: status.decision, action: status.action, recommendation: status.reason, source: status.source, scan_id: status.scan_id });
          return;
        }
        const settings = await chrome.storage.local.get(['apiUrl', 'authToken', 'privacyMode']);
        if (settings.privacyMode) throw new Error('Private mode: remote inspection is disabled.');
        const response = await fetch(`${serviceUrl(settings.apiUrl || DEFAULT_API_URL)}/api/gateway/inspect`, {
          method: 'POST', headers: { 'Content-Type': 'application/json', ...(settings.authToken ? { Authorization: `Bearer ${settings.authToken}` } : {}) },
          body: JSON.stringify({ url: target, navigation_id: pending?.navigationId, scan_id: settings.authToken ? pending?.scanId : undefined }), signal: controller.signal,
        });
        if (!response.ok) throw new Error(`Remote inspection unavailable (${response.status}).`);
        const data = await response.json();
        if (!Number.isFinite(data.risk_score)) throw new Error('The security service returned an incomplete report.');
        if (alive) {
          setReport(data);
          await chrome.runtime.sendMessage({ type: 'REVIEW_RESULT', url: target, report: data });
        }
      } catch (e) {
        if (!alive) return;
        const local = evaluateUrlLocally(target);
        setReport({ risk_score: local.score, decision: local.score >= 76 ? 'BLOCK' : 'WARN', source: 'local', recommendation: local.signals.join('. ') || 'Local URL checks found no warning signs. Remote checks did not complete.' });
        setError(e instanceof Error ? e.message : 'Remote inspection unavailable.');
      } finally { clearTimeout(timer); if (alive) setLoading(false); }
    };
    void run();
    return () => { alive = false; controller.abort(); clearTimeout(timer); };
  }, [target, warning]);
  const blocked = report && isBlocked(report);
  const review = report && needsReview(report);
  const local = report?.source === 'local';
  const back = () => { location.replace('about:blank'); };
  const proceed = async () => {
    setOpening(true);
    try {
      const response = await chrome.runtime.sendMessage({ type: 'ALLOW_NAVIGATION_FOR_TAB', url: target });
      if (response?.status !== 'approved') throw new Error(response?.error || 'Could not approve this navigation.');
      location.replace(target!);
    } catch (e) { setError(e instanceof Error ? e.message : 'Unable to open destination.'); setOpening(false); }
  };
  const tone = blocked ? 'danger' : review || local || !report ? 'caution' : 'clear';
  return <main className={`review-shell ${tone}`}><header className="review-header"><div className="review-brand">◈ <span>SecureAI <strong>Shield</strong></span></div><span>WEBSITE SECURITY REVIEW</span></header><section className="review-card"><div className="review-symbol" aria-hidden="true">{loading ? '◌' : blocked ? '!' : review || local ? '?' : '✓'}</div><div className="review-eyebrow">{loading ? 'INSPECTION IN PROGRESS' : !report ? 'REVIEW UNAVAILABLE' : local ? 'LIMITED LOCAL ASSESSMENT' : blocked ? 'HIGH RISK DESTINATION' : review ? 'CAUTION ADVISED' : 'ASSESSMENT COMPLETE'}</div><h1>{loading ? 'Checking the road ahead.' : !report ? 'This destination has not been assessed.' : blocked ? 'Pause. This site could put you at risk.' : review || local ? 'Take a moment before continuing.' : 'No major warning signs found.'}</h1><p className="review-lead">{loading ? 'Shield is requesting a security assessment of this destination.' : !report ? 'Start a scan from the extension popup to see an assessment.' : blocked ? 'Avoid sharing passwords, payment details, or downloading files from this destination.' : local ? 'Remote inspection did not complete. A local check cannot confirm this website is safe.' : 'Read the findings below and decide whether to continue.'}</p><div className="destination"><span>DESTINATION</span><strong>{target || 'No valid destination'}</strong></div>{loading ? <div className="scan-progress" role="status"><span />Remote inspection in progress. Available findings will appear here.</div> : report && <><div className="review-findings"><div className="review-score"><span>RISK SCORE</span><strong>{Math.round(report.risk_score)}<small>/100</small></strong><span>{local ? 'Local rules only' : 'Backend assessment'}</span></div><div className="review-explanation"><h2>What was observed</h2><p>{report.recommendation || 'No explanation was returned by the security service.'}</p></div></div>{report.risk_breakdown?.length > 0 && <details><summary>View assessment details</summary><ul>{report.risk_breakdown.map((item: any, index: number) => <li key={index}>{item.reason} {Number.isFinite(item.points) && <span>+{item.points} points</span>}</li>)}</ul></details>}<div className="review-actions"><button className="safe-button" onClick={back}>Leave this website</button>{report.scan_id && <button className="report-button" onClick={() => void openDashboard(`/scans/${encodeURIComponent(report.scan_id)}`).catch(() => setError('Check your dashboard URL in Settings.'))}>View full report ↗</button>}<button className="proceed-button" disabled={!target || opening} onClick={() => setConfirm(true)}>Continue anyway →</button></div></>}{error && <p role="alert" className="review-error">{error}</p>}</section><footer>Checks can miss threats. This review does not guarantee that the destination is safe.<br />Navigation monitoring may detect a threat after a page has started loading.</footer>{confirm && <div className="modal-backdrop"><section role="dialog" aria-modal="true" aria-labelledby="confirm-title" className="confirm-card"><h2 id="confirm-title">Continue to this website?</h2><p>This bypass applies only to this URL in this tab for five minutes. Other destinations remain checked.</p><div><button autoFocus className="safe-button" onClick={() => setConfirm(false)}>Cancel</button><button disabled={opening} className="report-button" onClick={proceed}>{opening ? 'Opening…' : 'Continue'}</button></div></section></div>}</main>;
}

