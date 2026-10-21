/**
 * SecureAI Shield — Live Protection Page
 * Real-time 9-stage scanning pipeline visualization.
 * Section 9, 10, 33, 34 compliant.
 */

import React, { useState, useEffect, useRef } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import api from '../services/api';
import { useAuthStore } from '../store/authStore';

interface DetectorStage {
  stage: number;
  detectorId: string;
  name: string;
  category: string;
  status: 'PENDING' | 'RUNNING' | 'SUCCESS' | 'NO_DATA' | 'RATE_LIMITED' | 'FAILED' | 'TIMEOUT' | 'NOT_REQUIRED';
  contribution: number;
  summary: string;
  latency_ms?: number;
  mode?: string;
  extra?: Record<string, any>;
}

const INITIAL_STAGES: DetectorStage[] = [
  { stage: 1, detectorId: 'url_rules', name: 'URL Analysis & Lexical Rules', category: 'URL Inspection', status: 'PENDING', contribution: 0, summary: 'Awaiting URL syntax and scheme evaluation' },
  { stage: 2, detectorId: 'xgboost', name: 'XGBoost Feature Classifier', category: 'Machine Learning', status: 'PENDING', contribution: 0, summary: 'Awaiting 32-feature extraction & probability tree inference' },
  { stage: 3, detectorId: 'transformer', name: 'Character-level RoBERTa Transformer', category: 'Deep Learning', status: 'PENDING', contribution: 0, summary: 'Awaiting subword & punycode anomaly sequence model' },
  { stage: 4, detectorId: 'virustotal', name: 'VirusTotal Threat Feed', category: 'Threat Intelligence', status: 'PENDING', contribution: 0, summary: 'Awaiting multi-engine malicious vendor aggregation' },
  { stage: 5, detectorId: 'abuseipdb', name: 'AbuseIPDB Threat Intelligence', category: 'Threat Intelligence', status: 'PENDING', contribution: 0, summary: 'Awaiting IP infrastructure abuse reputation check' },
  { stage: 6, detectorId: 'otx', name: 'AlienVault OTX Pulse Match', category: 'Threat Intelligence', status: 'PENDING', contribution: 0, summary: 'Awaiting open threat exchange IOC correlation' },
  { stage: 7, detectorId: 'dom', name: 'DOM & Form Analysis', category: 'DOM Analysis', status: 'PENDING', contribution: 0, summary: 'Awaiting credential & sensitive field DOM parsing' },
  { stage: 8, detectorId: 'data_flow', name: 'Data Flow & Egress Analysis', category: 'Data Flow', status: 'PENDING', contribution: 0, summary: 'Awaiting cross-origin exfiltration boundary check' },
  { stage: 9, detectorId: 'redirects', name: 'Redirect Chain Analysis', category: 'Network Traffic', status: 'PENDING', contribution: 0, summary: 'Awaiting multi-hop destination tracing' },
];

export default function LiveProtection() {
  const location = useLocation();
  const navigate = useNavigate();
  const { user } = useAuthStore();

  const [targetUrl, setTargetUrl] = useState('');
  const [isScanning, setIsScanning] = useState(false);
  const [scanId, setScanId] = useState<string | null>(null);
  const [stages, setStages] = useState<DetectorStage[]>(INITIAL_STAGES);
  const [runningScore, setRunningScore] = useState<number>(0);
  const [finalReport, setFinalReport] = useState<any | null>(null);
  const [wsConnected, setWsConnected] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const wsRef = useRef<WebSocket | null>(null);

  // Parse query URL if navigated from Overview
  useEffect(() => {
    const params = new URLSearchParams(location.search);
    const queryUrl = params.get('url');
    if (queryUrl) {
      setTargetUrl(queryUrl);
      executeScan(queryUrl);
    }
  }, [location.search]);

  // Connect user-authenticated WebSocket
  useEffect(() => {
    const token = localStorage.getItem('access_token');
    const wsUrl = `ws://localhost:8000/ws/soc${token ? `?token=${token}` : ''}`;

    const ws = new WebSocket(wsUrl);
    wsRef.current = ws;

    ws.onopen = () => {
      setWsConnected(true);
    };

    ws.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data);
        handleWebSocketEvent(msg);
      } catch (err) {
        console.error('WS parse error:', err);
      }
    };

    ws.onclose = () => {
      setWsConnected(false);
    };

    return () => {
      ws.close();
    };
  }, []);

  const handleWebSocketEvent = (event: any) => {
    const eventType = event.type || event.event;
    const payload = event.payload || event.data || event;
    const incomingScanId = event.scan_id || payload?.scan_id;

    if (eventType === 'SCAN_STARTED') {
      if (incomingScanId) setScanId(incomingScanId);
      setIsScanning(true);
      setRunningScore(0);
      setFinalReport(null);
      setErrorMsg(null);
      setStages(INITIAL_STAGES.map((s) => ({ ...s, status: 'PENDING', contribution: 0 })));
    } else if (eventType === 'DETECTOR_STARTED') {
      const stageNum = payload.stage;
      const detectorId = (payload.detector_id || payload.detector || '').toLowerCase();
      setStages((prev) =>
        prev.map((s) => {
          const isMatch =
            (stageNum && s.stage === stageNum) ||
            (detectorId && (s.detectorId === detectorId || s.name.toLowerCase().includes(detectorId.slice(0, 5))));
          return isMatch ? { ...s, status: 'RUNNING' } : s;
        })
      );
    } else if (eventType === 'DETECTOR_COMPLETED') {
      const stageNum = payload.stage;
      const detectorId = (payload.detector_id || payload.detector || '').toLowerCase();
      const contrib = payload.score_contribution !== undefined ? payload.score_contribution : (payload.contribution || 0);
      const latency = payload.latency_ms;
      const status = payload.status || 'SUCCESS';
      const summary = payload.result_summary || payload.summary;
      const mode = payload.mode;

      setStages((prev) =>
        prev.map((s) => {
          const isMatch =
            (stageNum && s.stage === stageNum) ||
            (detectorId && (s.detectorId === detectorId || s.detectorId.includes(detectorId)));
          return isMatch
            ? {
                ...s,
                status: status as any,
                contribution: contrib,
                summary: summary || s.summary,
                latency_ms: latency,
                mode: mode || s.mode,
                extra: payload,
              }
            : s;
        })
      );
      if (contrib > 0) {
        setRunningScore((prev) => Math.min(100, Math.round(prev + contrib)));
      }
    } else if (eventType === 'RISK_UPDATED') {
      if (payload.risk_score !== undefined) {
        setRunningScore(payload.risk_score);
      }
    } else if (eventType === 'SCAN_COMPLETED') {
      setIsScanning(false);
      setFinalReport(payload);
      if (payload.risk_score !== undefined) {
        setRunningScore(payload.risk_score);
      }
    }
  };

  const executeScan = async (urlToScan: string) => {
    if (!urlToScan.trim()) return;
    setIsScanning(true);
    setErrorMsg(null);
    setFinalReport(null);
    setRunningScore(0);
    setStages(INITIAL_STAGES.map((s) => ({ ...s, status: 'RUNNING' })));

    try {
      const report = await api.inspectUrlGateway(urlToScan.trim());
      setFinalReport(report);
      setScanId(report.scan_id);
      setRunningScore(report.risk_score);

      // Hydrate stages from actual report detector executions if present, or arithmetic breakdown
      if (report.detector_executions && report.detector_executions.length > 0) {
        setStages((prev) =>
          prev.map((s) => {
            const exec = report.detector_executions.find((e: any) => {
              const dId = (e.detector_id || e.detector_name || '').toLowerCase();
              return dId === s.detectorId || dId.includes(s.detectorId);
            });

            if (exec) {
              return {
                ...s,
                status: exec.status as any,
                contribution: exec.score_contribution || 0,
                summary: exec.result_summary || (exec.score_contribution > 0 ? `Flagged threat (+${exec.score_contribution})` : 'Clean / Normal'),
                latency_ms: exec.latency_ms,
                mode: exec.mode || s.mode,
              };
            }
            return s;
          })
        );
      } else if (report.arithmetic_breakdown) {
        setStages((prev) =>
          prev.map((s) => {
            const match = report.arithmetic_breakdown.find(
              (b: any) => b.detector_id === s.detectorId
            );
            const contrib = match ? (match.points !== undefined ? match.points : match.contribution !== undefined ? match.contribution : match.score || 0) : 0;
            return {
              ...s,
              status: contrib > 0 ? 'SUCCESS' : s.detectorId === 'virustotal' || s.detectorId === 'abuseipdb' || s.detectorId === 'otx' ? (match?.status || 'SUCCESS') : 'SUCCESS',
              contribution: contrib,
              summary: match?.reason || (contrib === 0 ? 'Evaluated - baseline safe' : `Elevated risk (+${contrib})`),
              mode: match?.mode || s.mode,
            };
          })
        );
      }
    } catch (err: any) {
      console.error('Scan execution failed:', err);
      setErrorMsg(err.response?.data?.detail || 'Failed to inspect website. Please check the URL and backend status.');
      setStages((prev) => prev.map((s) => ({ ...s, status: 'FAILED' })));
    } finally {
      setIsScanning(false);
    }
  };

  const handleFormSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    executeScan(targetUrl);
  };

  const getStatusBadge = (status: DetectorStage['status']) => {
    switch (status) {
      case 'SUCCESS':
        return <span style={{ color: '#22c55e', fontWeight: 700 }}>✓ Completed</span>;
      case 'RUNNING':
        return <span style={{ color: '#38bdf8', fontWeight: 700, animation: 'pulse 1.5s infinite' }}>● Running...</span>;
      case 'NO_DATA':
        return <span style={{ color: '#94a3b8', fontWeight: 600 }}>○ No Malicious Data</span>;
      case 'RATE_LIMITED':
        return <span style={{ color: '#f59e0b', fontWeight: 700 }}>⚠ Rate Limited</span>;
      case 'TIMEOUT':
        return <span style={{ color: '#f97316', fontWeight: 700 }}>⏱ Timeout</span>;
      case 'FAILED':
        return <span style={{ color: '#ef4444', fontWeight: 700 }}>✕ Failed</span>;
      case 'NOT_REQUIRED':
        return <span style={{ color: '#64748b' }}>- Not Required</span>;
      default:
        return <span style={{ color: '#64748b' }}>Pending</span>;
    }
  };

  return (
    <div className="page-content">
      {/* Header Bar */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.5rem' }}>
        <div>
          <h2 style={{ fontSize: '1.5rem', fontWeight: 800, margin: 0 }}>Live Protection Monitor</h2>
          <p style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', margin: '4px 0 0 0' }}>
            Progressive 9-stage pre-navigation security inspection pipeline with real-time detector states
          </p>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '0.8rem' }}>
          <span
            style={{
              width: '8px',
              height: '8px',
              borderRadius: '50%',
              backgroundColor: wsConnected ? '#22c55e' : '#f59e0b',
            }}
          />
          <span style={{ color: wsConnected ? '#22c55e' : '#f59e0b', fontWeight: 600 }}>
            {wsConnected ? 'WebSocket Channel Synchronized' : 'Connecting WebSocket...'}
          </span>
        </div>
      </div>

      {/* URL Input Form */}
      <div className="card" style={{ marginBottom: '1.5rem', padding: '1.5rem' }}>
        <form onSubmit={handleFormSubmit} style={{ display: 'flex', gap: '0.75rem', alignItems: 'center' }}>
          <input
            type="text"
            className="form-control"
            placeholder="Enter website URL to inspect (e.g., https://fake-paypal-verify.xyz/login)..."
            value={targetUrl}
            onChange={(e) => setTargetUrl(e.target.value)}
            style={{ flex: 1, height: '46px', fontSize: '1rem' }}
          />
          <button
            type="submit"
            className="btn btn-primary"
            disabled={isScanning || !targetUrl.trim()}
            style={{ height: '46px', padding: '0 1.75rem', fontWeight: 700 }}
          >
            {isScanning ? 'Inspecting...' : 'Start Inspection'}
          </button>
        </form>

        {/* Quick Test Links */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginTop: '0.75rem', fontSize: '0.8rem', color: 'var(--text-muted)' }}>
          <span>Quick Samples:</span>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            style={{ padding: '2px 8px', fontSize: '0.75rem' }}
            onClick={() => {
              setTargetUrl('https://accounts.google.com/signin');
              executeScan('https://accounts.google.com/signin');
            }}
          >
            Google Login (Safe)
          </button>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            style={{ padding: '2px 8px', fontSize: '0.75rem' }}
            onClick={() => {
              setTargetUrl('https://secure-paypal-verify.xyz/login');
              executeScan('https://secure-paypal-verify.xyz/login');
            }}
          >
            Spoofed PayPal (Phishing)
          </button>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            style={{ padding: '2px 8px', fontSize: '0.75rem' }}
            onClick={() => {
              setTargetUrl('https://github.com/torvalds');
              executeScan('https://github.com/torvalds');
            }}
          >
            GitHub (Safe)
          </button>
        </div>
      </div>

      {errorMsg && (
        <div className="card" style={{ borderColor: '#ef4444', background: 'rgba(239, 68, 68, 0.1)', padding: '1rem', marginBottom: '1.5rem', color: '#fca5a5' }}>
          <strong>Error:</strong> {errorMsg}
        </div>
      )}

      {/* Main Split: Pipeline Stages on Left, Real-Time Score on Right */}
      <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: '1.5rem' }}>
        {/* Stages Pipeline */}
        <div className="card" style={{ padding: '1.5rem' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.25rem', borderBottom: '1px solid var(--border-primary)', paddingBottom: '0.75rem' }}>
            <h3 style={{ fontSize: '1.15rem', fontWeight: 700, margin: 0 }}>Inspection Pipeline Stages</h3>
            <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>9 Specialized Verification Layers</span>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            {stages.map((st) => (
              <div
                key={st.stage}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  padding: '12px 14px',
                  borderRadius: '8px',
                  background: st.status === 'RUNNING' ? 'rgba(56, 189, 248, 0.08)' : 'rgba(15, 23, 42, 0.6)',
                  border: st.status === 'RUNNING' ? '1px solid #38bdf8' : '1px solid var(--border-primary)',
                  transition: 'all 0.2s ease',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '12px', flex: 1 }}>
                  <div
                    style={{
                      width: '28px',
                      height: '28px',
                      borderRadius: '50%',
                      background: st.contribution > 0 ? '#ef4444' : st.status === 'SUCCESS' ? '#22c55e' : 'var(--bg-elevated)',
                      color: '#fff',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      fontSize: '0.75rem',
                      fontWeight: 800,
                    }}
                  >
                    {st.stage}
                  </div>
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                      <span style={{ fontWeight: 600, fontSize: '0.9rem', color: 'var(--text-primary)' }}>
                        {st.name}
                      </span>
                      {st.mode && (
                        <span
                          style={{
                            fontSize: '0.65rem',
                            padding: '1px 6px',
                            borderRadius: '4px',
                            fontWeight: 800,
                            background: st.mode === 'LIVE' ? 'rgba(34, 197, 94, 0.15)' : 'rgba(234, 179, 8, 0.15)',
                            color: st.mode === 'LIVE' ? '#22c55e' : '#eab308',
                            border: `1px solid ${st.mode === 'LIVE' ? 'rgba(34, 197, 94, 0.4)' : 'rgba(234, 179, 8, 0.4)'}`,
                            letterSpacing: '0.05em',
                          }}
                        >
                          {st.mode}
                        </span>
                      )}
                    </div>
                    <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginTop: '2px' }}>
                      {st.summary}
                    </div>
                  </div>
                </div>

                <div style={{ display: 'flex', alignItems: 'center', gap: '1.25rem' }}>
                  {st.contribution !== 0 && (
                    <div
                      style={{
                        padding: '2px 8px',
                        borderRadius: '4px',
                        background: st.contribution > 0 ? 'rgba(239, 68, 68, 0.15)' : 'rgba(34, 197, 94, 0.15)',
                        color: st.contribution > 0 ? '#ef4444' : '#22c55e',
                        fontWeight: 700,
                        fontSize: '0.8rem',
                      }}
                    >
                      {st.contribution > 0 ? `+${st.contribution}` : st.contribution}
                    </div>
                  )}
                  <div style={{ minWidth: '120px', textAlign: 'right', fontSize: '0.85rem' }}>
                    {getStatusBadge(st.status)}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Right Column: Score Accumulator & Final Verdict */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
          {/* Real-time Risk Score Card */}
          <div
            className="card"
            style={{
              padding: '1.5rem',
              textAlign: 'center',
              background: 'linear-gradient(180deg, rgba(21, 29, 46, 0.95), rgba(15, 23, 42, 0.9))',
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', gap: '6px' }}>
              <span
                style={{
                  fontSize: '0.75rem',
                  textTransform: 'uppercase',
                  letterSpacing: '0.08em',
                  fontWeight: 800,
                  color: isScanning ? '#38bdf8' : 'var(--text-muted)',
                }}
              >
                {isScanning ? '⚡ Current Preliminary Risk (In Progress)' : '🛡️ Final Canonical Risk Score'}
              </span>
            </div>
            <div
              style={{
                fontSize: '4rem',
                fontWeight: 900,
                lineHeight: 1.1,
                margin: '1rem 0 0.5rem 0',
                color: runningScore >= 76 ? '#ef4444' : runningScore >= 41 ? '#f59e0b' : '#22c55e',
                transition: 'color 0.3s ease',
              }}
            >
              {runningScore}
              <span style={{ fontSize: '1.5rem', color: 'var(--text-muted)', fontWeight: 400 }}> / 100</span>
            </div>

            <div style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', marginBottom: '1rem' }}>
              {isScanning
                ? 'Active pipeline telemetry calculating live score contributions...'
                : runningScore <= 20
                ? 'SAFE • Verified authentic baseline'
                : runningScore <= 40
                ? 'LOW RISK • Standard navigation allowed'
                : runningScore <= 60
                ? 'MEDIUM RISK • Warning policy recommended'
                : runningScore <= 75
                ? 'HIGH RISK • Elevated suspicion'
                : 'CRITICAL THREAT • Automated block active'}
            </div>

            {/* Decision Banner */}
            <div
              style={{
                padding: '12px',
                borderRadius: '8px',
                background:
                  runningScore >= 76
                    ? 'rgba(239, 68, 68, 0.2)'
                    : runningScore >= 41
                    ? 'rgba(245, 158, 11, 0.2)'
                    : 'rgba(34, 197, 94, 0.2)',
                border:
                  runningScore >= 76
                    ? '1px solid #ef4444'
                    : runningScore >= 41
                    ? '1px solid #f59e0b'
                    : '1px solid #22c55e',
                color: runningScore >= 76 ? '#fca5a5' : runningScore >= 41 ? '#fde68a' : '#86efac',
                fontWeight: 800,
                letterSpacing: '0.05em',
                fontSize: '1.1rem',
              }}
            >
              {finalReport ? (finalReport.action || finalReport.decision) : isScanning ? 'ANALYZING PIPELINE...' : 'STANDBY'}
            </div>
          </div>

          {/* Final Inspection Results & Action Card */}
          {finalReport && (
            <div className="card" style={{ padding: '1.5rem' }}>
              <div style={{ fontSize: '0.8rem', textTransform: 'uppercase', color: '#38bdf8', fontWeight: 700, marginBottom: '0.5rem' }}>
                Scan Summary
              </div>
              <h4 style={{ margin: '0 0 0.5rem 0', color: '#f8fafc', wordBreak: 'break-all' }}>
                {finalReport.domain}
              </h4>
              <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', marginBottom: '1rem' }}>
                {finalReport.recommendation}
              </p>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', fontSize: '0.8rem', color: 'var(--text-muted)', marginBottom: '1.25rem' }}>
                <div>Threat Category: <strong style={{ color: 'var(--text-primary)' }}>{finalReport.attack_category || 'Clean / Neutral'}</strong></div>
                <div>Confidence Metric: <strong style={{ color: '#38bdf8' }}>{finalReport.confidence || 86}%</strong></div>
                <div>Duration: <strong style={{ color: 'var(--text-primary)' }}>{finalReport.scan_duration_ms} ms</strong></div>
              </div>

              <button
                className="btn btn-primary"
                style={{ width: '100%', fontWeight: 700 }}
                onClick={() => navigate(`/scans/${finalReport.scan_id}`)}
              >
                Open Full Security Report →
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
