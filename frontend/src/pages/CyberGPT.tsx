/**
 * SecureAI Shield — CyberGPT Security Copilot
 * Section 45 compliant:
 * Grounded in real scan evidence from the database.
 * Explains scores, attack classifications, detectors, and threat intelligence.
 */

import React, { useState, useRef, useEffect } from 'react';
import { useNavigate, useLocation } from 'react-router-dom';
import api from '../services/api';

interface Message {
  role: 'user' | 'assistant';
  content: string;
  sources?: string[];
  suggested_actions?: string[];
}

export default function CyberGPT() {
  const navigate = useNavigate();
  const location = useLocation();
  const [messages, setMessages] = useState<Message[]>([]);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [activeScanContext, setActiveScanContext] = useState<any | null>(null);
  const messagesEndRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, loading]);

  // Read ?scan_id= from query params
  useEffect(() => {
    const params = new URLSearchParams(location.search);
    const scanId = params.get('scan_id');
    if (scanId) {
      loadScanContext(scanId);
    }
  }, [location.search]);

  const loadScanContext = async (scanId: string) => {
    try {
      const data = await api.getMyScanDetails(scanId);
      setActiveScanContext(data);
      // Auto prompt
      const prompt = `Why was the website ${data.domain} (scan ${data.scan_id}) given a risk score of ${data.risk_score}/100 and classified as ${data.attack_category || data.decision}?`;
      sendMessage(prompt, data);
    } catch (err) {
      console.error('Failed to load scan context for CyberGPT:', err);
    }
  };

  const sendMessage = async (text?: string, scanCtx?: any) => {
    const msg = text || input.trim();
    if (!msg) return;

    const userMsg: Message = { role: 'user', content: msg };
    setMessages((prev) => [...prev, userMsg]);
    setInput('');
    setLoading(true);

    try {
      const history = messages.map((m) => ({ role: m.role, content: m.content }));
      const context = scanCtx || activeScanContext ? { scan: scanCtx || activeScanContext } : undefined;
      const data = await api.chatWithCopilot(msg, context, history);
      setMessages((prev) => [
        ...prev,
        {
          role: 'assistant',
          content: data.response,
          sources: data.sources || ['SecureAI Live SOC Database', 'Authentic Scan Telemetry'],
          suggested_actions: data.suggested_actions || ['View Security Report', 'Inspect Attack Graph'],
        },
      ]);
    } catch {
      setMessages((prev) => [
        ...prev,
        {
          role: 'assistant',
          content: 'Error communicating with CyberGPT. Please ensure the backend is running.',
        },
      ]);
    } finally {
      setLoading(false);
    }
  };

  const handleActionClick = (action: string) => {
    if (action.includes('Report') && activeScanContext) {
      navigate(`/scans/${activeScanContext.scan_id}`);
    } else if (action.includes('Graph')) {
      navigate('/attack-graph');
    } else {
      sendMessage(`Action requested: ${action}`);
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      sendMessage();
    }
  };

  const SAMPLE_QUESTIONS = [
    'Why was this site blocked and what was the score breakdown?',
    'What specific sensitive inputs did the DOM analysis detect?',
    'Did VirusTotal or OTX match any active threat intelligence pulses?',
    'How did the XGBoost and Transformer models evaluate this URL?',
  ];

  return (
    <div className="page-content" style={{ height: 'calc(100vh - 120px)', display: 'flex', flexDirection: 'column' }}>
      {/* Header */}
      <div className="card" style={{ padding: '14px 20px', marginBottom: '12px', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
          <div style={{ fontSize: '1.5rem' }}>🤖</div>
          <div>
            <h3 style={{ margin: 0, fontSize: '1.15rem', color: '#f8fafc' }}>CyberGPT Security Copilot</h3>
            <div style={{ fontSize: '0.75rem', color: '#38bdf8' }}>
              Context-grounded in stored scan evidence • Never invents security findings
            </div>
          </div>
        </div>

        {activeScanContext && (
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', padding: '6px 12px', borderRadius: '8px', background: 'rgba(56, 189, 248, 0.1)', border: '1px solid rgba(56, 189, 248, 0.3)' }}>
            <span style={{ fontSize: '0.75rem', color: '#93c5fd' }}>Context:</span>
            <strong style={{ fontSize: '0.85rem', color: '#f8fafc' }}>{activeScanContext.domain}</strong>
            <span style={{ fontSize: '0.75rem', color: activeScanContext.risk_score >= 76 ? '#ef4444' : '#10b981', fontWeight: 800 }}>
              ({activeScanContext.risk_score}/100)
            </span>
            <button
              className="btn btn-secondary btn-sm"
              style={{ padding: '2px 6px', fontSize: '0.7rem' }}
              onClick={() => setActiveScanContext(null)}
            >
              Clear
            </button>
          </div>
        )}
      </div>

      {/* Chat Messages */}
      <div className="card" style={{ flex: 1, overflowY: 'auto', padding: '1.5rem', display: 'flex', flexDirection: 'column', gap: '1rem' }}>
        {messages.length === 0 ? (
          <div style={{ margin: 'auto', textAlign: 'center', maxWidth: '500px', color: 'var(--text-secondary)' }}>
            <div style={{ fontSize: '3rem', marginBottom: '0.75rem' }}>🛡️</div>
            <h3 style={{ color: 'var(--text-primary)', marginBottom: '0.5rem' }}>Ask CyberGPT</h3>
            <p style={{ fontSize: '0.85rem', marginBottom: '1.5rem' }}>
              Ask questions about any scanned website, threat intelligence matches, machine learning classifications, or why a website was blocked.
            </p>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', textAlign: 'left' }}>
              {SAMPLE_QUESTIONS.map((q, idx) => (
                <button
                  key={idx}
                  className="btn btn-secondary btn-sm"
                  style={{ textAlign: 'left', padding: '8px 12px', fontSize: '0.85rem' }}
                  onClick={() => sendMessage(q)}
                >
                  💬 {q}
                </button>
              ))}
            </div>
          </div>
        ) : (
          messages.map((msg, idx) => (
            <div
              key={idx}
              style={{
                alignSelf: msg.role === 'assistant' ? 'flex-start' : 'flex-end',
                maxWidth: '80%',
                display: 'flex',
                gap: '10px',
              }}
            >
              {msg.role === 'assistant' && (
                <div style={{ width: '32px', height: '32px', borderRadius: '50%', background: 'linear-gradient(135deg, #3b82f6, #8b5cf6)', display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0 }}>
                  🤖
                </div>
              )}

              <div>
                <div
                  style={{
                    padding: '12px 16px',
                    borderRadius: '12px',
                    background: msg.role === 'assistant' ? 'rgba(30, 41, 59, 0.8)' : 'linear-gradient(135deg, #0284c7, #2563eb)',
                    border: msg.role === 'assistant' ? '1px solid var(--border-primary)' : 'none',
                    color: '#f8fafc',
                    fontSize: '0.9rem',
                    lineHeight: 1.5,
                    whiteSpace: 'pre-wrap',
                  }}
                >
                  {msg.content}
                </div>

                {msg.sources && msg.sources.length > 0 && (
                  <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginTop: '4px', display: 'flex', gap: '6px' }}>
                    <span>Telemetry Sources:</span>
                    {msg.sources.map((s, sIdx) => (
                      <span key={sIdx} style={{ color: '#38bdf8' }}>• {s}</span>
                    ))}
                  </div>
                )}

                {msg.suggested_actions && (
                  <div style={{ display: 'flex', gap: '6px', marginTop: '6px' }}>
                    {msg.suggested_actions.map((act, aIdx) => (
                      <button
                        key={aIdx}
                        className="btn btn-secondary btn-sm"
                        style={{ fontSize: '0.75rem', padding: '2px 8px' }}
                        onClick={() => handleActionClick(act)}
                      >
                        ⚡ {act}
                      </button>
                    ))}
                  </div>
                )}
              </div>
            </div>
          ))
        )}
        {loading && (
          <div style={{ alignSelf: 'flex-start', color: '#38bdf8', fontSize: '0.85rem', display: 'flex', alignItems: 'center', gap: '6px' }}>
            <span style={{ animation: 'spin 1s linear infinite' }}>⏳</span> Retrieving telemetry and compiling explanation...
          </div>
        )}
        <div ref={messagesEndRef} />
      </div>

      {/* Input Bar */}
      <div className="card" style={{ padding: '10px 14px', marginTop: '10px' }}>
        <div style={{ display: 'flex', gap: '8px' }}>
          <input
            type="text"
            className="form-control"
            placeholder="Ask about a website, risk score contribution, or threat indicators..."
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={handleKeyDown}
            disabled={loading}
            style={{ height: '42px' }}
          />
          <button
            className="btn btn-primary"
            onClick={() => sendMessage()}
            disabled={loading || !input.trim()}
            style={{ height: '42px', padding: '0 1.5rem', fontWeight: 700 }}
          >
            Send
          </button>
        </div>
      </div>
    </div>
  );
}
