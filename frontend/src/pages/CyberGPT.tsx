/**
 * SecureAI Shield — CyberGPT Security Copilot
 * Context-grounded AI assistant powered by NVIDIA NIM & live SOC database telemetry.
 */

import React, { useState, useRef, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import api from '../services/api';

interface Message {
  role: 'user' | 'assistant';
  content: string;
  sources?: string[];
  suggested_actions?: string[];
}

const ADVANCED_SUGGESTIONS = [
  '🚨 Investigate latest Critical Incident #1 and recommend containment',
  '🧩 Analyze Extension PDF QuickReader Pro permissions & risk factors',
  '📡 Is C2 IP 185.220.101.42 malicious and where is it beaconing?',
  '🎯 Explain MITRE ATT&CK techniques mapped to current campaign',
  '📊 Generate executive SOC incident report for corporate leadership',
];

export default function CyberGPT() {
  const navigate = useNavigate();
  const [messages, setMessages] = useState<Message[]>([]);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const messagesEndRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, loading]);

  const sendMessage = async (text?: string) => {
    const msg = text || input.trim();
    if (!msg) return;

    const userMsg: Message = { role: 'user', content: msg };
    setMessages((prev) => [...prev, userMsg]);
    setInput('');
    setLoading(true);

    try {
      const history = messages.map((m) => ({ role: m.role, content: m.content }));
      const data = await api.chatWithCopilot(msg, undefined, history);
      setMessages((prev) => [
        ...prev,
        {
          role: 'assistant',
          content: data.response,
          sources: data.sources || ['SecureAI Live SOC Telemetry', 'NVIDIA NIM Reasoner'],
          suggested_actions: data.suggested_actions || ['Quarantine Malicious Extension', 'View Attack Graph'],
        },
      ]);
    } catch {
      setMessages((prev) => [
        ...prev,
        {
          role: 'assistant',
          content: 'Error connecting to CyberGPT Copilot. Please check that the backend server is active on port 8000.',
        },
      ]);
    } finally {
      setLoading(false);
    }
  };

  const handleActionClick = (action: string) => {
    if (action.includes('Graph')) {
      navigate('/attack-graph');
    } else if (action.includes('Extension') || action.includes('Quarantine')) {
      navigate('/extensions');
    } else if (action.includes('Incident')) {
      navigate('/incidents');
    } else {
      sendMessage(`Execute action: ${action}`);
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      sendMessage();
    }
  };

  return (
    <div className="animate-fade-in" style={{ height: 'calc(100vh - 120px)', display: 'flex', flexDirection: 'column' }}>
      {/* Copilot Header */}
      <div
        className="card"
        style={{
          padding: '14px 20px',
          background: 'var(--bg-elevated)',
          borderRadius: '14px',
          marginBottom: '12px',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: '12px',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
          <div
            style={{
              width: '36px',
              height: '36px',
              borderRadius: '10px',
              background: 'linear-gradient(135deg, #38bdf8, #818cf8)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              fontSize: '1.2rem',
            }}
          >
            🤖
          </div>
          <div>
            <h3 style={{ margin: 0, fontSize: '1.1rem', fontWeight: 800, color: '#f8fafc' }}>
              CyberGPT Security Copilot
            </h3>
            <span style={{ fontSize: '0.8rem', color: '#94a3b8' }}>
              Grounded in live SOC telemetry & knowledge base
            </span>
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
          <span
            style={{
              background: 'rgba(16, 185, 129, 0.15)',
              border: '1px solid rgba(16, 185, 129, 0.3)',
              color: '#10b981',
              padding: '4px 10px',
              borderRadius: '8px',
              fontSize: '0.75rem',
              fontWeight: 700,
            }}
          >
            ⚡ NVIDIA NIM (Llama 3.2 11B)
          </span>
        </div>
      </div>

      {/* Messages Canvas */}
      <div
        className="chat-container"
        style={{
          flex: 1,
          display: 'flex',
          flexDirection: 'column',
          background: 'var(--bg-elevated)',
          borderRadius: '14px',
          overflow: 'hidden',
        }}
      >
        <div className="chat-messages" style={{ flex: 1, overflowY: 'auto', padding: '20px' }}>
          {messages.length === 0 && (
            <div style={{ textAlign: 'center', padding: '30px 20px', maxWidth: '650px', margin: '0 auto' }}>
              <h2 style={{ fontSize: '1.5rem', fontWeight: 800, marginBottom: '8px', color: '#f8fafc' }}>
                Autonomous SOC AI Reasoning
              </h2>
              <p style={{ color: '#94a3b8', fontSize: '0.9rem', marginBottom: '24px', lineHeight: 1.5 }}>
                CyberGPT has direct read access to current platform incidents, telemetry alerts, active browser extensions, and MITRE playbooks. Select a prompt to begin investigation:
              </p>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                {ADVANCED_SUGGESTIONS.map((s, i) => (
                  <button
                    key={i}
                    className="btn btn-secondary"
                    onClick={() => sendMessage(s)}
                    style={{
                      textAlign: 'left',
                      padding: '10px 16px',
                      fontSize: '0.85rem',
                      borderRadius: '10px',
                      background: 'rgba(15, 23, 42, 0.7)',
                      border: '1px solid rgba(255, 255, 255, 0.08)',
                      color: '#e2e8f0',
                    }}
                  >
                    {s}
                  </button>
                ))}
              </div>
            </div>
          )}

          {messages.map((msg, i) => (
            <div
              key={i}
              className={`chat-message ${msg.role}`}
              style={{
                maxWidth: '85%',
                marginBottom: '16px',
                padding: '14px 18px',
                borderRadius: '14px',
                background: msg.role === 'assistant' ? 'rgba(15, 23, 42, 0.8)' : 'linear-gradient(135deg, #0284c7, #2563eb)',
                border: msg.role === 'assistant' ? '1px solid var(--border-secondary)' : 'none',
                alignSelf: msg.role === 'assistant' ? 'flex-start' : 'flex-end',
              }}
            >
              {msg.role === 'assistant' ? (
                <div>
                  <div style={{ whiteSpace: 'pre-wrap', lineHeight: 1.6, color: '#f8fafc', fontSize: '0.92rem' }}>
                    {msg.content}
                  </div>

                  {/* Sources Bar */}
                  {msg.sources && msg.sources.length > 0 && (
                    <div style={{ marginTop: '12px', paddingTop: '10px', borderTop: '1px solid rgba(255,255,255,0.08)', display: 'flex', gap: '6px', flexWrap: 'wrap', alignItems: 'center' }}>
                      <span style={{ fontSize: '0.7rem', color: '#64748b', fontWeight: 600 }}>Grounded Sources:</span>
                      {msg.sources.map((src, idx) => (
                        <span
                          key={idx}
                          style={{
                            background: 'rgba(56, 189, 248, 0.1)',
                            color: '#38bdf8',
                            fontSize: '0.7rem',
                            padding: '2px 6px',
                            borderRadius: '4px',
                            fontFamily: 'var(--font-mono)',
                          }}
                        >
                          {src}
                        </span>
                      ))}
                    </div>
                  )}

                  {/* Suggested Actions */}
                  {msg.suggested_actions && msg.suggested_actions.length > 0 && (
                    <div style={{ marginTop: '10px', display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
                      {msg.suggested_actions.map((act, idx) => (
                        <button
                          key={idx}
                          onClick={() => handleActionClick(act)}
                          className="btn btn-secondary"
                          style={{
                            padding: '4px 10px',
                            fontSize: '0.75rem',
                            borderRadius: '6px',
                            background: 'rgba(245, 158, 11, 0.15)',
                            border: '1px solid rgba(245, 158, 11, 0.3)',
                            color: '#fbbf24',
                            fontWeight: 600,
                          }}
                        >
                          ⚡ {act}
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              ) : (
                <div style={{ color: '#ffffff', fontWeight: 500, fontSize: '0.92rem' }}>{msg.content}</div>
              )}
            </div>
          ))}

          {loading && (
            <div
              className="chat-message assistant"
              style={{
                display: 'flex',
                gap: '10px',
                alignItems: 'center',
                padding: '12px 18px',
                background: 'rgba(15, 23, 42, 0.8)',
                borderRadius: '12px',
                maxWidth: '300px',
              }}
            >
              <span className="loading-spinner" />
              <span style={{ color: '#38bdf8', fontSize: '0.85rem', fontWeight: 600 }}>
                Querying NVIDIA NIM & SOC telemetry...
              </span>
            </div>
          )}

          <div ref={messagesEndRef} />
        </div>

        {/* Input Bar */}
        <div
          className="chat-input-area"
          style={{
            padding: '14px 18px',
            borderTop: '1px solid var(--border-secondary)',
            background: '#090d16',
            display: 'flex',
            gap: '10px',
          }}
        >
          <input
            className="input"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={handleKeyDown}
            placeholder="Ask CyberGPT to analyze alerts, evaluate IOCs, or draft containment actions..."
            disabled={loading}
            style={{ flex: 1, padding: '12px 16px', borderRadius: '10px' }}
          />
          <button
            className="btn btn-primary"
            onClick={() => sendMessage()}
            disabled={loading || !input.trim()}
            style={{ padding: '0 20px', fontWeight: 700, borderRadius: '10px' }}
          >
            Ask Copilot
          </button>
        </div>
      </div>
    </div>
  );
}
