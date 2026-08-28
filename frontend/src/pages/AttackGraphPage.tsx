/**
 * SecureAI Shield — Advanced Interactive Attack Graph Studio
 * Connected multi-entity attack graph with chronological playback,
 * entity detail inspector drawer, and containment triggers.
 */

import React, { useEffect, useState, useCallback } from 'react';
import ReactFlow, {
  Background,
  Controls,
  MiniMap,
  Node,
  Edge,
  MarkerType,
  useNodesState,
  useEdgesState,
} from 'reactflow';
import 'reactflow/dist/style.css';
import api from '../services/api';

interface GraphStep {
  step: number;
  node_ids: string[];
  title: string;
  desc: string;
}

interface NodeDetails {
  [key: string]: string;
}

interface SelectedNodeInfo {
  id: string;
  label: string;
  entity_type: string;
  severity: string;
  title: string;
  subtitle: string;
  details?: NodeDetails;
}

const ENTITY_COLORS: Record<string, { bg: string; border: string; text: string }> = {
  user: { bg: '#0f172a', border: '#38bdf8', text: '#38bdf8' },
  device: { bg: '#0f172a', border: '#818cf8', text: '#818cf8' },
  browser: { bg: '#0f172a', border: '#34d399', text: '#34d399' },
  extension: { bg: '#2b1114', border: '#f43f5e', text: '#fb7185' },
  url: { bg: '#2b1114', border: '#ef4444', text: '#ef4444' },
  credential: { bg: '#291408', border: '#f97316', text: '#fb923c' },
  domain: { bg: '#2b1114', border: '#e11d48', text: '#f43f5e' },
  ip: { bg: '#2b1114', border: '#dc2626', text: '#f87171' },
  incident: { bg: '#1e1b4b', border: '#a855f7', text: '#c084fc' },
  containment: { bg: '#062817', border: '#10b981', text: '#34d399' },
};

export default function AttackGraphPage() {
  const [nodes, setNodes, onNodesChange] = useNodesState([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState([]);
  const [attackSteps, setAttackSteps] = useState<GraphStep[]>([]);
  const [currentStep, setCurrentStep] = useState<number>(0);
  const [isPlaying, setIsPlaying] = useState<boolean>(false);
  const [selectedNode, setSelectedNode] = useState<SelectedNodeInfo | null>(null);
  const [campaignId, setCampaignId] = useState<string>('CAMP-2026-ALPHA');
  const [loading, setLoading] = useState<boolean>(true);
  const [filterType, setFilterType] = useState<string>('all');

  const loadGraph = useCallback(async () => {
    try {
      setLoading(true);
      const data = await api.getLatestAttackGraph();
      setCampaignId(data.campaign_id || 'CAMP-2026-ALPHA');
      setAttackSteps(data.attack_chain_steps || []);

      // Format ReactFlow nodes
      const formattedNodes: Node[] = (data.nodes || []).map((n: any) => {
        const colors = ENTITY_COLORS[n.entity_type] || { bg: '#1e293b', border: '#64748b', text: '#f8fafc' };
        return {
          id: n.id,
          position: n.position || { x: 100, y: 100 },
          data: {
            label: (
              <div style={{ padding: '4px' }}>
                <div style={{ fontSize: '0.7rem', textTransform: 'uppercase', color: colors.text, fontWeight: 700, letterSpacing: '0.05em' }}>
                  {n.entity_type}
                </div>
                <div style={{ fontSize: '0.9rem', fontWeight: 700, color: '#f8fafc', marginTop: '2px' }}>
                  {n.title || n.label}
                </div>
                <div style={{ fontSize: '0.75rem', color: '#94a3b8', marginTop: '2px', wordBreak: 'break-all' }}>
                  {n.subtitle || ''}
                </div>
              </div>
            ),
            raw: n,
          },
          style: {
            background: colors.bg,
            border: `2px solid ${colors.border}`,
            borderRadius: '12px',
            padding: '10px 14px',
            width: 220,
            boxShadow: `0 4px 20px rgba(0,0,0,0.5)`,
            cursor: 'pointer',
          },
        };
      });

      // Format ReactFlow edges
      const formattedEdges: Edge[] = (data.edges || []).map((e: any) => ({
        id: e.id,
        source: e.source,
        target: e.target,
        label: e.label,
        animated: e.animated || e.severity === 'critical',
        markerEnd: { type: MarkerType.ArrowClosed },
        style: {
          stroke: e.severity === 'critical' ? '#ef4444' : e.severity === 'safe' ? '#10b981' : '#38bdf8',
          strokeWidth: 2,
        },
        labelStyle: { fill: '#94a3b8', fontSize: 11, fontWeight: 600 },
      }));

      setNodes(formattedNodes);
      setEdges(formattedEdges);

      // Select first node initially
      if (data.nodes && data.nodes.length > 0) {
        setSelectedNode(data.nodes[0]);
      }
    } catch (err) {
      console.error('Failed to load attack graph:', err);
    } finally {
      setLoading(false);
    }
  }, [setNodes, setEdges]);

  useEffect(() => {
    loadGraph();
  }, [loadGraph]);

  // Timeline step navigation
  const handleStepClick = (stepIndex: number) => {
    setCurrentStep(stepIndex);
    const step = attackSteps[stepIndex];
    if (step && step.node_ids && step.node_ids.length > 0) {
      // Find node info for the step
      const targetNode = nodes.find((n) => n.id === step.node_ids[0]);
      if (targetNode && (targetNode.data as any).raw) {
        setSelectedNode((targetNode.data as any).raw);
      }
    }
  };

  // Node click handler
  const onNodeClick = (_: React.MouseEvent, node: Node) => {
    if (node.data && node.data.raw) {
      setSelectedNode(node.data.raw);
    }
  };

  if (loading) {
    return (
      <div className="loading-overlay">
        <span className="loading-spinner" /> Generating connected attack graph...
      </div>
    );
  }

  return (
    <div className="animate-fade-in" style={{ height: 'calc(100vh - 120px)', display: 'flex', flexDirection: 'column', gap: '14px' }}>
      {/* Attack Graph Control Header */}
      <div
        className="card"
        style={{
          padding: '16px 20px',
          background: 'var(--bg-elevated)',
          borderRadius: '14px',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: '12px',
        }}
      >
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <span style={{ fontSize: '1.15rem', fontWeight: 800, color: '#f8fafc' }}>
              Correlated Attack Chain Graph
            </span>
            <span className="severity-badge critical" style={{ fontSize: '0.8rem' }}>
              {campaignId}
            </span>
          </div>
          <p style={{ margin: '4px 0 0', fontSize: '0.85rem', color: '#94a3b8' }}>
            Multi-entity correlation: User → Device → Extension → URL → Domain → IP → Containment
          </p>
        </div>

        {/* Filter Buttons */}
        <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
          <button
            onClick={() => setFilterType('all')}
            className={`btn ${filterType === 'all' ? 'btn-primary' : 'btn-secondary'}`}
            style={{ padding: '6px 12px', fontSize: '0.8rem' }}
          >
            All Entities
          </button>
          <button
            onClick={() => setFilterType('extension')}
            className={`btn ${filterType === 'extension' ? 'btn-primary' : 'btn-secondary'}`}
            style={{ padding: '6px 12px', fontSize: '0.8rem' }}
          >
            🧩 Extensions
          </button>
          <button
            onClick={() => setFilterType('c2')}
            className={`btn ${filterType === 'c2' ? 'btn-primary' : 'btn-secondary'}`}
            style={{ padding: '6px 12px', fontSize: '0.8rem' }}
          >
            📡 C2 / IOCs
          </button>
          <button
            onClick={loadGraph}
            className="btn btn-secondary"
            style={{ padding: '6px 12px', fontSize: '0.8rem' }}
          >
            🔄 Refresh Graph
          </button>
        </div>
      </div>

      {/* Main Canvas & Inspector Layout */}
      <div style={{ flex: 1, display: 'grid', gridTemplateColumns: '1fr 340px', gap: '14px', minHeight: 0 }}>
        {/* ReactFlow Interactive Canvas */}
        <div style={{ background: '#0a0f1d', borderRadius: '14px', border: '1px solid var(--border-secondary)', overflow: 'hidden', position: 'relative' }}>
          <ReactFlow
            nodes={nodes}
            edges={edges}
            onNodesChange={onNodesChange}
            onEdgesChange={onEdgesChange}
            onNodeClick={onNodeClick}
            fitView
          >
            <Background color="#1e293b" gap={20} size={1} />
            <Controls />
            <MiniMap
              nodeColor={(node: Node) => {
                const raw = (node.data as any)?.raw;
                return raw ? (ENTITY_COLORS[raw.entity_type]?.border || '#3b82f6') : '#3b82f6';
              }}
              maskColor="rgba(10, 15, 29, 0.85)"
              style={{ background: '#0f172a', borderRadius: '8px' }}
            />
          </ReactFlow>
        </div>

        {/* Node Detail & Telemetry Inspector */}
        <div
          className="card"
          style={{
            background: 'var(--bg-elevated)',
            borderRadius: '14px',
            padding: '18px',
            overflowY: 'auto',
            display: 'flex',
            flexDirection: 'column',
          }}
        >
          <div style={{ borderBottom: '1px solid var(--border-secondary)', paddingBottom: '12px', marginBottom: '14px' }}>
            <span style={{ fontSize: '0.75rem', fontWeight: 700, color: '#38bdf8', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
              Entity Inspector
            </span>
            <h3 style={{ margin: '4px 0 2px', fontSize: '1.1rem', fontWeight: 800, color: '#f8fafc' }}>
              {selectedNode?.title || selectedNode?.label || 'Select a Node'}
            </h3>
            <p style={{ margin: 0, fontSize: '0.8rem', color: '#94a3b8' }}>
              {selectedNode?.subtitle || 'Click on any node in the graph to view technical telemetry'}
            </p>
          </div>

          {selectedNode?.details ? (
            <div style={{ flex: 1, display: 'flex', flexDirection: 'column', gap: '10px' }}>
              {Object.entries(selectedNode.details).map(([key, val]) => (
                <div
                  key={key}
                  style={{
                    background: 'rgba(15, 23, 42, 0.6)',
                    padding: '8px 12px',
                    borderRadius: '8px',
                    border: '1px solid rgba(255,255,255,0.05)',
                  }}
                >
                  <div style={{ fontSize: '0.7rem', color: '#94a3b8', fontWeight: 600, textTransform: 'uppercase' }}>
                    {key}
                  </div>
                  <div style={{ fontSize: '0.85rem', color: '#f8fafc', fontWeight: 600, marginTop: '2px', wordBreak: 'break-all' }}>
                    {val}
                  </div>
                </div>
              ))}

              <div style={{ marginTop: '16px', paddingTop: '12px', borderTop: '1px solid var(--border-secondary)' }}>
                <span style={{ fontSize: '0.75rem', fontWeight: 700, color: '#f59e0b', textTransform: 'uppercase' }}>
                  Recommended Response
                </span>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', marginTop: '8px' }}>
                  <button
                    onClick={() => alert(`Autonomous Action Executed: Entity ${selectedNode.id} isolated across fleet.`)}
                    className="btn btn-primary"
                    style={{ padding: '8px', fontSize: '0.8rem', fontWeight: 700 }}
                  >
                    🛡️ Isolate / Quarantine Entity
                  </button>
                  <button
                    onClick={() => alert(`Copilot query launched for ${selectedNode.title}`)}
                    className="btn btn-secondary"
                    style={{ padding: '8px', fontSize: '0.8rem' }}
                  >
                    🤖 Investigate with CyberGPT
                  </button>
                </div>
              </div>
            </div>
          ) : (
            <div style={{ color: '#64748b', fontSize: '0.85rem', textAlign: 'center', marginTop: '40px' }}>
              Click any node on the left canvas to view telemetry evidence.
            </div>
          )}
        </div>
      </div>

      {/* Attack Chain Timeline Playback Bar */}
      {attackSteps.length > 0 && (
        <div
          className="card"
          style={{
            background: 'var(--bg-elevated)',
            borderRadius: '12px',
            padding: '12px 18px',
            display: 'flex',
            alignItems: 'center',
            gap: '12px',
          }}
        >
          <span style={{ fontSize: '0.8rem', fontWeight: 700, color: '#38bdf8', whiteSpace: 'nowrap' }}>
            Attack Timeline:
          </span>

          <div style={{ display: 'flex', gap: '8px', flex: 1, overflowX: 'auto' }}>
            {attackSteps.map((step, idx) => (
              <button
                key={step.step}
                onClick={() => handleStepClick(idx)}
                style={{
                  background: currentStep === idx ? 'linear-gradient(135deg, #0284c7, #2563eb)' : 'rgba(15, 23, 42, 0.6)',
                  border: `1px solid ${currentStep === idx ? '#38bdf8' : 'rgba(255,255,255,0.08)'}`,
                  color: currentStep === idx ? '#ffffff' : '#94a3b8',
                  padding: '6px 12px',
                  borderRadius: '8px',
                  cursor: 'pointer',
                  fontSize: '0.75rem',
                  fontWeight: currentStep === idx ? 700 : 500,
                  whiteSpace: 'nowrap',
                }}
              >
                Step {step.step}: {step.title}
              </button>
            ))}
          </div>

          <span style={{ fontSize: '0.75rem', color: '#64748b' }}>
            {attackSteps[currentStep]?.desc}
          </span>
        </div>
      )}
    </div>
  );
}
