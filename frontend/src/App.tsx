/**
 * SecureAI Shield — Main App Router
 * Wires all SOC platform pages including Attack Graph Studio, Extension Hub, MITRE ATT&CK Matrix, and CyberGPT Copilot.
 */

import React, { useEffect } from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { useAuthStore } from './store/authStore';
import MainLayout from './components/layout/MainLayout';

import Login from './pages/Login';
import Dashboard from './pages/Dashboard';
import LiveThreats from './pages/LiveThreats';
import Alerts from './pages/Alerts';
import AlertInvestigation from './pages/AlertInvestigation';
import Incidents from './pages/Incidents';
import Extensions from './pages/Extensions';
import MitreAttack from './pages/MitreAttack';
import ThreatIntelligence from './pages/ThreatIntelligence';
import AttackGraphPage from './pages/AttackGraphPage';
import AIAnalysis from './pages/AIAnalysis';
import CyberGPT from './pages/CyberGPT';
import Users from './pages/Users';
import Devices from './pages/Devices';
import Policies from './pages/Policies';
import Simulation from './pages/Simulation';
import Reports from './pages/Reports';
import AuditLogs from './pages/AuditLogs';
import Settings from './pages/Settings';

function ProtectedRoute({ children }: { children: React.ReactNode }) {
  const isAuthenticated = useAuthStore((s) => s.isAuthenticated);
  if (!isAuthenticated) return <Navigate to="/login" replace />;
  return <>{children}</>;
}

function App() {
  const { loadUser, isAuthenticated } = useAuthStore();

  useEffect(() => {
    loadUser();
  }, [loadUser]);

  return (
    <BrowserRouter>
      <Routes>
        <Route
          path="/login"
          element={isAuthenticated ? <Navigate to="/" replace /> : <Login />}
        />
        <Route
          path="/"
          element={
            <ProtectedRoute>
              <MainLayout />
            </ProtectedRoute>
          }
        >
          <Route index element={<Dashboard />} />
          <Route path="live-threats" element={<LiveThreats />} />
          <Route path="alerts" element={<Alerts />} />
          <Route path="investigation" element={<AlertInvestigation />} />
          <Route path="incidents" element={<Incidents />} />
          <Route path="extensions" element={<Extensions />} />
          <Route path="mitre" element={<MitreAttack />} />
          <Route path="threat-intelligence" element={<ThreatIntelligence />} />
          <Route path="attack-graph" element={<AttackGraphPage />} />
          <Route path="ai-analysis" element={<AIAnalysis />} />
          <Route path="cybergpt" element={<CyberGPT />} />
          <Route path="copilot" element={<CyberGPT />} />
          <Route path="users" element={<Users />} />
          <Route path="devices" element={<Devices />} />
          <Route path="policies" element={<Policies />} />
          <Route path="simulation" element={<Simulation />} />
          <Route path="reports" element={<Reports />} />
          <Route path="audit-logs" element={<AuditLogs />} />
          <Route path="settings" element={<Settings />} />
        </Route>
      </Routes>
    </BrowserRouter>
  );
}

export default App;
