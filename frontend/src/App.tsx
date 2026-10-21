/**
 * SecureAI Shield — Main App Router
 * Section 4 & 7 compliant:
 * Seamless integration of User Security Platform routes and role-gated Advanced SOC modules.
 */

import React, { useEffect } from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { useAuthStore } from './store/authStore';
import MainLayout from './components/layout/MainLayout';

import Login from './pages/Login';
import Overview from './pages/Overview';
import LiveProtection from './pages/LiveProtection';
import WebsiteScans from './pages/WebsiteScans';
import WebsiteSecurityReport from './pages/WebsiteSecurityReport';
import Alerts from './pages/Alerts';
import TrustedSites from './pages/TrustedSites';
import BlockedSites from './pages/BlockedSites';
import AttackHistory from './pages/AttackHistory';
import Profile from './pages/Profile';
import CyberGPT from './pages/CyberGPT';
import Settings from './pages/Settings';

// Advanced SOC Operations
import LiveThreats from './pages/LiveThreats';
import Incidents from './pages/Incidents';
import AttackGraphPage from './pages/AttackGraphPage';
import ThreatIntelligence from './pages/ThreatIntelligence';
import SystemHealth from './pages/SystemHealth';
import AlertInvestigation from './pages/AlertInvestigation';
import Extensions from './pages/Extensions';
import MitreAttack from './pages/MitreAttack';
import AIAnalysis from './pages/AIAnalysis';
import Simulation from './pages/Simulation';
import AuditLogs from './pages/AuditLogs';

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
          {/* Section 7 Primary User Navigation */}
          <Route index element={<Overview />} />
          <Route path="live-protection" element={<LiveProtection />} />
          <Route path="scans" element={<WebsiteScans />} />
          <Route path="scans/:scanId" element={<WebsiteSecurityReport />} />
          <Route path="alerts" element={<Alerts />} />
          <Route path="trusted-sites" element={<TrustedSites />} />
          <Route path="blocked-sites" element={<BlockedSites />} />
          <Route path="attack-history" element={<AttackHistory />} />
          <Route path="profile" element={<Profile />} />
          <Route path="cybergpt" element={<CyberGPT />} />
          <Route path="copilot" element={<CyberGPT />} />
          <Route path="settings" element={<Settings />} />

          {/* Advanced / SOC Operations */}
          <Route path="live-threats" element={<LiveThreats />} />
          <Route path="incidents" element={<Incidents />} />
          <Route path="attack-graph" element={<AttackGraphPage />} />
          <Route path="threat-intelligence" element={<ThreatIntelligence />} />
          <Route path="system-health" element={<SystemHealth />} />
          <Route path="investigation" element={<AlertInvestigation />} />
          <Route path="extensions" element={<Extensions />} />
          <Route path="mitre" element={<MitreAttack />} />
          <Route path="ai-analysis" element={<AIAnalysis />} />
          <Route path="simulation" element={<Simulation />} />
          <Route path="audit-logs" element={<AuditLogs />} />
        </Route>
      </Routes>
    </BrowserRouter>
  );
}

export default App;
