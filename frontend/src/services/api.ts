/**
 * SecureAI Shield — API Service
 * Centralized API client for all backend communication.
 */

import axios, { AxiosInstance, AxiosRequestConfig } from 'axios';

const API_BASE_URL = import.meta.env.VITE_API_URL || 'http://localhost:8000';

class ApiService {
  private client: AxiosInstance;

  constructor() {
    this.client = axios.create({
      baseURL: API_BASE_URL,
      timeout: 30000,
      headers: { 'Content-Type': 'application/json' },
    });

    // Request interceptor — attach JWT
    this.client.interceptors.request.use((config) => {
      const token = localStorage.getItem('access_token');
      if (token) {
        config.headers.Authorization = `Bearer ${token}`;
      }
      return config;
    });

    // Response interceptor — handle 401
    this.client.interceptors.response.use(
      (response) => response,
      async (error) => {
        if (error.response?.status === 401) {
          const refreshToken = localStorage.getItem('refresh_token');
          if (refreshToken) {
            try {
              const res = await axios.post(`${API_BASE_URL}/api/auth/refresh`, {
                refresh_token: refreshToken,
              });
              localStorage.setItem('access_token', res.data.access_token);
              localStorage.setItem('refresh_token', res.data.refresh_token);
              error.config.headers.Authorization = `Bearer ${res.data.access_token}`;
              return this.client(error.config);
            } catch {
              localStorage.clear();
              window.location.href = '/login';
            }
          } else {
            localStorage.clear();
            window.location.href = '/login';
          }
        }
        return Promise.reject(error);
      }
    );
  }

  // Auth
  async login(username: string, password: string) {
    const res = await this.client.post('/api/auth/login', { username, password });
    return res.data;
  }

  async register(email: string, username: string, password: string, full_name?: string) {
    const res = await this.client.post('/api/auth/register', { email, username, password, full_name });
    return res.data;
  }

  async getMe() {
    const res = await this.client.get('/api/auth/me');
    return res.data;
  }

  // Dashboard
  async getDashboardStats() {
    const res = await this.client.get('/api/dashboard/stats');
    return res.data;
  }

  async getRecentAlerts(limit = 10) {
    const res = await this.client.get(`/api/dashboard/recent-alerts?limit=${limit}`);
    return res.data;
  }

  async getSeverityDistribution() {
    const res = await this.client.get('/api/dashboard/severity-distribution');
    return res.data;
  }

  // Phishing & Pre-Navigation Gateway Analysis
  async analyzeUrl(url: string, page_data?: Record<string, unknown>) {
    const res = await this.client.post('/api/phishing/analyze', { url, page_data });
    return res.data;
  }

  async inspectUrlGateway(url: string) {
    const res = await this.client.post('/api/gateway/inspect', { url });
    return res.data;
  }

  // Alerts
  async getAlerts(params?: { severity?: string; status?: string; limit?: number }) {
    const res = await this.client.get('/api/alerts/', { params });
    return res.data;
  }

  async createAlert(data: Record<string, unknown>) {
    const res = await this.client.post('/api/alerts/', data);
    return res.data;
  }

  async updateAlert(id: number, data: Record<string, unknown>) {
    const res = await this.client.patch(`/api/alerts/${id}`, data);
    return res.data;
  }

  // Incidents
  async getIncidents(params?: { status?: string; severity?: string; limit?: number }) {
    const res = await this.client.get('/api/incidents/', { params });
    return res.data;
  }

  async createIncident(data: Record<string, unknown>) {
    const res = await this.client.post('/api/incidents/', data);
    return res.data;
  }

  async getIncident(id: number) {
    const res = await this.client.get(`/api/incidents/${id}`);
    return res.data;
  }

  async updateIncident(id: number, data: Record<string, unknown>) {
    const res = await this.client.patch(`/api/incidents/${id}`, data);
    return res.data;
  }

  // Threat Intelligence
  async lookupIndicator(indicator: string, indicator_type: string) {
    const res = await this.client.post('/api/threat-intelligence/lookup', { indicator, indicator_type });
    return res.data;
  }

  async getTIProviders() {
    const res = await this.client.get('/api/threat-intelligence/providers');
    return res.data;
  }

  // Risk Engine
  async calculateRisk(data: Record<string, number>) {
    const res = await this.client.post('/api/risk/calculate', data);
    return res.data;
  }

  // Browser Extensions Security Hub
  async getExtensions() {
    const res = await this.client.get('/api/extensions/');
    return res.data;
  }

  async quarantineExtension(extensionId: string, quarantined: boolean, reason?: string) {
    const res = await this.client.post(`/api/extensions/${extensionId}/quarantine`, {
      quarantined,
      reason,
    });
    return res.data;
  }

  async submitExtensionTelemetry(data: Record<string, unknown>) {
    const res = await this.client.post('/api/extensions/telemetry', data);
    return res.data;
  }

  // Attack Graph
  async getLatestAttackGraph() {
    const res = await this.client.get('/api/attack-graph/latest');
    return res.data;
  }

  async getIncidentAttackGraph(incidentId: number) {
    const res = await this.client.get(`/api/attack-graph/incident/${incidentId}`);
    return res.data;
  }

  // MITRE ATT&CK Matrix
  async getMitreMatrix() {
    const res = await this.client.get('/api/mitre/matrix');
    return res.data;
  }

  // Simulation
  async runComprehensiveSimulation() {
    const res = await this.client.post('/api/simulation/run/comprehensive');
    return res.data;
  }

  async runSimulation(scenario: string) {
    const res = await this.client.post(`/api/simulation/run/${scenario}`);
    return res.data;
  }

  async getSimulationScenarios() {
    const res = await this.client.get('/api/simulation/scenarios');
    return res.data;
  }

  // CyberGPT
  async chatWithCopilot(message: string, context?: Record<string, unknown>, history?: Array<{role: string; content: string}>) {
    const res = await this.client.post('/api/copilot/chat', {
      message, context, conversation_history: history,
    });
    return res.data;
  }

  async analyzeWithCopilot(data: Record<string, unknown>) {
    const res = await this.client.post('/api/copilot/analyze', data);
    return res.data;
  }

  // Audit Logs
  async getAuditLogs(limit = 50) {
    const res = await this.client.get(`/api/dashboard/audit-logs?limit=${limit}`);
    return res.data;
  }

  // Health
  async healthCheck() {
    const res = await this.client.get('/health');
    return res.data;
  }
}

export const api = new ApiService();
export default api;
