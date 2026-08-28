/**
 * SecureAI Shield — Header
 */

import { useAuthStore } from '../../store/authStore';
import { useLocation } from 'react-router-dom';

const PAGE_TITLES: Record<string, string> = {
  '/': 'Security Overview',
  '/alerts': 'Alerts',
  '/incidents': 'Incidents',
  '/threat-intelligence': 'Threat Intelligence',
  '/cybergpt': 'CyberGPT Security Copilot',
  '/simulation': 'Security Simulation',
  '/settings': 'Settings',
};

export default function Header() {
  const { user, logout } = useAuthStore();
  const location = useLocation();
  const title = PAGE_TITLES[location.pathname] || 'SecureAI Shield';

  return (
    <header className="header">
      <h2 className="header-title">{title}</h2>
      <div className="header-actions">
        <span style={{ color: 'var(--color-safe)', fontSize: '0.8rem', fontWeight: 600 }}>
          ● System Online
        </span>
        {user && (
          <span style={{ color: 'var(--text-secondary)', fontSize: '0.85rem' }}>
            {user.username} ({user.role})
          </span>
        )}
        <button className="btn btn-secondary btn-sm" onClick={logout}>
          Logout
        </button>
      </div>
    </header>
  );
}
