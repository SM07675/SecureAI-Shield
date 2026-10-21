import { NavLink } from 'react-router-dom';
import { useEffect, useState } from 'react';
import { useAuthStore } from '../../store/authStore';
import Icon from '../ui/Icon';
const primary = [ ['/', 'Overview', 'grid'], ['/live-protection', 'Live protection', 'activity'], ['/scans', 'Website scans', 'globe'], ['/alerts', 'Alerts', 'bell'] ];
const security = [ ['/trusted-sites', 'Trusted sites', 'check'], ['/blocked-sites', 'Blocked sites', 'ban'], ['/attack-history', 'Attack history', 'history'], ['/cybergpt', 'CyberGPT copilot', 'sparkles'] ];
const advanced = [ ['/live-threats', 'Live threats', 'activity'], ['/incidents', 'Incidents', 'folder'], ['/attack-graph', 'Attack graph', 'grid'], ['/threat-intelligence', 'Threat intelligence', 'search'], ['/system-health', 'System health', 'activity'] ];
export default function Sidebar({ open = false, onNavigate }: { open?: boolean; onNavigate?: () => void }) {
  const [mobile, setMobile] = useState(() => window.matchMedia('(max-width: 1024px)').matches);
  useEffect(() => {
    const query = window.matchMedia('(max-width: 1024px)');
    const update = () => setMobile(query.matches);
    query.addEventListener('change', update);
    return () => query.removeEventListener('change', update);
  }, []);
  const user = useAuthStore(s => s.user);
  const analyst = ['admin', 'soc_analyst'].includes((user?.role || '').toLowerCase());
  const links = (items: string[][]) => items.map(([path, label, icon]) => <NavLink key={path} to={path} end={path === '/'} onClick={onNavigate} className={({ isActive }) => `nav-item${isActive ? ' active' : ''}`}><Icon name={icon} size={18} /><span>{label}</span>{path === '/cybergpt' && <span className="ai-tag">AI</span>}</NavLink>);
  return <aside inert={mobile && !open} id="workspace-navigation" className={`sidebar${open ? ' open' : ''}`}><NavLink to="/" onClick={onNavigate} className="sidebar-brand"><div className="brand-mark"><Icon name="shield" size={24} /></div><div><strong>SecureAI <span>Shield</span></strong><small>YOUR SECURITY WORKSPACE</small></div></NavLink><nav className="sidebar-nav" aria-label="Main navigation"><div className="nav-section-title">Workspace</div>{links(primary)}<div className="nav-section-title">Protection</div>{links(security)}{analyst && <><div className="nav-section-title">Security operations</div>{links(advanced)}</>}<div className="nav-section-title">Account</div>{links([['/profile', 'My profile', 'user'], ['/settings', 'Settings', 'settings']])}</nav><div className="sidebar-bottom"><div className="sidebar-tip"><span><Icon name="shield" size={18} /> A little caution goes a long way.</span><p>Check unfamiliar links before sharing personal information.</p><NavLink to="/live-protection" onClick={onNavigate}>Check a website <Icon name="arrow" size={15} /></NavLink></div><div className="sidebar-user"><div className="user-avatar">{(user?.full_name || user?.username || 'U').charAt(0).toUpperCase()}</div><div><strong>{user?.username || 'Your account'}</strong><small>{analyst ? 'Security analyst' : 'Personal workspace'}</small></div><Icon name="shield" size={16} /></div></div></aside>;
}
