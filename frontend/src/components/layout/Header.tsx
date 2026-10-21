import { useAuthStore } from '../../store/authStore';
import { useLocation, Link } from 'react-router-dom';
import Icon from '../ui/Icon';
const titles: Record<string, string> = {'/':'Overview','/live-protection':'Live protection','/scans':'Website scans','/alerts':'Alerts','/trusted-sites':'Trusted sites','/blocked-sites':'Blocked sites','/attack-history':'Attack history','/cybergpt':'CyberGPT copilot','/profile':'My profile','/settings':'Settings','/incidents':'Incidents','/attack-graph':'Attack graph','/threat-intelligence':'Threat intelligence','/system-health':'System health'};
export default function Header({ menuOpen = false, onMenu }: { menuOpen?: boolean; onMenu?: () => void }) {
  const { user, logout } = useAuthStore();
  const { pathname } = useLocation();
  const title = pathname.startsWith('/scans/') ? 'Website security report' : titles[pathname] || 'Security workspace';
  return <header className="header"><div className="header-breadcrumb"><button className="mobile-menu icon-control" aria-label={menuOpen ? 'Close navigation' : 'Open navigation'} aria-expanded={menuOpen} aria-controls="workspace-navigation" onClick={onMenu}><Icon name={menuOpen ? 'close' : 'menu'} /></button><span>Workspace</span><span className="breadcrumb-slash">/</span><h2 className="header-title">{title}</h2></div><div className="header-actions"><span className="workspace-label"><span /> Personal security</span><Link to="/alerts" className="icon-control" aria-label="View security alerts"><Icon name="bell" size={19} /></Link><span className="header-divider" /><Link to="/profile" className="header-profile" aria-label="View your profile"><div className="user-avatar">{(user?.full_name || user?.username || 'U').charAt(0).toUpperCase()}</div><span>{user?.username || 'Account'}</span></Link><button onClick={logout} className="icon-control" title="Sign out" aria-label="Sign out"><Icon name="logout" size={18} /></button></div></header>;
}
