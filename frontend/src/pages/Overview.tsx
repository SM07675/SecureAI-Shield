import { useEffect, useState, type CSSProperties, type FormEvent } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import api from '../services/api';
import { useAuthStore } from '../store/authStore';
import Icon from '../components/ui/Icon';
export interface UserDashboardData {
  protection_status: string;
  today: { websites_scanned: number; threats_blocked: number; warnings: number; trusted_sites: number };
  all_time: { total_scans: number; total_threats_blocked: number; trusted_sites_count: number; blocked_sites_count: number };
  severity_distribution: Record<string, number>;
  recent_activity: { scan_id: string; url: string; sanitized_url: string; domain: string; risk_score: number; severity: string; decision: string; action: string; is_blocked: boolean; attack_category: string; created_at: string }[];
}
export default function Overview() {
  const [data, setData] = useState<UserDashboardData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const load = async () => {
    setLoading(true); setError('');
    try { setData(await api.getMyDashboard()); }
    catch { setError('We could not update your overview. Check your connection and try again.'); }
    finally { setLoading(false); }
  };
  useEffect(() => { void load(); }, []);
  if (!data) return <div className="overview-state"><div className="overview-state-icon"><Icon name="shield" size={32} /></div><h1>{loading ? 'Getting your security overview ready…' : 'Your overview is unavailable'}</h1><p>{loading ? 'Loading your latest website checks and activity.' : error}</p>{!loading && <button className="dash-button primary" onClick={() => void load()}><Icon name="refresh" size={17} /> Try again</button>}</div>;
  return <><OverviewContent data={data} refreshing={loading} onRefresh={() => void load()} />{error && <div className="dashboard-error" role="alert">{error}</div>}</>;
}
const readable = (value: string) => value.toLowerCase().replace(/_/g, ' ').replace(/^./, char => char.toUpperCase());
export function OverviewContent({ data, refreshing = false, onRefresh }: { data: UserDashboardData; refreshing?: boolean; onRefresh?: () => void }) {
  const navigate = useNavigate();
  const user = useAuthStore(s => s.user);
  const [url, setUrl] = useState('');
  const [urlError, setUrlError] = useState('');
  const [filter, setFilter] = useState('all');
  const today = data.today;
  const decision = (item: UserDashboardData['recent_activity'][number]) => item.is_blocked || item.action === 'BLOCK' || ['BLOCK','MALICIOUS'].includes(item.decision) ? 'blocked' : item.action === 'WARN' || ['WARN','SUSPICIOUS','DEEP_SCAN'].includes(item.decision) ? 'review' : 'allowed';
  const activities = data.recent_activity.filter(item => filter === 'all' || decision(item) === filter);
  const inspect = (event: FormEvent) => {
    event.preventDefault(); setUrlError('');
    try {
      const parsed = new URL(url.includes('://') ? url.trim() : `https://${url.trim()}`);
      if (!['http:', 'https:'].includes(parsed.protocol) || !parsed.hostname.includes('.') && parsed.hostname !== 'localhost' || parsed.username || parsed.password) throw new Error();
      navigate(`/live-protection?url=${encodeURIComponent(parsed.href)}`);
    } catch { setUrlError('Enter a website address, such as example.com or https://example.com.'); }
  };
  const counts = { low: 0, review: 0, critical: 0, other: 0 };
  Object.entries(data.severity_distribution || {}).forEach(([severity, count]) => { const name = severity.toLowerCase(); counts[name === 'safe' || name === 'low' ? 'low' : name === 'medium' || name === 'high' ? 'review' : name === 'critical' ? 'critical' : 'other'] += Math.max(0, Number(count) || 0); });
  const total = counts.low + counts.review + counts.critical + counts.other;
  const lowEnd = total ? counts.low / total * 100 : 0;
  const reviewEnd = total ? (counts.low + counts.review) / total * 100 : 0;
  const criticalEnd = total ? (counts.low + counts.review + counts.critical) / total * 100 : 0;
  const ring = total ? `conic-gradient(#55d7b6 0% ${lowEnd}%, #e9b65e ${lowEnd}% ${reviewEnd}%, #f58291 ${reviewEnd}% ${criticalEnd}%, #6d809b ${criticalEnd}% 100%)` : '#263447';
  const metrics = [
    { label: 'Websites scanned', value: today.websites_scanned, icon: 'globe', tone: 'blue', note: 'Links checked today', path: '/scans' },
    { label: 'Threats blocked', value: today.threats_blocked, icon: 'shield', tone: 'rose', note: 'High-risk results today', path: '/blocked-sites' },
    { label: 'Warnings issued', value: today.warnings, icon: 'bell', tone: 'amber', note: 'Websites needing a closer look', path: '/alerts' },
    { label: 'Trusted websites', value: today.trusted_sites, icon: 'check', tone: 'mint', note: 'In your personal trusted list', path: '/trusted-sites' },
  ];
  return <div className="security-overview"><div className="overview-heading"><div><div className="dash-eyebrow">YOUR PERSONAL SECURITY WORKSPACE</div><h1>Security at a glance<span>.</span></h1><p>A little more clarity. A lot more peace of mind.</p></div><div className="overview-heading-actions"><span className="overview-date">{new Date().toLocaleDateString(undefined, { month:'short', day:'numeric', year:'numeric' })}</span><button className="dash-button secondary" onClick={onRefresh} disabled={refreshing || !onRefresh}><Icon name="refresh" size={16} />{refreshing ? 'Updating…' : 'Refresh'}</button></div></div>
    <section className="protection-hero"><div className="hero-copy"><span className="hero-kicker"><span /> {data.protection_status === 'ACTIVE' ? 'Your security overview is connected' : 'Review your protection settings'}</span><h2>Explore the web.<br /><span>Keep the risks in sight.</span></h2><p>{today.threats_blocked ? `${today.threats_blocked} high-risk ${today.threats_blocked === 1 ? 'website was' : 'websites were'} flagged today. Review the findings and stay in control of where you browse.` : 'Check unfamiliar websites, understand the warning signs, and make confident browsing decisions.'}</p><Link className="hero-link" to="/live-protection">Open live protection <Icon name="arrow" size={17} /></Link></div><div className="hero-art" aria-hidden="true"><div className="orbit orbit-one" /><div className="orbit orbit-two" /><div className="orbit orbit-three" /><span className="orbit-point point-one" /><span className="orbit-point point-two" /><span className="orbit-point point-three" /><div className="hero-shield"><Icon name="shield" size={92} /></div><span className="hero-art-caption">CHECK. UNDERSTAND. DECIDE.</span></div></section>
    <section className="website-check"><div className="check-heading"><span className="check-icon"><Icon name="search" size={20} /></span><div><h2>Check before you click</h2><p>Get a clearer picture of a website’s risk.</p></div></div><form onSubmit={inspect}><label className="scan-url"><Icon name="globe" size={18} /><input aria-label="Website address to inspect" aria-invalid={!!urlError} aria-describedby={urlError ? 'scan-url-error' : undefined} placeholder="Paste a website address or suspicious link…" value={url} onChange={event => setUrl(event.target.value)} required spellCheck={false} /><span className="input-hint">URL</span></label><button className="dash-button primary" type="submit">Inspect website <Icon name="arrow" size={17} /></button></form>{urlError && <p id="scan-url-error" role="alert" className="scan-url-error">{urlError}</p>}</section>
    <div className="section-heading"><h2>Today’s activity</h2><span>Just your account. Just your activity.</span></div><section className="overview-metrics" aria-label="Today’s security metrics">{metrics.map(metric => <Link to={metric.path} className={`metric-tile ${metric.tone}`} key={metric.label}><div className="metric-top"><span>{metric.label}</span><span className="metric-icon"><Icon name={metric.icon} size={19} /></span></div><strong>{metric.value.toLocaleString()}</strong><div className="metric-bottom"><span>{metric.note}</span><Icon name="arrow" size={15} /></div></Link>)}</section>
    <div className="overview-lower"><section className="activity-panel"><div className="panel-heading"><div><h2>Recent activity</h2><p>Your latest website checks and security decisions.</p></div><Link to="/scans" className="subtle-link">View all scans <Icon name="arrow" size={15} /></Link></div><div className="activity-filters" aria-label="Filter recent activity">{[['all','All activity'],['blocked','Blocked'],['review','Needs review']].map(([value,label]) => <button key={value} className={filter === value ? 'selected' : ''} aria-pressed={filter === value} onClick={() => setFilter(value)}>{label}{value === 'all' && <span>{data.recent_activity.length}</span>}</button>)}</div><div className="activity-table-wrap"><table className="activity-table"><thead><tr><th>Website</th><th>Risk score</th><th>Decision</th><th>Finding</th><th>Checked</th><th><span className="sr-only">Report</span></th></tr></thead><tbody>{activities.map(item => { const state = decision(item); const score = Math.max(0, Math.min(100, item.risk_score)); const time = new Date(item.created_at); return <tr key={item.scan_id}><td><div className="website-cell"><span className={`website-avatar ${state}`}><Icon name={state === 'blocked' ? 'shield' : 'globe'} size={18} /></span><div><Link to={`/scans/${encodeURIComponent(item.scan_id)}`} className="website-name">{item.domain || 'Website'}</Link><span className="website-url" title={item.sanitized_url}>{item.sanitized_url || item.domain}</span></div></div></td><td><div className={`activity-risk ${score >= 76 ? 'blocked' : score >= 41 ? 'review' : 'allowed'}`}><strong>{Number(score.toFixed(1))}<small>/100</small></strong><span><i style={{width:`${score}%`}} /></span></div></td><td><span className={`decision-pill ${state}`}><span />{state === 'blocked' ? 'Blocked' : state === 'review' ? 'Review' : 'Allowed'}</span></td><td className="finding-cell">{item.attack_category && item.attack_category.toLowerCase() !== 'none' ? readable(item.attack_category) : 'No major warning signs'}</td><td className="checked-cell">{Number.isFinite(time.getTime()) ? <time dateTime={item.created_at} title={time.toLocaleString()}>{time.toLocaleTimeString([], {hour:'2-digit', minute:'2-digit'})}<small>{time.toLocaleDateString([], {month:'short', day:'numeric'})}</small></time> : 'Unavailable'}</td><td><Link className="row-report" to={`/scans/${encodeURIComponent(item.scan_id)}`} aria-label={`View report for ${item.domain}`}><Icon name="external" size={16} /></Link></td></tr>; })}</tbody></table></div>{!activities.length && <div className="activity-empty"><Icon name="globe" size={27} /><h3>{data.recent_activity.length ? 'Nothing here needs review.' : 'Your first scan starts here.'}</h3><p>{data.recent_activity.length ? 'Try another filter to see more activity.' : 'Check a website above to see your findings here.'}</p></div>}<div className="activity-footnote"><Icon name="history" size={14} /> Most recent checks · {user?.username || 'Your account'}</div></section>
    <aside className="overview-rail"><section className="risk-summary"><div className="panel-heading"><div><h2>Your risk landscape</h2><p>All-time scan severity</p></div><Icon name="activity" size={18} /></div><div className="severity-ring" style={{'--ring':ring} as CSSProperties} role="img" aria-label={`${counts.low} low risk, ${counts.review} needing review, ${counts.critical} critical, ${counts.other} unclassified scans`}><div><strong>{total.toLocaleString()}</strong><span>assessed scans</span></div></div><div className="risk-legend">{[['low','Low risk'],['review','Needs review'],['critical','Critical'], ...(counts.other ? [['other','Unclassified']] : [])].map(([value,label]) => <div key={value}><span className={`legend-dot ${value}`} /><span>{label}</span><strong>{counts[value as keyof typeof counts]}</strong></div>)}</div></section><section className="copilot-card"><span className="copilot-icon"><Icon name="sparkles" size={22} /></span><span className="copilot-eyebrow">A LITTLE HELP WHEN YOU NEED IT</span><h2>Make sense of a threat.</h2><p>Ask CyberGPT to explain a finding and help you choose your next step.</p><Link to="/cybergpt">Ask your copilot <Icon name="arrow" size={17} /></Link></section></aside></div><footer className="overview-footer"><span><Icon name="shield" size={14} /> Awareness is your first line of defense.</span><span>Checks can miss threats. Browse with care.</span></footer></div>;
}
