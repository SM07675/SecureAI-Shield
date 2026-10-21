// Local visual test fixture. Not an application route or production build entry.
import React from 'react';
import { createRoot } from 'react-dom/client';
import { BrowserRouter, Routes, Route, useLocation, Link } from 'react-router-dom';
import MainLayout from '../src/components/layout/MainLayout';
import { OverviewContent, type UserDashboardData } from '../src/pages/Overview';
import { useAuthStore } from '../src/store/authStore';
import '../src/index.css';
import '../src/dashboard.css';
useAuthStore.setState({user:{id:0,email:'preview@example.test',username:'demo_user',full_name:'Alex',role:'user',is_active:true}});
const data: UserDashboardData = {protection_status:'ACTIVE',today:{websites_scanned:5,threats_blocked:1,warnings:2,trusted_sites:0},all_time:{total_scans:5,total_threats_blocked:1,trusted_sites_count:0,blocked_sites_count:1},severity_distribution:{safe:2,medium:2,critical:1},recent_activity:[
  {scan_id:'preview-1',url:'https://example.org',sanitized_url:'https://example.org/',domain:'example.org',risk_score:0.7,severity:'safe',decision:'ALLOW',action:'ALLOW',is_blocked:false,attack_category:'None',created_at:new Date().toISOString()},
  {scan_id:'preview-2',url:'https://secure-paypal-verify.xyz/login',sanitized_url:'https://secure-paypal-verify.xyz/login',domain:'secure-paypal-verify.xyz',risk_score:91,severity:'critical',decision:'BLOCK',action:'BLOCK',is_blocked:true,attack_category:'CREDENTIAL_PHISHING',created_at:new Date(Date.now()-60000).toISOString()},
  {scan_id:'preview-3',url:'https://accounts.google.com',sanitized_url:'https://accounts.google.com/',domain:'accounts.google.com',risk_score:0.1,severity:'safe',decision:'ALLOW',action:'ALLOW',is_blocked:false,attack_category:'None',created_at:new Date(Date.now()-120000).toISOString()},
  {scan_id:'preview-4',url:'https://unfamiliar-example.test',sanitized_url:'https://unfamiliar-example.test/',domain:'unfamiliar-example.test',risk_score:52,severity:'medium',decision:'WARN',action:'WARN',is_blocked:false,attack_category:'SUSPICIOUS_URL',created_at:new Date(Date.now()-180000).toISOString()},
  {scan_id:'preview-5',url:'https://account-check.test',sanitized_url:'https://account-check.test/',domain:'account-check.test',risk_score:45,severity:'medium',decision:'WARN',action:'WARN',is_blocked:false,attack_category:'DOMAIN_IMPERSONATION',created_at:new Date(Date.now()-240000).toISOString()},
]};
function Target(){const location=useLocation();return <section className="overview-state"><h1>Navigation verified</h1><p>{location.pathname}{location.search}</p><Link to="/">Back to overview</Link></section>}
createRoot(document.getElementById('root')!).render(<BrowserRouter><Routes><Route element={<MainLayout/>}><Route index element={<OverviewContent data={data} onRefresh={()=>{}}/>}/><Route path="tests/ui-preview.html" element={<OverviewContent data={data} onRefresh={()=>{}}/>}/><Route path="*" element={<Target/>}/></Route></Routes></BrowserRouter>);
