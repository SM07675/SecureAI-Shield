import { useRef, useState } from 'react';
import { Outlet } from 'react-router-dom';
import Sidebar from './Sidebar';
import Header from './Header';
export default function MainLayout() {
  const [menuOpen, setMenuOpen] = useState(false);
  const main = useRef<HTMLElement>(null);
  const closeAfterNavigation = () => {
    setMenuOpen(false);
    requestAnimationFrame(() => main.current?.focus({ preventScroll: true }));
  };
  return <div className="app-layout modern-shell"><a className="skip-link" href="#workspace-main">Skip to content</a><Sidebar open={menuOpen} onNavigate={closeAfterNavigation} />{menuOpen && <button className="menu-backdrop" aria-label="Close navigation" onClick={() => setMenuOpen(false)} />}<div className="main-content"><Header menuOpen={menuOpen} onMenu={() => setMenuOpen(!menuOpen)} /><main ref={main} tabIndex={-1} id="workspace-main" className="workspace-content"><Outlet /></main></div></div>;
}
