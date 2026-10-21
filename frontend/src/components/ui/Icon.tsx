import type { CSSProperties } from 'react';
const paths: Record<string, string> = {
  shield: 'M12 3 4 6v6c0 5 5 8 8 10 3-2 8-5 8-10V6l-8-3Z M8 12l3 3 5-6',
  grid: 'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
  activity: 'M3 12h4l3-8 4 16 3-8h4', globe: 'M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0Z M3 12h18 M12 3c-5 5-5 13 0 18 5-5 5-13 0-18Z',
  bell: 'M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9 M10 21h4',
  check: 'm5 12 4 4L19 6', ban: 'M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0Z M6 6l12 12',
  history: 'M3 11a9 9 0 1 1 2 7 M3 4v7h7 M12 7v5l3 2',
  sparkles: 'm12 3 2.5 6.5L21 12l-6.5 2.5L12 21l-2.5-6.5L3 12l6.5-2.5Z M20 2v4 M18 4h4',
  user: 'M16 7a4 4 0 1 1-8 0 4 4 0 0 1 8 0Z M4 21v-2a8 8 0 0 1 16 0v2',
  settings: 'M9 3h6l1 3 3 1 2 5-2 5-3 1-1 3H9l-1-3-3-1-2-5 2-5 3-1Z M15 12a3 3 0 1 1-6 0 3 3 0 0 1 6 0Z',
  arrow: 'M5 12h14 m-5-5 5 5-5 5', search: 'M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0Z m-2 5 6 6',
  refresh: 'M20 8a9 9 0 0 0-16 0 M20 3v5h-5 M4 16a9 9 0 0 0 16 0 M4 21v-5h5',
  logout: 'M9 4H4v16h5 M9 12h12 m-4-4 4 4-4 4', menu: 'M4 6h16 M4 12h16 M4 18h16', close: 'm6 6 12 12 M6 18 18 6',
  external: 'M14 3h7v7 M21 3 10 14 M10 3H3v18h18v-7', folder: 'M3 7V4h7l3 3h8v13H3Z',
};
export default function Icon({ name, size = 20, style }: { name: string; size?: number; style?: CSSProperties }) {
  return <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" style={style}><path d={paths[name] || paths.shield} /></svg>;
}
