# SecureAI Shield — Chrome Extension Installation & Guide

## Architecture
- **Manifest:** Version 3 compliant (`manifest.json`)
- **Framework:** React 18 + TypeScript + Vite
- **Components:**
  - `background/`: Service worker managing tabs, network checks, badge counters, and local heuristics.
  - `content/`: Lightweight DOM metadata parser and form submission interceptor.
  - `popup/`: Compact risk dashboard with threat details and direct SOC portal links.
  - `warning/`: Full-page browser containment screen preventing navigation to malicious destinations.
  - `options/`: Configuration panel for custom API endpoints and privacy controls.

## Loading into Chrome
1. Build the extension bundle:
   ```bash
   cd extension
   npm install
   npm run build
   ```
2. Open Google Chrome and navigate to `chrome://extensions`.
3. Enable **Developer mode** in the top right corner.
4. Click **Load unpacked**.
5. Select the `d:\Cyber\extension\dist` directory.
6. The SecureAI Shield shield icon will appear in your browser toolbar.
