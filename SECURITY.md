# SecureAI Shield — Security Policy & Controls

## 1. Defensive Boundary
SecureAI Shield is strictly an intrusion detection, URL inspection, and defensive SOC response platform. It does NOT include offensive exploits, payload delivery systems, or unauthorized access tools.

## 2. Authentication & Credential Storage
- User passwords are encrypted with bcrypt (`passlib` cryptographic context with adaptive work factors).
- JSON Web Tokens (JWT) use HMAC-SHA256 signatures with short-lived access tokens (30 minutes) and rotating refresh tokens (7 days).
- Environment secrets are never committed to version control and are strictly managed via `.env` files.

## 3. Rate Limiting & DoS Protection
- Sensitive authentication routes (`/api/auth/login`, `/api/auth/register`) are rate-limited via `SlowAPI`.
- Analysis endpoints utilize token-bucket controls to prevent exhaustion from automated clients.

## 4. Audit Logging
All security-critical actions are recorded in the `audit_logs` table:
- User authentication events
- Threat block triggers
- Incident state transitions
- Feedback classifications (True/False Positives)
- Policy configuration updates
Passwords, auth tokens, and raw credentials are explicitly filtered out before log persistence.

## 5. SSRF Defense (Server-Side Request Forgery)
The pre-navigation isolated gateway implements strict SSRF controls (`SSRFGuard`):
- Dangerous URL schemes (`file://`, `ftp://`, `gopher://`, `javascript:`) are rejected.
- Loopback addresses (`127.0.0.0/8`, `localhost`, `::1`) are blocked.
- RFC 1918 private subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) are blocked.
- Cloud instance metadata services (`169.254.169.254`, `metadata.google.internal`) are blocked.
- Only valid public HTTP and HTTPS destinations can be scanned.

## 6. Threat Intelligence Privacy Filtering
Before queries are transmitted to external threat-intelligence providers:
- Sensitive parameters (`token`, `password`, `key`, `code`, `email`, `auth`) are redacted to `[REDACTED]`.
- In-page URL fragments (`#hash`) are removed.
- User cookies, local storage, and real browser session credentials are never supplied to isolated scans.

## 7. Zero Secret Exposure
- API keys exist only in server configuration (`backend/.env`).
- Third-party API keys are never delivered to the Chrome Extension, React frontend, database, or WebSocket streams.
- Startup diagnostics and health endpoints mask or omit all secret tokens.

## 8. Legitimate Login Protection
The `TrustEngine` prevents false positive disruptions on authentic enterprise Identity Providers (Google, Microsoft, Okta, Slack, Salesforce, GitHub) by verifying registered domains and same-origin credential flows, enforcing that the presence of a password field alone never causes a site to be blocked.
