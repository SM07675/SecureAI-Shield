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
