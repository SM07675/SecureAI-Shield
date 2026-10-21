# Extension repair and validation — 14 October 2026

## Fixed behavior

- Unscanned, offline, local, and backend results are distinct. The popup no longer invents passed checks or reports an unscanned page as safe.
- Popup, settings, and review pages use a consistent compact dark interface, readable findings, visible focus states, and responsive layouts.
- Privacy mode prevents new remote scan requests and disables the alert feed. Automatic protection can be configured independently.
- Navigation results are checked against the current tab before updating status or redirecting. Closed-tab state is removed.
- A bypass applies to one exact URL in one tab for five minutes; it does not trust every path or subdomain.
- Backend acknowledgements no longer erase existing threat scores. Invalid responses fall back to local rules.
- Form analysis resolves relative and protocol-relative destinations, checks origins, and preserves URLs for provider verification. Invisible frame dimensions and executable download URLs with query parameters are handled correctly.
- Dynamic warning text is inserted as text rather than HTML.
- Gateway history and detector reports require authenticated ownership. Body user IDs cannot impersonate another account, and scan references must match their owner and URL.
- Deep inspection can reuse the navigation scan instead of creating duplicate history records.
- The phishing demonstration does not execute its sample keylogger or submit entered values.

## Validation

Run `npm test` and `npm run build` from `extension`. Run `venv\Scripts\python.exe -m pytest -q` from `backend`. The frontend production build was also checked.

## Load the built extension

1. Open Chrome or Edge's extensions page and enable developer mode.
2. Choose **Load unpacked** and select `D:\Cyber\extension\dist`.
3. Open Shield's settings. Set the security service and dashboard URLs. Defaults are `http://localhost:8000` and `http://localhost:5173`.
4. Optionally supply a dashboard access token to associate scans with your account. Account history requires authentication; expired tokens must be replaced.
5. Verify a normal website, offline local mode, a suspicious destination, and the exact-URL bypass in the installed browser.

## Practical limits

Navigation monitoring is asynchronous and cannot guarantee that a destination is stopped before any page content loads. Forms and executable downloads receive warnings; they are not comprehensive credential-exfiltration or malware prevention. Local rules are heuristic, remote feeds require working service configuration, and no scan guarantees that a website is safe. Automated tests mock Chrome APIs; an installed-browser smoke test remains necessary.

Final automated results: **63 backend tests passed**, **15 extension regression tests passed**, and both production builds succeeded. Popup, settings, unavailable-review, and simulated threat screens were inspected in the local browser preview. UI fixture HTML files under `extension/tests` are excluded from the production build.
