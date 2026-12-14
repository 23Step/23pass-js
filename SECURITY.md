# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `@23pass/js`, please **do not** open a public GitHub issue.

Instead, report it privately via:
- **Email:** [security@23pass.com.au](mailto:security@23pass.com.au)
- **GitHub Private Vulnerability Reporting:** Use the **Security → Advisories → Report a vulnerability** button on this repository.

We aim to acknowledge reports within 24 hours and provide a remediation timeline within 72 hours.

## Security Boundaries

- `@23pass/js` operates exclusively with your public publishable `siteKey` (`pk_live_...`) and strictly checks `event.origin === authOrigin` on popup `postMessage` handoffs.
- Tokens returned by `verifyWith23Pass()` must always be redeemed server-side via `POST https://auth.23pass.com.au/api/v1/verify` (which enforces cryptographic verification, domain audience binding, and atomic one-time replay protection).
