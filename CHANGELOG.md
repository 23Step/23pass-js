# Changelog

## 2.2.0 — 2026-12-18

- Added **23Pass Identity** browser helpers: `build23PassIdentityUrl()` and `verifyIdentityWith23Pass()` (centered modal popup with origin + session-ID verified `postMessage` and automatic popup-blocker redirect fallback).
- Hardened `authOrigin` validation and popup `postMessage` origin/source checks.

## 2.1.0 — 2026-12-17

- Added zero-dependency **23Pass Login** (`"Continue with 23Pass"` OIDC + PKCE `S256`) helpers: `generate23PassPkcePair()`, `build23PassLoginUrl()`, and `create23PassLoginRequest()`.
- Updated default `DEFAULT_AUTH_ORIGIN` to `https://auth.23pass.com` (apex RP ID `23pass.com` for cross-subdomain Passkeys).
- Updated README with 23Pass Login & Action Widget examples.

## 2.0.0 — 2026-12-14

- Initial open-source release of `@23pass/js` (MIT License).
- Zero-dependency browser ES module client for 23Pass Action Widget (`check23PassStatus`, `verifyWith23Pass`).
- Silent domestic AU residential fast-path via `GET /api/v1/sdk/check` and origin-verified `postMessage` popup handoff with popup-blocker redirect fallback.
