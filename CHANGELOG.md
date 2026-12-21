# Changelog

## 2.3.0 — 2026-12-21

- Added `requireHardwareKey` option to `build23PassLoginUrl()` and `create23PassLoginRequest()` to enforce Physical Security Key (FIDO2 / AAL3 / 4FA) verification via `acr_values` (`urn:23pass:strength:<tier>:hwk` or `urn:23pass:aal:3`).
- Documented the optional `email` OIDC scope (`openid profile email pass23:assurance`) and streamlined `authOrigin` credential validation.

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
