# @23pass/js — Official 23Pass™ Browser SDK

Zero-dependency TypeScript / ES module client for **[23Pass™](https://23pass.com.au)** — covering **23Pass Identity** (Stripe-Identity-style hosted & modal AU verification sessions), **Site Guard — Action Guard** (step-up 3FA & Australian human verification on forms and actions), and **23Pass™ Login** (`"Continue with 23Pass™"` passwordless OIDC + PKCE sign-in) with zero DNS changes.

## Features

- **Zero runtime dependencies** (~3 kB gzipped).
- **23Pass Identity (`verifyIdentityWith23Pass`, `build23PassIdentityUrl`):** Launches a centered `auth.23pass.com/id/:sessionId` modal popup (with automatic popup-blocker redirect fallback via `fallbackRedirect`, default `true`) for programmable AU Photo ID + 3D Selfie, Age 18+/custom, APRA Bank + ID, or Australian Human verification sessions — with strict `authOrigin` validation, `event.origin` matching, and `event.source === popup` verification on `postMessage`.
- **23Pass™ Login (OIDC + PKCE `S256`):** One-call `create23PassLoginRequest()` generates Web Crypto PKCE `S256` verifiers, CSRF `state`, OIDC `nonce`, and a ready-to-redirect `https://auth.23pass.com/oidc/authorize` URL with `lite`, `standard`, or `strong` assurance, optional `requireHardwareKey: true` (FIDO2 USB/NFC · AAL3 / 4FA), and optional `email` scope (`openid profile email pass23:assurance`).
- **Action Guard silent AU fast-path:** Calls `GET /api/v1/sdk/check` first so domestic Australian residential visitors in `foreign_only` mode (or Monitor Mode) receive an instant one-time signed token with zero popups.
- **Origin-verified popup handoff:** Opens a centered `auth.23pass.com/verify` popup when interactive verification is needed and strictly verifies `event.origin === authOrigin` and `event.source === popup` before accepting the `postMessage` token.
- **Graceful popup-blocker fallback:** Optionally falls back to a full-page redirect if browser popups are blocked.

## Installation

```bash
npm install @23pass/js
# or: pnpm add @23pass/js
# or: yarn add @23pass/js
# or: bun add @23pass/js
```

> Prefer zero-build HTML drop-in? Load `<script src="https://auth.23pass.com/sdk.js" async defer></script>` and mount `<div class="pass23-widget" data-site="pk_live_..."></div>`.

## Quick Start

```ts
import { verifyWith23Pass } from '@23pass/js';

const proof = await verifyWith23Pass({
  siteKey: 'pk_live_your_site_key',
});

// Submit proof.token to your backend and verify it via @23pass/node, pass23 (Python),
// or POST https://auth.23pass.com/api/v1/verify with PASS23_SECRET_KEY.
await fetch('/api/checkout', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    pass23Token: proof.token,
    // ...your form payload
  }),
});
```

### Pre-flight Status Check Only

```ts
import { check23PassStatus } from '@23pass/js';

const status = await check23PassStatus({
  siteKey: 'pk_live_your_site_key',
});

if (status.action === 'pass' && status.token) {
  // Silent AU fast-path or Monitor Mode token
} else {
  // Interactive verification required via status.verify_url
}
```

### Strict `script-src 'self'` CSP & Synchronous Popup Opening (Zero External Script Tags)

If your application enforces a strict Content-Security-Policy (`script-src 'self'`) and forbids third-party `<script>` tags (the exact pattern 23Pass dogfoods for its own Live Support widget on `23pass.com.au` and `app.23pass.com.au`), bundle `@23pass/js` and pre-fetch `verify_url` ahead of the user's click so `window.open()` runs synchronously without triggering browser popup blockers:

```ts
import {
  build23PassActionVerifyUrl,
  open23PassActionPopup,
  prepare23PassAction,
} from '@23pass/js';

// 1. Pre-flight on component mount / drawer open (simple CORS GET -> zero preflight)
const prepared = await prepare23PassAction({
  siteKey: 'pk_live_your_site_key',
  minStrength: 'strong',
});

// 2. Inside your button click handler (runs synchronously in the user gesture!)
const verifyUrl =
  prepared?.status === 'verify'
    ? prepared.verifyUrl
    : build23PassActionVerifyUrl({
        siteKey: 'pk_live_your_site_key',
        pageOrigin: window.location.origin,
        minStrength: 'strong',
      })!;

const handle = open23PassActionPopup({
  verifyUrl,
  minStrength: 'strong',
});

const proof = await handle.promise;
// Send proof.token to your server -> POST https://auth.23pass.com/api/v1/verify
```

**Recommended CSP & COOP headers:**

```http
# When bundling @23pass/js (strict script-src 'self', zero external scripts):
Content-Security-Policy: script-src 'self'; style-src 'self'; connect-src 'self' https://auth.23pass.com;
Cross-Origin-Opener-Policy: same-origin-allow-popups

# When using the drop-in <script src="https://auth.23pass.com/sdk.js" nonce="<nonce>" async defer>:
# (/sdk.js uses zero inline style="..." attributes, inherits the script nonce onto its shared <style>, and supports data-unstyled="1")
Content-Security-Policy: script-src 'self' 'nonce-<nonce>' https://auth.23pass.com; style-src 'self' 'nonce-<nonce>'; connect-src 'self' https://auth.23pass.com;
Cross-Origin-Opener-Policy: same-origin-allow-popups
```

### 23Pass Identity (Hosted & Modal Verification Sessions)

Create a Verification Session on your backend via `@23pass/node` (`createIdentitySession`), `pass23` Python (`create_identity_session`), or `POST https://app.23pass.com.au/api/v1/identity/sessions`, then pass the returned `id` and `client_secret` to `verifyIdentityWith23Pass()`:

```ts
import { verifyIdentityWith23Pass } from '@23pass/js';

const { id, client_secret } = await fetch('/api/identity/start', { method: 'POST' }).then((r) =>
  r.json(),
);

// Opens a centered auth.23pass.com/id/:sessionId popup (falls back to redirect if popups are blocked)
const outcome = await verifyIdentityWith23Pass({
  sessionId: id,
  clientSecret: client_secret,
});

if (outcome.status === 'verified') {
  // Always confirm final Verification Report server-side via GET /api/v1/identity/sessions/:id or signed webhook
}
```

### 23Pass™ Login ("Continue with 23Pass™" — OIDC + PKCE)

Let verified Australians sign in passwordlessly with a 1-Tap Passkey and receive a privacy-preserving pairwise `sub`, verified `kyc_strength` (`lite`, `standard`, or `strong`), optional FIDO2 `hardware_key_verified`, and optional verified `email`:

```ts
import { create23PassLoginRequest } from '@23pass/js';

async function start23PassLogin() {
  const login = await create23PassLoginRequest({
    clientId: 'p23oidc_your_client_id',
    redirectUri: `${window.location.origin}/auth/callback`,
    scope: 'openid profile email pass23:assurance', // include `email` only if your app needs a verified email
    minStrength: 'standard', // 'lite' | 'standard' | 'strong'
    requireHardwareKey: false, // set true to enforce FIDO2 USB/NFC security key (AAL3 / 4FA)
  });

  // Persist PKCE verifier, state, and nonce across the redirect
  sessionStorage.setItem('pass23_pkce_verifier', login.codeVerifier);
  sessionStorage.setItem('pass23_oauth_state', login.state);
  sessionStorage.setItem('pass23_oauth_nonce', login.nonce);

  window.location.assign(login.authorizeUrl);
}
```

On `/auth/callback`, verify `state` matches and exchange the `code` + `codeVerifier` on your server using `exchangePass23LoginCode()` from `@23pass/node`, `exchange_login_code()` from `pass23` (Python), or `POST https://auth.23pass.com/oidc/token`.

## TypeScript Support

`@23pass/js` ships built-in TypeScript declarations for both **ESM** (`import`) and **CommonJS** (`require`) consumers (`Node16`, `NodeNext`, `Bundler`, and legacy `Node` resolution).

If you load the CDN drop-in script (`<script src="https://auth.23pass.com/sdk.js" async defer></script>`) instead of bundling `@23pass/js`, import the zero-runtime `@23pass/js/global` entrypoint (or add `"@23pass/js/global"` to `compilerOptions.types`) to type `window.Pass23` and the `pass23:ready`, `pass23:verified`, and `pass23:error` widget events:

```ts
import '@23pass/js/global';

const proof = await window.Pass23?.verify({
  siteKey: 'pk_live_your_site_key',
});

document.querySelector('.pass23-widget')?.addEventListener('pass23:verified', (event) => {
  console.log(event.detail.token);
});
```

## Security

- **Always verify returned tokens and Identity sessions server-side** using `GET https://app.23pass.com.au/api/v1/identity/sessions/:id` / signed `X-23Pass-Signature` webhooks (23Pass Identity), `POST https://auth.23pass.com/api/v1/verify` (Site Guard — Action Guard), or `exchangePass23LoginCode` / `RS256` JWKS verification against `https://auth.23pass.com/.well-known/oidc-jwks.json` (23Pass Login). Never trust client-side browser results alone.
- **Only use publishable IDs (`pk_live_...`, `p23oidc_...`) or per-session `client_secret` (`ids_secret_...`) in the browser.** Never expose `PASS23_SECRET_KEY` (`sk_live_...`) or confidential `PASS23_CLIENT_SECRET` values in frontend code.
- See [SECURITY.md](./SECURITY.md) for responsible disclosure.

## Documentation & License

- Full documentation: [https://23pass.com.au/docs](https://23pass.com.au/docs)
- License: [MIT](./LICENSE)
