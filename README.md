# @23pass/js — Official 23Pass Browser SDK

Zero-dependency TypeScript / ES module client for the **[23Pass](https://23pass.com.au) Action Widget** — verify Australian human identity on login, signup, checkout, or enquiry forms with zero DNS changes.

## Features

- **Zero runtime dependencies** (~2 kB gzipped).
- **Silent domestic AU fast-path:** Calls `GET /api/v1/sdk/check` first so domestic Australian residential visitors in `foreign_only` mode (or Monitor Mode) receive an instant one-time signed token with zero popups.
- **Origin-verified popup handoff:** Opens a centered `auth.23pass.com.au/verify` popup when interactive verification is needed and strictly verifies `event.origin === authOrigin` before accepting the `postMessage` token.
- **Graceful popup-blocker fallback:** Optionally falls back to a full-page redirect if browser popups are blocked.

## Installation

```bash
npm install @23pass/js
# or: pnpm add @23pass/js
# or: yarn add @23pass/js
# or: bun add @23pass/js
```

> Prefer zero-build HTML drop-in? Load `<script src="https://auth.23pass.com.au/sdk.js" async defer></script>` and mount `<div class="pass23-widget" data-site="pk_live_..."></div>`.

## Quick Start

```ts
import { verifyWith23Pass } from '@23pass/js';

const proof = await verifyWith23Pass({
  siteKey: 'pk_live_your_site_key',
});

// Submit proof.token to your backend and verify it via @23pass/node, pass23 (Python),
// or POST https://auth.23pass.com.au/api/v1/verify with PASS23_SECRET_KEY.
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

## Security

- **Always verify the returned token server-side** using `POST https://auth.23pass.com.au/api/v1/verify` (or `verifyPass23Token` from `@23pass/node` / `verify_token` from `pass23`). Never trust client-side browser results alone.
- **Only use your publishable `siteKey` (`pk_live_...`) in the browser.** Never expose `PASS23_SECRET_KEY` (`sk_live_...`) in frontend code.
- See [SECURITY.md](./SECURITY.md) for responsible disclosure.

## Documentation & License

- Full documentation: [https://23pass.com.au/docs](https://23pass.com.au/docs)
- License: [MIT](./LICENSE)
