export const DEFAULT_AUTH_ORIGIN = 'https://auth.23pass.com';

export interface VerifyWith23PassOptions {
  /** Public publishable Site Key from your 23Pass Quick Start tab (`pk_live_...`). */
  siteKey: string;
  /** Optional override for the 23Pass verification origin (defaults to `https://auth.23pass.com`). */
  authOrigin?: string;
  /** Timeout in milliseconds for the pre-flight `/api/v1/sdk/check` call (default 4000 ms). */
  timeoutMs?: number;
  /** If popups are blocked, fall back to a full-page redirect (default true). */
  fallbackRedirect?: boolean;
  /** Optional custom fetch implementation (useful for tests). */
  fetchImpl?: typeof fetch;
}

export interface Pass23CheckResponse {
  action: 'pass' | 'verify';
  mode: 'enforce' | 'monitor';
  site_key: string;
  hostname: string;
  country?: string;
  kyc_lane?: string;
  token?: string;
  expires_at?: string;
  verify_url?: string;
  fail_open?: boolean;
}

export interface Pass23BrowserProof {
  /** Short-lived one-time signed token to submit to your server and verify via `POST /api/v1/verify`. */
  token: string;
  country: string;
  kycLane: string;
  kycStrength: string;
  /** True when the visitor passed silently (e.g. domestic AU residential fast-path or Monitor Mode). */
  silent: boolean;
}

function normalizeOrigin(raw?: string): string {
  const candidate = (raw || DEFAULT_AUTH_ORIGIN).trim().replace(/\/+$/, '');
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error('23Pass SDK requires a valid authOrigin URL');
  }
  if (parsed.username || parsed.password) {
    throw new Error('23Pass authOrigin must not contain credentials');
  }
  const host = parsed.hostname.toLowerCase();
  const isLocal = host === 'localhost' || host === '127.0.0.1' || host === '[::1]' || host === '::1';
  if (parsed.protocol !== 'https:' && !(isLocal && parsed.protocol === 'http:')) {
    throw new Error('23Pass authOrigin must use https:// (http:// is only allowed for localhost)');
  }
  return parsed.origin;
}

function validateVerifyUrl(rawUrl: string, expectedOrigin: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error('23Pass verification URL is invalid');
  }
  const host = parsed.hostname.toLowerCase();
  const isLocal = host === 'localhost' || host === '127.0.0.1' || host === '[::1]' || host === '::1';
  if (parsed.protocol !== 'https:' && !(isLocal && parsed.protocol === 'http:')) {
    throw new Error('23Pass verification URL must use https:// (http:// is only allowed for localhost)');
  }
  if (parsed.username || parsed.password) {
    throw new Error('23Pass verification URL must not contain credentials');
  }
  if (parsed.origin !== expectedOrigin) {
    throw new Error('23Pass verification URL origin does not match configured authOrigin');
  }
  return parsed.toString();
}

async function fetchWithTimeout(
  url: string,
  init: RequestInit,
  timeoutMs: number,
  fetchImpl: typeof fetch,
): Promise<Response> {
  const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
  try {
    return await fetchImpl(url, {
      ...init,
      ...(controller ? { signal: controller.signal } : {}),
    });
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/**
 * Runs a pre-flight check against `GET /api/v1/sdk/check` to determine whether the visitor
 * receives an instant silent pass token (domestic AU fast-path / Monitor Mode) or needs
 * interactive verification.
 */
export async function check23PassStatus(
  options: Pick<VerifyWith23PassOptions, 'siteKey' | 'authOrigin' | 'timeoutMs' | 'fetchImpl'>,
): Promise<Pass23CheckResponse> {
  const siteKey = options.siteKey.trim();
  if (!siteKey) {
    throw new Error('23Pass SDK requires a non-empty siteKey');
  }
  const authOrigin = normalizeOrigin(options.authOrigin);
  const timeoutMs = options.timeoutMs ?? 4000;
  const fetchImpl = options.fetchImpl ?? fetch;
  const url = `${authOrigin}/api/v1/sdk/check?site_key=${encodeURIComponent(siteKey)}`;

  const res = await fetchWithTimeout(
    url,
    { method: 'GET', mode: 'cors', credentials: 'omit' },
    timeoutMs,
    fetchImpl,
  );
  if (!res.ok) {
    const errPayload = (await res.json().catch(() => null)) as { error?: string } | null;
    throw new Error(errPayload?.error || `23Pass pre-flight check failed (HTTP ${res.status})`);
  }
  return (await res.json()) as Pass23CheckResponse;
}

/**
 * Verifies the visitor with 23Pass Site Guard (Action Guard):
 * 1. Attempts a silent check via `/api/v1/sdk/check` (0 popups for AU residential in `foreign_only` mode).
 * 2. Otherwise opens a centered popup to `auth.23pass.com/verify` and resolves with the one-time
 *    signed `token` via an origin-verified `postMessage` handoff.
 */
export async function verifyWith23Pass(
  options: VerifyWith23PassOptions,
): Promise<Pass23BrowserProof> {
  const authOrigin = normalizeOrigin(options.authOrigin);
  const data = await check23PassStatus(options);

  if (data.action === 'pass' && data.token) {
    return {
      token: data.token,
      country: data.country ?? 'AU',
      kycLane: data.kyc_lane ?? 'domestic_fastpath',
      kycStrength: 'lite',
      silent: true,
    };
  }

  if (typeof window === 'undefined') {
    throw new Error('Interactive 23Pass popup verification requires a browser window');
  }
  if (!data.verify_url) {
    throw new Error('23Pass did not return a verify_url');
  }
  let parsedVerifyUrl: URL;
  try {
    parsedVerifyUrl = new URL(data.verify_url);
  } catch {
    throw new Error('23Pass returned an invalid verify_url');
  }
  if (parsedVerifyUrl.origin !== authOrigin) {
    throw new Error('23Pass verify_url origin does not match configured authOrigin');
  }

  const width = 480;
  const height = 720;
  const left = Math.max(0, Math.round((window.screen.width - width) / 2));
  const top = Math.max(0, Math.round((window.screen.height - height) / 2));
  const popup = window.open(
    parsedVerifyUrl.toString(),
    'pass23_verify_popup',
    `width=${width},height=${height},left=${left},top=${top},resizable=yes,scrollbars=yes`,
  );

  if (!popup) {
    if (options.fallbackRedirect !== false) {
      window.location.assign(
        `${authOrigin}/verify?site_key=${encodeURIComponent(options.siteKey)}&return_to=${encodeURIComponent(window.location.href)}`,
      );
      return new Promise<Pass23BrowserProof>(() => undefined);
    }
    throw new Error('Popup blocked by browser. Allow popups to complete 23Pass verification.');
  }

  return new Promise<Pass23BrowserProof>((resolve, reject) => {
    let settled = false;
    const poll = window.setInterval(() => {
      if (popup.closed && !settled) {
        cleanup();
        reject(new Error('Verification window closed before completion'));
      }
    }, 400);

    function cleanup() {
      settled = true;
      window.clearInterval(poll);
      window.removeEventListener('message', onMessage);
    }

    function onMessage(event: MessageEvent) {
      if (event.origin !== authOrigin) return;
      if (event.source !== popup) return;
      const msg = event.data as Record<string, unknown> | null;
      if (!msg || typeof msg !== 'object') return;
      if (msg.type === '23pass:verified' && typeof msg.token === 'string' && msg.token) {
        cleanup();
        try {
          popup?.close();
        } catch {
          // ignore
        }
        resolve({
          token: msg.token,
          country: typeof msg.country === 'string' ? msg.country : 'AU',
          kycLane: typeof msg.kyc_lane === 'string' ? msg.kyc_lane : 'default_id_sms',
          kycStrength: typeof msg.kyc_strength === 'string' ? msg.kyc_strength : 'standard',
          silent: false,
        });
      } else if (msg.type === '23pass:error') {
        cleanup();
        try {
          popup?.close();
        } catch {
          // ignore
        }
        reject(new Error(typeof msg.error === 'string' ? msg.error : '23Pass verification failed'));
      }
    }

    window.addEventListener('message', onMessage);
  });
}

export type Pass23LoginStrength = 'lite' | 'standard' | 'strong';

export interface Pass23PkcePair {
  /** High-entropy PKCE verifier — store in sessionStorage/httpOnly cookie and submit to `/oidc/token`. */
  codeVerifier: string;
  /** Base64url-encoded SHA-256 challenge (`S256`) sent to `/oidc/authorize`. */
  codeChallenge: string;
  codeChallengeMethod: 'S256';
}

export interface Build23PassLoginUrlOptions {
  /** 23Pass Login / OIDC Client ID (`p23oidc_...`) from `app.23pass.com.au/admin?tab=login`. */
  clientId: string;
  /** Registered callback URL for your app (must match Allowed Redirect URIs exactly). */
  redirectUri: string;
  /** PKCE S256 `code_challenge` generated via `generate23PassPkcePair()`. */
  codeChallenge: string;
  /** Anti-CSRF state parameter verified on callback. */
  state: string;
  /** Optional OIDC nonce verified inside the signed `id_token`. */
  nonce?: string;
  /** OIDC scopes (defaults to `'openid profile pass23:assurance'`). */
  scope?: string;
  /** Optional minimum assurance floor (`'lite'` | `'standard'` | `'strong'`), sent as `acr_values`. */
  minStrength?: Pass23LoginStrength;
  /** Optional physical FIDO2 USB/NFC security key (AAL3 / 4FA) requirement, encoded into `acr_values`. */
  requireHardwareKey?: boolean;
  /** Optional OIDC `prompt` hint (e.g. `'login'` to force fresh authentication). */
  prompt?: string;
  /** Optional override for the 23Pass issuer origin (defaults to `https://auth.23pass.com`). */
  authOrigin?: string;
}

export interface Create23PassLoginRequestOptions {
  /** 23Pass Login / OIDC Client ID (`p23oidc_...`) from `app.23pass.com.au/admin?tab=login`. */
  clientId: string;
  /** Registered callback URL for your app (must match Allowed Redirect URIs exactly). */
  redirectUri: string;
  /** OIDC scopes (defaults to `'openid profile pass23:assurance'`). */
  scope?: string;
  /** Optional minimum assurance floor (`'lite'` | `'standard'` | `'strong'`). */
  minStrength?: Pass23LoginStrength;
  /** Optional physical FIDO2 USB/NFC security key (AAL3 / 4FA) requirement, encoded into `acr_values`. */
  requireHardwareKey?: boolean;
  /** Optional OIDC `prompt` hint. */
  prompt?: string;
  /** Optional custom anti-CSRF `state` (randomly generated if omitted). */
  state?: string;
  /** Optional custom OIDC `nonce` (randomly generated if omitted). */
  nonce?: string;
  /** Optional override for the 23Pass issuer origin (defaults to `https://auth.23pass.com`). */
  authOrigin?: string;
}

export interface Pass23LoginRequest extends Pass23PkcePair {
  /** Full authorization URL to navigate the user to (`https://auth.23pass.com/oidc/authorize?...`). */
  authorizeUrl: string;
  /** Canonical issuer origin (`https://auth.23pass.com`). */
  issuer: string;
  /** Anti-CSRF state parameter to persist and compare on callback. */
  state: string;
  /** OIDC nonce parameter to persist and verify in the `id_token`. */
  nonce: string;
}

function encodeBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function randomBase64Url(byteLength: number): string {
  const cryptoObj = globalThis.crypto;
  if (!cryptoObj || typeof cryptoObj.getRandomValues !== 'function') {
    throw new Error('23Pass Login PKCE requires Web Crypto (crypto.getRandomValues)');
  }
  const bytes = new Uint8Array(byteLength);
  cryptoObj.getRandomValues(bytes);
  return encodeBase64Url(bytes);
}

/**
 * Generates an RFC 7636 PKCE `S256` verifier/challenge pair using Web Crypto.
 */
export async function generate23PassPkcePair(): Promise<Pass23PkcePair> {
  const cryptoObj = globalThis.crypto;
  if (!cryptoObj?.subtle || typeof cryptoObj.subtle.digest !== 'function') {
    throw new Error('23Pass Login PKCE requires Web Crypto SubtleCrypto (crypto.subtle.digest)');
  }
  const codeVerifier = randomBase64Url(32);
  const digest = await cryptoObj.subtle.digest('SHA-256', new TextEncoder().encode(codeVerifier));
  const codeChallenge = encodeBase64Url(new Uint8Array(digest));
  return {
    codeVerifier,
    codeChallenge,
    codeChallengeMethod: 'S256',
  };
}

/**
 * Builds a standards-compliant 23Pass Login (`"Continue with 23Pass"`) OIDC authorization URL
 * with mandatory PKCE `S256`, `state`, and optional `acr_values` strength step-up.
 */
export function build23PassLoginUrl(options: Build23PassLoginUrlOptions): string {
  const clientId = options.clientId.trim();
  const redirectUri = options.redirectUri.trim();
  const codeChallenge = options.codeChallenge.trim();
  const state = options.state.trim();
  if (!clientId) throw new Error('23Pass Login requires a non-empty clientId');
  if (!redirectUri) throw new Error('23Pass Login requires a non-empty redirectUri');
  if (!codeChallenge) throw new Error('23Pass Login requires a non-empty PKCE S256 codeChallenge');
  if (!state) throw new Error('23Pass Login requires a non-empty CSRF state');

  const issuer = normalizeOrigin(options.authOrigin);
  const url = new URL(`${issuer}/oidc/authorize`);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('client_id', clientId);
  url.searchParams.set('redirect_uri', redirectUri);
  const scope = (options.scope ?? 'openid profile pass23:assurance').trim() || 'openid';
  const scopeTokens = scope.split(/\s+/).filter(Boolean);
  if (!scopeTokens.includes('openid')) {
    scopeTokens.unshift('openid');
  }
  url.searchParams.set('scope', scopeTokens.join(' '));
  url.searchParams.set('code_challenge', codeChallenge);
  url.searchParams.set('code_challenge_method', 'S256');
  url.searchParams.set('state', state);
  if (options.nonce?.trim()) {
    url.searchParams.set('nonce', options.nonce.trim());
  }
  if (options.minStrength) {
    url.searchParams.set(
      'acr_values',
      options.requireHardwareKey
        ? `urn:23pass:strength:${options.minStrength}:hwk`
        : `urn:23pass:strength:${options.minStrength}`,
    );
  } else if (options.requireHardwareKey) {
    url.searchParams.set('acr_values', 'urn:23pass:aal:3');
  }
  if (options.prompt?.trim()) {
    url.searchParams.set('prompt', options.prompt.trim());
  }
  return url.toString();
}

/**
 * Generates PKCE `S256`, CSRF `state`, OIDC `nonce`, and a ready-to-redirect
 * 23Pass Login (`"Continue with 23Pass"`) authorization URL in one call.
 */
export async function create23PassLoginRequest(
  options: Create23PassLoginRequestOptions,
): Promise<Pass23LoginRequest> {
  const issuer = normalizeOrigin(options.authOrigin);
  const pkce = await generate23PassPkcePair();
  const state = options.state?.trim() || randomBase64Url(24);
  const nonce = options.nonce?.trim() || randomBase64Url(24);
  const authorizeUrl = build23PassLoginUrl({
    clientId: options.clientId,
    redirectUri: options.redirectUri,
    codeChallenge: pkce.codeChallenge,
    state,
    nonce,
    scope: options.scope,
    minStrength: options.minStrength,
    requireHardwareKey: options.requireHardwareKey,
    prompt: options.prompt,
    authOrigin: issuer,
  });
  return {
    ...pkce,
    authorizeUrl,
    issuer,
    state,
    nonce,
  };
}

export interface VerifyIdentityWith23PassOptions {
  /** Identity Verification Session ID returned by `POST /api/v1/identity/sessions` (`ids_...`). */
  sessionId: string;
  /** Client-safe secret returned by `POST /api/v1/identity/sessions` (`ids_sec_...`). */
  clientSecret: string;
  /** Optional hosted session URL returned by the API (defaults to `authOrigin/id/:id?client_secret=...`). */
  url?: string;
  /** Optional override for the 23Pass verification origin (defaults to `https://auth.23pass.com`). */
  authOrigin?: string;
  /** If popups are blocked, fall back to a full-page redirect (default true). */
  fallbackRedirect?: boolean;
}

export interface Pass23IdentitySessionResult {
  sessionId: string;
  status: 'verified' | 'canceled' | 'expired';
  receiptHash: string | null;
  verifiedScopes: string[];
  reusedPasskeyNetwork: boolean;
}

/**
 * Builds the hosted 23Pass Identity verification URL (`https://auth.23pass.com/id/<sessionId>?client_secret=...`).
 */
export function build23PassIdentityUrl(options: {
  sessionId: string;
  clientSecret: string;
  authOrigin?: string;
  mode?: 'popup' | 'redirect';
}): string {
  const sessionId = options.sessionId.trim();
  const clientSecret = options.clientSecret.trim();
  if (!sessionId) throw new Error('23Pass Identity requires a non-empty sessionId');
  if (!clientSecret) throw new Error('23Pass Identity requires a non-empty clientSecret');
  const authOrigin = normalizeOrigin(options.authOrigin);
  const url = new URL(`${authOrigin}/id/${encodeURIComponent(sessionId)}`);
  url.searchParams.set('client_secret', clientSecret);
  if (options.mode === 'popup') {
    url.searchParams.set('mode', 'popup');
  }
  return url.toString();
}

/**
 * Opens a 23Pass Identity verification session in a centered popup modal and resolves
 * when the visitor completes or cancels verification via an origin-verified `postMessage` handoff.
 * Returning Australians complete in 1 tap with a saved 23Pass Passkey.
 */
export async function verifyIdentityWith23Pass(
  options: VerifyIdentityWith23PassOptions,
): Promise<Pass23IdentitySessionResult> {
  if (typeof window === 'undefined') {
    throw new Error('Interactive 23Pass Identity verification requires a browser window');
  }
  const sessionId = options.sessionId.trim();
  const clientSecret = options.clientSecret.trim();
  if (!sessionId) throw new Error('23Pass Identity requires a non-empty sessionId');
  if (!clientSecret) throw new Error('23Pass Identity requires a non-empty clientSecret');

  const authOrigin = normalizeOrigin(options.authOrigin);
  let popupUrl: string;
  let redirectUrl: string;
  const expectedOrigin = authOrigin;
  if (options.url?.trim()) {
    const validatedUrl = validateVerifyUrl(options.url.trim(), authOrigin);
    const parsed = new URL(validatedUrl);
    redirectUrl = parsed.toString();
    parsed.searchParams.set('mode', 'popup');
    popupUrl = parsed.toString();
  } else {
    redirectUrl = build23PassIdentityUrl({
      sessionId,
      clientSecret,
      authOrigin,
    });
    popupUrl = build23PassIdentityUrl({
      sessionId,
      clientSecret,
      authOrigin,
      mode: 'popup',
    });
  }

  const width = 500;
  const height = 740;
  const left = Math.max(0, Math.round((window.screen.width - width) / 2));
  const top = Math.max(0, Math.round((window.screen.height - height) / 2));
  const popup = window.open(
    popupUrl,
    'pass23_identity_popup',
    `width=${width},height=${height},left=${left},top=${top},resizable=yes,scrollbars=yes`,
  );

  if (!popup) {
    if (options.fallbackRedirect !== false) {
      window.location.assign(redirectUrl);
      return new Promise<Pass23IdentitySessionResult>(() => undefined);
    }
    throw new Error('Popup blocked by browser. Allow popups to complete 23Pass Identity verification.');
  }

  return new Promise<Pass23IdentitySessionResult>((resolve, reject) => {
    let settled = false;
    const poll = window.setInterval(() => {
      if (popup.closed && !settled) {
        cleanup();
        reject(new Error('23Pass Identity window closed before completion'));
      }
    }, 400);

    function cleanup() {
      settled = true;
      window.clearInterval(poll);
      window.removeEventListener('message', onMessage);
    }

    function onMessage(event: MessageEvent) {
      if (event.origin !== expectedOrigin) return;
      if (event.source !== popup) return;
      const msg = event.data as Record<string, unknown> | null;
      if (!msg || typeof msg !== 'object') return;
      if (msg.type === '23pass:identity_session' && msg.session_id === sessionId) {
        cleanup();
        try {
          popup?.close();
        } catch {
          // ignore
        }
        const status =
          msg.status === 'verified' || msg.status === 'canceled' || msg.status === 'expired'
            ? msg.status
            : 'canceled';
        resolve({
          sessionId,
          status,
          receiptHash: typeof msg.receipt_hash === 'string' ? msg.receipt_hash : null,
          verifiedScopes: Array.isArray(msg.verified_scopes)
            ? msg.verified_scopes.filter((s): s is string => typeof s === 'string')
            : [],
          reusedPasskeyNetwork: Boolean(msg.reused_passkey_network),
        });
      }
    }

    window.addEventListener('message', onMessage);
  });
}
