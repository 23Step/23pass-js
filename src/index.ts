export const DEFAULT_AUTH_ORIGIN = 'https://auth.23pass.com';

export interface Check23PassStatusOptions {
  /** Public publishable Site Key from your 23Pass Quick Start tab (`pk_live_...`). */
  siteKey: string;
  /** Optional minimum assurance floor (`'lite'` | `'standard'` | `'strong'`). */
  minStrength?: Pass23LoginStrength;
  /** Optional override for the 23Pass verification origin (defaults to `https://auth.23pass.com`). */
  authOrigin?: string;
  /** Timeout in milliseconds for the pre-flight `/api/v1/sdk/check` call (default 4000 ms). */
  timeoutMs?: number;
  /** Optional custom fetch implementation (useful for tests). */
  fetchImpl?: typeof fetch;
}

export interface VerifyWith23PassOptions extends Check23PassStatusOptions {
  /** Optional pre-fetched `verify_url` from `prepare23PassAction()` so the popup opens synchronously on click. */
  verifyUrl?: string;
  /** If popups are blocked, fall back to a full-page redirect (default true). */
  fallbackRedirect?: boolean;
  /**
   * When `true`, resolves gracefully (`failOpen: true, token: ''`) if `/api/v1/sdk/check` fails
   * due to a network error, timeout, or 5xx outage so forms don't stall. Your server-side
   * `POST /api/v1/verify` call remains the authoritative enforcement gate.
   */
  failOpen?: boolean;
}

export interface Build23PassActionVerifyUrlOptions {
  /** Public publishable Site Key (`pk_live_...`). */
  siteKey: string;
  /** Current page origin (`window.location.origin`). */
  pageOrigin: string;
  /** Optional override for the 23Pass verification origin (defaults to `https://auth.23pass.com`). */
  authOrigin?: string;
  /** Optional minimum assurance floor (`'lite'` | `'standard'` | `'strong'`). */
  minStrength?: Pass23LoginStrength;
  /** Optional reason parameter forwarded to `/verify`. */
  reason?: string;
}

export interface Prepare23PassActionOptions extends Check23PassStatusOptions {
  /** Optional AbortSignal to cancel the pre-flight check (e.g. on component unmount). */
  signal?: AbortSignal;
}

export interface Open23PassActionPopupOptions {
  /** Pre-fetched or deterministically built `<authOrigin>/verify?...` URL. */
  verifyUrl: string;
  /** Optional override for the 23Pass verification origin (defaults to `https://auth.23pass.com`). */
  authOrigin?: string;
  /** Optional minimum assurance floor (`'lite'` | `'standard'` | `'strong'`). */
  minStrength?: Pass23LoginStrength;
  /** Optional Site Key used if `fallbackRedirect` triggers on popup block. */
  siteKey?: string;
  /** If popups are blocked and `siteKey` is provided, fall back to a full-page redirect (default false). */
  fallbackRedirect?: boolean;
}

export interface Pass23ActionPopupHandle {
  promise: Promise<Pass23BrowserProof>;
  focus: () => void;
  isClosed: () => boolean;
  cancel: () => void;
}

export type Prepared23PassAction =
  | { status: 'pass'; proof: Pass23BrowserProof }
  | {
      status: 'verify';
      verifyUrl: string;
      country?: string;
      minIdentityStrength?: Pass23LoginStrength;
      requireHardwareKey?: boolean;
      allowBiometric?: boolean;
    };

export interface Pass23CheckResponse {
  action: 'pass' | 'verify';
  mode: 'enforce' | 'monitor';
  site_key: string;
  hostname: string;
  country?: string;
  kyc_lane?: string;
  min_identity_strength?: Pass23LoginStrength;
  require_hardware_key?: boolean;
  allow_biometric?: boolean;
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
  /** True when `failOpen: true` allowed the browser flow to continue during an unreachable 23Pass outage. */
  failOpen?: boolean;
}

function stripTrailingChar(value: string, ch: string): string {
  if (!value || ch.length !== 1) return value;
  const code = ch.charCodeAt(0);
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === code) {
    end -= 1;
  }
  return end === value.length ? value : value.slice(0, end);
}

function normalizeOrigin(raw?: string): string {
  const candidate = stripTrailingChar((raw || DEFAULT_AUTH_ORIGIN).trim(), '/');
  if (!candidate || /[\x00-\x1f\x7f\\]/.test(candidate)) {
    throw new Error('23Pass SDK requires a valid authOrigin URL');
  }
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error('23Pass SDK requires a valid authOrigin URL');
  }
  if (parsed.username || parsed.password) {
    throw new Error('23Pass authOrigin must not contain credentials');
  }
  if ((parsed.pathname && parsed.pathname !== '/') || parsed.search || parsed.hash) {
    throw new Error('23Pass authOrigin must be a bare origin without path, query, or fragment');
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
  options: Check23PassStatusOptions,
): Promise<Pass23CheckResponse> {
  const siteKey = options.siteKey.trim();
  if (!siteKey) {
    throw new Error('23Pass SDK requires a non-empty siteKey');
  }
  const authOrigin = normalizeOrigin(options.authOrigin);
  const timeoutMs = options.timeoutMs ?? 4000;
  const fetchImpl = options.fetchImpl ?? fetch;
  const params = new URLSearchParams({ site_key: siteKey });
  if (
    options.minStrength === 'lite' ||
    options.minStrength === 'standard' ||
    options.minStrength === 'strong'
  ) {
    params.set('min_strength', options.minStrength);
  }
  const url = `${authOrigin}/api/v1/sdk/check?${params.toString()}`;

  const res = await fetchWithTimeout(
    url,
    { method: 'GET', mode: 'cors', credentials: 'omit' },
    timeoutMs,
    fetchImpl,
  );
  if (!res.ok) {
    const errPayload = (await res.json().catch(() => null)) as { error?: string } | null;
    const err = new Error(
      errPayload?.error || `23Pass pre-flight check failed (HTTP ${res.status})`,
    ) as Error & { status?: number };
    err.status = res.status;
    throw err;
  }
  return (await res.json()) as Pass23CheckResponse;
}

/**
 * Non-throwing origin normalizer for strict-CSP / Action Guard callers.
 * Accepts `https://...` (or `http://` strictly for loopback localhost/127.0.0.1/::1) without credentials.
 */
export function normalize23PassAuthOrigin(raw?: string): string | null {
  try {
    return normalizeOrigin(raw);
  } catch {
    return null;
  }
}

/**
 * Validates that an Action Guard `verify_url` strictly targets `<authOrigin>/verify`
 * over HTTPS (or localhost HTTP in local dev) with no embedded credentials.
 */
export function validate23PassActionVerifyUrl(
  rawUrl: string,
  expectedAuthOrigin = DEFAULT_AUTH_ORIGIN,
): string | null {
  const safeOrigin = normalize23PassAuthOrigin(expectedAuthOrigin);
  if (!safeOrigin) return null;
  try {
    const validated = validateVerifyUrl(rawUrl, safeOrigin);
    const parsed = new URL(validated);
    if (parsed.pathname !== '/verify') {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

/**
 * Builds a deterministic Action Guard popup `/verify` URL matching the backend
 * `GET /api/v1/sdk/check` contract. Useful as a synchronous fallback when the user
 * clicks Verify before `prepare23PassAction()` finishes.
 */
export function build23PassActionVerifyUrl(
  options: Build23PassActionVerifyUrlOptions,
): string | null {
  const safeAuthOrigin = normalize23PassAuthOrigin(options.authOrigin ?? DEFAULT_AUTH_ORIGIN);
  const safePageOrigin = normalize23PassAuthOrigin(options.pageOrigin);
  const siteKey = options.siteKey.trim();
  if (!safeAuthOrigin || !safePageOrigin || !siteKey) return null;

  const returnToParams = new URLSearchParams({
    p23_action: '1',
    p23_site_key: siteKey,
  });
  if (
    options.minStrength === 'lite' ||
    options.minStrength === 'standard' ||
    options.minStrength === 'strong'
  ) {
    returnToParams.set('min_strength', options.minStrength);
  }
  const returnTo = `${safePageOrigin}/?${returnToParams.toString()}`;
  const params = new URLSearchParams({
    return_to: returnTo,
    site_key: siteKey,
    mode: 'popup',
  });
  if (options.reason?.trim()) {
    params.set('reason', options.reason.trim());
  }
  if (
    options.minStrength === 'lite' ||
    options.minStrength === 'standard' ||
    options.minStrength === 'strong'
  ) {
    params.set('min_strength', options.minStrength);
  }
  return `${safeAuthOrigin}/verify?${params.toString()}`;
}

/**
 * Pre-flights `GET /api/v1/sdk/check` using a simple CORS GET (zero custom headers -> zero preflight)
 * ahead of a user click so interactive popups can open synchronously inside the click handler
 * without triggering browser popup blockers, and works under strict `script-src 'self'` CSP.
 * Returns `null` on network/timeout/malformed errors so callers can fall back to `build23PassActionVerifyUrl()`.
 */
export async function prepare23PassAction(
  options: Prepare23PassActionOptions,
): Promise<Prepared23PassAction | null> {
  const safeAuthOrigin = normalize23PassAuthOrigin(options.authOrigin ?? DEFAULT_AUTH_ORIGIN);
  const siteKey = options.siteKey.trim();
  if (!safeAuthOrigin || !siteKey) return null;

  const params = new URLSearchParams({ site_key: siteKey });
  if (
    options.minStrength === 'lite' ||
    options.minStrength === 'standard' ||
    options.minStrength === 'strong'
  ) {
    params.set('min_strength', options.minStrength);
  }
  const checkUrl = `${safeAuthOrigin}/api/v1/sdk/check?${params.toString()}`;
  const timeoutMs =
    typeof options.timeoutMs === 'number' && options.timeoutMs > 0 ? options.timeoutMs : 4000;
  const fetchImpl = options.fetchImpl ?? fetch;

  const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
  const externalSignal = options.signal;
  const onExternalAbort = () => controller?.abort();

  if (externalSignal?.aborted) return null;
  if (externalSignal && controller) {
    externalSignal.addEventListener('abort', onExternalAbort, { once: true });
  }
  const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;

  try {
    const res = await fetchImpl(checkUrl, {
      method: 'GET',
      mode: 'cors',
      credentials: 'omit',
      ...(controller ? { signal: controller.signal } : {}),
    });
    if (!res.ok) return null;
    const data = (await res.json().catch(() => null)) as Pass23CheckResponse | null;
    if (!data) return null;
    if (data.action === 'pass' && typeof data.token === 'string' && data.token.trim()) {
      return {
        status: 'pass',
        proof: {
          token: data.token.trim(),
          country: typeof data.country === 'string' && data.country.trim() ? data.country.trim() : 'AU',
          kycLane:
            typeof data.kyc_lane === 'string' && data.kyc_lane.trim()
              ? data.kyc_lane.trim()
              : 'domestic_fastpath',
          kycStrength: 'lite',
          silent: true,
        },
      };
    }
    if (typeof data.verify_url !== 'string') return null;
    const safeVerifyUrl = validate23PassActionVerifyUrl(data.verify_url, safeAuthOrigin);
    if (!safeVerifyUrl) return null;
    const minIdentityStrength: Pass23LoginStrength | undefined =
      data.min_identity_strength === 'lite' ||
      data.min_identity_strength === 'standard' ||
      data.min_identity_strength === 'strong'
        ? data.min_identity_strength
        : undefined;
    return {
      status: 'verify',
      verifyUrl: safeVerifyUrl,
      ...(typeof data.country === 'string' && data.country.trim()
        ? { country: data.country.trim() }
        : {}),
      ...(minIdentityStrength ? { minIdentityStrength } : {}),
      ...(typeof data.require_hardware_key === 'boolean'
        ? { requireHardwareKey: data.require_hardware_key }
        : {}),
      ...(typeof data.allow_biometric === 'boolean'
        ? { allowBiometric: data.allow_biometric }
        : {}),
    };
  } catch {
    return null;
  } finally {
    if (timer !== null) clearTimeout(timer);
    if (externalSignal && controller) {
      externalSignal.removeEventListener('abort', onExternalAbort);
    }
  }
}

/**
 * Opens the 23Pass Action Guard verification popup synchronously inside a user click gesture
 * and resolves when the popup posts a strictly origin- and source-verified `23pass:verified`
 * message. Works cleanly under strict `script-src 'self'` CSP with zero external script tags.
 */
export function open23PassActionPopup(
  options: Open23PassActionPopupOptions,
): Pass23ActionPopupHandle {
  const safeAuthOrigin = normalize23PassAuthOrigin(options.authOrigin ?? DEFAULT_AUTH_ORIGIN);
  const safeVerifyUrl = safeAuthOrigin
    ? validate23PassActionVerifyUrl(options.verifyUrl, safeAuthOrigin)
    : null;

  if (typeof window === 'undefined' || !safeAuthOrigin || !safeVerifyUrl) {
    return {
      promise: Promise.reject(new Error('Blocked unsafe 23Pass verification URL')),
      focus: () => undefined,
      isClosed: () => true,
      cancel: () => undefined,
    };
  }

  const width = 480;
  const height = 720;
  const screenW = typeof window.screen?.width === 'number' ? window.screen.width : 1280;
  const screenH = typeof window.screen?.height === 'number' ? window.screen.height : 800;
  const left = Math.max(0, Math.round((screenW - width) / 2));
  const top = Math.max(0, Math.round((screenH - height) / 2));
  const popup = window.open(
    safeVerifyUrl,
    'pass23_verify_popup',
    `width=${width},height=${height},left=${left},top=${top},resizable=yes,scrollbars=yes`,
  );

  if (!popup) {
    if (options.fallbackRedirect === true && options.siteKey?.trim()) {
      const redirectParams = new URLSearchParams({
        site_key: options.siteKey.trim(),
        return_to: window.location.href,
      });
      if (
        options.minStrength === 'lite' ||
        options.minStrength === 'standard' ||
        options.minStrength === 'strong'
      ) {
        redirectParams.set('min_strength', options.minStrength);
      }
      window.location.assign(`${safeAuthOrigin}/verify?${redirectParams.toString()}`);
      return {
        promise: new Promise<Pass23BrowserProof>(() => undefined),
        focus: () => undefined,
        isClosed: () => true,
        cancel: () => undefined,
      };
    }
    return {
      promise: Promise.reject(
        new Error('Popup blocked by your browser. Allow popups for this site, then click Verify again.'),
      ),
      focus: () => undefined,
      isClosed: () => true,
      cancel: () => undefined,
    };
  }

  let settled = false;
  let cleanupFn: () => void = () => undefined;

  const promise = new Promise<Pass23BrowserProof>((resolve, reject) => {
    const closePoll = window.setInterval(() => {
      if (popup.closed && !settled) {
        cleanup();
        reject(new Error('Verification window closed before completion. Click Verify to try again.'));
      }
    }, 400);

    const onMessage = (event: MessageEvent) => {
      if (event.origin !== safeAuthOrigin) return;
      if (event.source !== popup) return;
      const msg = event.data as Record<string, unknown> | null;
      if (!msg || typeof msg !== 'object') return;

      if (msg.type === '23pass:verified' && typeof msg.token === 'string' && msg.token.trim()) {
        cleanup();
        try {
          popup.close();
        } catch {
          // ignore cross-origin close restrictions
        }
        resolve({
          token: msg.token.trim(),
          country:
            typeof msg.country === 'string' && msg.country.trim() ? msg.country.trim() : 'AU',
          kycLane:
            typeof msg.kyc_lane === 'string' && msg.kyc_lane.trim()
              ? msg.kyc_lane.trim()
              : 'default_id_sms',
          kycStrength:
            typeof msg.kyc_strength === 'string' && msg.kyc_strength.trim()
              ? msg.kyc_strength.trim()
              : options.minStrength || 'standard',
          silent: false,
        });
      } else if (msg.type === '23pass:error') {
        cleanup();
        try {
          popup.close();
        } catch {
          // ignore cross-origin close restrictions
        }
        const errText =
          typeof msg.error === 'string' && msg.error.trim()
            ? msg.error.trim()
            : '23Pass verification failed. Click Verify to try again.';
        reject(new Error(errText));
      }
    };

    const cleanup = () => {
      settled = true;
      window.clearInterval(closePoll);
      window.removeEventListener('message', onMessage);
    };

    cleanupFn = cleanup;
    window.addEventListener('message', onMessage);
  });

  return {
    promise,
    focus: () => {
      try {
        if (!popup.closed) popup.focus();
      } catch {
        // ignore focus restrictions
      }
    },
    isClosed: () => {
      try {
        return Boolean(popup.closed);
      } catch {
        return true;
      }
    },
    cancel: () => {
      cleanupFn();
    },
  };
}

/**
 * Verifies the visitor with 23Pass Action Guard:
 * 1. If `verifyUrl` was prefetched via `prepare23PassAction()`, opens the popup synchronously.
 * 2. Otherwise attempts a silent check via `/api/v1/sdk/check` (0 popups for AU residential in `foreign_only` mode).
 * 3. Otherwise opens a centered popup to `auth.23pass.com/verify` and resolves with the one-time
 *    signed `token` via an origin-verified `postMessage` handoff.
 */
export async function verifyWith23Pass(
  options: VerifyWith23PassOptions,
): Promise<Pass23BrowserProof> {
  const authOrigin = normalizeOrigin(options.authOrigin);
  if (options.verifyUrl?.trim()) {
    const handle = open23PassActionPopup({
      verifyUrl: options.verifyUrl.trim(),
      authOrigin,
      minStrength: options.minStrength,
      siteKey: options.siteKey,
      fallbackRedirect: options.fallbackRedirect !== false,
    });
    return handle.promise;
  }
  let data: Pass23CheckResponse;
  try {
    data = await check23PassStatus(options);
  } catch (err) {
    const status = (err as { status?: unknown } | null)?.status;
    const isOutageError = typeof status !== 'number' || status >= 500;
    if (options.failOpen === true && isOutageError) {
      return {
        token: '',
        country: 'XX',
        kycLane: 'fail_open',
        kycStrength: 'lite',
        silent: true,
        failOpen: true,
      };
    }
    throw err;
  }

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
  const validatedVerifyUrl = validate23PassActionVerifyUrl(data.verify_url, authOrigin);
  if (!validatedVerifyUrl) {
    throw new Error(
      '23Pass verify_url origin or path does not match configured authOrigin /verify endpoint',
    );
  }

  const handle = open23PassActionPopup({
    verifyUrl: validatedVerifyUrl,
    authOrigin,
    minStrength: options.minStrength,
    siteKey: options.siteKey,
    fallbackRedirect: options.fallbackRedirect !== false,
  });
  return handle.promise;
}

export type Pass23LoginStrength = 'lite' | 'standard' | 'strong';
export type Pass23SocialProvider = 'google' | 'microsoft' | 'github';

const ALLOWED_SOCIAL_PROVIDERS = new Set<Pass23SocialProvider>(['google', 'microsoft', 'github']);

export interface Pass23PkcePair {
  /** High-entropy PKCE verifier — store in sessionStorage/httpOnly cookie and submit to `/oidc/token`. */
  codeVerifier: string;
  /** Base64url-encoded SHA-256 challenge (`S256`) sent to `/oidc/authorize`. */
  codeChallenge: string;
  codeChallengeMethod: 'S256';
}

export interface Build23PassLoginUrlOptions {
  /** 23Pass Login / OIDC Client ID (`p23oidc_...`) from `app.23pass.com.au/admin/login`. */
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
  /** Optional OIDC `prompt` hint (e.g. `'login'`, `'select_account'`, `'consent'`, `'none'`). */
  prompt?: string;
  /** Optional 1-click social login provider hint (`'google' | 'microsoft' | 'github'`). */
  socialProvider?: Pass23SocialProvider;
  /** Optional Connected Customer Org ID, `external_org_id`, or slug for brokered Enterprise SSO. */
  organization?: string;
  /** Optional email hint for Home Realm Discovery. */
  loginHint?: string;
  /** Optional override for the 23Pass issuer origin (defaults to `https://auth.23pass.com`). */
  authOrigin?: string;
}

export interface Create23PassLoginRequestOptions {
  /** 23Pass Login / OIDC Client ID (`p23oidc_...`) from `app.23pass.com.au/admin/login`. */
  clientId: string;
  /** Registered callback URL for your app (must match Allowed Redirect URIs exactly). */
  redirectUri: string;
  /** OIDC scopes (defaults to `'openid profile pass23:assurance'`). */
  scope?: string;
  /** Optional minimum assurance floor (`'lite'` | `'standard'` | `'strong'`). */
  minStrength?: Pass23LoginStrength;
  /** Optional physical FIDO2 USB/NFC security key (AAL3 / 4FA) requirement, encoded into `acr_values`. */
  requireHardwareKey?: boolean;
  /** Optional OIDC `prompt` hint (e.g. `'login'`, `'select_account'`, `'consent'`, `'none'`). */
  prompt?: string;
  /** Optional 1-click social login provider hint (`'google' | 'microsoft' | 'github'`). */
  socialProvider?: Pass23SocialProvider;
  /** Optional Connected Customer Org ID, `external_org_id`, or slug for brokered Enterprise SSO. */
  organization?: string;
  /** Optional email hint for Home Realm Discovery. */
  loginHint?: string;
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
  return stripTrailingChar(btoa(binary).replace(/\+/g, '-').replace(/\//g, '_'), '=');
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
  if (options.socialProvider !== undefined) {
    const normalizedProvider = String(options.socialProvider).trim().toLowerCase() as Pass23SocialProvider;
    if (!ALLOWED_SOCIAL_PROVIDERS.has(normalizedProvider)) {
      throw new Error(
        `23Pass Login socialProvider must be one of "google", "microsoft", or "github" (got "${String(options.socialProvider)}")`,
      );
    }
    url.searchParams.set('social_provider', normalizedProvider);
  }
  if (options.organization?.trim()) {
    url.searchParams.set('organization', options.organization.trim());
  }
  if (options.loginHint?.trim()) {
    url.searchParams.set('login_hint', options.loginHint.trim());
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
    socialProvider: options.socialProvider,
    organization: options.organization,
    loginHint: options.loginHint,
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
  /** Optional hosted session URL returned by the API (defaults to `authOrigin/id/:id#client_secret=...`). */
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

export interface Build23PassIdentityUrlOptions {
  /** Identity Verification Session ID returned by `POST /api/v1/identity/sessions` (`ids_...`). */
  sessionId: string;
  /** Client-safe secret returned by `POST /api/v1/identity/sessions` (`ids_sec_...`). */
  clientSecret: string;
  /** Optional override for the 23Pass verification origin (defaults to `https://auth.23pass.com`). */
  authOrigin?: string;
  /** Optional display mode (`'popup'` adds `?mode=popup`). */
  mode?: 'popup' | 'redirect';
}

/**
 * Builds the hosted 23Pass Identity verification URL (`https://auth.23pass.com/id/<sessionId>#client_secret=...`).
 * Uses a URL fragment for `client_secret` so the capability token is never sent in HTTP requests,
 * access logs, or Referer headers.
 */
export function build23PassIdentityUrl(options: Build23PassIdentityUrlOptions): string {
  const sessionId = options.sessionId.trim();
  const clientSecret = options.clientSecret.trim();
  if (!sessionId) throw new Error('23Pass Identity requires a non-empty sessionId');
  if (!clientSecret) throw new Error('23Pass Identity requires a non-empty clientSecret');
  const authOrigin = normalizeOrigin(options.authOrigin);
  const url = new URL(`${authOrigin}/id/${encodeURIComponent(sessionId)}`);
  if (options.mode === 'popup') {
    url.searchParams.set('mode', 'popup');
  }
  url.hash = `client_secret=${encodeURIComponent(clientSecret)}`;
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
    const expectedPath = `/id/${encodeURIComponent(sessionId)}`;
    let decodedSegmentMatches = false;
    if (parsed.pathname.startsWith('/id/')) {
      const rawSeg = parsed.pathname.slice('/id/'.length);
      if (rawSeg.length > 0 && !rawSeg.includes('/')) {
        try {
          decodedSegmentMatches = decodeURIComponent(rawSeg) === sessionId;
        } catch {
          decodedSegmentMatches = false;
        }
      }
    }
    if (parsed.pathname !== expectedPath && !decodedSegmentMatches) {
      throw new Error(
        '23Pass Identity URL pathname does not match expected /id/<sessionId> endpoint',
      );
    }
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

/**
 * Minimal structural DOM element interface accepted by `window.Pass23` widget helpers.
 * Compatible with standard DOM `Element` / `HTMLElement` while remaining safe in non-DOM
 * (SSR / Node.js) TypeScript projects.
 */
export interface Pass23WidgetElement {
  getAttribute(qualifiedName: string): string | null;
  setAttribute(qualifiedName: string, value: string): void;
  removeAttribute(qualifiedName: string): void;
}

/**
 * Options accepted by `window.Pass23.verify()` from `<script src="https://auth.23pass.com/sdk.js">`.
 */
export interface Pass23GlobalVerifyOptions {
  /** Public publishable Site Key (`pk_live_...`). */
  siteKey: string;
  /** Optional minimum assurance floor (`'lite'` | `'standard'` | `'strong'`). */
  minStrength?: Pass23LoginStrength;
  /** Alias for `minStrength` supported by the drop-in `/sdk.js` bundle. */
  strength?: Pass23LoginStrength;
  /** Optional override for the 23Pass verification origin (defaults to `https://auth.23pass.com`). */
  authOrigin?: string;
  /** Optional pre-fetched `verify_url` so the popup opens synchronously on click. */
  verifyUrl?: string;
  /** Timeout in milliseconds for the pre-flight `/api/v1/sdk/check` call (default 4000 ms). */
  timeoutMs?: number;
  /** If popups are blocked, fall back to a full-page redirect (default true). */
  fallbackRedirect?: boolean;
  /** Resolve gracefully (`failOpen: true, token: ''`) on network/timeout/5xx outages. */
  failOpen?: boolean;
}

/** Detail payload for the `pass23:ready` DOM `CustomEvent` dispatched by `/sdk.js`. */
export interface Pass23WidgetReadyEventDetail {
  verifyUrl: string | null;
}

/** Detail payload for the `pass23:error` DOM `CustomEvent` dispatched by `/sdk.js`. */
export interface Pass23WidgetErrorEventDetail {
  message: string;
}

/**
 * Global runtime API exposed on `window.Pass23` by `<script src="https://auth.23pass.com/sdk.js" async defer></script>`.
 */
export interface Pass23Global {
  /** Semantic version of the loaded `/sdk.js` drop-in bundle. */
  readonly version: string;
  /** Runs the silent AU pre-flight check or opens the verification popup and returns a one-time proof. */
  verify(options: Pass23GlobalVerifyOptions): Promise<Pass23BrowserProof>;
  /** Mounts the declarative Action Guard UI onto a single container element. */
  mountWidget(el: Pass23WidgetElement | null | undefined): void;
  /** Programmatically triggers verification on a mounted (or unmounted) widget element. */
  triggerWidget(el: Pass23WidgetElement | null | undefined): void;
  /** Resets a widget element and clears its hidden `23pass_token` form input. */
  resetWidget(el: Pass23WidgetElement | null | undefined): void;
  /** Scans the document and mounts all `.pass23-widget` / `[data-pass23-widget]` elements. */
  mountAll(): void;
}

declare global {
  interface Window {
    /** Global 23Pass drop-in browser SDK injected by `<script src="https://auth.23pass.com/sdk.js">`. */
    Pass23?: Pass23Global;
  }
}
