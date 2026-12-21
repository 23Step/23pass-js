import { describe, expect, it } from 'vitest';
import {
  build23PassIdentityUrl,
  build23PassLoginUrl,
  check23PassStatus,
  create23PassLoginRequest,
  generate23PassPkcePair,
  verifyIdentityWith23Pass,
  verifyWith23Pass,
} from './index.js';

describe('@23pass/js Action Widget Browser SDK', () => {
  it('resolves immediately with a silent token when AU domestic fast-path succeeds', async () => {
    const fakeFetch: typeof fetch = async (input) => {
      const url = String(input);
      expect(url).toBe('https://auth.23pass.com/api/v1/sdk/check?site_key=pk_live_demo');
      return new Response(
        JSON.stringify({
          action: 'pass',
          mode: 'enforce',
          site_key: 'pk_live_demo',
          hostname: 'shop.example.com.au',
          country: 'AU',
          kyc_lane: 'domestic_fastpath',
          token: 'signed.silent.jwt',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    };

    const proof = await verifyWith23Pass({
      siteKey: 'pk_live_demo',
      fetchImpl: fakeFetch,
    });
    expect(proof.silent).toBe(true);
    expect(proof.token).toBe('signed.silent.jwt');
    expect(proof.country).toBe('AU');
    expect(proof.kycLane).toBe('domestic_fastpath');
  });

  it('returns verify_url from check23PassStatus when interactive verification is needed', async () => {
    const fakeFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          action: 'verify',
          mode: 'enforce',
          site_key: 'pk_live_vault',
          hostname: 'vault.example.com.au',
          country: 'US',
          verify_url: 'https://auth.23pass.com/verify?site_key=pk_live_vault&mode=popup',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );

    const status = await check23PassStatus({
      siteKey: 'pk_live_vault',
      fetchImpl: fakeFetch,
    });
    expect(status.action).toBe('verify');
    expect(status.verify_url).toContain('mode=popup');
  });

  it('rejects missing siteKey immediately', async () => {
    await expect(check23PassStatus({ siteKey: '   ' })).rejects.toThrow(/siteKey/i);
  });

  it('generates RFC 7636 PKCE S256 pairs and 23Pass Login OIDC authorize URLs', async () => {
    const pkce = await generate23PassPkcePair();
    expect(pkce.codeChallengeMethod).toBe('S256');
    expect(pkce.codeVerifier.length).toBeGreaterThanOrEqual(43);
    expect(pkce.codeChallenge).toMatch(/^[A-Za-z0-9_-]{43}$/);

    const req = await create23PassLoginRequest({
      clientId: 'p23oidc_demo_client',
      redirectUri: 'https://app.example.com.au/callback',
      minStrength: 'standard',
    });
    const parsed = new URL(req.authorizeUrl);
    expect(parsed.origin).toBe('https://auth.23pass.com');
    expect(parsed.pathname).toBe('/oidc/authorize');
    expect(parsed.searchParams.get('response_type')).toBe('code');
    expect(parsed.searchParams.get('client_id')).toBe('p23oidc_demo_client');
    expect(parsed.searchParams.get('redirect_uri')).toBe('https://app.example.com.au/callback');
    expect(parsed.searchParams.get('scope')).toBe('openid profile pass23:assurance');
    expect(parsed.searchParams.get('acr_values')).toBe('urn:23pass:strength:standard');
    expect(parsed.searchParams.get('code_challenge')).toBe(req.codeChallenge);
    expect(parsed.searchParams.get('code_challenge_method')).toBe('S256');
    expect(parsed.searchParams.get('state')).toBe(req.state);
    expect(parsed.searchParams.get('nonce')).toBe(req.nonce);
  });

  it('automatically prepends openid scope and validates required 23Pass Login inputs', async () => {
    const url = build23PassLoginUrl({
      clientId: 'p23oidc_spa',
      redirectUri: 'https://spa.example.com.au/cb',
      codeChallenge: 'challenge_123',
      state: 'state_123',
      scope: 'profile pass23:assurance',
      minStrength: 'strong',
      authOrigin: 'https://auth.example.com/',
    });
    const parsed = new URL(url);
    expect(parsed.origin).toBe('https://auth.example.com');
    expect(parsed.searchParams.get('scope')).toBe('openid profile pass23:assurance');
    expect(parsed.searchParams.get('acr_values')).toBe('urn:23pass:strength:strong');

    expect(() =>
      build23PassLoginUrl({
        clientId: '',
        redirectUri: 'https://spa.example.com.au/cb',
        codeChallenge: 'c',
        state: 's',
      }),
    ).toThrow(/clientId/i);

    const hwkStrongUrl = new URL(
      build23PassLoginUrl({
        clientId: 'p23oidc_spa',
        redirectUri: 'https://spa.example.com.au/cb',
        codeChallenge: 'challenge_123',
        state: 'state_123',
        scope: 'openid profile email pass23:assurance',
        minStrength: 'strong',
        requireHardwareKey: true,
      }),
    );
    expect(hwkStrongUrl.searchParams.get('scope')).toBe('openid profile email pass23:assurance');
    expect(hwkStrongUrl.searchParams.get('acr_values')).toBe('urn:23pass:strength:strong:hwk');

    const aal3Req = await create23PassLoginRequest({
      clientId: 'p23oidc_spa',
      redirectUri: 'https://spa.example.com.au/cb',
      requireHardwareKey: true,
    });
    expect(new URL(aal3Req.authorizeUrl).searchParams.get('acr_values')).toBe('urn:23pass:aal:3');
  });

  it('enforces HTTPS authOrigin, verifies verify_url origin before window.open, and checks event.source === popup (MED-20)', async () => {
    // 1. Rejects non-HTTPS non-localhost authOrigin
    await expect(
      check23PassStatus({
        siteKey: 'pk_live_demo',
        authOrigin: 'http://evil.example.com',
      }),
    ).rejects.toThrow(/https/i);

    // Localhost http:// is still allowed for local dev
    const localUrl = build23PassLoginUrl({
      clientId: 'p23oidc_local',
      redirectUri: 'http://localhost:3000/cb',
      codeChallenge: 'chal',
      state: 'st',
      authOrigin: 'http://localhost:8788',
    });
    expect(localUrl.startsWith('http://localhost:8788/oidc/authorize?')).toBe(true);

    // 2. Rejects cross-origin verify_url BEFORE calling window.open
    const origWindow = (globalThis as { window?: unknown }).window;
    let openedUrl: string | null = null;
    const listeners: Array<(ev: MessageEvent) => void> = [];
    const fakePopup = { closed: false, close() {} };
    (globalThis as { window?: unknown }).window = {
      screen: { width: 1280, height: 800 },
      location: { href: 'https://shop.example.com.au/pay', assign() {} },
      open(u: string) {
        openedUrl = u;
        return fakePopup;
      },
      setInterval: globalThis.setInterval.bind(globalThis),
      clearInterval: globalThis.clearInterval.bind(globalThis),
      addEventListener(_type: string, fn: (ev: MessageEvent) => void) {
        listeners.push(fn);
      },
      removeEventListener(_type: string, fn: (ev: MessageEvent) => void) {
        const idx = listeners.indexOf(fn);
        if (idx >= 0) listeners.splice(idx, 1);
      },
    };
    try {
      await expect(
        verifyWith23Pass({
          siteKey: 'pk_live_demo',
          authOrigin: 'https://auth.23pass.com',
          fetchImpl: async () =>
            Response.json({
              action: 'verify',
              mode: 'enforce',
              site_key: 'pk_live_demo',
              hostname: 'shop.example.com.au',
              verify_url: 'https://evil-phish.example.com/verify',
            }),
        }),
      ).rejects.toThrow(/origin/i);
      expect(openedUrl).toBeNull();

      // 3. Ignores postMessage from wrong event.source even with matching origin; accepts only from popup
      const proofPromise = verifyWith23Pass({
        siteKey: 'pk_live_demo',
        authOrigin: 'https://auth.23pass.com',
        fetchImpl: async () =>
          Response.json({
            action: 'verify',
            mode: 'enforce',
            site_key: 'pk_live_demo',
            hostname: 'shop.example.com.au',
            verify_url: 'https://auth.23pass.com/verify?site_key=pk_live_demo',
          }),
      });
      // Wait a tick for listener registration
      await new Promise((r) => setTimeout(r, 10));
      expect(listeners).toHaveLength(1);
      // Spoofed message from a different frame (wrong source)
      listeners[0]!({
        origin: 'https://auth.23pass.com',
        source: {},
        data: { type: '23pass:verified', token: 'spoofed-tok' },
      } as unknown as MessageEvent);
      // Real message from the opened popup
      listeners[0]!({
        origin: 'https://auth.23pass.com',
        source: fakePopup,
        data: { type: '23pass:verified', token: 'legit-tok', country: 'AU' },
      } as unknown as MessageEvent);

      const proof = await proofPromise;
      expect(proof.token).toBe('legit-tok');
    } finally {
      (globalThis as { window?: unknown }).window = origWindow;
    }
  });

  it('builds hosted and popup 23Pass Identity session URLs cleanly', () => {
    const redirectUrl = build23PassIdentityUrl({
      sessionId: 'ids_demo_01',
      clientSecret: 'ids_sec_secret_123',
    });
    expect(redirectUrl).toBe(
      'https://auth.23pass.com/id/ids_demo_01?client_secret=ids_sec_secret_123',
    );

    const popupUrl = build23PassIdentityUrl({
      sessionId: 'ids_demo_01',
      clientSecret: 'ids_sec_secret_123',
      authOrigin: 'https://auth.example.com/',
      mode: 'popup',
    });
    expect(popupUrl).toBe(
      'https://auth.example.com/id/ids_demo_01?client_secret=ids_sec_secret_123&mode=popup',
    );
  });

  it('rejects javascript: and cross-origin URLs and enforces event.source === popup in verifyIdentityWith23Pass', async () => {
    const origWindow = (globalThis as { window?: unknown }).window;
    const listeners: Array<(ev: MessageEvent) => void> = [];
    const fakePopup = { closed: false, close: () => undefined };
    (globalThis as { window?: unknown }).window = {
      screen: { width: 1200, height: 800 },
      location: { href: 'https://rp.example.com.au/verify', assign: () => undefined },
      open: () => fakePopup,
      setInterval: () => 1,
      clearInterval: () => undefined,
      addEventListener: (type: string, fn: (ev: MessageEvent) => void) => {
        if (type === 'message') listeners.push(fn);
      },
      removeEventListener: (type: string, fn: (ev: MessageEvent) => void) => {
        const idx = listeners.indexOf(fn);
        if (type === 'message' && idx >= 0) listeners.splice(idx, 1);
      },
    };
    try {
      await expect(
        verifyIdentityWith23Pass({
          sessionId: 'ids_01',
          clientSecret: 'ids_sec_01',
          url: 'javascript:alert(1)',
        }),
      ).rejects.toThrow(/https:\/\//i);

      await expect(
        verifyIdentityWith23Pass({
          sessionId: 'ids_01',
          clientSecret: 'ids_sec_01',
          url: 'https://evil.example/id/ids_01?client_secret=ids_sec_01',
        }),
      ).rejects.toThrow(/origin/i);

      const promise = verifyIdentityWith23Pass({
        sessionId: 'ids_01',
        clientSecret: 'ids_sec_01',
      });
      await new Promise((r) => setTimeout(r, 10));
      expect(listeners).toHaveLength(1);
      // Forged message from another window on same origin must be ignored
      listeners[0]!({
        origin: 'https://auth.23pass.com',
        source: {},
        data: { type: '23pass:identity_session', session_id: 'ids_01', status: 'verified' },
      } as unknown as MessageEvent);
      // Real message from opened popup resolves
      listeners[0]!({
        origin: 'https://auth.23pass.com',
        source: fakePopup,
        data: { type: '23pass:identity_session', session_id: 'ids_01', status: 'verified', strength: 'strong' },
      } as unknown as MessageEvent);
      const res = await promise;
      expect(res.sessionId).toBe('ids_01');
      expect(res.status).toBe('verified');
    } finally {
      (globalThis as { window?: unknown }).window = origWindow;
    }
  });
});
