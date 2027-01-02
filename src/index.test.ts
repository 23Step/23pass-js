import { describe, expect, it } from 'vitest';
import {
  build23PassActionVerifyUrl,
  build23PassIdentityUrl,
  build23PassLoginUrl,
  check23PassStatus,
  create23PassLoginRequest,
  generate23PassPkcePair,
  normalize23PassAuthOrigin,
  open23PassActionPopup,
  prepare23PassAction,
  validate23PassActionVerifyUrl,
  verifyIdentityWith23Pass,
  verifyWith23Pass,
} from './index.js';

describe('@23pass/js Action Guard Browser SDK', () => {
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

  it('forwards minStrength to /api/v1/sdk/check when requesting Strong authentication', async () => {
    let seenUrl = '';
    const fakeFetch: typeof fetch = async (input) => {
      seenUrl = String(input);
      return new Response(
        JSON.stringify({
          action: 'verify',
          mode: 'enforce',
          site_key: 'pk_live_23pass_live_support',
          hostname: '23pass.com.au',
          verify_url: 'https://auth.23pass.com/verify?site_key=pk_live_23pass_live_support&mode=popup&min_strength=strong',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    };

    const status = await check23PassStatus({
      siteKey: 'pk_live_23pass_live_support',
      minStrength: 'strong',
      fetchImpl: fakeFetch,
    });
    expect(seenUrl).toBe(
      'https://auth.23pass.com/api/v1/sdk/check?site_key=pk_live_23pass_live_support&min_strength=strong',
    );
    expect(status.action).toBe('verify');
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

  it('builds hosted and popup 23Pass Identity session URLs cleanly with fragment #client_secret', () => {
    const redirectUrl = build23PassIdentityUrl({
      sessionId: 'ids_demo_01',
      clientSecret: 'ids_sec_secret_123',
    });
    expect(redirectUrl).toBe(
      'https://auth.23pass.com/id/ids_demo_01#client_secret=ids_sec_secret_123',
    );

    const popupUrl = build23PassIdentityUrl({
      sessionId: 'ids_demo_01',
      clientSecret: 'ids_sec_secret_123',
      authOrigin: 'https://auth.example.com/',
      mode: 'popup',
    });
    expect(popupUrl).toBe(
      'https://auth.example.com/id/ids_demo_01?mode=popup#client_secret=ids_sec_secret_123',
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

  it('supports failOpen on network or 5xx outages in verifyWith23Pass without masking 4xx config errors', async () => {
    const netOutageProof = await verifyWith23Pass({
      siteKey: 'pk_live_demo',
      failOpen: true,
      fetchImpl: async () => {
        throw new Error('Failed to fetch');
      },
    });
    expect(netOutageProof).toEqual({
      token: '',
      country: 'XX',
      kycLane: 'fail_open',
      kycStrength: 'lite',
      silent: true,
      failOpen: true,
    });

    const http503Proof = await verifyWith23Pass({
      siteKey: 'pk_live_demo',
      failOpen: true,
      fetchImpl: async () => new Response(JSON.stringify({ error: 'Unavailable' }), { status: 503 }),
    });
    expect(http503Proof.failOpen).toBe(true);
    expect(http503Proof.token).toBe('');

    // 4xx config errors (e.g. unauthorized origin or unknown site_key) still reject even with failOpen: true
    await expect(
      verifyWith23Pass({
        siteKey: 'pk_live_wrong',
        failOpen: true,
        fetchImpl: async () =>
          new Response(JSON.stringify({ error: 'Unknown site_key' }), { status: 404 }),
      }),
    ).rejects.toThrow(/Unknown site_key/i);

    // Without failOpen: true, network outages still throw
    await expect(
      verifyWith23Pass({
        siteKey: 'pk_live_demo',
        fetchImpl: async () => {
          throw new Error('Failed to fetch');
        },
      }),
    ).rejects.toThrow(/Failed to fetch/i);
  });

  it('provides CSP-safe prepare23PassAction, build23PassActionVerifyUrl, and synchronous open23PassActionPopup helpers', async () => {
    expect(normalize23PassAuthOrigin('https://auth.23pass.com/')).toBe('https://auth.23pass.com');
    expect(normalize23PassAuthOrigin('http://localhost:8788/')).toBe('http://localhost:8788');
    expect(normalize23PassAuthOrigin('http://evil.example')).toBeNull();
    expect(
      validate23PassActionVerifyUrl(
        'https://auth.23pass.com/verify?site_key=pk_live_demo',
        'https://auth.23pass.com',
      ),
    ).toBe('https://auth.23pass.com/verify?site_key=pk_live_demo');
    expect(
      validate23PassActionVerifyUrl(
        'https://auth.23pass.com/admin',
        'https://auth.23pass.com',
      ),
    ).toBeNull();

    const fallbackUrl = build23PassActionVerifyUrl({
      siteKey: 'pk_live_demo',
      pageOrigin: 'https://shop.example.com.au',
      minStrength: 'strong',
      reason: 'all_traffic',
    });
    expect(fallbackUrl).toBeTruthy();
    const parsedFallback = new URL(fallbackUrl!);
    expect(parsedFallback.origin).toBe('https://auth.23pass.com');
    expect(parsedFallback.pathname).toBe('/verify');
    expect(parsedFallback.searchParams.get('return_to')).toBe(
      'https://shop.example.com.au/?p23_action=1&p23_site_key=pk_live_demo&min_strength=strong',
    );

    const preparedVerify = await prepare23PassAction({
      siteKey: 'pk_live_demo',
      minStrength: 'strong',
      fetchImpl: async () =>
        Response.json({
          action: 'verify',
          mode: 'enforce',
          site_key: 'pk_live_demo',
          hostname: 'shop.example.com.au',
          country: 'AU',
          verify_url: 'https://auth.23pass.com/verify?site_key=pk_live_demo&mode=popup&min_strength=strong',
        }),
    });
    expect(preparedVerify).toEqual({
      status: 'verify',
      verifyUrl:
        'https://auth.23pass.com/verify?site_key=pk_live_demo&mode=popup&min_strength=strong',
      country: 'AU',
    });

    // Rejects spoofed verify_url origin cleanly (returns null)
    const spoofedPrepared = await prepare23PassAction({
      siteKey: 'pk_live_demo',
      fetchImpl: async () =>
        Response.json({
          action: 'verify',
          mode: 'enforce',
          site_key: 'pk_live_demo',
          hostname: 'shop.example.com.au',
          verify_url: 'https://phish.example/verify?site_key=pk_live_demo',
        }),
    });
    expect(spoofedPrepared).toBeNull();

    // Silent AU pass returned directly from prepare23PassAction
    const preparedPass = await prepare23PassAction({
      siteKey: 'pk_live_demo',
      fetchImpl: async () =>
        Response.json({
          action: 'pass',
          mode: 'enforce',
          site_key: 'pk_live_demo',
          hostname: 'shop.example.com.au',
          country: 'AU',
          kyc_lane: 'domestic_fastpath',
          token: 'silent.au.jwt',
        }),
    });
    expect(preparedPass?.status).toBe('pass');
    if (preparedPass?.status === 'pass') {
      expect(preparedPass.proof.token).toBe('silent.au.jwt');
      expect(preparedPass.proof.silent).toBe(true);
    }

    // Synchronous popup open with pre-fetched verifyUrl works without awaiting fetch first
    const origWindow = (globalThis as { window?: unknown }).window;
    const listeners: Array<(ev: MessageEvent) => void> = [];
    const fakePopup = { closed: false, close: () => undefined, focus: () => undefined };
    let openCalls = 0;
    (globalThis as { window?: unknown }).window = {
      screen: { width: 1280, height: 800 },
      location: { href: 'https://shop.example.com.au/pay', assign: () => undefined },
      open: () => {
        openCalls += 1;
        return fakePopup;
      },
      setInterval: globalThis.setInterval.bind(globalThis),
      clearInterval: globalThis.clearInterval.bind(globalThis),
      addEventListener: (_type: string, fn: (ev: MessageEvent) => void) => listeners.push(fn),
      removeEventListener: (_type: string, fn: (ev: MessageEvent) => void) => {
        const idx = listeners.indexOf(fn);
        if (idx >= 0) listeners.splice(idx, 1);
      },
    };
    try {
      const handle = open23PassActionPopup({
        verifyUrl: 'https://auth.23pass.com/verify?site_key=pk_live_demo&mode=popup&min_strength=strong',
        minStrength: 'strong',
      });
      expect(openCalls).toBe(1);
      expect(handle.isClosed()).toBe(false);
      listeners[0]!({
        origin: 'https://auth.23pass.com',
        source: fakePopup,
        data: { type: '23pass:verified', token: 'sync.popup.jwt', country: 'AU', kyc_strength: 'strong' },
      } as unknown as MessageEvent);
      const proof = await handle.promise;
      expect(proof.token).toBe('sync.popup.jwt');
      expect(proof.kycStrength).toBe('strong');
    } finally {
      (globalThis as { window?: unknown }).window = origWindow;
    }
  });

  it('enforces exact /verify path in verifyWith23Pass and exact /id/<sessionId> path in verifyIdentityWith23Pass (LOW-13)', async () => {
    const origWindow = (globalThis as { window?: unknown }).window;
    let openedUrl: string | null = null;
    const listeners: Array<(ev: MessageEvent) => void> = [];
    const fakePopup = { closed: false, close: () => undefined };
    (globalThis as { window?: unknown }).window = {
      screen: { width: 1280, height: 800 },
      location: { href: 'https://rp.example.com.au/verify', assign: () => undefined },
      open: (u: string) => {
        openedUrl = u;
        return fakePopup;
      },
      setInterval: globalThis.setInterval.bind(globalThis),
      clearInterval: globalThis.clearInterval.bind(globalThis),
      addEventListener: (_type: string, fn: (ev: MessageEvent) => void) => listeners.push(fn),
      removeEventListener: (_type: string, fn: (ev: MessageEvent) => void) => {
        const idx = listeners.indexOf(fn);
        if (idx >= 0) listeners.splice(idx, 1);
      },
    };
    try {
      // 1. verifyWith23Pass rejects same-origin non-/verify path and credential-bearing URL
      await expect(
        verifyWith23Pass({
          siteKey: 'pk_live_demo',
          authOrigin: 'https://auth.23pass.com',
          fetchImpl: async () =>
            Response.json({
              action: 'verify',
              mode: 'enforce',
              site_key: 'pk_live_demo',
              hostname: 'rp.example.com.au',
              verify_url: 'https://auth.23pass.com/admin/console',
            }),
        }),
      ).rejects.toThrow(/\/verify/i);
      expect(openedUrl).toBeNull();

      await expect(
        verifyWith23Pass({
          siteKey: 'pk_live_demo',
          authOrigin: 'https://auth.23pass.com',
          fetchImpl: async () =>
            Response.json({
              action: 'verify',
              mode: 'enforce',
              site_key: 'pk_live_demo',
              hostname: 'rp.example.com.au',
              verify_url: 'https://user:pass@auth.23pass.com/verify?site_key=pk_live_demo',
            }),
        }),
      ).rejects.toThrow(/origin|\/verify/i);
      expect(openedUrl).toBeNull();

      // 2. verifyIdentityWith23Pass rejects wrong pathname or mismatched sessionId
      await expect(
        verifyIdentityWith23Pass({
          sessionId: 'ids_expected_1',
          clientSecret: 'ids_sec_1',
          url: 'https://auth.23pass.com/id/ids_different_2#client_secret=ids_sec_1',
        }),
      ).rejects.toThrow(/pathname/i);
      expect(openedUrl).toBeNull();

      await expect(
        verifyIdentityWith23Pass({
          sessionId: 'ids_expected_1',
          clientSecret: 'ids_sec_1',
          url: 'https://auth.23pass.com/verify?site_key=pk_live_demo',
        }),
      ).rejects.toThrow(/pathname/i);
      expect(openedUrl).toBeNull();

      await expect(
        verifyIdentityWith23Pass({
          sessionId: 'ids_expected_1',
          clientSecret: 'ids_sec_1',
          url: 'https://auth.23pass.com/id/ids_expected_1/extra#client_secret=ids_sec_1',
        }),
      ).rejects.toThrow(/pathname/i);
      expect(openedUrl).toBeNull();

      // Exact matching /id/<sessionId> URL succeeds
      const idPromise = verifyIdentityWith23Pass({
        sessionId: 'ids_expected_1',
        clientSecret: 'ids_sec_1',
        url: 'https://auth.23pass.com/id/ids_expected_1#client_secret=ids_sec_1',
      });
      await new Promise((r) => setTimeout(r, 10));
      expect(openedUrl).toBe('https://auth.23pass.com/id/ids_expected_1?mode=popup#client_secret=ids_sec_1');
      listeners[0]!({
        origin: 'https://auth.23pass.com',
        source: fakePopup,
        data: { type: '23pass:identity_session', session_id: 'ids_expected_1', status: 'verified' },
      } as unknown as MessageEvent);
      const idRes = await idPromise;
      expect(idRes.status).toBe('verified');
    } finally {
      (globalThis as { window?: unknown }).window = origWindow;
    }
  });

  it('supports socialProvider, prompt=select_account, organization, and loginHint in build23PassLoginUrl / create23PassLoginRequest', async () => {
    const req = await create23PassLoginRequest({
      clientId: 'p23oidc_browser_social',
      redirectUri: 'https://app.example.com/callback',
      prompt: 'select_account',
      socialProvider: 'google',
      organization: 'acme-corp',
      loginHint: 'alice@acme.com',
    });
    const parsed = new URL(req.authorizeUrl);
    expect(parsed.searchParams.get('prompt')).toBe('select_account');
    expect(parsed.searchParams.get('social_provider')).toBe('google');
    expect(parsed.searchParams.get('organization')).toBe('acme-corp');
    expect(parsed.searchParams.get('login_hint')).toBe('alice@acme.com');

    expect(() =>
      build23PassLoginUrl({
        clientId: 'p23oidc_browser_social',
        redirectUri: 'https://app.example.com/callback',
        codeChallenge: req.codeChallenge,
        state: req.state,
        socialProvider: 'twitter' as never,
      }),
    ).toThrow(/socialProvider/i);
  });
});
