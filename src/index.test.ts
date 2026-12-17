import { describe, expect, it } from 'vitest';
import {
  build23PassLoginUrl,
  check23PassStatus,
  create23PassLoginRequest,
  generate23PassPkcePair,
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

  it('automatically prepends openid scope and validates required 23Pass Login inputs', () => {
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
  });
});
