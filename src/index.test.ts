import { describe, expect, it } from 'vitest';
import { check23PassStatus, verifyWith23Pass } from './index.js';

describe('@23pass/js Action Widget Browser SDK', () => {
  it('resolves immediately with a silent token when AU domestic fast-path succeeds', async () => {
    const fakeFetch: typeof fetch = async (input) => {
      const url = String(input);
      expect(url).toBe('https://auth.23pass.com.au/api/v1/sdk/check?site_key=pk_live_demo');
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
          verify_url: 'https://auth.23pass.com.au/verify?site_key=pk_live_vault&mode=popup',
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
});
