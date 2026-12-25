import { describe, expect, it, vi } from 'vitest';
import {
  fetchOpencodeIdentity,
  pollOpencodeDeviceToken,
  refreshOpencodeTokens,
  requestOpencodeDeviceAuthorization,
  selectOpencodeOrg,
} from './oauth';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

describe('requestOpencodeDeviceAuthorization', () => {
  it('posts the public device client and resolves the relative verification URL', async () => {
    const fetchImpl = vi.fn(async () =>
      jsonResponse({
        device_code: 'device-1',
        user_code: 'ABCD-EFGH',
        verification_uri: '/console/device',
        verification_uri_complete: '/console/device?user_code=ABCD-EFGH&client_id=opencode-cli',
        expires_in: 600,
        interval: 5,
      }),
    );
    const result = await requestOpencodeDeviceAuthorization({
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });
    expect(result.deviceCode).toBe('device-1');
    expect(result.userCode).toBe('ABCD-EFGH');
    expect(result.verificationUriComplete).toBe(
      'https://opencode.ai/console/device?user_code=ABCD-EFGH&client_id=opencode-cli',
    );
    expect(result.verificationUri).toBe('https://opencode.ai/console/device');
    const [url, init] = fetchImpl.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe('https://opencode.ai/console/auth/device/code');
    expect(JSON.parse(String(init.body))).toEqual({
      client_id: 'opencode-cli',
      supports_org_scope: true,
    });
  });
});

describe('pollOpencodeDeviceToken', () => {
  it('keeps polling while authorization is pending and returns the token set', async () => {
    const fetchImpl = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse({ error: 'authorization_pending' }, 400))
      .mockResolvedValueOnce(
        jsonResponse({
          access_token: 'access-1',
          refresh_token: 'refresh-1',
          expires_in: 3600,
          org_id: 'org-1',
        }),
      );
    const delays: number[] = [];
    const result = await pollOpencodeDeviceToken({
      deviceCode: 'device-1',
      intervalSeconds: 5,
      expiresInSeconds: 600,
      fetchImpl: fetchImpl as unknown as typeof fetch,
      now: () => 1_000,
      delay: async (ms) => {
        delays.push(ms);
      },
    });
    expect(delays).toEqual([5000, 5000]);
    expect(result).toEqual({
      accessToken: 'access-1',
      refreshToken: 'refresh-1',
      expiresAt: 3_601_000,
      orgId: 'org-1',
    });
  });

  it('backs off by five seconds on slow_down', async () => {
    const fetchImpl = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse({ error: 'slow_down' }, 400))
      .mockResolvedValueOnce(
        jsonResponse({ access_token: 'a', refresh_token: 'r', expires_in: 60 }),
      );
    const delays: number[] = [];
    await pollOpencodeDeviceToken({
      deviceCode: 'device-1',
      intervalSeconds: 5,
      expiresInSeconds: 600,
      fetchImpl: fetchImpl as unknown as typeof fetch,
      delay: async (ms) => {
        delays.push(ms);
      },
    });
    expect(delays).toEqual([5000, 10000]);
  });

  it('cancels with PROVIDER_ABORTED when the signal aborts', async () => {
    const controller = new AbortController();
    controller.abort();
    await expect(
      pollOpencodeDeviceToken({
        deviceCode: 'device-1',
        intervalSeconds: 5,
        expiresInSeconds: 600,
        signal: controller.signal,
        fetchImpl: vi.fn() as unknown as typeof fetch,
      }),
    ).rejects.toMatchObject({ code: 'PROVIDER_ABORTED' });
  });
});

describe('refreshOpencodeTokens', () => {
  it('surfaces invalid_grant so the token store can clear the session', async () => {
    const fetchImpl = vi.fn(async () => jsonResponse({ error: 'invalid_grant' }, 400));
    await expect(
      refreshOpencodeTokens({
        refreshToken: 'refresh-1',
        fetchImpl: fetchImpl as unknown as typeof fetch,
      }),
    ).rejects.toThrow(/invalid_grant/);
  });
});

describe('fetchOpencodeIdentity', () => {
  it('reads the member and workspaces with the bearer token', async () => {
    const fetchImpl = vi.fn(async (input: string | URL | Request) => {
      const url = String(input);
      if (url.endsWith('/api/user')) return jsonResponse({ id: 'user-1', email: 'a@example.test' });
      if (url.endsWith('/api/orgs')) {
        return jsonResponse([
          { id: 'org-b', name: 'Beta' },
          { id: 'org-a', name: 'Alpha' },
        ]);
      }
      return jsonResponse({}, 404);
    });
    const identity = await fetchOpencodeIdentity({
      accessToken: 'access-1',
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });
    expect(identity.account).toEqual({ id: 'user-1', email: 'a@example.test' });
    expect(selectOpencodeOrg(identity.orgs, null)?.id).toBe('org-a');
    expect(selectOpencodeOrg(identity.orgs, 'org-b')?.name).toBe('Beta');
    const init = (fetchImpl.mock.calls[0] as unknown as [string, RequestInit])[1];
    expect((init.headers as Record<string, string>)['Authorization']).toBe('Bearer access-1');
  });
});
