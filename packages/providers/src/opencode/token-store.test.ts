import { mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { opencodeAttributionHeaders } from './headers';
import { OpencodeTokenStore, type StoredOpencodeAuth } from './token-store';

let tempDir: string | null = null;

afterEach(async () => {
  if (tempDir !== null) {
    await rm(tempDir, { recursive: true, force: true });
    tempDir = null;
  }
});

async function storePath(): Promise<string> {
  tempDir = await mkdtemp(join(tmpdir(), 'opencode-token-store-'));
  return join(tempDir, 'opencode-go-auth.json');
}

function stored(overrides: Partial<StoredOpencodeAuth> = {}): StoredOpencodeAuth {
  return {
    schemaVersion: 1,
    server: 'https://opencode.ai/console',
    accessToken: 'access-1',
    refreshToken: 'refresh-1',
    expiresAt: 10_000_000,
    accountId: 'user-1',
    email: 'a@example.test',
    orgId: 'org-1',
    orgName: 'Alpha',
    updatedAt: 1_000,
    ...overrides,
  };
}

describe('OpencodeTokenStore', () => {
  it('writes private files and returns the stored access token', async () => {
    const filePath = await storePath();
    const store = new OpencodeTokenStore({ filePath, now: () => 1_000 });
    await store.write(stored());
    expect(await store.getValidAccessToken()).toBe('access-1');
    if (process.platform !== 'win32') {
      expect((await stat(filePath)).mode & 0o777).toBe(0o600);
    }
  });

  it('refreshes expiring tokens and persists rotated credentials', async () => {
    const filePath = await storePath();
    const refreshFn = vi.fn(async () => ({
      accessToken: 'access-2',
      refreshToken: 'refresh-2',
      expiresAt: 20_000_000,
      orgId: 'org-1',
    }));
    const store = new OpencodeTokenStore({
      filePath,
      now: () => 10_000_000,
      refreshFn,
    });
    await store.write(stored());
    const auth = await store.getValidAuth();
    expect(auth.accessToken).toBe('access-2');
    expect(auth.refreshToken).toBe('refresh-2');
    expect(refreshFn).toHaveBeenCalledOnce();
    expect(JSON.parse(await readFile(filePath, 'utf8'))).toMatchObject({
      accessToken: 'access-2',
      refreshToken: 'refresh-2',
    });
  });

  it('clears the session when refresh reports invalid_grant', async () => {
    const filePath = await storePath();
    const store = new OpencodeTokenStore({
      filePath,
      now: () => 10_000_000,
      refreshFn: async () => {
        throw new Error('OpenCode Go token refresh failed (HTTP 400): invalid_grant');
      },
    });
    await store.write(stored());
    await expect(store.getValidAccessToken()).rejects.toMatchObject({
      code: 'PROVIDER_AUTH_MISSING',
    });
    await expect(store.read()).resolves.toBeNull();
  });

  it('reports a friendly not-signed-in error when no token file exists', async () => {
    const filePath = await storePath();
    const store = new OpencodeTokenStore({ filePath });
    await expect(store.getValidAccessToken()).rejects.toThrow(/not signed in/i);
  });

  it('rejects corrupt token files instead of silently signing out', async () => {
    const filePath = await storePath();
    await writeFile(filePath, '{"schemaVersion":1}', 'utf8');
    const store = new OpencodeTokenStore({ filePath });
    await expect(store.read()).rejects.toThrow(/Invalid OpenCode Go token store/);
  });
});

describe('opencodeAttributionHeaders', () => {
  it('only attaches session headers for OpenCode hosts', () => {
    expect(opencodeAttributionHeaders('https://opencode.ai/inference/go/openai/v1', 'abc')).toEqual(
      {
        'x-opencode-client': 'open-codesign',
        'x-opencode-session': 'abc',
      },
    );
    expect(opencodeAttributionHeaders('https://example.test/v1', 'abc')).toBeUndefined();
    expect(opencodeAttributionHeaders('not a url', 'abc')).toBeUndefined();
  });
});
