import { randomUUID } from 'node:crypto';
import { mkdir, readFile, rename, unlink, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import { CodesignError, ERROR_CODES } from '@open-codesign/shared';
import { refreshOpencodeTokens } from './oauth';

export interface StoredOpencodeAuth {
  schemaVersion: 1;
  server: string;
  accessToken: string;
  refreshToken: string;
  expiresAt: number;
  accountId: string | null;
  email: string | null;
  orgId: string | null;
  orgName: string | null;
  updatedAt: number;
}

export interface RefreshedOpencodeTokens {
  accessToken: string;
  refreshToken: string;
  expiresAt: number;
  orgId?: string | null;
}

export interface OpencodeTokenStoreOptions {
  filePath: string;
  refreshFn?: (auth: StoredOpencodeAuth) => Promise<RefreshedOpencodeTokens>;
  now?: () => number;
}

const EXPIRY_BUFFER_MS = 5 * 60 * 1000;
const NOT_LOGGED_IN_MSG = 'OpenCode Go is not signed in. Sign in from Settings > Models.';
const EXPIRED_MSG = 'OpenCode Go session expired. Sign in again from Settings > Models.';

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0;
}

function isNullableString(value: unknown): value is string | null {
  return value === null || isNonEmptyString(value);
}

function isPositiveFiniteNumber(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value) && value > 0;
}

function isStoredOpencodeAuth(value: unknown): value is StoredOpencodeAuth {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const v = value as Record<string, unknown>;
  return (
    v['schemaVersion'] === 1 &&
    isNonEmptyString(v['server']) &&
    isNonEmptyString(v['accessToken']) &&
    isNonEmptyString(v['refreshToken']) &&
    isPositiveFiniteNumber(v['expiresAt']) &&
    isNullableString(v['accountId']) &&
    isNullableString(v['email']) &&
    isNullableString(v['orgId']) &&
    isNullableString(v['orgName']) &&
    isPositiveFiniteNumber(v['updatedAt'])
  );
}

function assertStoredOpencodeAuth(
  value: unknown,
  message: string,
): asserts value is StoredOpencodeAuth {
  if (isStoredOpencodeAuth(value)) return;
  throw new CodesignError(message, ERROR_CODES.PROVIDER_ERROR);
}

function assertRefreshedTokens(value: unknown): asserts value is RefreshedOpencodeTokens {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new CodesignError(
      'OpenCode token refresh returned an invalid token set',
      ERROR_CODES.PROVIDER_ERROR,
    );
  }
  const v = value as Record<string, unknown>;
  if (
    !isNonEmptyString(v['accessToken']) ||
    !isNonEmptyString(v['refreshToken']) ||
    !isPositiveFiniteNumber(v['expiresAt']) ||
    !(v['orgId'] === undefined || isNullableString(v['orgId']))
  ) {
    throw new CodesignError(
      'OpenCode token refresh returned an invalid token set',
      ERROR_CODES.PROVIDER_ERROR,
    );
  }
}

export class OpencodeTokenStore {
  private readonly filePath: string;
  private readonly refreshFn: (auth: StoredOpencodeAuth) => Promise<RefreshedOpencodeTokens>;
  private readonly now: () => number;
  private cache: StoredOpencodeAuth | null = null;
  private refreshPromise: Promise<StoredOpencodeAuth> | null = null;
  private writeQueue: Promise<void> = Promise.resolve();
  private sessionGeneration = 0;

  constructor(opts: OpencodeTokenStoreOptions) {
    this.filePath = opts.filePath;
    this.now = opts.now ?? Date.now;
    this.refreshFn =
      opts.refreshFn ??
      ((auth) =>
        refreshOpencodeTokens({
          server: auth.server,
          refreshToken: auth.refreshToken,
          now: this.now,
        }));
  }

  async read(): Promise<StoredOpencodeAuth | null> {
    const startGen = this.sessionGeneration;
    let body: string;
    try {
      body = await readFile(this.filePath, 'utf8');
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        if (this.sessionGeneration === startGen) this.cache = null;
        return this.sessionGeneration === startGen ? null : this.cache;
      }
      throw err;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(body);
    } catch (cause) {
      throw new CodesignError(
        `Invalid OpenCode Go token store at ${this.filePath}`,
        ERROR_CODES.PROVIDER_ERROR,
        { cause },
      );
    }
    assertStoredOpencodeAuth(parsed, `Invalid OpenCode Go token store at ${this.filePath}`);
    if (this.sessionGeneration !== startGen) return this.cache;
    this.cache = parsed;
    return parsed;
  }

  async write(auth: StoredOpencodeAuth): Promise<void> {
    assertStoredOpencodeAuth(auth, `Invalid OpenCode Go token store write at ${this.filePath}`);
    this.sessionGeneration += 1;
    const writeGen = this.sessionGeneration;
    this.refreshPromise = null;
    await this.enqueueWrite(auth, writeGen);
  }

  private async enqueueWrite(auth: StoredOpencodeAuth, expectedGen: number): Promise<void> {
    const nextWrite = this.writeQueue.then(async () => {
      if (this.sessionGeneration !== expectedGen) return;
      await this.writeAtomic(auth, expectedGen);
    });
    this.writeQueue = nextWrite.catch(() => {});
    await nextWrite;
  }

  private async writeAtomic(auth: StoredOpencodeAuth, expectedGen: number): Promise<void> {
    await mkdir(dirname(this.filePath), { recursive: true, mode: 0o700 });
    const body = JSON.stringify(auth, null, 2);
    const tmpPath = `${this.filePath}.tmp.${process.pid}.${randomUUID()}`;
    try {
      await writeFile(tmpPath, body, { encoding: 'utf8', mode: 0o600 });
      if (this.sessionGeneration !== expectedGen) {
        await unlink(tmpPath).catch(() => undefined);
        return;
      }
      await rename(tmpPath, this.filePath);
    } catch (err) {
      await unlink(tmpPath).catch(() => undefined);
      throw err;
    }
    if (this.sessionGeneration === expectedGen) this.cache = auth;
  }

  async clear(): Promise<void> {
    this.sessionGeneration += 1;
    const clearGen = this.sessionGeneration;
    this.cache = null;
    this.refreshPromise = null;
    await this.enqueueUnlink(clearGen);
  }

  private async clearForGeneration(expectedGen: number): Promise<void> {
    if (this.sessionGeneration !== expectedGen) return;
    this.sessionGeneration += 1;
    const clearGen = this.sessionGeneration;
    this.cache = null;
    this.refreshPromise = null;
    await this.enqueueUnlink(clearGen);
  }

  private async enqueueUnlink(expectedGen: number): Promise<void> {
    const nextClear = this.writeQueue.then(async () => {
      if (this.sessionGeneration !== expectedGen) return;
      try {
        await unlink(this.filePath);
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err;
      }
    });
    this.writeQueue = nextClear.catch(() => {});
    await nextClear;
  }

  async getValidAuth(): Promise<StoredOpencodeAuth> {
    if (this.cache === null) await this.read();
    if (this.cache === null) {
      throw new CodesignError(NOT_LOGGED_IN_MSG, ERROR_CODES.PROVIDER_AUTH_MISSING);
    }
    if (this.now() >= this.cache.expiresAt - EXPIRY_BUFFER_MS) {
      return this.runRefresh();
    }
    return this.cache;
  }

  async getValidAccessToken(): Promise<string> {
    return (await this.getValidAuth()).accessToken;
  }

  async forceRefresh(): Promise<string> {
    if (this.cache === null) await this.read();
    if (this.cache === null) {
      throw new CodesignError(NOT_LOGGED_IN_MSG, ERROR_CODES.PROVIDER_AUTH_MISSING);
    }
    return (await this.runRefresh()).accessToken;
  }

  private runRefresh(): Promise<StoredOpencodeAuth> {
    if (this.refreshPromise !== null) return this.refreshPromise;
    const p = this.doRefresh().finally(() => {
      if (this.refreshPromise === p) this.refreshPromise = null;
    });
    this.refreshPromise = p;
    return p;
  }

  private async doRefresh(): Promise<StoredOpencodeAuth> {
    if (this.cache === null) await this.read();
    if (this.cache === null) {
      throw new CodesignError(NOT_LOGGED_IN_MSG, ERROR_CODES.PROVIDER_AUTH_MISSING);
    }
    const startGen = this.sessionGeneration;
    const current = this.cache;
    let next: RefreshedOpencodeTokens;
    try {
      next = await this.refreshFn(current);
    } catch (err) {
      if (this.sessionGeneration !== startGen) {
        throw new CodesignError(NOT_LOGGED_IN_MSG, ERROR_CODES.PROVIDER_AUTH_MISSING, {
          cause: err,
        });
      }
      const msg = err instanceof Error ? err.message : String(err);
      const isBadCredential =
        /invalid_grant/i.test(msg) ||
        /invalid_request/i.test(msg) ||
        /\b400\b/.test(msg) ||
        /\b401\b/.test(msg);
      if (isBadCredential) {
        await this.clearForGeneration(startGen);
        throw new CodesignError(EXPIRED_MSG, ERROR_CODES.PROVIDER_AUTH_MISSING, { cause: err });
      }
      throw err;
    }
    if (this.sessionGeneration !== startGen) {
      throw new CodesignError(NOT_LOGGED_IN_MSG, ERROR_CODES.PROVIDER_AUTH_MISSING);
    }
    assertRefreshedTokens(next);
    const nextOrgId = next.orgId !== undefined && next.orgId !== null ? next.orgId : current.orgId;
    const orgChanged = nextOrgId !== current.orgId;
    const newAuth: StoredOpencodeAuth = {
      schemaVersion: 1,
      server: current.server,
      accessToken: next.accessToken,
      refreshToken: next.refreshToken,
      expiresAt: next.expiresAt,
      accountId: current.accountId,
      email: current.email,
      orgId: nextOrgId,
      orgName: orgChanged ? null : current.orgName,
      updatedAt: this.now(),
    };
    assertStoredOpencodeAuth(newAuth, `Invalid OpenCode Go token store write at ${this.filePath}`);
    await this.enqueueWrite(newAuth, startGen);
    if (this.sessionGeneration !== startGen) {
      throw new CodesignError(NOT_LOGGED_IN_MSG, ERROR_CODES.PROVIDER_AUTH_MISSING);
    }
    return newAuth;
  }
}
