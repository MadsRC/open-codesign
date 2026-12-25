import { CodesignError, ERROR_CODES, OPENCODE_GO_SERVER_URL } from '@open-codesign/shared';

export const OPENCODE_DEVICE_CLIENT_ID = 'opencode-cli';
export const OPENCODE_DEVICE_GRANT = 'urn:ietf:params:oauth:grant-type:device_code';
export const OPENCODE_USER_AGENT = 'open-codesign';

export type FetchLike = typeof fetch;

export interface OpencodeDeviceAuthorization {
  deviceCode: string;
  userCode: string;
  verificationUri: string;
  verificationUriComplete: string;
  expiresIn: number;
  interval: number;
}

export interface OpencodeTokenSet {
  accessToken: string;
  refreshToken: string;
  expiresAt: number;
  orgId: string | null;
}

export interface OpencodeAccount {
  id: string;
  email: string;
}

export interface OpencodeOrg {
  id: string;
  name: string;
}

export interface OpencodeIdentity {
  account: OpencodeAccount;
  orgs: OpencodeOrg[];
}

function providerError(message: string, cause?: unknown): CodesignError {
  return new CodesignError(
    message,
    ERROR_CODES.PROVIDER_ERROR,
    cause === undefined ? undefined : { cause },
  );
}

function cancelledError(): CodesignError {
  return new CodesignError('OpenCode Go login cancelled', ERROR_CODES.PROVIDER_ABORTED);
}

function normalizeServer(server: string): string {
  let url: URL;
  try {
    url = new URL(server);
  } catch (cause) {
    throw providerError(`Invalid OpenCode server URL: ${server}`, cause);
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw providerError(`Invalid OpenCode server URL: ${server}`);
  }
  url.pathname = url.pathname.replace(/\/+$/, '');
  url.search = '';
  url.hash = '';
  return url.toString().replace(/\/+$/, '');
}

function readNonEmptyString(value: unknown): string | null {
  return typeof value === 'string' && value.trim().length > 0 ? value.trim() : null;
}

function readPositiveNumber(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) && value > 0 ? value : null;
}

async function readJsonObject(response: Response): Promise<Record<string, unknown> | null> {
  try {
    const body: unknown = await response.json();
    if (typeof body !== 'object' || body === null || Array.isArray(body)) return null;
    return body as Record<string, unknown>;
  } catch {
    return null;
  }
}

function deviceRequestHeaders(userAgent: string): Record<string, string> {
  return {
    Accept: 'application/json',
    'Content-Type': 'application/json',
    'User-Agent': userAgent,
  };
}

function abortableDelay(ms: number, signal: AbortSignal | undefined): Promise<void> {
  if (signal?.aborted) return Promise.reject(cancelledError());
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(cancelledError());
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

function resolveVerificationUrl(raw: string, server: string): string {
  let url: URL;
  try {
    url = new URL(raw, `${server}/`);
  } catch (cause) {
    throw providerError(`OpenCode returned an invalid verification URL: ${raw}`, cause);
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw providerError(`OpenCode returned an unsupported verification URL: ${raw}`);
  }
  return url.href;
}

export async function requestOpencodeDeviceAuthorization(
  opts: { server?: string; fetchImpl?: FetchLike; signal?: AbortSignal; userAgent?: string } = {},
): Promise<OpencodeDeviceAuthorization> {
  const server = normalizeServer(opts.server ?? OPENCODE_GO_SERVER_URL);
  const fetchImpl = opts.fetchImpl ?? fetch;
  let response: Response;
  try {
    response = await fetchImpl(`${server}/auth/device/code`, {
      method: 'POST',
      headers: deviceRequestHeaders(opts.userAgent ?? OPENCODE_USER_AGENT),
      body: JSON.stringify({
        client_id: OPENCODE_DEVICE_CLIENT_ID,
        supports_org_scope: true,
      }),
      ...(opts.signal !== undefined ? { signal: opts.signal } : {}),
    });
  } catch (cause) {
    if (opts.signal?.aborted) throw cancelledError();
    throw providerError('Could not reach OpenCode to start sign-in.', cause);
  }
  const body = await readJsonObject(response);
  if (!response.ok) {
    const code = readNonEmptyString(body?.['error']);
    throw providerError(
      `OpenCode Go sign-in failed (HTTP ${response.status})${code ? `: ${code}` : ''}`,
    );
  }
  const deviceCode = readNonEmptyString(body?.['device_code']);
  const userCode = readNonEmptyString(body?.['user_code']);
  const verificationRaw =
    readNonEmptyString(body?.['verification_uri_complete']) ??
    readNonEmptyString(body?.['verification_uri']);
  const expiresIn = readPositiveNumber(body?.['expires_in']);
  const interval = readPositiveNumber(body?.['interval']) ?? 5;
  if (deviceCode === null || userCode === null || verificationRaw === null || expiresIn === null) {
    throw providerError('OpenCode returned an invalid device authorization response.');
  }
  const verificationUri = resolveVerificationUrl(verificationRaw, server);
  const verificationBase = readNonEmptyString(body?.['verification_uri']);
  return {
    deviceCode,
    userCode,
    verificationUri:
      verificationBase === null
        ? verificationUri
        : resolveVerificationUrl(verificationBase, server),
    verificationUriComplete: verificationUri,
    expiresIn,
    interval,
  };
}

export async function pollOpencodeDeviceToken(opts: {
  server?: string;
  deviceCode: string;
  intervalSeconds: number;
  expiresInSeconds: number;
  signal?: AbortSignal;
  fetchImpl?: FetchLike;
  userAgent?: string;
  now?: () => number;
  delay?: (ms: number, signal: AbortSignal | undefined) => Promise<void>;
}): Promise<OpencodeTokenSet> {
  const server = normalizeServer(opts.server ?? OPENCODE_GO_SERVER_URL);
  const fetchImpl = opts.fetchImpl ?? fetch;
  const now = opts.now ?? Date.now;
  const delay = opts.delay ?? abortableDelay;
  const userAgent = opts.userAgent ?? OPENCODE_USER_AGENT;
  let waitMs = Math.max(1, Math.ceil(opts.intervalSeconds)) * 1000;
  const deadline = now() + opts.expiresInSeconds * 1000;

  for (;;) {
    if (opts.signal?.aborted) throw cancelledError();
    await delay(waitMs, opts.signal);
    if (opts.signal?.aborted) throw cancelledError();
    if (now() >= deadline) {
      throw providerError('OpenCode Go sign-in expired. Try again.');
    }

    let response: Response;
    try {
      response = await fetchImpl(`${server}/auth/device/token`, {
        method: 'POST',
        headers: deviceRequestHeaders(userAgent),
        body: JSON.stringify({
          grant_type: OPENCODE_DEVICE_GRANT,
          device_code: opts.deviceCode,
          client_id: OPENCODE_DEVICE_CLIENT_ID,
        }),
        ...(opts.signal !== undefined ? { signal: opts.signal } : {}),
      });
    } catch (cause) {
      if (opts.signal?.aborted) throw cancelledError();
      throw providerError('Could not reach OpenCode while waiting for sign-in.', cause);
    }

    const body = await readJsonObject(response);
    const accessToken = readNonEmptyString(body?.['access_token']);
    if (response.ok && accessToken !== null) {
      const refreshToken = readNonEmptyString(body?.['refresh_token']);
      const expiresIn = readPositiveNumber(body?.['expires_in']);
      if (refreshToken === null || expiresIn === null) {
        throw providerError('OpenCode returned an invalid token response.');
      }
      return {
        accessToken,
        refreshToken,
        expiresAt: now() + expiresIn * 1000,
        orgId: readNonEmptyString(body?.['org_id']),
      };
    }

    const errorCode = readNonEmptyString(body?.['error']);
    if (errorCode === 'authorization_pending') continue;
    if (errorCode === 'slow_down' || response.status === 429) {
      waitMs += 5000;
      continue;
    }
    if (errorCode === 'expired_token') {
      throw providerError('OpenCode Go sign-in expired. Try again.');
    }
    if (errorCode === 'access_denied') {
      throw providerError('OpenCode Go sign-in was denied.');
    }
    throw providerError(
      `OpenCode Go sign-in failed (HTTP ${response.status})${errorCode ? `: ${errorCode}` : ''}`,
    );
  }
}

export async function refreshOpencodeTokens(opts: {
  server?: string;
  refreshToken: string;
  fetchImpl?: FetchLike;
  signal?: AbortSignal;
  userAgent?: string;
  now?: () => number;
}): Promise<OpencodeTokenSet> {
  const server = normalizeServer(opts.server ?? OPENCODE_GO_SERVER_URL);
  const fetchImpl = opts.fetchImpl ?? fetch;
  const now = opts.now ?? Date.now;
  const body = await fetchImpl(`${server}/auth/device/token`, {
    method: 'POST',
    headers: deviceRequestHeaders(opts.userAgent ?? OPENCODE_USER_AGENT),
    body: JSON.stringify({
      grant_type: 'refresh_token',
      refresh_token: opts.refreshToken,
      client_id: OPENCODE_DEVICE_CLIENT_ID,
    }),
    ...(opts.signal !== undefined ? { signal: opts.signal } : {}),
  }).catch((cause: unknown) => {
    throw providerError('Could not reach OpenCode to refresh the session.', cause);
  });
  const parsed = await readJsonObject(body);
  const accessToken = readNonEmptyString(parsed?.['access_token']);
  const refreshToken = readNonEmptyString(parsed?.['refresh_token']);
  const expiresIn = readPositiveNumber(parsed?.['expires_in']);
  if (!body.ok || accessToken === null || refreshToken === null || expiresIn === null) {
    const errorCode = readNonEmptyString(parsed?.['error']);
    throw providerError(
      `OpenCode Go token refresh failed (HTTP ${body.status})${errorCode ? `: ${errorCode}` : ''}`,
    );
  }
  return {
    accessToken,
    refreshToken,
    expiresAt: now() + expiresIn * 1000,
    orgId: readNonEmptyString(parsed?.['org_id']),
  };
}

async function getJson(
  fetchImpl: FetchLike,
  url: string,
  accessToken: string,
  userAgent: string,
  signal: AbortSignal | undefined,
): Promise<unknown> {
  let response: Response;
  try {
    response = await fetchImpl(url, {
      method: 'GET',
      headers: {
        Accept: 'application/json',
        Authorization: `Bearer ${accessToken}`,
        'User-Agent': userAgent,
      },
      ...(signal !== undefined ? { signal } : {}),
    });
  } catch (cause) {
    throw providerError(`Could not reach OpenCode at ${url}.`, cause);
  }
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    body = null;
  }
  if (!response.ok) {
    throw providerError(`OpenCode account request failed (HTTP ${response.status}).`);
  }
  return body;
}

export async function fetchOpencodeIdentity(opts: {
  server?: string;
  accessToken: string;
  fetchImpl?: FetchLike;
  signal?: AbortSignal;
  userAgent?: string;
}): Promise<OpencodeIdentity> {
  const server = normalizeServer(opts.server ?? OPENCODE_GO_SERVER_URL);
  const fetchImpl = opts.fetchImpl ?? fetch;
  const userAgent = opts.userAgent ?? OPENCODE_USER_AGENT;
  const [userRaw, orgsRaw] = await Promise.all([
    getJson(fetchImpl, `${server}/api/user`, opts.accessToken, userAgent, opts.signal),
    getJson(fetchImpl, `${server}/api/orgs`, opts.accessToken, userAgent, opts.signal),
  ]);
  if (typeof userRaw !== 'object' || userRaw === null || Array.isArray(userRaw)) {
    throw providerError('OpenCode returned an invalid account response.');
  }
  const user = userRaw as Record<string, unknown>;
  const id = readNonEmptyString(user['id']);
  const email = readNonEmptyString(user['email']);
  if (id === null || email === null) {
    throw providerError('OpenCode returned an invalid account response.');
  }
  if (!Array.isArray(orgsRaw)) {
    throw providerError('OpenCode returned an invalid workspace response.');
  }
  const orgs: OpencodeOrg[] = [];
  for (const raw of orgsRaw) {
    if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
      throw providerError('OpenCode returned an invalid workspace response.');
    }
    const entry = raw as Record<string, unknown>;
    const orgId = readNonEmptyString(entry['id']);
    const name = readNonEmptyString(entry['name']);
    if (orgId === null || name === null) {
      throw providerError('OpenCode returned an invalid workspace response.');
    }
    orgs.push({ id: orgId, name });
  }
  return { account: { id, email }, orgs };
}

export function selectOpencodeOrg(
  orgs: readonly OpencodeOrg[],
  orgId: string | null,
): OpencodeOrg | null {
  if (orgId !== null) {
    const selected = orgs.find((org) => org.id === orgId);
    if (selected === undefined) {
      throw providerError(`OpenCode workspace not found: ${orgId}`);
    }
    return selected;
  }
  if (orgs.length === 0) return null;
  return (
    [...orgs].sort((a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id))[0] ?? null
  );
}

export async function revokeOpencodeToken(opts: {
  server?: string;
  refreshToken: string;
  fetchImpl?: FetchLike;
  userAgent?: string;
}): Promise<void> {
  const server = normalizeServer(opts.server ?? OPENCODE_GO_SERVER_URL);
  const fetchImpl = opts.fetchImpl ?? fetch;
  const body = new URLSearchParams({
    token: opts.refreshToken,
    token_type_hint: 'refresh_token',
    client_id: OPENCODE_DEVICE_CLIENT_ID,
  });
  const response = await fetchImpl(`${server}/auth/oauth/revoke`, {
    method: 'POST',
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/x-www-form-urlencoded',
      'User-Agent': opts.userAgent ?? OPENCODE_USER_AGENT,
    },
    body: body.toString(),
    signal: AbortSignal.timeout(5000),
  });
  await response.body?.cancel().catch(() => undefined);
  if (!response.ok) {
    throw providerError(`OpenCode token revocation failed (HTTP ${response.status}).`);
  }
}
