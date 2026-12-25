import { join } from 'node:path';
import {
  fetchOpencodeIdentity,
  type OpencodeTokenSet,
  OpencodeTokenStore,
  pollOpencodeDeviceToken,
  requestOpencodeDeviceAuthorization,
  revokeOpencodeToken,
  type StoredOpencodeAuth,
  selectOpencodeOrg,
} from '@open-codesign/providers/opencode';
import {
  CodesignError,
  type Config,
  ERROR_CODES,
  hydrateConfig,
  OPENCODE_GO_BASE_URL,
  OPENCODE_GO_DEFAULT_MODEL,
  OPENCODE_GO_PROVIDER_ID,
  OPENCODE_GO_SERVER_URL,
  type ProviderEntry,
} from '@open-codesign/shared';
import { configDir, writeConfig } from './config';
import { ipcMain, shell } from './electron-runtime';
import { getLogger } from './logger';
import { buildPatchedConfig } from './onboarding/config-cache';
import { getCachedConfig, setCachedConfig } from './onboarding-ipc';

const logger = getLogger('opencode-oauth-ipc');
const USER_AGENT = 'open-codesign';

export interface OpencodeOAuthStatus {
  loggedIn: boolean;
  email: string | null;
  accountId: string | null;
  orgId: string | null;
  orgName: string | null;
  expiresAt: number | null;
}

const OPENCODE_GO_PROVIDER = {
  id: OPENCODE_GO_PROVIDER_ID,
  name: 'OpenCode Go',
  builtin: false,
  wire: 'openai-chat',
  baseUrl: OPENCODE_GO_BASE_URL,
  defaultModel: OPENCODE_GO_DEFAULT_MODEL,
  requiresApiKey: false,
  httpHeaders: {
    'User-Agent': USER_AGENT,
    'x-opencode-client': USER_AGENT,
  },
  capabilities: {
    supportsKeyless: true,
    supportsModelsEndpoint: true,
    supportsReasoning: false,
    requiresClaudeCodeIdentity: false,
    modelDiscoveryMode: 'models',
  },
} satisfies ProviderEntry;

let tokenStoreSingleton: OpencodeTokenStore | null = null;
let activeLoginAbortController: AbortController | null = null;
let activeLoginPromise: Promise<OpencodeOAuthStatus> | null = null;

export function getOpencodeTokenStore(): OpencodeTokenStore {
  if (tokenStoreSingleton === null) {
    tokenStoreSingleton = new OpencodeTokenStore({
      filePath: join(configDir(), 'opencode-go-auth.json'),
    });
  }
  return tokenStoreSingleton;
}

export function __resetOpencodeTokenStoreForTests(): void {
  tokenStoreSingleton = null;
  activeLoginAbortController = null;
  activeLoginPromise = null;
}

function toStatus(stored: StoredOpencodeAuth | null): OpencodeOAuthStatus {
  if (stored === null) {
    return {
      loggedIn: false,
      email: null,
      accountId: null,
      orgId: null,
      orgName: null,
      expiresAt: null,
    };
  }
  return {
    loggedIn: true,
    email: stored.email,
    accountId: stored.accountId,
    orgId: stored.orgId,
    orgName: stored.orgName,
    expiresAt: stored.expiresAt,
  };
}

function toStoredAuth(
  tokenSet: OpencodeTokenSet,
  identity: Awaited<ReturnType<typeof fetchOpencodeIdentity>>,
): StoredOpencodeAuth {
  const org = selectOpencodeOrg(identity.orgs, tokenSet.orgId);
  return {
    schemaVersion: 1,
    server: OPENCODE_GO_SERVER_URL,
    accessToken: tokenSet.accessToken,
    refreshToken: tokenSet.refreshToken,
    expiresAt: tokenSet.expiresAt,
    accountId: identity.account.id,
    email: identity.account.email,
    orgId: org?.id ?? null,
    orgName: org?.name ?? null,
    updatedAt: Date.now(),
  };
}

async function persistProviderAfterLogin(): Promise<void> {
  const cfg = getCachedConfig();
  const previous = cfg?.providers[OPENCODE_GO_PROVIDER_ID];
  const defaultModel =
    previous?.defaultModel !== undefined && previous.defaultModel.trim().length > 0
      ? previous.defaultModel
      : OPENCODE_GO_DEFAULT_MODEL;
  const entry: ProviderEntry = {
    ...OPENCODE_GO_PROVIDER,
    ...(previous?.name !== undefined && previous.name.trim().length > 0
      ? { name: previous.name }
      : {}),
    defaultModel,
  };
  const currentActive = cfg?.activeProvider ?? '';
  const hasValidActive = currentActive.length > 0 && cfg?.providers[currentActive] !== undefined;
  const shouldActivate = !hasValidActive || currentActive === OPENCODE_GO_PROVIDER_ID;
  const next: Config = buildPatchedConfig(cfg, {
    activeProvider: shouldActivate ? OPENCODE_GO_PROVIDER_ID : currentActive,
    activeModel: shouldActivate
      ? currentActive === OPENCODE_GO_PROVIDER_ID &&
        cfg?.activeModel !== undefined &&
        cfg.activeModel.length > 0
        ? cfg.activeModel
        : defaultModel
      : (cfg?.activeModel ?? ''),
    providers: {
      ...(cfg?.providers ?? {}),
      [OPENCODE_GO_PROVIDER_ID]: entry,
    },
  });
  await writeConfig(next);
  setCachedConfig(next);
}

async function runLoginFlow(abortController: AbortController): Promise<OpencodeOAuthStatus> {
  try {
    const device = await requestOpencodeDeviceAuthorization({
      server: OPENCODE_GO_SERVER_URL,
      userAgent: USER_AGENT,
      signal: abortController.signal,
    });
    await shell.openExternal(device.verificationUriComplete);
    logger.info('opencode.oauth.login.started', {
      verificationHost: new URL(device.verificationUriComplete).host,
    });
    const tokenSet = await pollOpencodeDeviceToken({
      server: OPENCODE_GO_SERVER_URL,
      deviceCode: device.deviceCode,
      intervalSeconds: device.interval,
      expiresInSeconds: device.expiresIn,
      userAgent: USER_AGENT,
      signal: abortController.signal,
    });
    const identity = await fetchOpencodeIdentity({
      server: OPENCODE_GO_SERVER_URL,
      accessToken: tokenSet.accessToken,
      userAgent: USER_AGENT,
      signal: abortController.signal,
    });
    const stored = toStoredAuth(tokenSet, identity);
    await getOpencodeTokenStore().write(stored);
    await persistProviderAfterLogin();
    logger.info('opencode.oauth.login.ok', {
      accountId: stored.accountId,
      hasOrg: stored.orgId !== null,
    });
    return toStatus(stored);
  } catch (err) {
    if (abortController.signal.aborted) {
      logger.info('opencode.oauth.login.cancelled');
      throw new CodesignError('OpenCode Go login cancelled', ERROR_CODES.PROVIDER_ABORTED, {
        cause: err,
      });
    }
    logger.error('opencode.oauth.login.fail', {
      message: err instanceof Error ? err.message : String(err),
    });
    if (err instanceof CodesignError) throw err;
    throw new CodesignError(
      `OpenCode Go login failed: ${err instanceof Error ? err.message : String(err)}`,
      ERROR_CODES.PROVIDER_ERROR,
      { cause: err },
    );
  }
}

async function runLogin(): Promise<OpencodeOAuthStatus> {
  if (activeLoginPromise !== null) return activeLoginPromise;
  const abortController = new AbortController();
  activeLoginAbortController = abortController;
  const promise = runLoginFlow(abortController).finally(() => {
    if (activeLoginAbortController === abortController) activeLoginAbortController = null;
    if (activeLoginPromise === trackedPromise) activeLoginPromise = null;
  });
  const trackedPromise = promise;
  activeLoginPromise = trackedPromise;
  return trackedPromise;
}

async function runCancelLogin(): Promise<boolean> {
  if (activeLoginAbortController === null || activeLoginAbortController.signal.aborted) {
    return false;
  }
  activeLoginAbortController.abort();
  return true;
}

async function runLogout(): Promise<OpencodeOAuthStatus> {
  const store = getOpencodeTokenStore();
  const stored = await store.read();
  if (stored !== null) {
    try {
      await revokeOpencodeToken({
        server: stored.server,
        refreshToken: stored.refreshToken,
        userAgent: USER_AGENT,
      });
    } catch (err) {
      logger.warn('opencode.oauth.logout.revoke_failed', {
        message: err instanceof Error ? err.message : String(err),
      });
    }
  }
  await store.clear();
  const cfg = getCachedConfig();
  if (
    cfg !== null &&
    (cfg.providers[OPENCODE_GO_PROVIDER_ID] !== undefined ||
      cfg.activeProvider === OPENCODE_GO_PROVIDER_ID)
  ) {
    const nextProviders = { ...cfg.providers };
    delete nextProviders[OPENCODE_GO_PROVIDER_ID];
    const activeWasOpencode = cfg.activeProvider === OPENCODE_GO_PROVIDER_ID;
    const next: Config = hydrateConfig({
      version: 3,
      activeProvider: activeWasOpencode ? '' : cfg.activeProvider,
      activeModel: activeWasOpencode ? '' : cfg.activeModel,
      secrets: cfg.secrets,
      providers: nextProviders,
      ...(cfg.imageGeneration !== undefined ? { imageGeneration: cfg.imageGeneration } : {}),
      ...(cfg.webSearch !== undefined ? { webSearch: cfg.webSearch } : {}),
    });
    await writeConfig(next);
    setCachedConfig(next);
  }
  logger.info('opencode.oauth.logout.ok');
  return toStatus(null);
}

export async function getOpencodeGoRequestHeaders(): Promise<Record<string, string>> {
  const stored = await getOpencodeTokenStore().read();
  return stored?.orgId !== null && stored?.orgId !== undefined
    ? { 'x-opencode-org-id': stored.orgId }
    : {};
}

export async function withOpencodeGoRequestHeaders(
  providerId: string,
  headers: Record<string, string> | undefined,
): Promise<Record<string, string> | undefined> {
  if (providerId !== OPENCODE_GO_PROVIDER_ID) return headers;
  const authHeaders = await getOpencodeGoRequestHeaders();
  const merged = { ...(headers ?? {}), ...authHeaders };
  return Object.keys(merged).length > 0 ? merged : undefined;
}

export function registerOpencodeOAuthIpc(): void {
  ipcMain.handle('opencode-oauth:v1:status', async (): Promise<OpencodeOAuthStatus> => {
    const stored = await getOpencodeTokenStore().read();
    return toStatus(stored);
  });
  ipcMain.handle('opencode-oauth:v1:login', async (): Promise<OpencodeOAuthStatus> => runLogin());
  ipcMain.handle('opencode-oauth:v1:cancel-login', async (): Promise<boolean> => runCancelLogin());
  ipcMain.handle('opencode-oauth:v1:logout', async (): Promise<OpencodeOAuthStatus> => runLogout());
}
