export function isOpencodeBaseUrl(baseUrl: string | undefined): boolean {
  if (baseUrl === undefined || baseUrl.length === 0) return false;
  try {
    const host = new URL(baseUrl).hostname.toLowerCase();
    return host === 'opencode.ai' || host.endsWith('.opencode.ai');
  } catch {
    return false;
  }
}

/**
 * Headers OpenCode asks API clients to send alongside inference requests.
 * `x-opencode-session` must stay stable for one conversation so OpenCode can
 * route requests and reuse prompt caches. It is not a per-app identifier.
 */
export function opencodeAttributionHeaders(
  baseUrl: string | undefined,
  sessionId: string | undefined,
): Record<string, string> | undefined {
  if (!isOpencodeBaseUrl(baseUrl)) return undefined;
  const headers: Record<string, string> = {
    'x-opencode-client': 'open-codesign',
  };
  if (sessionId !== undefined && sessionId.length > 0) {
    headers['x-opencode-session'] = sessionId;
  }
  return headers;
}
