const DEFAULT_GITHUB_API_ORIGIN = 'https://api.github.com';
const DEFAULT_GITHUB_SERVER_ORIGIN = 'https://github.com';
const MAX_REDIRECTS = 5;
const DEFAULT_TIMEOUT_MS = 60_000;
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]', '::1']);

export function isLoopbackUrl(url: URL): boolean {
  return LOOPBACK_HOSTS.has(url.hostname.toLowerCase());
}

export function assertAllowedProtocol(url: URL, context: string): void {
  if (url.protocol === 'https:') {
    return;
  }
  if (url.protocol === 'http:' && isLoopbackUrl(url)) {
    return;
  }
  throw new Error(`Refusing non-HTTPS URL for ${context}: ${url.origin}`);
}

export function redactUrl(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    return `${parsed.origin}${parsed.pathname}`;
  } catch {
    return '<invalid-url>';
  }
}

export interface HttpResponse {
  status: number;
  statusText: string;
  headers: Headers;
  body: Buffer;
}

export function shouldAttachTokenToReleaseApi(
  apiBaseUrl: string,
  hasExplicitApiOverride: boolean,
  env: NodeJS.ProcessEnv = process.env,
): boolean {
  let parsedApi: URL;
  try {
    parsedApi = new URL(apiBaseUrl);
  } catch {
    return false;
  }
  if (hasExplicitApiOverride && isLoopbackUrl(parsedApi)) {
    return true;
  }
  const rawServer = (env.GITHUB_SERVER_URL || DEFAULT_GITHUB_SERVER_ORIGIN).trim();
  let serverOrigin: string;
  try {
    serverOrigin = new URL(rawServer).origin.toLowerCase();
  } catch {
    return false;
  }
  if (parsedApi.origin.toLowerCase() === DEFAULT_GITHUB_API_ORIGIN) {
    return serverOrigin === DEFAULT_GITHUB_SERVER_ORIGIN;
  }
  const runnerApiUrl = (env.GITHUB_API_URL || '').trim();
  if (runnerApiUrl !== '') {
    try {
      return new URL(runnerApiUrl).origin.toLowerCase() === parsedApi.origin.toLowerCase();
    } catch {
      return false;
    }
  }
  return false;
}

export async function requestGitHub(
  method: 'GET' | 'POST' | 'PATCH',
  initialUrl: string,
  token: string | undefined,
  options: {
    accept?: string;
    jsonBody?: unknown;
    allowStatuses?: number[];
    timeoutMs?: number;
  } = {},
): Promise<HttpResponse> {
  let currentUrl = initialUrl;
  const initialParsed = new URL(initialUrl);
  assertAllowedProtocol(initialParsed, `${method} request`);
  const initialOrigin = initialParsed.origin;
  let includeAuth = Boolean(token);
  const accept = options.accept ?? 'application/vnd.github+json';
  const payload = options.jsonBody !== undefined ? JSON.stringify(options.jsonBody) : undefined;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const curParsed = new URL(currentUrl);
    assertAllowedProtocol(curParsed, `${method} request`);
    const headers: Record<string, string> = {
      Accept: accept,
      'User-Agent': 'greatliontech-semrel-action',
      'X-GitHub-Api-Version': '2022-11-28',
    };
    if (includeAuth && token) {
      headers.Authorization = `Bearer ${token}`;
    }
    if (payload !== undefined) {
      headers['Content-Type'] = 'application/json';
    }

    const res = await fetch(currentUrl, {
      method,
      headers,
      body: payload,
      redirect: 'manual',
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (
      res.status === 301 ||
      res.status === 302 ||
      res.status === 303 ||
      res.status === 307 ||
      res.status === 308
    ) {
      await res.body?.cancel().catch(() => {});
      if (method !== 'GET') {
        throw new Error(
          `Refusing HTTP ${res.status} redirect on ${method} ${redactUrl(currentUrl)}`,
        );
      }
      const location = res.headers.get('location');
      if (!location) {
        throw new Error(
          `HTTP ${res.status} from ${redactUrl(currentUrl)} missing Location header`,
        );
      }
      const nextUrl = new URL(location, currentUrl);
      if (curParsed.protocol === 'https:' && nextUrl.protocol !== 'https:') {
        throw new Error(
          `Refusing insecure HTTP redirect downgrade from ${redactUrl(currentUrl)} to ${nextUrl.origin}`,
        );
      }
      assertAllowedProtocol(nextUrl, 'redirect target');
      if (nextUrl.origin !== initialOrigin) {
        includeAuth = false;
      }
      currentUrl = nextUrl.toString();
      continue;
    }

    const body = Buffer.from(await res.arrayBuffer());
    if (!res.ok && !(options.allowStatuses && options.allowStatuses.includes(res.status))) {
      const detail = body.length > 0 ? `: ${body.toString('utf8').slice(0, 400)}` : '';
      throw new Error(
        `HTTP ${res.status} ${res.statusText} on ${method} ${redactUrl(currentUrl)}${detail}`,
      );
    }

    return {
      status: res.status,
      statusText: res.statusText,
      headers: res.headers,
      body,
    };
  }

  throw new Error(`Exceeded ${MAX_REDIRECTS} HTTP redirects fetching ${redactUrl(initialUrl)}`);
}

// Split an RFC 8288 header on delimiter characters outside <...> and "...".
function splitHeaderRespectingQuotes(input: string, delimiter: string): string[] {
  const parts: string[] = [];
  let start = 0;
  let inQuotes = false;
  let inAngles = false;
  let escaped = false;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (inQuotes) {
      if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inQuotes = false;
      }
      continue;
    }
    if (inAngles) {
      if (ch === '>') {
        inAngles = false;
      }
      continue;
    }
    if (ch === '"') {
      inQuotes = true;
    } else if (ch === '<') {
      inAngles = true;
    } else if (ch === delimiter) {
      parts.push(input.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(input.slice(start));
  return parts;
}

export function parseNextLinkHeader(linkHeader: string | null, currentUrl: string): string | null {
  if (!linkHeader) {
    return null;
  }
  const curParsed = new URL(currentUrl);
  for (const rawEntry of splitHeaderRespectingQuotes(linkHeader, ',')) {
    const segments = splitHeaderRespectingQuotes(rawEntry, ';');
    if (segments.length < 2) {
      continue;
    }
    const targetMatch = /^<([^>]+)>$/.exec(segments[0].trim());
    if (!targetMatch) {
      continue;
    }
    let hasNextRel = false;
    for (let i = 1; i < segments.length; i++) {
      const param = segments[i].trim();
      const eq = param.indexOf('=');
      if (eq === -1) {
        continue;
      }
      const key = param.slice(0, eq).trim().toLowerCase();
      if (key !== 'rel') {
        continue;
      }
      let val = param.slice(eq + 1).trim();
      if (val.startsWith('"') && val.endsWith('"') && val.length >= 2) {
        val = val.slice(1, -1).replace(/\\(.)/g, '$1');
        const tokens = val.toLowerCase().split(/\s+/).filter(Boolean);
        if (tokens.includes('next')) {
          hasNextRel = true;
          break;
        }
      } else if (val.toLowerCase() === 'next') {
        hasNextRel = true;
        break;
      }
    }
    if (!hasNextRel) {
      continue;
    }
    const nextUrl = new URL(targetMatch[1].trim(), currentUrl);
    assertAllowedProtocol(nextUrl, 'pagination Link');
    if (curParsed.protocol === 'https:' && nextUrl.protocol !== 'https:') {
      throw new Error(`Refusing insecure pagination Link redirect to ${nextUrl.origin}`);
    }
    if (nextUrl.origin !== curParsed.origin) {
      throw new Error(
        `Refusing cross-origin pagination Link redirect from ${curParsed.origin} to ${nextUrl.origin}`,
      );
    }
    return nextUrl.toString();
  }
  return null;
}
