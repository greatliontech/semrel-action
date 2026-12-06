import { requestGitHub } from './http.js';
import { assertSafeTagName } from './semver.js';

export type MakeLatestMode = 'true' | 'false' | 'legacy';

export interface CreatedRelease {
  id: number;
  htmlUrl: string;
  uploadUrl: string;
  tagName: string;
}

const REPO_SEGMENT_RE = /^[A-Za-z0-9._-]+$/;

export function assertValidRepository(repo: string): string {
  const trimmed = repo.trim();
  const parts = trimmed.split('/');
  if (parts.length !== 2) {
    throw new Error(`Invalid repository "${repo}" (expected "owner/repo")`);
  }
  const [owner, name] = parts;
  if (
    !REPO_SEGMENT_RE.test(owner) ||
    !REPO_SEGMENT_RE.test(name) ||
    owner === '.' ||
    owner === '..' ||
    name === '.' ||
    name === '..' ||
    owner.includes('..') ||
    name.includes('..')
  ) {
    throw new Error(`Invalid repository "${repo}" (expected "owner/repo")`);
  }
  return trimmed;
}

export async function createGitHubRelease(options: {
  apiBaseUrl: string;
  repository: string;
  token: string;
  tagName: string;
  targetCommitish: string;
  body: string;
  draft: boolean;
  prerelease: boolean;
  makeLatest: MakeLatestMode;
}): Promise<CreatedRelease> {
  const repo = assertValidRepository(options.repository);
  const tagName = assertSafeTagName(options.tagName);
  const apiBase = options.apiBaseUrl.replace(/\/+$/, '');
  const url = `${apiBase}/repos/${repo}/releases`;

  const res = await requestGitHub('POST', url, options.token, {
    jsonBody: {
      tag_name: tagName,
      target_commitish: options.targetCommitish,
      name: tagName,
      body: options.body,
      draft: options.draft,
      prerelease: options.prerelease,
      make_latest: options.makeLatest,
    },
  });

  let parsed: {
    id?: unknown;
    html_url?: unknown;
    upload_url?: unknown;
    tag_name?: unknown;
  };
  try {
    parsed = JSON.parse(res.body.toString('utf8'));
  } catch (err) {
    throw new Error(`Invalid JSON in GitHub Release creation response: ${(err as Error).message}`);
  }
  if (typeof parsed.id !== 'number') {
    throw new Error('Malformed GitHub Release creation response: missing numeric id');
  }

  return {
    id: parsed.id,
    htmlUrl: typeof parsed.html_url === 'string' ? parsed.html_url : '',
    uploadUrl: typeof parsed.upload_url === 'string' ? parsed.upload_url : '',
    tagName: typeof parsed.tag_name === 'string' ? parsed.tag_name : tagName,
  };
}

function isMissingRefResponse(status: number, bodyText: string): boolean {
  if (status === 404) {
    return true;
  }
  if (status === 422) {
    return /reference does not exist|not found/i.test(bodyText);
  }
  return false;
}

export async function upsertFloatingTagRef(options: {
  apiBaseUrl: string;
  repository: string;
  token: string;
  tagName: string;
  sha: string;
}): Promise<void> {
  const repo = assertValidRepository(options.repository);
  const tagName = assertSafeTagName(options.tagName);
  const apiBase = options.apiBaseUrl.replace(/\/+$/, '');
  const encodedRef = tagName.split('/').map(encodeURIComponent).join('/');
  const patchUrl = `${apiBase}/repos/${repo}/git/refs/tags/${encodedRef}`;

  const patchRes = await requestGitHub('PATCH', patchUrl, options.token, {
    jsonBody: { sha: options.sha, force: true },
    allowStatuses: [404, 422],
  });
  if (patchRes.status >= 200 && patchRes.status < 300) {
    return;
  }

  const patchDetail = patchRes.body.toString('utf8').slice(0, 400);
  if (!isMissingRefResponse(patchRes.status, patchDetail)) {
    throw new Error(
      `Failed to update floating tag ref "refs/tags/${tagName}" (HTTP ${patchRes.status}): ${patchDetail}`,
    );
  }

  const createUrl = `${apiBase}/repos/${repo}/git/refs`;
  try {
    await requestGitHub('POST', createUrl, options.token, {
      jsonBody: { ref: `refs/tags/${tagName}`, sha: options.sha },
    });
  } catch (err) {
    throw new Error(
      `Failed to create floating tag ref "refs/tags/${tagName}" after PATCH HTTP ${patchRes.status} (${patchDetail}): ${(err as Error).message}`,
    );
  }
}
