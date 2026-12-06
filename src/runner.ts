import * as fs from 'node:fs';
import * as path from 'node:path';

import {
  getBooleanInput,
  getInput,
  info,
  isPathWithinOrEqual,
  sanitizeLogValue,
  setOutput,
  setSecret,
} from './core.js';
import { execCommand } from './exec.js';
import {
  createGitsignAnnotatedTag,
  findAnnotatedTag,
  pushTagWithToken,
  resolveCommitSha,
} from './git.js';
import {
  assertValidRepository,
  createGitHubRelease,
  type MakeLatestMode,
  upsertFloatingTagRef,
} from './github.js';
import { resolveAndInstallGitsign, resolveAndInstallSemrel } from './install.js';
import {
  assertSafeTagName,
  compareSemverCore,
  deriveFloatingMajorTag,
  parseLooseSemver,
  parsePrefixedSemver,
  parseReleaseSemver,
} from './semver.js';

export type SignTagMode = 'none' | 'gitsign';
export type MarkPrereleaseMode = 'auto' | 'true' | 'false';
export type MakeLatestInput = 'auto' | MakeLatestMode;

// semrel <= 0.7.0 does not peel annotated Git tags (comparing commit OIDs against tag object OIDs),
// causing infinite version bumps and broken --current-branch-only resolution on signed/annotated tags.
const MIN_ANNOTATED_TAG_SEMREL = parseReleaseSemver('0.7.1')!;

export interface ActionConfig {
  version: string;
  semrelPath: string;
  setupOnly: boolean;
  workingDirectory: string;
  prerelease: string;
  build: string;
  currentBranchOnly: boolean;
  release: boolean;
  target: string;
  draft: boolean;
  markPrerelease: MarkPrereleaseMode;
  makeLatest: MakeLatestInput;
  floatingMajor: boolean;
  signTag: SignTagMode;
  gitsignVersion: string;
  gitsignPath: string;
  dryRun: boolean;
  token: string;
  releaseToken: string;
  repository: string;
}

export interface ActionResult {
  semrelVersion: string;
  semrelPath: string;
  currentVersion: string;
  nextVersion: string;
  released: boolean;
  releaseId: string;
  releaseUrl: string;
  uploadUrl: string;
  floatingTag: string;
  tagSigned: boolean;
  notes: string;
}

export function isSemrelAnnotatedTagSafe(versionStr: string): boolean {
  const parsed = parseReleaseSemver(versionStr);
  if (!parsed) {
    return false;
  }
  return compareSemverCore(parsed, MIN_ANNOTATED_TAG_SEMREL) >= 0;
}

export function resolveEffectiveMakeLatest(
  requested: MakeLatestInput,
  draft: boolean,
  isPrerelease: boolean,
): MakeLatestMode {
  if (requested === 'auto') {
    return draft || isPrerelease ? 'false' : 'true';
  }
  if (requested === 'true' && (draft || isPrerelease)) {
    throw new Error(
      `Invalid make-latest="true" for a ${draft ? 'draft' : 'prerelease'} release (GitHub Releases API forbids marking drafts or prereleases as latest; use "auto" or "false")`,
    );
  }
  return requested;
}

export function parseConfig(env: NodeJS.ProcessEnv = process.env): ActionConfig {
  const version = getInput('version', env) || 'latest';
  const semrelPath = getInput('semrel-path', env);
  const setupOnly = getBooleanInput('setup-only', false, env);
  const workingDirectory = getInput('working-directory', env) || '.';
  const prerelease = getInput('prerelease', env);
  const build = getInput('build', env);
  const currentBranchOnly = getBooleanInput('current-branch-only', false, env);
  const release = getBooleanInput('release', false, env);
  const target = getInput('target', env);
  const draft = getBooleanInput('draft', false, env);

  const rawMarkPre = (getInput('mark-prerelease', env) || 'auto').toLowerCase();
  if (rawMarkPre !== 'auto' && rawMarkPre !== 'true' && rawMarkPre !== 'false') {
    throw new Error(
      `Invalid mark-prerelease "${rawMarkPre}" (expected "auto", "true", or "false")`,
    );
  }
  const markPrerelease = rawMarkPre as MarkPrereleaseMode;

  const rawMakeLatest = (getInput('make-latest', env) || 'auto').toLowerCase();
  if (
    rawMakeLatest !== 'auto' &&
    rawMakeLatest !== 'true' &&
    rawMakeLatest !== 'false' &&
    rawMakeLatest !== 'legacy'
  ) {
    throw new Error(
      `Invalid make-latest "${rawMakeLatest}" (expected "auto", "true", "false", or "legacy")`,
    );
  }
  const makeLatest = rawMakeLatest as MakeLatestInput;

  const floatingMajor = getBooleanInput('floating-major', false, env);

  const rawSignTag = (getInput('sign-tag', env) || 'none').toLowerCase();
  if (rawSignTag !== 'none' && rawSignTag !== 'gitsign') {
    throw new Error(`Invalid sign-tag "${rawSignTag}" (expected "none" or "gitsign")`);
  }
  const signTag = rawSignTag as SignTagMode;

  const gitsignVersion = getInput('gitsign-version', env) || 'v0.18.0';
  const gitsignPath = getInput('gitsign-path', env);
  const dryRun = getBooleanInput('dry-run', false, env);
  const token = getInput('token', env);
  const releaseToken = getInput('release-token', env) || token;
  const repository = getInput('repository', env) || (env.GITHUB_REPOSITORY ?? '').trim();

  return {
    version,
    semrelPath,
    setupOnly,
    workingDirectory,
    prerelease,
    build,
    currentBranchOnly,
    release,
    target,
    draft,
    markPrerelease,
    makeLatest,
    floatingMajor,
    signTag,
    gitsignVersion,
    gitsignPath,
    dryRun,
    token,
    releaseToken,
    repository,
  };
}

function resolveWorkingDir(workspaceDir: string, workingDirInput: string): string {
  const resolved = path.isAbsolute(workingDirInput)
    ? path.normalize(workingDirInput)
    : path.resolve(workspaceDir, workingDirInput);
  if (!isPathWithinOrEqual(resolved, workspaceDir)) {
    throw new Error(
      `working-directory "${workingDirInput}" escapes GITHUB_WORKSPACE "${workspaceDir}"`,
    );
  }
  let st: fs.Stats;
  try {
    st = fs.statSync(resolved);
  } catch {
    throw new Error(`working-directory "${resolved}" does not exist`);
  }
  if (!st.isDirectory()) {
    throw new Error(`working-directory "${resolved}" is not a directory`);
  }
  return resolved;
}

function writeOutputs(result: ActionResult, env: NodeJS.ProcessEnv): void {
  setOutput('semrel-version', result.semrelVersion, env);
  setOutput('semrel-path', result.semrelPath, env);
  setOutput('current-version', result.currentVersion, env);
  setOutput('next-version', result.nextVersion, env);
  setOutput('released', result.released ? 'true' : 'false', env);
  setOutput('release-id', result.releaseId, env);
  setOutput('release-url', result.releaseUrl, env);
  setOutput('upload-url', result.uploadUrl, env);
  setOutput('floating-tag', result.floatingTag, env);
  setOutput('tag-signed', result.tagSigned ? 'true' : 'false', env);
  setOutput('notes', result.notes, env);
}

export async function runAction(options: {
  env?: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
  arch?: string;
  logStream?: NodeJS.WritableStream;
  releaseApiBaseUrl?: string;
  gitsignApiBaseUrl?: string;
  semrelRepository?: string;
  gitsignRepository?: string;
  gitRemote?: string;
} = {}): Promise<ActionResult> {
  const env = options.env ?? process.env;
  const platform = options.platform ?? process.platform;
  const arch = options.arch ?? process.arch;
  const stream = options.logStream ?? process.stdout;

  const cfg = parseConfig(env);
  if (cfg.token) {
    setSecret(cfg.token, stream);
  }
  if (cfg.releaseToken && cfg.releaseToken !== cfg.token) {
    setSecret(cfg.releaseToken, stream);
  }

  if (cfg.release && cfg.draft && cfg.signTag === 'gitsign') {
    throw new Error(
      'Cannot combine draft="true" with sign-tag="gitsign" (gitsign pushes a live annotated tag and records a permanent public Sigstore Rekor entry immediately)',
    );
  }

  const workspaceDir = path.resolve(env.GITHUB_WORKSPACE || process.cwd());
  const workingDir = cfg.setupOnly
    ? undefined
    : resolveWorkingDir(workspaceDir, cfg.workingDirectory);

  const installed = await resolveAndInstallSemrel({
    version: cfg.version,
    semrelPathInput: cfg.semrelPath,
    workspaceDir,
    cwd: workingDir,
    token: cfg.token || undefined,
    env,
    platform,
    arch,
    apiBaseUrl: options.releaseApiBaseUrl,
    repository: options.semrelRepository,
    logStream: stream,
  });

  if (cfg.setupOnly) {
    if (cfg.signTag === 'gitsign') {
      await resolveAndInstallGitsign({
        version: cfg.gitsignVersion,
        gitsignPathInput: cfg.gitsignPath,
        workspaceDir,
        token: cfg.token || undefined,
        env,
        platform,
        arch,
        apiBaseUrl: options.gitsignApiBaseUrl ?? options.releaseApiBaseUrl,
        repository: options.gitsignRepository,
        logStream: stream,
      });
    }
    const result: ActionResult = {
      semrelVersion: installed.version,
      semrelPath: installed.binPath,
      currentVersion: '',
      nextVersion: '',
      released: false,
      releaseId: '',
      releaseUrl: '',
      uploadUrl: '',
      floatingTag: '',
      tagSigned: false,
      notes: '',
    };
    writeOutputs(result, env);
    return result;
  }

  const annotatedSafe = isSemrelAnnotatedTagSafe(installed.version);
  if (cfg.signTag === 'gitsign' && !annotatedSafe) {
    throw new Error(
      `sign-tag="gitsign" requires semrel >= 0.7.1 (resolved "${sanitizeLogValue(installed.version)}"): semrel <= 0.7.0 does not peel annotated Git tags, causing repeated version bumps on subsequent runs`,
    );
  }

  // Use `semrel release --dry-run --json` (never bare `semrel --dry-run`) because
  // semrel 0.7.0's root command ignores `--dry-run` when `.semrel.yaml` sets
  // `createTag: true`, whereas `semrel release` honors `--dry-run` with zero Git
  // or network side effects and reports both `current` and `next` atomically.
  const calcArgs = ['release', '--dry-run', '--json'];
  if (cfg.currentBranchOnly) {
    calcArgs.push('--current-branch-only');
  }
  if (cfg.prerelease) {
    calcArgs.push('--prerelease', cfg.prerelease);
  }
  if (cfg.build) {
    calcArgs.push('--build', cfg.build);
  }
  const calcRes = await execCommand(installed.binPath, calcArgs, { cwd: workingDir!, env });
  if (calcRes.exitCode !== 0) {
    throw new Error(
      `semrel release --dry-run --json failed (exit ${calcRes.exitCode}): ${calcRes.stderr.trim() || calcRes.stdout.trim()}`,
    );
  }
  let calcPayload: { current?: unknown; next?: unknown };
  try {
    calcPayload = JSON.parse(calcRes.stdout.trim()) as { current?: unknown; next?: unknown };
  } catch (err) {
    throw new Error(
      `Malformed JSON from semrel release --dry-run --json: ${(err as Error).message} (stdout: ${JSON.stringify(calcRes.stdout.slice(0, 200))})`,
    );
  }
  if (typeof calcPayload.current !== 'string' || typeof calcPayload.next !== 'string') {
    throw new Error(
      `Missing string current/next fields in semrel release --dry-run --json output: ${JSON.stringify(calcRes.stdout.slice(0, 200))}`,
    );
  }
  const currentVersion = calcPayload.current.trim();
  const nextVersion = calcPayload.next.trim();

  if (!annotatedSafe) {
    const safeCurrent = currentVersion !== '' ? assertSafeTagName(currentVersion) : '';
    const parsedCurrent =
      safeCurrent !== '' ? (parsePrefixedSemver(safeCurrent) ?? parseLooseSemver(safeCurrent)) : null;
    const badTag = await findAnnotatedTag(workingDir!, env, (name) => {
      if (name === safeCurrent) {
        return true;
      }
      const loose = parseLooseSemver(name);
      if (loose !== null) {
        if (cfg.currentBranchOnly) {
          return true;
        }
        if (parsedCurrent !== null && compareSemverCore(loose, parsedCurrent) === 0) {
          return true;
        }
      }
      const prefixed = parsePrefixedSemver(name);
      if (prefixed !== null) {
        if (cfg.currentBranchOnly) {
          return true;
        }
        if (parsedCurrent !== null && compareSemverCore(prefixed, parsedCurrent) === 0) {
          return true;
        }
      }
      return false;
    });
    if (badTag !== null) {
      throw new Error(
        `Release tag "${sanitizeLogValue(badTag)}" is an annotated/signed Git tag, which semrel "${sanitizeLogValue(installed.version)}" cannot peel safely (upgrade to semrel >= 0.7.1)`,
      );
    }
  }

  info(
    `semrel: current=${sanitizeLogValue(currentVersion) || '(none)'}, next=${sanitizeLogValue(nextVersion) || '(none)'}`,
    stream,
  );

  if (nextVersion === '' || nextVersion === currentVersion) {
    info('No version bump warranted; skipping release.', stream);
    const result: ActionResult = {
      semrelVersion: installed.version,
      semrelPath: installed.binPath,
      currentVersion,
      nextVersion,
      released: false,
      releaseId: '',
      releaseUrl: '',
      uploadUrl: '',
      floatingTag: '',
      tagSigned: false,
      notes: '',
    };
    writeOutputs(result, env);
    return result;
  }

  const safeNextTag = assertSafeTagName(nextVersion);

  const notesArgs = ['release', '--notes-only'];
  if (cfg.currentBranchOnly) {
    notesArgs.push('--current-branch-only');
  }
  if (cfg.prerelease) {
    notesArgs.push('--prerelease', cfg.prerelease);
  }
  if (cfg.build) {
    notesArgs.push('--build', cfg.build);
  }
  const notesRes = await execCommand(installed.binPath, notesArgs, { cwd: workingDir!, env });
  if (notesRes.exitCode !== 0) {
    throw new Error(
      `semrel release --notes-only failed (exit ${notesRes.exitCode}): ${notesRes.stderr.trim() || notesRes.stdout.trim()}`,
    );
  }
  const notes = notesRes.stdout.trimEnd();

  const parsedNext = parsePrefixedSemver(safeNextTag);
  const isPrerelease =
    cfg.markPrerelease === 'true'
      ? true
      : cfg.markPrerelease === 'false'
        ? false
        : Boolean(parsedNext && parsedNext.prerelease.length > 0);

  // Validate make-latest and floating-major BEFORE any dry-run success or remote mutation.
  const effectiveMakeLatest = cfg.release
    ? resolveEffectiveMakeLatest(cfg.makeLatest, cfg.draft, isPrerelease)
    : 'false';

  let plannedFloatingTag = '';
  if (cfg.release && cfg.floatingMajor && !cfg.draft && !isPrerelease) {
    const candidate = deriveFloatingMajorTag(safeNextTag);
    if (candidate !== safeNextTag) {
      plannedFloatingTag = candidate;
    }
  }

  if (!cfg.release || cfg.dryRun) {
    if (cfg.release && cfg.dryRun) {
      info(
        `[dry-run] Would release ${safeNextTag} (sign-tag=${cfg.signTag}, make-latest=${effectiveMakeLatest}, prerelease=${isPrerelease}${plannedFloatingTag ? `, floating-tag=${plannedFloatingTag}` : ''}).`,
        stream,
      );
    }
    const result: ActionResult = {
      semrelVersion: installed.version,
      semrelPath: installed.binPath,
      currentVersion,
      nextVersion: safeNextTag,
      released: false,
      releaseId: '',
      releaseUrl: '',
      uploadUrl: '',
      floatingTag: '',
      tagSigned: false,
      notes,
    };
    writeOutputs(result, env);
    return result;
  }

  if (!cfg.releaseToken) {
    throw new Error('Creating a release requires "release-token" or "token" to be set');
  }
  const repository = assertValidRepository(cfg.repository);
  const targetSha = await resolveCommitSha(workingDir!, cfg.target, env);

  let gitsignBin = '';
  let tagSigned = false;
  if (cfg.signTag === 'gitsign') {
    const installedGitsign = await resolveAndInstallGitsign({
      version: cfg.gitsignVersion,
      gitsignPathInput: cfg.gitsignPath,
      workspaceDir,
      token: cfg.token || undefined,
      env,
      platform,
      arch,
      apiBaseUrl: options.gitsignApiBaseUrl ?? options.releaseApiBaseUrl,
      repository: options.gitsignRepository,
      logStream: stream,
    });
    gitsignBin = installedGitsign.binPath;
    info(`Signing annotated tag ${safeNextTag} at ${targetSha} with gitsign...`, stream);
    await createGitsignAnnotatedTag({
      workingDir: workingDir!,
      tagName: safeNextTag,
      targetSha,
      gitsignPath: gitsignBin,
      env,
      platform: process.platform,
    });
    info(`Pushing signed tag ${safeNextTag}...`, stream);
    await pushTagWithToken({
      workingDir: workingDir!,
      tagName: safeNextTag,
      token: cfg.releaseToken,
      repository,
      gitRemote: options.gitRemote,
      env,
      platform: process.platform,
    });
    tagSigned = true;
  }

  const targetApiUrl = (env.GITHUB_API_URL || 'https://api.github.com').trim();
  info(
    `Creating GitHub Release ${safeNextTag} on ${repository} (target=${targetSha.slice(0, 12)}, make_latest=${effectiveMakeLatest}, prerelease=${isPrerelease})...`,
    stream,
  );
  let created;
  try {
    created = await createGitHubRelease({
      apiBaseUrl: targetApiUrl,
      repository,
      token: cfg.releaseToken,
      tagName: safeNextTag,
      targetCommitish: targetSha,
      body: notes,
      draft: cfg.draft,
      prerelease: isPrerelease,
      makeLatest: effectiveMakeLatest,
    });
  } catch (err) {
    if (tagSigned) {
      writeOutputs(
        {
          semrelVersion: installed.version,
          semrelPath: installed.binPath,
          currentVersion,
          nextVersion: safeNextTag,
          released: false,
          releaseId: '',
          releaseUrl: '',
          uploadUrl: '',
          floatingTag: '',
          tagSigned: true,
          notes,
        },
        env,
      );
      throw new Error(
        `GitHub Release creation failed AFTER signed tag "${safeNextTag}" was already pushed to ${repository}: ${(err as Error).message}`,
      );
    }
    throw err;
  }

  let floatingTag = '';
  if (plannedFloatingTag !== '') {
    info(
      `Updating floating major tag ${plannedFloatingTag} -> ${targetSha.slice(0, 12)}...`,
      stream,
    );
    try {
      if (cfg.signTag === 'gitsign') {
        await createGitsignAnnotatedTag({
          workingDir: workingDir!,
          tagName: plannedFloatingTag,
          targetSha,
          gitsignPath: gitsignBin,
          force: true,
          message: `Release ${safeNextTag} (${plannedFloatingTag})`,
          env,
          platform: process.platform,
        });
        await pushTagWithToken({
          workingDir: workingDir!,
          tagName: plannedFloatingTag,
          token: cfg.releaseToken,
          repository,
          force: true,
          gitRemote: options.gitRemote,
          env,
          platform: process.platform,
        });
      } else {
        await upsertFloatingTagRef({
          apiBaseUrl: targetApiUrl,
          repository,
          token: cfg.releaseToken,
          tagName: plannedFloatingTag,
          sha: targetSha,
        });
      }
      floatingTag = plannedFloatingTag;
    } catch (err) {
      writeOutputs(
        {
          semrelVersion: installed.version,
          semrelPath: installed.binPath,
          currentVersion,
          nextVersion: safeNextTag,
          released: true,
          releaseId: String(created.id),
          releaseUrl: created.htmlUrl,
          uploadUrl: created.uploadUrl,
          floatingTag: '',
          tagSigned,
          notes,
        },
        env,
      );
      throw new Error(
        `Floating tag "${plannedFloatingTag}" update failed AFTER GitHub Release ${safeNextTag} (id=${created.id}, url=${created.htmlUrl}) was created: ${(err as Error).message}`,
      );
    }
  }

  const result: ActionResult = {
    semrelVersion: installed.version,
    semrelPath: installed.binPath,
    currentVersion,
    nextVersion: safeNextTag,
    released: true,
    releaseId: String(created.id),
    releaseUrl: created.htmlUrl,
    uploadUrl: created.uploadUrl,
    floatingTag,
    tagSigned,
    notes,
  };
  writeOutputs(result, env);
  return result;
}
