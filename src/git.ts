import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

import { execCommand } from './exec.js';
import { assertValidRepository } from './github.js';
import { assertAllowedProtocol } from './http.js';
import { assertSafeTagName } from './semver.js';

const COMMIT_OID_RE = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/i;

export async function resolveCommitSha(
  workingDir: string,
  targetRef: string,
  env: NodeJS.ProcessEnv,
): Promise<string> {
  const ref = targetRef.trim() || 'HEAD';
  if (ref.startsWith('-')) {
    throw new Error(`Invalid target ref "${ref}"`);
  }
  const res = await execCommand('git', ['rev-parse', '--verify', `${ref}^{commit}`], {
    cwd: workingDir,
    env,
  });
  if (res.exitCode !== 0) {
    throw new Error(
      `Failed to resolve target commit "${ref}" in ${workingDir}: ${res.stderr.trim() || res.stdout.trim()}`,
    );
  }
  const sha = res.stdout.trim().toLowerCase();
  if (!COMMIT_OID_RE.test(sha)) {
    throw new Error(`Unexpected commit OID "${sha}" resolved for "${ref}"`);
  }
  return sha;
}

export async function findAnnotatedTag(
  workingDir: string,
  env: NodeJS.ProcessEnv,
  predicate: (tagName: string) => boolean,
): Promise<string | null> {
  const res = await execCommand(
    'git',
    ['for-each-ref', '--format=%(objecttype) %(refname:lstrip=2)', 'refs/tags'],
    { cwd: workingDir, env },
  );
  if (res.exitCode !== 0) {
    throw new Error(
      `Failed to inspect Git tags via git for-each-ref (exit ${res.exitCode}): ${res.stderr.trim() || res.stdout.trim()}`,
    );
  }
  for (const line of res.stdout.split(/\r?\n/)) {
    const sp = line.indexOf(' ');
    if (sp === -1) {
      continue;
    }
    const objType = line.slice(0, sp);
    const name = line.slice(sp + 1);
    if (objType === 'tag' && predicate(name)) {
      return name;
    }
  }
  return null;
}

export async function createGitsignAnnotatedTag(options: {
  workingDir: string;
  tagName: string;
  targetSha: string;
  gitsignPath: string;
  force?: boolean;
  message?: string;
  env: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
}): Promise<void> {
  const safeTag = assertSafeTagName(options.tagName);
  const msg = options.message ?? `Release ${safeTag}`;
  const hostPlatform = options.platform ?? process.platform;
  const signEnv: NodeJS.ProcessEnv = { ...options.env };
  let rawRekorMode = '';
  if (hostPlatform === 'win32') {
    for (const k of Object.keys(signEnv)) {
      if (k.toLowerCase() === 'gitsign_rekor_mode') {
        rawRekorMode = signEnv[k] ?? '';
        delete signEnv[k];
      }
    }
  } else {
    rawRekorMode = signEnv.GITSIGN_REKOR_MODE ?? '';
  }
  const effectiveRekorMode = rawRekorMode.trim() || 'offline';
  if (/[\r\n\0]/.test(effectiveRekorMode)) {
    throw new Error('Invalid GITSIGN_REKOR_MODE: must be a single line without control characters');
  }
  // Always set both GITSIGN_REKOR_MODE and -c gitsign.rekorMode=<mode> (defaulting
  // to 'offline') so signed tags embed the TransparencyLogEntry unsigned CMS
  // attribute (OID 1.3.6.1.4.1.57264.3.1) for offline verification and explicit
  // GITSIGN_REKOR_MODE values take monotonic precedence over ambient git config.
  signEnv.GITSIGN_REKOR_MODE = effectiveRekorMode;
  const args = [
    '-c',
    'user.name=github-actions[bot]',
    '-c',
    'user.email=41898282+github-actions[bot]@users.noreply.github.com',
    '-c',
    'gpg.format=x509',
    '-c',
    `gpg.x509.program=${options.gitsignPath}`,
    '-c',
    'tag.gpgSign=true',
    '-c',
    `gitsign.rekorMode=${effectiveRekorMode}`,
    'tag',
    '-s',
  ];
  if (options.force) {
    args.push('-f');
  }
  args.push('-m', msg, '--', safeTag, options.targetSha);

  const res = await execCommand('git', args, {
    cwd: options.workingDir,
    env: signEnv,
  });
  if (res.exitCode !== 0) {
    throw new Error(
      `Failed to create gitsign-signed tag "${safeTag}" (exit ${res.exitCode}): ${res.stderr.trim() || res.stdout.trim()}`,
    );
  }
}

function escapeCmdPath(p: string): string {
  return p.replace(/%/g, '%%').replace(/"/g, '""');
}

export async function pushTagWithToken(options: {
  workingDir: string;
  tagName: string;
  token: string;
  repository: string;
  force?: boolean;
  gitRemote?: string;
  env: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
}): Promise<void> {
  const safeTag = assertSafeTagName(options.tagName);
  const safeRepo = assertValidRepository(options.repository);
  const hostPlatform = options.platform ?? process.platform;

  const extraHeaderKeys = new Set<string>(['http.extraheader']);
  let remoteTarget: string;
  if (options.gitRemote && options.gitRemote.trim() !== '') {
    remoteTarget = options.gitRemote.trim();
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(remoteTarget)) {
      const parsed = new URL(remoteTarget);
      assertAllowedProtocol(parsed, 'git remote');
      const origin = parsed.origin;
      extraHeaderKeys.add(`http.${origin}/.extraheader`);
      extraHeaderKeys.add(`http.${origin}.extraheader`);
      const trimmedRemote = remoteTarget.replace(/\/+$/, '');
      extraHeaderKeys.add(`http.${trimmedRemote}/.extraheader`);
      extraHeaderKeys.add(`http.${trimmedRemote}.extraheader`);
    }
  } else {
    const rawServer = (options.env.GITHUB_SERVER_URL || 'https://github.com')
      .trim()
      .replace(/\/+$/, '');
    const parsedServer = new URL(rawServer);
    assertAllowedProtocol(parsedServer, 'GITHUB_SERVER_URL');
    remoteTarget = `${rawServer}/${safeRepo}.git`;
    extraHeaderKeys.add(`http.${rawServer}/.extraheader`);
    extraHeaderKeys.add(`http.${rawServer}.extraheader`);
    extraHeaderKeys.add(`http.${parsedServer.origin}/.extraheader`);
    extraHeaderKeys.add(`http.${parsedServer.origin}.extraheader`);
    extraHeaderKeys.add(`http.${remoteTarget}/.extraheader`);
    extraHeaderKeys.add(`http.${remoteTarget}.extraheader`);
  }

  const stageBase = options.env.RUNNER_TEMP || os.tmpdir();
  const askpassDir = fs.mkdtempSync(path.join(stageBase, 'semrel-askpass-'));
  try {
    let askpassScript: string;
    if (hostPlatform === 'win32') {
      const askpassJs = path.join(askpassDir, 'askpass.mjs');
      fs.writeFileSync(
        askpassJs,
        "const prompt = (process.argv[2] ?? '').toLowerCase();\nprocess.stdout.write((prompt.includes('username') ? 'x-access-token' : (process.env.SEMREL_GIT_TOKEN ?? '')) + '\\n');\n",
        { encoding: 'utf8' },
      );
      askpassScript = path.join(askpassDir, 'askpass.cmd');
      fs.writeFileSync(
        askpassScript,
        `@echo off\r\nsetlocal DisableDelayedExpansion\r\n"${escapeCmdPath(process.execPath)}" "${escapeCmdPath(askpassJs)}" "%~1"\r\n`,
        { encoding: 'utf8' },
      );
    } else {
      askpassScript = path.join(askpassDir, 'askpass.sh');
      fs.writeFileSync(
        askpassScript,
        '#!/bin/sh\ncase "$1" in\n  *Username*|*username*) printf "%s\\n" "x-access-token" ;;\n  *) printf "%s\\n" "$SEMREL_GIT_TOKEN" ;;\nesac\n',
        { encoding: 'utf8', mode: 0o700 },
      );
      fs.chmodSync(askpassScript, 0o700);
    }

    const pushEnv: NodeJS.ProcessEnv = {
      ...options.env,
      GIT_TERMINAL_PROMPT: '0',
      GIT_ASKPASS: askpassScript,
      SEMREL_GIT_TOKEN: options.token,
    };

    const refspec = options.force
      ? `+refs/tags/${safeTag}:refs/tags/${safeTag}`
      : `refs/tags/${safeTag}:refs/tags/${safeTag}`;

    // Clear credential helpers and any persisted http.*.extraheader left by
    // actions/checkout (when persist-credentials != false) so release-token is
    // always supplied via our isolated GIT_ASKPASS helper.
    const args: string[] = ['-c', 'credential.helper='];
    for (const key of extraHeaderKeys) {
      args.push('-c', `${key}=`);
    }
    args.push('push', '--', remoteTarget, refspec);

    const res = await execCommand('git', args, {
      cwd: options.workingDir,
      env: pushEnv,
    });
    if (res.exitCode !== 0) {
      throw new Error(
        `Failed to push tag "${safeTag}" to remote (exit ${res.exitCode}): ${res.stderr.trim() || res.stdout.trim()}`,
      );
    }
  } finally {
    fs.rmSync(askpassDir, { recursive: true, force: true });
  }
}
