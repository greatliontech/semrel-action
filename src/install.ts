import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import * as zlib from 'node:zlib';

import { addPath, info, sanitizeLogValue } from './core.js';
import { execCommand } from './exec.js';
import { assertValidRepository } from './github.js';
import {
  parseNextLinkHeader,
  redactUrl,
  requestGitHub,
  shouldAttachTokenToReleaseApi,
} from './http.js';
import { assertSafeTagName, compareSemver, parseReleaseSemver } from './semver.js';

export interface PlatformInfo {
  goOs: 'linux' | 'darwin' | 'windows';
  goArch: 'amd64' | 'arm64';
  goreleaserOs: 'Linux' | 'Darwin' | 'Windows';
  goreleaserArch: 'x86_64' | 'arm64';
  archiveExt: 'tar.gz' | 'zip';
  nodeArch: string;
  binExt: '' | '.exe';
}

export interface GitHubReleaseAsset {
  name: string;
  url: string;
  browser_download_url?: string;
}

export interface GitHubRelease {
  tag_name: string;
  draft?: boolean;
  prerelease?: boolean;
  assets: GitHubReleaseAsset[];
}

export interface InstallSemrelOptions {
  version: string;
  semrelPathInput?: string;
  workspaceDir?: string;
  cwd?: string;
  token?: string;
  env?: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
  arch?: string;
  apiBaseUrl?: string;
  repository?: string;
  logStream?: NodeJS.WritableStream;
}

export interface InstalledBinary {
  version: string;
  binPath: string;
}

export interface InstallGitsignOptions {
  version: string;
  gitsignPathInput?: string;
  workspaceDir?: string;
  token?: string;
  env?: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
  arch?: string;
  apiBaseUrl?: string;
  repository?: string;
  logStream?: NodeJS.WritableStream;
}

const DEFAULT_RELEASE_API_URL = 'https://api.github.com';
const CHECKSUM_LINE_RE = /^([0-9a-fA-F]{64})\s+\*?([^\r\n]+)$/;
const MAX_RELEASE_PAGES = 10;
const ZIP_EOCD_SIG = 0x06054b50;
const ZIP_CD_SIG = 0x02014b50;
const ZIP_LFH_SIG = 0x04034b50;
const MAX_EXTRACTED_BINARY_BYTES = 256 * 1024 * 1024;

function isRegularFile(filePath: string): boolean {
  try {
    return fs.statSync(filePath).isFile();
  } catch {
    return false;
  }
}

function assertExecutableFile(filePath: string, label: string): void {
  let st: fs.Stats;
  try {
    st = fs.statSync(filePath);
  } catch {
    throw new Error(`Explicit ${label} "${filePath}" does not exist`);
  }
  if (!st.isFile()) {
    throw new Error(`Explicit ${label} "${filePath}" is not a regular file`);
  }
  if (process.platform !== 'win32') {
    try {
      fs.accessSync(filePath, fs.constants.X_OK);
    } catch {
      throw new Error(`Explicit ${label} "${filePath}" is not executable`);
    }
  }
}

export function mapPlatform(
  platform: NodeJS.Platform = process.platform,
  arch: string = process.arch,
): PlatformInfo {
  let goOs: 'linux' | 'darwin' | 'windows';
  let goreleaserOs: 'Linux' | 'Darwin' | 'Windows';
  let archiveExt: 'tar.gz' | 'zip';
  let binExt: '' | '.exe';

  switch (platform) {
    case 'linux':
      goOs = 'linux';
      goreleaserOs = 'Linux';
      archiveExt = 'tar.gz';
      binExt = '';
      break;
    case 'darwin':
      goOs = 'darwin';
      goreleaserOs = 'Darwin';
      archiveExt = 'tar.gz';
      binExt = '';
      break;
    case 'win32':
      goOs = 'windows';
      goreleaserOs = 'Windows';
      archiveExt = 'zip';
      binExt = '.exe';
      break;
    default:
      throw new Error(`Unsupported runner OS "${platform}" (supported: linux, darwin, win32)`);
  }

  let goArch: 'amd64' | 'arm64';
  let goreleaserArch: 'x86_64' | 'arm64';
  switch (arch) {
    case 'x64':
      goArch = 'amd64';
      goreleaserArch = 'x86_64';
      break;
    case 'arm64':
      goArch = 'arm64';
      goreleaserArch = 'arm64';
      break;
    default:
      throw new Error(`Unsupported runner architecture "${arch}" (supported: x64, arm64)`);
  }

  return {
    goOs,
    goArch,
    goreleaserOs,
    goreleaserArch,
    archiveExt,
    nodeArch: arch,
    binExt,
  };
}

function normalizeChecksumPath(rawPath: string): string {
  const trimmed = rawPath.trim();
  if (
    trimmed === '' ||
    trimmed.startsWith('/') ||
    trimmed.startsWith('\\') ||
    /^[A-Za-z]:/.test(trimmed) ||
    trimmed.endsWith('/') ||
    trimmed.endsWith('\\')
  ) {
    throw new Error(`Unsafe file path in checksums file: ${JSON.stringify(rawPath)}`);
  }
  const slashed = trimmed.replace(/\\/g, '/').replace(/^(?:\.\/)+/, '');
  const segments = slashed.split('/');
  if (segments.some((s) => s === '' || s === '.' || s === '..')) {
    throw new Error(`Unsafe file path in checksums file: ${JSON.stringify(rawPath)}`);
  }
  return slashed;
}

export function parseChecksums(text: string): Map<string, string> {
  const map = new Map<string, string>();
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) {
      continue;
    }
    const match = CHECKSUM_LINE_RE.exec(line);
    if (!match) {
      throw new Error(`Malformed line in checksums file: ${JSON.stringify(rawLine)}`);
    }
    const digest = match[1].toLowerCase();
    const relPath = normalizeChecksumPath(match[2]);
    const existing = map.get(relPath);
    if (existing !== undefined && existing !== digest) {
      throw new Error(`Conflicting SHA-256 checksums for "${relPath}" in checksums file`);
    }
    map.set(relPath, digest);
  }
  return map;
}

export function lookupChecksum(
  checksums: ReadonlyMap<string, string>,
  assetName: string,
): string | undefined {
  const exact = checksums.get(assetName);
  if (exact !== undefined) {
    return exact;
  }
  let matchedDigest: string | undefined;
  let matchedPath: string | undefined;
  for (const [relPath, digest] of checksums.entries()) {
    if (path.posix.basename(relPath) !== assetName) {
      continue;
    }
    if (matchedDigest !== undefined && matchedDigest !== digest) {
      throw new Error(
        `Ambiguous conflicting SHA-256 checksums matching "${assetName}" ("${matchedPath}" vs "${relPath}")`,
      );
    }
    matchedDigest = digest;
    matchedPath = relPath;
  }
  return matchedDigest;
}

export function sha256Buffer(buf: Buffer): string {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

export function selectHighestStableRelease(releases: readonly GitHubRelease[]): GitHubRelease {
  let best: GitHubRelease | null = null;
  let bestVer = null;

  for (const rel of releases) {
    if (!rel || rel.draft || rel.prerelease || typeof rel.tag_name !== 'string') {
      continue;
    }
    const parsed = parseReleaseSemver(rel.tag_name);
    if (!parsed || parsed.prerelease.length > 0) {
      continue;
    }
    if (bestVer === null || compareSemver(parsed, bestVer) > 0) {
      best = rel;
      bestVer = parsed;
    }
  }
  if (!best) {
    throw new Error('No stable SemVer releases found in release list');
  }
  return best;
}

async function fetchLatestStableRelease(
  apiBase: string,
  repository: string,
  token: string | undefined,
): Promise<GitHubRelease> {
  const safeRepo = assertValidRepository(repository);
  const collected: GitHubRelease[] = [];
  let nextUrl: string | null = `${apiBase}/repos/${safeRepo}/releases?per_page=100`;

  for (let page = 0; page < MAX_RELEASE_PAGES && nextUrl !== null; page++) {
    const res = await requestGitHub('GET', nextUrl, token);
    let pageData: unknown;
    try {
      pageData = JSON.parse(res.body.toString('utf8'));
    } catch (err) {
      throw new Error(`Invalid JSON from ${redactUrl(nextUrl)}: ${(err as Error).message}`);
    }
    if (!Array.isArray(pageData)) {
      throw new Error(`Expected array of releases from ${redactUrl(nextUrl)}`);
    }
    for (const item of pageData) {
      if (item && typeof item === 'object' && Array.isArray((item as GitHubRelease).assets)) {
        collected.push(item as GitHubRelease);
      }
    }
    nextUrl = parseNextLinkHeader(res.headers.get('link'), nextUrl);
  }

  if (nextUrl !== null) {
    throw new Error(
      `Release list for ${safeRepo} exceeded ${MAX_RELEASE_PAGES} pages (${collected.length} releases); refusing truncated 'latest' resolution — pin an explicit 'version' tag`,
    );
  }

  return selectHighestStableRelease(collected);
}

async function fetchTaggedRelease(
  apiBase: string,
  repository: string,
  tag: string,
  token: string | undefined,
): Promise<GitHubRelease> {
  const safeRepo = assertValidRepository(repository);
  const safeTag = assertSafeTagName(tag);
  const url = `${apiBase}/repos/${safeRepo}/releases/tags/${encodeURIComponent(safeTag)}`;
  const res = await requestGitHub('GET', url, token);
  let release: GitHubRelease;
  try {
    release = JSON.parse(res.body.toString('utf8')) as GitHubRelease;
  } catch (err) {
    throw new Error(`Invalid JSON from ${redactUrl(url)}: ${(err as Error).message}`);
  }
  if (!release || typeof release.tag_name !== 'string' || !Array.isArray(release.assets)) {
    throw new Error(`Malformed release payload from ${redactUrl(url)}`);
  }
  const resolvedTag = assertSafeTagName(release.tag_name);
  if (resolvedTag !== safeTag) {
    throw new Error(
      `Requested release tag "${safeTag}" in ${safeRepo}, but API returned mismatched tag "${resolvedTag}"`,
    );
  }
  return release;
}

function cacheKeyForTag(tag: string): string {
  const safe = assertSafeTagName(tag);
  const parsed = parseReleaseSemver(safe);
  if (!parsed) {
    throw new Error(`Refusing non-SemVer release tag "${tag}"`);
  }
  return safe.replace(/[^A-Za-z0-9._+-]/g, '_');
}

function resolveToolCacheDir(
  env: NodeJS.ProcessEnv,
  toolName: string,
  tagKey: string,
  nodeArch: string,
): string {
  const root =
    env.RUNNER_TOOL_CACHE || path.join(env.RUNNER_TEMP || os.tmpdir(), 'semrel-tool-cache');
  return path.join(root, toolName, tagKey, nodeArch);
}

function atomicInstallBinary(
  stagedBin: string,
  destDir: string,
  destBin: string,
  binName: string,
  hostPlatform: NodeJS.Platform = process.platform,
): void {
  const stagedSha = sha256Buffer(fs.readFileSync(stagedBin));
  if (hostPlatform !== 'win32') {
    fs.chmodSync(stagedBin, 0o755);
  }
  fs.mkdirSync(destDir, { recursive: true });
  try {
    fs.renameSync(stagedBin, destBin);
    return;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    const isCrossDevice = code === 'EXDEV';
    const isWinReplaceRace =
      hostPlatform === 'win32' && (code === 'EPERM' || code === 'EACCES' || code === 'EBUSY');
    if (!isCrossDevice && !isWinReplaceRace) {
      if (isRegularFile(destBin) && sha256Buffer(fs.readFileSync(destBin)) === stagedSha) {
        return;
      }
      throw err;
    }
  }

  const localTmp = path.join(
    destDir,
    `.${binName}.${process.pid}.${crypto.randomBytes(6).toString('hex')}`,
  );
  try {
    fs.copyFileSync(stagedBin, localTmp);
    if (hostPlatform !== 'win32') {
      fs.chmodSync(localTmp, 0o755);
    }
    fs.renameSync(localTmp, destBin);
  } catch (err) {
    if (isRegularFile(destBin) && sha256Buffer(fs.readFileSync(destBin)) === stagedSha) {
      return;
    }
    throw err;
  } finally {
    fs.rmSync(localTmp, { force: true });
  }
}

function tokenForAssetUrl(
  assetUrl: string,
  apiBase: string,
  effectiveToken: string | undefined,
): string | undefined {
  if (!effectiveToken) {
    return undefined;
  }
  try {
    return new URL(assetUrl).origin === new URL(apiBase).origin ? effectiveToken : undefined;
  } catch {
    return undefined;
  }
}

function normalizeArchiveEntry(entry: string, archiveName: string): string {
  if (
    entry.startsWith('/') ||
    entry.startsWith('\\') ||
    /^[A-Za-z]:/.test(entry) ||
    entry.includes('\\') ||
    entry.includes('\0')
  ) {
    throw new Error(`Refusing unsafe archive entry "${entry}" in "${archiveName}"`);
  }
  const stripped = entry.replace(/^(?:\.\/)+/, '').replace(/\/+$/, '');
  if (stripped === '' || stripped === '.') {
    // Benign root directory entry (e.g. "./" or ".").
    return '';
  }
  const segments = stripped.split('/');
  if (segments.some((s) => s === '' || s === '.' || s === '..')) {
    throw new Error(`Refusing unsafe archive entry "${entry}" in "${archiveName}"`);
  }
  return stripped;
}

// Pure-Node ZIP Central Directory extractor supporting Stored (0) and Deflate (8).
// Works identically on Linux, macOS, and Windows without shelling out to PowerShell or unzip,
// validates every entry against traversal/backslashes/symlinks/duplicates, and checks CRC-32.
export function extractFileFromZipBuffer(
  zipBuf: Buffer,
  binName: string,
  archiveName = 'archive.zip',
): Buffer {
  const minEocdOffset = Math.max(0, zipBuf.length - 65557);
  let eocdOffset = -1;
  for (let i = zipBuf.length - 22; i >= minEocdOffset; i--) {
    if (zipBuf.readUInt32LE(i) === ZIP_EOCD_SIG) {
      const commentLen = zipBuf.readUInt16LE(i + 20);
      if (i + 22 + commentLen === zipBuf.length) {
        eocdOffset = i;
        break;
      }
    }
  }
  if (eocdOffset === -1) {
    throw new Error(`Invalid ZIP archive "${archiveName}": missing End of Central Directory`);
  }

  const diskNum = zipBuf.readUInt16LE(eocdOffset + 4);
  const cdDisk = zipBuf.readUInt16LE(eocdOffset + 6);
  const diskEntries = zipBuf.readUInt16LE(eocdOffset + 8);
  const entryCount = zipBuf.readUInt16LE(eocdOffset + 10);
  const cdSize = zipBuf.readUInt32LE(eocdOffset + 12);
  const cdOffset = zipBuf.readUInt32LE(eocdOffset + 16);
  if (
    diskNum !== 0 ||
    cdDisk !== 0 ||
    diskEntries !== entryCount ||
    entryCount === 0xffff ||
    cdSize === 0xffffffff ||
    cdOffset === 0xffffffff
  ) {
    throw new Error(`Unsupported multi-disk or ZIP64 archive "${archiveName}"`);
  }
  if (cdOffset + cdSize > eocdOffset) {
    throw new Error(`Corrupt ZIP archive "${archiveName}": central directory out of bounds`);
  }

  interface ZipMatch {
    method: number;
    crc: number;
    compressedSize: number;
    uncompressedSize: number;
    localHeaderOffset: number;
    name: string;
  }

  let match: ZipMatch | null = null;
  const binLower = binName.toLowerCase();
  let seenCaseMatch = false;
  let offset = cdOffset;

  for (let i = 0; i < entryCount; i++) {
    if (offset + 46 > cdOffset + cdSize || zipBuf.readUInt32LE(offset) !== ZIP_CD_SIG) {
      throw new Error(`Corrupt ZIP archive "${archiveName}": invalid central directory header`);
    }
    const versionMadeBy = zipBuf.readUInt16LE(offset + 4);
    const flags = zipBuf.readUInt16LE(offset + 8);
    const method = zipBuf.readUInt16LE(offset + 10);
    const crc = zipBuf.readUInt32LE(offset + 16);
    const compressedSize = zipBuf.readUInt32LE(offset + 20);
    const uncompressedSize = zipBuf.readUInt32LE(offset + 24);
    const nameLen = zipBuf.readUInt16LE(offset + 28);
    const extraLen = zipBuf.readUInt16LE(offset + 30);
    const commentLen = zipBuf.readUInt16LE(offset + 32);
    const extAttrs = zipBuf.readUInt32LE(offset + 38);
    const localHeaderOffset = zipBuf.readUInt32LE(offset + 42);

    const headerEnd = offset + 46 + nameLen + extraLen + commentLen;
    if (headerEnd > cdOffset + cdSize) {
      throw new Error(`Corrupt ZIP archive "${archiveName}": truncated central directory entry`);
    }
    const rawName = zipBuf.subarray(offset + 46, offset + 46 + nameLen).toString('utf8');
    offset = headerEnd;

    if ((flags & 0x1) !== 0) {
      throw new Error(`Refusing encrypted ZIP entry "${rawName}" in "${archiveName}"`);
    }

    // Reject Unix/macOS symlinks and special non-regular/non-dir files (e.g. FIFO/device/socket).
    const hostCreator = versionMadeBy >> 8;
    const unixModeType = (extAttrs >>> 16) & 0xf000;
    if (unixModeType === 0xa000) {
      throw new Error(`Refusing symlink entry "${rawName}" in "${archiveName}"`);
    }
    if (
      (hostCreator === 3 || hostCreator === 19) &&
      unixModeType !== 0 &&
      unixModeType !== 0x8000 &&
      unixModeType !== 0x4000
    ) {
      throw new Error(`Refusing non-regular entry "${rawName}" in "${archiveName}"`);
    }

    const isDosDir = (hostCreator === 0 || hostCreator === 10) && (extAttrs & 0x10) !== 0;
    const isDir = rawName.endsWith('/') || unixModeType === 0x4000 || isDosDir;
    const normalized = normalizeArchiveEntry(rawName, archiveName);
    if (normalized === '') {
      continue;
    }

    if (normalized.toLowerCase() === binLower) {
      if (isDir) {
        throw new Error(`Refusing non-regular-file "${rawName}" in "${archiveName}"`);
      }
      if (seenCaseMatch) {
        throw new Error(`Refusing duplicate or case-colliding "${binName}" entries in "${archiveName}"`);
      }
      seenCaseMatch = true;
      if (normalized === binName) {
        if (
          compressedSize === 0xffffffff ||
          uncompressedSize === 0xffffffff ||
          localHeaderOffset === 0xffffffff
        ) {
          throw new Error(`Unsupported ZIP64 entry "${rawName}" in "${archiveName}"`);
        }
        if (uncompressedSize > MAX_EXTRACTED_BINARY_BYTES) {
          throw new Error(`Refusing oversized ZIP entry "${rawName}" (${uncompressedSize} bytes)`);
        }
        match = {
          method,
          crc,
          compressedSize,
          uncompressedSize,
          localHeaderOffset,
          name: rawName,
        };
      }
    }
  }

  if (!match) {
    throw new Error(`Archive "${archiveName}" does not contain "${binName}"`);
  }

  const lfh = match.localHeaderOffset;
  if (lfh + 30 > cdOffset || zipBuf.readUInt32LE(lfh) !== ZIP_LFH_SIG) {
    throw new Error(`Corrupt ZIP archive "${archiveName}": invalid local file header`);
  }
  const lfhNameLen = zipBuf.readUInt16LE(lfh + 26);
  const lfhExtraLen = zipBuf.readUInt16LE(lfh + 28);
  const dataStart = lfh + 30 + lfhNameLen + lfhExtraLen;
  const dataEnd = dataStart + match.compressedSize;
  if (dataEnd > cdOffset) {
    throw new Error(`Corrupt ZIP archive "${archiveName}": entry data out of bounds`);
  }

  const compressed = zipBuf.subarray(dataStart, dataEnd);
  let extracted: Buffer;
  if (match.method === 0) {
    extracted = Buffer.from(compressed);
  } else if (match.method === 8) {
    extracted = zlib.inflateRawSync(compressed, { maxOutputLength: MAX_EXTRACTED_BINARY_BYTES });
  } else {
    throw new Error(
      `Unsupported ZIP compression method ${match.method} for "${match.name}" in "${archiveName}"`,
    );
  }

  if (extracted.length !== match.uncompressedSize) {
    throw new Error(
      `Corrupt ZIP entry "${match.name}": expected ${match.uncompressedSize} bytes, got ${extracted.length}`,
    );
  }
  const actualCrc = zlib.crc32(extracted) >>> 0;
  if (actualCrc !== match.crc >>> 0) {
    throw new Error(
      `CRC-32 mismatch for ZIP entry "${match.name}": expected ${match.crc.toString(16)}, got ${actualCrc.toString(16)}`,
    );
  }
  return extracted;
}

async function extractBinaryFromArchive(
  archiveBytes: Buffer,
  archiveName: string,
  archiveExt: 'tar.gz' | 'zip',
  stageDir: string,
  binName: string,
  env: NodeJS.ProcessEnv,
): Promise<string> {
  if (archiveExt === 'zip') {
    const binBuf = extractFileFromZipBuffer(archiveBytes, binName, archiveName);
    const outPath = path.join(stageDir, binName);
    fs.writeFileSync(outPath, binBuf, { mode: 0o755 });
    return outPath;
  }

  const archivePath = path.join(stageDir, archiveName);
  const extractDir = path.join(stageDir, 'extract');
  fs.mkdirSync(extractDir, { recursive: true });
  fs.writeFileSync(archivePath, archiveBytes);

  // Inspect verbose listing first so symlinks, hardlinks, devices, and FIFOs anywhere in the
  // archive are refused before extraction (both GNU tar and BSD tar start lines with mode char).
  const verboseRes = await execCommand('tar', ['-tvzf', archivePath], { env });
  if (verboseRes.exitCode !== 0) {
    throw new Error(`Failed to inspect tar archive "${archiveName}": ${verboseRes.stderr.trim()}`);
  }
  for (const rawLine of verboseRes.stdout.split(/\r?\n/)) {
    const line = rawLine.trimStart();
    if (!line) {
      continue;
    }
    const typeChar = line[0];
    if (typeChar !== '-' && typeChar !== 'd') {
      throw new Error(
        `Refusing non-regular tar entry (type "${typeChar}") in "${archiveName}": ${sanitizeLogValue(line.slice(0, 120))}`,
      );
    }
  }

  const listRes = await execCommand('tar', ['-tzf', archivePath], { env });
  if (listRes.exitCode !== 0) {
    throw new Error(`Failed to list tar archive "${archiveName}": ${listRes.stderr.trim()}`);
  }
  const entries = listRes.stdout
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  let targetMember: string | null = null;
  for (const entry of entries) {
    const normalized = normalizeArchiveEntry(entry, archiveName);
    if (normalized === '') {
      continue;
    }
    if (normalized === binName) {
      if (targetMember !== null) {
        throw new Error(`Refusing duplicate "${binName}" entries in "${archiveName}"`);
      }
      targetMember = entry;
    }
  }
  if (!targetMember) {
    throw new Error(`Archive "${archiveName}" does not contain "${binName}"`);
  }

  const extRes = await execCommand(
    'tar',
    ['-xzf', archivePath, '-C', extractDir, '--', targetMember],
    { env },
  );
  if (extRes.exitCode !== 0) {
    throw new Error(`Failed to extract "${targetMember}": ${extRes.stderr.trim()}`);
  }

  const candidate = path.join(extractDir, binName);
  let st: fs.Stats;
  try {
    st = fs.lstatSync(candidate);
  } catch {
    throw new Error(`Extracted archive "${archiveName}" does not contain "${binName}" at root`);
  }
  if (!st.isFile() || st.isSymbolicLink()) {
    throw new Error(`Refusing non-regular-file "${binName}" extracted from "${archiveName}"`);
  }
  return candidate;
}

async function probeSemrelVersion(
  explicitPath: string,
  cwd: string | undefined,
  env: NodeJS.ProcessEnv,
): Promise<string> {
  const first = await execCommand(explicitPath, ['--version'], { cwd, env });
  if (first.exitCode === 0) {
    const rawOut = first.stdout.trim();
    return rawOut.replace(/^semrel\s+version\s+/i, '').trim() || rawOut;
  }

  // semrel 0.7.0 calls repository.Open() in main() before Cobra processes --version,
  // so setup-only before actions/checkout (or outside a Git repo) fails in cwd.
  // Retry inside an ephemeral empty Git repository to read the real version string.
  const combinedErr = `${first.stderr} ${first.stdout}`;
  if (/could not find \.git|could not open repository/i.test(combinedErr)) {
    const probeBase = env.RUNNER_TEMP || os.tmpdir();
    const probeDir = fs.mkdtempSync(path.join(probeBase, 'semrel-probe-'));
    try {
      const initRes = await execCommand('git', ['init', '-q'], { cwd: probeDir, env });
      if (initRes.exitCode === 0) {
        const retry = await execCommand(explicitPath, ['--version'], { cwd: probeDir, env });
        if (retry.exitCode === 0) {
          const rawOut = retry.stdout.trim();
          return rawOut.replace(/^semrel\s+version\s+/i, '').trim() || rawOut;
        }
      }
    } finally {
      fs.rmSync(probeDir, { recursive: true, force: true });
    }
  }

  throw new Error(
    `Failed to run "${explicitPath} --version" (exit ${first.exitCode}): ${first.stderr.trim() || first.stdout.trim()}`,
  );
}

export async function resolveAndInstallSemrel(
  options: InstallSemrelOptions,
): Promise<InstalledBinary> {
  const env = options.env ?? process.env;
  const platform = options.platform ?? process.platform;
  const arch = options.arch ?? process.arch;
  const stream = options.logStream ?? process.stdout;
  const baseDir = options.workspaceDir || env.GITHUB_WORKSPACE || process.cwd();

  if (options.semrelPathInput && options.semrelPathInput.trim() !== '') {
    const raw = options.semrelPathInput.trim();
    const explicitPath = path.isAbsolute(raw) ? path.normalize(raw) : path.resolve(baseDir, raw);
    assertExecutableFile(explicitPath, 'semrel-path');
    const parsedVer = await probeSemrelVersion(explicitPath, options.cwd, env);
    addPath(path.dirname(explicitPath), env, platform);
    info(
      `Using pre-installed semrel ${sanitizeLogValue(parsedVer)} at ${sanitizeLogValue(explicitPath)}`,
      stream,
    );
    return { version: parsedVer, binPath: explicitPath };
  }

  const target = mapPlatform(platform, arch);
  const binName = `semrel${target.binExt}`;
  const reqRaw = options.version.trim();
  const isLatest = reqRaw === '' || reqRaw.toLowerCase() === 'latest';

  if (!isLatest) {
    const key = cacheKeyForTag(reqRaw);
    const cachedBin = path.join(resolveToolCacheDir(env, 'semrel', key, target.nodeArch), binName);
    if (isRegularFile(cachedBin)) {
      addPath(path.dirname(cachedBin), env, platform);
      info(`Found cached semrel ${reqRaw} in tool cache (${cachedBin})`, stream);
      return { version: reqRaw, binPath: cachedBin };
    }
  }

  const hasExplicitApi = Boolean(options.apiBaseUrl && options.apiBaseUrl.trim() !== '');
  const apiBase = (hasExplicitApi ? options.apiBaseUrl! : DEFAULT_RELEASE_API_URL).replace(
    /\/+$/,
    '',
  );
  const effectiveToken = shouldAttachTokenToReleaseApi(apiBase, hasExplicitApi, env)
    ? options.token
    : undefined;
  const repository = assertValidRepository(options.repository ?? 'greatliontech/semrel');

  const release = isLatest
    ? await fetchLatestStableRelease(apiBase, repository, effectiveToken)
    : await fetchTaggedRelease(apiBase, repository, reqRaw, effectiveToken);

  const resolvedTag = assertSafeTagName(release.tag_name);
  const key = cacheKeyForTag(resolvedTag);
  const destDir = resolveToolCacheDir(env, 'semrel', key, target.nodeArch);
  const destBin = path.join(destDir, binName);
  if (isRegularFile(destBin)) {
    addPath(destDir, env, platform);
    info(`Found cached semrel ${resolvedTag} in tool cache (${destBin})`, stream);
    return { version: resolvedTag, binPath: destBin };
  }

  const rawBinAssetName = `semrel-${target.goOs}-${target.goArch}${target.binExt}`;
  const archiveAssetName = `semrel_${target.goreleaserOs}_${target.goreleaserArch}.${target.archiveExt}`;
  const verNoV = resolvedTag.startsWith('v') ? resolvedTag.slice(1) : resolvedTag;
  const goreleaserChecksumsName = `semrel_${verNoV}_checksums.txt`;

  const rawBinAsset = release.assets.find((a) => a.name === rawBinAssetName);
  const archiveAsset = release.assets.find((a) => a.name === archiveAssetName);

  const isRaw = rawBinAsset !== undefined;
  const selectedAsset = rawBinAsset ?? archiveAsset;
  if (!selectedAsset) {
    throw new Error(
      `Release ${resolvedTag} in ${repository} contains neither "${rawBinAssetName}" nor "${archiveAssetName}"`,
    );
  }

  const checksumAsset = isRaw
    ? release.assets.find((a) => a.name === 'checksums.txt')
    : release.assets.find((a) => a.name === goreleaserChecksumsName) ??
      release.assets.find((a) => a.name === 'checksums.txt');
  if (!checksumAsset) {
    throw new Error(
      `Release ${resolvedTag} in ${repository} does not contain a checksums file; refusing unverified binary install`,
    );
  }

  info(`Downloading semrel ${resolvedTag} (${selectedAsset.name})...`, stream);
  const [checksumRes, assetRes] = await Promise.all([
    requestGitHub(
      'GET',
      checksumAsset.url,
      tokenForAssetUrl(checksumAsset.url, apiBase, effectiveToken),
      { accept: 'application/octet-stream', timeoutMs: 120_000 },
    ),
    requestGitHub(
      'GET',
      selectedAsset.url,
      tokenForAssetUrl(selectedAsset.url, apiBase, effectiveToken),
      { accept: 'application/octet-stream', timeoutMs: 300_000 },
    ),
  ]);

  const checksums = parseChecksums(checksumRes.body.toString('utf8'));
  const expectedSha = lookupChecksum(checksums, selectedAsset.name);
  if (!expectedSha) {
    throw new Error(
      `${checksumAsset.name} in release ${resolvedTag} has no entry for "${selectedAsset.name}"`,
    );
  }
  const actualSha = sha256Buffer(assetRes.body);
  if (actualSha !== expectedSha) {
    throw new Error(
      `SHA-256 mismatch for ${selectedAsset.name} (${resolvedTag}): expected ${expectedSha}, got ${actualSha}`,
    );
  }

  const stageBase = env.RUNNER_TEMP || os.tmpdir();
  const stageDir = fs.mkdtempSync(path.join(stageBase, 'semrel-install-'));
  try {
    let stagedBin: string;
    if (isRaw) {
      stagedBin = path.join(stageDir, binName);
      fs.writeFileSync(stagedBin, assetRes.body, { mode: 0o755 });
    } else {
      stagedBin = await extractBinaryFromArchive(
        assetRes.body,
        selectedAsset.name,
        target.archiveExt,
        stageDir,
        binName,
        env,
      );
    }
    atomicInstallBinary(stagedBin, destDir, destBin, binName);
  } finally {
    fs.rmSync(stageDir, { recursive: true, force: true });
  }

  addPath(destDir, env, platform);
  info(
    `Installed and verified semrel ${resolvedTag} (sha256:${actualSha.slice(0, 12)}...)`,
    stream,
  );
  return { version: resolvedTag, binPath: destBin };
}

export async function resolveAndInstallGitsign(
  options: InstallGitsignOptions,
): Promise<InstalledBinary> {
  const env = options.env ?? process.env;
  const platform = options.platform ?? process.platform;
  const arch = options.arch ?? process.arch;
  const stream = options.logStream ?? process.stdout;
  const baseDir = options.workspaceDir || env.GITHUB_WORKSPACE || process.cwd();

  if (options.gitsignPathInput && options.gitsignPathInput.trim() !== '') {
    const raw = options.gitsignPathInput.trim();
    const explicitPath = path.isAbsolute(raw) ? path.normalize(raw) : path.resolve(baseDir, raw);
    assertExecutableFile(explicitPath, 'gitsign-path');
    addPath(path.dirname(explicitPath), env, platform);
    info(`Using pre-installed gitsign at ${sanitizeLogValue(explicitPath)}`, stream);
    return { version: 'custom', binPath: explicitPath };
  }

  const target = mapPlatform(platform, arch);
  const binName = `gitsign${target.binExt}`;
  const reqTag = assertSafeTagName(options.version.trim() || 'v0.18.0');
  const key = cacheKeyForTag(reqTag);
  const destDir = resolveToolCacheDir(env, 'gitsign', key, target.nodeArch);
  const destBin = path.join(destDir, binName);
  if (isRegularFile(destBin)) {
    addPath(destDir, env, platform);
    info(`Found cached gitsign ${reqTag} in tool cache (${destBin})`, stream);
    return { version: reqTag, binPath: destBin };
  }

  const hasExplicitApi = Boolean(options.apiBaseUrl && options.apiBaseUrl.trim() !== '');
  const apiBase = (hasExplicitApi ? options.apiBaseUrl! : DEFAULT_RELEASE_API_URL).replace(
    /\/+$/,
    '',
  );
  const effectiveToken = shouldAttachTokenToReleaseApi(apiBase, hasExplicitApi, env)
    ? options.token
    : undefined;
  const repository = assertValidRepository(options.repository ?? 'sigstore/gitsign');

  const release = await fetchTaggedRelease(apiBase, repository, reqTag, effectiveToken);
  const resolvedTag = assertSafeTagName(release.tag_name);
  const verNoV = resolvedTag.startsWith('v') ? resolvedTag.slice(1) : resolvedTag;
  const assetName = `gitsign_${verNoV}_${target.goOs}_${target.goArch}${target.binExt}`;
  const asset = release.assets.find((a) => a.name === assetName);
  if (!asset) {
    throw new Error(`Release ${resolvedTag} in ${repository} does not contain "${assetName}"`);
  }
  const preferredSums = target.goOs === 'darwin' ? 'checksums-darwin.txt' : 'checksums.txt';
  const checksumAsset =
    release.assets.find((a) => a.name === preferredSums) ??
    release.assets.find((a) => a.name === 'checksums.txt');
  if (!checksumAsset) {
    throw new Error(
      `Release ${resolvedTag} in ${repository} does not contain "${preferredSums}"; refusing unverified gitsign install`,
    );
  }

  info(`Downloading gitsign ${resolvedTag} (${asset.name})...`, stream);
  const [checksumRes, binRes] = await Promise.all([
    requestGitHub(
      'GET',
      checksumAsset.url,
      tokenForAssetUrl(checksumAsset.url, apiBase, effectiveToken),
      { accept: 'application/octet-stream', timeoutMs: 120_000 },
    ),
    requestGitHub(
      'GET',
      asset.url,
      tokenForAssetUrl(asset.url, apiBase, effectiveToken),
      { accept: 'application/octet-stream', timeoutMs: 300_000 },
    ),
  ]);

  const checksums = parseChecksums(checksumRes.body.toString('utf8'));
  const expectedSha = lookupChecksum(checksums, asset.name);
  if (!expectedSha) {
    throw new Error(
      `${checksumAsset.name} in release ${resolvedTag} has no entry for "${asset.name}"`,
    );
  }
  const actualSha = sha256Buffer(binRes.body);
  if (actualSha !== expectedSha) {
    throw new Error(
      `SHA-256 mismatch for ${asset.name} (${resolvedTag}): expected ${expectedSha}, got ${actualSha}`,
    );
  }

  const stageBase = env.RUNNER_TEMP || os.tmpdir();
  const stageDir = fs.mkdtempSync(path.join(stageBase, 'gitsign-install-'));
  try {
    const stagedBin = path.join(stageDir, binName);
    fs.writeFileSync(stagedBin, binRes.body, { mode: 0o755 });
    atomicInstallBinary(stagedBin, destDir, destBin, binName);
  } finally {
    fs.rmSync(stageDir, { recursive: true, force: true });
  }

  addPath(destDir, env, platform);
  info(
    `Installed and verified gitsign ${resolvedTag} (sha256:${actualSha.slice(0, 12)}...)`,
    stream,
  );
  return { version: resolvedTag, binPath: destBin };
}
