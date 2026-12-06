import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import { Writable } from 'node:stream';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import * as zlib from 'node:zlib';

import { createGitsignAnnotatedTag, pushTagWithToken } from '../out/git.js';
import { upsertFloatingTagRef } from '../out/github.js';
import { requestGitHub } from '../out/http.js';
import { mapPlatform, resolveAndInstallGitsign, resolveAndInstallSemrel } from '../out/install.js';
import { isSemrelAnnotatedTagSafe, runAction } from '../out/runner.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BUNDLE_PATH = path.resolve(__dirname, '../dist/index.js');

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function parseGitHubOutput(filePath) {
  const text = fs.readFileSync(filePath, 'utf8');
  const lines = text.split(/\r?\n/);
  const result = {};
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line) continue;
    const delimIdx = line.indexOf('<<');
    if (delimIdx === -1) {
      const eq = line.indexOf('=');
      result[line.slice(0, eq)] = line.slice(eq + 1);
      continue;
    }
    const key = line.slice(0, delimIdx);
    const delim = line.slice(delimIdx + 2);
    const body = [];
    i++;
    while (i < lines.length && lines[i] !== delim) {
      body.push(lines[i]);
      i++;
    }
    result[key] = body.join('\n');
  }
  return result;
}

// On Windows (Node 20.12+ / 22+ / 24+, CVE-2024-27980), child_process.spawn(..., { shell: false })
// rejects .cmd/.bat wrappers with EINVAL. Compile a tiny native .exe shim using .NET csc.exe so
// production code keeps shell: false.
function makeFakeExecutable(dir, baseName, jsBody) {
  const scriptPath = path.join(dir, `${baseName}.impl.mjs`);
  fs.writeFileSync(scriptPath, jsBody, 'utf8');
  if (process.platform === 'win32') {
    const csPath = path.join(dir, `${baseName}.shim.cs`);
    const exePath = path.join(dir, `${baseName}.exe`);
    const esc = (s) => s.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
    const cs = `
using System;
using System.Diagnostics;
using System.Text;
class Shim {
  static string Quote(string a) {
    if (a.Length == 0) return "\\"\\"";
    bool need = false;
    foreach (char c in a) if (c == ' ' || c == '\\t' || c == '"') { need = true; break; }
    if (!need) return a;
    var sb = new StringBuilder();
    sb.Append('"');
    int bs = 0;
    foreach (char c in a) {
      if (c == '\\\\') bs++;
      else if (c == '"') { sb.Append('\\\\', bs * 2 + 1); sb.Append('"'); bs = 0; }
      else { sb.Append('\\\\', bs); sb.Append(c); bs = 0; }
    }
    sb.Append('\\\\', bs * 2);
    sb.Append('"');
    return sb.ToString();
  }
  static int Main(string[] args) {
    var sb = new StringBuilder();
    sb.Append(Quote("${esc(scriptPath)}"));
    foreach (string a in args) { sb.Append(' '); sb.Append(Quote(a)); }
    var psi = new ProcessStartInfo("${esc(process.execPath)}", sb.ToString());
    psi.UseShellExecute = false;
    using (var p = Process.Start(psi)) {
      p.WaitForExit();
      return p.ExitCode;
    }
  }
}
`;
    fs.writeFileSync(csPath, cs, 'utf8');
    const csc = path.join(
      process.env.WINDIR || 'C:\\Windows',
      'Microsoft.NET',
      'Framework64',
      'v4.0.30319',
      'csc.exe',
    );
    execFileSync(csc, ['/nologo', '/target:exe', `/out:${exePath}`, csPath]);
    return exePath;
  }
  const shPath = path.join(dir, baseName);
  fs.writeFileSync(
    shPath,
    `#!/bin/sh\nexec "${process.execPath}" "${scriptPath}" "$@"\n`,
    { encoding: 'utf8', mode: 0o755 },
  );
  fs.chmodSync(shPath, 0o755);
  return shPath;
}

function createTarGz(outPath, srcDir, members) {
  execFileSync('tar', ['-czf', outPath, '-C', srcDir, ...members]);
  return fs.readFileSync(outPath);
}

function buildZipBuffer(entries) {
  const localParts = [];
  const cdParts = [];
  let offset = 0;
  for (const e of entries) {
    const nameBuf = Buffer.from(e.name, 'utf8');
    const raw = Buffer.isBuffer(e.data) ? e.data : Buffer.from(e.data, 'utf8');
    const comp = zlib.deflateRawSync(raw);
    const crc = zlib.crc32(raw) >>> 0;
    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(8, 8);
    lfh.writeUInt32LE(crc, 14);
    lfh.writeUInt32LE(comp.length, 18);
    lfh.writeUInt32LE(raw.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    localParts.push(lfh, nameBuf, comp);

    const cd = Buffer.alloc(46);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE((3 << 8) | 20, 4);
    cd.writeUInt16LE(20, 6);
    cd.writeUInt16LE(8, 10);
    cd.writeUInt32LE(crc, 16);
    cd.writeUInt32LE(comp.length, 20);
    cd.writeUInt32LE(raw.length, 24);
    cd.writeUInt16LE(nameBuf.length, 28);
    cd.writeUInt32LE((0o100755 << 16) >>> 0, 38);
    cd.writeUInt32LE(offset, 42);
    cdParts.push(cd, nameBuf);
    offset += lfh.length + nameBuf.length + comp.length;
  }
  const cdBuf = Buffer.concat(cdParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...localParts, cdBuf, eocd]);
}

async function withServer(handler, fn) {
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) {
      chunks.push(chunk);
    }
    await handler(req, res, Buffer.concat(chunks));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  try {
    return await fn(baseUrl);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

function initGitRepo(repoDir) {
  execFileSync('git', ['init', '-b', 'main'], { cwd: repoDir });
  execFileSync('git', ['config', 'user.name', 'Test User'], { cwd: repoDir });
  execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: repoDir });
  fs.writeFileSync(path.join(repoDir, 'README.md'), 'hello\n', 'utf8');
  execFileSync('git', ['add', 'README.md'], { cwd: repoDir });
  execFileSync('git', ['commit', '-m', 'feat: initial commit'], { cwd: repoDir });
  return execFileSync('git', ['rev-parse', 'HEAD'], { cwd: repoDir, encoding: 'utf8' }).trim();
}

function makeLogCapture() {
  let buf = '';
  const stream = new Writable({
    write(chunk, _enc, cb) {
      buf += chunk.toString('utf8');
      cb();
    },
  });
  return { stream, text: () => buf };
}

describe('release discovery, HTTP guards & checksum verification', () => {
  it('paginates releases, ignores /releases/latest & prereleases, strips auth on cross-origin redirect, and verifies raw binary', async () => {
    const tmp = makeTempDir('semrel-int-raw-');
    try {
      const target = mapPlatform();
      const rawName = `semrel-${target.goOs}-${target.goArch}${target.binExt}`;
      const binBytes = Buffer.from('#!/bin/sh\necho "raw-v0.8.0"\n', 'utf8');
      const sumsBytes = Buffer.from(`${sha256(binBytes)}  ${rawName}\n`, 'utf8');
      const seenAuthOnCdn = [];
      let hitLatestEndpoint = false;

      await withServer(
        (req, res) => {
          seenAuthOnCdn.push(req.headers.authorization ?? null);
          if (req.url === '/cdn/bin') {
            res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
            res.end(binBytes);
            return;
          }
          res.writeHead(404);
          res.end();
        },
        async (cdnBase) => {
          await withServer(
            (req, res) => {
              if (req.url?.includes('/releases/latest')) {
                hitLatestEndpoint = true;
                res.writeHead(500);
                res.end('should not query /releases/latest');
                return;
              }
              if (req.url === '/repos/greatliontech/semrel/releases?per_page=100') {
                assert.equal(req.headers.authorization, 'Bearer secret-dl-token');
                res.writeHead(200, {
                  'Content-Type': 'application/json',
                  Link: `<http://${req.headers.host}/repos/greatliontech/semrel/releases?page=2>; rel="next"`,
                });
                res.end(
                  JSON.stringify([
                    { tag_name: '0.7.0', draft: false, prerelease: false, assets: [] },
                    { tag_name: 'v1.0.0-rc.1', draft: false, prerelease: true, assets: [] },
                    { tag_name: 'v2.0.0', draft: true, prerelease: false, assets: [] },
                  ]),
                );
                return;
              }
              if (req.url === '/repos/greatliontech/semrel/releases?page=2') {
                const origin = `http://${req.headers.host}`;
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(
                  JSON.stringify([
                    { tag_name: '0.8.0', draft: false, prerelease: false, assets: [] },
                    {
                      tag_name: 'v0.8.0',
                      draft: false,
                      prerelease: false,
                      assets: [
                        { name: rawName, url: `${origin}/assets/bin` },
                        { name: 'checksums.txt', url: `${origin}/assets/sums` },
                      ],
                    },
                  ]),
                );
                return;
              }
              if (req.url === '/assets/sums') {
                res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
                res.end(sumsBytes);
                return;
              }
              if (req.url === '/assets/bin') {
                res.writeHead(302, { Location: `${cdnBase}/cdn/bin` });
                res.end();
                return;
              }
              res.writeHead(404);
              res.end();
            },
            async (apiBase) => {
              const env = {
                ...process.env,
                RUNNER_TOOL_CACHE: path.join(tmp, 'cache'),
                RUNNER_TEMP: path.join(tmp, 'temp'),
                GITHUB_PATH: path.join(tmp, 'github_path'),
              };
              fs.mkdirSync(env.RUNNER_TEMP, { recursive: true });
              const log = makeLogCapture();

              const installed = await resolveAndInstallSemrel({
                version: 'latest',
                token: 'secret-dl-token',
                apiBaseUrl: apiBase,
                env,
                logStream: log.stream,
              });
              assert.equal(hitLatestEndpoint, false);
              assert.equal(installed.version, 'v0.8.0');
              assert.deepEqual(fs.readFileSync(installed.binPath), binBytes);
              assert.deepEqual(seenAuthOnCdn, [null]);

              // Second call with explicit version hits tool cache without HTTP.
              const cached = await resolveAndInstallSemrel({
                version: 'v0.8.0',
                apiBaseUrl: 'http://127.0.0.1:1',
                env,
                logStream: log.stream,
              });
              assert.equal(cached.binPath, installed.binPath);
            },
          );
        },
      );
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('fails closed when release pagination exceeds 10 pages', async () => {
    const tmp = makeTempDir('semrel-int-pages-');
    try {
      let pageCount = 0;
      await withServer(
        (req, res) => {
          pageCount++;
          res.writeHead(200, {
            'Content-Type': 'application/json',
            Link: `<http://${req.headers.host}/repos/greatliontech/semrel/releases?page=${pageCount + 1}>; rel="next"`,
          });
          res.end(JSON.stringify([{ tag_name: `v0.0.${pageCount}`, assets: [] }]));
        },
        async (apiBase) => {
          await assert.rejects(
            () =>
              resolveAndInstallSemrel({
                version: 'latest',
                apiBaseUrl: apiBase,
                env: { ...process.env, RUNNER_TOOL_CACHE: path.join(tmp, 'c'), RUNNER_TEMP: tmp },
                logStream: makeLogCapture().stream,
              }),
            /exceeded 10 pages/,
          );
          assert.equal(pageCount, 10);
        },
      );
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('rejects POST/PATCH redirects, redirect loops >5, and redacts query params in HTTP errors', async () => {
    await withServer(
      (req, res) => {
        if (req.url === '/loop') {
          res.writeHead(302, { Location: '/loop' });
          res.end();
          return;
        }
        if (req.url === '/post-redir') {
          res.writeHead(307, { Location: '/other' });
          res.end();
          return;
        }
        if (req.url?.startsWith('/signed')) {
          res.writeHead(403, { 'Content-Type': 'text/plain' });
          res.end('denied');
          return;
        }
        res.writeHead(404);
        res.end();
      },
      async (apiBase) => {
        await assert.rejects(() => requestGitHub('GET', `${apiBase}/loop`, undefined), /Exceeded 5 HTTP redirects/);
        await assert.rejects(() => requestGitHub('POST', `${apiBase}/post-redir`, 't'), /Refusing HTTP 307 redirect on POST/);
        await assert.rejects(() => requestGitHub('PATCH', `${apiBase}/post-redir`, 't'), /Refusing HTTP 307 redirect on PATCH/);
        await assert.rejects(
          () => requestGitHub('GET', `${apiBase}/signed?sig=TOPSECRET`, undefined),
          (err) => {
            assert.match(err.message, /HTTP 403/);
            assert.equal(err.message.includes('TOPSECRET'), false);
            return true;
          },
        );
      },
    );
  });

  it('rejects explicit tag mismatch for both semrel and gitsign without poisoning cache', async () => {
    const tmp = makeTempDir('semrel-int-mismatch-');
    try {
      await withServer(
        (_req, res) => {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ tag_name: 'v9.9.9', assets: [] }));
        },
        async (apiBase) => {
          const env = { ...process.env, RUNNER_TOOL_CACHE: path.join(tmp, 'cache'), RUNNER_TEMP: tmp };
          await assert.rejects(
            () =>
              resolveAndInstallSemrel({
                version: '0.7.0',
                apiBaseUrl: apiBase,
                env,
                logStream: makeLogCapture().stream,
              }),
            /mismatched tag "v9.9.9"/,
          );
          await assert.rejects(
            () =>
              resolveAndInstallGitsign({
                version: 'v0.18.0',
                apiBaseUrl: apiBase,
                env,
                logStream: makeLogCapture().stream,
              }),
            /mismatched tag "v9.9.9"/,
          );
          assert.equal(fs.existsSync(env.RUNNER_TOOL_CACHE), false);
        },
      );
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('extracts GoReleaser archives (both tar.gz and cross-platform win32 zip) and fails closed on mismatch or non-target symlinks', async () => {
    const tmp = makeTempDir('semrel-int-arc-');
    try {
      // Cross-platform win32 ZIP test runs on ALL host OSes via pure-Node extractor.
      const zipPayload = Buffer.from('fake-windows-semrel-exe', 'utf8');
      const zipBytes = buildZipBuffer([
        { name: 'README.md', data: 'extra file' },
        { name: 'semrel.exe', data: zipPayload },
      ]);
      const zipSums = Buffer.from(`${sha256(zipBytes)}  semrel_Windows_x86_64.zip\n`, 'utf8');

      await withServer(
        (req, res) => {
          const origin = `http://${req.headers.host}`;
          if (req.url === '/repos/greatliontech/semrel/releases/tags/0.7.0') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                tag_name: '0.7.0',
                assets: [
                  { name: 'semrel_Windows_x86_64.zip', url: `${origin}/zip` },
                  { name: 'semrel_0.7.0_checksums.txt', url: `${origin}/sums` },
                ],
              }),
            );
            return;
          }
          res.writeHead(200);
          res.end(req.url === '/zip' ? zipBytes : zipSums);
        },
        async (apiBase) => {
          const envZip = {
            ...process.env,
            RUNNER_TOOL_CACHE: path.join(tmp, 'cache-zip'),
            RUNNER_TEMP: path.join(tmp, 'temp-zip'),
          };
          fs.mkdirSync(envZip.RUNNER_TEMP, { recursive: true });
          const installed = await resolveAndInstallSemrel({
            version: '0.7.0',
            platform: 'win32',
            arch: 'x64',
            apiBaseUrl: apiBase,
            env: envZip,
            logStream: makeLogCapture().stream,
          });
          assert.deepEqual(fs.readFileSync(installed.binPath), zipPayload);
          // Only semrel.exe is installed; extra README.md is excluded.
          assert.deepEqual(fs.readdirSync(path.dirname(installed.binPath)), ['semrel.exe']);
        },
      );

      // Native tar.gz + checksum mismatch + non-target symlink rejection on POSIX.
      if (process.platform !== 'win32') {
        const target = mapPlatform();
        const binName = 'semrel';
        const arcName = `semrel_${target.goreleaserOs}_${target.goreleaserArch}.tar.gz`;
        const srcDir = path.join(tmp, 'src');
        fs.mkdirSync(srcDir, { recursive: true });
        const payload = Buffer.from('fake-semrel-binary-payload', 'utf8');
        fs.writeFileSync(path.join(srcDir, binName), payload, { mode: 0o755 });
        fs.writeFileSync(path.join(srcDir, 'README.md'), 'extra file', 'utf8');
        const arcBytes = createTarGz(path.join(tmp, arcName), srcDir, ['.']);
        const goodSums = Buffer.from(`${sha256(arcBytes)}  ${arcName}\n`, 'utf8');
        const badSums = Buffer.from(`${'0'.repeat(64)}  ${arcName}\n`, 'utf8');

        let serveBad = true;
        await withServer(
          (req, res) => {
            const origin = `http://${req.headers.host}`;
            if (req.url === '/repos/greatliontech/semrel/releases/tags/0.7.0') {
              res.writeHead(200, { 'Content-Type': 'application/json' });
              res.end(
                JSON.stringify({
                  tag_name: '0.7.0',
                  assets: [
                    { name: arcName, url: `${origin}/arc` },
                    { name: 'semrel_0.7.0_checksums.txt', url: `${origin}/sums` },
                  ],
                }),
              );
              return;
            }
            res.writeHead(200);
            res.end(req.url === '/arc' ? arcBytes : serveBad ? badSums : goodSums);
          },
          async (apiBase) => {
            const envBad = {
              ...process.env,
              RUNNER_TOOL_CACHE: path.join(tmp, 'cache-bad'),
              RUNNER_TEMP: tmp,
            };
            await assert.rejects(
              () =>
                resolveAndInstallSemrel({
                  version: '0.7.0',
                  apiBaseUrl: apiBase,
                  env: envBad,
                  logStream: makeLogCapture().stream,
                }),
              /SHA-256 mismatch/,
            );
            assert.equal(fs.existsSync(envBad.RUNNER_TOOL_CACHE), false);

            serveBad = false;
            const envGood = {
              ...process.env,
              RUNNER_TOOL_CACHE: path.join(tmp, 'cache-good'),
              RUNNER_TEMP: tmp,
            };
            const installed = await resolveAndInstallSemrel({
              version: '0.7.0',
              apiBaseUrl: apiBase,
              env: envGood,
              logStream: makeLogCapture().stream,
            });
            assert.deepEqual(fs.readFileSync(installed.binPath), payload);
            assert.deepEqual(fs.readdirSync(path.dirname(installed.binPath)), [binName]);

            // Directory occupying destBin must fail (not silently count as installed).
            const envDir = {
              ...process.env,
              RUNNER_TOOL_CACHE: path.join(tmp, 'cache-dir'),
              RUNNER_TEMP: tmp,
            };
            fs.mkdirSync(path.join(envDir.RUNNER_TOOL_CACHE, 'semrel', '0.7.0', target.nodeArch, binName), {
              recursive: true,
            });
            await assert.rejects(() =>
              resolveAndInstallSemrel({
                version: '0.7.0',
                apiBaseUrl: apiBase,
                env: envDir,
                logStream: makeLogCapture().stream,
              }),
            );
          },
        );

        // Non-target symlink anywhere inside tar.gz MUST be refused.
        const symDir = path.join(tmp, 'sym');
        fs.mkdirSync(symDir, { recursive: true });
        fs.writeFileSync(path.join(symDir, binName), payload, { mode: 0o755 });
        fs.symlinkSync('/etc/hosts', path.join(symDir, 'sneaky-link'));
        const symArc = createTarGz(path.join(tmp, 'sym.tar.gz'), symDir, [binName, 'sneaky-link']);
        const symSums = Buffer.from(`${sha256(symArc)}  ${arcName}\n`, 'utf8');
        await withServer(
          (req, res) => {
            const origin = `http://${req.headers.host}`;
            if (req.url === '/repos/greatliontech/semrel/releases/tags/0.7.1') {
              res.writeHead(200, { 'Content-Type': 'application/json' });
              res.end(
                JSON.stringify({
                  tag_name: '0.7.1',
                  assets: [
                    { name: arcName, url: `${origin}/arc` },
                    { name: 'semrel_0.7.1_checksums.txt', url: `${origin}/sums` },
                  ],
                }),
              );
              return;
            }
            res.writeHead(200);
            res.end(req.url === '/arc' ? symArc : symSums);
          },
          async (apiBase) => {
            await assert.rejects(
              () =>
                resolveAndInstallSemrel({
                  version: '0.7.1',
                  apiBaseUrl: apiBase,
                  env: { ...process.env, RUNNER_TOOL_CACHE: path.join(tmp, 'c-sym'), RUNNER_TEMP: tmp },
                  logStream: makeLogCapture().stream,
                }),
              /non-regular tar entry/,
            );
          },
        );
      }
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('installs gitsign using checksums-darwin.txt on macOS and checksums.txt on Linux/Windows and fails closed on mismatch', async () => {
    const tmp = makeTempDir('semrel-int-gs-dl-');
    try {
      const darwinBin = Buffer.from('fake-gitsign-darwin', 'utf8');
      const linuxBin = Buffer.from('fake-gitsign-linux', 'utf8');
      const darwinSums = Buffer.from(`${sha256(darwinBin)}  gitsign_0.18.0_darwin_arm64\n`, 'utf8');
      const linuxSums = Buffer.from(`${sha256(linuxBin)}  gitsign_0.18.0_linux_amd64\n`, 'utf8');
      let corrupt = false;

      await withServer(
        (req, res) => {
          const origin = `http://${req.headers.host}`;
          if (req.url === '/repos/sigstore/gitsign/releases/tags/v0.18.0') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                tag_name: 'v0.18.0',
                assets: [
                  { name: 'gitsign_0.18.0_darwin_arm64', url: `${origin}/darwin` },
                  { name: 'gitsign_0.18.0_linux_amd64', url: `${origin}/linux` },
                  { name: 'checksums-darwin.txt', url: `${origin}/sums-darwin` },
                  { name: 'checksums.txt', url: `${origin}/sums-linux` },
                ],
              }),
            );
            return;
          }
          res.writeHead(200);
          if (req.url === '/darwin') res.end(corrupt ? Buffer.from('bad') : darwinBin);
          else if (req.url === '/linux') res.end(linuxBin);
          else if (req.url === '/sums-darwin') res.end(darwinSums);
          else if (req.url === '/sums-linux') res.end(linuxSums);
          else res.end();
        },
        async (apiBase) => {
          const env = { ...process.env, RUNNER_TOOL_CACHE: path.join(tmp, 'cache'), RUNNER_TEMP: tmp };
          const installedDarwin = await resolveAndInstallGitsign({
            version: 'v0.18.0',
            platform: 'darwin',
            arch: 'arm64',
            apiBaseUrl: apiBase,
            env,
            logStream: makeLogCapture().stream,
          });
          assert.deepEqual(fs.readFileSync(installedDarwin.binPath), darwinBin);

          const installedLinux = await resolveAndInstallGitsign({
            version: 'v0.18.0',
            platform: 'linux',
            arch: 'x64',
            apiBaseUrl: apiBase,
            env,
            logStream: makeLogCapture().stream,
          });
          assert.deepEqual(fs.readFileSync(installedLinux.binPath), linuxBin);

          corrupt = true;
          await assert.rejects(
            () =>
              resolveAndInstallGitsign({
                version: 'v0.18.0',
                platform: 'darwin',
                arch: 'arm64',
                apiBaseUrl: apiBase,
                env: { ...process.env, RUNNER_TOOL_CACHE: path.join(tmp, 'c-bad'), RUNNER_TEMP: tmp },
                logStream: makeLogCapture().stream,
              }),
            /SHA-256 mismatch/,
          );
        },
      );

      if (process.platform !== 'win32') {
        const nonExec = path.join(tmp, 'noexec');
        fs.writeFileSync(nonExec, 'hi', { mode: 0o644 });
        await assert.rejects(
          () => resolveAndInstallGitsign({ version: 'v0.18.0', gitsignPathInput: nonExec }),
          /not executable/,
        );
      }
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('omits token when asset URL points to a third-party origin', async () => {
    const tmp = makeTempDir('semrel-int-origin-');
    try {
      const target = mapPlatform();
      const rawName = `semrel-${target.goOs}-${target.goArch}${target.binExt}`;
      const binBytes = Buffer.from('ok', 'utf8');
      const sumsBytes = Buffer.from(`${sha256(binBytes)}  ${rawName}\n`, 'utf8');
      const thirdPartyAuth = [];

      await withServer(
        (req, res) => {
          thirdPartyAuth.push(req.headers.authorization ?? null);
          res.writeHead(200);
          res.end(req.url === '/sums' ? sumsBytes : binBytes);
        },
        async (otherBase) => {
          await withServer(
            (req, res) => {
              res.writeHead(200, { 'Content-Type': 'application/json' });
              res.end(
                JSON.stringify({
                  tag_name: 'v0.9.0',
                  assets: [
                    { name: rawName, url: `${otherBase}/bin` },
                    { name: 'checksums.txt', url: `${otherBase}/sums` },
                  ],
                }),
              );
            },
            async (apiBase) => {
              await resolveAndInstallSemrel({
                version: 'v0.9.0',
                token: 'top-secret',
                apiBaseUrl: apiBase,
                env: { ...process.env, RUNNER_TOOL_CACHE: path.join(tmp, 'c'), RUNNER_TEMP: tmp },
                logStream: makeLogCapture().stream,
              });
              assert.deepEqual(thirdPartyAuth, [null, null]);
            },
          );
        },
      );
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('exercises GIT_ASKPASS over loopback HTTP and clears persisted http.*.extraheader', async () => {
    const tmp = makeTempDir('semrel-int-askpass-');
    try {
      const repoDir = path.join(tmp, 'repo');
      fs.mkdirSync(repoDir, { recursive: true });
      initGitRepo(repoDir);
      execFileSync('git', ['tag', 'v0.1.0'], { cwd: repoDir });

      // Non-loopback HTTP remote must fail closed.
      await assert.rejects(
        () =>
          pushTagWithToken({
            workingDir: repoDir,
            tagName: 'v0.1.0',
            token: 'secret',
            repository: 'greatliontech/demo',
            gitRemote: 'http://evil.example/demo.git',
            env: { ...process.env, RUNNER_TEMP: tmp },
          }),
        /Refusing non-HTTPS URL/,
      );

      const seenAuth = [];
      await withServer(
        (req, res) => {
          seenAuth.push(req.headers.authorization ?? null);
          if (!req.headers.authorization) {
            res.writeHead(401, { 'WWW-Authenticate': 'Basic realm="test"' });
            res.end();
            return;
          }
          // Return 403 after capturing the authenticated retry (no need to run git-http-backend).
          res.writeHead(403, { 'Content-Type': 'text/plain' });
          res.end('captured');
        },
        async (httpBase) => {
          // Simulate actions/checkout persisting GITHUB_TOKEN via http.<origin>/.extraheader.
          execFileSync(
            'git',
            ['config', `http.${httpBase}/.extraheader`, 'AUTHORIZATION: basic c3RhbGU6dG9rZW4='],
            { cwd: repoDir },
          );
          const specialToken = 'push-secret&|<>^!%';
          await assert.rejects(() =>
            pushTagWithToken({
              workingDir: repoDir,
              tagName: 'v0.1.0',
              token: specialToken,
              repository: 'greatliontech/demo',
              gitRemote: `${httpBase}/greatliontech/demo.git`,
              env: { ...process.env, RUNNER_TEMP: tmp },
            }),
          );
          // First request must NOT carry the stale checkout extraheader.
          assert.equal(seenAuth[0], null);
          // Authenticated retry must decode to exact x-access-token:<specialToken>.
          const authHeader = seenAuth.find((h) => h && h.startsWith('Basic '));
          assert.ok(authHeader, `expected Basic auth header from GIT_ASKPASS, got ${JSON.stringify(seenAuth)}`);
          const decoded = Buffer.from(authHeader.slice(6), 'base64').toString('utf8');
          assert.equal(decoded, `x-access-token:${specialToken}`);
        },
      );
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('preserves PATCH 422 tag-protection errors without masking via POST and supports PATCH 200', async () => {
    let mode = 'ok';
    let postCalled = false;
    await withServer(
      (req, res) => {
        if (req.method === 'PATCH') {
          if (mode === 'ok') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ref: 'refs/tags/v0' }));
          } else {
            res.writeHead(422, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ message: 'Repository rule violations found: tag protected' }));
          }
          return;
        }
        postCalled = true;
        res.writeHead(422, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ message: 'Reference already exists' }));
      },
      async (apiBase) => {
        await upsertFloatingTagRef({
          apiBaseUrl: apiBase,
          repository: 'greatliontech/demo',
          token: 't',
          tagName: 'v0',
          sha: 'a'.repeat(40),
        });
        assert.equal(postCalled, false);

        mode = 'protected';
        await assert.rejects(
          () =>
            upsertFloatingTagRef({
              apiBaseUrl: apiBase,
              repository: 'greatliontech/demo',
              token: 't',
              tagName: 'v0',
              sha: 'a'.repeat(40),
            }),
          /tag protected/,
        );
        assert.equal(postCalled, false);
      },
    );
  });
});

describe('runAction & bundled dist/index.js end-to-end', () => {
  it('runs setup-only, dry-run, flag forwarding, draft/prerelease make-latest=auto, and full release via bundle', async () => {
    const tmp = makeTempDir('semrel-int-run-');
    try {
      const repoDir = path.join(tmp, 'repo');
      const toolsDir = path.join(tmp, 'tools');
      fs.mkdirSync(repoDir, { recursive: true });
      fs.mkdirSync(toolsDir, { recursive: true });
      const headSha = initGitRepo(repoDir);

      const logPath = path.join(tmp, 'invocations.log');
      const fakeSemrel = makeFakeExecutable(
        toolsDir,
        'semrel',
        `
import fs from 'node:fs';
const args = process.argv.slice(2);
fs.appendFileSync(${JSON.stringify(logPath)}, JSON.stringify(args) + '\\n');
const nextTag = process.env.FAKE_NEXT || 'v0.2.0';
if (args[0] === '--version') {
  console.log('semrel version ' + (process.env.FAKE_VER || '0.7.0'));
} else if (args[0] === 'release' && args.includes('--dry-run') && args.includes('--json')) {
  console.log(JSON.stringify({ current: 'v0.1.0', next: nextTag, created: false, dry_run: true }));
} else if (args[0] === 'release' && args.includes('--notes-only')) {
  console.log('## Features\\n\\n- add widget\\n');
} else {
  console.error('unexpected args:', args);
  process.exit(2);
}
`,
      );

      // 0. setup-only mode skips version calculation.
      const setupRes = await runAction({
        env: {
          ...process.env,
          GITHUB_WORKSPACE: repoDir,
          'INPUT_SEMREL-PATH': fakeSemrel,
          'INPUT_SETUP-ONLY': 'true',
        },
        logStream: makeLogCapture().stream,
      });
      assert.equal(setupRes.semrelVersion, '0.7.0');
      assert.equal(setupRes.currentVersion, '');
      assert.equal(setupRes.released, false);

      const apiCalls = [];
      await withServer(
        (req, res, body) => {
          apiCalls.push({
            method: req.method,
            url: req.url,
            auth: req.headers.authorization,
            body: body.length > 0 ? JSON.parse(body.toString('utf8')) : null,
          });
          if (req.method === 'POST' && req.url === '/repos/greatliontech/demo/releases') {
            res.writeHead(201, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                id: 12345,
                tag_name: 'v0.2.0',
                html_url: 'https://github.com/greatliontech/demo/releases/tag/v0.2.0',
                upload_url: 'https://uploads.github.com/repos/greatliontech/demo/releases/12345/assets{?name,label}',
              }),
            );
            return;
          }
          if (req.method === 'PATCH' && req.url === '/repos/greatliontech/demo/git/refs/tags/v0') {
            res.writeHead(422, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ message: 'Reference does not exist' }));
            return;
          }
          if (req.method === 'POST' && req.url === '/repos/greatliontech/demo/git/refs') {
            res.writeHead(201, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ref: 'refs/tags/v0' }));
            return;
          }
          res.writeHead(404);
          res.end();
        },
        async (apiBase) => {
          // 1. Explicit make-latest=true with prerelease or draft fails fast BEFORE any API calls.
          await assert.rejects(
            () =>
              runAction({
                env: {
                  ...process.env,
                  FAKE_NEXT: 'oauth2/v1.2.3-rc.1',
                  GITHUB_WORKSPACE: repoDir,
                  GITHUB_REPOSITORY: 'greatliontech/demo',
                  GITHUB_API_URL: apiBase,
                  'INPUT_SEMREL-PATH': fakeSemrel,
                  INPUT_RELEASE: 'true',
                  'INPUT_MAKE-LATEST': 'true',
                  'INPUT_RELEASE-TOKEN': 'tok',
                },
                logStream: makeLogCapture().stream,
              }),
            /Invalid make-latest="true"/,
          );
          assert.equal(apiCalls.length, 0);

          // 2. Non-SemVer tag with floating-major=true fails BEFORE createGitHubRelease.
          await assert.rejects(
            () =>
              runAction({
                env: {
                  ...process.env,
                  FAKE_NEXT: 'release-custom',
                  GITHUB_WORKSPACE: repoDir,
                  GITHUB_REPOSITORY: 'greatliontech/demo',
                  GITHUB_API_URL: apiBase,
                  'INPUT_SEMREL-PATH': fakeSemrel,
                  INPUT_RELEASE: 'true',
                  'INPUT_FLOATING-MAJOR': 'true',
                  'INPUT_RELEASE-TOKEN': 'tok',
                },
                logStream: makeLogCapture().stream,
              }),
            /Cannot derive floating major tag/,
          );
          assert.equal(apiCalls.length, 0);

          // 3. Draft release uses make_latest="false" under default "auto" and skips floating-major.
          const draftRes = await runAction({
            env: {
              ...process.env,
              GITHUB_WORKSPACE: repoDir,
              GITHUB_REPOSITORY: 'greatliontech/demo',
              GITHUB_API_URL: apiBase,
              'INPUT_SEMREL-PATH': fakeSemrel,
              INPUT_RELEASE: 'true',
              INPUT_DRAFT: 'true',
              'INPUT_FLOATING-MAJOR': 'true',
              'INPUT_RELEASE-TOKEN': 'tok',
            },
            logStream: makeLogCapture().stream,
          });
          assert.equal(draftRes.floatingTag, '');
          assert.equal(apiCalls.length, 1);
          assert.equal(apiCalls[0].body.draft, true);
          assert.equal(apiCalls[0].body.make_latest, 'false');
          apiCalls.length = 0;

          // 3b. Explicit mark-prerelease=true marks a stable tag as prerelease (make_latest=false under auto),
          // and mark-prerelease=false forces a prerelease tag to publish as non-prerelease (make_latest=true under auto).
          await runAction({
            env: {
              ...process.env,
              FAKE_NEXT: 'v0.2.0',
              GITHUB_WORKSPACE: repoDir,
              GITHUB_REPOSITORY: 'greatliontech/demo',
              GITHUB_API_URL: apiBase,
              'INPUT_SEMREL-PATH': fakeSemrel,
              INPUT_RELEASE: 'true',
              'INPUT_MARK-PRERELEASE': 'true',
              'INPUT_RELEASE-TOKEN': 'tok',
            },
            logStream: makeLogCapture().stream,
          });
          assert.equal(apiCalls[0].body.prerelease, true);
          assert.equal(apiCalls[0].body.make_latest, 'false');
          apiCalls.length = 0;

          await runAction({
            env: {
              ...process.env,
              FAKE_NEXT: 'oauth2/v1.2.3-rc.1',
              GITHUB_WORKSPACE: repoDir,
              GITHUB_REPOSITORY: 'greatliontech/demo',
              GITHUB_API_URL: apiBase,
              'INPUT_SEMREL-PATH': fakeSemrel,
              INPUT_RELEASE: 'true',
              'INPUT_MARK-PRERELEASE': 'false',
              'INPUT_RELEASE-TOKEN': 'tok',
            },
            logStream: makeLogCapture().stream,
          });
          assert.equal(apiCalls[0].body.prerelease, false);
          assert.equal(apiCalls[0].body.make_latest, 'true');
          apiCalls.length = 0;

          // 4. Dry-run forwards --prerelease, --build, --current-branch-only and makes zero HTTP calls.
          const dryRes = await runAction({
            env: {
              ...process.env,
              FAKE_NEXT: 'oauth2/v1.2.3-rc.1+b1',
              GITHUB_WORKSPACE: repoDir,
              GITHUB_REPOSITORY: 'greatliontech/demo',
              GITHUB_API_URL: apiBase,
              'INPUT_SEMREL-PATH': fakeSemrel,
              INPUT_RELEASE: 'true',
              'INPUT_DRY-RUN': 'true',
              INPUT_PRERELEASE: 'rc.1',
              INPUT_BUILD: 'b1',
              'INPUT_CURRENT-BRANCH-ONLY': 'true',
              'INPUT_RELEASE-TOKEN': 'rel-secret-1',
            },
            logStream: makeLogCapture().stream,
          });
          assert.equal(dryRes.released, false);
          assert.equal(dryRes.nextVersion, 'oauth2/v1.2.3-rc.1+b1');
          assert.equal(apiCalls.length, 0);

          // 5. Real release via bundled dist/index.js creates release + v0 ref and masks tokens.
          const relOut = path.join(tmp, 'rel.out');
          const childOut = await new Promise((resolve, reject) => {
            const proc = spawn(process.execPath, [BUNDLE_PATH], {
              env: {
                ...process.env,
                GITHUB_WORKSPACE: repoDir,
                GITHUB_REPOSITORY: 'greatliontech/demo',
                GITHUB_API_URL: apiBase,
                GITHUB_OUTPUT: relOut,
                'INPUT_SEMREL-PATH': fakeSemrel,
                INPUT_RELEASE: 'true',
                'INPUT_MAKE-LATEST': 'false',
                'INPUT_FLOATING-MAJOR': 'true',
                INPUT_TOKEN: 'dl-secret-0',
                'INPUT_RELEASE-TOKEN': 'rel-secret-1',
                INPUT_TARGET: headSha,
              },
              stdio: ['ignore', 'pipe', 'pipe'],
            });
            let stdout = '';
            let stderr = '';
            proc.stdout.on('data', (d) => (stdout += d.toString('utf8')));
            proc.stderr.on('data', (d) => (stderr += d.toString('utf8')));
            proc.on('error', reject);
            proc.on('close', (code) => {
              if (code !== 0) {
                reject(new Error(`bundle exited ${code}: ${stdout}\n${stderr}`));
                return;
              }
              resolve(stdout);
            });
          });
          assert.match(childOut, /::add-mask::dl-secret-0/);
          assert.match(childOut, /::add-mask::rel-secret-1/);

          const parsedOut = parseGitHubOutput(relOut);
          assert.equal(parsedOut.released, 'true');
          assert.equal(parsedOut['release-id'], '12345');
          assert.equal(parsedOut['floating-tag'], 'v0');
          assert.equal(parsedOut['tag-signed'], 'false');
          assert.equal(parsedOut.notes, '## Features\n\n- add widget');

          assert.equal(apiCalls.length, 3);
          assert.equal(apiCalls[0].auth, 'Bearer rel-secret-1');
          assert.deepEqual(apiCalls[0].body, {
            tag_name: 'v0.2.0',
            target_commitish: headSha,
            name: 'v0.2.0',
            body: '## Features\n\n- add widget',
            draft: false,
            prerelease: false,
            make_latest: 'false',
          });
          assert.equal(apiCalls[1].method, 'PATCH');
          assert.deepEqual(apiCalls[2].body, { ref: 'refs/tags/v0', sha: headSha });
        },
      );

      const invoked = fs
        .readFileSync(logPath, 'utf8')
        .trim()
        .split('\n')
        .map((l) => JSON.parse(l));
      assert.ok(
        invoked.every(
          (args) =>
            args[0] === '--version' ||
            (args[0] === 'release' && (args.includes('--dry-run') || args.includes('--notes-only'))),
        ),
      );
      assert.ok(
        invoked.some(
          (args) =>
            args.includes('--current-branch-only') &&
            args.includes('--prerelease') &&
            args.includes('rc.1') &&
            args.includes('--build') &&
            args.includes('b1'),
        ),
      );
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('rejects draft+gitsign and semrel <=0.7.0+gitsign, signs annotated tags with semrel >=0.7.1, and reports partial state on API failure', async () => {
    const tmp = makeTempDir('semrel-int-gitsign-');
    try {
      const bareDir = path.join(tmp, 'origin.git');
      const repoDir = path.join(tmp, 'repo');
      const toolsDir = path.join(tmp, 'tools');
      fs.mkdirSync(bareDir, { recursive: true });
      fs.mkdirSync(repoDir, { recursive: true });
      fs.mkdirSync(toolsDir, { recursive: true });
      execFileSync('git', ['init', '--bare', bareDir]);
      const headSha = initGitRepo(repoDir);
      execFileSync('git', ['remote', 'add', 'origin', bareDir], { cwd: repoDir });
      execFileSync('git', ['push', '-u', 'origin', 'main'], { cwd: repoDir });

      const fakeSemrel = makeFakeExecutable(
        toolsDir,
        'semrel',
        `
const args = process.argv.slice(2);
if (args[0] === '--version') console.log(process.env.FAKE_VER || '0.7.1');
else if (args[0] === 'release' && args.includes('--dry-run')) console.log(JSON.stringify({ current: 'v0.0.0', next: process.env.FAKE_NEXT || 'v0.1.0', created: false, dry_run: true }));
else if (args[0] === 'release' && args.includes('--notes-only')) console.log('Initial release');
else process.exit(2);
`,
      );

      const gitsignLog = path.join(tmp, 'gitsign-invocations.jsonl');
      const fakeGitsign = makeFakeExecutable(
        toolsDir,
        'gitsign',
        `
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
const args = process.argv.slice(2);
const fdIdx = args.findIndex((a) => a.startsWith('--status-fd='));
const fd = fdIdx !== -1 ? Number(args[fdIdx].split('=')[1]) : 2;
let gitCfgRekorMode = null;
try {
  gitCfgRekorMode = execFileSync('git', ['config', '--get', 'gitsign.rekorMode'], { encoding: 'utf8' }).trim();
} catch {
  gitCfgRekorMode = null;
}
if (process.env.FAKE_GITSIGN_LOG) {
  const envKeys = Object.keys(process.env).filter((k) => k.toLowerCase() === 'gitsign_rekor_mode');
  fs.appendFileSync(
    process.env.FAKE_GITSIGN_LOG,
    JSON.stringify({ envRekorMode: process.env.GITSIGN_REKOR_MODE ?? null, gitCfgRekorMode, envKeys }) + '\\n',
  );
}
process.stdin.resume();
process.stdin.on('end', () => {
  fs.writeSync(fd, '[GNUPG:] BEGIN_SIGNING\\n');
  process.stdout.write('-----BEGIN SIGNED MESSAGE-----\\nFAKECMS==\\n-----END SIGNED MESSAGE-----\\n');
  fs.writeSync(fd, '[GNUPG:] SIG_CREATED D 1 8 00 1700000000 0000000000000000\\n');
});
`,
      );

      // draft + gitsign fails closed (even with dry-run).
      await assert.rejects(
        () =>
          runAction({
            env: {
              ...process.env,
              GITHUB_WORKSPACE: repoDir,
              'INPUT_SEMREL-PATH': fakeSemrel,
              'INPUT_GITSIGN-PATH': fakeGitsign,
              'INPUT_SIGN-TAG': 'gitsign',
              INPUT_DRAFT: 'true',
              INPUT_RELEASE: 'true',
              'INPUT_DRY-RUN': 'true',
            },
            logStream: makeLogCapture().stream,
          }),
        /Cannot combine draft="true" with sign-tag="gitsign"/,
      );

      // semrel 0.7.0 + gitsign fails closed.
      await assert.rejects(
        () =>
          runAction({
            env: {
              ...process.env,
              FAKE_VER: '0.7.0',
              GITHUB_WORKSPACE: repoDir,
              'INPUT_SEMREL-PATH': fakeSemrel,
              'INPUT_GITSIGN-PATH': fakeGitsign,
              'INPUT_SIGN-TAG': 'gitsign',
              INPUT_RELEASE: 'true',
            },
            logStream: makeLogCapture().stream,
          }),
        /requires semrel >= 0\.7\.1/,
      );

      const runnerTemp = path.join(tmp, 'runner-temp');
      fs.mkdirSync(runnerTemp, { recursive: true });

      let failReleaseApi = false;
      await withServer(
        (req, res) => {
          assert.equal(req.method, 'POST');
          assert.equal(req.url, '/repos/greatliontech/rules/releases');
          if (failReleaseApi) {
            res.writeHead(500);
            res.end('boom');
            return;
          }
          res.writeHead(201, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              id: 99,
              tag_name: 'v0.1.0',
              html_url: 'https://example/r',
              upload_url: '',
            }),
          );
        },
        async (apiBase) => {
          const emptyGitConfig = path.join(tmp, 'empty.gitconfig');
          fs.writeFileSync(emptyGitConfig, '');
          const defaultEnv = { ...process.env };
          for (const k of Object.keys(defaultEnv)) {
            const lk = k.toLowerCase();
            if (
              lk === 'gitsign_rekor_mode' ||
              lk === 'git_config_parameters' ||
              lk === 'git_config_count'
            ) {
              delete defaultEnv[k];
            }
          }
          defaultEnv.GIT_CONFIG_GLOBAL = emptyGitConfig;
          defaultEnv.GIT_CONFIG_NOSYSTEM = '1';

          // 1. Even when ambient git config sets gitsign.rekorMode=online, default signing enforces offline mode.
          execFileSync('git', ['config', 'gitsign.rekorMode', 'online'], { cwd: repoDir });
          const result = await runAction({
            env: {
              ...defaultEnv,
              FAKE_VER: '0.7.1',
              FAKE_GITSIGN_LOG: gitsignLog,
              GITHUB_WORKSPACE: repoDir,
              GITHUB_REPOSITORY: 'greatliontech/rules',
              GITHUB_API_URL: apiBase,
              RUNNER_TEMP: runnerTemp,
              'INPUT_SEMREL-PATH': fakeSemrel,
              'INPUT_GITSIGN-PATH': fakeGitsign,
              'INPUT_SIGN-TAG': 'gitsign',
              'INPUT_FLOATING-MAJOR': 'true',
              INPUT_RELEASE: 'true',
              'INPUT_RELEASE-TOKEN': 'push-secret&|<>^',
            },
            gitRemote: bareDir,
            logStream: makeLogCapture().stream,
          });
          assert.equal(result.released, true);
          assert.equal(result.tagSigned, true);
          assert.equal(result.floatingTag, 'v0');

          // 2. Explicit padded GITSIGN_REKOR_MODE=' online ' overrides conflicting ambient git config offline.
          execFileSync('git', ['config', 'gitsign.rekorMode', 'offline'], { cwd: repoDir });
          // Partial state: release API fails after signed tag push -> outputs tag-signed=true.
          failReleaseApi = true;
          const partialOut = path.join(tmp, 'partial.out');
          await assert.rejects(
            () =>
              runAction({
                env: {
                  ...defaultEnv,
                  FAKE_VER: '0.7.1',
                  FAKE_NEXT: 'v0.2.0',
                  FAKE_GITSIGN_LOG: gitsignLog,
                  GITSIGN_REKOR_MODE: ' online ',
                  GITHUB_WORKSPACE: repoDir,
                  GITHUB_REPOSITORY: 'greatliontech/rules',
                  GITHUB_API_URL: apiBase,
                  GITHUB_OUTPUT: partialOut,
                  RUNNER_TEMP: runnerTemp,
                  'INPUT_SEMREL-PATH': fakeSemrel,
                  'INPUT_GITSIGN-PATH': fakeGitsign,
                  'INPUT_SIGN-TAG': 'gitsign',
                  INPUT_RELEASE: 'true',
                  'INPUT_RELEASE-TOKEN': 'tok',
                },
                gitRemote: bareDir,
                logStream: makeLogCapture().stream,
              }),
            /AFTER signed tag "v0\.2\.0" was already pushed/,
          );
          assert.equal(parseGitHubOutput(partialOut)['tag-signed'], 'true');

          // 3. Explicit GITSIGN_REKOR_MODE='offline' overrides conflicting ambient git config online.
          execFileSync('git', ['config', 'gitsign.rekorMode', 'online'], { cwd: repoDir });
          await createGitsignAnnotatedTag({
            workingDir: repoDir,
            tagName: 'v0.3.0',
            targetSha: headSha,
            gitsignPath: fakeGitsign,
            env: { ...defaultEnv, FAKE_GITSIGN_LOG: gitsignLog, GITSIGN_REKOR_MODE: 'offline' },
          });

          // 4. Whitespace-only GITSIGN_REKOR_MODE defaults to offline and does not forward whitespace.
          await createGitsignAnnotatedTag({
            workingDir: repoDir,
            tagName: 'v0.3.1',
            targetSha: headSha,
            gitsignPath: fakeGitsign,
            env: { ...defaultEnv, FAKE_GITSIGN_LOG: gitsignLog, GITSIGN_REKOR_MODE: '   ' },
          });

          // 5. Windows case-insensitive lookup & deduplication on plain-object env.
          execFileSync('git', ['config', 'gitsign.rekorMode', 'offline'], { cwd: repoDir });
          await createGitsignAnnotatedTag({
            workingDir: repoDir,
            tagName: 'v0.3.2',
            targetSha: headSha,
            gitsignPath: fakeGitsign,
            platform: 'win32',
            env: { ...defaultEnv, FAKE_GITSIGN_LOG: gitsignLog, gitsign_rekor_mode: ' online ' },
          });
          await createGitsignAnnotatedTag({
            workingDir: repoDir,
            tagName: 'v0.3.3',
            targetSha: headSha,
            gitsignPath: fakeGitsign,
            platform: 'win32',
            env: { ...defaultEnv, FAKE_GITSIGN_LOG: gitsignLog, gitsign_rekor_mode: '   ' },
          });

          // 6. Multiline GITSIGN_REKOR_MODE fails closed.
          await assert.rejects(
            () =>
              createGitsignAnnotatedTag({
                workingDir: repoDir,
                tagName: 'v0.3.4',
                targetSha: headSha,
                gitsignPath: fakeGitsign,
                env: { ...defaultEnv, GITSIGN_REKOR_MODE: 'offline\nbad' },
              }),
            /Invalid GITSIGN_REKOR_MODE/,
          );

          const invocations = fs
            .readFileSync(gitsignLog, 'utf8')
            .trim()
            .split(/\r?\n/)
            .map((line) => JSON.parse(line));
          assert.deepEqual(invocations, [
            { envRekorMode: 'offline', gitCfgRekorMode: 'offline', envKeys: ['GITSIGN_REKOR_MODE'] },
            { envRekorMode: 'offline', gitCfgRekorMode: 'offline', envKeys: ['GITSIGN_REKOR_MODE'] },
            { envRekorMode: 'online', gitCfgRekorMode: 'online', envKeys: ['GITSIGN_REKOR_MODE'] },
            { envRekorMode: 'offline', gitCfgRekorMode: 'offline', envKeys: ['GITSIGN_REKOR_MODE'] },
            { envRekorMode: 'offline', gitCfgRekorMode: 'offline', envKeys: ['GITSIGN_REKOR_MODE'] },
            { envRekorMode: 'online', gitCfgRekorMode: 'online', envKeys: ['GITSIGN_REKOR_MODE'] },
            { envRekorMode: 'offline', gitCfgRekorMode: 'offline', envKeys: ['GITSIGN_REKOR_MODE'] },
          ]);
        },
      );

      for (const tag of ['v0.1.0', 'v0']) {
        const type = execFileSync('git', ['cat-file', '-t', `refs/tags/${tag}`], {
          cwd: bareDir,
          encoding: 'utf8',
        }).trim();
        assert.equal(type, 'tag');
        const peeled = execFileSync('git', ['rev-parse', `refs/tags/${tag}^{commit}`], {
          cwd: bareDir,
          encoding: 'utf8',
        }).trim();
        assert.equal(peeled, headSha);
        const raw = execFileSync('git', ['cat-file', '-p', `refs/tags/${tag}`], {
          cwd: bareDir,
          encoding: 'utf8',
        });
        assert.match(raw, /BEGIN SIGNED MESSAGE/);
      }
      assert.deepEqual(fs.readdirSync(runnerTemp), []);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('reports committed release outputs when floating-major update fails after release creation', async () => {
    const tmp = makeTempDir('semrel-int-partial-flt-');
    try {
      const repoDir = path.join(tmp, 'repo');
      const toolsDir = path.join(tmp, 'tools');
      fs.mkdirSync(repoDir, { recursive: true });
      fs.mkdirSync(toolsDir, { recursive: true });
      initGitRepo(repoDir);

      const fakeSemrel = makeFakeExecutable(
        toolsDir,
        'semrel',
        `
const args = process.argv.slice(2);
if (args[0] === '--version') console.log('0.7.0');
else if (args[0] === 'release' && args.includes('--dry-run')) console.log(JSON.stringify({ current: 'v0.1.0', next: 'v0.2.0', created: false, dry_run: true }));
else if (args[0] === 'release' && args.includes('--notes-only')) console.log('notes');
else process.exit(2);
`,
      );
      const outPath = path.join(tmp, 'out.txt');
      await withServer(
        (req, res) => {
          if (req.method === 'POST') {
            res.writeHead(201, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ id: 77, tag_name: 'v0.2.0', html_url: 'https://example/77', upload_url: '' }));
            return;
          }
          res.writeHead(422, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ message: 'protected tag rule violation' }));
        },
        async (apiBase) => {
          await assert.rejects(
            () =>
              runAction({
                env: {
                  ...process.env,
                  GITHUB_WORKSPACE: repoDir,
                  GITHUB_REPOSITORY: 'greatliontech/demo',
                  GITHUB_API_URL: apiBase,
                  GITHUB_OUTPUT: outPath,
                  'INPUT_SEMREL-PATH': fakeSemrel,
                  INPUT_RELEASE: 'true',
                  'INPUT_FLOATING-MAJOR': 'true',
                  'INPUT_RELEASE-TOKEN': 'tok',
                },
                logStream: makeLogCapture().stream,
              }),
            /AFTER GitHub Release v0\.2\.0 \(id=77/,
          );
          const parsed = parseGitHubOutput(outPath);
          assert.equal(parsed.released, 'true');
          assert.equal(parsed['release-id'], '77');
          assert.equal(parsed['floating-tag'], '');
        },
      );
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('skips release on unchanged version and rejects working-directory escape before download', async () => {
    const tmp = makeTempDir('semrel-int-noop-');
    try {
      const repoDir = path.join(tmp, 'repo');
      const toolsDir = path.join(tmp, 'tools');
      fs.mkdirSync(repoDir, { recursive: true });
      fs.mkdirSync(toolsDir, { recursive: true });
      initGitRepo(repoDir);

      const fakeSemrel = makeFakeExecutable(
        toolsDir,
        'semrel',
        `
const args = process.argv.slice(2);
if (args[0] === '--version') console.log('0.7.0');
else if (args[0] === 'release' && args.includes('--dry-run')) console.log(JSON.stringify({ current: 'v0.2.0', next: 'v0.2.0', created: false, dry_run: true }));
else process.exit(2);
`,
      );

      const res = await runAction({
        env: {
          ...process.env,
          GITHUB_WORKSPACE: repoDir,
          'INPUT_SEMREL-PATH': fakeSemrel,
          INPUT_RELEASE: 'true',
        },
        logStream: makeLogCapture().stream,
      });
      assert.equal(res.released, false);
      assert.equal(res.currentVersion, 'v0.2.0');
      assert.equal(res.nextVersion, 'v0.2.0');
      assert.equal(res.notes, '');

      // Fails fast BEFORE hitting unreachable release API.
      await assert.rejects(
        () =>
          runAction({
            env: {
              ...process.env,
              GITHUB_WORKSPACE: repoDir,
              'INPUT_WORKING-DIRECTORY': '../outside',
            },
            releaseApiBaseUrl: 'http://127.0.0.1:1',
            logStream: makeLogCapture().stream,
          }),
        /escapes GITHUB_WORKSPACE/,
      );
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('runs against real semrel binary: zero side effects with createTag: true, works outside git repo in setup-only, and blocks annotated tags on <=0.7.0', async (t) => {
    const semrelBin = process.env.SEMREL_TEST_BINARY;
    if (!semrelBin) {
      t.skip('SEMREL_TEST_BINARY not set');
      return;
    }
    const tmp = makeTempDir('semrel-int-live-');
    try {
      // 1. Probe --version in a non-Git directory (simulates setup-only before actions/checkout).
      const nonGit = path.join(tmp, 'non-git');
      fs.mkdirSync(nonGit, { recursive: true });
      const origCwd = process.cwd();
      try {
        process.chdir(nonGit);
        const setup = await resolveAndInstallSemrel({
          version: 'latest',
          semrelPathInput: semrelBin,
          workspaceDir: nonGit,
          env: { ...process.env, RUNNER_TEMP: tmp },
          logStream: makeLogCapture().stream,
        });
        assert.ok(setup.version.length > 0);
      } finally {
        process.chdir(origCwd);
      }

      // 2. Zero tag mutation with createTag: true + pushTag: true in .semrel.yaml.
      const repoDir = path.join(tmp, 'repo');
      fs.mkdirSync(repoDir, { recursive: true });
      execFileSync('git', ['init', '-b', 'main'], { cwd: repoDir });
      execFileSync('git', ['config', 'user.name', 'Test'], { cwd: repoDir });
      execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: repoDir });
      fs.writeFileSync(
        path.join(repoDir, '.semrel.yaml'),
        'version: v0\ndevelopment: true\nprefix: v\ncreateTag: true\npushTag: true\n',
        'utf8',
      );
      execFileSync('git', ['add', '.semrel.yaml'], { cwd: repoDir });
      execFileSync('git', ['commit', '-m', 'feat: initial release'], { cwd: repoDir });

      const res = await runAction({
        env: {
          ...process.env,
          GITHUB_WORKSPACE: repoDir,
          'INPUT_SEMREL-PATH': semrelBin,
          INPUT_RELEASE: 'false',
        },
        logStream: makeLogCapture().stream,
      });
      assert.equal(res.currentVersion, 'v0.0.0');
      assert.equal(res.nextVersion, 'v0.1.0');
      assert.equal(res.released, false);
      assert.equal(execFileSync('git', ['tag', '-l'], { cwd: repoDir, encoding: 'utf8' }).trim(), '');

      // 3. Lightweight tag v0.1.0 -> feat commit -> v0.2.0 + release notes.
      execFileSync('git', ['tag', 'v0.1.0'], { cwd: repoDir });
      fs.writeFileSync(path.join(repoDir, 'a.txt'), 'hi\n', 'utf8');
      execFileSync('git', ['add', 'a.txt'], { cwd: repoDir });
      execFileSync('git', ['commit', '-m', 'feat: add greeting'], { cwd: repoDir });

      const res2 = await runAction({
        env: {
          ...process.env,
          GITHUB_WORKSPACE: repoDir,
          'INPUT_SEMREL-PATH': semrelBin,
          INPUT_RELEASE: 'true',
          'INPUT_DRY-RUN': 'true',
        },
        logStream: makeLogCapture().stream,
      });
      assert.equal(res2.currentVersion, 'v0.1.0');
      assert.equal(res2.nextVersion, 'v0.2.0');
      assert.match(res2.notes, /add greeting/);

      // 4. Annotated tag v0.2.0: refused on semrel <= 0.7.0, or cleanly peeled (no repeat bump) on >= 0.7.1.
      // Also create a branch named v0.2.0 to verify refs/tags/ stripping (not ambiguous tags/v0.2.0).
      execFileSync('git', ['branch', 'v0.2.0'], { cwd: repoDir });
      execFileSync('git', ['tag', '-a', 'v0.2.0', '-m', 'annotated'], { cwd: repoDir });
      for (const cbo of ['false', 'true']) {
        if (!isSemrelAnnotatedTagSafe(res2.semrelVersion)) {
          await assert.rejects(
            () =>
              runAction({
                env: {
                  ...process.env,
                  GITHUB_WORKSPACE: repoDir,
                  'INPUT_SEMREL-PATH': semrelBin,
                  'INPUT_CURRENT-BRANCH-ONLY': cbo,
                },
                logStream: makeLogCapture().stream,
              }),
            /annotated\/signed Git tag/,
          );
        } else {
          const peeledRes = await runAction({
            env: {
              ...process.env,
              GITHUB_WORKSPACE: repoDir,
              'INPUT_SEMREL-PATH': semrelBin,
              'INPUT_CURRENT-BRANCH-ONLY': cbo,
            },
            logStream: makeLogCapture().stream,
          });
          assert.equal(peeledRes.currentVersion, 'v0.2.0');
          assert.equal(peeledRes.nextVersion, 'v0.2.0');
        }
      }

      // 5. Default empty prefix (no .semrel.yaml) with annotated v1.0.0 and short annotated v2 tag.
      if (!isSemrelAnnotatedTagSafe(res2.semrelVersion)) {
        const defaultRepo = path.join(tmp, 'default-prefix-repo');
        fs.mkdirSync(defaultRepo, { recursive: true });
        initGitRepo(defaultRepo);
        execFileSync('git', ['tag', '-a', 'v1.0.0', '-m', 'annotated'], { cwd: defaultRepo });
        await assert.rejects(
          () =>
            runAction({
              env: {
                ...process.env,
                GITHUB_WORKSPACE: defaultRepo,
                'INPUT_SEMREL-PATH': semrelBin,
              },
              logStream: makeLogCapture().stream,
            }),
          /annotated\/signed Git tag/,
        );

        const shortRepo = path.join(tmp, 'short-tag-repo');
        fs.mkdirSync(shortRepo, { recursive: true });
        initGitRepo(shortRepo);
        execFileSync('git', ['tag', '-a', 'v1', '-m', 'floating major'], { cwd: shortRepo });
        for (const cbo of ['false', 'true']) {
          await assert.rejects(
            () =>
              runAction({
                env: {
                  ...process.env,
                  GITHUB_WORKSPACE: shortRepo,
                  'INPUT_SEMREL-PATH': semrelBin,
                  'INPUT_CURRENT-BRANCH-ONLY': cbo,
                },
                logStream: makeLogCapture().stream,
              }),
            /annotated\/signed Git tag/,
          );
        }
      }
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
