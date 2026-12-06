import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { Writable } from 'node:stream';
import { describe, it } from 'node:test';
import * as zlib from 'node:zlib';

import {
  addPath,
  appendKeyValueFile,
  escapeCommandData,
  getBooleanInput,
  getInput,
  info,
  isPathWithinOrEqual,
} from '../out/core.js';
import { assertValidRepository } from '../out/github.js';
import {
  assertAllowedProtocol,
  parseNextLinkHeader,
  redactUrl,
  shouldAttachTokenToReleaseApi,
} from '../out/http.js';
import {
  extractFileFromZipBuffer,
  lookupChecksum,
  mapPlatform,
  parseChecksums,
  selectHighestStableRelease,
} from '../out/install.js';
import {
  isSemrelAnnotatedTagSafe,
  parseConfig,
  resolveEffectiveMakeLatest,
} from '../out/runner.js';
import {
  assertSafeTagName,
  compareSemver,
  deriveFloatingMajorTag,
  parsePrefixedSemver,
  parseReleaseSemver,
} from '../out/semver.js';

function buildZip(entries) {
  const localParts = [];
  const cdParts = [];
  let offset = 0;
  for (const e of entries) {
    const nameBuf = Buffer.from(e.name, 'utf8');
    const raw = Buffer.isBuffer(e.data) ? e.data : Buffer.from(e.data ?? '', 'utf8');
    const method = e.method ?? 0;
    const comp = method === 8 ? zlib.deflateRawSync(raw) : raw;
    const crc = (e.crcOverride ?? zlib.crc32(raw)) >>> 0;
    const flags = e.flags ?? 0;
    const versionMadeBy = e.versionMadeBy ?? (3 << 8) | 20; // Unix
    const extAttrs = e.extAttrs ?? ((0o100755 << 16) >>> 0);

    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(flags, 6);
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt32LE(crc, 14);
    lfh.writeUInt32LE(comp.length, 18);
    lfh.writeUInt32LE(raw.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28);
    localParts.push(lfh, nameBuf, comp);

    const cd = Buffer.alloc(46);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(versionMadeBy, 4);
    cd.writeUInt16LE(20, 6);
    cd.writeUInt16LE(flags, 8);
    cd.writeUInt16LE(method, 10);
    cd.writeUInt32LE(crc, 16);
    cd.writeUInt32LE(comp.length, 20);
    cd.writeUInt32LE(raw.length, 24);
    cd.writeUInt16LE(nameBuf.length, 28);
    cd.writeUInt16LE(0, 30);
    cd.writeUInt16LE(0, 32);
    cd.writeUInt16LE(0, 34);
    cd.writeUInt16LE(0, 36);
    cd.writeUInt32LE(extAttrs >>> 0, 38);
    cd.writeUInt32LE(offset, 42);
    cdParts.push(cd, nameBuf);

    offset += lfh.length + nameBuf.length + comp.length;
  }
  const cdBuf = Buffer.concat(cdParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);
  return Buffer.concat([...localParts, cdBuf, eocd]);
}

describe('semver helpers', () => {
  it('parses bare and v-prefixed release tags strictly', () => {
    const bare = parseReleaseSemver('0.7.0');
    assert.ok(bare);
    assert.equal(bare.prefix, '');
    assert.equal(bare.major, 0n);
    assert.equal(bare.minor, 7n);
    assert.equal(bare.patch, 0n);
    assert.deepEqual(bare.prerelease, []);

    const vtag = parseReleaseSemver('v1.2.3-rc.1+build.42');
    assert.ok(vtag);
    assert.equal(vtag.prefix, 'v');
    assert.deepEqual(vtag.prerelease, ['rc', '1']);
    assert.equal(vtag.build, 'build.42');

    assert.equal(parseReleaseSemver('v01.2.3'), null);
    assert.equal(parseReleaseSemver('release-1.0.0'), null);
    assert.equal(parseReleaseSemver('v1.2'), null);
    assert.equal(parseReleaseSemver('latest'), null);
  });

  it('orders SemVer 2.0.0 tags and prefers v-prefix on exact ties', () => {
    const tags = [
      '0.7.0',
      'v0.7.0',
      '0.8.0-alpha.1',
      '0.8.0-alpha.2',
      '0.8.0-alpha.10',
      '0.8.0-alpha.beta',
      'v0.8.0',
      '0.10.0',
      '1.0.0',
      'v9007199254740993.0.0',
    ];
    const parsed = tags.map((t) => parseReleaseSemver(t));
    for (let i = 0; i < parsed.length - 1; i++) {
      assert.ok(parsed[i] && parsed[i + 1]);
      assert.equal(compareSemver(parsed[i], parsed[i + 1]), -1, `${tags[i]} < ${tags[i + 1]}`);
      assert.equal(compareSemver(parsed[i + 1], parsed[i]), 1, `${tags[i + 1]} > ${tags[i]}`);
    }
    assert.equal(compareSemver(parseReleaseSemver('v0.7.0'), parseReleaseSemver('v0.7.0')), 0);
  });

  it('checks minimum semrel version for annotated-tag peeling (>= 0.7.1)', () => {
    assert.equal(isSemrelAnnotatedTagSafe('0.7.0'), false);
    assert.equal(isSemrelAnnotatedTagSafe('v0.7.0'), false);
    assert.equal(isSemrelAnnotatedTagSafe('0.7.1-rc.1'), false);
    assert.equal(isSemrelAnnotatedTagSafe('0.0.0-dev'), false);
    assert.equal(isSemrelAnnotatedTagSafe('custom'), false);
    assert.equal(isSemrelAnnotatedTagSafe('0.7.1'), true);
    assert.equal(isSemrelAnnotatedTagSafe('v0.7.1'), true);
    assert.equal(isSemrelAnnotatedTagSafe('v0.8.0'), true);
    assert.equal(isSemrelAnnotatedTagSafe('1.0.0'), true);
  });

  it('selects highest stable SemVer release ignoring drafts, prereleases, and invalid tags', () => {
    const selected = selectHighestStableRelease([
      { tag_name: 'v9.9.9', draft: true, prerelease: false, assets: [] },
      { tag_name: 'v2.0.0-rc.1', draft: false, prerelease: false, assets: [] },
      { tag_name: 'v2.0.0', draft: false, prerelease: true, assets: [] },
      { tag_name: 'nightly', draft: false, prerelease: false, assets: [] },
      { tag_name: '0.7.0', draft: false, prerelease: false, assets: [] },
      { tag_name: '0.8.0', draft: false, prerelease: false, assets: [] },
      { tag_name: 'v0.8.0', draft: false, prerelease: false, assets: [] },
      { tag_name: 'v0.7.9', draft: false, prerelease: false, assets: [] },
    ]);
    assert.equal(selected.tag_name, 'v0.8.0');

    assert.throws(() =>
      selectHighestStableRelease([
        { tag_name: 'v1.0.0', draft: true, assets: [] },
        { tag_name: 'v1.0.0-rc.1', assets: [] },
      ]),
    );
  });

  it('parses prefixed SemVer tags including digits while rejecting leading zeros and 4-part versions', () => {
    const oauth = parsePrefixedSemver('oauth2/v1.2.3-rc.1');
    assert.ok(oauth);
    assert.equal(oauth.prefix, 'oauth2/v');
    assert.deepEqual(oauth.prerelease, ['rc', '1']);
    assert.equal(parsePrefixedSemver('pkg2-1.0.0')?.prefix, 'pkg2-');
    assert.equal(parsePrefixedSemver('pkg2/1.0.0')?.prefix, 'pkg2/');
    assert.equal(parsePrefixedSemver('v01.2.3'), null);
    assert.equal(parsePrefixedSemver('1.2.3.4'), null);
    assert.equal(parsePrefixedSemver('v1.2.3.4'), null);
    assert.equal(parsePrefixedSemver('oauth2/v1.2.3.4'), null);

    assert.equal(deriveFloatingMajorTag('v0.1.0'), 'v0');
    assert.equal(deriveFloatingMajorTag('v1.2.3'), 'v1');
    assert.equal(deriveFloatingMajorTag('2.4.0'), '2');
    assert.equal(deriveFloatingMajorTag('pkg/v3.0.0'), 'pkg/v3');
    assert.equal(deriveFloatingMajorTag('oauth2/v4.5.6'), 'oauth2/v4');
    assert.equal(deriveFloatingMajorTag('v1.2.3+1.0.0'), 'v1');

    // Prerelease / build metadata containing X.Y.Z must NOT be swallowed into prefix.
    const cases = [
      ['v1.2.3-0.1.2', 'v', 1n, 2n, 3n, ['0', '1', '2'], ''],
      ['1.2.3-0.1.2', '', 1n, 2n, 3n, ['0', '1', '2'], ''],
      ['v1.2.3-2026.12.6', 'v', 1n, 2n, 3n, ['2026', '12', '6'], ''],
      ['v1.2.3-rc.1+2026.12.6', 'v', 1n, 2n, 3n, ['rc', '1'], '2026.12.6'],
      ['v1.2.3+1.0.0', 'v', 1n, 2n, 3n, [], '1.0.0'],
      ['oauth2/v1.2.3-0.1.2', 'oauth2/v', 1n, 2n, 3n, ['0', '1', '2'], ''],
    ];
    for (const [input, prefix, major, minor, patch, pre, build] of cases) {
      const p = parsePrefixedSemver(input);
      assert.ok(p, `expected parsePrefixedSemver(${input}) to match`);
      assert.equal(p.prefix, prefix, input);
      assert.equal(p.major, major, input);
      assert.equal(p.minor, minor, input);
      assert.equal(p.patch, patch, input);
      assert.deepEqual(p.prerelease, pre, input);
      assert.equal(p.build, build, input);
    }

    assert.throws(() => deriveFloatingMajorTag('not-semver'));
    assert.throws(() => deriveFloatingMajorTag('../v1.0.0'));
    assert.throws(() => deriveFloatingMajorTag('-flag/v1.0.0'));
    assert.throws(() => deriveFloatingMajorTag('bad prefix/1.0.0'));
  });

  it('rejects unsafe Git tag names per git-check-ref-format', () => {
    assert.equal(assertSafeTagName('v0.7.0'), 'v0.7.0');
    assert.equal(assertSafeTagName('0.7.0'), '0.7.0');
    assert.equal(assertSafeTagName('oauth2/v1.0.0'), 'oauth2/v1.0.0');
    for (const bad of [
      '',
      '@',
      '-flag',
      '/lead',
      'trail/',
      'a//b',
      '.v1.0.0',
      'pkg/.v1.0.0',
      'v1.0.0.lock',
      'pkg.lock/v1.0.0',
      'dot.',
      'a..b',
      'a@{0}',
      'a\\b',
      'a b',
      'a\nb',
      'a~1',
      'a^1',
      'a:b',
      'a?b',
      'a*b',
      'a[0]',
    ]) {
      assert.throws(() => assertSafeTagName(bad), `expected rejection for ${JSON.stringify(bad)}`);
    }
  });
});

describe('platform, checksum parsing & in-process ZIP extraction', () => {
  it('maps all 6 supported platforms and rejects unsupported targets', () => {
    assert.deepEqual(mapPlatform('linux', 'x64'), {
      goOs: 'linux',
      goArch: 'amd64',
      goreleaserOs: 'Linux',
      goreleaserArch: 'x86_64',
      archiveExt: 'tar.gz',
      nodeArch: 'x64',
      binExt: '',
    });
    assert.equal(mapPlatform('darwin', 'arm64').goreleaserOs, 'Darwin');
    assert.equal(mapPlatform('win32', 'arm64').archiveExt, 'zip');
    assert.equal(mapPlatform('win32', 'x64').binExt, '.exe');
    assert.throws(() => mapPlatform('freebsd', 'x64'));
    assert.throws(() => mapPlatform('linux', 'ia32'));
  });

  it('keys checksums by normalized relative path, tolerates distinct subdir siblings, and rejects traversal/conflicts', () => {
    const h1 = 'a'.repeat(64);
    const h2 = 'b'.repeat(64);
    const h3 = 'c'.repeat(64);
    const map = parseChecksums(
      `# comment\n\n${h1.toUpperCase()}  ./dist/semrel-linux-amd64\n${h2} *linux/README.md\n${h3} *darwin/README.md\n${h2}  semrel_Linux_x86_64.tar.gz\n`,
    );
    assert.equal(lookupChecksum(map, 'semrel-linux-amd64'), h1);
    assert.equal(lookupChecksum(map, 'semrel_Linux_x86_64.tar.gz'), h2);
    // Distinct hashes on unrelated README.md siblings only fail if README.md itself is requested.
    assert.throws(() => lookupChecksum(map, 'README.md'), /Ambiguous/);

    // Exact root match wins over subdirectory match.
    const exactMap = parseChecksums(`${h1}  semrel-linux-amd64\n${h2}  other/semrel-linux-amd64\n`);
    assert.equal(lookupChecksum(exactMap, 'semrel-linux-amd64'), h1);

    assert.throws(() => parseChecksums('not-a-checksum line'));
    assert.throws(() => parseChecksums(`${h1}  same.bin\n${h2}  same.bin\n`));
    assert.throws(() => parseChecksums(`${h1}  ../escape.bin\n`));
    assert.throws(() => parseChecksums(`${h1}  /abs/path.bin\n`));
    assert.throws(() => parseChecksums(`${h1}  C:\\win\\path.bin\n`));
    assert.throws(() => parseChecksums(`${h1}  dir/\n`));
  });

  it('extracts stored and deflated ZIP binaries and rejects symlinks, traversal, duplicates, case collisions, encryption, and bad CRC', () => {
    const payload = Buffer.from('MZ-fake-semrel-exe-payload', 'utf8');
    const storedZip = buildZip([
      { name: './', data: '', extAttrs: (0o040755 << 16) >>> 0 },
      { name: 'README.md', data: 'docs' },
      { name: '././semrel.exe', data: payload, method: 0 },
    ]);
    assert.deepEqual(extractFileFromZipBuffer(storedZip, 'semrel.exe'), payload);

    const deflateZip = buildZip([{ name: 'semrel.exe', data: payload, method: 8 }]);
    assert.deepEqual(extractFileFromZipBuffer(deflateZip, 'semrel.exe'), payload);

    // Unix symlink entry (0xA000).
    const symZip = buildZip([
      { name: 'semrel.exe', data: '/etc/passwd', extAttrs: (0o120777 << 16) >>> 0 },
    ]);
    assert.throws(() => extractFileFromZipBuffer(symZip, 'semrel.exe'), /symlink/i);

    // Traversal entry anywhere in archive.
    const travZip = buildZip([
      { name: '../evil.txt', data: 'x' },
      { name: 'semrel.exe', data: payload },
    ]);
    assert.throws(() => extractFileFromZipBuffer(travZip, 'semrel.exe'), /unsafe archive entry/i);

    // Backslash entry.
    const bsZip = buildZip([{ name: 'sub\\semrel.exe', data: payload }]);
    assert.throws(() => extractFileFromZipBuffer(bsZip, 'semrel.exe'), /unsafe archive entry/i);

    // Repeated ././ duplicate.
    const dupZip = buildZip([
      { name: 'semrel.exe', data: payload },
      { name: '././semrel.exe', data: payload },
    ]);
    assert.throws(() => extractFileFromZipBuffer(dupZip, 'semrel.exe'), /duplicate/i);

    // Case-colliding entry.
    const caseZip = buildZip([
      { name: 'SEMREL.EXE', data: 'wrong' },
      { name: 'semrel.exe', data: payload },
    ]);
    assert.throws(() => extractFileFromZipBuffer(caseZip, 'semrel.exe'), /case-colliding/i);

    // Encrypted flag (on both target and non-target entries).
    const encZip = buildZip([{ name: 'semrel.exe', data: payload, flags: 0x1 }]);
    assert.throws(() => extractFileFromZipBuffer(encZip, 'semrel.exe'), /encrypted/i);
    const encOtherZip = buildZip([
      { name: 'README.md', data: 'secret', flags: 0x1 },
      { name: 'semrel.exe', data: payload },
    ]);
    assert.throws(() => extractFileFromZipBuffer(encOtherZip, 'semrel.exe'), /encrypted/i);

    // macOS (hostCreator === 19) special FIFO entry (0o010644) rejected.
    const macFifoZip = buildZip([
      { name: 'pipe', data: '', versionMadeBy: (19 << 8) | 20, extAttrs: (0o010644 << 16) >>> 0 },
      { name: 'semrel.exe', data: payload },
    ]);
    assert.throws(() => extractFileFromZipBuffer(macFifoZip, 'semrel.exe'), /non-regular/i);

    // DOS directory attribute (0x10) lacking trailing slash rejected when colliding with target.
    const dosDirZip = buildZip([
      { name: 'semrel.exe', data: '', versionMadeBy: 20, extAttrs: 0x10 },
    ]);
    assert.throws(() => extractFileFromZipBuffer(dosDirZip, 'semrel.exe'), /non-regular-file/i);

    // CRC-32 mismatch.
    const badCrcZip = buildZip([{ name: 'semrel.exe', data: payload, crcOverride: 0xdeadbeef }]);
    assert.throws(() => extractFileFromZipBuffer(badCrcZip, 'semrel.exe'), /CRC-32 mismatch/i);
  });
});

describe('http security, redaction & RFC 8288 pagination', () => {
  it('enforces HTTPS except loopback and redacts query strings', () => {
    assert.doesNotThrow(() => assertAllowedProtocol(new URL('https://api.github.com'), 'test'));
    assert.doesNotThrow(() => assertAllowedProtocol(new URL('http://127.0.0.1:8080'), 'test'));
    assert.doesNotThrow(() => assertAllowedProtocol(new URL('http://localhost:8080'), 'test'));
    assert.doesNotThrow(() => assertAllowedProtocol(new URL('http://[::1]:8080'), 'test'));
    assert.throws(() => assertAllowedProtocol(new URL('http://api.github.com'), 'test'));
    assert.throws(() => assertAllowedProtocol(new URL('file:///etc/passwd'), 'test'));

    assert.equal(
      redactUrl('https://cdn.example.com/assets/123?sig=supersecret&token=xyz'),
      'https://cdn.example.com/assets/123',
    );
  });

  it('isolates tokens to matching GitHub host (and loopback test overrides only)', () => {
    assert.equal(
      shouldAttachTokenToReleaseApi('https://api.github.com', false, {
        GITHUB_SERVER_URL: 'https://github.com',
      }),
      true,
    );
    assert.equal(
      shouldAttachTokenToReleaseApi('https://api.github.com', false, {
        GITHUB_SERVER_URL: 'https://github.com:443/',
      }),
      true,
    );
    assert.equal(
      shouldAttachTokenToReleaseApi('https://api.github.com', false, {
        GITHUB_SERVER_URL: '',
      }),
      true,
    );
    assert.equal(
      shouldAttachTokenToReleaseApi('https://api.github.com', false, {
        GITHUB_SERVER_URL: 'https://github.enterprise.internal',
      }),
      false,
    );
    assert.equal(
      shouldAttachTokenToReleaseApi('https://evil.example', true, {
        GITHUB_SERVER_URL: 'https://github.com',
      }),
      false,
    );
    assert.equal(
      shouldAttachTokenToReleaseApi('http://127.0.0.1:9999', true, {
        GITHUB_SERVER_URL: 'https://github.enterprise.internal',
      }),
      true,
    );
  });

  it('parses RFC 8288 next links strictly without matching hyphenated rels or quoted titles', () => {
    const cur = 'https://api.github.com/repos/o/r/releases?page=1';
    assert.equal(
      parseNextLinkHeader(
        '<https://api.github.com/repos/o/r/releases?page=2>; rel="next", <https://api.github.com/repos/o/r/releases?page=5>; rel="last"',
        cur,
      ),
      'https://api.github.com/repos/o/r/releases?page=2',
    );
    assert.equal(
      parseNextLinkHeader(
        '<https://api.github.com/repos/o/r/releases?page=3>; title="a, b; rel=next"; rel="prev next"',
        cur,
      ),
      'https://api.github.com/repos/o/r/releases?page=3',
    );
    assert.equal(
      parseNextLinkHeader(
        '<https://api.github.com/repos/o/r/releases?page=3>; title="p3"; rel=next',
        cur,
      ),
      'https://api.github.com/repos/o/r/releases?page=3',
    );
    // Hyphenated relations and quoted title decoys MUST NOT match.
    assert.equal(
      parseNextLinkHeader('<https://api.github.com/repos/o/r/releases?page=2>; rel="next-page"', cur),
      null,
    );
    assert.equal(
      parseNextLinkHeader('<https://api.github.com/repos/o/r/releases?page=2>; rel="not-next"', cur),
      null,
    );
    assert.equal(
      parseNextLinkHeader(
        '<https://api.github.com/repos/o/r/releases?page=2>; title="fake; rel=next"; rel="prev"',
        cur,
      ),
      null,
    );
    assert.throws(() =>
      parseNextLinkHeader('<https://evil.example/releases?page=2>; rel="next"', cur),
    );
    assert.throws(() =>
      parseNextLinkHeader('<http://127.0.0.1:8080/releases?page=2>; rel="next"', cur),
    );
  });
});

describe('core inputs, outputs, sanitization, and config validation', () => {
  it('escapes workflow commands, sanitizes info newlines, and rejects newline in addPath', () => {
    assert.equal(escapeCommandData('a%b\rc\nd'), 'a%25b%0Dc%0Ad');
    let logged = '';
    const stream = new Writable({
      write(chunk, _e, cb) {
        logged += chunk.toString('utf8');
        cb();
      },
    });
    info('line1\n::error::injected', stream);
    assert.equal(logged.includes('\n::error::'), false);
    assert.throws(() => addPath('/tmp/bad\n/usr/local/bin', {}));

    assert.equal(getInput('setup-only', { 'INPUT_SETUP-ONLY': ' true ' }), 'true');
    assert.equal(getInput('setup-only', { INPUT_SETUP_ONLY: 'false' }), 'false');
    assert.equal(getBooleanInput('setup-only', false, { 'INPUT_SETUP-ONLY': 'TRUE' }), true);
    assert.throws(() => getBooleanInput('setup-only', false, { 'INPUT_SETUP-ONLY': 'yes' }));
  });

  it('writes multiline GITHUB_OUTPUT safely with random delimiter', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'semrel-unit-'));
    try {
      const out = path.join(dir, 'output.txt');
      appendKeyValueFile(out, 'notes', 'line1\nEOF\nline2');
      const content = fs.readFileSync(out, 'utf8');
      assert.match(
        content,
        /^notes<<ghadelim_[0-9a-f]{32}\r?\nline1\nEOF\nline2\r?\nghadelim_[0-9a-f]{32}\r?\n$/,
      );
      assert.throws(() => appendKeyValueFile(out, 'bad=key', 'v'));
      assert.throws(() => appendKeyValueFile(out, 'bad<<key', 'v'));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('validates path confinement, repositories, config enums, and make-latest resolution', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'semrel-path-'));
    try {
      const sub = path.join(dir, 'sub');
      fs.mkdirSync(sub);
      assert.equal(isPathWithinOrEqual(dir, dir), true);
      assert.equal(isPathWithinOrEqual(sub, dir), true);
      assert.equal(isPathWithinOrEqual(path.dirname(dir), dir), false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }

    assert.equal(assertValidRepository('greatliontech/semrel'), 'greatliontech/semrel');
    for (const bad of ['bad', 'a/../b', './.', './repo', 'owner/.', 'owner/..', 'a/b/c']) {
      assert.throws(() => assertValidRepository(bad), `expected rejection for ${bad}`);
    }

    const cfg = parseConfig({ GITHUB_REPOSITORY: 'greatliontech/pb', INPUT_TOKEN: 'tok1' });
    assert.equal(cfg.version, 'latest');
    assert.equal(cfg.makeLatest, 'auto');
    assert.equal(cfg.markPrerelease, 'auto');
    assert.equal(cfg.signTag, 'none');
    assert.equal(cfg.releaseToken, 'tok1');

    assert.equal(resolveEffectiveMakeLatest('auto', false, false), 'true');
    assert.equal(resolveEffectiveMakeLatest('auto', true, false), 'false');
    assert.equal(resolveEffectiveMakeLatest('auto', false, true), 'false');
    assert.equal(resolveEffectiveMakeLatest('false', false, false), 'false');
    assert.equal(resolveEffectiveMakeLatest('legacy', false, false), 'legacy');
    assert.throws(() => resolveEffectiveMakeLatest('true', true, false));
    assert.throws(() => resolveEffectiveMakeLatest('true', false, true));

    assert.throws(() => parseConfig({ 'INPUT_MAKE-LATEST': 'always' }));
    assert.throws(() => parseConfig({ 'INPUT_MARK-PRERELEASE': 'maybe' }));
    assert.throws(() => parseConfig({ 'INPUT_SIGN-TAG': 'gpg' }));
  });
});
