export interface ParsedSemver {
  raw: string;
  prefix: string;
  major: bigint;
  minor: bigint;
  patch: bigint;
  prerelease: string[];
  build: string;
}

// Strict SemVer 2.0.0 with optional prefix (which may include digits, e.g. "oauth2/v",
// "pkg2-", but excludes "+" and must not end in a digit or "." so leading zeros like
// "v01.2.3" and 4-part versions like "v1.2.3.4" are rejected). Both quantifiers are lazy
// so tags with X.Y.Z in prerelease/build metadata (e.g. "1.2.3-0.1.2", "v1.2.3+1.0.0")
// bind the prefix before the primary version rather than swallowing it.
const STRICT_TAG_RE =
  /^((?:[^+]*?[^0-9.+])??)(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-((?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;

const LOOSE_SEMVER_RE =
  /^(v?)([0-9]+)(?:\.([0-9]+))?(?:\.([0-9]+))?(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;

const SIMPLE_RELEASE_TAG_RE =
  /^(v?)(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-((?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;

const DIGITS_RE = /^[0-9]+$/;

export function parseReleaseSemver(tag: string): ParsedSemver | null {
  const trimmed = tag.trim();
  const m = SIMPLE_RELEASE_TAG_RE.exec(trimmed);
  if (!m) {
    return null;
  }
  return {
    raw: trimmed,
    prefix: m[1],
    major: BigInt(m[2]),
    minor: BigInt(m[3]),
    patch: BigInt(m[4]),
    prerelease: m[5] ? m[5].split('.') : [],
    build: m[6] ?? '',
  };
}

export function parsePrefixedSemver(tag: string): ParsedSemver | null {
  const trimmed = tag.trim();
  const m = STRICT_TAG_RE.exec(trimmed);
  if (!m) {
    return null;
  }
  return {
    raw: trimmed,
    prefix: m[1],
    major: BigInt(m[2]),
    minor: BigInt(m[3]),
    patch: BigInt(m[4]),
    prerelease: m[5] ? m[5].split('.') : [],
    build: m[6] ?? '',
  };
}

// Coercing parser mirroring Masterminds/semver/v3 NewVersion (accepts v?M, v?M.m, v?M.m.p)
// used strictly to detect annotated tags that semrel <= 0.7.0 accepts without peeling.
export function parseLooseSemver(tag: string): ParsedSemver | null {
  const trimmed = tag.trim();
  const m = LOOSE_SEMVER_RE.exec(trimmed);
  if (!m) {
    return null;
  }
  return {
    raw: trimmed,
    prefix: m[1],
    major: BigInt(m[2]),
    minor: BigInt(m[3] ?? '0'),
    patch: BigInt(m[4] ?? '0'),
    prerelease: m[5] ? m[5].split('.') : [],
    build: m[6] ?? '',
  };
}

export function compareSemver(a: ParsedSemver, b: ParsedSemver): number {
  if (a.major !== b.major) return a.major < b.major ? -1 : 1;
  if (a.minor !== b.minor) return a.minor < b.minor ? -1 : 1;
  if (a.patch !== b.patch) return a.patch < b.patch ? -1 : 1;

  const aPre = a.prerelease;
  const bPre = b.prerelease;
  if (aPre.length === 0 && bPre.length === 0) {
    // Prefer "v"-prefixed tag over bare tag if identical numeric version.
    if (a.prefix === 'v' && b.prefix !== 'v') return 1;
    if (a.prefix !== 'v' && b.prefix === 'v') return -1;
    return 0;
  }
  if (aPre.length === 0) return 1;
  if (bPre.length === 0) return -1;

  const len = Math.min(aPre.length, bPre.length);
  for (let i = 0; i < len; i++) {
    const ai = aPre[i];
    const bi = bPre[i];
    if (ai === bi) continue;
    const aNum = DIGITS_RE.test(ai);
    const bNum = DIGITS_RE.test(bi);
    if (aNum && bNum) {
      const av = BigInt(ai);
      const bv = BigInt(bi);
      if (av !== bv) return av < bv ? -1 : 1;
      continue;
    }
    if (aNum) return -1;
    if (bNum) return 1;
    return ai < bi ? -1 : 1;
  }
  if (aPre.length !== bPre.length) {
    return aPre.length < bPre.length ? -1 : 1;
  }
  if (a.prefix === 'v' && b.prefix !== 'v') return 1;
  if (a.prefix !== 'v' && b.prefix === 'v') return -1;
  return 0;
}

export function compareSemverCore(a: ParsedSemver, b: ParsedSemver): number {
  if (a.major !== b.major) return a.major < b.major ? -1 : 1;
  if (a.minor !== b.minor) return a.minor < b.minor ? -1 : 1;
  if (a.patch !== b.patch) return a.patch < b.patch ? -1 : 1;
  if (a.prerelease.length === 0 && b.prerelease.length === 0) return 0;
  if (a.prerelease.length === 0) return 1;
  if (b.prerelease.length === 0) return -1;
  return compareSemver(
    { ...a, prefix: '' },
    { ...b, prefix: '' },
  );
}

export function assertSafeTagName(tag: string): string {
  const trimmed = tag.trim();
  if (
    trimmed === '' ||
    trimmed === '@' ||
    trimmed.startsWith('-') ||
    trimmed.startsWith('/') ||
    trimmed.endsWith('/') ||
    trimmed.endsWith('.') ||
    trimmed.includes('//') ||
    trimmed.includes('..') ||
    trimmed.includes('@{') ||
    trimmed.includes('\\') ||
    /[\x00-\x20\x7f~^:?*[\]]/.test(trimmed)
  ) {
    throw new Error(`Refusing invalid or unsafe Git tag name "${tag}"`);
  }
  for (const segment of trimmed.split('/')) {
    if (segment === '' || segment.startsWith('.') || segment.endsWith('.lock')) {
      throw new Error(`Refusing invalid or unsafe Git tag name "${tag}"`);
    }
  }
  return trimmed;
}

export function deriveFloatingMajorTag(tag: string): string {
  const safe = assertSafeTagName(tag);
  const parsed = parsePrefixedSemver(safe);
  if (!parsed) {
    throw new Error(`Cannot derive floating major tag from non-SemVer tag "${tag}"`);
  }
  if (parsed.prefix !== '' && !/^[A-Za-z0-9._/-]+$/.test(parsed.prefix)) {
    throw new Error(`Refusing unsafe tag prefix in "${tag}"`);
  }
  return assertSafeTagName(`${parsed.prefix}${parsed.major.toString()}`);
}
