// src/core.ts
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
function escapeCommandData(value) {
  return value.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
}
function sanitizeLogValue(value) {
  return value.replace(/[\x00-\x1f\x7f]/g, " ");
}
function info(message, stream = process.stdout) {
  const safe = message.replace(/\r?\n/g, " ").replace(/\r/g, " ");
  stream.write(`${safe}${os.EOL}`);
}
function error(message, stream = process.stdout) {
  stream.write(`::error::${escapeCommandData(message)}${os.EOL}`);
}
function setSecret(secret, stream = process.stdout) {
  if (!secret) {
    return;
  }
  stream.write(`::add-mask::${escapeCommandData(secret)}${os.EOL}`);
}
function getInput(name, env = process.env) {
  const canonicalKey = `INPUT_${name.replace(/ /g, "_").toUpperCase()}`;
  const raw = env[canonicalKey] ?? env[`INPUT_${name.replace(/[- ]/g, "_").toUpperCase()}`] ?? "";
  return raw.trim();
}
function getBooleanInput(name, defaultValue, env = process.env) {
  const raw = getInput(name, env).toLowerCase();
  if (raw === "") {
    return defaultValue;
  }
  if (raw === "true") {
    return true;
  }
  if (raw === "false") {
    return false;
  }
  throw new Error(
    `Invalid boolean value "${raw}" for input "${name}" (expected "true" or "false")`
  );
}
function appendKeyValueFile(filePath, key, value) {
  if (!key || /[=\r\n]|<</.test(key)) {
    throw new Error(`Invalid GitHub Actions key name: ${JSON.stringify(key)}`);
  }
  let delimiter = `ghadelim_${crypto.randomBytes(16).toString("hex")}`;
  while (value.includes(delimiter)) {
    delimiter = `ghadelim_${crypto.randomBytes(16).toString("hex")}`;
  }
  const payload = `${key}<<${delimiter}${os.EOL}${value}${os.EOL}${delimiter}${os.EOL}`;
  fs.appendFileSync(filePath, payload, { encoding: "utf8" });
}
function setOutput(name, value, env = process.env) {
  const filePath = env.GITHUB_OUTPUT;
  if (filePath) {
    appendKeyValueFile(filePath, name, value);
  }
}
function addPath(inputPath, env = process.env, platform = process.platform) {
  if (/[\r\n]/.test(inputPath)) {
    throw new Error("Refusing PATH entry containing newline characters");
  }
  const resolved = platform === "win32" && /^[A-Za-z]:[\\/]/.test(inputPath) ? path.win32.normalize(inputPath) : path.resolve(inputPath);
  if (/[\r\n]/.test(resolved)) {
    throw new Error("Refusing resolved PATH entry containing newline characters");
  }
  const sep2 = platform === "win32" ? ";" : ":";
  const pathKey = platform === "win32" ? Object.keys(env).find((k) => k.toLowerCase() === "path") ?? "Path" : "PATH";
  const current = env[pathKey] ?? "";
  env[pathKey] = current ? `${resolved}${sep2}${current}` : resolved;
  const githubPathFile = env.GITHUB_PATH;
  if (githubPathFile) {
    fs.appendFileSync(githubPathFile, `${resolved}${os.EOL}`, { encoding: "utf8" });
  }
}
function realpathBestEffort(targetPath) {
  const resolved = path.resolve(targetPath);
  try {
    return fs.realpathSync.native(resolved);
  } catch {
    const tail = [];
    let cur = resolved;
    while (true) {
      const parent = path.dirname(cur);
      if (parent === cur) {
        return resolved;
      }
      tail.unshift(path.basename(cur));
      cur = parent;
      try {
        const realParent = fs.realpathSync.native(cur);
        return path.join(realParent, ...tail);
      } catch {
      }
    }
  }
}
function isPathWithinOrEqual(childPath, parentDir) {
  const realChild = realpathBestEffort(childPath);
  const realParent = realpathBestEffort(parentDir);
  const rel = path.relative(realParent, realChild);
  return rel === "" || rel !== ".." && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel);
}

// src/runner.ts
import * as fs4 from "node:fs";
import * as path4 from "node:path";

// src/exec.ts
import { spawn } from "node:child_process";
function execCommand(command, args, options = {}) {
  return new Promise((resolve4, reject) => {
    const child = spawn(command, args, {
      cwd: options.cwd,
      env: options.env ?? process.env,
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true
    });
    const stdoutChunks = [];
    const stderrChunks = [];
    child.stdout.on("data", (chunk) => {
      stdoutChunks.push(chunk);
      if (options.stdoutStream) {
        options.stdoutStream.write(chunk);
      }
    });
    child.stderr.on("data", (chunk) => {
      stderrChunks.push(chunk);
      if (options.stderrStream) {
        options.stderrStream.write(chunk);
      }
    });
    child.on("error", (err) => {
      reject(new Error(`Failed to execute "${command}": ${err.message}`));
    });
    child.on("close", (code, signal) => {
      const stdout = Buffer.concat(stdoutChunks).toString("utf8");
      const stderr = Buffer.concat(stderrChunks).toString("utf8");
      if (code === null) {
        resolve4({
          exitCode: 128,
          stdout,
          stderr: stderr || `Process "${command}" terminated by signal ${signal ?? "unknown"}`
        });
        return;
      }
      resolve4({ exitCode: code, stdout, stderr });
    });
  });
}

// src/git.ts
import * as fs2 from "node:fs";
import * as os2 from "node:os";
import * as path2 from "node:path";

// src/http.ts
var DEFAULT_GITHUB_API_ORIGIN = "https://api.github.com";
var DEFAULT_GITHUB_SERVER_ORIGIN = "https://github.com";
var MAX_REDIRECTS = 5;
var DEFAULT_TIMEOUT_MS = 6e4;
var LOOPBACK_HOSTS = /* @__PURE__ */ new Set(["127.0.0.1", "localhost", "[::1]", "::1"]);
function isLoopbackUrl(url) {
  return LOOPBACK_HOSTS.has(url.hostname.toLowerCase());
}
function assertAllowedProtocol(url, context) {
  if (url.protocol === "https:") {
    return;
  }
  if (url.protocol === "http:" && isLoopbackUrl(url)) {
    return;
  }
  throw new Error(`Refusing non-HTTPS URL for ${context}: ${url.origin}`);
}
function redactUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    return `${parsed.origin}${parsed.pathname}`;
  } catch {
    return "<invalid-url>";
  }
}
function shouldAttachTokenToReleaseApi(apiBaseUrl, hasExplicitApiOverride, env = process.env) {
  let parsedApi;
  try {
    parsedApi = new URL(apiBaseUrl);
  } catch {
    return false;
  }
  if (hasExplicitApiOverride && isLoopbackUrl(parsedApi)) {
    return true;
  }
  const rawServer = (env.GITHUB_SERVER_URL || DEFAULT_GITHUB_SERVER_ORIGIN).trim();
  let serverOrigin;
  try {
    serverOrigin = new URL(rawServer).origin.toLowerCase();
  } catch {
    return false;
  }
  if (parsedApi.origin.toLowerCase() === DEFAULT_GITHUB_API_ORIGIN) {
    return serverOrigin === DEFAULT_GITHUB_SERVER_ORIGIN;
  }
  const runnerApiUrl = (env.GITHUB_API_URL || "").trim();
  if (runnerApiUrl !== "") {
    try {
      return new URL(runnerApiUrl).origin.toLowerCase() === parsedApi.origin.toLowerCase();
    } catch {
      return false;
    }
  }
  return false;
}
async function requestGitHub(method, initialUrl, token, options = {}) {
  let currentUrl = initialUrl;
  const initialParsed = new URL(initialUrl);
  assertAllowedProtocol(initialParsed, `${method} request`);
  const initialOrigin = initialParsed.origin;
  let includeAuth = Boolean(token);
  const accept = options.accept ?? "application/vnd.github+json";
  const payload = options.jsonBody !== void 0 ? JSON.stringify(options.jsonBody) : void 0;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const curParsed = new URL(currentUrl);
    assertAllowedProtocol(curParsed, `${method} request`);
    const headers = {
      Accept: accept,
      "User-Agent": "greatliontech-semrel-action",
      "X-GitHub-Api-Version": "2022-11-28"
    };
    if (includeAuth && token) {
      headers.Authorization = `Bearer ${token}`;
    }
    if (payload !== void 0) {
      headers["Content-Type"] = "application/json";
    }
    const res = await fetch(currentUrl, {
      method,
      headers,
      body: payload,
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs)
    });
    if (res.status === 301 || res.status === 302 || res.status === 303 || res.status === 307 || res.status === 308) {
      await res.body?.cancel().catch(() => {
      });
      if (method !== "GET") {
        throw new Error(
          `Refusing HTTP ${res.status} redirect on ${method} ${redactUrl(currentUrl)}`
        );
      }
      const location = res.headers.get("location");
      if (!location) {
        throw new Error(
          `HTTP ${res.status} from ${redactUrl(currentUrl)} missing Location header`
        );
      }
      const nextUrl = new URL(location, currentUrl);
      if (curParsed.protocol === "https:" && nextUrl.protocol !== "https:") {
        throw new Error(
          `Refusing insecure HTTP redirect downgrade from ${redactUrl(currentUrl)} to ${nextUrl.origin}`
        );
      }
      assertAllowedProtocol(nextUrl, "redirect target");
      if (nextUrl.origin !== initialOrigin) {
        includeAuth = false;
      }
      currentUrl = nextUrl.toString();
      continue;
    }
    const body = Buffer.from(await res.arrayBuffer());
    if (!res.ok && !(options.allowStatuses && options.allowStatuses.includes(res.status))) {
      const detail = body.length > 0 ? `: ${body.toString("utf8").slice(0, 400)}` : "";
      throw new Error(
        `HTTP ${res.status} ${res.statusText} on ${method} ${redactUrl(currentUrl)}${detail}`
      );
    }
    return {
      status: res.status,
      statusText: res.statusText,
      headers: res.headers,
      body
    };
  }
  throw new Error(`Exceeded ${MAX_REDIRECTS} HTTP redirects fetching ${redactUrl(initialUrl)}`);
}
function splitHeaderRespectingQuotes(input, delimiter) {
  const parts = [];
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
      if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inQuotes = false;
      }
      continue;
    }
    if (inAngles) {
      if (ch === ">") {
        inAngles = false;
      }
      continue;
    }
    if (ch === '"') {
      inQuotes = true;
    } else if (ch === "<") {
      inAngles = true;
    } else if (ch === delimiter) {
      parts.push(input.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(input.slice(start));
  return parts;
}
function parseNextLinkHeader(linkHeader, currentUrl) {
  if (!linkHeader) {
    return null;
  }
  const curParsed = new URL(currentUrl);
  for (const rawEntry of splitHeaderRespectingQuotes(linkHeader, ",")) {
    const segments = splitHeaderRespectingQuotes(rawEntry, ";");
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
      const eq = param.indexOf("=");
      if (eq === -1) {
        continue;
      }
      const key = param.slice(0, eq).trim().toLowerCase();
      if (key !== "rel") {
        continue;
      }
      let val = param.slice(eq + 1).trim();
      if (val.startsWith('"') && val.endsWith('"') && val.length >= 2) {
        val = val.slice(1, -1).replace(/\\(.)/g, "$1");
        const tokens = val.toLowerCase().split(/\s+/).filter(Boolean);
        if (tokens.includes("next")) {
          hasNextRel = true;
          break;
        }
      } else if (val.toLowerCase() === "next") {
        hasNextRel = true;
        break;
      }
    }
    if (!hasNextRel) {
      continue;
    }
    const nextUrl = new URL(targetMatch[1].trim(), currentUrl);
    assertAllowedProtocol(nextUrl, "pagination Link");
    if (curParsed.protocol === "https:" && nextUrl.protocol !== "https:") {
      throw new Error(`Refusing insecure pagination Link redirect to ${nextUrl.origin}`);
    }
    if (nextUrl.origin !== curParsed.origin) {
      throw new Error(
        `Refusing cross-origin pagination Link redirect from ${curParsed.origin} to ${nextUrl.origin}`
      );
    }
    return nextUrl.toString();
  }
  return null;
}

// src/semver.ts
var STRICT_TAG_RE = /^((?:[^+]*?[^0-9.+])??)(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-((?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;
var LOOSE_SEMVER_RE = /^(v?)([0-9]+)(?:\.([0-9]+))?(?:\.([0-9]+))?(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;
var SIMPLE_RELEASE_TAG_RE = /^(v?)(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-((?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;
var DIGITS_RE = /^[0-9]+$/;
function parseReleaseSemver(tag) {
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
    prerelease: m[5] ? m[5].split(".") : [],
    build: m[6] ?? ""
  };
}
function parsePrefixedSemver(tag) {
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
    prerelease: m[5] ? m[5].split(".") : [],
    build: m[6] ?? ""
  };
}
function parseLooseSemver(tag) {
  const trimmed = tag.trim();
  const m = LOOSE_SEMVER_RE.exec(trimmed);
  if (!m) {
    return null;
  }
  return {
    raw: trimmed,
    prefix: m[1],
    major: BigInt(m[2]),
    minor: BigInt(m[3] ?? "0"),
    patch: BigInt(m[4] ?? "0"),
    prerelease: m[5] ? m[5].split(".") : [],
    build: m[6] ?? ""
  };
}
function compareSemver(a, b) {
  if (a.major !== b.major) return a.major < b.major ? -1 : 1;
  if (a.minor !== b.minor) return a.minor < b.minor ? -1 : 1;
  if (a.patch !== b.patch) return a.patch < b.patch ? -1 : 1;
  const aPre = a.prerelease;
  const bPre = b.prerelease;
  if (aPre.length === 0 && bPre.length === 0) {
    if (a.prefix === "v" && b.prefix !== "v") return 1;
    if (a.prefix !== "v" && b.prefix === "v") return -1;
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
  if (a.prefix === "v" && b.prefix !== "v") return 1;
  if (a.prefix !== "v" && b.prefix === "v") return -1;
  return 0;
}
function compareSemverCore(a, b) {
  if (a.major !== b.major) return a.major < b.major ? -1 : 1;
  if (a.minor !== b.minor) return a.minor < b.minor ? -1 : 1;
  if (a.patch !== b.patch) return a.patch < b.patch ? -1 : 1;
  if (a.prerelease.length === 0 && b.prerelease.length === 0) return 0;
  if (a.prerelease.length === 0) return 1;
  if (b.prerelease.length === 0) return -1;
  return compareSemver(
    { ...a, prefix: "" },
    { ...b, prefix: "" }
  );
}
function assertSafeTagName(tag) {
  const trimmed = tag.trim();
  if (trimmed === "" || trimmed === "@" || trimmed.startsWith("-") || trimmed.startsWith("/") || trimmed.endsWith("/") || trimmed.endsWith(".") || trimmed.includes("//") || trimmed.includes("..") || trimmed.includes("@{") || trimmed.includes("\\") || /[\x00-\x20\x7f~^:?*[\]]/.test(trimmed)) {
    throw new Error(`Refusing invalid or unsafe Git tag name "${tag}"`);
  }
  for (const segment of trimmed.split("/")) {
    if (segment === "" || segment.startsWith(".") || segment.endsWith(".lock")) {
      throw new Error(`Refusing invalid or unsafe Git tag name "${tag}"`);
    }
  }
  return trimmed;
}
function deriveFloatingMajorTag(tag) {
  const safe = assertSafeTagName(tag);
  const parsed = parsePrefixedSemver(safe);
  if (!parsed) {
    throw new Error(`Cannot derive floating major tag from non-SemVer tag "${tag}"`);
  }
  if (parsed.prefix !== "" && !/^[A-Za-z0-9._/-]+$/.test(parsed.prefix)) {
    throw new Error(`Refusing unsafe tag prefix in "${tag}"`);
  }
  return assertSafeTagName(`${parsed.prefix}${parsed.major.toString()}`);
}

// src/github.ts
var REPO_SEGMENT_RE = /^[A-Za-z0-9._-]+$/;
function assertValidRepository(repo) {
  const trimmed = repo.trim();
  const parts = trimmed.split("/");
  if (parts.length !== 2) {
    throw new Error(`Invalid repository "${repo}" (expected "owner/repo")`);
  }
  const [owner, name] = parts;
  if (!REPO_SEGMENT_RE.test(owner) || !REPO_SEGMENT_RE.test(name) || owner === "." || owner === ".." || name === "." || name === ".." || owner.includes("..") || name.includes("..")) {
    throw new Error(`Invalid repository "${repo}" (expected "owner/repo")`);
  }
  return trimmed;
}
async function createGitHubRelease(options) {
  const repo = assertValidRepository(options.repository);
  const tagName = assertSafeTagName(options.tagName);
  const apiBase = options.apiBaseUrl.replace(/\/+$/, "");
  const url = `${apiBase}/repos/${repo}/releases`;
  const res = await requestGitHub("POST", url, options.token, {
    jsonBody: {
      tag_name: tagName,
      target_commitish: options.targetCommitish,
      name: tagName,
      body: options.body,
      draft: options.draft,
      prerelease: options.prerelease,
      make_latest: options.makeLatest
    }
  });
  let parsed;
  try {
    parsed = JSON.parse(res.body.toString("utf8"));
  } catch (err) {
    throw new Error(`Invalid JSON in GitHub Release creation response: ${err.message}`);
  }
  if (typeof parsed.id !== "number") {
    throw new Error("Malformed GitHub Release creation response: missing numeric id");
  }
  return {
    id: parsed.id,
    htmlUrl: typeof parsed.html_url === "string" ? parsed.html_url : "",
    uploadUrl: typeof parsed.upload_url === "string" ? parsed.upload_url : "",
    tagName: typeof parsed.tag_name === "string" ? parsed.tag_name : tagName
  };
}
function isMissingRefResponse(status, bodyText) {
  if (status === 404) {
    return true;
  }
  if (status === 422) {
    return /reference does not exist|not found/i.test(bodyText);
  }
  return false;
}
async function upsertFloatingTagRef(options) {
  const repo = assertValidRepository(options.repository);
  const tagName = assertSafeTagName(options.tagName);
  const apiBase = options.apiBaseUrl.replace(/\/+$/, "");
  const encodedRef = tagName.split("/").map(encodeURIComponent).join("/");
  const patchUrl = `${apiBase}/repos/${repo}/git/refs/tags/${encodedRef}`;
  const patchRes = await requestGitHub("PATCH", patchUrl, options.token, {
    jsonBody: { sha: options.sha, force: true },
    allowStatuses: [404, 422]
  });
  if (patchRes.status >= 200 && patchRes.status < 300) {
    return;
  }
  const patchDetail = patchRes.body.toString("utf8").slice(0, 400);
  if (!isMissingRefResponse(patchRes.status, patchDetail)) {
    throw new Error(
      `Failed to update floating tag ref "refs/tags/${tagName}" (HTTP ${patchRes.status}): ${patchDetail}`
    );
  }
  const createUrl = `${apiBase}/repos/${repo}/git/refs`;
  try {
    await requestGitHub("POST", createUrl, options.token, {
      jsonBody: { ref: `refs/tags/${tagName}`, sha: options.sha }
    });
  } catch (err) {
    throw new Error(
      `Failed to create floating tag ref "refs/tags/${tagName}" after PATCH HTTP ${patchRes.status} (${patchDetail}): ${err.message}`
    );
  }
}

// src/git.ts
var COMMIT_OID_RE = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/i;
async function resolveCommitSha(workingDir, targetRef, env) {
  const ref = targetRef.trim() || "HEAD";
  if (ref.startsWith("-")) {
    throw new Error(`Invalid target ref "${ref}"`);
  }
  const res = await execCommand("git", ["rev-parse", "--verify", `${ref}^{commit}`], {
    cwd: workingDir,
    env
  });
  if (res.exitCode !== 0) {
    throw new Error(
      `Failed to resolve target commit "${ref}" in ${workingDir}: ${res.stderr.trim() || res.stdout.trim()}`
    );
  }
  const sha = res.stdout.trim().toLowerCase();
  if (!COMMIT_OID_RE.test(sha)) {
    throw new Error(`Unexpected commit OID "${sha}" resolved for "${ref}"`);
  }
  return sha;
}
async function findAnnotatedTag(workingDir, env, predicate) {
  const res = await execCommand(
    "git",
    ["for-each-ref", "--format=%(objecttype) %(refname:lstrip=2)", "refs/tags"],
    { cwd: workingDir, env }
  );
  if (res.exitCode !== 0) {
    throw new Error(
      `Failed to inspect Git tags via git for-each-ref (exit ${res.exitCode}): ${res.stderr.trim() || res.stdout.trim()}`
    );
  }
  for (const line of res.stdout.split(/\r?\n/)) {
    const sp = line.indexOf(" ");
    if (sp === -1) {
      continue;
    }
    const objType = line.slice(0, sp);
    const name = line.slice(sp + 1);
    if (objType === "tag" && predicate(name)) {
      return name;
    }
  }
  return null;
}
async function createGitsignAnnotatedTag(options) {
  const safeTag = assertSafeTagName(options.tagName);
  const msg = options.message ?? `Release ${safeTag}`;
  const hostPlatform = options.platform ?? process.platform;
  const signEnv = { ...options.env };
  let rawRekorMode = "";
  if (hostPlatform === "win32") {
    for (const k of Object.keys(signEnv)) {
      if (k.toLowerCase() === "gitsign_rekor_mode") {
        rawRekorMode = signEnv[k] ?? "";
        delete signEnv[k];
      }
    }
  } else {
    rawRekorMode = signEnv.GITSIGN_REKOR_MODE ?? "";
  }
  const effectiveRekorMode = rawRekorMode.trim() || "offline";
  if (/[\r\n\0]/.test(effectiveRekorMode)) {
    throw new Error("Invalid GITSIGN_REKOR_MODE: must be a single line without control characters");
  }
  signEnv.GITSIGN_REKOR_MODE = effectiveRekorMode;
  const args = [
    "-c",
    "user.name=github-actions[bot]",
    "-c",
    "user.email=41898282+github-actions[bot]@users.noreply.github.com",
    "-c",
    "gpg.format=x509",
    "-c",
    `gpg.x509.program=${options.gitsignPath}`,
    "-c",
    "tag.gpgSign=true",
    "-c",
    `gitsign.rekorMode=${effectiveRekorMode}`,
    "tag",
    "-s"
  ];
  if (options.force) {
    args.push("-f");
  }
  args.push("-m", msg, "--", safeTag, options.targetSha);
  const res = await execCommand("git", args, {
    cwd: options.workingDir,
    env: signEnv
  });
  if (res.exitCode !== 0) {
    throw new Error(
      `Failed to create gitsign-signed tag "${safeTag}" (exit ${res.exitCode}): ${res.stderr.trim() || res.stdout.trim()}`
    );
  }
}
function escapeCmdPath(p) {
  return p.replace(/%/g, "%%").replace(/"/g, '""');
}
async function pushTagWithToken(options) {
  const safeTag = assertSafeTagName(options.tagName);
  const safeRepo = assertValidRepository(options.repository);
  const hostPlatform = options.platform ?? process.platform;
  const extraHeaderKeys = /* @__PURE__ */ new Set(["http.extraheader"]);
  let remoteTarget;
  if (options.gitRemote && options.gitRemote.trim() !== "") {
    remoteTarget = options.gitRemote.trim();
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(remoteTarget)) {
      const parsed = new URL(remoteTarget);
      assertAllowedProtocol(parsed, "git remote");
      const origin = parsed.origin;
      extraHeaderKeys.add(`http.${origin}/.extraheader`);
      extraHeaderKeys.add(`http.${origin}.extraheader`);
      const trimmedRemote = remoteTarget.replace(/\/+$/, "");
      extraHeaderKeys.add(`http.${trimmedRemote}/.extraheader`);
      extraHeaderKeys.add(`http.${trimmedRemote}.extraheader`);
    }
  } else {
    const rawServer = (options.env.GITHUB_SERVER_URL || "https://github.com").trim().replace(/\/+$/, "");
    const parsedServer = new URL(rawServer);
    assertAllowedProtocol(parsedServer, "GITHUB_SERVER_URL");
    remoteTarget = `${rawServer}/${safeRepo}.git`;
    extraHeaderKeys.add(`http.${rawServer}/.extraheader`);
    extraHeaderKeys.add(`http.${rawServer}.extraheader`);
    extraHeaderKeys.add(`http.${parsedServer.origin}/.extraheader`);
    extraHeaderKeys.add(`http.${parsedServer.origin}.extraheader`);
    extraHeaderKeys.add(`http.${remoteTarget}/.extraheader`);
    extraHeaderKeys.add(`http.${remoteTarget}.extraheader`);
  }
  const stageBase = options.env.RUNNER_TEMP || os2.tmpdir();
  const askpassDir = fs2.mkdtempSync(path2.join(stageBase, "semrel-askpass-"));
  try {
    let askpassScript;
    if (hostPlatform === "win32") {
      const askpassJs = path2.join(askpassDir, "askpass.mjs");
      fs2.writeFileSync(
        askpassJs,
        "const prompt = (process.argv[2] ?? '').toLowerCase();\nprocess.stdout.write((prompt.includes('username') ? 'x-access-token' : (process.env.SEMREL_GIT_TOKEN ?? '')) + '\\n');\n",
        { encoding: "utf8" }
      );
      askpassScript = path2.join(askpassDir, "askpass.cmd");
      fs2.writeFileSync(
        askpassScript,
        `@echo off\r
setlocal DisableDelayedExpansion\r
"${escapeCmdPath(process.execPath)}" "${escapeCmdPath(askpassJs)}" "%~1"\r
`,
        { encoding: "utf8" }
      );
    } else {
      askpassScript = path2.join(askpassDir, "askpass.sh");
      fs2.writeFileSync(
        askpassScript,
        '#!/bin/sh\ncase "$1" in\n  *Username*|*username*) printf "%s\\n" "x-access-token" ;;\n  *) printf "%s\\n" "$SEMREL_GIT_TOKEN" ;;\nesac\n',
        { encoding: "utf8", mode: 448 }
      );
      fs2.chmodSync(askpassScript, 448);
    }
    const pushEnv = {
      ...options.env,
      GIT_TERMINAL_PROMPT: "0",
      GIT_ASKPASS: askpassScript,
      SEMREL_GIT_TOKEN: options.token
    };
    const refspec = options.force ? `+refs/tags/${safeTag}:refs/tags/${safeTag}` : `refs/tags/${safeTag}:refs/tags/${safeTag}`;
    const args = ["-c", "credential.helper="];
    for (const key of extraHeaderKeys) {
      args.push("-c", `${key}=`);
    }
    args.push("push", "--", remoteTarget, refspec);
    const res = await execCommand("git", args, {
      cwd: options.workingDir,
      env: pushEnv
    });
    if (res.exitCode !== 0) {
      throw new Error(
        `Failed to push tag "${safeTag}" to remote (exit ${res.exitCode}): ${res.stderr.trim() || res.stdout.trim()}`
      );
    }
  } finally {
    fs2.rmSync(askpassDir, { recursive: true, force: true });
  }
}

// src/install.ts
import * as crypto2 from "node:crypto";
import * as fs3 from "node:fs";
import * as os3 from "node:os";
import * as path3 from "node:path";
import * as zlib from "node:zlib";
var DEFAULT_RELEASE_API_URL = "https://api.github.com";
var CHECKSUM_LINE_RE = /^([0-9a-fA-F]{64})\s+\*?([^\r\n]+)$/;
var MAX_RELEASE_PAGES = 10;
var ZIP_EOCD_SIG = 101010256;
var ZIP_CD_SIG = 33639248;
var ZIP_LFH_SIG = 67324752;
var MAX_EXTRACTED_BINARY_BYTES = 256 * 1024 * 1024;
function isRegularFile(filePath) {
  try {
    return fs3.statSync(filePath).isFile();
  } catch {
    return false;
  }
}
function assertExecutableFile(filePath, label) {
  let st;
  try {
    st = fs3.statSync(filePath);
  } catch {
    throw new Error(`Explicit ${label} "${filePath}" does not exist`);
  }
  if (!st.isFile()) {
    throw new Error(`Explicit ${label} "${filePath}" is not a regular file`);
  }
  if (process.platform !== "win32") {
    try {
      fs3.accessSync(filePath, fs3.constants.X_OK);
    } catch {
      throw new Error(`Explicit ${label} "${filePath}" is not executable`);
    }
  }
}
function mapPlatform(platform = process.platform, arch = process.arch) {
  let goOs;
  let goreleaserOs;
  let archiveExt;
  let binExt;
  switch (platform) {
    case "linux":
      goOs = "linux";
      goreleaserOs = "Linux";
      archiveExt = "tar.gz";
      binExt = "";
      break;
    case "darwin":
      goOs = "darwin";
      goreleaserOs = "Darwin";
      archiveExt = "tar.gz";
      binExt = "";
      break;
    case "win32":
      goOs = "windows";
      goreleaserOs = "Windows";
      archiveExt = "zip";
      binExt = ".exe";
      break;
    default:
      throw new Error(`Unsupported runner OS "${platform}" (supported: linux, darwin, win32)`);
  }
  let goArch;
  let goreleaserArch;
  switch (arch) {
    case "x64":
      goArch = "amd64";
      goreleaserArch = "x86_64";
      break;
    case "arm64":
      goArch = "arm64";
      goreleaserArch = "arm64";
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
    binExt
  };
}
function normalizeChecksumPath(rawPath) {
  const trimmed = rawPath.trim();
  if (trimmed === "" || trimmed.startsWith("/") || trimmed.startsWith("\\") || /^[A-Za-z]:/.test(trimmed) || trimmed.endsWith("/") || trimmed.endsWith("\\")) {
    throw new Error(`Unsafe file path in checksums file: ${JSON.stringify(rawPath)}`);
  }
  const slashed = trimmed.replace(/\\/g, "/").replace(/^(?:\.\/)+/, "");
  const segments = slashed.split("/");
  if (segments.some((s) => s === "" || s === "." || s === "..")) {
    throw new Error(`Unsafe file path in checksums file: ${JSON.stringify(rawPath)}`);
  }
  return slashed;
}
function parseChecksums(text) {
  const map = /* @__PURE__ */ new Map();
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) {
      continue;
    }
    const match = CHECKSUM_LINE_RE.exec(line);
    if (!match) {
      throw new Error(`Malformed line in checksums file: ${JSON.stringify(rawLine)}`);
    }
    const digest = match[1].toLowerCase();
    const relPath = normalizeChecksumPath(match[2]);
    const existing = map.get(relPath);
    if (existing !== void 0 && existing !== digest) {
      throw new Error(`Conflicting SHA-256 checksums for "${relPath}" in checksums file`);
    }
    map.set(relPath, digest);
  }
  return map;
}
function lookupChecksum(checksums, assetName) {
  const exact = checksums.get(assetName);
  if (exact !== void 0) {
    return exact;
  }
  let matchedDigest;
  let matchedPath;
  for (const [relPath, digest] of checksums.entries()) {
    if (path3.posix.basename(relPath) !== assetName) {
      continue;
    }
    if (matchedDigest !== void 0 && matchedDigest !== digest) {
      throw new Error(
        `Ambiguous conflicting SHA-256 checksums matching "${assetName}" ("${matchedPath}" vs "${relPath}")`
      );
    }
    matchedDigest = digest;
    matchedPath = relPath;
  }
  return matchedDigest;
}
function sha256Buffer(buf) {
  return crypto2.createHash("sha256").update(buf).digest("hex");
}
function selectHighestStableRelease(releases) {
  let best = null;
  let bestVer = null;
  for (const rel of releases) {
    if (!rel || rel.draft || rel.prerelease || typeof rel.tag_name !== "string") {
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
    throw new Error("No stable SemVer releases found in release list");
  }
  return best;
}
async function fetchLatestStableRelease(apiBase, repository, token) {
  const safeRepo = assertValidRepository(repository);
  const collected = [];
  let nextUrl = `${apiBase}/repos/${safeRepo}/releases?per_page=100`;
  for (let page = 0; page < MAX_RELEASE_PAGES && nextUrl !== null; page++) {
    const res = await requestGitHub("GET", nextUrl, token);
    let pageData;
    try {
      pageData = JSON.parse(res.body.toString("utf8"));
    } catch (err) {
      throw new Error(`Invalid JSON from ${redactUrl(nextUrl)}: ${err.message}`);
    }
    if (!Array.isArray(pageData)) {
      throw new Error(`Expected array of releases from ${redactUrl(nextUrl)}`);
    }
    for (const item of pageData) {
      if (item && typeof item === "object" && Array.isArray(item.assets)) {
        collected.push(item);
      }
    }
    nextUrl = parseNextLinkHeader(res.headers.get("link"), nextUrl);
  }
  if (nextUrl !== null) {
    throw new Error(
      `Release list for ${safeRepo} exceeded ${MAX_RELEASE_PAGES} pages (${collected.length} releases); refusing truncated 'latest' resolution \u2014 pin an explicit 'version' tag`
    );
  }
  return selectHighestStableRelease(collected);
}
async function fetchTaggedRelease(apiBase, repository, tag, token) {
  const safeRepo = assertValidRepository(repository);
  const safeTag = assertSafeTagName(tag);
  const url = `${apiBase}/repos/${safeRepo}/releases/tags/${encodeURIComponent(safeTag)}`;
  const res = await requestGitHub("GET", url, token);
  let release;
  try {
    release = JSON.parse(res.body.toString("utf8"));
  } catch (err) {
    throw new Error(`Invalid JSON from ${redactUrl(url)}: ${err.message}`);
  }
  if (!release || typeof release.tag_name !== "string" || !Array.isArray(release.assets)) {
    throw new Error(`Malformed release payload from ${redactUrl(url)}`);
  }
  const resolvedTag = assertSafeTagName(release.tag_name);
  if (resolvedTag !== safeTag) {
    throw new Error(
      `Requested release tag "${safeTag}" in ${safeRepo}, but API returned mismatched tag "${resolvedTag}"`
    );
  }
  return release;
}
function cacheKeyForTag(tag) {
  const safe = assertSafeTagName(tag);
  const parsed = parseReleaseSemver(safe);
  if (!parsed) {
    throw new Error(`Refusing non-SemVer release tag "${tag}"`);
  }
  return safe.replace(/[^A-Za-z0-9._+-]/g, "_");
}
function resolveToolCacheDir(env, toolName, tagKey, nodeArch) {
  const root = env.RUNNER_TOOL_CACHE || path3.join(env.RUNNER_TEMP || os3.tmpdir(), "semrel-tool-cache");
  return path3.join(root, toolName, tagKey, nodeArch);
}
function atomicInstallBinary(stagedBin, destDir, destBin, binName, hostPlatform = process.platform) {
  const stagedSha = sha256Buffer(fs3.readFileSync(stagedBin));
  if (hostPlatform !== "win32") {
    fs3.chmodSync(stagedBin, 493);
  }
  fs3.mkdirSync(destDir, { recursive: true });
  try {
    fs3.renameSync(stagedBin, destBin);
    return;
  } catch (err) {
    const code = err.code;
    const isCrossDevice = code === "EXDEV";
    const isWinReplaceRace = hostPlatform === "win32" && (code === "EPERM" || code === "EACCES" || code === "EBUSY");
    if (!isCrossDevice && !isWinReplaceRace) {
      if (isRegularFile(destBin) && sha256Buffer(fs3.readFileSync(destBin)) === stagedSha) {
        return;
      }
      throw err;
    }
  }
  const localTmp = path3.join(
    destDir,
    `.${binName}.${process.pid}.${crypto2.randomBytes(6).toString("hex")}`
  );
  try {
    fs3.copyFileSync(stagedBin, localTmp);
    if (hostPlatform !== "win32") {
      fs3.chmodSync(localTmp, 493);
    }
    fs3.renameSync(localTmp, destBin);
  } catch (err) {
    if (isRegularFile(destBin) && sha256Buffer(fs3.readFileSync(destBin)) === stagedSha) {
      return;
    }
    throw err;
  } finally {
    fs3.rmSync(localTmp, { force: true });
  }
}
function tokenForAssetUrl(assetUrl, apiBase, effectiveToken) {
  if (!effectiveToken) {
    return void 0;
  }
  try {
    return new URL(assetUrl).origin === new URL(apiBase).origin ? effectiveToken : void 0;
  } catch {
    return void 0;
  }
}
function normalizeArchiveEntry(entry, archiveName) {
  if (entry.startsWith("/") || entry.startsWith("\\") || /^[A-Za-z]:/.test(entry) || entry.includes("\\") || entry.includes("\0")) {
    throw new Error(`Refusing unsafe archive entry "${entry}" in "${archiveName}"`);
  }
  const stripped = entry.replace(/^(?:\.\/)+/, "").replace(/\/+$/, "");
  if (stripped === "" || stripped === ".") {
    return "";
  }
  const segments = stripped.split("/");
  if (segments.some((s) => s === "" || s === "." || s === "..")) {
    throw new Error(`Refusing unsafe archive entry "${entry}" in "${archiveName}"`);
  }
  return stripped;
}
function extractFileFromZipBuffer(zipBuf, binName, archiveName = "archive.zip") {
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
  if (diskNum !== 0 || cdDisk !== 0 || diskEntries !== entryCount || entryCount === 65535 || cdSize === 4294967295 || cdOffset === 4294967295) {
    throw new Error(`Unsupported multi-disk or ZIP64 archive "${archiveName}"`);
  }
  if (cdOffset + cdSize > eocdOffset) {
    throw new Error(`Corrupt ZIP archive "${archiveName}": central directory out of bounds`);
  }
  let match = null;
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
    const rawName = zipBuf.subarray(offset + 46, offset + 46 + nameLen).toString("utf8");
    offset = headerEnd;
    if ((flags & 1) !== 0) {
      throw new Error(`Refusing encrypted ZIP entry "${rawName}" in "${archiveName}"`);
    }
    const hostCreator = versionMadeBy >> 8;
    const unixModeType = extAttrs >>> 16 & 61440;
    if (unixModeType === 40960) {
      throw new Error(`Refusing symlink entry "${rawName}" in "${archiveName}"`);
    }
    if ((hostCreator === 3 || hostCreator === 19) && unixModeType !== 0 && unixModeType !== 32768 && unixModeType !== 16384) {
      throw new Error(`Refusing non-regular entry "${rawName}" in "${archiveName}"`);
    }
    const isDosDir = (hostCreator === 0 || hostCreator === 10) && (extAttrs & 16) !== 0;
    const isDir = rawName.endsWith("/") || unixModeType === 16384 || isDosDir;
    const normalized = normalizeArchiveEntry(rawName, archiveName);
    if (normalized === "") {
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
        if (compressedSize === 4294967295 || uncompressedSize === 4294967295 || localHeaderOffset === 4294967295) {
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
          name: rawName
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
  let extracted;
  if (match.method === 0) {
    extracted = Buffer.from(compressed);
  } else if (match.method === 8) {
    extracted = zlib.inflateRawSync(compressed, { maxOutputLength: MAX_EXTRACTED_BINARY_BYTES });
  } else {
    throw new Error(
      `Unsupported ZIP compression method ${match.method} for "${match.name}" in "${archiveName}"`
    );
  }
  if (extracted.length !== match.uncompressedSize) {
    throw new Error(
      `Corrupt ZIP entry "${match.name}": expected ${match.uncompressedSize} bytes, got ${extracted.length}`
    );
  }
  const actualCrc = zlib.crc32(extracted) >>> 0;
  if (actualCrc !== match.crc >>> 0) {
    throw new Error(
      `CRC-32 mismatch for ZIP entry "${match.name}": expected ${match.crc.toString(16)}, got ${actualCrc.toString(16)}`
    );
  }
  return extracted;
}
async function extractBinaryFromArchive(archiveBytes, archiveName, archiveExt, stageDir, binName, env) {
  if (archiveExt === "zip") {
    const binBuf = extractFileFromZipBuffer(archiveBytes, binName, archiveName);
    const outPath = path3.join(stageDir, binName);
    fs3.writeFileSync(outPath, binBuf, { mode: 493 });
    return outPath;
  }
  const archivePath = path3.join(stageDir, archiveName);
  const extractDir = path3.join(stageDir, "extract");
  fs3.mkdirSync(extractDir, { recursive: true });
  fs3.writeFileSync(archivePath, archiveBytes);
  const verboseRes = await execCommand("tar", ["-tvzf", archivePath], { env });
  if (verboseRes.exitCode !== 0) {
    throw new Error(`Failed to inspect tar archive "${archiveName}": ${verboseRes.stderr.trim()}`);
  }
  for (const rawLine of verboseRes.stdout.split(/\r?\n/)) {
    const line = rawLine.trimStart();
    if (!line) {
      continue;
    }
    const typeChar = line[0];
    if (typeChar !== "-" && typeChar !== "d") {
      throw new Error(
        `Refusing non-regular tar entry (type "${typeChar}") in "${archiveName}": ${sanitizeLogValue(line.slice(0, 120))}`
      );
    }
  }
  const listRes = await execCommand("tar", ["-tzf", archivePath], { env });
  if (listRes.exitCode !== 0) {
    throw new Error(`Failed to list tar archive "${archiveName}": ${listRes.stderr.trim()}`);
  }
  const entries = listRes.stdout.split(/\r?\n/).map((l) => l.trim()).filter((l) => l.length > 0);
  let targetMember = null;
  for (const entry of entries) {
    const normalized = normalizeArchiveEntry(entry, archiveName);
    if (normalized === "") {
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
    "tar",
    ["-xzf", archivePath, "-C", extractDir, "--", targetMember],
    { env }
  );
  if (extRes.exitCode !== 0) {
    throw new Error(`Failed to extract "${targetMember}": ${extRes.stderr.trim()}`);
  }
  const candidate = path3.join(extractDir, binName);
  let st;
  try {
    st = fs3.lstatSync(candidate);
  } catch {
    throw new Error(`Extracted archive "${archiveName}" does not contain "${binName}" at root`);
  }
  if (!st.isFile() || st.isSymbolicLink()) {
    throw new Error(`Refusing non-regular-file "${binName}" extracted from "${archiveName}"`);
  }
  return candidate;
}
async function probeSemrelVersion(explicitPath, cwd, env) {
  const first = await execCommand(explicitPath, ["--version"], { cwd, env });
  if (first.exitCode === 0) {
    const rawOut = first.stdout.trim();
    return rawOut.replace(/^semrel\s+version\s+/i, "").trim() || rawOut;
  }
  const combinedErr = `${first.stderr} ${first.stdout}`;
  if (/could not find \.git|could not open repository/i.test(combinedErr)) {
    const probeBase = env.RUNNER_TEMP || os3.tmpdir();
    const probeDir = fs3.mkdtempSync(path3.join(probeBase, "semrel-probe-"));
    try {
      const initRes = await execCommand("git", ["init", "-q"], { cwd: probeDir, env });
      if (initRes.exitCode === 0) {
        const retry = await execCommand(explicitPath, ["--version"], { cwd: probeDir, env });
        if (retry.exitCode === 0) {
          const rawOut = retry.stdout.trim();
          return rawOut.replace(/^semrel\s+version\s+/i, "").trim() || rawOut;
        }
      }
    } finally {
      fs3.rmSync(probeDir, { recursive: true, force: true });
    }
  }
  throw new Error(
    `Failed to run "${explicitPath} --version" (exit ${first.exitCode}): ${first.stderr.trim() || first.stdout.trim()}`
  );
}
async function resolveAndInstallSemrel(options) {
  const env = options.env ?? process.env;
  const platform = options.platform ?? process.platform;
  const arch = options.arch ?? process.arch;
  const stream = options.logStream ?? process.stdout;
  const baseDir = options.workspaceDir || env.GITHUB_WORKSPACE || process.cwd();
  if (options.semrelPathInput && options.semrelPathInput.trim() !== "") {
    const raw = options.semrelPathInput.trim();
    const explicitPath = path3.isAbsolute(raw) ? path3.normalize(raw) : path3.resolve(baseDir, raw);
    assertExecutableFile(explicitPath, "semrel-path");
    const parsedVer = await probeSemrelVersion(explicitPath, options.cwd, env);
    addPath(path3.dirname(explicitPath), env, platform);
    info(
      `Using pre-installed semrel ${sanitizeLogValue(parsedVer)} at ${sanitizeLogValue(explicitPath)}`,
      stream
    );
    return { version: parsedVer, binPath: explicitPath };
  }
  const target = mapPlatform(platform, arch);
  const binName = `semrel${target.binExt}`;
  const reqRaw = options.version.trim();
  const isLatest = reqRaw === "" || reqRaw.toLowerCase() === "latest";
  if (!isLatest) {
    const key2 = cacheKeyForTag(reqRaw);
    const cachedBin = path3.join(resolveToolCacheDir(env, "semrel", key2, target.nodeArch), binName);
    if (isRegularFile(cachedBin)) {
      addPath(path3.dirname(cachedBin), env, platform);
      info(`Found cached semrel ${reqRaw} in tool cache (${cachedBin})`, stream);
      return { version: reqRaw, binPath: cachedBin };
    }
  }
  const hasExplicitApi = Boolean(options.apiBaseUrl && options.apiBaseUrl.trim() !== "");
  const apiBase = (hasExplicitApi ? options.apiBaseUrl : DEFAULT_RELEASE_API_URL).replace(
    /\/+$/,
    ""
  );
  const effectiveToken = shouldAttachTokenToReleaseApi(apiBase, hasExplicitApi, env) ? options.token : void 0;
  const repository = assertValidRepository(options.repository ?? "greatliontech/semrel");
  const release = isLatest ? await fetchLatestStableRelease(apiBase, repository, effectiveToken) : await fetchTaggedRelease(apiBase, repository, reqRaw, effectiveToken);
  const resolvedTag = assertSafeTagName(release.tag_name);
  const key = cacheKeyForTag(resolvedTag);
  const destDir = resolveToolCacheDir(env, "semrel", key, target.nodeArch);
  const destBin = path3.join(destDir, binName);
  if (isRegularFile(destBin)) {
    addPath(destDir, env, platform);
    info(`Found cached semrel ${resolvedTag} in tool cache (${destBin})`, stream);
    return { version: resolvedTag, binPath: destBin };
  }
  const rawBinAssetName = `semrel-${target.goOs}-${target.goArch}${target.binExt}`;
  const archiveAssetName = `semrel_${target.goreleaserOs}_${target.goreleaserArch}.${target.archiveExt}`;
  const verNoV = resolvedTag.startsWith("v") ? resolvedTag.slice(1) : resolvedTag;
  const goreleaserChecksumsName = `semrel_${verNoV}_checksums.txt`;
  const rawBinAsset = release.assets.find((a) => a.name === rawBinAssetName);
  const archiveAsset = release.assets.find((a) => a.name === archiveAssetName);
  const isRaw = rawBinAsset !== void 0;
  const selectedAsset = rawBinAsset ?? archiveAsset;
  if (!selectedAsset) {
    throw new Error(
      `Release ${resolvedTag} in ${repository} contains neither "${rawBinAssetName}" nor "${archiveAssetName}"`
    );
  }
  const checksumAsset = isRaw ? release.assets.find((a) => a.name === "checksums.txt") : release.assets.find((a) => a.name === goreleaserChecksumsName) ?? release.assets.find((a) => a.name === "checksums.txt");
  if (!checksumAsset) {
    throw new Error(
      `Release ${resolvedTag} in ${repository} does not contain a checksums file; refusing unverified binary install`
    );
  }
  info(`Downloading semrel ${resolvedTag} (${selectedAsset.name})...`, stream);
  const [checksumRes, assetRes] = await Promise.all([
    requestGitHub(
      "GET",
      checksumAsset.url,
      tokenForAssetUrl(checksumAsset.url, apiBase, effectiveToken),
      { accept: "application/octet-stream", timeoutMs: 12e4 }
    ),
    requestGitHub(
      "GET",
      selectedAsset.url,
      tokenForAssetUrl(selectedAsset.url, apiBase, effectiveToken),
      { accept: "application/octet-stream", timeoutMs: 3e5 }
    )
  ]);
  const checksums = parseChecksums(checksumRes.body.toString("utf8"));
  const expectedSha = lookupChecksum(checksums, selectedAsset.name);
  if (!expectedSha) {
    throw new Error(
      `${checksumAsset.name} in release ${resolvedTag} has no entry for "${selectedAsset.name}"`
    );
  }
  const actualSha = sha256Buffer(assetRes.body);
  if (actualSha !== expectedSha) {
    throw new Error(
      `SHA-256 mismatch for ${selectedAsset.name} (${resolvedTag}): expected ${expectedSha}, got ${actualSha}`
    );
  }
  const stageBase = env.RUNNER_TEMP || os3.tmpdir();
  const stageDir = fs3.mkdtempSync(path3.join(stageBase, "semrel-install-"));
  try {
    let stagedBin;
    if (isRaw) {
      stagedBin = path3.join(stageDir, binName);
      fs3.writeFileSync(stagedBin, assetRes.body, { mode: 493 });
    } else {
      stagedBin = await extractBinaryFromArchive(
        assetRes.body,
        selectedAsset.name,
        target.archiveExt,
        stageDir,
        binName,
        env
      );
    }
    atomicInstallBinary(stagedBin, destDir, destBin, binName);
  } finally {
    fs3.rmSync(stageDir, { recursive: true, force: true });
  }
  addPath(destDir, env, platform);
  info(
    `Installed and verified semrel ${resolvedTag} (sha256:${actualSha.slice(0, 12)}...)`,
    stream
  );
  return { version: resolvedTag, binPath: destBin };
}
async function resolveAndInstallGitsign(options) {
  const env = options.env ?? process.env;
  const platform = options.platform ?? process.platform;
  const arch = options.arch ?? process.arch;
  const stream = options.logStream ?? process.stdout;
  const baseDir = options.workspaceDir || env.GITHUB_WORKSPACE || process.cwd();
  if (options.gitsignPathInput && options.gitsignPathInput.trim() !== "") {
    const raw = options.gitsignPathInput.trim();
    const explicitPath = path3.isAbsolute(raw) ? path3.normalize(raw) : path3.resolve(baseDir, raw);
    assertExecutableFile(explicitPath, "gitsign-path");
    addPath(path3.dirname(explicitPath), env, platform);
    info(`Using pre-installed gitsign at ${sanitizeLogValue(explicitPath)}`, stream);
    return { version: "custom", binPath: explicitPath };
  }
  const target = mapPlatform(platform, arch);
  const binName = `gitsign${target.binExt}`;
  const reqTag = assertSafeTagName(options.version.trim() || "v0.18.0");
  const key = cacheKeyForTag(reqTag);
  const destDir = resolveToolCacheDir(env, "gitsign", key, target.nodeArch);
  const destBin = path3.join(destDir, binName);
  if (isRegularFile(destBin)) {
    addPath(destDir, env, platform);
    info(`Found cached gitsign ${reqTag} in tool cache (${destBin})`, stream);
    return { version: reqTag, binPath: destBin };
  }
  const hasExplicitApi = Boolean(options.apiBaseUrl && options.apiBaseUrl.trim() !== "");
  const apiBase = (hasExplicitApi ? options.apiBaseUrl : DEFAULT_RELEASE_API_URL).replace(
    /\/+$/,
    ""
  );
  const effectiveToken = shouldAttachTokenToReleaseApi(apiBase, hasExplicitApi, env) ? options.token : void 0;
  const repository = assertValidRepository(options.repository ?? "sigstore/gitsign");
  const release = await fetchTaggedRelease(apiBase, repository, reqTag, effectiveToken);
  const resolvedTag = assertSafeTagName(release.tag_name);
  const verNoV = resolvedTag.startsWith("v") ? resolvedTag.slice(1) : resolvedTag;
  const assetName = `gitsign_${verNoV}_${target.goOs}_${target.goArch}${target.binExt}`;
  const asset = release.assets.find((a) => a.name === assetName);
  if (!asset) {
    throw new Error(`Release ${resolvedTag} in ${repository} does not contain "${assetName}"`);
  }
  const preferredSums = target.goOs === "darwin" ? "checksums-darwin.txt" : "checksums.txt";
  const checksumAsset = release.assets.find((a) => a.name === preferredSums) ?? release.assets.find((a) => a.name === "checksums.txt");
  if (!checksumAsset) {
    throw new Error(
      `Release ${resolvedTag} in ${repository} does not contain "${preferredSums}"; refusing unverified gitsign install`
    );
  }
  info(`Downloading gitsign ${resolvedTag} (${asset.name})...`, stream);
  const [checksumRes, binRes] = await Promise.all([
    requestGitHub(
      "GET",
      checksumAsset.url,
      tokenForAssetUrl(checksumAsset.url, apiBase, effectiveToken),
      { accept: "application/octet-stream", timeoutMs: 12e4 }
    ),
    requestGitHub(
      "GET",
      asset.url,
      tokenForAssetUrl(asset.url, apiBase, effectiveToken),
      { accept: "application/octet-stream", timeoutMs: 3e5 }
    )
  ]);
  const checksums = parseChecksums(checksumRes.body.toString("utf8"));
  const expectedSha = lookupChecksum(checksums, asset.name);
  if (!expectedSha) {
    throw new Error(
      `${checksumAsset.name} in release ${resolvedTag} has no entry for "${asset.name}"`
    );
  }
  const actualSha = sha256Buffer(binRes.body);
  if (actualSha !== expectedSha) {
    throw new Error(
      `SHA-256 mismatch for ${asset.name} (${resolvedTag}): expected ${expectedSha}, got ${actualSha}`
    );
  }
  const stageBase = env.RUNNER_TEMP || os3.tmpdir();
  const stageDir = fs3.mkdtempSync(path3.join(stageBase, "gitsign-install-"));
  try {
    const stagedBin = path3.join(stageDir, binName);
    fs3.writeFileSync(stagedBin, binRes.body, { mode: 493 });
    atomicInstallBinary(stagedBin, destDir, destBin, binName);
  } finally {
    fs3.rmSync(stageDir, { recursive: true, force: true });
  }
  addPath(destDir, env, platform);
  info(
    `Installed and verified gitsign ${resolvedTag} (sha256:${actualSha.slice(0, 12)}...)`,
    stream
  );
  return { version: resolvedTag, binPath: destBin };
}

// src/runner.ts
var MIN_ANNOTATED_TAG_SEMREL = parseReleaseSemver("0.7.1");
function isSemrelAnnotatedTagSafe(versionStr) {
  const parsed = parseReleaseSemver(versionStr);
  if (!parsed) {
    return false;
  }
  return compareSemverCore(parsed, MIN_ANNOTATED_TAG_SEMREL) >= 0;
}
function resolveEffectiveMakeLatest(requested, draft, isPrerelease) {
  if (requested === "auto") {
    return draft || isPrerelease ? "false" : "true";
  }
  if (requested === "true" && (draft || isPrerelease)) {
    throw new Error(
      `Invalid make-latest="true" for a ${draft ? "draft" : "prerelease"} release (GitHub Releases API forbids marking drafts or prereleases as latest; use "auto" or "false")`
    );
  }
  return requested;
}
function parseConfig(env = process.env) {
  const version = getInput("version", env) || "latest";
  const semrelPath = getInput("semrel-path", env);
  const setupOnly = getBooleanInput("setup-only", false, env);
  const workingDirectory = getInput("working-directory", env) || ".";
  const prerelease = getInput("prerelease", env);
  const build = getInput("build", env);
  const currentBranchOnly = getBooleanInput("current-branch-only", false, env);
  const release = getBooleanInput("release", false, env);
  const target = getInput("target", env);
  const draft = getBooleanInput("draft", false, env);
  const rawMarkPre = (getInput("mark-prerelease", env) || "auto").toLowerCase();
  if (rawMarkPre !== "auto" && rawMarkPre !== "true" && rawMarkPre !== "false") {
    throw new Error(
      `Invalid mark-prerelease "${rawMarkPre}" (expected "auto", "true", or "false")`
    );
  }
  const markPrerelease = rawMarkPre;
  const rawMakeLatest = (getInput("make-latest", env) || "auto").toLowerCase();
  if (rawMakeLatest !== "auto" && rawMakeLatest !== "true" && rawMakeLatest !== "false" && rawMakeLatest !== "legacy") {
    throw new Error(
      `Invalid make-latest "${rawMakeLatest}" (expected "auto", "true", "false", or "legacy")`
    );
  }
  const makeLatest = rawMakeLatest;
  const floatingMajor = getBooleanInput("floating-major", false, env);
  const rawSignTag = (getInput("sign-tag", env) || "none").toLowerCase();
  if (rawSignTag !== "none" && rawSignTag !== "gitsign") {
    throw new Error(`Invalid sign-tag "${rawSignTag}" (expected "none" or "gitsign")`);
  }
  const signTag = rawSignTag;
  const gitsignVersion = getInput("gitsign-version", env) || "v0.18.0";
  const gitsignPath = getInput("gitsign-path", env);
  const dryRun = getBooleanInput("dry-run", false, env);
  const token = getInput("token", env);
  const releaseToken = getInput("release-token", env) || token;
  const repository = getInput("repository", env) || (env.GITHUB_REPOSITORY ?? "").trim();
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
    repository
  };
}
function resolveWorkingDir(workspaceDir, workingDirInput) {
  const resolved = path4.isAbsolute(workingDirInput) ? path4.normalize(workingDirInput) : path4.resolve(workspaceDir, workingDirInput);
  if (!isPathWithinOrEqual(resolved, workspaceDir)) {
    throw new Error(
      `working-directory "${workingDirInput}" escapes GITHUB_WORKSPACE "${workspaceDir}"`
    );
  }
  let st;
  try {
    st = fs4.statSync(resolved);
  } catch {
    throw new Error(`working-directory "${resolved}" does not exist`);
  }
  if (!st.isDirectory()) {
    throw new Error(`working-directory "${resolved}" is not a directory`);
  }
  return resolved;
}
function writeOutputs(result, env) {
  setOutput("semrel-version", result.semrelVersion, env);
  setOutput("semrel-path", result.semrelPath, env);
  setOutput("current-version", result.currentVersion, env);
  setOutput("next-version", result.nextVersion, env);
  setOutput("released", result.released ? "true" : "false", env);
  setOutput("release-id", result.releaseId, env);
  setOutput("release-url", result.releaseUrl, env);
  setOutput("upload-url", result.uploadUrl, env);
  setOutput("floating-tag", result.floatingTag, env);
  setOutput("tag-signed", result.tagSigned ? "true" : "false", env);
  setOutput("notes", result.notes, env);
}
async function runAction(options = {}) {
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
  if (cfg.release && cfg.draft && cfg.signTag === "gitsign") {
    throw new Error(
      'Cannot combine draft="true" with sign-tag="gitsign" (gitsign pushes a live annotated tag and records a permanent public Sigstore Rekor entry immediately)'
    );
  }
  const workspaceDir = path4.resolve(env.GITHUB_WORKSPACE || process.cwd());
  const workingDir = cfg.setupOnly ? void 0 : resolveWorkingDir(workspaceDir, cfg.workingDirectory);
  const installed = await resolveAndInstallSemrel({
    version: cfg.version,
    semrelPathInput: cfg.semrelPath,
    workspaceDir,
    cwd: workingDir,
    token: cfg.token || void 0,
    env,
    platform,
    arch,
    apiBaseUrl: options.releaseApiBaseUrl,
    repository: options.semrelRepository,
    logStream: stream
  });
  if (cfg.setupOnly) {
    if (cfg.signTag === "gitsign") {
      await resolveAndInstallGitsign({
        version: cfg.gitsignVersion,
        gitsignPathInput: cfg.gitsignPath,
        workspaceDir,
        token: cfg.token || void 0,
        env,
        platform,
        arch,
        apiBaseUrl: options.gitsignApiBaseUrl ?? options.releaseApiBaseUrl,
        repository: options.gitsignRepository,
        logStream: stream
      });
    }
    const result2 = {
      semrelVersion: installed.version,
      semrelPath: installed.binPath,
      currentVersion: "",
      nextVersion: "",
      released: false,
      releaseId: "",
      releaseUrl: "",
      uploadUrl: "",
      floatingTag: "",
      tagSigned: false,
      notes: ""
    };
    writeOutputs(result2, env);
    return result2;
  }
  const annotatedSafe = isSemrelAnnotatedTagSafe(installed.version);
  if (cfg.signTag === "gitsign" && !annotatedSafe) {
    throw new Error(
      `sign-tag="gitsign" requires semrel >= 0.7.1 (resolved "${sanitizeLogValue(installed.version)}"): semrel <= 0.7.0 does not peel annotated Git tags, causing repeated version bumps on subsequent runs`
    );
  }
  const calcArgs = ["release", "--dry-run", "--json"];
  if (cfg.currentBranchOnly) {
    calcArgs.push("--current-branch-only");
  }
  if (cfg.prerelease) {
    calcArgs.push("--prerelease", cfg.prerelease);
  }
  if (cfg.build) {
    calcArgs.push("--build", cfg.build);
  }
  const calcRes = await execCommand(installed.binPath, calcArgs, { cwd: workingDir, env });
  if (calcRes.exitCode !== 0) {
    throw new Error(
      `semrel release --dry-run --json failed (exit ${calcRes.exitCode}): ${calcRes.stderr.trim() || calcRes.stdout.trim()}`
    );
  }
  let calcPayload;
  try {
    calcPayload = JSON.parse(calcRes.stdout.trim());
  } catch (err) {
    throw new Error(
      `Malformed JSON from semrel release --dry-run --json: ${err.message} (stdout: ${JSON.stringify(calcRes.stdout.slice(0, 200))})`
    );
  }
  if (typeof calcPayload.current !== "string" || typeof calcPayload.next !== "string") {
    throw new Error(
      `Missing string current/next fields in semrel release --dry-run --json output: ${JSON.stringify(calcRes.stdout.slice(0, 200))}`
    );
  }
  const currentVersion = calcPayload.current.trim();
  const nextVersion = calcPayload.next.trim();
  if (!annotatedSafe) {
    const safeCurrent = currentVersion !== "" ? assertSafeTagName(currentVersion) : "";
    const parsedCurrent = safeCurrent !== "" ? parsePrefixedSemver(safeCurrent) ?? parseLooseSemver(safeCurrent) : null;
    const badTag = await findAnnotatedTag(workingDir, env, (name) => {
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
        `Release tag "${sanitizeLogValue(badTag)}" is an annotated/signed Git tag, which semrel "${sanitizeLogValue(installed.version)}" cannot peel safely (upgrade to semrel >= 0.7.1)`
      );
    }
  }
  info(
    `semrel: current=${sanitizeLogValue(currentVersion) || "(none)"}, next=${sanitizeLogValue(nextVersion) || "(none)"}`,
    stream
  );
  if (nextVersion === "" || nextVersion === currentVersion) {
    info("No version bump warranted; skipping release.", stream);
    const result2 = {
      semrelVersion: installed.version,
      semrelPath: installed.binPath,
      currentVersion,
      nextVersion,
      released: false,
      releaseId: "",
      releaseUrl: "",
      uploadUrl: "",
      floatingTag: "",
      tagSigned: false,
      notes: ""
    };
    writeOutputs(result2, env);
    return result2;
  }
  const safeNextTag = assertSafeTagName(nextVersion);
  const notesArgs = ["release", "--notes-only"];
  if (cfg.currentBranchOnly) {
    notesArgs.push("--current-branch-only");
  }
  if (cfg.prerelease) {
    notesArgs.push("--prerelease", cfg.prerelease);
  }
  if (cfg.build) {
    notesArgs.push("--build", cfg.build);
  }
  const notesRes = await execCommand(installed.binPath, notesArgs, { cwd: workingDir, env });
  if (notesRes.exitCode !== 0) {
    throw new Error(
      `semrel release --notes-only failed (exit ${notesRes.exitCode}): ${notesRes.stderr.trim() || notesRes.stdout.trim()}`
    );
  }
  const notes = notesRes.stdout.trimEnd();
  const parsedNext = parsePrefixedSemver(safeNextTag);
  const isPrerelease = cfg.markPrerelease === "true" ? true : cfg.markPrerelease === "false" ? false : Boolean(parsedNext && parsedNext.prerelease.length > 0);
  const effectiveMakeLatest = cfg.release ? resolveEffectiveMakeLatest(cfg.makeLatest, cfg.draft, isPrerelease) : "false";
  let plannedFloatingTag = "";
  if (cfg.release && cfg.floatingMajor && !cfg.draft && !isPrerelease) {
    const candidate = deriveFloatingMajorTag(safeNextTag);
    if (candidate !== safeNextTag) {
      plannedFloatingTag = candidate;
    }
  }
  if (!cfg.release || cfg.dryRun) {
    if (cfg.release && cfg.dryRun) {
      info(
        `[dry-run] Would release ${safeNextTag} (sign-tag=${cfg.signTag}, make-latest=${effectiveMakeLatest}, prerelease=${isPrerelease}${plannedFloatingTag ? `, floating-tag=${plannedFloatingTag}` : ""}).`,
        stream
      );
    }
    const result2 = {
      semrelVersion: installed.version,
      semrelPath: installed.binPath,
      currentVersion,
      nextVersion: safeNextTag,
      released: false,
      releaseId: "",
      releaseUrl: "",
      uploadUrl: "",
      floatingTag: "",
      tagSigned: false,
      notes
    };
    writeOutputs(result2, env);
    return result2;
  }
  if (!cfg.releaseToken) {
    throw new Error('Creating a release requires "release-token" or "token" to be set');
  }
  const repository = assertValidRepository(cfg.repository);
  const targetSha = await resolveCommitSha(workingDir, cfg.target, env);
  let gitsignBin = "";
  let tagSigned = false;
  if (cfg.signTag === "gitsign") {
    const installedGitsign = await resolveAndInstallGitsign({
      version: cfg.gitsignVersion,
      gitsignPathInput: cfg.gitsignPath,
      workspaceDir,
      token: cfg.token || void 0,
      env,
      platform,
      arch,
      apiBaseUrl: options.gitsignApiBaseUrl ?? options.releaseApiBaseUrl,
      repository: options.gitsignRepository,
      logStream: stream
    });
    gitsignBin = installedGitsign.binPath;
    info(`Signing annotated tag ${safeNextTag} at ${targetSha} with gitsign...`, stream);
    await createGitsignAnnotatedTag({
      workingDir,
      tagName: safeNextTag,
      targetSha,
      gitsignPath: gitsignBin,
      env,
      platform: process.platform
    });
    info(`Pushing signed tag ${safeNextTag}...`, stream);
    await pushTagWithToken({
      workingDir,
      tagName: safeNextTag,
      token: cfg.releaseToken,
      repository,
      gitRemote: options.gitRemote,
      env,
      platform: process.platform
    });
    tagSigned = true;
  }
  const targetApiUrl = (env.GITHUB_API_URL || "https://api.github.com").trim();
  info(
    `Creating GitHub Release ${safeNextTag} on ${repository} (target=${targetSha.slice(0, 12)}, make_latest=${effectiveMakeLatest}, prerelease=${isPrerelease})...`,
    stream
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
      makeLatest: effectiveMakeLatest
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
          releaseId: "",
          releaseUrl: "",
          uploadUrl: "",
          floatingTag: "",
          tagSigned: true,
          notes
        },
        env
      );
      throw new Error(
        `GitHub Release creation failed AFTER signed tag "${safeNextTag}" was already pushed to ${repository}: ${err.message}`
      );
    }
    throw err;
  }
  let floatingTag = "";
  if (plannedFloatingTag !== "") {
    info(
      `Updating floating major tag ${plannedFloatingTag} -> ${targetSha.slice(0, 12)}...`,
      stream
    );
    try {
      if (cfg.signTag === "gitsign") {
        await createGitsignAnnotatedTag({
          workingDir,
          tagName: plannedFloatingTag,
          targetSha,
          gitsignPath: gitsignBin,
          force: true,
          message: `Release ${safeNextTag} (${plannedFloatingTag})`,
          env,
          platform: process.platform
        });
        await pushTagWithToken({
          workingDir,
          tagName: plannedFloatingTag,
          token: cfg.releaseToken,
          repository,
          force: true,
          gitRemote: options.gitRemote,
          env,
          platform: process.platform
        });
      } else {
        await upsertFloatingTagRef({
          apiBaseUrl: targetApiUrl,
          repository,
          token: cfg.releaseToken,
          tagName: plannedFloatingTag,
          sha: targetSha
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
          floatingTag: "",
          tagSigned,
          notes
        },
        env
      );
      throw new Error(
        `Floating tag "${plannedFloatingTag}" update failed AFTER GitHub Release ${safeNextTag} (id=${created.id}, url=${created.htmlUrl}) was created: ${err.message}`
      );
    }
  }
  const result = {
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
    notes
  };
  writeOutputs(result, env);
  return result;
}

// src/main.ts
try {
  await runAction();
} catch (err) {
  error(err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
}
