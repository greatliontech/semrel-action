import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

export function escapeCommandData(value: string): string {
  return value.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

export function sanitizeLogValue(value: string): string {
  return value.replace(/[\x00-\x1f\x7f]/g, ' ');
}

export function info(message: string, stream: NodeJS.WritableStream = process.stdout): void {
  const safe = message.replace(/\r?\n/g, ' ').replace(/\r/g, ' ');
  stream.write(`${safe}${os.EOL}`);
}

export function warning(message: string, stream: NodeJS.WritableStream = process.stdout): void {
  stream.write(`::warning::${escapeCommandData(message)}${os.EOL}`);
}

export function error(message: string, stream: NodeJS.WritableStream = process.stdout): void {
  stream.write(`::error::${escapeCommandData(message)}${os.EOL}`);
}

export function setSecret(secret: string, stream: NodeJS.WritableStream = process.stdout): void {
  if (!secret) {
    return;
  }
  stream.write(`::add-mask::${escapeCommandData(secret)}${os.EOL}`);
}

export function getInput(name: string, env: NodeJS.ProcessEnv = process.env): string {
  const canonicalKey = `INPUT_${name.replace(/ /g, '_').toUpperCase()}`;
  const raw = env[canonicalKey] ?? env[`INPUT_${name.replace(/[- ]/g, '_').toUpperCase()}`] ?? '';
  return raw.trim();
}

export function getBooleanInput(
  name: string,
  defaultValue: boolean,
  env: NodeJS.ProcessEnv = process.env,
): boolean {
  const raw = getInput(name, env).toLowerCase();
  if (raw === '') {
    return defaultValue;
  }
  if (raw === 'true') {
    return true;
  }
  if (raw === 'false') {
    return false;
  }
  throw new Error(
    `Invalid boolean value "${raw}" for input "${name}" (expected "true" or "false")`,
  );
}

export function appendKeyValueFile(filePath: string, key: string, value: string): void {
  if (!key || /[=\r\n]|<</.test(key)) {
    throw new Error(`Invalid GitHub Actions key name: ${JSON.stringify(key)}`);
  }
  let delimiter = `ghadelim_${crypto.randomBytes(16).toString('hex')}`;
  while (value.includes(delimiter)) {
    delimiter = `ghadelim_${crypto.randomBytes(16).toString('hex')}`;
  }
  const payload = `${key}<<${delimiter}${os.EOL}${value}${os.EOL}${delimiter}${os.EOL}`;
  fs.appendFileSync(filePath, payload, { encoding: 'utf8' });
}

export function setOutput(
  name: string,
  value: string,
  env: NodeJS.ProcessEnv = process.env,
): void {
  const filePath = env.GITHUB_OUTPUT;
  if (filePath) {
    appendKeyValueFile(filePath, name, value);
  }
}

export function addPath(
  inputPath: string,
  env: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
): void {
  if (/[\r\n]/.test(inputPath)) {
    throw new Error('Refusing PATH entry containing newline characters');
  }
  const resolved =
    platform === 'win32' && /^[A-Za-z]:[\\/]/.test(inputPath)
      ? path.win32.normalize(inputPath)
      : path.resolve(inputPath);
  if (/[\r\n]/.test(resolved)) {
    throw new Error('Refusing resolved PATH entry containing newline characters');
  }
  const sep = platform === 'win32' ? ';' : ':';
  const pathKey =
    platform === 'win32'
      ? Object.keys(env).find((k) => k.toLowerCase() === 'path') ?? 'Path'
      : 'PATH';
  const current = env[pathKey] ?? '';
  env[pathKey] = current ? `${resolved}${sep}${current}` : resolved;

  const githubPathFile = env.GITHUB_PATH;
  if (githubPathFile) {
    fs.appendFileSync(githubPathFile, `${resolved}${os.EOL}`, { encoding: 'utf8' });
  }
}

export function realpathBestEffort(targetPath: string): string {
  const resolved = path.resolve(targetPath);
  try {
    return fs.realpathSync.native(resolved);
  } catch {
    const tail: string[] = [];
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
        // Keep walking up.
      }
    }
  }
}

export function isPathWithinOrEqual(childPath: string, parentDir: string): boolean {
  const realChild = realpathBestEffort(childPath);
  const realParent = realpathBestEffort(parentDir);
  const rel = path.relative(realParent, realChild);
  return (
    rel === '' ||
    (rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel))
  );
}
