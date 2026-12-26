import fs from 'node:fs';
import path from 'node:path';
import { badRequest } from '../core/errors.js';
import type { AppConfig } from '../core/config.js';
import type { TargetKind } from '../core/types.js';

export interface ValidatedTarget {
  target: string;
  targetKind: TargetKind;
}

const IMAGE_REFERENCE =
  /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?(?::\d+)?\/)?(?:[a-z0-9]+(?:[._-][a-z0-9]+)*\/)*[a-z0-9]+(?:[._-][a-z0-9]+)*(?::[\w][\w.-]{0,127})?(?:@sha256:[a-f0-9]{64})?$/;

function isWithinRoot(realTarget: string, root: string): boolean {
  const normalizedRoot = path.resolve(root);
  return realTarget === normalizedRoot || realTarget.startsWith(`${normalizedRoot}${path.sep}`);
}

function validateFilesystemTarget(
  kind: 'path' | 'git' | 'file',
  rawTarget: string,
  allowedRoots: string[],
): string {
  const target = rawTarget.trim();
  if (target.length === 0 || target.length > 2048) {
    throw badRequest('INVALID_TARGET', 'Target path is required and must be at most 2048 characters');
  }
  if (!path.isAbsolute(target)) {
    throw badRequest('INVALID_TARGET', 'Target path must be absolute');
  }
  let realTarget: string;
  try {
    realTarget = fs.realpathSync(target);
  } catch {
    throw badRequest('TARGET_NOT_FOUND', 'Target path does not exist');
  }
  const roots = allowedRoots.flatMap((root) => {
    try {
      return [fs.realpathSync(root)];
    } catch {
      // A root that does not exist on this host cannot authorize anything.
      return [];
    }
  });
  if (roots.length === 0 || !roots.some((root) => isWithinRoot(realTarget, root))) {
    throw badRequest('TARGET_NOT_ALLOWED', 'Target is not under an allowed scan root');
  }
  const stats = fs.statSync(realTarget);
  if (kind === 'file') {
    if (!stats.isFile()) {
      throw badRequest('INVALID_TARGET', 'Target must be a regular file');
    }
  } else {
    if (!stats.isDirectory()) {
      throw badRequest('INVALID_TARGET', 'Target must be a directory');
    }
    if (kind === 'git') {
      const hasGitMarker = fs.existsSync(path.join(realTarget, '.git'));
      const looksBare =
        fs.existsSync(path.join(realTarget, 'HEAD')) &&
        fs.existsSync(path.join(realTarget, 'objects'));
      if (!hasGitMarker && !looksBare) {
        throw badRequest('TARGET_NOT_GIT', 'Target is not a Git repository');
      }
    }
  }
  return realTarget;
}

function validateUrlTarget(rawTarget: string, allowedHosts: string[]): string {
  const target = rawTarget.trim();
  if (target.length === 0 || target.length > 2048) {
    throw badRequest('INVALID_TARGET', 'Target URL is required and must be at most 2048 characters');
  }
  let url: URL;
  try {
    url = new URL(target);
  } catch {
    throw badRequest('INVALID_TARGET', 'Target must be a valid URL');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw badRequest('INVALID_TARGET', 'Target URL must use HTTP or HTTPS');
  }
  if (url.username || url.password) {
    throw badRequest('INVALID_TARGET', 'Target URL must not include credentials');
  }
  const hostname = url.hostname.toLowerCase();
  if (hostname.length === 0) {
    throw badRequest('INVALID_TARGET', 'Target URL must include a host');
  }
  const allowed = allowedHosts.some((entry) => {
    const normalized = entry.toLowerCase();
    if (normalized.startsWith('*.')) {
      const suffix = normalized.slice(1);
      return hostname.endsWith(suffix) && hostname.length > suffix.length;
    }
    return hostname === normalized;
  });
  if (!allowed) {
    throw badRequest('TARGET_NOT_ALLOWED', 'Target URL host is not in SCAN_ALLOWED_HOSTS');
  }
  for (const key of url.searchParams.keys()) {
    if (/token|secret|password|passwd|api[_-]?key|signature|^sig$|^auth$/i.test(key)) {
      throw badRequest('INVALID_TARGET', 'Target URL must not include secret-like query parameters');
    }
  }
  url.hash = '';
  return url.toString();
}

function validateImageTarget(rawTarget: string, allowedRegistries: string[]): string {
  const target = rawTarget.trim();
  if (
    target.length === 0 ||
    target.length > 512 ||
    /\s/.test(target) ||
    target.startsWith('-') ||
    !IMAGE_REFERENCE.test(target)
  ) {
    throw badRequest('INVALID_TARGET', 'Target must be a valid container image reference');
  }
  if (allowedRegistries.length > 0) {
    const firstSegment = target.split('/')[0] ?? '';
    const hasRegistry =
      target.includes('/') &&
      (firstSegment.includes('.') || firstSegment.includes(':') || firstSegment === 'localhost');
    const registry = (hasRegistry ? firstSegment : 'docker.io').toLowerCase();
    if (!allowedRegistries.some((entry) => entry.toLowerCase() === registry)) {
      throw badRequest('TARGET_NOT_ALLOWED', 'Target image registry is not in SCAN_ALLOWED_REGISTRIES');
    }
  }
  return target;
}

export function validateTarget(
  targetKind: TargetKind,
  rawTarget: string | undefined,
  config: Pick<AppConfig, 'allowedRoots' | 'allowedHosts' | 'allowedRegistries'>,
): ValidatedTarget {
  const value = rawTarget ?? '';
  if (targetKind === 'none') {
    return { target: 'local', targetKind };
  }
  if (targetKind === 'image') {
    return { target: validateImageTarget(value, config.allowedRegistries), targetKind };
  }
  if (targetKind === 'url') {
    return { target: validateUrlTarget(value, config.allowedHosts), targetKind };
  }
  if (targetKind === 'path' || targetKind === 'git' || targetKind === 'file') {
    return { target: validateFilesystemTarget(targetKind, value, config.allowedRoots), targetKind };
  }
  throw badRequest('INVALID_TARGET', 'Unsupported target kind');
}
