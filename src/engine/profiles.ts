import fs from 'node:fs';
import type { TargetKind } from '../core/types.js';

export interface ScanProfile {
  id: string;
  title: string;
  description: string;
  tool: string;
  targetKind: TargetKind;
  category: string;
  timeoutMs: number;
  maxRetries: number;
  autoResolve: boolean;
  options: Record<string, unknown>;
}

const TARGET_KINDS: readonly TargetKind[] = ['path', 'git', 'file', 'image', 'url', 'none'];
const ID_PATTERN = /^[a-z0-9][a-z0-9-]{1,62}$/;

export class ProfileRegistry {
  private readonly profiles: Map<string, ScanProfile>;

  constructor(profiles: ScanProfile[]) {
    this.profiles = new Map();
    for (const profile of profiles) {
      if (this.profiles.has(profile.id)) {
        throw new Error(`Duplicate profile id: ${profile.id}`);
      }
      this.profiles.set(profile.id, profile);
    }
  }

  get(id: string): ScanProfile | undefined {
    return this.profiles.get(id);
  }

  list(): ScanProfile[] {
    return [...this.profiles.values()].sort((a, b) => a.id.localeCompare(b.id));
  }
}

function optionalString(value: unknown, field: string, fallback: string): string {
  if (value === undefined) {
    return fallback;
  }
  if (typeof value !== 'string') {
    throw new Error(`${field} must be a string`);
  }
  return value;
}

export function parseProfiles(raw: unknown): ScanProfile[] {
  if (typeof raw !== 'object' || raw === null || !Array.isArray((raw as { profiles?: unknown }).profiles)) {
    throw new Error('Profile file must contain a "profiles" array');
  }
  const input = (raw as { profiles: unknown[] }).profiles;
  const seen = new Set<string>();
  return input.map((item, index) => {
    if (typeof item !== 'object' || item === null) {
      throw new Error(`Profile at index ${index} must be an object`);
    }
    const record = item as Record<string, unknown>;
    const id = record.id;
    if (typeof id !== 'string' || !ID_PATTERN.test(id)) {
      throw new Error(`Invalid profile id at index ${index}`);
    }
    if (seen.has(id)) {
      throw new Error(`Duplicate profile id: ${id}`);
    }
    seen.add(id);

    const tool = record.tool;
    if (typeof tool !== 'string' || tool.length === 0) {
      throw new Error(`Profile ${id} requires a tool`);
    }
    const targetKind = record.targetKind;
    if (typeof targetKind !== 'string' || !TARGET_KINDS.includes(targetKind as TargetKind)) {
      throw new Error(`Profile ${id} has an invalid targetKind`);
    }
    const timeoutMs = record.timeoutMs;
    if (typeof timeoutMs !== 'number' || !Number.isInteger(timeoutMs) || timeoutMs < 1000 || timeoutMs > 86400000) {
      throw new Error(`Profile ${id} timeoutMs must be an integer from 1000 to 86400000`);
    }
    const maxRetries = record.maxRetries;
    if (typeof maxRetries !== 'number' || !Number.isInteger(maxRetries) || maxRetries < 0 || maxRetries > 5) {
      throw new Error(`Profile ${id} maxRetries must be an integer from 0 to 5`);
    }
    if (record.autoResolve !== undefined && typeof record.autoResolve !== 'boolean') {
      throw new Error(`Profile ${id} autoResolve must be a boolean`);
    }
    const options = record.options ?? {};
    if (typeof options !== 'object' || options === null || Array.isArray(options)) {
      throw new Error(`Profile ${id} options must be an object`);
    }

    return {
      id,
      title: optionalString(record.title, `${id}.title`, id),
      description: optionalString(record.description, `${id}.description`, ''),
      tool,
      targetKind: targetKind as TargetKind,
      category: optionalString(record.category, `${id}.category`, 'uncategorized'),
      timeoutMs,
      maxRetries,
      autoResolve: record.autoResolve === true,
      options: options as Record<string, unknown>,
    };
  });
}

export function loadProfiles(filePath: string): ProfileRegistry {
  const raw = JSON.parse(fs.readFileSync(filePath, 'utf8')) as unknown;
  return new ProfileRegistry(parseProfiles(raw));
}
