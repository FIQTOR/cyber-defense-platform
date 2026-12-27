import type {
  FindingDraft,
  Job,
  TargetKind,
  ToolMetadata,
} from '../core/types.js';
import type { KnowledgeBase } from '../knowledge/knowledge-base.js';

export interface InvocationContext {
  job: Job;
  target: string;
  options: Record<string, unknown>;
  workDir: string;
  /** Optional sanitized environment provided by the runner. */
  env?: NodeJS.ProcessEnv;
}

export interface ProcessInvocation {
  mode: 'process';
  command: string;
  args: string[];
  /** "file" requires reportFile; "stdout" captures standard output as report data. */
  output: 'file' | 'stdout';
  reportFile?: string;
  acceptedExitCodes: number[];
  artifact?: {
    file: string;
    name: string;
    mediaType: string;
  };
}

export interface ReadFileInvocation {
  mode: 'read-file';
  file: string;
}

export type ToolInvocation = ProcessInvocation | ReadFileInvocation;

export interface ParseContext {
  job: Job;
  target: string;
  options: Record<string, unknown>;
  rawOutput: string;
  now: Date;
  knowledge: KnowledgeBase;
}

export interface ToolAdapter {
  readonly metadata: ToolMetadata;
  readonly targetKinds: readonly TargetKind[];
  buildInvocation(context: InvocationContext): ToolInvocation;
  parse(context: ParseContext): FindingDraft[];
}

export function ensureObject(raw: string, tool: string): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error(`${tool} report is not valid JSON`);
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error(`${tool} report must be a JSON object`);
  }
  return parsed as Record<string, unknown>;
}

export function ensureArray(raw: string, tool: string): unknown[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error(`${tool} report is not valid JSON`);
  }
  if (parsed === null) {
    return [];
  }
  if (!Array.isArray(parsed)) {
    throw new Error(`${tool} report must be a JSON array`);
  }
  return parsed;
}

export function parseJsonLines(raw: string, tool: string, maxLines: number): unknown[] {
  const lines = raw.split(/\r?\n/).filter((line) => line.trim().length > 0);
  if (lines.length > maxLines) {
    throw new Error(`${tool} produced ${lines.length} lines, above the configured limit of ${maxLines}`);
  }
  return lines.map((line, index) => {
    try {
      return JSON.parse(line) as unknown;
    } catch {
      throw new Error(`${tool} line ${index + 1} is not valid JSON`);
    }
  });
}

export function asRecord(value: unknown): Record<string, unknown> {
  if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return {};
}

export function asString(value: unknown, fallback = ''): string {
  if (typeof value === 'string') {
    return value;
  }
  if (typeof value === 'number' || typeof value === 'boolean') {
    return String(value);
  }
  return fallback;
}

export function asNumber(value: unknown): number | undefined {
  if (typeof value === 'number' && Number.isFinite(value)) {
    return value;
  }
  if (typeof value === 'string' && value.trim() !== '') {
    const parsed = Number(value);
    if (Number.isFinite(parsed)) {
      return parsed;
    }
  }
  return undefined;
}

/** Return a positive integer line number, or undefined for 0/negative/non-integer values. */
export function asPositiveLine(value: unknown): number | undefined {
  const num = asNumber(value);
  if (num === undefined || !Number.isInteger(num) || num < 1) {
    return undefined;
  }
  return num;
}

export function asBoolean(value: unknown): boolean {
  return value === true || value === 'true';
}

export function stringArray(value: unknown): string[] {
  if (Array.isArray(value)) {
    return value.filter((item): item is string => typeof item === 'string');
  }
  if (typeof value === 'string') {
    return [value];
  }
  return [];
}

export function getStringOption(
  options: Record<string, unknown>,
  key: string,
  fallback?: string,
): string {
  const value = options[key];
  if (value === undefined) {
    if (fallback !== undefined) {
      return fallback;
    }
    throw new Error(`Missing profile option: ${key}`);
  }
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new Error(`Profile option ${key} must be a non-empty string`);
  }
  return value.trim();
}

export function getOptionalStringOption(
  options: Record<string, unknown>,
  key: string,
): string | undefined {
  const value = options[key];
  if (value === undefined || value === null) {
    return undefined;
  }
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new Error(`Profile option ${key} must be a non-empty string`);
  }
  return value.trim();
}

export function getIntegerOption(
  options: Record<string, unknown>,
  key: string,
  fallback: number,
  min: number,
  max: number,
): number {
  const value = options[key];
  if (value === undefined) {
    return fallback;
  }
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) {
    throw new Error(`Profile option ${key} must be an integer from ${min} to ${max}`);
  }
  return value;
}

export function getEnumOption<T extends string>(
  options: Record<string, unknown>,
  key: string,
  allowed: readonly T[],
  fallback?: T,
): T {
  const value = options[key] ?? fallback;
  if (typeof value !== 'string' || !allowed.includes(value as T)) {
    throw new Error(`Profile option ${key} must be one of: ${allowed.join(', ')}`);
  }
  return value as T;
}

export function isoOrFallback(value: unknown, fallback: Date): string {
  if (typeof value === 'string' && value.trim() !== '') {
    const parsed = Date.parse(value);
    if (!Number.isNaN(parsed)) {
      return new Date(parsed).toISOString();
    }
  }
  return fallback.toISOString();
}

export function stripHtml(value: string): string {
  return value
    .replace(/<br\s*\/?>/gi, ' ')
    .replace(/<\/p>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&amp;/g, '&')
    .replace(/\s+/g, ' ')
    .trim();
}

export function extractUrls(value: unknown): string[] {
  const text = Array.isArray(value) ? value.join('\n') : asString(value);
  return [...new Set(text.match(/https?:\/\/[^\s"'<>]+/g) ?? [])];
}

/** A helper so each adapter can declare consistent metadata. */
export type AdapterMetadata = ToolMetadata;
