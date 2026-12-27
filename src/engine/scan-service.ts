import { badRequest, notFound } from '../core/errors.js';
import { sha256Hex } from '../core/findings.js';
import { sanitizeText, stripControlCharacters } from '../core/redaction.js';
import type { AppConfig } from '../core/config.js';
import type {
  FindingFilter,
  FindingStatus,
  JobFilter,
  JobSource,
  ReportSummary,
  Schedule,
  TargetKind,
} from '../core/types.js';
import type { PlatformRepository } from '../persistence/repository.js';
import type { AdapterRegistry } from '../adapters/index.js';
import type { ProfileRegistry, ScanProfile } from './profiles.js';
import { validateTarget } from './targets.js';

export interface EnqueueScanInput {
  profileId: string;
  target?: string;
  source: JobSource;
  requestedBy: string;
  now?: Date;
}

export interface CreateScheduleInput {
  name: string;
  profileId: string;
  target?: string;
  intervalSeconds: number;
  enabled?: boolean;
  now?: Date;
}

export interface UpdateFindingStatusInput {
  findingId: string;
  status: string;
  actor: string;
  note?: string;
  now?: Date;
}

const FINDING_STATUSES: readonly FindingStatus[] = [
  'open',
  'confirmed',
  'false_positive',
  'accepted_risk',
  'resolved',
];

export class ScanService {
  constructor(
    private readonly repository: PlatformRepository,
    private readonly profiles: ProfileRegistry,
    private readonly adapters: AdapterRegistry,
    private readonly config: Pick<AppConfig, 'allowedRoots' | 'allowedHosts' | 'allowedRegistries'>,
  ) {}

  async enqueue(input: EnqueueScanInput): Promise<{ job: Awaited<ReturnType<PlatformRepository['createJob']>>['job']; created: boolean; profile: ScanProfile }> {
    const now = input.now ?? new Date();
    const profile = this.requireProfile(input.profileId);
    const adapter = this.adapters.get(profile.tool);
    if (!adapter) {
      throw new Error(`Profile ${profile.id} uses unregistered tool ${profile.tool}`);
    }
    if (!adapter.targetKinds.includes(profile.targetKind)) {
      throw new Error(`Profile ${profile.id} target kind ${profile.targetKind} is not supported by ${profile.tool}`);
    }
    const validated = validateTarget(profile.targetKind, input.target, this.config);
    const identity = `${profile.id}\n${validated.targetKind}\n${validated.target}`;
    const dedupeKey = sha256Hex(`job-v1\n${identity}`);
    const scopeKey = sha256Hex(`scope-v1\n${identity}`);
    const result = await this.repository.createJob({
      profileId: profile.id,
      tool: profile.tool,
      target: validated.target,
      targetKind: validated.targetKind,
      maxRetries: profile.maxRetries,
      timeoutMs: profile.timeoutMs,
      dedupeKey,
      scopeKey,
      options: profile.options,
      autoResolve: profile.autoResolve,
      source: input.source,
      requestedBy: input.requestedBy,
      scheduledAt: now,
      now,
    });
    return { ...result, profile };
  }

  async createSchedule(input: CreateScheduleInput): Promise<Schedule> {
    const now = input.now ?? new Date();
    const profile = this.requireProfile(input.profileId);
    const adapter = this.adapters.get(profile.tool);
    if (!adapter) {
      throw new Error(`Profile ${profile.id} uses unregistered tool ${profile.tool}`);
    }
    if (!adapter.targetKinds.includes(profile.targetKind)) {
      throw new Error(`Profile ${profile.id} target kind ${profile.targetKind} is not supported by ${profile.tool}`);
    }
    const validated = validateTarget(profile.targetKind, input.target, this.config);
    const name = input.name.trim();
    if (name.length === 0 || name.length > 200) {
      throw badRequest('INVALID_SCHEDULE', 'Schedule name must be 1 to 200 characters');
    }
    if (!Number.isInteger(input.intervalSeconds) || input.intervalSeconds < 60 || input.intervalSeconds > 2592000) {
      throw badRequest('INVALID_SCHEDULE', 'intervalSeconds must be an integer from 60 to 2592000');
    }
    if (input.enabled !== undefined && typeof input.enabled !== 'boolean') {
      throw badRequest('INVALID_SCHEDULE', 'enabled must be a boolean');
    }
    return this.repository.createSchedule({
      name,
      profileId: profile.id,
      tool: profile.tool,
      target: validated.target,
      targetKind: validated.targetKind,
      intervalSeconds: input.intervalSeconds,
      enabled: input.enabled ?? true,
      nextRunAt: new Date(now.getTime() + input.intervalSeconds * 1000),
      now,
    });
  }

  async updateFindingStatus(input: UpdateFindingStatusInput) {
    if (!FINDING_STATUSES.includes(input.status as FindingStatus)) {
      throw badRequest(
        'INVALID_STATUS',
        `status must be one of: ${FINDING_STATUSES.join(', ')}`,
      );
    }
    const actor = stripControlCharacters(input.actor).trim();
    if (actor.length === 0 || actor.length > 100) {
      throw badRequest('INVALID_ACTOR', 'actor must be 1 to 100 characters');
    }
    const rawNote = (input.note ?? '').trim();
    if (rawNote.length > 2000) {
      throw badRequest('INVALID_NOTE', 'note must be at most 2000 characters');
    }
    const note = rawNote.length > 0 ? sanitizeText(rawNote, 2000) : '';
    if ((input.status === 'false_positive' || input.status === 'accepted_risk') && note.length === 0) {
      throw badRequest('NOTE_REQUIRED', `A note is required when status is ${input.status}`);
    }
    const result = await this.repository.updateFindingStatus({
      findingId: input.findingId,
      status: input.status as FindingStatus,
      actor,
      note,
      now: input.now ?? new Date(),
    });
    if (!result) {
      throw notFound('FINDING_NOT_FOUND', 'Finding not found');
    }
    return result;
  }

  async listJobs(filter: JobFilter) {
    return this.repository.listJobs(filter);
  }

  async listFindings(filter: FindingFilter) {
    return this.repository.listFindings(filter);
  }

  async report(input: { since?: Date | null; until?: Date }): Promise<ReportSummary> {
    const until = input.until ?? new Date();
    const since = input.since ?? null;
    if (since && since.getTime() > until.getTime()) {
      throw badRequest('INVALID_REPORT_RANGE', 'since must not be later than until');
    }
    return this.repository.reportSummary({ since, until });
  }

  private requireProfile(profileId: string): ScanProfile {
    const profile = this.profiles.get(profileId);
    if (!profile) {
      throw badRequest('UNKNOWN_PROFILE', `Unknown scan profile: ${profileId}`);
    }
    return profile;
  }
}

export type ScheduleTargetKind = TargetKind;
