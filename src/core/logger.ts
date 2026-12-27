import { redactText } from './redaction.js';

export type LogLevel = 'debug' | 'info' | 'warn' | 'error';

const LEVELS: Record<LogLevel, number> = { debug: 10, info: 20, warn: 30, error: 40 };

function sanitizeLogFields(fields: Record<string, unknown>): Record<string, unknown> {
  const result: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(fields)) {
    const safe = typeof value === 'string' ? redactText(value, 1000) : value;
    Object.defineProperty(result, key, {
      value: safe,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return result;
}

export class Logger {
  private readonly fields: Record<string, unknown>;

  constructor(
    fields: Record<string, unknown> = {},
    private readonly minLevel: LogLevel = 'info',
    private readonly sink: (line: string) => void = (line) => {
      process.stdout.write(`${line}\n`);
    },
  ) {
    this.fields = fields;
  }

  child(fields: Record<string, unknown>): Logger {
    return new Logger({ ...this.fields, ...fields }, this.minLevel, this.sink);
  }

  debug(message: string, fields?: Record<string, unknown>): void {
    this.write('debug', message, fields);
  }

  info(message: string, fields?: Record<string, unknown>): void {
    this.write('info', message, fields);
  }

  warn(message: string, fields?: Record<string, unknown>): void {
    this.write('warn', message, fields);
  }

  error(message: string, fields?: Record<string, unknown>): void {
    this.write('error', message, fields);
  }

  private write(level: LogLevel, message: string, fields?: Record<string, unknown>): void {
    if (LEVELS[level] < LEVELS[this.minLevel]) {
      return;
    }
    const record: Record<string, unknown> = {
      ts: new Date().toISOString(),
      level,
      msg: redactText(message, 1000),
      ...sanitizeLogFields(this.fields),
      ...sanitizeLogFields(fields ?? {}),
    };
    let line: string;
    try {
      line = JSON.stringify(record);
    } catch {
      line = JSON.stringify({ ts: record.ts, level, msg: record.msg });
    }
    // Bound every log line. Secrets have already been redacted in msg; fields
    // are supplied by internal code and must not contain secrets.
    this.sink(line.length > 8192 ? `${line.slice(0, 8192)}…[truncated]` : line);
  }
}

export function createLogger(level: LogLevel = 'info'): Logger {
  return new Logger({ service: 'cyber-defense-platform' }, level);
}
