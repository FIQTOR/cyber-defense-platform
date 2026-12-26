import fs from 'node:fs';
import path from 'node:path';

export interface BinaryStatus {
  command: string | null;
  available: boolean;
  resolvedPath: string | null;
}

export function checkBinary(command: string | null, pathEnv: string | undefined = process.env.PATH): BinaryStatus {
  if (command === null) {
    // File-ingest adapters do not need an external binary.
    return { command: null, available: true, resolvedPath: null };
  }
  const segments = (pathEnv ?? '').split(path.delimiter).filter((segment) => segment.length > 0);
  for (const segment of segments) {
    const candidate = path.join(segment, command);
    try {
      const stats = fs.statSync(candidate);
      if (stats.isFile()) {
        fs.accessSync(candidate, fs.constants.X_OK);
        return { command, available: true, resolvedPath: candidate };
      }
    } catch {
      // Keep searching.
    }
  }
  return { command, available: false, resolvedPath: null };
}
