import type { ToolAdapter } from './base.js';
import { SemgrepAdapter } from './semgrep.js';
import { TrivyAdapter } from './trivy.js';
import { GitleaksAdapter } from './gitleaks.js';
import { TruffleHogAdapter } from './trufflehog.js';
import { ZapAdapter } from './zap.js';
import { WazuhAdapter } from './wazuh.js';
import { CrowdSecAdapter } from './crowdsec.js';
import { FalcoAdapter } from './falco.js';

export class AdapterRegistry {
  private readonly adapters = new Map<string, ToolAdapter>();

  constructor(adapters: ToolAdapter[]) {
    for (const adapter of adapters) {
      if (this.adapters.has(adapter.metadata.name)) {
        throw new Error(`Duplicate adapter: ${adapter.metadata.name}`);
      }
      this.adapters.set(adapter.metadata.name, adapter);
    }
  }

  get(name: string): ToolAdapter | undefined {
    return this.adapters.get(name);
  }

  list(): ToolAdapter[] {
    return [...this.adapters.values()].sort((a, b) =>
      a.metadata.name.localeCompare(b.metadata.name),
    );
  }
}

export function createDefaultRegistry(): AdapterRegistry {
  return new AdapterRegistry([
    new SemgrepAdapter(),
    new TrivyAdapter(),
    new GitleaksAdapter(),
    new TruffleHogAdapter(),
    new ZapAdapter(),
    new WazuhAdapter(),
    new CrowdSecAdapter(),
    new FalcoAdapter(),
  ]);
}

export * from './base.js';
