import type { FindingDraft } from '../core/types.js';
import { ASVS_PDF_URL, ASVS_PROJECT_URL, AsvsCatalog } from './asvs.js';
import { cheatSheetsForCwes } from './cheatsheets.js';

export interface EnrichedDraft {
  draft: FindingDraft;
  asvs: string[];
}

export class KnowledgeBase {
  constructor(readonly asvs: AsvsCatalog) {}

  static loadDefault(): KnowledgeBase {
    return new KnowledgeBase(AsvsCatalog.load());
  }

  enrich(draft: FindingDraft): EnrichedDraft {
    const asvs = this.asvs.requirementsForCwes(draft.cwe);
    const sheets = cheatSheetsForCwes(draft.cwe);
    const references = new Set(draft.references.filter((ref) => /^https?:\/\//i.test(ref)));

    for (const sheet of sheets) {
      references.add(sheet.url);
    }
    if (asvs.length > 0) {
      references.add(ASVS_PROJECT_URL);
      references.add(ASVS_PDF_URL);
    }

    const additions: string[] = [];
    if (draft.remediation.trim().length === 0) {
      additions.push('Review the evidence, fix the root cause, and rescan to verify the fix.');
    }
    if (sheets.length > 0) {
      additions.push(`Reference: OWASP Cheat Sheet Series — ${sheets.map((s) => s.title).join(', ')}.`);
    }
    if (asvs.length > 0) {
      additions.push(`Related OWASP ASVS 5.0 requirements: ${asvs.join(', ')}.`);
    }

    const remediation = [draft.remediation.trim(), ...additions]
      .filter((part) => part.length > 0)
      .join(' ')
      .slice(0, 4000);

    return {
      draft: {
        ...draft,
        remediation,
        references: [...references].slice(0, 30),
      },
      asvs,
    };
  }
}
