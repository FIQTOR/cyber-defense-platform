import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const ASVS_PROJECT_URL = 'https://owasp.org/www-project-application-security-verification-standard/';
export const ASVS_PDF_URL =
  'https://github.com/OWASP/ASVS/raw/v5.0.0/5.0/OWASP_Application_Security_Verification_Standard_5.0.0_en.pdf';

export interface AsvsRequirement {
  req_id: string;
  req_description: string;
  chapter_id?: string;
  chapter_name?: string;
  section_id?: string;
  section_name?: string;
  L?: string;
}

interface AsvsCweFile {
  _source?: string;
  _license?: string;
  map: Record<string, string[]>;
}

const DEFAULT_DATA_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../data');

export class AsvsCatalog {
  private readonly requirements = new Map<string, AsvsRequirement>();
  private readonly cweMap: Record<string, string[]>;

  constructor(flatJson: { requirements?: AsvsRequirement[] }, cweJson: AsvsCweFile) {
    for (const req of flatJson.requirements ?? []) {
      if (req.req_id) {
        this.requirements.set(req.req_id, req);
      }
    }
    this.cweMap = cweJson.map ?? {};
  }

  static load(dataDir: string = DEFAULT_DATA_DIR): AsvsCatalog {
    const flat = JSON.parse(
      fs.readFileSync(path.join(dataDir, 'asvs-5.0-flat.json'), 'utf8'),
    ) as { requirements?: AsvsRequirement[] };
    const cwe = JSON.parse(
      fs.readFileSync(path.join(dataDir, 'asvs-cwe-map.json'), 'utf8'),
    ) as AsvsCweFile;
    return new AsvsCatalog(flat, cwe);
  }

  requirementsForCwes(cwes: string[]): string[] {
    const result = new Set<string>();
    for (const cwe of cwes) {
      for (const reqId of this.cweMap[cwe] ?? []) {
        if (this.requirements.has(reqId)) {
          result.add(reqId);
        }
      }
    }
    return [...result].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
  }

  get(reqId: string): AsvsRequirement | undefined {
    return this.requirements.get(reqId);
  }

  size(): number {
    return this.requirements.size;
  }
}
