export const CHEATSHEET_BASE_URL = 'https://cheatsheetseries.owasp.org/cheatsheets/';

interface CheatSheetRef {
  page: string;
  title: string;
}

/**
 * CWE to OWASP Cheat Sheet Series page mapping. Every page was checked against
 * the official website. This is a curated reference map, not an official OWASP
 * mapping.
 */
const CWE_CHEATSHEETS: Record<string, CheatSheetRef[]> = {
  'CWE-20': [{ page: 'Input_Validation_Cheat_Sheet', title: 'Input Validation' }],
  'CWE-22': [{ page: 'Input_Validation_Cheat_Sheet', title: 'Input Validation' }],
  'CWE-78': [{ page: 'OS_Command_Injection_Defense_Cheat_Sheet', title: 'OS Command Injection Defense' }],
  'CWE-79': [{ page: 'Cross_Site_Scripting_Prevention_Cheat_Sheet', title: 'Cross Site Scripting Prevention' }],
  'CWE-89': [{ page: 'SQL_Injection_Prevention_Cheat_Sheet', title: 'SQL Injection Prevention' }],
  'CWE-94': [{ page: 'Injection_Prevention_Cheat_Sheet', title: 'Injection Prevention' }],
  'CWE-95': [{ page: 'Injection_Prevention_Cheat_Sheet', title: 'Injection Prevention' }],
  'CWE-116': [{ page: 'Cross_Site_Scripting_Prevention_Cheat_Sheet', title: 'Cross Site Scripting Prevention' }],
  'CWE-200': [{ page: 'Error_Handling_Cheat_Sheet', title: 'Error Handling' }],
  'CWE-209': [{ page: 'Error_Handling_Cheat_Sheet', title: 'Error Handling' }],
  'CWE-259': [{ page: 'Secrets_Management_Cheat_Sheet', title: 'Secrets Management' }],
  'CWE-287': [{ page: 'Authentication_Cheat_Sheet', title: 'Authentication' }],
  'CWE-306': [{ page: 'Authentication_Cheat_Sheet', title: 'Authentication' }],
  'CWE-311': [{ page: 'Cryptographic_Storage_Cheat_Sheet', title: 'Cryptographic Storage' }],
  'CWE-319': [{ page: 'Transport_Layer_Security_Cheat_Sheet', title: 'Transport Layer Security' }],
  'CWE-321': [{ page: 'Cryptographic_Storage_Cheat_Sheet', title: 'Cryptographic Storage' }],
  'CWE-326': [{ page: 'Transport_Layer_Security_Cheat_Sheet', title: 'Transport Layer Security' }],
  'CWE-327': [{ page: 'Cryptographic_Storage_Cheat_Sheet', title: 'Cryptographic Storage' }],
  'CWE-328': [{ page: 'Cryptographic_Storage_Cheat_Sheet', title: 'Cryptographic Storage' }],
  'CWE-352': [{ page: 'Cross-Site_Request_Forgery_Prevention_Cheat_Sheet', title: 'Cross-Site Request Forgery Prevention' }],
  'CWE-502': [{ page: 'Deserialization_Cheat_Sheet', title: 'Deserialization' }],
  'CWE-521': [{ page: 'Authentication_Cheat_Sheet', title: 'Authentication' }],
  'CWE-522': [{ page: 'Secrets_Management_Cheat_Sheet', title: 'Secrets Management' }],
  'CWE-532': [{ page: 'Logging_Cheat_Sheet', title: 'Logging' }],
  'CWE-601': [{ page: 'Unvalidated_Redirects_and_Forwards_Cheat_Sheet', title: 'Unvalidated Redirects and Forwards' }],
  'CWE-611': [{ page: 'XML_External_Entity_Prevention_Cheat_Sheet', title: 'XML External Entity Prevention' }],
  'CWE-614': [{ page: 'Session_Management_Cheat_Sheet', title: 'Session Management' }],
  'CWE-639': [{ page: 'Authorization_Cheat_Sheet', title: 'Authorization' }],
  'CWE-732': [{ page: 'Authorization_Cheat_Sheet', title: 'Authorization' }],
  'CWE-759': [{ page: 'Password_Storage_Cheat_Sheet', title: 'Password Storage' }],
  'CWE-760': [{ page: 'Password_Storage_Cheat_Sheet', title: 'Password Storage' }],
  'CWE-798': [{ page: 'Secrets_Management_Cheat_Sheet', title: 'Secrets Management' }],
  'CWE-862': [{ page: 'Authorization_Cheat_Sheet', title: 'Authorization' }],
  'CWE-863': [{ page: 'Authorization_Cheat_Sheet', title: 'Authorization' }],
  'CWE-916': [{ page: 'Password_Storage_Cheat_Sheet', title: 'Password Storage' }],
  'CWE-918': [{ page: 'Server_Side_Request_Forgery_Prevention_Cheat_Sheet', title: 'Server Side Request Forgery Prevention' }],
  'CWE-942': [{ page: 'HTTP_Headers_Cheat_Sheet', title: 'HTTP Headers' }],
  'CWE-1004': [{ page: 'Session_Management_Cheat_Sheet', title: 'Session Management' }],
  'CWE-1275': [{ page: 'Session_Management_Cheat_Sheet', title: 'Session Management' }],
  'CWE-1104': [{ page: 'Vulnerable_Dependency_Management_Cheat_Sheet', title: 'Vulnerable Dependency Management' }],
  'CWE-1357': [{ page: 'Vulnerable_Dependency_Management_Cheat_Sheet', title: 'Vulnerable Dependency Management' }],
  'CWE-1395': [{ page: 'Software_Supply_Chain_Security_Cheat_Sheet', title: 'Software Supply Chain Security' }],
};

export interface CheatSheetMatch {
  title: string;
  url: string;
}

export function cheatSheetsForCwes(cwes: string[]): CheatSheetMatch[] {
  const seen = new Set<string>();
  const result: CheatSheetMatch[] = [];
  for (const cwe of cwes) {
    for (const ref of CWE_CHEATSHEETS[cwe] ?? []) {
      const url = `${CHEATSHEET_BASE_URL}${ref.page}.html`;
      if (!seen.has(url)) {
        seen.add(url);
        result.push({ title: ref.title, url });
      }
    }
  }
  return result;
}

/** Used by tests and reports to make coverage explicit. */
export function cheatSheetCoverage(): number {
  return Object.keys(CWE_CHEATSHEETS).length;
}
