// Configurable Industry Rule Packs for Kavach AI.
// Customers can enable one or more packs depending on their compliance needs.

export const RULE_PACKS = {
  india_finance: [
    { type: "PAN", regex: /\b[A-Z]{5}[0-9]{4}[A-Z]\b/g },
    { type: "AADHAAR", regex: /\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b/g },
    { type: "GSTIN", regex: /\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b/g },
    { type: "IFSC", regex: /\b[A-Z]{4}0[A-Z0-9]{6}\b/g },
    { type: "FOLIO", regex: /\b\d{6,12}\s?\/\s?\d{1,4}\b/g },
    { type: "FOLIO", regex: /\bfolio\s*(?:no\.?|number|#|:)\s*([A-Z0-9/-]{5,18})\b/gi, group: 1 },
    { type: "UPI", regex: /\b[a-zA-Z0-9._-]{2,}@[a-zA-Z]{2,}(?![.\w])/g },
    { type: "PHONE", regex: /(?:\+91[\s-]?)?\b[6-9]\d{9}\b/g },
    { type: "BANK_ACCT", regex: /\b\d{9,18}\b/g },
  ],
  dev_secrets: [
    { type: "AWS_KEY", regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
    { type: "GITHUB_TOKEN", regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g },
    { type: "API_KEY", regex: /\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g },
    { type: "JWT", regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
    { type: "DB_URI", regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^\s"'`]+/gi },
  ],
  global_pii: [
    { type: "EMAIL", regex: /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[A-Za-z]{2,}\b/g },
    { type: "SSN", regex: /\b\d{3}-\d{2}-\d{4}\b/g },
    { type: "CARD", regex: /\b(?:\d{4}[\s-]?){3}\d{4}\b/g },
    { type: "NAME", regex: /\b(?:Mr|Mrs|Ms|Dr|Shri|Smt)\.?\s+[A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2}\b/g },
  ],
};

export const DEFAULT_PACKS = ["dev_secrets", "global_pii", "india_finance"];

export function getRulesForPacks(packNames = DEFAULT_PACKS) {
  const names = Array.isArray(packNames) && packNames.length > 0 ? packNames : DEFAULT_PACKS;
  // Ensure global_pii (EMAIL) and dev_secrets run before india_finance (UPI/BANK_ACCT)
  // so emails and cards aren't mis-classified as UPI or bank numbers.
  const order = ["dev_secrets", "global_pii", "india_finance"];
  const ordered = [
    ...order.filter((n) => names.includes(n)),
    ...names.filter((n) => !order.includes(n)),
  ];

  const rules = [];
  for (const name of ordered) {
    if (RULE_PACKS[name]) rules.push(...RULE_PACKS[name]);
  }
  return rules;
}
