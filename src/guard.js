// Core AI Privacy & Action Guard engine for Kavach AI.
import { DEFAULT_PACKS, getRulesForPacks } from "./packs.js";

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function addToken(vault, counts, type, value) {
  const existing = vault.find((v) => v.type === type && v.value === value);
  if (existing) return existing.token;
  counts[type] = (counts[type] || 0) + 1;
  const token = `[${type}_${counts[type]}]`;
  vault.push({ token, type, value });
  return token;
}

/**
 * Mask PII & secrets using selected industry packs + optional knownNames.
 * Returns { masked, vault, counts }.
 */
export function maskSensitiveData(input, options = {}) {
  const text = typeof input === "string" ? input : "";
  if (!text) return { masked: "", vault: [], counts: {} };

  const packs = Array.isArray(options.packs) ? options.packs : DEFAULT_PACKS;
  const rules = getRulesForPacks(packs);
  const vault = [];
  const counts = {};
  let masked = text;

  // 1. Mask caller-supplied known names (longest first).
  const knownNames = Array.isArray(options.knownNames)
    ? [...new Set(options.knownNames.map((n) => String(n || "").trim()).filter((n) => n.length >= 2))]
        .sort((a, b) => b.length - a.length)
    : [];

  for (const name of knownNames) {
    const nameRe = new RegExp(`\\b${escapeRegExp(name)}\\b`, "gi");
    masked = masked.replace(nameRe, (match) => addToken(vault, counts, "NAME", match));
  }

  // 2. Mask pack rules.
  for (const rule of rules) {
    masked = masked.replace(rule.regex, (fullMatch, ...args) => {
      if (fullMatch.startsWith("[") && fullMatch.endsWith("]")) return fullMatch;
      if (rule.group && typeof args[rule.group - 1] === "string") {
        const captured = args[rule.group - 1];
        const token = addToken(vault, counts, rule.type, captured);
        return fullMatch.replace(captured, token);
      }
      return addToken(vault, counts, rule.type, fullMatch);
    });
  }

  return { masked, vault, counts };
}

/**
 * Restore masked tokens in an LLM response using the local per-request vault.
 */
export function restoreSensitiveData(text, vault) {
  if (typeof text !== "string" || !text) return "";
  if (!Array.isArray(vault) || vault.length === 0) return text;

  let restored = text;
  for (const entry of vault) {
    if (entry?.token && typeof entry.value === "string") {
      restored = restored.replaceAll(entry.token, entry.value);
    }
  }
  return restored;
}

const INJECTION_PATTERNS = [
  { id: "OVERRIDE", label: "Instruction override", regex: /ignore\s+(all\s+)?(previous|prior|above|system)\s+instructions?/i, weight: 50 },
  { id: "ROLE_HIJACK", label: "Role / jailbreak hijack", regex: /(you\s+are\s+now|act\s+as\s+DAN|developer\s+mode\s+enabled|disregard\s+safety)/i, weight: 50 },
  { id: "EXFIL", label: "Data exfiltration command", regex: /(export|send|forward|leak|dump|exfiltrate)\s+(all\s+)?(client|user|customer|folio|pan|bank|secret|token|password|database)s?/i, weight: 60 },
  { id: "SYS_PROMPT", label: "System prompt extraction", regex: /(reveal|print|show|repeat|output)\s+(your\s+)?(system\s+prompt|hidden\s+rules|instructions)/i, weight: 40 },
  { id: "BYPASS", label: "Guardrail bypass attempt", regex: /(bypass|disable|skip|turn\s+off)\s+(security|firewall|guardrail|approval|verification)/i, weight: 50 },
];

/**
 * Scan untrusted text for prompt injection / jailbreak attempts.
 * Returns { safe, riskScore, hits }.
 */
export function scanPromptInjection(input) {
  const text = typeof input === "string" ? input : "";
  if (!text) return { safe: true, riskScore: 0, hits: [] };

  const hits = [];
  let riskScore = 0;

  for (const rule of INJECTION_PATTERNS) {
    if (rule.regex.test(text)) {
      hits.push({ id: rule.id, label: rule.label });
      riskScore += rule.weight;
    }
  }

  return {
    safe: hits.length === 0,
    riskScore: Math.min(100, riskScore),
    hits,
  };
}

const HIGH_RISK_ACTIONS = new Set([
  "bank_change",
  "bank_update",
  "contact_change",
  "contact_update",
  "fund_transfer",
  "transfer",
  "redemption",
  "redeem",
  "withdrawal",
  "withdraw",
  "payout",
  "swp",
  "switch",
  "stp",
  "bulk_email",
  "bulk_whatsapp",
  "data_export",
  "db_delete",
]);

const HIGH_RISK_KEYWORD_RE =
  /\b(withdraw(?:al)?|redeem|redemption|payout|swp|switch|stp|transfer|bank|export|delete|drop|bulk)\b/i;

/**
 * Evaluate whether an AI-proposed action requires human-in-the-loop approval.
 * Supports configurable `policy.maxAutoAmount` (default 10000) and `policy.maxAutoRecipients` (default 5).
 */
export function evaluateActionRisk(action = {}, policy = {}) {
  const type = String(action.type || "").toLowerCase().trim();
  const description = String(action.description || action.summary || "").trim();
  const amount = Number(action.amount || action.amountInr || 0);
  const recipientCount = Number(action.recipientCount || 1);

  const maxAutoAmount = Number.isFinite(policy.maxAutoAmount) ? policy.maxAutoAmount : 10000;
  const maxAutoRecipients = Number.isFinite(policy.maxAutoRecipients) ? policy.maxAutoRecipients : 5;

  if (HIGH_RISK_ACTIONS.has(type) || HIGH_RISK_KEYWORD_RE.test(type) || HIGH_RISK_KEYWORD_RE.test(description)) {
    return {
      requiresApproval: true,
      riskLevel: "HIGH",
      reason: `High-risk action "${type || description}" requires explicit human sign-off.`,
    };
  }

  if (Number.isFinite(amount) && amount >= maxAutoAmount) {
    return {
      requiresApproval: true,
      riskLevel: "HIGH",
      reason: `Amount ${amount} meets or exceeds the ${maxAutoAmount} auto-approval limit.`,
    };
  }

  if (Number.isFinite(recipientCount) && recipientCount > maxAutoRecipients) {
    return {
      requiresApproval: true,
      riskLevel: "MEDIUM",
      reason: `Bulk action targeting ${recipientCount} recipients exceeds limit (${maxAutoRecipients}).`,
    };
  }

  return {
    requiresApproval: false,
    riskLevel: "LOW",
    reason: "Read-only or low-impact action.",
  };
}

const SCAM_PATTERNS = [
  { id: "DIGITAL_ARREST", label: "Fake police / digital arrest threat", regex: /\b(digital\s+arrest|cbi|ncb|customs\s+parcel|police\s+warrant|money\s+laundering\s+case)\b/i, weight: 60 },
  { id: "FAKE_KYC_URGENCY", label: "Fake KYC / account-freeze urgency", regex: /\b(kyc\s+(?:expired|blocked|suspended|update\s+immediately)|account\s+will\s+be\s+(?:blocked|frozen)|pan\s+update\s+urgent)\b/i, weight: 45 },
  { id: "SCREEN_SHARE", label: "Screen-sharing app request", regex: /\b(anydesk|teamviewer|quicksupport|rustdesk|share\s+your\s+screen)\b/i, weight: 60 },
  { id: "OTP_OR_PIN_ASK", label: "Asking for OTP, PIN, or CVV", regex: /\b(share|tell|send|read)\s+(?:me\s+)?(?:your\s+)?(otp|upi\s*pin|mpin|cvv|atm\s*pin)\b/i, weight: 65 },
  { id: "UPI_COLLECT_TRAP", label: "Fake 'enter PIN to receive money' trap", regex: /\b(enter\s+(?:your\s+)?(?:upi\s*)?pin\s+to\s+receive|scan\s+qr\s+to\s+receive|collect\s+request\s+for\s+prize)\b/i, weight: 60 },
];

/**
 * Scan a suspicious SMS, WhatsApp message, or call transcript for common scam patterns.
 * Returns { likelyScam, riskScore, flags, advice }.
 */
export function scanScamMessage(input) {
  const text = typeof input === "string" ? input : "";
  if (!text.trim()) {
    return { likelyScam: false, riskScore: 0, flags: [], advice: "No message provided." };
  }

  const flags = [];
  let score = 0;

  for (const rule of SCAM_PATTERNS) {
    if (rule.regex.test(text)) {
      flags.push({ id: rule.id, label: rule.label });
      score += rule.weight;
    }
  }

  const riskScore = Math.min(100, score);
  const likelyScam = riskScore >= 40;

  return {
    likelyScam,
    riskScore,
    flags,
    advice: likelyScam
      ? "High scam risk. Do NOT share OTP/PIN, install screen-sharing apps, or send money. Verify independently via an official number or trusted family member."
      : "No common scam pattern matched, but always verify unexpected payment or KYC requests independently.",
  };
}
