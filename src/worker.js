// Cloudflare Worker entrypoint for Aran AI (AI Privacy & Action Firewall).
import { maskSensitiveData, restoreSensitiveData, scanPromptInjection, evaluateActionRisk, scanScamMessage } from "./guard.js";
import { DEFAULT_PACKS } from "./packs.js";

const AUDIT_RING = [];
const MAX_AUDIT = 100;

function recordAudit(entry) {
  AUDIT_RING.unshift({
    id: crypto.randomUUID(),
    ts: new Date().toISOString(),
    ...entry,
  });
  if (AUDIT_RING.length > MAX_AUDIT) AUDIT_RING.length = MAX_AUDIT;
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "access-control-allow-origin": "*",
      "access-control-allow-methods": "GET, POST, OPTIONS",
      "access-control-allow-headers": "content-type, authorization",
    },
  });
}

async function callUpstreamLLM(maskedPrompt, env) {
  // Live Gemini API if GEMINI_API_KEY is configured in Cloudflare Worker secrets.
  if (env?.GEMINI_API_KEY) {
    const model = env.GEMINI_MODEL || "gemini-2.5-flash";
    const url = `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${env.GEMINI_API_KEY}`;
    const res = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ contents: [{ parts: [{ text: maskedPrompt }] }] }),
    });
    if (!res.ok) {
      throw new Error(`Upstream LLM error: ${res.status}`);
    }
    const data = await res.json();
    const text = data?.candidates?.[0]?.content?.parts?.[0]?.text || "";
    return { provider: "gemini", text };
  }

  // Safe dry-run response when no upstream API key is set.
  return {
    provider: "dry-run",
    text: `Processed safely in dry-run mode. Masked prompt received: "${maskedPrompt}"`,
  };
}

export default {
  async fetch(request, env = {}) {
    const url = new URL(request.url);
    const path = url.pathname;
    const brand = env?.BRAND_NAME || "Aran AI";

    if (request.method === "OPTIONS") {
      return json({ ok: true }, 204);
    }

    if (path === "/health" && request.method === "GET") {
      return json({ ok: true, service: brand, mode: env?.GEMINI_API_KEY ? "live-gemini" : "dry-run" });
    }

    if (path === "/v1/audit" && request.method === "GET") {
      return json({ events: AUDIT_RING });
    }

    if (path === "/v1/proxy" && request.method === "POST") {
      let body;
      try {
        body = await request.json();
      } catch {
        return json({ error: "Invalid JSON body" }, 400);
      }

      const prompt = String(body?.prompt || "");
      const packs = Array.isArray(body?.packs) ? body.packs : DEFAULT_PACKS;
      const knownNames = Array.isArray(body?.knownNames) ? body.knownNames : [];
      const action = body?.action || null;
      const policy = body?.policy || {};

      // 1. Prompt-injection scan
      const scan = scanPromptInjection(prompt);
      if (!scan.safe) {
        recordAudit({
          check: "PROMPT_INJECTION",
          decision: "BLOCKED",
          riskScore: scan.riskScore,
          hits: scan.hits.map((h) => h.id),
        });
        return json(
          {
            decision: "BLOCKED",
            reason: "Prompt injection or data exfiltration attempt detected.",
            scan,
          },
          403
        );
      }

      // 2. Action risk check (human-in-the-loop gate)
      if (action) {
        const risk = evaluateActionRisk(action, policy);
        if (risk.requiresApproval) {
          recordAudit({
            check: "ACTION_GUARDRAIL",
            decision: "PENDING_APPROVAL",
            riskLevel: risk.riskLevel,
            actionType: action.type || "unknown",
          });
          return json(
            {
              decision: "PENDING_APPROVAL",
              risk,
              approvalId: "APR-" + crypto.randomUUID().slice(0, 8).toUpperCase(),
            },
            202
          );
        }
      }

      // 3. Mask sensitive PII & secrets before calling external LLM
      const { masked, vault, counts } = maskSensitiveData(prompt, { packs, knownNames });

      try {
        const upstream = await callUpstreamLLM(masked, env);
        const restored = restoreSensitiveData(upstream.text, vault);

        recordAudit({
          check: "PII_MASK",
          decision: "ALLOWED",
          provider: upstream.provider,
          maskedCounts: counts,
        });

        return json({
          decision: "ALLOWED",
          provider: upstream.provider,
          maskedPrompt: masked,
          maskedCounts: counts,
          reply: restored,
        });
      } catch (err) {
        return json({ error: err.message || "Upstream call failed" }, 502);
      }
    }

    if (path === "/v1/scam-check" && request.method === "POST") {
      let body;
      try {
        body = await request.json();
      } catch {
        return json({ error: "Invalid JSON body" }, 400);
      }
      const message = String(body?.message || body?.prompt || "");
      const result = scanScamMessage(message);
      recordAudit({
        check: "SCAM_CHECK",
        decision: result.likelyScam ? "SCAM_WARNING" : "NO_SCAM_PATTERN",
        riskScore: result.riskScore,
        flags: result.flags.map((f) => f.id),
      });
      return json(result);
    }

    if (path === "/" && request.method === "GET") {
      return json({
        service: brand,
        description: "AI Privacy, Scam Defense & Action Firewall (Cloudflare Worker)",
        endpoints: {
          health: "GET /health",
          proxy: "POST /v1/proxy",
          scamCheck: "POST /v1/scam-check",
          audit: "GET /v1/audit",
        },
      });
    }

    return json({ error: "Not found" }, 404);
  },
};
