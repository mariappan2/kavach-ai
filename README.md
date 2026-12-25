# Kavach AI — Lightweight AI Privacy & Action Firewall

A zero-dependency **Cloudflare Worker** and Node 22 gateway that sits between your apps/AI agents and external LLMs.

## What It Does
1. **Industry PII & Secret Masking (`src/packs.js`, `src/guard.js`):**
   - **India Finance Pack:** PAN, Aadhaar, GSTIN, IFSC, Mutual Fund Folio, UPI, Phone, Bank Account.
   - **Developer Secrets Pack:** AWS keys, GitHub tokens, Stripe/API keys, JWTs, Database URIs.
   - **Global PII Pack:** Emails, SSN, Credit Cards, honorific & caller-supplied `knownNames`.
   - Replaces sensitive values with reversible tokens (`[PAN_1]`) before sending to an LLM, and restores them locally on the response.
2. **Prompt Injection Shield:** Blocks instruction overrides, role hijacks, data exfiltration commands, and guardrail bypasses (`403 BLOCKED`).
3. **Human-in-the-Loop Action Guardrail:** Pauses high-risk actions (withdrawals, transfers, bank/contact changes, bulk sends, amounts above threshold) for explicit sign-off (`202 PENDING_APPROVAL`).

## Endpoints
- `GET /health` — status & mode (`dry-run` or `live-gemini`)
- `POST /v1/proxy` — `{ prompt, packs?, knownNames?, action?, policy? }`
- `GET /v1/audit` — metadata-only security & compliance events

## Deploy to Cloudflare Workers (Free Tier)
1. Connect this GitHub repo in **Cloudflare Dashboard → Workers & Pages → Create → Import a repository**, **or** add `CLOUDFLARE_API_TOKEN` in **GitHub → Settings → Secrets → Actions** so pushes to `main` deploy automatically.
2. Optionally add `GEMINI_API_KEY` under **Worker → Settings → Variables and Secrets** to switch from `dry-run` to live Gemini responses.
