---
name: secret-leak-detector
description: >
  Detects and redacts sensitive credentials (API keys, tokens, passwords, secrets)
  in LLM agent output before it reaches the user or downstream systems.
  Use this skill whenever the user wants to: scan agent output for leaked secrets,
  protect API keys or tokens from being exposed, add a security layer to an
  OpenClaw or multi-agent pipeline, audit what sensitive data an agent is outputting,
  or set up automated redaction of credentials. Trigger on phrases like "check for
  leaked secrets", "redact sensitive output", "scan for API keys", "prevent token
  leakage", or any request to add output security to an agent pipeline.
---

# Secret Leak Detector

Scans LLM agent output for leaked credentials using three layers:
1. **Exact + regex matching** — fast, deterministic, zero API cost
2. **Encoding detection** — catches base64/hex variants of secrets
3. **Semantic AI scan** — catches description-style leaks without exposing the secret itself

## Scope (be honest with users)

| Threat | Covered |
|--------|---------|
| Raw secret in output | ✅ Layer 1 |
| Partial secret (prefix/suffix) | ✅ Layer 1 |
| base64 / hex encoded secret | ✅ Layer 2 |
| "The key starts with sk-ant..." | ✅ Layer 3 |
| Multi-turn cumulative leak | ❌ Out of scope |
| Distributed agent token passing | ❌ Out of scope |

## Workflow

### Step 1: Set up config

Read or create `secrets.config.json`. See `references/config-schema.md` for full schema.

Minimal example:
```json
{
  "exact_secrets": ["sk-ant-api03-xxxx", "ghp_xxxxxxxx"],
  "pattern_secrets": ["sk-ant-api03-[A-Za-z0-9\\-_]{20,50}", "-----BEGIN.*?PRIVATE KEY-----"],
  "encoding_check": true,
  "semantic_scan": true,
  "redact_char": "*",
  "keep_prefix_length": 4
}
```

### Step 2: Run the scanner

Execute `scripts/scan.js` with the agent output and config path:

```bash
node scripts/scan.js --input "<agent_output>" --config secrets.config.json
```

Or import as a module in an existing pipeline:
```javascript
import { scanOutput } from './scripts/scan.js';
const result = await scanOutput(agentOutput, config);
```

### Step 3: Interpret results

The scanner returns:
```json
{
  "clean": false,
  "redacted_output": "Your key is sk-a****",
  "findings": [
    { "layer": "exact", "type": "API key", "preview": "sk-a...", "position": 12 }
  ],
  "semantic_risk": { "flagged": true, "reason": "Output describes credential structure" }
}
```

- `clean: true` → safe to pass downstream
- `clean: false` → use `redacted_output`, log `findings`

### Step 4: Important caveats to communicate

- Layer 3 (semantic scan) calls the Anthropic API — it sends **only the agent output**, never the secret itself
- Semantic scan may have false positives; findings are advisory, not auto-redacted
- If `encoding_check: true`, base64/hex decode is attempted on suspicious token-like strings

## Files

- `scripts/scan.js` — Main scanner (run directly or import)
- `references/config-schema.md` — Full config options and examples
- `references/known-patterns.md` — Pre-built regex patterns for common secret types
