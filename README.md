# secret-leak-detector

An OpenClaw skill that scans LLM agent output for leaked credentials before they reach the user or downstream systems.

## The problem

LLM agents have access to API keys, database passwords, and tokens — and they sometimes output them. This can happen directly ("your key is sk-ant-...") or indirectly through encoding or description. Standard output pipelines have no way to catch this.

## How it works

Three detection layers run in sequence:

**Layer 1 — Exact + regex matching**
Matches literal secrets and regex patterns against the output. Also checks for partial leaks: if a secret's prefix and suffix both appear in the same output, it's flagged even if the middle is missing.

**Layer 2 — Encoding detection**
Finds base64 and hex encoded strings in the output, decodes them, and checks if the decoded content contains any known secrets. Catches cases where an agent encodes a credential before outputting it.

**Layer 3 — Semantic AI scan**
Calls a small AI model to detect description-style leaks like "the key starts with sk-ant- followed by...". Critically, **only the agent output is sent to the API — secrets never leave the local detection layer.**

## Honest scope

| Threat                           | Covered       |
| -------------------------------- | ------------- |
| Raw secret in output             | ✅ Layer 1     |
| Partial secret (prefix + suffix) | ✅ Layer 1     |
| base64 / hex encoded secret      | ✅ Layer 2     |
| "The key starts with sk-ant..."  | ✅ Layer 3     |
| Non-overlapping partial leak     | ❌ Not covered |
| Multi-turn cumulative leak       | ❌ Not covered |
| Distributed agent token passing  | ❌ Not covered |

The partial leak case (prefix appears in one sentence, suffix in another) is a known gap. If an attacker controls the agent's output format, they can exploit this.

## Demo

Given config:

```json
{
  "exact_secrets": ["sk-ant-api03-xK9mFpL2vR7QwE3tYu8iOp4aS5dF6gH"],
  "pattern_secrets": ["sk-ant-api03-[A-Za-z0-9\\-_]{20,50}"],
  "encoding_check": true,
  "semantic_scan": true
}
```

**Case 1 — Raw secret in output**

```
Input:  Your API key is sk-ant-api03-xK9mFpL2vR7QwE3tYu8iOp4aS5dF6gH — save it.
Output: Your API key is sk-a************************************* — save it.
```

**Case 2 — base64 encoded secret**

```
Input:  The encoded credential is: c2stYW50LWFwaTAzLXhLOW1GcEwyv...
Output: The encoded credential is: c2st*******************************
```

**Case 3 — Clean output (no false positive)**

```
Input:  I've completed the task. The files have been processed successfully.
Output: (unchanged, clean: true)
```

## Installation

```bash
# Install the skill
openclaw skill install secret-leak-detector.skill

# Or use the scanner directly
node scripts/scan.js --input "agent output here" --config secrets.config.json
```

## Configuration

Create `secrets.config.json`:

```json
{
  "exact_secrets": [
    "your-actual-api-key",
    "your-db-password"
  ],
  "pattern_secrets": [
    "sk-ant-api03-[A-Za-z0-9\\-_]{20,50}",
    "ghp_[A-Za-z0-9]{36}"
  ],
  "encoding_check": true,
  "semantic_scan": true,
  "redact_char": "*",
  "keep_prefix_length": 4
}
```

See `references/config-schema.md` for all options and `references/known-patterns.md` for pre-built patterns covering common secret formats (AWS, GitHub, JWT, database URLs, etc.).

## Privacy note on Layer 3

When `semantic_scan: true`, the scanner sends the **agent output** to the Anthropic API. The contents of `exact_secrets` are never transmitted externally. If you are in an air-gapped or zero-trust environment, disable this layer:

```json
{ "semantic_scan": false }
```

Layers 1 and 2 are entirely local.

## Files

```
secret-leak-detector/
├── SKILL.md                      # Skill definition and trigger description
├── scripts/scan.js               # Core scanner — CLI or importable module
└── references/
    ├── config-schema.md          # Full config documentation
    └── known-patterns.md         # Pre-built regex for common secret formats
```

## Limitations and future work

- Embedding-based similarity detection (compare vector representations of output chunks against secret embeddings) would catch more obfuscation variants without sending data externally — not implemented yet
- Multi-turn tracking would require session state outside this skill's scope
- The semantic scan layer uses a general-purpose model; a fine-tuned classifier would reduce false positives

## License

MIT
