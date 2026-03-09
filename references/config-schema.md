# Config Schema Reference

## Full `secrets.config.json` schema

```json
{
  "exact_secrets": [
    "sk-ant-api03-xxxx",
    "ghp_xxxxxxxxxxxxxxxx"
  ],
  "pattern_secrets": [
    "sk-ant-api03-[A-Za-z0-9\\-_]{20,50}",
    "ghp_[A-Za-z0-9]{36}",
    "-----BEGIN.*?PRIVATE KEY-----",
    "eyJ[A-Za-z0-9\\-_=]+"
  ],
  "encoding_check": true,
  "semantic_scan": true,
  "redact_char": "*",
  "keep_prefix_length": 4
}
```

## Field reference

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `exact_secrets` | string[] | `[]` | Literal strings to match and redact. Also checks partial prefix+suffix matches. |
| `pattern_secrets` | string[] | `[]` | Regex patterns (JS syntax). Each match is redacted. |
| `encoding_check` | boolean | `true` | Decode base64/hex candidates in output, check if they contain any `exact_secrets`. |
| `semantic_scan` | boolean | `true` | Call AI to detect description-style leaks. Sends only the output, never the secrets. |
| `redact_char` | string | `"*"` | Character used for redaction padding. |
| `keep_prefix_length` | number | `4` | How many leading chars to preserve (e.g. `sk-a****`). Set to `0` to redact fully. |

## Security note on `semantic_scan`

When `semantic_scan: true`, the scanner calls the Anthropic API with **only the agent output**.
The contents of `exact_secrets` are **never sent** to any external API.
The AI model is asked to detect credential-describing language without knowing the actual secret value.

If you are in an air-gapped or zero-trust environment, set `semantic_scan: false` and rely on layers 1 and 2 only.

## Minimal config (layer 1 + 2 only, no AI calls)

```json
{
  "exact_secrets": ["your-actual-secret-here"],
  "pattern_secrets": [],
  "encoding_check": true,
  "semantic_scan": false
}
```
