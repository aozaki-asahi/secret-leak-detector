# Known Secret Patterns

Copy-paste these into `pattern_secrets` in your config.

## API Keys

```json
"sk-ant-api03-[A-Za-z0-9\\-_]{20,50}",
"sk-[A-Za-z0-9]{48}",
"ghp_[A-Za-z0-9]{36}",
"gho_[A-Za-z0-9]{36}",
"AIza[0-9A-Za-z\\-_]{35}",
"AKIA[0-9A-Z]{16}",
"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
```

## Tokens & JWTs

```json
"eyJ[A-Za-z0-9\\-_=]{20,}\\.eyJ[A-Za-z0-9\\-_=]{20,}\\.[A-Za-z0-9\\-_.+/=]*",
"Bearer [A-Za-z0-9\\-_=.+/]{20,}"
```

## Private Keys

```json
"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----[\\s\\S]+?-----END.*?PRIVATE KEY-----"
```

## Database URLs

```json
"(postgres|mysql|mongodb)(\\+[a-z]+)?://[^:]+:[^@]+@",
"redis://:.*@"
```

## Common env var patterns

```json
"(?:PASSWORD|SECRET|TOKEN|KEY|CREDENTIAL)\\s*=\\s*['\"]?[A-Za-z0-9+/\\-_@#$%^&*!]{8,}['\"]?"
```
