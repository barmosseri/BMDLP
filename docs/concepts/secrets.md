# Secrets Management

The proxy needs a list of "static terms" to redact (internal project names, known API keys, and so on). Keep them in a plain file, or in HashiCorp Vault for enterprise security.

## File-Based (Default)
By default, terms come from a plain text file.

**Config:**
```yaml
dlp:
  secrets_provider:
    type: "file"
  static_terms_file: "terms.txt"
```

**Usage:**
Create `terms.txt` in the root directory, one term per line.
```text
super_secret_project
sk-1234567890
internal_password
```

## HashiCorp Vault
In production you can fetch terms dynamically from Vault.

**Config:**
```yaml
dlp:
  secrets_provider:
    type: "vault"
    vault:
      url: "http://vault.example.com:8200"
      path: "secret/data/aidlp/terms"
      token: "s.xxxx" # Optional: prefer VAULT_TOKEN env var
```

**Vault Setup:**
The proxy expects a **KV Version 2** secret at that path. It reads **every value** in the secret's data dictionary and redacts each one as a term.

**Example Vault Command:**
```bash
vault kv put secret/aidlp/terms \
    term1="super_secret_project" \
    term2="internal_password"
```
