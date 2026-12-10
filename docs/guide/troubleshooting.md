# Troubleshooting

Common problems when running IAI ITC DLP, and how to fix them.

::: danger WARNING
**Never share the private CA certificate (`mitmproxy-ca.pem`) the proxy generates.** Anyone with that key can intercept and decrypt your traffic.
:::

## SSL/TLS Issues

### "Certificate Verify Failed"
You'll hit this one more than any other error. The proxy intercepts HTTPS traffic, so it signs certificates with its own Certificate Authority (CA). Your client (browser, curl, Python script) has to trust that CA.

**Solutions:**

1.  **Install the CA Certificate**:
    - The certificate lives at `~/.mitmproxy/mitmproxy-ca-cert.pem` (created after the first run).
    - **macOS**: Double-click the `.pem` file, add it to the "System" keychain, and set "Trust" to "Always Trust".
    - **Linux (Ubuntu/Debian)**:
      ```bash
      sudo cp ~/.mitmproxy/mitmproxy-ca-cert.pem /usr/local/share/ca-certificates/mitmproxy.crt
      sudo update-ca-certificates
      ```

2.  **Bypass Verification (Dev Only)**:
    - **cURL**: Use `-k` or `--insecure`.
      ```bash
      curl -k -x http://localhost:8080 ...
      ```
    - **Python (Requests)**:
      ```python
      requests.post(..., verify=False)
      ```
    - **OpenAI Python SDK**:
      ```python
      import httpx
      client = OpenAI(http_client=httpx.Client(verify=False))
      ```

## Common Errors

### "Address already in use"
**Error**: `OSError: [Errno 48] Address already in use`
**Cause**: Another process is holding the configured port (8080 or 9090 by default).
**Fix**:
- See who's using the port: `lsof -i :8080`
- Kill that process or change the port in `config.yaml`.

### "Model not found"
**Error**: `OSError: [E050] Can't find model 'en_core_web_lg'`
**Cause**: The SpaCy model isn't installed in the environment.
**Fix**:
```bash
python -m spacy download en_core_web_lg
# Or for the faster model:
python -m spacy download en_core_web_sm
```

### High Latency
**Symptom**: Requests take > 500ms.
**Fix**:
::: tip PERFORMANCE
If strict accuracy isn't your main concern, use the `en_core_web_sm` model in production.
:::
- Update `config.yaml`:
  ```yaml
  dlp:
    nlp_model: "en_core_web_sm"
  ```
- Put high-frequency keywords in `static_terms_file` so they skip ML analysis.
