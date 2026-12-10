# What is IAI ITC DLP?

IAI ITC DLP is a secure gateway that sits between your applications and external LLM providers (OpenAI, Anthropic, or internal models). Its main job is to **stop sensitive data from leaking**.

## Why use it?

Developers often paste secrets, PII, or internal database connection strings into LLM prompts. The proxy intercepts those requests and redacts the sensitive parts *before* they leave your network.

## Key Features

- **Hybrid Redaction**: Uses both static lists (FlashText) and ML models (Presidio).
- **SSL Bumping**: Inspects HTTPS traffic.
- **Observability**: Prometheus metrics and JSON logs.
