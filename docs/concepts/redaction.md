# Redaction Engine

IAI ITC DLP uses an **Advanced Parallel Redaction Engine** to get maximum performance, contextual accuracy, and exact token counting when it sanitizes sensitive data.

## How it Works

Redaction runs two simultaneous extraction strategies, then merges their offsets with a smart algorithm.

### 1. Static Extraction (Fast)
The first layer is **FlashText**, an algorithm built to match keywords in a single pass.
- **Purpose**: Catches known secrets (API keys, specific project codenames, internal tokens).
- **Source**: Keywords come from `terms.txt` or HashiCorp Vault.
- **Performance**: Extremely fast (microseconds), no matter how many keywords you have.
- **Output**: Character offsets (e.g., `(10, 20, "STATIC_TERM")`).

### 2. Machine Learning Extraction (Smart)
The second layer is **Microsoft Presidio** (backed by SpaCy `en_core_web_sm`).
- **Purpose**: Catches PII (Personally Identifiable Information) that follows patterns or context, such as:
    - Names
    - Phone Numbers
    - Email Addresses
    - Credit Card Numbers
    - Crypto Wallets
- **Performance**: Slower than static (milliseconds). Inference goes to a persistent `asyncio.Queue` served by dedicated background workers, which prevents thread thrashing.
- **Contextual Integrity**: It runs on the *original*, untouched string, so SpaCy's contextual window is 100% preserved.

### 3. Merging and Application
Legacy systems replace text one match at a time, which corrupts the string indices and the context for any model that runs next. IAI ITC DLP avoids that with:
1. **Overlap Resolution**: Offsets from both extractors are merged and sorted, and overlapping spans are combined in `O(N log N)` time.
2. **Reverse Application**: The `[REDACTED]` tokens go in backwards (end to start), so early replacements can't shift the offsets of later ones.

## Flow Diagram

```mermaid
graph TD
    A[Original Request Text] --> B[Static Extractor]
    A --> C[ML Extractor Queue]

    B -->|Offsets| D{Offset Merger}
    C -->|Offsets| D

    D -->|Deduplicate & Sort| E[Reverse String Substitution]
    E --> F[Forward to LLM]
```
