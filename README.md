# Scankey

Scan GitHub, Gitee, GitLab and other code-hosting platforms for exposed AI API keys, and export results as text/JSON/CSV.

## Supported Platforms

- **GitHub** — via GitHub Code Search API
- **Gitee** (码云) — via Gitee Open API
- **GitLab** — via GitLab REST API

## Detected Key Types

| Provider | Key Pattern |
|---|---|
| OpenAI | `sk-proj-*`, `sk-svcacct-*`, `sk-admin-*`, `sk-*` |
| Anthropic | `sk-ant-api03-*`, `sk-ant-admin-*` |
| Google AI | `AIza*` |
| DeepSeek | `sk-*` (32-char) |
| Cohere | 40-char alphanumeric + config context |
| HuggingFace | `hf_*`, `hf_org_*` |
| Replicate | `r8_*` |
| Groq | `gsk_*` |
| Perplexity | `pplx-*` |
| Jina AI | `jina_*` |
| Voyage AI | `vo-*` |
| Fireworks AI | `fw_*` |
| Together AI | hex tokens + config context |
| Mistral AI | 32-char alphanumeric + config context |
| Azure OpenAI | 32-char key + endpoint URLs |
| AWS Bedrock | `AKIA*` access keys |
| Baidu Qianfan | config context |
| iFlytek Spark | config context |
| Alibaba Tongyi | `sk-*` + DashScope config |
| Zhipu AI (GLM) | `*.*` format + config |
| Moonshot (Kimi) | `sk-*` + config |
| 01.AI (Yi) | `sk-*` + config |

## Installation

```bash
pip install -r requirements.txt
pip install -e .
```

## Usage

### Basic scan (all platforms)

```bash
scankey scan
```

### Scan specific platforms

```bash
scankey scan --platform github
scankey scan --platform github,gitee
```

### Custom output

```bash
scankey scan -o ./results -f text,json
```

### API tokens (recommended for higher rate limits)

```bash
export GITHUB_TOKEN="ghp_xxxxxxxxxxxx"
export GITEE_TOKEN="xxxxxxxxxxxx"
export GITLAB_TOKEN="glpat-xxxxxxxxxxxx"

scankey scan
```

Or pass directly:

```bash
scankey scan --github-token "ghp_xxx" --gitee-token "xxx"
```

### Enable verbose output

```bash
scankey scan --verbose
```

### Show raw keys (use with extreme caution!)

```bash
scankey scan --no-redact
```

## Output

Results are saved to `./scankey_results/` by default in three formats:

- `scankey_results_YYYYMMDD_HHMMSS.txt` — Human-readable report with summary
- `scankey_results_YYYYMMDD_HHMMSS.json` — Structured JSON
- `scankey_results_YYYYMMDD_HHMMSS.csv` — CSV for spreadsheet analysis

## Rate Limits

- **GitHub**: 30 req/min unauthenticated, 5000 req/hr with token
- **Gitee**: 1000 req/hr with token
- **GitLab**: Limited without token

## Disclaimer

This tool is intended for security researchers and organizations to audit their own code for accidental API key exposure. Always follow responsible disclosure practices when reporting exposed keys to others.
