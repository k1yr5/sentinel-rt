# Configuring the Optional LLM Planner

`sentinel-rt` works completely offline by default. The **rule planner** (`--planner rule`)
is deterministic, needs no API key, and makes no outbound calls except the scoped requests to
your targets. The **LLM planner** (`--planner llm`) is an optional decision layer that asks a
chat model to pick the next pipeline stage and write a short rationale for the audit trail.

Nothing in this guide is required for a normal run. Configure an LLM only if you want
model-written planner decisions and have read the data-handling notes in section 6.

## 1. What the LLM planner actually does

- It **does not** send network traffic, choose URLs to attack, write payloads, or touch the
  scope guard. Its entire output is one JSON object:
  `{"action":"run_stage","stage":"<allowed stage>","target":<allowed target or null>,"reason":"<≤240 chars>"}`.
- The stage list and target list are computed by sentinel-rt before each call, and the runner
  rejects any stage outside that list, so the model can only choose among already-approved
  options.
- The client is plain `urllib` with `temperature: 0`; no SDK is needed. OpenAI-compatible
  endpoints receive `response_format: {"type":"json_object"}`; Ollama uses `"format":"json"`.
- If the reply is not valid JSON, violates the schema, or a request fails, sentinel-rt makes
  **one repair attempt** with the validation error, then **falls back to the rule planner for
  that step**. Every decision — including `llm_repair` and `fallback` sources, errors, and
  truncated raw output — is logged and rendered in `report.md` under "Planner decisions".
- `--dry-run` never contacts the LLM; it prints the rule-fallback ordering and says so.

## 2. Configuration reference

All configuration is through environment variables read when `--planner llm` is selected.

| Variable | Values / default | Notes |
|---|---|---|
| `SENTINEL_LLM_PROVIDER` | `openai` (default), `anthropic`, `ollama` | Any other value fails with a clear error before the run starts |
| `SENTINEL_LLM_MODEL` | default `gpt-4o-mini` (openai), `claude-3-5-sonnet-20241022` (anthropic), `qwen2.5:7b` (ollama) | Must be non-empty; set whatever model your endpoint actually serves |
| `SENTINEL_LLM_BASE_URL` | default `https://api.openai.com/v1` (openai), `https://api.anthropic.com` (anthropic), `http://127.0.0.1:11434` (ollama) | Must start with `http://` or `https://`; trailing slash is stripped |
| `SENTINEL_LLM_API_KEY` | optional for local Ollama or a keyless local gateway | Preferred key variable; if unset, falls back to `OPENAI_API_KEY` (openai), `ANTHROPIC_API_KEY` (anthropic), or `OLLAMA_API_KEY` (ollama) |
| `SENTINEL_LLM_TIMEOUT` | seconds, default `30` | Must be a positive number; raise it for slow local models |

How the endpoint URL is built from `SENTINEL_LLM_BASE_URL`:

| Provider | Request URL | Example |
|---|---|---|
| `openai` | `<base>/chat/completions`, or `<base>` unchanged if it already ends in `/chat/completions` | `https://api.openai.com/v1` → `https://api.openai.com/v1/chat/completions` |
| `anthropic` | `<base>/v1/messages`; `<base>/messages` if base ends in `/v1`; or `<base>` unchanged if it ends in `/messages` | `https://api.anthropic.com` → `https://api.anthropic.com/v1/messages` |
| `ollama` | `<base>/api/chat`, or `<base>` unchanged if it already ends in `/api/chat` | `http://127.0.0.1:11434` → `http://127.0.0.1:11434/api/chat` |

If the selected provider is `openai` or `anthropic`, the base URL is the official cloud
default, and no API key is set, sentinel-rt stops with a configuration error instead of
sending an unauthenticated request. Pointing the base URL at a custom gateway (for example a
local OpenAI-compatible server) does not require a key; if you set one, it is sent as
`Authorization: Bearer <key>`.

> The package's `--help`, `README.md`, and `docs/METHODOLOGY.md` are authoritative for the
> exact behavior of your build. This guide matches sentinel-rt v0.1.0.

## 3. OpenAI-compatible endpoints

This is the most flexible provider. It talks the OpenAI Chat Completions format to any
compatible base URL: OpenAI itself, hosted gateways, or a local server.

### OpenAI

Set your key in the environment (for example `OPENAI_API_KEY` through your shell, OS keychain,
or secret manager — never commit it or paste it into a scope file). Then:

```bash
# POSIX shell — assumes OPENAI_API_KEY is already exported in your environment
export SENTINEL_LLM_PROVIDER=openai
export SENTINEL_LLM_MODEL=gpt-4o-mini
sentinel run --scope examples/scope.json --planner llm --out runs/llm-run
```

```powershell
# Windows PowerShell — assumes OPENAI_API_KEY is already set in your environment
$env:SENTINEL_LLM_PROVIDER = "openai"
$env:SENTINEL_LLM_MODEL = "gpt-4o-mini"
sentinel run --scope examples/scope.json --planner llm --out runs/llm-run
```

**Model suggestions.** The default `gpt-4o-mini` is a good latency/cost baseline for a task
that only emits one small JSON object. Any current small or mid-size chat model works if your
account exposes it (for example a newer `gpt-4.1-mini` or `gpt-5-mini` class model); set
`SENTINEL_LLM_MODEL` to the exact ID from your provider's model list. Larger reasoning models
add latency without improving a single-stage choice.

### Hosted OpenAI-compatible gateways

OpenRouter, Groq, Together, Fireworks, DeepInfra, and similar services work by pointing
`SENTINEL_LLM_BASE_URL` at their OpenAI-compatible base (usually ending in `/v1`) and using
their key in `SENTINEL_LLM_API_KEY`:

```bash
export SENTINEL_LLM_PROVIDER=openai
export SENTINEL_LLM_BASE_URL=https://openrouter.ai/api/v1   # example gateway base
export SENTINEL_LLM_API_KEY="$GATEWAY_API_KEY"             # key from your secret manager
export SENTINEL_LLM_MODEL=qwen/qwen3-8b                    # exact model ID from the gateway
sentinel run --scope scope.json --planner llm
```

Check your gateway's model list for the exact ID. Choose an instruct/chat model that follows
"reply with one JSON object" instructions; very small or heavily quantized models fail schema
validation more often, which simply produces `fallback` entries in the planner table.

### Local OpenAI-compatible servers

Common local servers that expose `/v1/chat/completions`:

| Server | Typical base URL | Notes |
|---|---|---|
| LM Studio | `http://127.0.0.1:1234/v1` | Start the local server and load a chat model |
| vLLM | `http://127.0.0.1:8000/v1` | Serve an instruct model; ensure the server accepts `response_format` |
| llama.cpp server | `http://127.0.0.1:8081/v1` | Use an instruct-tuned GGUF; small models may need a retry/fallback |
| Ollama (OpenAI compatibility) | `http://127.0.0.1:11434/v1` | Works with the same models as the native Ollama provider |

```bash
export SENTINEL_LLM_PROVIDER=openai
export SENTINEL_LLM_BASE_URL=http://127.0.0.1:1234/v1
export SENTINEL_LLM_MODEL=local-model-id     # the ID your server reports at GET /v1/models
export SENTINEL_LLM_TIMEOUT=60
sentinel run --scope scope.json --planner llm
```

No API key is required when the base URL is not the official OpenAI default. Some local
servers reject the `response_format` field with HTTP 400; if that happens, update the server
or use the native `ollama` provider instead (section 5).

## 4. Anthropic

```bash
# POSIX — assumes ANTHROPIC_API_KEY is already exported
export SENTINEL_LLM_PROVIDER=anthropic
export SENTINEL_LLM_MODEL=claude-sonnet-4-5
sentinel run --scope scope.json --planner llm --out runs/llm-run
```

```powershell
# Windows PowerShell — assumes ANTHROPIC_API_KEY is already set
$env:SENTINEL_LLM_PROVIDER = "anthropic"
$env:SENTINEL_LLM_MODEL = "claude-sonnet-4-5"
sentinel run --scope scope.json --planner llm --out runs/llm-run
```

- **Default base URL:** `https://api.anthropic.com` (request goes to `/v1/messages`).
- **API key:** `SENTINEL_LLM_API_KEY`, falling back to `ANTHROPIC_API_KEY`.
- **Wire details:** headers `x-api-key` and `anthropic-version: 2023-06-01`; payload uses
  `system` plus a single `user` message, `max_tokens: 600`, `temperature: 0`.
- **Model suggestions:** the built-in default is `claude-3-5-sonnet-20241022`; newer models
  such as `claude-sonnet-4-5` or `claude-haiku-4-5` are faster or cheaper for this task when
  your account has access. Anthropic retires model IDs over time — if the API answers HTTP
  404 for the model, set `SENTINEL_LLM_MODEL` to a current ID from Anthropic's model list.
- **Proxies/gateways:** set `SENTINEL_LLM_BASE_URL` to an Anthropic-compatible base; the client
  appends `/v1/messages` (or `/messages` if the base already ends in `/v1`).

## 5. Ollama locally

Ollama gives you a fully local, no-API-key planner. It needs no internet access, which makes
it suitable for client work where prompts may not leave the machine.

```bash
# 1. Start Ollama (once per boot; the service usually listens on 127.0.0.1:11434)
ollama serve

# 2. Pull a chat model in another terminal
ollama pull qwen2.5:7b

# 3. Point sentinel-rt at it
export SENTINEL_LLM_PROVIDER=ollama
export SENTINEL_LLM_MODEL=qwen2.5:7b
# SENTINEL_LLM_BASE_URL defaults to http://127.0.0.1:11434; no API key needed
sentinel run --scope scope.json --planner llm --out runs/llm-run
```

```powershell
# Windows PowerShell
$env:SENTINEL_LLM_PROVIDER = "ollama"
$env:SENTINEL_LLM_MODEL = "qwen2.5:7b"
sentinel run --scope scope.json --planner llm --out runs/llm-run
```

- **Wire details:** Ollama's native `POST /api/chat` with `stream: false`, `format: "json"`,
  `options.temperature: 0`, and a single system message. `SENTINEL_LLM_MODEL` must match an
  installed tag (`ollama list`). The default tag is `qwen2.5:7b`.
- **Model suggestions:** `qwen2.5:7b` (the built-in default; small, fast, solid JSON),
  `qwen3:8b`, `llama3.1:8b`, or `mistral:7b-instruct` on modest hardware; larger instruct
  models (14B+) follow the strict schema more reliably if you have the memory. Avoid
  embedding/vision tags and very small (<3B) models, which fail validation more often.
- **Slow machines:** the first call loads the model into memory and can take tens of seconds.
  Raise the timeout to avoid an avoidable fallback: `SENTINEL_LLM_TIMEOUT=120`.
- **Remote Ollama:** if you point `SENTINEL_LLM_BASE_URL` at another host, protect it — the
  API is unauthenticated by default. If you put an authenticating proxy in front, set
  `SENTINEL_LLM_API_KEY` (or `OLLAMA_API_KEY`) and it is sent as a Bearer token.
- **OpenAI-compatible alternative:** Ollama also serves `/v1`, so
  `SENTINEL_LLM_PROVIDER=openai`, `SENTINEL_LLM_BASE_URL=http://127.0.0.1:11434/v1`, and
  `SENTINEL_LLM_MODEL=qwen2.5:7b` works as well. The native provider is the better default
  because it uses Ollama's native JSON mode.

## 6. Offline rule planner and fallback behavior

The rule planner is both the default and the safety net:

- **Default and recommended.** `--planner rule` (the default when `--planner` is omitted) is
  deterministic, never reads `SENTINEL_LLM_*` variables, and makes no LLM network calls. Use
  it for CI, air-gapped hosts, reproducible runs, and every engagement where prompts must not
  leave the machine.
- **No flag, no LLM.** You do not need to disable anything: simply do not pass
  `--planner llm`.
- **Per-step fallback with `--planner llm`.** If the provider is unreachable, times out,
  returns HTTP 4xx/5xx, sends a non-JSON or oversized (>1 MiB) response, or produces output
  that still fails schema validation after one repair, sentinel-rt logs the error and uses
  the rule planner for that step. The run continues and the decision table shows
  `source: fallback` with the error text. Fallbacks are never silent.
- **Decision sources you may see in the report:** `rule`, `llm`, `llm_repair` (accepted after
  one corrected reply), and `fallback` (rule planner used because the LLM attempt failed).
- **Practical value.** In v0.1.0 there is usually exactly one valid next stage at each step, so
  an LLM planner typically confirms the same sequence the rule planner would choose. Its main
  benefit today is an audited, model-written rationale trail and an extension point for richer
  state and more open-ended planning later. The scope boundary, plugins, and evidence chain
  are identical whichever planner you use.

## 7. Privacy, safety, and cost

- **What leaves your machine.** With `--planner llm`, each decision sends: the fixed planner
  system prompt, the list of allowed stages and allowed targets, and a compact state brief
  (stage, counts, in-scope target/origin strings, and fingerprint hints such as page titles
  and `Server` headers). It does not send response bodies, evidence files, findings text, or
  credentials. The planner client never contacts your assessment targets; scanning traffic
  still goes only through the scope-enforced requester.
- **Prompt injection from targets.** Page titles and headers are target-controlled strings.
  A hostile target could try to inject instructions through them. The schema validator limits
  the blast radius to choosing among already-allowed stages/targets and writing a short reason
  string; no scope rule, URL, or plugin can be reached from model output. Treat the LLM
  planner as an untrusted advisor, never as a security boundary.
- **Hosted providers vs local.** A hosted endpoint (OpenAI, Anthropic, a cloud gateway) receives
  assessment metadata on its servers. If the client's rules forbid third-party processing, use
  the rule planner or local Ollama. Local Ollama keeps all prompts on your machine.
- **API keys.** Keep keys in environment variables or a secret manager, not in scope files,
  wordlists, shell history, issues, or reports. Give the key the minimum scope your provider
  allows and set a spending limit. Prefer the rule planner in shared CI.
- **Cost and rate limits.** Each step is one short chat completion (plus at most one repair),
  so a typical run makes a handful of small calls. A 429 or quota error falls back to the rule
  planner for that step; raise limits or switch to `rule` if it persists.

## 8. Verifying the planner choice

The planner used for each step is visible in the run output and the report:

```bash
sentinel run --scope scope.json --planner llm --out runs/llm-check
sentinel show <run-id> --out runs/llm-check
```

Open `runs/llm-check/<run-id>/report.md` and look at **Planner decisions**. A working LLM
setup shows `Source` values of `llm` (or `llm_repair`) and `—` in "Error / fallback". If you
see `fallback`, the error column names the cause; match it to the table below. To confirm no
model is being contacted, run with `--planner rule` or `--dry-run`.

## 9. Troubleshooting

| Symptom (planner `Error / fallback` or startup error) | Likely cause | Fix |
|---|---|---|
| `no API key configured for openai; set SENTINEL_LLM_API_KEY or OPENAI_API_KEY` | Official OpenAI base URL with no key | Export `OPENAI_API_KEY` or `SENTINEL_LLM_API_KEY` |
| `no API key configured for anthropic; set SENTINEL_LLM_API_KEY or ANTHROPIC_API_KEY` | Official Anthropic base URL with no key | Export `ANTHROPIC_API_KEY` or `SENTINEL_LLM_API_KEY` |
| `LLM endpoint returned HTTP 401` or `403` | Invalid, expired, or insufficient key; or key sent to a gateway that does not expect it | Re-issue the key and confirm which variable your provider expects |
| `LLM endpoint returned HTTP 404` | Wrong base URL or model ID; for Anthropic, a retired model name | Check the endpoint path rules in section 2 and the exact model ID |
| `LLM endpoint returned HTTP 400` mentioning `response_format` | OpenAI-compatible server does not support JSON mode | Use a server that supports it, or switch to `provider=ollama` |
| `LLM endpoint returned HTTP 429` or `5xx` | Rate limit, quota, or provider outage | Wait, raise limits, or keep `--planner rule` for that run |
| `LLM request failed: timed out` / `LLM request failed: ...` | Local model still loading, server not running, or wrong host/port | Start Ollama/server, warm the model, raise `SENTINEL_LLM_TIMEOUT` |
| `unsupported SENTINEL_LLM_PROVIDER '...'` | Typo or unsupported provider | Use `openai`, `anthropic`, or `ollama` |
| `SENTINEL_LLM_TIMEOUT must be a number of seconds` / `must be positive` | Non-numeric or non-positive timeout | Set a positive number such as `60` |
| `SENTINEL_LLM_BASE_URL must start with http:// or https://` | Missing scheme | Include `http://` or `https://` in the base URL |
| `malformed ... response` or `invalid LLM planner output after repair` | Model did not return the required JSON object | Try a larger/better instruct model, or rely on the automatic rule fallback |
| `LLM response exceeded maximum size` | Endpoint returned more than 1 MiB | Confirm the base URL points at the chat API, not a proxy or web page |

For the full behavior of the planner loop and the exact schema, see `docs/METHODOLOGY.md` in
the repository and the "Planner decisions" section of any generated report.
