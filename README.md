# CyberPulse

A **local-first cyber news dashboard with a private AI analyst**. It collects security news and
advisories, stores them on your machine, and uses a local LLM (via [Ollama](https://ollama.com)) to
summarize every article, explain why it matters, and answer questions about what's been published.

**No API keys. No accounts. No cloud AI.** Your prompts, your reading habits and your data never leave
your computer. The only outbound traffic is fetching the public RSS/JSON feeds.

<!-- Add a screenshot at docs/screenshot.png and uncomment: ![CyberPulse](docs/screenshot.png) -->

## Features

- **Instant refresh** on demand, plus a background refresh every 15 minutes
- **Sources:** The Hacker News, BleepingComputer, Krebs on Security, CISA advisories, CISA KEV (actively exploited CVEs)
- **Local AI analysis:** 1-2 sentence summary, "why it matters", and topic tags for every item
- **Ask your news:** ask questions in plain English, get answers with numbered source links
- **Daily digest:** one-click briefing of the last 24 hours
- **Triage UI:** search, source filter, unread / high severity / saved views, mark read
- **Critical alerts:** persistent desktop notification, red in-app banner, tab-title badge and optional browser/phone push, only for genuinely significant events (see below)
- SQLite storage, so everything is searchable and persistent

## Quick start

```bash
git clone https://github.com/<you>/cyberpulse.git
cd cyberpulse
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python main.py
```

The dashboard opens at <http://127.0.0.1:8000>.

### Enable the local AI (optional but recommended)

```bash
curl -fsSL https://ollama.com/install.sh | sh     # install Ollama
ollama pull llama3.2:3b                           # ~2 GB, runs fine on CPU
```

That's it. CyberPulse detects Ollama automatically and starts analyzing articles in the background
(newest first). The header shows the AI status. Prefer a stronger model and have a GPU?

```bash
ollama pull qwen2.5:7b
CYBERPULSE_MODEL=qwen2.5:7b python main.py
```

Without Ollama the app still works as a normal news dashboard.

## Configuration

Environment variables:

| Variable | Default | Meaning |
|---|---|---|
| `CYBERPULSE_MODEL` | `llama3.2:3b` | Ollama model used for analysis and Q&A |
| `OLLAMA_URL` | `http://127.0.0.1:11434` | Where Ollama is running |
| `CYBERPULSE_AI` | `1` | Set to `0` to disable AI entirely |
| `CYBERPULSE_NOTIFY` | `critical` | Alert level: `critical`, `high` (noisier) or `off` |
| `CYBERPULSE_WATCHLIST` | *(empty)* | Comma-separated terms for your stack, e.g. `linux,wazuh,azure` |
| `CYBERPULSE_WEBHOOK` | *(empty)* | Optional push to your phone: an ntfy, Discord or Slack webhook URL |
| `CYBERPULSE_INTERVAL` | `900` | Seconds between background refreshes |
| `CYBERPULSE_HOST` / `CYBERPULSE_PORT` | `127.0.0.1` / `8000` | Bind address |

Feeds and severity keywords live in `collector.py`.

## Critical alerts

An item becomes **CRITICAL** when it is high severity (or matches a strong phrase) **and** one of these is true:

1. It contains a strong phrase: zero-day, actively exploited, exploited in the wild, emergency directive/patch, out-of-band, wormable, supply-chain attack
2. It matches your `CYBERPULSE_WATCHLIST` (your stack)
3. Two different sources cover it (shared CVE id or near-identical headline)
4. It is a CISA KEV entry with known ransomware use

When that happens you get a persistent desktop notification (Linux `notify-send`, critical urgency), a red banner
in the dashboard, a `(n)` badge in the tab title, and optionally browser notifications (button in the header) and a
phone push via `CYBERPULSE_WEBHOOK`. Alerts are capped at 3 individual notifications per refresh, the rest are
collapsed into one summary. Items older than 48 hours never alert, and the first run never alerts.
The rules are deterministic on purpose: a small local model doesn't get to decide what interrupts you.
Use the **Test alert** button to verify delivery.

```bash
CYBERPULSE_WATCHLIST="linux,wazuh,ubuntu,azure" python main.py
```

> Privacy note: `CYBERPULSE_WEBHOOK` is the one optional feature that sends data (the alert text) to a service you
> choose. Leave it unset for fully local operation, or point it at a self-hosted ntfy server.

## How it works

```
 RSS / CISA KEV ──► collector.py ──► SQLite ◄── ai.py worker ──► Ollama (localhost)
                                        │              ▲
                                        ▼              │
                               FastAPI (main.py) ──► static/index.html
                                        └── /api/ask, /api/digest ──► ai.py (keyword retrieval + local LLM)
```

- **Severity** is a transparent keyword heuristic (`collector.py`), not an AI guess, so it's predictable.
- **AI analysis** runs as a background queue and never blocks the UI.
- **Ask / digest** retrieves the most relevant stored articles by keyword score, passes them to the
  local model with numbered references, and returns the answer plus the source links.

## Security notes

- Binds to `127.0.0.1` only. Don't expose it to a network without adding authentication.
- Feed content is untrusted: it is rendered as plain text (never HTML), links are limited to `http(s)`,
  and the model is instructed to treat article text as data (prompt-injection mitigation, not a guarantee).
- Small local models can be wrong. Treat summaries as triage aids and read the source for anything important.

## Development

```bash
pip install -r requirements-dev.txt
pytest
```

Tests cover severity scoring, HTML cleaning, JSON parsing from LLM output, the analysis queue
(including failures and retry), and retrieval for Q&A, with the model mocked. CI runs on every push.

## Project structure

```
main.py        FastAPI app + background threads
collector.py   feed fetching, severity heuristic
alerts.py      critical-event rules + notifications
ai.py          Ollama client, analysis queue, ask/digest
db.py          SQLite schema + migration
config.py      environment-based settings
static/        single-page UI (no build step, no external requests)
tests/         pytest suite
```

## Roadmap

- [ ] Embedding-based retrieval for Ask (e.g. `nomic-embed-text` via Ollama)
- [ ] Watchlist: alert only on your stack (vendors, products, keywords)
- [ ] More sources (vendor advisories, NVD, subreddit feeds) via a feeds config file
- [ ] Windows/macOS desktop notifications
- [ ] Docker Compose setup

## License

MIT
