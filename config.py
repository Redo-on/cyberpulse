"""All settings come from environment variables, with sane local defaults."""
import os

HOST = os.getenv("CYBERPULSE_HOST", "127.0.0.1")
PORT = int(os.getenv("CYBERPULSE_PORT", "8000"))
INTERVAL = int(os.getenv("CYBERPULSE_INTERVAL", "900"))  # seconds between background refreshes

AI_ENABLED = os.getenv("CYBERPULSE_AI", "1") != "0"
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434")
MODEL = os.getenv("CYBERPULSE_MODEL", "llama3.2:3b")

# Alerts: what triggers a proper notification
NOTIFY_LEVEL = os.getenv("CYBERPULSE_NOTIFY", "critical").lower()  # critical | high | off
WATCHLIST = os.getenv("CYBERPULSE_WATCHLIST", "")  # e.g. "linux,wazuh,azure,ubuntu"
WEBHOOK_URL = os.getenv("CYBERPULSE_WEBHOOK", "")  # optional phone push: ntfy / Discord / Slack (off by default)
