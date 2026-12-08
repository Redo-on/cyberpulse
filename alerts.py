"""Critical-event detection + notifications.

An item is escalated to CRITICAL when it is already "high" severity (or matches a strong phrase)
AND at least one of these holds:
  1. it contains a strong phrase (zero-day, actively exploited, emergency directive, ...)
  2. it matches your WATCHLIST (your stack)
  3. it is corroborated by another source (shared CVE id or near-identical headline)
  4. it is a CISA KEV entry with known ransomware use (set in collector.py)
Deterministic on purpose: no model decides what pages you.
"""
import re
import shutil
import subprocess
import time

import requests

import config
import db

FRESH_SECS = 48 * 3600
MAX_INDIVIDUAL = 3  # beyond this per refresh, alerts are collapsed into one summary

STRONG_RE = re.compile(
    r"\b(zero[- ]day|0[- ]day|actively exploited|exploited in the wild|mass[- ]exploitation|"
    r"emergency (patch|update|directive)|out-of-band|wormable|supply[- ]chain attack)\b", re.I)
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
TOKEN_STOP = {"that", "this", "with", "from", "have", "after", "about", "into", "over", "attack",
              "attacks", "security", "flaw", "flaws", "vulnerability", "critical", "hackers", "researchers"}


def _watch_re():
    terms = [t.strip() for t in config.WATCHLIST.split(",") if t.strip()]
    if not terms:
        return None
    return re.compile(r"\b(" + "|".join(re.escape(t) for t in terms) + r")\b", re.I)


def _tokens(title):
    return {w for w in re.findall(r"[a-z0-9]{4,}", title.lower()) if w not in TOKEN_STOP}


def _corroborating(it, recent):
    cves = set(map(str.upper, CVE_RE.findall(f'{it["title"]} {it["summary"]}')))
    toks = _tokens(it["title"])
    peers = set()
    for r in recent:
        if r["id"] == it["id"] or r["source"] == it["source"] or r["severity"] not in ("high", "critical"):
            continue
        if cves & set(map(str.upper, CVE_RE.findall(f'{r["title"]} {r["summary"] or ""}'))):
            peers.add(r["id"])
            continue
        rt = _tokens(r["title"])
        common = toks & rt
        if len(common) >= 3 and len(common) / max(1, len(toks | rt)) >= 0.45:
            peers.add(r["id"])
    return peers


def classify(it, recent):
    """Return the set of item ids that should become critical because of `it`."""
    text = f'{it["title"]} {it["summary"] or ""}'
    if STRONG_RE.search(text):
        return {it["id"]}
    if it["severity"] not in ("high", "critical"):
        return set()
    w = _watch_re()
    if w and w.search(text):
        return {it["id"]}
    peers = _corroborating(it, recent)
    return ({it["id"]} | peers) if peers else set()


def escalate(new_items):
    """Upgrade qualifying items to critical in the DB. Returns critical items that are newly so."""
    now = int(time.time())
    with db.conn() as c:
        recent = [dict(r) for r in c.execute(
            "SELECT id,source,title,link,summary,severity,published FROM items WHERE published>?",
            (now - FRESH_SECS,))]
    new_ids = {i["id"] for i in new_items}
    already = {r["id"] for r in recent if r["severity"] == "critical" and r["id"] not in new_ids}
    ids = set()
    for it in new_items:
        if it["severity"] == "critical":
            ids.add(it["id"])
        else:
            ids |= classify(it, recent)
    if not ids:
        return []
    with db.conn() as c:
        c.executemany("UPDATE items SET severity='critical' WHERE id=?", [(i,) for i in ids])
    lookup = {r["id"]: r for r in recent}
    lookup.update({i["id"]: i for i in new_items})
    out = []
    for i in ids - already:
        d = lookup.get(i)
        if d:
            d["severity"] = "critical"
            out.append(d)
    return sorted(out, key=lambda d: d["published"], reverse=True)


# ---------- delivery ----------

def _desktop(title, body, urgent):
    if shutil.which("notify-send"):
        subprocess.run(["notify-send", "-a", "CyberPulse", "-u", "critical" if urgent else "normal",
                        title, body[:300]], check=False)


def _webhook(title, body, link):
    url = config.WEBHOOK_URL
    if not url:
        return
    text = f"{title}\n{body}\n{link}".strip()
    try:
        if "discord.com/api/webhooks" in url:
            requests.post(url, json={"content": text[:1900]}, timeout=10)
        elif "hooks.slack.com" in url:
            requests.post(url, json={"text": text}, timeout=10)
        else:  # ntfy-style: plain body, Title header
            requests.post(url, data=text.encode(), headers={"Title": title.encode("ascii", "ignore").decode()[:200]},
                          timeout=10)
    except requests.RequestException as e:
        print("[alerts] webhook failed:", e)


def _send(title, body, link="", urgent=True):
    _desktop(title, body, urgent)
    _webhook(title, body, link)


def notify(items):
    if not items or config.NOTIFY_LEVEL == "off":
        return
    for it in items[:MAX_INDIVIDUAL]:
        crit = it["severity"] == "critical"
        _send(f'{"CRITICAL" if crit else "High"}: {it["source"]}', it["title"], it.get("link", ""), urgent=crit)
    rest = items[MAX_INDIVIDUAL:]
    if rest:
        _send(f"CyberPulse: +{len(rest)} more alerts", "; ".join(r["title"] for r in rest[:5]), urgent=True)


def process(new_items, first_run=False, notify_enabled=True):
    """Escalate, then notify according to NOTIFY_LEVEL. Returns the newly critical items."""
    critical = escalate(new_items)
    if first_run:
        return critical
    cutoff = int(time.time()) - FRESH_SECS
    out = [c for c in critical if c["published"] >= cutoff]
    if config.NOTIFY_LEVEL == "high":
        seen = {c["id"] for c in out}
        out += [i for i in new_items if i["severity"] == "high" and i["id"] not in seen and i["published"] >= cutoff]
    if notify_enabled:
        notify(out)
    return critical
