import calendar
import hashlib
import html
import re
import threading
import time

import feedparser
import requests

import alerts
import db

FEEDS = {
    "The Hacker News": "https://feeds.feedburner.com/TheHackersNews",
    "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
    "Krebs": "https://krebsonsecurity.com/feed/",
    "CISA": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
}
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

HIGH = ["zero-day", "0-day", "actively exploited", "ransomware", "critical", "rce",
        "remote code execution", "breach", "backdoor", "supply chain"]
MEDIUM = ["cve-", "vulnerability", "exploit", "malware", "phishing", "patch", "leak"]

last_refresh = 0
_lock = threading.Lock()


def severity(text):
    t = text.lower()
    if any(k in t for k in HIGH):
        return "high"
    if any(k in t for k in MEDIUM):
        return "medium"
    return "info"


def clean(raw):
    text = html.unescape(re.sub(r"<[^>]+>", " ", raw or ""))
    text = re.sub(r"\s+", " ", text).strip()
    return text[:400]


def entry_ts(e):
    for k in ("published_parsed", "updated_parsed"):
        if e.get(k):
            return calendar.timegm(e[k])
    return int(time.time())


def fetch_feeds():
    out = []
    for name, url in FEEDS.items():
        try:
            d = feedparser.parse(url, agent="CyberPulse/1.0")
            for e in d.entries[:50]:
                title = (e.get("title") or "").strip()
                if not title:
                    continue
                link = e.get("link", "")
                summary = clean(e.get("summary", ""))
                uid = hashlib.sha1((e.get("id") or link or title).encode()).hexdigest()
                out.append(dict(id=uid, source=name, title=title, link=link, summary=summary,
                                published=entry_ts(e), severity=severity(title + " " + summary)))
        except Exception as ex:
            print(f"[{name}] failed: {ex}")
    return out


def fetch_kev():
    out = []
    try:
        r = requests.get(KEV_URL, timeout=20)
        r.raise_for_status()
        vulns = sorted(r.json()["vulnerabilities"], key=lambda v: v["dateAdded"], reverse=True)[:30]
        for v in vulns:
            cve = v["cveID"]
            ransom = str(v.get("knownRansomwareCampaignUse", "")).lower() == "known"
            out.append(dict(
                id=hashlib.sha1(cve.encode()).hexdigest(),
                source="CISA KEV",
                title=f'{cve}: {v["vendorProject"]} {v["product"]} (actively exploited)',
                link=f"https://nvd.nist.gov/vuln/detail/{cve}",
                summary=clean(v.get("shortDescription", "")) + (" Known to be used in ransomware campaigns." if ransom else ""),
                published=calendar.timegm(time.strptime(v["dateAdded"], "%Y-%m-%d")),
                severity="critical" if ransom else "high",
            ))
    except Exception as ex:
        print(f"[CISA KEV] failed: {ex}")
    return out


def refresh(notify=True):
    """Fetch everything now. Safe to call anytime (scheduler or button)."""
    global last_refresh
    if not _lock.acquire(blocking=False):
        return {"new": 0, "busy": True}
    try:
        items = fetch_feeds() + fetch_kev()
        first_run = db.count() == 0
        now = int(time.time())
        new = []
        with db.conn() as c:
            for it in items:
                # backlog and stale items never raise the alert banner
                ack = 1 if first_run or it["published"] < now - alerts.FRESH_SECS else 0
                cur = c.execute(
                    "INSERT OR IGNORE INTO items(id,source,title,link,summary,published,fetched,severity,alert_ack)"
                    " VALUES(?,?,?,?,?,?,?,?,?)",
                    (it["id"], it["source"], it["title"], it["link"], it["summary"],
                     it["published"], now, it["severity"], ack))
                if cur.rowcount:
                    new.append(it)
        last_refresh = now
        critical = alerts.process(new, first_run=first_run, notify_enabled=notify)
        return {"new": len(new), "critical": len(critical), "busy": False}
    finally:
        _lock.release()
