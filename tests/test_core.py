import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

import ai
import collector
import db


@pytest.fixture()
def tmpdb(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    db.init()
    return db


def add(c, id, title, summary="", sev="info", published=None):
    c.execute("INSERT INTO items(id,source,title,link,summary,published,fetched,severity) VALUES(?,?,?,?,?,?,?,?)",
              (id, "Test", title, "https://example.com", summary, published or int(time.time()), 0, sev))


def test_severity():
    assert collector.severity("New zero-day exploited in the wild") == "high"
    assert collector.severity("CVE-2026-1234 patched") == "medium"
    assert collector.severity("Company announces new office") == "info"


def test_clean_strips_html():
    assert collector.clean("<p>Hello &amp; <b>bye</b></p>") == "Hello & bye"


def test_parse_json_variants():
    assert ai.parse_json('{"a": 1}') == {"a": 1}
    assert ai.parse_json('Sure! {"a": 1} hope that helps') == {"a": 1}
    assert ai.parse_json("no json here") is None
    assert ai.parse_json("[1,2]") is None


def test_process_pending_and_failure(tmpdb, monkeypatch):
    with db.conn() as c:
        add(c, "1", "Ransomware hits hospital")
        add(c, "2", "Broken one")

    def fake_chat(messages, json_mode=False, ctx=4096):
        if "Broken" in messages[-1]["content"]:
            return "not json"
        return '{"summary":"A hospital was hit.","why_it_matters":"Patch now.","tags":["Ransomware!","healthcare"]}'

    monkeypatch.setattr(ai, "_chat", fake_chat)
    assert ai.process_pending() == 2
    with db.conn() as c:
        done = c.execute("SELECT ai_summary, ai_tags FROM items WHERE id='1'").fetchone()
        failed = c.execute("SELECT ai_status FROM items WHERE id='2'").fetchone()
    assert done["ai_summary"] == "A hospital was hit."
    assert '"ransomware"' in done["ai_tags"]
    assert failed["ai_status"] == "failed"
    db.init()  # failed items get retried after restart
    with db.conn() as c:
        assert c.execute("SELECT ai_status FROM items WHERE id='2'").fetchone()[0] is None


def test_ask_ranks_relevant_items(tmpdb, monkeypatch):
    with db.conn() as c:
        add(c, "1", "Linux kernel flaw lets attackers escalate privileges")
        add(c, "2", "Phishing wave targets banks")
        add(c, "3", "Another Linux botnet appears")
    seen = {}

    def fake_chat(messages, json_mode=False, ctx=4096):
        seen["prompt"] = messages[-1]["content"]
        return "Two Linux items [1][2]."

    monkeypatch.setattr(ai, "_chat", fake_chat)
    out = ai.ask("anything new about linux?")
    assert out["answer"].startswith("Two Linux")
    assert len(out["sources"]) == 2
    assert "Phishing" not in seen["prompt"]


def test_ask_with_empty_db(tmpdb):
    assert ai.ask("hello")["sources"] == []


# ---------------- alerts ----------------
import alerts
import config


def item(id, source, title, sev="high", summary="", published=None):
    return dict(id=id, source=source, title=title, link="https://x.com", summary=summary,
                severity=sev, published=published or int(time.time()))


def put(items):
    with db.conn() as c:
        for i in items:
            c.execute("INSERT INTO items(id,source,title,link,summary,published,fetched,severity) VALUES(?,?,?,?,?,?,0,?)",
                      (i["id"], i["source"], i["title"], i["link"], i["summary"], i["published"], i["severity"]))


def test_strong_phrase_is_critical():
    it = item("1", "A", "Chrome zero-day exploited in attacks")
    assert alerts.classify(it, [it]) == {"1"}
    assert alerts.classify(item("2", "A", "10-day sale on laptops", "info"), []) == set()


def test_plain_high_is_not_critical():
    it = item("1", "A", "Ransomware gang hits small company")
    assert alerts.classify(it, [it]) == set()


def test_watchlist_escalates_only_high(monkeypatch):
    monkeypatch.setattr(config, "WATCHLIST", "wazuh, linux")
    assert alerts.classify(item("1", "A", "Wazuh remote code execution flaw"), []) == {"1"}
    assert alerts.classify(item("2", "A", "Wazuh adds new dashboard", "info"), []) == set()


def test_corroboration_by_cve_and_headline():
    a = item("1", "A", "Attackers abuse CVE-2026-1111 in VPN appliances")
    b = item("2", "B", "VPN appliances targeted via CVE-2026-1111")
    assert alerts.classify(b, [a, b]) == {"1", "2"}
    c = item("3", "A", "Massive botnet takes down popular streaming platform")
    d = item("4", "B", "Streaming platform taken down by massive botnet")
    assert alerts.classify(d, [c, d]) == {"3", "4"}
    same_source = item("5", "A", "Streaming platform taken down by massive botnet")
    assert alerts.classify(same_source, [c, same_source]) == set()


def test_escalate_updates_db_and_does_not_realert(tmpdb):
    old = item("1", "A", "Attackers abuse CVE-2026-1111 in VPN appliances")
    put([old])
    new = item("2", "B", "VPN appliances targeted via CVE-2026-1111")
    put([new])
    out = alerts.escalate([new])
    assert {o["id"] for o in out} == {"1", "2"}
    with db.conn() as c:
        assert {r[0] for r in c.execute("SELECT id FROM items WHERE severity='critical'")} == {"1", "2"}
    new2 = item("3", "C", "CVE-2026-1111 exploited against VPN gear")
    put([new2])
    assert {o["id"] for o in alerts.escalate([new2])} == {"3"}  # 1 and 2 were already critical


def test_notify_caps_and_levels(monkeypatch):
    sent = []
    monkeypatch.setattr(alerts, "_send", lambda t, b, l="", urgent=True: sent.append(t))
    monkeypatch.setattr(config, "NOTIFY_LEVEL", "critical")
    alerts.notify([item(str(n), "S", f"t{n}", "critical") for n in range(5)])
    assert len(sent) == 4 and "+2 more" in sent[-1]
    sent.clear(); monkeypatch.setattr(config, "NOTIFY_LEVEL", "off")
    alerts.notify([item("1", "S", "t", "critical")])
    assert sent == []


def test_process_first_run_is_silent(tmpdb, monkeypatch):
    sent = []
    monkeypatch.setattr(alerts, "_send", lambda *a, **k: sent.append(a))
    monkeypatch.setattr(config, "NOTIFY_LEVEL", "critical")
    it = item("1", "A", "Browser zero-day actively exploited")
    put([it])
    assert len(alerts.process([it], first_run=True)) == 1 and sent == []
    it2 = item("2", "A", "Another zero-day exploited in the wild")
    put([it2])
    alerts.process([it2], first_run=False)
    assert len(sent) == 1


def test_old_items_never_alert(tmpdb, monkeypatch):
    sent = []
    monkeypatch.setattr(alerts, "_send", lambda *a, **k: sent.append(a))
    it = item("1", "A", "Old zero-day story", published=int(time.time()) - 5 * 86400)
    put([it])
    alerts.process([it], first_run=False)
    assert sent == []
