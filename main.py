import threading
import time
import webbrowser
from contextlib import asynccontextmanager
from pathlib import Path

import uvicorn
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from fastapi.staticfiles import StaticFiles

import ai
import alerts
import collector
import config
import db


def refresh_loop():
    while True:
        try:
            collector.refresh()
        except Exception as e:
            print("refresh error:", e)
        time.sleep(config.INTERVAL)


@asynccontextmanager
async def lifespan(_):
    db.init()
    threading.Thread(target=refresh_loop, daemon=True).start()
    if config.AI_ENABLED:
        threading.Thread(target=ai.worker_loop, daemon=True).start()
    yield


app = FastAPI(title="CyberPulse", lifespan=lifespan)


@app.get("/api/items")
def items(q: str = "", source: str = "", severity: str = "", unread: bool = False,
          saved: bool = False, limit: int = 40, offset: int = 0):
    sql, args = "SELECT * FROM items WHERE 1=1", []
    if q:
        sql += " AND (title LIKE ? OR summary LIKE ? OR ai_summary LIKE ? OR ai_tags LIKE ?)"
        args += [f"%{q}%"] * 4
    if source:
        sql += " AND source = ?"
        args.append(source)
    if severity:
        sql += " AND severity = ?"
        args.append(severity)
    if unread:
        sql += " AND is_read = 0"
    if saved:
        sql += " AND saved = 1"
    sql += " ORDER BY published DESC LIMIT ? OFFSET ?"
    args += [min(limit, 100), offset]
    with db.conn() as c:
        return [dict(r) for r in c.execute(sql, args)]


@app.get("/api/stats")
def stats():
    with db.conn() as c:
        total = c.execute("SELECT COUNT(*) FROM items").fetchone()[0]
        unread = c.execute("SELECT COUNT(*) FROM items WHERE is_read=0").fetchone()[0]
        high = c.execute("SELECT COUNT(*) FROM items WHERE is_read=0 AND severity IN ('high','critical')").fetchone()[0]
        sources = [r[0] for r in c.execute("SELECT DISTINCT source FROM items ORDER BY source")]
    return dict(total=total, unread=unread, high_unread=high, sources=sources,
                last_refresh=collector.last_refresh)


@app.post("/api/refresh")
def refresh():
    return collector.refresh()


@app.post("/api/items/{item_id}/read")
def set_read(item_id: str, value: bool = True):
    with db.conn() as c:
        c.execute("UPDATE items SET is_read=? WHERE id=?", (int(value), item_id))
        if value:
            c.execute("UPDATE items SET alert_ack=1 WHERE id=?", (item_id,))
    return {"ok": True}


@app.post("/api/items/{item_id}/save")
def set_saved(item_id: str, value: bool = True):
    with db.conn() as c:
        c.execute("UPDATE items SET saved=? WHERE id=?", (int(value), item_id))
    return {"ok": True}


@app.post("/api/read-all")
def read_all():
    with db.conn() as c:
        c.execute("UPDATE items SET is_read=1")
    return {"ok": True}


# ---------- alerts ----------

@app.get("/api/alerts")
def get_alerts():
    since = int(time.time()) - 7 * 86400
    with db.conn() as c:
        return [dict(r) for r in c.execute(
            "SELECT * FROM items WHERE severity='critical' AND alert_ack=0 AND published>? "
            "ORDER BY published DESC LIMIT 20", (since,))]


@app.post("/api/alerts/ack")
def ack_alerts(id: str = ""):
    with db.conn() as c:
        if id:
            c.execute("UPDATE items SET alert_ack=1 WHERE id=?", (id,))
        else:
            c.execute("UPDATE items SET alert_ack=1 WHERE severity='critical'")
    return {"ok": True}


@app.post("/api/alerts/test")
def test_alert():
    alerts.notify([dict(source="CyberPulse", title="Test alert: notifications are working", link="",
                        severity="critical", published=int(time.time()))])
    return {"ok": True}


# ---------- local AI ----------

class AskBody(BaseModel):
    question: str


@app.get("/api/ai/status")
def ai_status():
    return ai.status()


@app.post("/api/ask")
def ask(body: AskBody):
    q = body.question.strip()[:500]
    if not q:
        raise HTTPException(400, "Empty question")
    if not config.AI_ENABLED:
        raise HTTPException(503, "AI is disabled (CYBERPULSE_AI=0)")
    try:
        return ai.ask(q)
    except ai.AIUnavailable as e:
        raise HTTPException(503, str(e))


@app.post("/api/digest")
def digest():
    if not config.AI_ENABLED:
        raise HTTPException(503, "AI is disabled (CYBERPULSE_AI=0)")
    try:
        return ai.digest()
    except ai.AIUnavailable as e:
        raise HTTPException(503, str(e))


app.mount("/", StaticFiles(directory=Path(__file__).with_name("static"), html=True), name="static")

if __name__ == "__main__":
    threading.Timer(1.5, lambda: webbrowser.open(f"http://{config.HOST}:{config.PORT}")).start()
    uvicorn.run(app, host=config.HOST, port=config.PORT, log_level="warning")
