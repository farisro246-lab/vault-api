"""
Vault License API Server
FastAPI + SQLite — runs on your VPS
"""

from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from datetime import datetime, timedelta
import sqlite3, hashlib, secrets, string, random, os, uvicorn

app = FastAPI(title="Vault License API", docs_url=None, redoc_url=None)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

DB_PATH = "vault.db"
ADMIN_SECRET = os.environ.get("ADMIN_SECRET", "CHANGE_THIS_IN_PRODUCTION")

# ─── DB Init ─────────────────────────────────────────────────────────────────

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    db = get_db()
    db.execute("""
        CREATE TABLE IF NOT EXISTS keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key TEXT UNIQUE NOT NULL,
            hwid TEXT,
            duration_days INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            activated_at TEXT,
            is_active INTEGER DEFAULT 1,
            note TEXT
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key TEXT NOT NULL,
            hwid TEXT NOT NULL,
            ip TEXT,
            last_seen TEXT NOT NULL
        )
    """)
    db.commit()
    db.close()

init_db()

# ─── Helpers ─────────────────────────────────────────────────────────────────

def gen_key(prefix="VAULT") -> str:
    chars = string.ascii_uppercase + string.digits
    segments = [prefix] + [''.join(random.choices(chars, k=5)) for _ in range(4)]
    return '-'.join(segments)

def hash_hwid(hwid: str) -> str:
    return hashlib.sha256(hwid.encode()).hexdigest()

def admin_only(x_admin_key: str = Header(...)):
    if x_admin_key != ADMIN_SECRET:
        raise HTTPException(status_code=403, detail="Unauthorized")
    return True

# ─── Models ──────────────────────────────────────────────────────────────────

class VerifyRequest(BaseModel):
    key: str
    hwid: str
    ip: str = ""

class CreateKeyRequest(BaseModel):
    duration_days: int
    count: int = 1
    note: str = ""

class RevokeRequest(BaseModel):
    key: str

# ─── Public Endpoints (Loader uses these) ────────────────────────────────────

@app.post("/verify")
def verify_key(req: VerifyRequest):
    db = get_db()
    row = db.execute("SELECT * FROM keys WHERE key = ?", (req.key,)).fetchone()

    if not row:
        db.close()
        raise HTTPException(status_code=404, detail="INVALID_KEY")

    if not row["is_active"]:
        db.close()
        raise HTTPException(status_code=403, detail="KEY_REVOKED")

    now = datetime.utcnow()
    expires = datetime.fromisoformat(row["expires_at"])

    if now > expires:
        db.close()
        raise HTTPException(status_code=403, detail="KEY_EXPIRED")

    hwid_hash = hash_hwid(req.hwid)

    # First activation — bind HWID
    if not row["hwid"]:
        db.execute(
            "UPDATE keys SET hwid = ?, activated_at = ? WHERE key = ?",
            (hwid_hash, now.isoformat(), req.key)
        )
        db.commit()
    else:
        # Already bound — check HWID matches
        if row["hwid"] != hwid_hash:
            db.close()
            raise HTTPException(status_code=403, detail="HWID_MISMATCH")

    # Update session heartbeat
    existing = db.execute(
        "SELECT id FROM sessions WHERE key = ? AND hwid = ?",
        (req.key, hwid_hash)
    ).fetchone()

    if existing:
        db.execute(
            "UPDATE sessions SET last_seen = ?, ip = ? WHERE id = ?",
            (now.isoformat(), req.ip, existing["id"])
        )
    else:
        db.execute(
            "INSERT INTO sessions (key, hwid, ip, last_seen) VALUES (?, ?, ?, ?)",
            (req.key, hwid_hash, req.ip, now.isoformat())
        )

    db.commit()
    db.close()

    return {
        "status": "OK",
        "expires_at": row["expires_at"],
        "days_left": max(0, (expires - now).days),
    }

@app.get("/ping")
def ping():
    return {"status": "alive"}

# ─── Admin Endpoints (Dashboard uses these) ───────────────────────────────────

@app.post("/admin/keys/create", dependencies=[Depends(admin_only)])
def create_keys(req: CreateKeyRequest):
    db = get_db()
    now = datetime.utcnow()
    expires = now + timedelta(days=req.duration_days)
    created = []

    for _ in range(req.count):
        key = gen_key()
        db.execute(
            "INSERT INTO keys (key, duration_days, created_at, expires_at, note) VALUES (?, ?, ?, ?, ?)",
            (key, req.duration_days, now.isoformat(), expires.isoformat(), req.note)
        )
        created.append(key)

    db.commit()
    db.close()
    return {"created": created, "count": len(created), "expires_at": expires.isoformat()}

@app.get("/admin/keys", dependencies=[Depends(admin_only)])
def list_keys(limit: int = 100, offset: int = 0):
    db = get_db()
    rows = db.execute(
        "SELECT * FROM keys ORDER BY id DESC LIMIT ? OFFSET ?", (limit, offset)
    ).fetchall()
    db.close()
    return {"keys": [dict(r) for r in rows]}

@app.post("/admin/keys/revoke", dependencies=[Depends(admin_only)])
def revoke_key(req: RevokeRequest):
    db = get_db()
    db.execute("UPDATE keys SET is_active = 0 WHERE key = ?", (req.key,))
    db.commit()
    db.close()
    return {"status": "revoked"}

@app.post("/admin/keys/reset-hwid", dependencies=[Depends(admin_only)])
def reset_hwid(req: RevokeRequest):
    db = get_db()
    db.execute("UPDATE keys SET hwid = NULL, activated_at = NULL WHERE key = ?", (req.key,))
    db.execute("DELETE FROM sessions WHERE key = ?", (req.key,))
    db.commit()
    db.close()
    return {"status": "hwid_reset"}

@app.get("/admin/sessions", dependencies=[Depends(admin_only)])
def list_sessions():
    db = get_db()
    rows = db.execute(
        "SELECT * FROM sessions ORDER BY last_seen DESC LIMIT 200"
    ).fetchall()
    db.close()
    return {"sessions": [dict(r) for r in rows]}

@app.get("/admin/stats", dependencies=[Depends(admin_only)])
def stats():
    db = get_db()
    total = db.execute("SELECT COUNT(*) as c FROM keys").fetchone()["c"]
    active = db.execute("SELECT COUNT(*) as c FROM keys WHERE is_active = 1").fetchone()["c"]
    activated = db.execute("SELECT COUNT(*) as c FROM keys WHERE hwid IS NOT NULL").fetchone()["c"]
    online = db.execute(
        "SELECT COUNT(*) as c FROM sessions WHERE last_seen > ?",
        ((datetime.utcnow() - timedelta(minutes=5)).isoformat(),)
    ).fetchone()["c"]
    db.close()
    return {
        "total_keys": total,
        "active_keys": active,
        "activated_keys": activated,
        "online_now": online,
    }

if __name__ == "__main__":
    uvicorn.run("app:app", host="0.0.0.0", port=8000, reload=False)
