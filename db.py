"""
SQLite persistence for the War Crimes OSINT Dashboard.

Schema follows the Berkeley Protocol needs:
- cases: one row per investigation
- evidence_items: content-addressed, hash-locked
- chain_of_custody: append-only, hash-chained (prev_hash -> entry_hash)
- persons: subjects of investigation, scoped to a case
- signals: analyst findings that link a person to an evidence_item
"""

import hashlib
import json
import os
import sqlite3
import threading
import time
import uuid

_DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "warcrimes.db")
_local = threading.local()


def _conn() -> sqlite3.Connection:
    if not hasattr(_local, "conn") or _local.conn is None:
        _local.conn = sqlite3.connect(_DB_PATH)
        _local.conn.row_factory = sqlite3.Row
        _local.conn.execute("PRAGMA journal_mode=WAL")
        _local.conn.execute("PRAGMA foreign_keys=ON")
    return _local.conn


def init():
    conn = _conn()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS cases (
            id TEXT PRIMARY KEY,
            case_ref TEXT NOT NULL,
            title TEXT NOT NULL,
            created_by TEXT NOT NULL,
            created_at REAL NOT NULL,
            status TEXT DEFAULT 'open'
        );

        CREATE TABLE IF NOT EXISTS evidence_items (
            id TEXT PRIMARY KEY,
            case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
            kind TEXT NOT NULL,
            original_source TEXT NOT NULL,
            ingested_at REAL NOT NULL,
            sha256 TEXT NOT NULL,
            sha512 TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            mime TEXT DEFAULT '',
            stored_path TEXT NOT NULL,
            wacz_path TEXT,
            c2pa_sig TEXT,
            parent_id TEXT REFERENCES evidence_items(id),
            meta TEXT DEFAULT '{}'
        );
        CREATE INDEX IF NOT EXISTS idx_evidence_case ON evidence_items(case_id);
        CREATE INDEX IF NOT EXISTS idx_evidence_sha256 ON evidence_items(sha256);

        CREATE TABLE IF NOT EXISTS chain_of_custody (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id TEXT NOT NULL REFERENCES cases(id),
            evidence_id TEXT REFERENCES evidence_items(id),
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            timestamp REAL NOT NULL,
            note TEXT DEFAULT '',
            payload TEXT DEFAULT '{}',
            prev_hash TEXT NOT NULL,
            entry_hash TEXT NOT NULL UNIQUE
        );
        CREATE INDEX IF NOT EXISTS idx_custody_case ON chain_of_custody(case_id);
        CREATE INDEX IF NOT EXISTS idx_custody_evidence ON chain_of_custody(evidence_id);

        CREATE TABLE IF NOT EXISTS persons (
            id TEXT PRIMARY KEY,
            case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
            display_name TEXT NOT NULL,
            aliases TEXT DEFAULT '[]',
            notes TEXT DEFAULT '',
            created_at REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_persons_case ON persons(case_id);

        CREATE TABLE IF NOT EXISTS signals (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            person_id TEXT NOT NULL REFERENCES persons(id) ON DELETE CASCADE,
            evidence_id TEXT NOT NULL REFERENCES evidence_items(id),
            signal_type TEXT NOT NULL,
            confidence REAL DEFAULT 0,
            payload TEXT DEFAULT '{}',
            created_at REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_signals_person ON signals(person_id);
        CREATE INDEX IF NOT EXISTS idx_signals_evidence ON signals(evidence_id);
    """)
    conn.commit()


# ─────────────────────────────────────────────────────── cases
def create_case(case_ref: str, title: str, created_by: str) -> str:
    cid = str(uuid.uuid4())
    _conn().execute(
        "INSERT INTO cases (id, case_ref, title, created_by, created_at) VALUES (?, ?, ?, ?, ?)",
        (cid, case_ref, title, created_by, time.time()),
    )
    _conn().commit()
    append_custody(cid, None, created_by, "case_created",
                   note=f"{case_ref}: {title}")
    return cid


def get_case(case_id: str) -> dict | None:
    row = _conn().execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    return dict(row) if row else None


def list_cases() -> list:
    rows = _conn().execute("SELECT * FROM cases ORDER BY created_at DESC").fetchall()
    return [dict(r) for r in rows]


# ─────────────────────────────────────────────────────── evidence
def save_evidence(item: dict) -> str:
    _conn().execute(
        """INSERT INTO evidence_items
           (id, case_id, kind, original_source, ingested_at, sha256, sha512,
            size_bytes, mime, stored_path, wacz_path, c2pa_sig, parent_id, meta)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            item["id"], item["case_id"], item["kind"], item["original_source"],
            item["ingested_at"], item["sha256"], item["sha512"],
            item["size_bytes"], item.get("mime", ""), item["stored_path"],
            item.get("wacz_path"), item.get("c2pa_sig"), item.get("parent_id"),
            json.dumps(item.get("meta", {})),
        ),
    )
    _conn().commit()
    return item["id"]


def get_evidence(evidence_id: str) -> dict | None:
    row = _conn().execute("SELECT * FROM evidence_items WHERE id = ?", (evidence_id,)).fetchone()
    if not row:
        return None
    d = dict(row)
    d["meta"] = json.loads(d.get("meta") or "{}")
    return d


def list_evidence(case_id: str) -> list:
    rows = _conn().execute(
        "SELECT * FROM evidence_items WHERE case_id = ? ORDER BY ingested_at DESC",
        (case_id,),
    ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["meta"] = json.loads(d.get("meta") or "{}")
        out.append(d)
    return out


# ─────────────────────────────────────────────── chain of custody
def _last_entry_hash(case_id: str) -> str:
    row = _conn().execute(
        "SELECT entry_hash FROM chain_of_custody WHERE case_id = ? ORDER BY id DESC LIMIT 1",
        (case_id,),
    ).fetchone()
    return row["entry_hash"] if row else "GENESIS"


def append_custody(case_id: str, evidence_id: str | None, actor: str,
                   action: str, note: str = "", payload: dict | None = None) -> str:
    prev = _last_entry_hash(case_id)
    ts = time.time()
    payload_json = json.dumps(payload or {}, sort_keys=True)
    entry_material = f"{prev}|{case_id}|{evidence_id or ''}|{actor}|{action}|{ts}|{note}|{payload_json}"
    entry_hash = hashlib.sha256(entry_material.encode()).hexdigest()
    _conn().execute(
        """INSERT INTO chain_of_custody
           (case_id, evidence_id, actor, action, timestamp, note, payload, prev_hash, entry_hash)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (case_id, evidence_id, actor, action, ts, note, payload_json, prev, entry_hash),
    )
    _conn().commit()
    return entry_hash


def list_custody(case_id: str) -> list:
    rows = _conn().execute(
        "SELECT * FROM chain_of_custody WHERE case_id = ? ORDER BY id ASC",
        (case_id,),
    ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["payload"] = json.loads(d.get("payload") or "{}")
        out.append(d)
    return out


def verify_custody(case_id: str) -> dict:
    """Walk the hash chain; return {ok, broken_at, total}."""
    entries = list_custody(case_id)
    prev = "GENESIS"
    for e in entries:
        if e["prev_hash"] != prev:
            return {"ok": False, "broken_at": e["id"], "reason": "prev_hash mismatch",
                    "total": len(entries)}
        material = (f"{e['prev_hash']}|{e['case_id']}|{e['evidence_id'] or ''}|"
                    f"{e['actor']}|{e['action']}|{e['timestamp']}|{e['note']}|"
                    f"{json.dumps(e['payload'], sort_keys=True)}")
        recomputed = hashlib.sha256(material.encode()).hexdigest()
        if recomputed != e["entry_hash"]:
            return {"ok": False, "broken_at": e["id"], "reason": "entry_hash mismatch",
                    "total": len(entries)}
        prev = e["entry_hash"]
    return {"ok": True, "total": len(entries)}


# ─────────────────────────────────────────────────────── persons
def create_person(case_id: str, display_name: str, aliases: list | None = None,
                  notes: str = "") -> str:
    pid = str(uuid.uuid4())
    _conn().execute(
        "INSERT INTO persons (id, case_id, display_name, aliases, notes, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (pid, case_id, display_name, json.dumps(aliases or []), notes, time.time()),
    )
    _conn().commit()
    return pid


def list_persons(case_id: str) -> list:
    rows = _conn().execute(
        "SELECT * FROM persons WHERE case_id = ? ORDER BY created_at ASC", (case_id,),
    ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["aliases"] = json.loads(d.get("aliases") or "[]")
        out.append(d)
    return out


# ─────────────────────────────────────────────────────── signals
def add_signal(person_id: str, evidence_id: str, signal_type: str,
               confidence: float = 0.0, payload: dict | None = None) -> int:
    cur = _conn().execute(
        """INSERT INTO signals (person_id, evidence_id, signal_type, confidence, payload, created_at)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (person_id, evidence_id, signal_type, confidence,
         json.dumps(payload or {}), time.time()),
    )
    _conn().commit()
    return cur.lastrowid


def list_signals_for_person(person_id: str) -> list:
    rows = _conn().execute(
        "SELECT * FROM signals WHERE person_id = ? ORDER BY created_at ASC", (person_id,),
    ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["payload"] = json.loads(d.get("payload") or "{}")
        out.append(d)
    return out
