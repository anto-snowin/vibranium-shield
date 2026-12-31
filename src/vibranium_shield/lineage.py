"""Audit trail in SQLite. Each event stores the hash of the one before it.

Changing or removing an event breaks the chain from that point on, and verify() reports where.
Someone who can rewrite the whole database can rebuild the chain, so keep a copy of the latest
hash elsewhere (pull requests include it) if that matters to you.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import uuid
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .models import HealResult, ScanResult

GENESIS = "0" * 64


def default_path() -> Path:
    return Path(os.environ.get("VSHIELD_DB") or Path(".vibranium") / "lineage.db")


def _digest(prev: str, ts: str, run_id: str, kind: str, payload: str) -> str:
    return hashlib.sha256("\n".join([prev, ts, run_id, kind, payload]).encode()).hexdigest()


class Lineage:
    def __init__(self, path: Path | None = None) -> None:
        self.path = path or default_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, ts TEXT NOT NULL, run_id TEXT NOT NULL,"
                " kind TEXT NOT NULL, payload TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL)"
            )
            db.execute("CREATE INDEX IF NOT EXISTS events_run ON events (run_id)")

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        return db

    def append(self, run_id: str, events: list[tuple[str, dict[str, Any]]]) -> str:
        """Add events in one transaction and return the hash of the last one."""
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")  # take the write lock before reading the last hash
            row = db.execute("SELECT seq, hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
            seq, prev = (row["seq"], row["hash"]) if row else (0, GENESIS)
            for kind, payload in events:
                seq += 1
                ts = datetime.now(UTC).isoformat(timespec="milliseconds")
                body = json.dumps(payload, sort_keys=True)
                digest = _digest(prev, ts, run_id, kind, body)
                db.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?)", (seq, ts, run_id, kind, body, prev, digest))
                prev = digest
            db.execute("COMMIT")
            return prev

    def record_scan(self, target: str, result: ScanResult) -> str:
        run_id = uuid.uuid4().hex[:12]
        self.append(run_id, [("scan", {"target": target, **_summary(result),
                                       "findings": [f.model_dump(mode="json") for f in result.findings]})])
        return run_id

    def record_heal(self, target: str, result: HealResult) -> tuple[str, str]:
        run_id = uuid.uuid4().hex[:12]
        events = [("scan", {"target": target, **_summary(result.before),
                            "findings": [f.model_dump(mode="json") for f in result.before.findings]})]
        events += [("patch", p.model_dump(mode="json")) for p in result.patches]
        events.append(("result", {"target": target, **_summary(result.after)}))
        return run_id, self.append(run_id, events)

    def events(self, run_id: str) -> list[dict[str, Any]]:
        with closing(self._connect()) as db:
            rows = db.execute("SELECT * FROM events WHERE run_id = ? ORDER BY seq", (run_id,)).fetchall()
        return [{**dict(r), "payload": json.loads(r["payload"])} for r in rows]

    def runs(self, limit: int = 50) -> list[dict[str, Any]]:
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT run_id, MIN(ts) AS ts, SUM(kind = 'patch') AS patches,"
                " MAX(CASE WHEN kind = 'scan' THEN json_extract(payload, '$.target') END) AS target,"
                " MAX(CASE WHEN kind = 'scan' THEN json_extract(payload, '$.total') END) AS found,"
                " MAX(CASE WHEN kind = 'result' THEN json_extract(payload, '$.total') END) AS remaining"
                " FROM events GROUP BY run_id ORDER BY MIN(seq) DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def verify(self) -> dict[str, Any]:
        with closing(self._connect()) as db:
            prev, expected = GENESIS, 1
            for r in db.execute("SELECT * FROM events ORDER BY seq"):
                digest = _digest(prev, r["ts"], r["run_id"], r["kind"], r["payload"])
                if r["seq"] != expected or r["prev_hash"] != prev or r["hash"] != digest:
                    return {"valid": False, "events": expected - 1, "broken_at": r["seq"], "head": prev}
                prev, expected = r["hash"], expected + 1
        return {"valid": True, "events": expected - 1, "broken_at": None, "head": prev}


def _summary(result: ScanResult) -> dict[str, Any]:
    return {
        "files": result.files_scanned, "total": len(result.findings), "counts": result.counts(),
        "duration_ms": result.duration_ms, "errors": [e.model_dump() for e in result.errors],
    }
