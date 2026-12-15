"""Tamper-evident append-only SHA-256 hash-chained audit ledger backed by SQLite WAL."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from briefit.models import AuditEvent, AuditVerifyResult
from briefit.storage import connect, init_db

GENESIS_HASH = "0" * 64


def canonical_json(payload: dict[str, Any]) -> str:
    """Serialize payload deterministically so every byte is bound into the hash chain."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_entry_hash(
    *,
    seq: int,
    timestamp: str,
    event_type: str,
    actor: str,
    payload_json: str,
    prev_hash: str,
) -> str:
    """Compute SHA-256 digest binding all immutable fields of an audit entry."""
    preimage = f"{seq}|{timestamp}|{event_type}|{actor}|{payload_json}|{prev_hash}"
    return hashlib.sha256(preimage.encode("utf-8")).hexdigest()


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _next_sequence_and_prev_hash(conn: sqlite3.Connection) -> tuple[int, str]:
    row = conn.execute(
        "SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    if row is not None:
        last_seq = int(row["seq"])
        prev_hash = str(row["entry_hash"])
    else:
        last_seq = 0
        prev_hash = GENESIS_HASH

    seq_table_max = 0
    try:
        seq_row = conn.execute(
            "SELECT seq FROM sqlite_sequence WHERE name = 'audit_log'"
        ).fetchone()
        if seq_row is not None and seq_row["seq"] is not None:
            seq_table_max = int(seq_row["seq"])
    except sqlite3.OperationalError:
        seq_table_max = 0

    return max(last_seq, seq_table_max) + 1, prev_hash


def append_event(
    db_path: Path,
    event_type: str,
    actor: str,
    payload: dict[str, Any],
) -> AuditEvent:
    """Atomically append a hash-chained event using SQLite BEGIN IMMEDIATE serialization."""
    if not db_path.exists():
        init_db(db_path)

    payload_text = canonical_json(payload)
    timestamp = _utc_now_iso()

    for attempt in range(2):
        conn = connect(db_path)
        conn.isolation_level = None
        in_tx = False
        try:
            conn.execute("BEGIN IMMEDIATE")
            in_tx = True
            next_seq, prev_hash = _next_sequence_and_prev_hash(conn)
            entry_hash = compute_entry_hash(
                seq=next_seq,
                timestamp=timestamp,
                event_type=event_type,
                actor=actor,
                payload_json=payload_text,
                prev_hash=prev_hash,
            )
            conn.execute(
                """
                INSERT INTO audit_log (
                    seq, timestamp, event_type, actor, payload_json, prev_hash, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (next_seq, timestamp, event_type, actor, payload_text, prev_hash, entry_hash),
            )
            conn.execute("COMMIT")
            in_tx = False
            return AuditEvent(
                seq=next_seq,
                timestamp=timestamp,
                event_type=event_type,
                actor=actor,
                payload=json.loads(payload_text),
                prev_hash=prev_hash,
                entry_hash=entry_hash,
            )
        except sqlite3.OperationalError as exc:
            if in_tx:
                conn.execute("ROLLBACK")
            if attempt == 0 and "no such table" in str(exc).lower():
                conn.close()
                init_db(db_path)
                continue
            raise
        except Exception:
            if in_tx:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    raise RuntimeError("Failed to append audit event after initializing schema.")


def list_events(db_path: Path, limit: int = 100) -> list[AuditEvent]:
    """Return the most recent audit events ordered newest-first."""
    if not db_path.exists():
        return []
    safe_limit = max(1, min(int(limit), 1000))
    conn = connect(db_path)
    try:
        try:
            rows = conn.execute(
                """
                SELECT seq, timestamp, event_type, actor, payload_json, prev_hash, entry_hash
                FROM audit_log
                ORDER BY seq DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
        except sqlite3.OperationalError as exc:
            if "no such table" in str(exc).lower():
                return []
            raise

        events: list[AuditEvent] = []
        for row in rows:
            raw_payload = str(row["payload_json"])
            try:
                parsed = json.loads(raw_payload)
                if not isinstance(parsed, dict):
                    parsed = {"_value": parsed}
            except json.JSONDecodeError:
                parsed = {"_corrupted_raw": raw_payload}
            events.append(
                AuditEvent(
                    seq=int(row["seq"]),
                    timestamp=str(row["timestamp"]),
                    event_type=str(row["event_type"]),
                    actor=str(row["actor"]),
                    payload=parsed,
                    prev_hash=str(row["prev_hash"]),
                    entry_hash=str(row["entry_hash"]),
                )
            )
        return events
    finally:
        conn.close()


def verify_chain(db_path: Path) -> AuditVerifyResult:
    """Recompute every entry's SHA-256 hash and prev_hash linkage from genesis."""
    if not db_path.exists():
        return AuditVerifyResult(valid=True, checked_entries=0)

    conn = connect(db_path)
    try:
        try:
            rows = conn.execute(
                """
                SELECT seq, timestamp, event_type, actor, payload_json, prev_hash, entry_hash
                FROM audit_log
                ORDER BY seq ASC
                """
            ).fetchall()
        except sqlite3.OperationalError as exc:
            if "no such table" in str(exc).lower():
                return AuditVerifyResult(valid=True, checked_entries=0)
            raise

        expected_prev_hash = GENESIS_HASH
        expected_seq = 1
        last_seq = 0
        checked = 0

        for row in rows:
            seq = int(row["seq"])
            timestamp = str(row["timestamp"])
            event_type = str(row["event_type"])
            actor = str(row["actor"])
            payload_json = str(row["payload_json"])
            prev_hash = str(row["prev_hash"])
            stored_hash = str(row["entry_hash"])
            checked += 1

            if prev_hash != expected_prev_hash:
                return AuditVerifyResult(
                    valid=False,
                    checked_entries=checked,
                    first_corrupted_seq=seq,
                    error=(
                        f"Broken chain linkage at seq={seq}: "
                        f"expected prev_hash={expected_prev_hash[:16]}..., "
                        f"found prev_hash={prev_hash[:16]}..."
                    ),
                )

            if seq != expected_seq:
                return AuditVerifyResult(
                    valid=False,
                    checked_entries=checked,
                    first_corrupted_seq=seq,
                    error=(
                        f"Non-contiguous audit sequence: expected seq={expected_seq}, found {seq}"
                    ),
                )

            expected_hash = compute_entry_hash(
                seq=seq,
                timestamp=timestamp,
                event_type=event_type,
                actor=actor,
                payload_json=payload_json,
                prev_hash=prev_hash,
            )
            if stored_hash != expected_hash:
                return AuditVerifyResult(
                    valid=False,
                    checked_entries=checked,
                    first_corrupted_seq=seq,
                    error=(
                        f"Hash mismatch at seq={seq}: "
                        f"expected entry_hash={expected_hash[:16]}..., "
                        f"found entry_hash={stored_hash[:16]}..."
                    ),
                )

            try:
                parsed = json.loads(payload_json)
            except json.JSONDecodeError as exc:
                return AuditVerifyResult(
                    valid=False,
                    checked_entries=checked,
                    first_corrupted_seq=seq,
                    error=f"Invalid JSON payload at seq={seq}: {exc}",
                )
            if not isinstance(parsed, dict):
                return AuditVerifyResult(
                    valid=False,
                    checked_entries=checked,
                    first_corrupted_seq=seq,
                    error=f"Non-object JSON payload at seq={seq}",
                )

            expected_prev_hash = stored_hash
            last_seq = seq
            expected_seq = seq + 1

        # Detect trailing row deletion or full table truncation via SQLite's sequence watermark.
        seq_table_max = 0
        try:
            seq_row = conn.execute(
                "SELECT seq FROM sqlite_sequence WHERE name = 'audit_log'"
            ).fetchone()
            if seq_row is not None and seq_row["seq"] is not None:
                seq_table_max = int(seq_row["seq"])
        except sqlite3.OperationalError:
            seq_table_max = 0

        if seq_table_max > last_seq:
            missing_seq = last_seq + 1
            return AuditVerifyResult(
                valid=False,
                checked_entries=checked,
                first_corrupted_seq=missing_seq,
                error=(
                    f"Trailing audit deletion detected at seq={missing_seq}: "
                    f"sqlite_sequence={seq_table_max} exceeds last present seq={last_seq}."
                ),
            )

        return AuditVerifyResult(valid=True, checked_entries=checked)
    finally:
        conn.close()
