"""SQLite database writer."""
import sqlite3
import os
from datetime import datetime
from typing import Optional

from .models import WHScanResult, AccountSnapshot, Position, TradeRecord, OrderRecord


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS account_snapshot (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    account_id TEXT NOT NULL,
    account_type TEXT,
    equity REAL,
    available_fund REAL,
    frozen_fund REAL,
    commission REAL,
    margin REAL,
    close_pnl REAL,
    float_pnl REAL,
    risk_ratio REAL
);

CREATE TABLE IF NOT EXISTS position (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    account_id TEXT NOT NULL,
    contract_code TEXT NOT NULL,
    contract_name TEXT,
    direction TEXT NOT NULL,
    volume INTEGER NOT NULL,
    open_price REAL,
    avg_price REAL,
    last_price REAL,
    float_pnl REAL,
    margin REAL,
    commission REAL,
    attribute TEXT
);

CREATE TABLE IF NOT EXISTS trade_record (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    account_id TEXT NOT NULL,
    order_no TEXT NOT NULL,
    contract_code TEXT NOT NULL,
    trade_price REAL NOT NULL,
    trade_volume INTEGER NOT NULL,
    direction TEXT NOT NULL,
    offset_flag TEXT NOT NULL,
    commission REAL,
    order_time TEXT,
    trade_time TEXT
);

CREATE TABLE IF NOT EXISTS order_record (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    account_id TEXT NOT NULL,
    order_no TEXT NOT NULL,
    contract_code TEXT NOT NULL,
    order_price REAL,
    order_volume INTEGER,
    filled_volume INTEGER,
    direction TEXT,
    offset_flag TEXT,
    order_status TEXT,
    fail_reason TEXT,
    order_time TEXT,
    update_time TEXT
);

CREATE INDEX IF NOT EXISTS idx_position_ts ON position(timestamp);
CREATE INDEX IF NOT EXISTS idx_position_account ON position(account_id);
CREATE INDEX IF NOT EXISTS idx_trade_ts ON trade_record(timestamp);
CREATE INDEX IF NOT EXISTS idx_trade_account ON trade_record(account_id);
CREATE INDEX IF NOT EXISTS idx_order_ts ON order_record(timestamp);
CREATE INDEX IF NOT EXISTS idx_order_account ON order_record(account_id);
"""


class Database:
    """SQLite writer for WH6 trading data."""

    def __init__(self, db_path: str = "wh6_data.db"):
        self.db_path = db_path
        self._conn: Optional[sqlite3.Connection] = None

    def connect(self):
        """Connect and initialize schema."""
        self._conn = sqlite3.connect(self.db_path)
        self._conn.executescript(SCHEMA_SQL)
        self._conn.commit()

    def close(self):
        """Close connection."""
        if self._conn:
            self._conn.close()
            self._conn = None

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *args):
        self.close()

    def write_snapshot(self, result: WHScanResult) -> int:
        """Write a complete scan result to the database. Returns row count."""
        if not self._conn:
            raise RuntimeError("Not connected. Use 'with Database()' or call connect().")

        cur = self._conn.cursor()
        rows = 0

        # Account snapshot
        acc = result.account
        cur.execute("""
            INSERT INTO account_snapshot (
                timestamp, account_id, account_type, equity,
                available_fund, commission, risk_ratio
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            result.timestamp,
            acc.account_id or "UNKNOWN",
            acc.account_type,
            acc.equity,
            acc.available_fund,
            acc.commission,
            acc.risk_ratio,
        ))
        rows += 1

        # Positions (upsert by timestamp + account + contract + direction)
        for pos in result.positions:
            cur.execute("""
                INSERT OR REPLACE INTO position (
                    timestamp, account_id, contract_code, contract_name,
                    direction, volume, avg_price, float_pnl, margin,
                    commission, attribute
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                result.timestamp,
                pos.account_id or acc.account_id or "UNKNOWN",
                pos.contract_code,
                pos.contract_name,
                pos.direction,
                pos.volume,
                pos.avg_price,
                pos.float_pnl,
                pos.margin,
                pos.commission,
                pos.attribute,
            ))
            rows += 1

        # Trades
        for tr in result.trades:
            cur.execute("""
                INSERT INTO trade_record (
                    timestamp, account_id, order_no, contract_code,
                    trade_price, trade_volume, direction, offset_flag,
                    commission, order_time, trade_time
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                result.timestamp,
                tr.account_id or acc.account_id or "UNKNOWN",
                tr.order_no,
                tr.contract_code,
                tr.trade_price,
                tr.trade_volume,
                tr.direction,
                tr.offset_flag,
                tr.commission,
                tr.order_time,
                tr.trade_time,
            ))
            rows += 1

        # Orders
        for ord_ in result.orders:
            cur.execute("""
                INSERT INTO order_record (
                    timestamp, account_id, order_no, contract_code,
                    order_price, order_volume, filled_volume,
                    direction, offset_flag, order_status, fail_reason,
                    order_time, update_time
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                result.timestamp,
                ord_.account_id or acc.account_id or "UNKNOWN",
                ord_.order_no,
                ord_.contract_code,
                ord_.order_price,
                ord_.order_volume,
                ord_.filled_volume,
                ord_.direction,
                ord_.offset_flag,
                ord_.order_status,
                ord_.fail_reason,
                ord_.order_time,
                ord_.update_time,
            ))
            rows += 1

        self._conn.commit()
        return rows

    def get_latest_positions(self, account_id: str = "", limit: int = 10) -> list[dict]:
        """Get latest positions."""
        if not self._conn:
            raise RuntimeError("Not connected.")
        cur = self._conn.cursor()
        if account_id:
            cur.execute("""
                SELECT p.* FROM position p
                INNER JOIN (
                    SELECT contract_code, direction,
                           MAX(timestamp) as max_ts
                    FROM position
                    WHERE account_id = ?
                    GROUP BY contract_code, direction
                ) lp ON p.contract_code = lp.contract_code
                    AND p.direction = lp.direction
                    AND p.timestamp = lp.max_ts
                ORDER BY p.timestamp DESC
                LIMIT ?
            """, (account_id, limit))
        else:
            cur.execute("""
                SELECT p.* FROM position p
                INNER JOIN (
                    SELECT contract_code, direction,
                           MAX(timestamp) as max_ts
                    FROM position
                    GROUP BY contract_code, direction
                ) lp ON p.contract_code = lp.contract_code
                    AND p.direction = lp.direction
                    AND p.timestamp = lp.max_ts
                ORDER BY p.timestamp DESC
                LIMIT ?
            """, (limit,))
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]

    def get_trade_history(self, account_id: str = "", limit: int = 100) -> list[dict]:
        """Get trade history."""
        if not self._conn:
            raise RuntimeError("Not connected.")
        cur = self._conn.cursor()
        if account_id:
            cur.execute("""
                SELECT * FROM trade_record
                WHERE account_id = ?
                ORDER BY timestamp DESC LIMIT ?
            """, (account_id, limit))
        else:
            cur.execute("""
                SELECT * FROM trade_record
                ORDER BY timestamp DESC LIMIT ?
            """, (limit,))
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]

    def get_account_snapshots(self, limit: int = 10) -> list[dict]:
        """Get recent account snapshots."""
        if not self._conn:
            raise RuntimeError("Not connected.")
        cur = self._conn.cursor()
        cur.execute("""
            SELECT * FROM account_snapshot
            ORDER BY timestamp DESC LIMIT ?
        """, (limit,))
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]
