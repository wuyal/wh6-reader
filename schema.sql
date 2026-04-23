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
