"""Parse raw memory data into structured trading records."""
import re
from datetime import datetime
from typing import Optional

from .models import (
    AccountSnapshot, Position, TradeRecord, OrderRecord, WHScanResult
)


# ---- String extraction helpers ----

def extract_gbk_strings(data: bytes) -> list[str]:
    """Extract null-terminated GBK strings from binary data."""
    strings = []
    current = bytearray()
    i = 0
    while i < len(data):
        b = data[i]
        if b == 0:
            if len(current) >= 4:
                try:
                    s = bytes(current).decode("gbk", errors="replace")
                    strings.append(s)
                except Exception:
                    pass
            current = bytearray()
        else:
            current.append(b)
        i += 1
    if len(current) >= 4:
        try:
            s = bytes(current).decode("gbk", errors="replace")
            strings.append(s)
        except Exception:
            pass
    return strings


# ---- Direction / offset normalization ----

_DIR_MAP = {
    "多": "long", "买": "buy",
    "空": "short", "卖": "sell",
}
_OFFSET_MAP = {
    "开": "open",
    "平": "close",
    "平今": "close_today",
    "平昨": "close_yesterday",
}


def norm_direction(raw: str) -> str:
    """Normalize direction: 多/买 -> long/buy, 空/卖 -> short/sell."""
    for k, v in _DIR_MAP.items():
        if k in raw:
            return v
    return raw


def norm_offset(raw: str) -> str:
    """Normalize offset: 开 -> open, 平 -> close."""
    for k, v in _OFFSET_MAP.items():
        if k in raw:
            return v
    return raw


# ---- Parsing regex patterns ----

# Equity string: "文华模拟 - 134*****031  权益：998,610，可用资金：923,070，资金使用率：7.56%"
EQUITY_RE = re.compile(
    r"文华模拟\s*-\s*([0-9*]+)\s*权益[：:]\s*([0-9,.]+)"
    r"(?:可用资金[：:]\s*([0-9,.]+))?"
    r"(?:资金使用率[：:]\s*([0-9,.]+)%)?"
)

# Trade: "部分成交(al2606,25180,买,开,1,委托号:2LS2228)"
# or "成交(al2606,25180,买,开,1,委托号:2LS2228)"
TRADE_RE = re.compile(
    r"(?:部分成交|成交)\(([^,]+),([0-9.]+),([^,]+),([^,]+),([0-9]+)"
    r"(?:,委托号:([^)]+))?\)"
)

# Order: "委托发出(al2606,25180,5,买,开)"
ORDER_SUBMIT_RE = re.compile(
    r"委托发出\(([^,]+),([0-9.]+),([0-9]+),([^,]+),([^)]+)\)"
)

# Order fail: "委托失败(al2606,原因:可用资金不足...)"
ORDER_FAIL_RE = re.compile(
    r"委托失败\(([^,]+),原因:([^)]+)\)"
)

# Order success: "委托成功(al2606,委托号:2LS2228)"
ORDER_SUCCESS_RE = re.compile(
    r"委托成功\(([^,]+),委托号:([^)]+)\)"
)

# Position: "持仓:al2606,多  ,5,投机"
POSITION_RE = re.compile(
    r"持仓:([a-zA-Z0-9]+),([^\s,]+)\s*,([0-9]+),([^)]+)"
)

# Order confirm: "操作确认:确定要发出委托？... al2606, 25175, 卖, 开, 5手 [确定]"
ORDER_CONFIRM_RE = re.compile(
    r"操作确认[^\n]*\n[^\n]*\n([A-Za-z0-9]+)\s*,\s*([0-9.]+)\s*,\s*([^\s,]+)\s*,\s*([^\s,]+)\s*,\s*([0-9]+)\s*手"
)


def parse_account_from_gbk(gbk_strings: list[str]) -> AccountSnapshot:
    """Parse account snapshot from extracted GBK strings."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    acc = AccountSnapshot(now, "")

    for s in gbk_strings:
        m = EQUITY_RE.search(s)
        if m:
            acc.account_id = m.group(1)
            if m.group(2):
                try:
                    acc.equity = float(m.group(2).replace(",", ""))
                except Exception:
                    pass
            if m.group(3):
                try:
                    acc.available_fund = float(m.group(3).replace(",", ""))
                except Exception:
                    pass
            if m.group(4):
                try:
                    acc.risk_ratio = float(m.group(4).replace(",", ""))
                except Exception:
                    pass

        # Detail equity
        if "手续费" in s and "可用资金" in s:
            # Pattern: "手续费\n15.00\n可用资金\n923070.00"
            parts = s.split()
            for i, p in enumerate(parts):
                if "手续费" in p and i + 1 < len(parts):
                    try:
                        acc.commission = float(parts[i + 1].replace(",", ""))
                    except Exception:
                        pass
                if "可用资金" in p and i + 1 < len(parts):
                    try:
                        acc.available_fund = float(parts[i + 1].replace(",", ""))
                    except Exception:
                        pass

    return acc


def parse_positions_from_gbk(gbk_strings: list[str]) -> list[Position]:
    """Parse position records from extracted GBK strings."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    positions = []
    seen = set()

    for s in gbk_strings:
        m = POSITION_RE.search(s)
        if m:
            code = m.group(1).strip().lower()
            direction = norm_direction(m.group(2).strip())
            try:
                volume = int(m.group(3).strip())
            except Exception:
                volume = 0
            attribute = m.group(4).strip()

            key = (code, direction)
            if key not in seen and volume > 0:
                seen.add(key)
                positions.append(Position(
                    timestamp=now,
                    account_id="",
                    contract_code=code,
                    direction=direction,
                    volume=volume,
                    attribute=attribute,
                ))

    return positions


def parse_trades_from_gbk(gbk_strings: list[str]) -> list[TradeRecord]:
    """Parse trade records from extracted GBK strings."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    trades = []
    seen = set()

    for s in gbk_strings:
        for m in TRADE_RE.finditer(s):
            code = m.group(1).strip().lower()
            try:
                price = float(m.group(2).strip())
            except Exception:
                price = 0.0
            direction = norm_direction(m.group(3).strip())
            offset = norm_offset(m.group(4).strip())
            try:
                volume = int(m.group(5).strip())
            except Exception:
                volume = 0
            order_no = m.group(6).strip() if m.group(6) else ""

            key = (code, price, direction, offset, volume, order_no)
            if key not in seen:
                seen.add(key)
                trades.append(TradeRecord(
                    timestamp=now,
                    account_id="",
                    order_no=order_no,
                    contract_code=code,
                    trade_price=price,
                    trade_volume=volume,
                    direction=direction,
                    offset_flag=offset,
                ))

    # Sort by time if found
    trades.sort(key=lambda t: t.order_time or "0")

    return trades


def parse_orders_from_gbk(gbk_strings: list[str]) -> list[OrderRecord]:
    """Parse order records from extracted GBK strings."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    orders = []
    seen = set()

    for s in gbk_strings:
        # Submit orders
        for m in ORDER_SUBMIT_RE.finditer(s):
            code = m.group(1).strip().lower()
            try:
                price = float(m.group(2).strip())
            except Exception:
                price = 0.0
            try:
                volume = int(m.group(3).strip())
            except Exception:
                volume = 0
            direction = norm_direction(m.group(4).strip())
            offset = norm_offset(m.group(5).strip())

            key = ("submit", code, price, volume, direction, offset)
            if key not in seen:
                seen.add(key)
                orders.append(OrderRecord(
                    timestamp=now,
                    account_id="",
                    order_no="",
                    contract_code=code,
                    order_price=price,
                    order_volume=volume,
                    direction=direction,
                    offset_flag=offset,
                    order_status="submitted",
                ))

        # Failed orders
        for m in ORDER_FAIL_RE.finditer(s):
            code = m.group(1).strip().lower()
            reason = m.group(2).strip()
            key = ("fail", code, reason)
            if key not in seen:
                seen.add(key)
                orders.append(OrderRecord(
                    timestamp=now,
                    account_id="",
                    order_no="",
                    contract_code=code,
                    order_status="failed",
                    fail_reason=reason,
                ))

        # Success orders
        for m in ORDER_SUCCESS_RE.finditer(s):
            code = m.group(1).strip().lower()
            order_no = m.group(2).strip()
            key = ("success", code, order_no)
            if key not in seen:
                seen.add(key)
                orders.append(OrderRecord(
                    timestamp=now,
                    account_id="",
                    order_no=order_no,
                    contract_code=code,
                    order_status="success",
                ))

        # Confirm orders
        for m in ORDER_CONFIRM_RE.finditer(s):
            code = m.group(1).strip().lower()
            try:
                price = float(m.group(2).strip())
            except Exception:
                price = 0.0
            direction = norm_direction(m.group(3).strip())
            offset = norm_offset(m.group(4).strip())
            try:
                volume = int(m.group(5).strip())
            except Exception:
                volume = 0

            key = ("confirm", code, price, direction, offset, volume)
            if key not in seen:
                seen.add(key)
                orders.append(OrderRecord(
                    timestamp=now,
                    account_id="",
                    order_no="",
                    contract_code=code,
                    order_price=price,
                    order_volume=volume,
                    direction=direction,
                    offset_flag=offset,
                    order_status="confirmed",
                ))

    return orders


def parse_scan_results(scan_results: dict[str, list[tuple[int, bytes]]]) -> WHScanResult:
    """
    Parse raw memory scan results into structured WHScanResult.
    scan_results: {pattern_name: [(address, context_bytes), ...]}
    """
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    all_strings: list[str] = []
    trade_results = scan_results.get("trade_partial", []) + scan_results.get("trade_full", [])
    order_results = (
        scan_results.get("order_submit", []) +
        scan_results.get("order_fail", []) +
        scan_results.get("order_success", []) +
        scan_results.get("order_confirm", [])
    )

    # Collect all GBK strings from key regions
    for key in ["equity_bar", "position", "trade_partial", "trade_full",
                "order_submit", "order_fail", "order_success", "account_full"]:
        for _, ctx in scan_results.get(key, []):
            all_strings.extend(extract_gbk_strings(ctx))

    # Deduplicate
    all_strings = list(dict.fromkeys(all_strings))

    account = parse_account_from_gbk(all_strings)
    positions = parse_positions_from_gbk(all_strings)
    trades = parse_trades_from_gbk(all_strings)
    orders = parse_orders_from_gbk(all_strings)

    return WHScanResult(
        timestamp=timestamp,
        account=account,
        positions=positions,
        trades=trades,
        orders=orders,
        raw_strings=all_strings,
    )
