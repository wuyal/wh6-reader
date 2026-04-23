"""Data models for WH6 trading data."""
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional


@dataclass
class AccountSnapshot:
    timestamp: str
    account_id: str
    account_type: Optional[str] = None
    equity: Optional[float] = None
    available_fund: Optional[float] = None
    frozen_fund: Optional[float] = None
    commission: Optional[float] = None
    margin: Optional[float] = None
    close_pnl: Optional[float] = None
    float_pnl: Optional[float] = None
    risk_ratio: Optional[float] = None

    @classmethod
    def now(cls, account_id: str = "") -> "AccountSnapshot":
        return cls(timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"), account_id=account_id)


@dataclass
class Position:
    timestamp: str
    account_id: str
    contract_code: str
    direction: str  # 'long' or 'short'
    volume: int
    contract_name: Optional[str] = None
    open_price: Optional[float] = None
    avg_price: Optional[float] = None
    last_price: Optional[float] = None
    float_pnl: Optional[float] = None
    margin: Optional[float] = None
    commission: Optional[float] = None
    attribute: Optional[str] = None  # 投机/套保/套利

    def direction_cn(self) -> str:
        return "多头" if self.direction == "long" else "空头"


@dataclass
class TradeRecord:
    timestamp: str
    account_id: str
    order_no: str
    contract_code: str
    trade_price: float
    trade_volume: int
    direction: str  # 'buy' or 'sell'
    offset_flag: str  # 'open' or 'close'
    commission: Optional[float] = None
    order_time: Optional[str] = None
    trade_time: Optional[str] = None

    def summary(self) -> str:
        dir_cn = "买" if self.direction == "buy" else "卖"
        offset_cn = "开" if self.offset_flag == "open" else "平"
        return (f"{self.contract_code}  {dir_cn}{offset_cn}  "
                f"{self.trade_price}  {self.trade_volume}手")


@dataclass
class OrderRecord:
    timestamp: str
    account_id: str
    order_no: str
    contract_code: str
    order_price: Optional[float] = None
    order_volume: Optional[int] = None
    filled_volume: Optional[int] = None
    direction: Optional[str] = None
    offset_flag: Optional[str] = None
    order_status: str = ""  # submitted/failed/partial/filled/cancelled
    fail_reason: Optional[str] = None
    order_time: Optional[str] = None
    update_time: Optional[str] = None

    def summary(self) -> str:
        parts = [self.contract_code]
        if self.order_price:
            parts.append(str(self.order_price))
        if self.direction:
            dir_cn = "买" if self.direction == "buy" else "卖"
            offset_cn = "开" if self.offset_flag == "open" else "平"
            parts.append(f"{dir_cn}{offset_cn}")
        if self.order_volume:
            parts.append(f"{self.order_volume}手")
        if self.fail_reason:
            parts.append(f"[失败:{self.fail_reason}]")
        return " ".join(parts)


@dataclass
class WHScanResult:
    timestamp: str
    account: AccountSnapshot
    positions: list[Position] = field(default_factory=list)
    trades: list[TradeRecord] = field(default_factory=list)
    orders: list[OrderRecord] = field(default_factory=list)
    raw_strings: list[str] = field(default_factory=list)
    error: Optional[str] = None
