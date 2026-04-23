"""Windows memory scanner using ReadProcessMemory API."""
import ctypes
from ctypes import wintypes
import struct
import os
import subprocess
from typing import Optional

# Windows API constants
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
MEM_COMMIT = 0x1000

PAGE_READABLE = {0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80}


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wintypes.DWORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
    ]


class SYSTEM_INFO(ctypes.Structure):
    _fields_ = [
        ("wProcessorArchitecture", wintypes.WORD),
        ("wReserved", wintypes.WORD),
        ("dwPageSize", wintypes.DWORD),
        ("lpMinimumApplicationAddress", ctypes.c_void_p),
        ("lpMaximumApplicationAddress", ctypes.c_void_p),
        ("dwActiveProcessorMask", ctypes.c_size_t),
        ("dwNumberOfProcessors", wintypes.DWORD),
        ("dwProcessorType", wintypes.DWORD),
        ("dwAllocationGranularity", wintypes.DWORD),
        ("wProcessorLevel", wintypes.WORD),
        ("wProcessorRevision", wintypes.WORD),
    ]


kernel32 = ctypes.windll.kernel32


def find_wh6_pid() -> Optional[int]:
    """Find WH6 process ID by matching process name."""
    try:
        result = subprocess.run(
            ["tasklist", "/FO", "CSV", "/NH"],
            capture_output=True, encoding="gbk", errors="replace"
        )
        for line in result.stdout.splitlines():
            parts = line.strip().split('","')
            if len(parts) >= 2:
                pname = parts[0].strip('"').lower()
                pid_str = parts[1].strip('"')
                if "mytrader" in pname or "wh6" in pname:
                    return int(pid_str)
    except Exception:
        pass
    return None


def _get_system_info() -> tuple[int, int]:
    """Return (min_addr, max_addr) of user-space memory."""
    si = SYSTEM_INFO()
    kernel32.GetSystemInfo(ctypes.byref(si))
    return int(si.lpMinimumApplicationAddress), int(si.lpMaximumApplicationAddress)


def read_memory_chunk(handle: int, addr: int, size: int) -> Optional[bytes]:
    """Read a chunk of memory from a process handle."""
    buf = (ctypes.c_ubyte * size)()
    bytes_read = ctypes.c_size_t()
    if kernel32.ReadProcessMemory(
        ctypes.c_void_p(handle),
        ctypes.c_void_p(addr),
        buf,
        size,
        ctypes.byref(bytes_read)
    ):
        return bytes(buf[:bytes_read.value])
    return None


def extract_gbk_strings(data: bytes, min_len: int = 4) -> list[str]:
    """Extract null-terminated GBK strings from binary data."""
    strings = []
    current = bytearray()
    i = 0
    while i < len(data):
        b = data[i]
        if b == 0:
            if len(current) >= min_len:
                try:
                    s = bytes(current).decode("gbk", errors="replace")
                    clean = "".join(c for c in s if 32 <= ord(c) < 127 or "\u4e00" <= c <= "\u9fff")
                    if clean.strip():
                        strings.append(s)
                except Exception:
                    pass
            current = bytearray()
        else:
            current.append(b)
        i += 1
    return strings


def extract_utf16_strings(data: bytes, min_chars: int = 3) -> list[str]:
    """Extract UTF-16 LE strings from binary data."""
    strings = []
    i = 0
    current = []
    while i < len(data) - 1:
        try:
            code = struct.unpack("<H", data[i:i + 2])[0]
            if 32 <= code < 127 or 0x4E00 <= code <= 0x9FFF:
                current.append(chr(code))
                i += 2
            else:
                if len(current) >= min_chars:
                    s = "".join(current)
                    if s.strip():
                        strings.append(s)
                current = []
                i += 1
        except Exception:
            i += 1
    if len(current) >= min_chars:
        s = "".join(current)
        if s.strip():
            strings.append(s)
    return strings


class MemoryScanner:
    """Scans WH6 process memory for trading data patterns."""

    def __init__(self, pid: int):
        self.pid = pid
        self.handle = None
        self._min_addr: int = 0
        self._max_addr: int = 0
        self._patterns: dict[str, bytes] = {}

    def open(self) -> bool:
        """Open the process and get memory address range."""
        self.handle = kernel32.OpenProcess(
            PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, self.pid
        )
        if not self.handle:
            return False
        self._min_addr, self._max_addr = _get_system_info()
        return True

    def close(self):
        """Close the process handle."""
        if self.handle:
            kernel32.CloseHandle(ctypes.c_void_p(self.handle))
            self.handle = None

    def add_pattern(self, name: str, pattern: str):
        """Add a search pattern (string, will be encoded as GBK)."""
        self._patterns[name] = pattern.encode("gbk")

    def add_raw_pattern(self, name: str, data: bytes):
        """Add a raw byte pattern."""
        self._patterns[name] = data

    def scan(self) -> dict[str, list[tuple[int, bytes]]]:
        """
        Scan all memory regions for all registered patterns.
        Returns: {pattern_name: [(address, context_bytes), ...]}
        """
        if not self.handle:
            raise RuntimeError("Scanner not opened. Call open() first.")

        results: dict[str, list[tuple[int, bytes]]] = {name: [] for name in self._patterns}

        addr = self._min_addr
        mbi = MEMORY_BASIC_INFORMATION()
        region_count = 0

        while addr < self._max_addr:
            if kernel32.VirtualQueryEx(
                ctypes.c_void_p(self.handle),
                ctypes.c_void_p(addr),
                ctypes.byref(mbi),
                ctypes.sizeof(mbi)
            ) == 0:
                break

            if (mbi.State == MEM_COMMIT and
                mbi.Protect in PAGE_READABLE and
                0 < mbi.RegionSize < 200 * 1024 * 1024):

                data = read_memory_chunk(self.handle, addr, int(mbi.RegionSize))
                if data:
                    for pname, pbytes in self._patterns.items():
                        idx = 0
                        while True:
                            idx = data.find(pbytes, idx)
                            if idx < 0:
                                break
                            start = max(0, idx - 200)
                            end = min(len(data), idx + len(pbytes) + 1500)
                            context = data[start:end]
                            results[pname].append((addr + idx, context))
                            idx += max(1, len(pbytes))

                region_count += 1

            addr += int(mbi.RegionSize)

        return results


def quick_scan(pid: int) -> dict[str, list[tuple[int, bytes]]]:
    """
    One-shot memory scan for all WH6 trading data patterns.
    Returns all matches with their memory context.
    """
    scanner = MemoryScanner(pid)
    if not scanner.open():
        raise RuntimeError(f"Cannot open WH6 process (PID {pid}). Is WH6 running?")

    try:
        # Equity patterns
        scanner.add_pattern("equity_bar", "文华模拟 -")
        scanner.add_pattern("equity_available", "可用资金")
        scanner.add_pattern("equity_detail", "客户权益")
        scanner.add_pattern("float_pnl", "浮动盈亏")
        scanner.add_pattern("close_pnl", "平仓盈亏")

        # Position patterns
        scanner.add_pattern("position", "持仓:")
        scanner.add_pattern("position2", "持仓明细")
        scanner.add_pattern("position3", "持仓摘要")

        # Trade patterns
        scanner.add_pattern("trade_partial", "部分成交")
        scanner.add_pattern("trade_full", "成交(")
        scanner.add_pattern("trade_success", "委托成功")

        # Order patterns
        scanner.add_pattern("order_submit", "委托发出")
        scanner.add_pattern("order_fail", "委托失败")
        scanner.add_pattern("order_confirm", "操作确认")
        scanner.add_pattern("order_no", "委托号")

        # Account
        scanner.add_raw_pattern("account_full", b"13429695031")
        scanner.add_raw_pattern("account_masked", b"134*****031")

        # Contract codes (scan top 20 active contracts)
        contracts = [
            "al2606", "al2605", "al2607",  # 铝
            "cu2605", "cu2606", "cu2607",  # 铜
            "zn2605", "zn2606", "zn2607",  # 锌
            "pb2605", "pb2606",            # 铅
            "ni2605", "ni2606",             # 镍
            "au2606", "au2608", "au2610", # 黄金
            "ag2606", "ag2607",            # 白银
            "rb2605", "rb2610", "rb2612",  # 螺纹钢
            "hc2605", "hc2610",            # 热卷
            "hc2601",                      # 热卷旧
        ]
        for c in contracts:
            scanner.add_raw_pattern(f"contract_{c}", c.encode("ascii"))

        # Time patterns (today's trading session)
        scanner.add_raw_pattern("trade_session", b"10:41:")
        scanner.add_raw_pattern("trade_session2", b"10:44:")
        scanner.add_raw_pattern("trade_session3", b"10:45:")

        return scanner.scan()
    finally:
        scanner.close()
