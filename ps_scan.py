# -*- coding: utf-8 -*-
"""Direct approach: use PowerShell to read WH6 memory and parse results in Python."""
import subprocess
import json
import re
import sys
from datetime import datetime

WH6_PID = None

def find_wh6_pid():
    result = subprocess.run(
        ['tasklist', '/FI', 'IMAGENAME eq mytrader*', '/FO', 'CSV', '/NH'],
        capture_output=True, encoding='gbk', errors='replace'
    )
    for line in result.stdout.splitlines():
        parts = line.strip().split(',')
        if len(parts) >= 2:
            pname = parts[0].strip('"').lower()
            if 'mytrader' in pname or 'wh6' in pname:
                return int(parts[1].strip('"'))
    return None

def run_ps(ps_code: str) -> str:
    """Run PowerShell code and return stdout."""
    r = subprocess.run(
        ['powershell', '-NoProfile', '-Command', ps_code],
        capture_output=True, encoding='gbk', errors='replace',
        timeout=120
    )
    return r.stdout + r.stderr

def scan_wh6_memory(pid: int):
    """Scan WH6 memory using PowerShell's ReadProcessMemory approach."""
    
    ps_code = f'''
$ErrorActionPreference = "SilentlyContinue"
Add-Type -AssemblyName System
Add-Type -Namespace Win32 -Name Native -MemberDefinition @"
[DllImport("kernel32.dll")]
public static extern IntPtr OpenProcess(int dwDesiredAccess, bool bInheritHandle, int dwProcessId);
[DllImport("kernel32.dll")]
public static extern bool ReadProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, byte[] lpBuffer, int dwSize, ref int lpNumberOfBytesRead);
[DllImport("kernel32.dll")]
public static extern bool CloseHandle(IntPtr hObject);
[DllImport("kernel32.dll")]
public static extern void GetSystemInfo(out SYSTEM_INFO lpSystemInfo);
[StructLayout(LayoutKind.Sequential)]
public struct SYSTEM_INFO {{
    public uint wProcessorArchitecture;
    public ushort wReserved;
    public uint dwPageSize;
    public IntPtr lpMinimumApplicationAddress;
    public IntPtr lpMaximumApplicationAddress;
    public UIntPtr dwActiveProcessorMask;
    public uint dwNumberOfProcessors;
    public uint dwProcessorType;
    public uint dwAllocationGranularity;
    public ushort wProcessorLevel;
    public ushort wProcessorRevision;
}}
"@

$PID = {pid}
$PROCESS_VM_READ = 0x0010
$PROCESS_QUERY_INFORMATION = 0x0400

$h = [Win32.Native]::OpenProcess($PROCESS_VM_READ -bor $PROCESS_QUERY_INFORMATION, $false, $PID)
if ($h -eq [IntPtr]::Zero) {{
    Write-Error "Cannot open process $PID. Error: $([System.Runtime.InteropServices.Marshal]::GetLastWin32Error())"
    exit 1
}}
Write-Host "Opened process $PID successfully"

# Get system info
$si = New-Object Win32.Native+SYSTEM_INFO
[Win32.Native]::GetSystemInfo([ref]$si)
$minAddr = $si.lpMinimumApplicationAddress.ToInt64()
$maxAddr = $si.lpMaximumApplicationAddress.ToInt64()

# Search patterns (GBK encoded bytes)
$patterns = @{{
    "equity_bar" = @(0xCE, 0xD2, 0xBB, 0xAA, 0xD4, 0xC6, 0xBD, 0xDA)  # 文华模拟
    "position"   = @(0xB3, 0xD6, 0xB2, 0xD6, 0x3A)                   # 持仓:
    "trade_partial" = @(0xB7, 0xD6, 0xB2, 0xD6, 0xC3, 0xB3, 0xB3, 0xD6) # 部分成交
    "order_submit" = @(0xCE, 0xDC, 0xCC, 0xD8, 0xB7, 0xA5, 0xCB, 0xCD)  # 委托发出
    "order_fail"   = @(0xCE, 0xDC, 0xCC, 0xD8, 0xCA, 0xD4, 0xB0, 0xDC)  # 委托失败
    "account_id"   = @(0x31, 0x33, 0x34, 0x32, 0x39, 0x36, 0x39, 0x35, 0x30, 0x33, 0x31)  # 13429695031
}}

$results = @{{}}
$addr = $minAddr

while ($addr -lt $maxAddr) {{
    $mbi = New-Object PSObject -Property @{{
        BaseAddress = [IntPtr]::Zero
        AllocationBase = [IntPtr]::Zero
        AllocationProtect = 0
        RegionSize = 0
        State = 0
        Protect = 0
        Type = 0
    }}
    $size = [System.Runtime.InteropServices.Marshal]::SizeOf($mbi.GetType())
    $ok = [Kernel32]::VirtualQueryEx($h, [IntPtr]$addr, [ref]$mbi, $size)
    if ($ok -eq 0) {{ break }}
    
    if ($mbi.State -eq 0x1000 -and $mbi.RegionSize -gt 0 -and $mbi.RegionSize -lt 100MB) {{
        $prot = $mbi.Protect
        $readable = ($prot -in @(0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80))
        
        if ($readable) {{
            $bufSize = [Math]::Min($mbi.RegionSize, 64MB)
            $buf = New-Object byte[] $bufSize
            $bytesRead = 0
            $readOk = [Win32.Native]::ReadProcessMemory($h, [IntPtr]$addr, $buf, $bufSize, [ref]$bytesRead)
            
            if ($readOk -and $bytesRead -gt 0) {{
                $data = $buf[0..($bytesRead-1)]
                
                foreach ($pname in $patterns.Keys) {{
                    $pattern = $patterns[$pname]
                    $found = $false
                    for ($i = 0; $i -lt $bytesRead - $pattern.Length; $i++) {{
                        $match = $true
                        for ($j = 0; $j -lt $pattern.Length; $j++) {{
                            if ($data[$i+$j] -ne $pattern[$j]) {{ $match = $false; break }}
                        }}
                        if ($match) {{
                            # Extract context: 512 bytes before, 2048 after
                            $start = [Math]::Max(0, $i - 512)
                            $end = [Math]::Min($bytesRead, $i + $pattern.Length + 2048)
                            $ctx = $buf[$start..($end-1)]
                            $ctxHex = ($ctx | ForEach-Object {{ $_.ToString("X2") }}) -join " "
                            $baseAddr = $addr + $start
                            Write-Host "FOUND:$pname`:0x{0:X12}`:$ctxHex" -NoNewline
                            Write-Host ""
                            $found = $true
                        }}
                    }}
                }}
            }}
        }}
    }}
    $addr += $mbi.RegionSize
}}

[Win32.Native]::CloseHandle($h)
Write-Host "SCAN_DONE"
'''
    
    print(f"Scanning WH6 memory (PID={pid})...")
    r = run_ps(ps_code)
    
    # Parse results
    results = {
        'equity_bar': [],
        'position': [],
        'trade_partial': [],
        'order_submit': [],
        'order_fail': [],
        'account_id': [],
    }
    
    for line in r.splitlines():
        line = line.strip()
        if not line or line.startswith('Opened') or line.startswith('SCAN_') or line.startswith('Get-'):
            continue
        if line.startswith('FOUND:'):
            # FOUND:pattern:address:hex...
            parts = line.split(':', 3)
            if len(parts) >= 4:
                pname = parts[1]
                hex_data = bytes.fromhex(parts[3].replace(' ', ''))
                results.setdefault(pname, []).append(hex_data)
        elif 'error' in line.lower() or 'cannot' in line.lower():
            print(f"PS: {line}")
    
    return results

def parse_results(results: dict):
    """Parse scan results into structured data."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    output_lines = []
    
    output_lines.append(f"\n=== WH6 数据 ({now}) ===\n")
    
    # Parse equity
    for data in results.get('equity_bar', []):
        try:
            # Try GBK decode of the whole chunk
            s = data.decode('gbk', errors='replace')
            
            # Equity pattern
            m = re.search(r'文华模拟\s*-\s*([0-9*]+)\s*权益[：:]\s*([0-9,.]+)', s)
            if m:
                output_lines.append(f"账号: {m.group(1)}")
                output_lines.append(f"客户权益: {m.group(2)}")
            
            m = re.search(r'可用资金[：:]\s*([0-9,.]+)', s)
            if m:
                output_lines.append(f"可用资金: {m.group(1)}")
            
            m = re.search(r'资金使用率[：:]\s*([0-9,.]+)%', s)
            if m:
                output_lines.append(f"资金使用率: {m.group(1)}%")
        except Exception as e:
            pass
    
    # Parse positions
    for data in results.get('position', []):
        try:
            s = data.decode('gbk', errors='replace')
            ms = re.findall(r'持仓:([A-Za-z0-9]+),([^\s,]+)\s*,([0-9]+),([^)]{2,10})', s)
            for m in ms:
                code, direction, volume, attr = m
                dir_cn = "多头" if "多" in direction else "空头"
                output_lines.append(f"持仓: {code.upper()}  {dir_cn}  {volume}手  [{attr.strip()}]")
        except:
            pass
    
    # Parse trades
    for data in results.get('trade_partial', []):
        try:
            s = data.decode('gbk', errors='replace')
            ms = re.findall(r'部分成交\(([^,]+),([0-9.]+),([^,]+),([^,]+),([0-9]+)(?:,委托号:([^)]+))?\)', s)
            for m in ms:
                code, price, direction, offset, volume, order_no = m
                dir_cn = "买" if "买" in direction else "卖"
                offset_cn = "开" if "开" in offset else "平"
                output_lines.append(f"成交: {code.upper()}  {price}  {dir_cn}{offset_cn}  {volume}手  委托号:{order_no or '?'}")
        except:
            pass
    
    # Parse failed orders
    for data in results.get('order_fail', []):
        try:
            s = data.decode('gbk', errors='replace')
            ms = re.findall(r'委托失败\(([^,]+),原因:([^)]+)\)', s)
            for m in ms:
                output_lines.append(f"委托失败: {m[0]}  原因:{m[1][:50]}")
        except:
            pass
    
    # Parse submitted orders
    for data in results.get('order_submit', []):
        try:
            s = data.decode('gbk', errors='replace')
            ms = re.findall(r'委托发出\(([^,]+),([0-9.]+),([0-9]+),([^,]+),([^)]+)\)', s)
            for m in ms:
                code, price, volume, direction, offset = m
                dir_cn = "买" if "买" in direction else "卖"
                offset_cn = "开" if "开" in offset else "平"
                output_lines.append(f"委托: {code.upper()}  {price}  {dir_cn}{offset_cn}  {volume}手")
        except:
            pass
    
    # Deduplicate
    seen = set()
    unique = []
    for line in output_lines:
        if line not in seen:
            seen.add(line)
            unique.append(line)
    
    return '\n'.join(unique)


def main():
    global WH6_PID
    
    # Find WH6
    WH6_PID = find_wh6_pid()
    if not WH6_PID:
        print("WH6 未运行，请先启动文华Wh6并登录")
        sys.exit(1)
    
    print(f"WH6 PID: {WH6_PID}")
    
    # Scan
    results = scan_wh6_memory(WH6_PID)
    
    # Parse and display
    output = parse_results(results)
    print(output)
    
    # Summary
    total = sum(len(v) for v in results.values())
    print(f"\n[扫描完成] 共找到 {total} 个匹配区域")


if __name__ == '__main__':
    main()
