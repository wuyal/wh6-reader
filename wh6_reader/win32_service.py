# WH6 Memory Reader Service - Standalone executable
# Uses subprocess to run PowerShell with correct privileges
# Produces JSON output that can be parsed by the main CLI

import subprocess
import json
import sys
import os
import re
from datetime import datetime
from pathlib import Path

def run_ps_script(script_path: str, timeout: int = 120) -> str:
    """Run PowerShell script and return stdout."""
    try:
        r = subprocess.run(
            ['powershell', '-ExecutionPolicy', 'Bypass', '-File', script_path],
            capture_output=True, timeout=timeout
        )
        return (r.stdout or '') + (r.stderr or '')
    except subprocess.TimeoutExpired:
        return ""
    except FileNotFoundError:
        return ""

def find_wh6_pid() -> int | None:
    """Find WH6 PID via tasklist."""
    try:
        r = subprocess.run(
            ['tasklist', '/FI', 'IMAGENAME eq mytrader*', '/FO', 'CSV', '/NH'],
            capture_output=True, encoding='gbk', errors='replace',
            timeout=5
        )
        for line in r.stdout.splitlines():
            parts = line.strip().split(',')
            if len(parts) >= 2:
                name = parts[0].strip('"').lower()
                if 'mytrader' in name:
                    return int(parts[1].strip('"'))
    except Exception:
        pass
    return None

def parse_results(stdout: str) -> dict:
    """Parse PowerShell scan output into structured data."""
    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    
    account = {
        'account_id': '',
        'equity': None,
        'available_fund': None,
        'commission': None,
        'risk_ratio': None,
    }
    positions = []
    trades = []
    orders = []
    
    DIR_MAP = {'多': 'long', '买': 'buy', '空': 'short', '卖': 'sell'}
    OFFSET_MAP = {'开': 'open', '平': 'close'}
    
    def norm_dir(s):
        for k, v in DIR_MAP.items():
            if k in s: return v
        return s
    
    def norm_off(s):
        for k, v in OFFSET_MAP.items():
            if k in s: return v
        return s
    
    # Parse equity
    for m in re.finditer(r'权益[：:]\s*([0-9,.]+)', stdout):
        try:
            account['equity'] = float(m.group(1).replace(',', ''))
        except: pass
    
    for m in re.finditer(r'可用资金[：:]\s*([0-9,.]+)', stdout):
        try:
            account['available_fund'] = float(m.group(1).replace(',', ''))
        except: pass
    
    for m in re.finditer(r'资金使用率[：:]\s*([0-9,.]+)%?', stdout):
        try:
            account['risk_ratio'] = float(m.group(1).replace(',', ''))
        except: pass
    
    for m in re.finditer(r'账号[：:]?\s*([0-9*]+)', stdout):
        account['account_id'] = m.group(1).strip()
    
    # Parse positions
    for m in re.finditer(r'持仓:([A-Za-z0-9]+),([^\s,]+)\s*,([0-9]+),([^\s)]+)', stdout):
        code, direction, volume, attr = m.group(1), m.group(2), m.group(3), m.group(4)
        positions.append({
            'contract_code': code.strip().lower(),
            'direction': norm_dir(direction),
            'volume': int(volume),
            'attribute': attr.strip(),
        })
    
    # Parse trades
    for m in re.finditer(
        r'部分成交\(([^,]+),([0-9.]+),([^,]+),([^,]+),([0-9]+)(?:,委托号:([^)]+))?\)',
        stdout):
        code, price, direction, offset, volume, order_no = m.group(1), m.group(2), m.group(3), m.group(4), m.group(5), m.group(6) or ''
        trades.append({
            'contract_code': code.strip().lower(),
            'trade_price': float(price),
            'direction': norm_dir(direction),
            'offset_flag': norm_off(offset),
            'trade_volume': int(volume),
            'order_no': order_no.strip(),
        })
    
    for m in re.finditer(
        r'成交\(([^,]+),([0-9.]+),([^,]+),([^,]+),([0-9]+)(?:,委托号:([^)]+))?\)',
        stdout):
        code, price, direction, offset, volume, order_no = m.group(1), m.group(2), m.group(3), m.group(4), m.group(5), m.group(6) or ''
        trades.append({
            'contract_code': code.strip().lower(),
            'trade_price': float(price),
            'direction': norm_dir(direction),
            'offset_flag': norm_off(offset),
            'trade_volume': int(volume),
            'order_no': order_no.strip(),
        })
    
    # Parse orders
    for m in re.finditer(r'委托发出\(([^,]+),([0-9.]+),([0-9]+),([^,]+),([^)]+)\)', stdout):
        orders.append({
            'type': 'submit',
            'contract_code': m.group(1).strip().lower(),
            'order_price': float(m.group(2)),
            'order_volume': int(m.group(3)),
            'direction': norm_dir(m.group(4)),
            'offset_flag': norm_off(m.group(5)),
        })
    
    for m in re.finditer(r'委托失败\(([^,]+),原因:([^)]+)\)', stdout):
        orders.append({
            'type': 'fail',
            'contract_code': m.group(1).strip().lower(),
            'fail_reason': m.group(2).strip(),
        })
    
    return {
        'timestamp': now,
        'account': account,
        'positions': positions,
        'trades': trades,
        'orders': orders,
    }

def main():
    if len(sys.argv) > 1 and sys.argv[1] == '--version':
        print('wh6_reader_service 1.0.0')
        return
    
    script_dir = Path(__file__).parent
    ps_script = script_dir / 'scan.ps1'
    
    # Find WH6
    pid = find_wh6_pid()
    if not pid:
        print(json.dumps({'error': 'WH6 not running'}), file=sys.stderr)
        sys.exit(1)
    
    # Run scan
    stdout = run_ps_script(str(ps_script), timeout=300)
    
    if not stdout.strip():
        print(json.dumps({'error': 'Scan timeout or no output'}), file=sys.stderr)
        sys.exit(1)
    
    # Parse and output JSON
    result = parse_results(stdout)
    result['wh6_pid'] = pid
    
    print(json.dumps(result, ensure_ascii=False, indent=2))

if __name__ == '__main__':
    main()
